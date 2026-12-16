#include "recipe.hpp"
#include "compression.hpp"
#include "decoder.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <new>

namespace tpgate::recipe {

namespace {

constexpr size_t kWrapperSize = compression::kHeaderSize;
constexpr size_t kOutputLimit = 8ULL << 20; // 8 MiB
constexpr size_t kMaxSections = 256;

constexpr bool IsOrdinal(uint64_t value) noexcept {
    return (value & pe::kImportOrdinalFlag) != 0 &&
           (value & ~pe::kImportOrdinalFlag) <= 0xFFFFULL;
}

constexpr bool IsRecordPointer(uint64_t value, uint32_t section_rva, uint32_t section_size) noexcept {
    return value >= section_rva &&
           value < static_cast<uint64_t>(section_rva) + section_size;
}

struct OwnedTable {
    std::vector<Slot> slots;
    size_t groups = 0;
};

DecodeError TableShape(
    uintptr_t base,
    uint32_t section_rva,
    uint32_t section_size,
    uint32_t table_end_rva,
    size_t expected_records,
    OwnedTable& out_table) noexcept {
    if (table_end_rva <= section_rva ||
        table_end_rva > static_cast<uint64_t>(section_rva) + section_size ||
        ((table_end_rva - section_rva) & 7U) != 0 ||
        expected_records == 0) {
        return DecodeError::InvalidTable;
    }

    std::vector<Slot> slots;
    try {
        slots.resize(expected_records);
    } catch (const std::bad_alloc&) {
        return DecodeError::OutOfMemory;
    }

    const size_t table_slots = static_cast<size_t>(table_end_rva - section_rva) / 8;
    size_t count = 0;
    size_t separators = 0;
    for (size_t slot = 0; slot < table_slots; ++slot) {
        const uint64_t value = mem::ReadU64At(base + section_rva + slot * 8);
        if (value == 0) {
            ++separators;
            continue;
        }
        if (count >= expected_records) {
            return DecodeError::InvalidTable;
        }
        if (IsOrdinal(value)) {
            slots[count].ordinal = static_cast<uint32_t>(value & 0xFFFFULL);
        } else if (IsRecordPointer(value, section_rva, section_size)) {
            slots[count].ordinal = 0;
        } else {
            return DecodeError::InvalidTable;
        }
        slots[count].rva = section_rva + static_cast<uint32_t>(slot * 8);
        ++count;
    }
    if (count != expected_records) {
        return DecodeError::InvalidTable;
    }

    out_table.slots = std::move(slots);
    out_table.groups = separators + 1;
    return DecodeError::None;
}

uint32_t LogicalWord(std::span<const uint8_t> output, size_t recipe_offset, size_t index) noexcept {
    const size_t block_offset = recipe_offset + (index / decoder::kLaneCount) * decoder::kBlockSize;
    return decoder::DecodeLane(
        output.data() + block_offset,
        static_cast<uint8_t>(index & (decoder::kLaneCount - 1)));
}

Record RecordAt(std::span<const uint8_t> output, size_t recipe_offset, size_t word_index) noexcept {
    const uint32_t w0 = LogicalWord(output, recipe_offset, word_index + 0);
    const uint32_t w1 = LogicalWord(output, recipe_offset, word_index + 1);
    const uint32_t w2 = LogicalWord(output, recipe_offset, word_index + 2);
    const uint32_t w3 = LogicalWord(output, recipe_offset, word_index + 3);
    const uint32_t w4 = LogicalWord(output, recipe_offset, word_index + 4);
    const uint32_t w5 = LogicalWord(output, recipe_offset, word_index + 5);
    const uint32_t w6 = LogicalWord(output, recipe_offset, word_index + 6);
    const uint32_t w7 = LogicalWord(output, recipe_offset, word_index + 7);
    return Record{
        .name_hash = static_cast<uint64_t>(w0) | (static_cast<uint64_t>(w1) << 32),
        .ordinal = w2,
        .slot_rva = w3,
        .module_hash = static_cast<uint64_t>(w4) | (static_cast<uint64_t>(w5) << 32),
        .metadata = static_cast<uint64_t>(w6) | (static_cast<uint64_t>(w7) << 32),
    };
}

bool CheckedMul(size_t a, size_t b, size_t& out) noexcept {
    if (a != 0 && b > (std::numeric_limits<size_t>::max() / a)) {
        return false;
    }
    out = a * b;
    return true;
}

bool CheckedAdd(size_t a, size_t b, size_t& out) noexcept {
    if (b > (std::numeric_limits<size_t>::max() - a)) {
        return false;
    }
    out = a + b;
    return true;
}

MaybeDecodeResult DecodeCandidate(std::span<const uint8_t> wrapper, TableView table) noexcept {
    auto decompressed = compression::Decode(wrapper, kOutputLimit);
    if (!decompressed) {
        if (decompressed.error == compression::DecodeError::OutOfMemory) {
            return { std::nullopt, DecodeError::OutOfMemory };
        }
        return { std::nullopt, DecodeError::None };
    }
    if (decompressed.data.size() < decoder::kBlockSize) {
        return { std::nullopt, DecodeError::None };
    }
    for (size_t offset = 0; offset + decoder::kBlockSize <= decompressed.data.size(); offset += decoder::kBlockSize) {
        auto res = DecodeAt(decompressed.data, offset, table, true);
        if (res.error != DecodeError::None || res.decoded.has_value()) {
            return res;
        }
    }
    return { std::nullopt, DecodeError::None };
}

} // namespace

const char* ErrorName(DecodeError err) noexcept {
    switch (err) {
        case DecodeError::None: return "None";
        case DecodeError::InvalidPe: return "InvalidPe";
        case DecodeError::InvalidTable: return "InvalidTable";
        case DecodeError::RecipeNotFound: return "RecipeNotFound";
        case DecodeError::OutOfMemory: return "OutOfMemory";
        default: return "UnknownRecipeError";
    }
}

MaybeDecodeResult DecodeAt(
    std::span<const uint8_t> output,
    size_t recipe_offset,
    TableView table,
    bool check_metadata_chain) noexcept {
    if (recipe_offset + decoder::kBlockSize > output.size() || table.slots.empty()) {
        return { std::nullopt, DecodeError::None };
    }

    std::optional<size_t> header_dwords;
    for (size_t header = 1; header < decoder::kLaneCount; ++header) {
        if (header > table.slots.size()) {
            break;
        }
        const size_t first_record_blocks =
            (header + kFieldsPerRecord + decoder::kLaneCount - 1) / decoder::kLaneCount;
        if (recipe_offset + first_record_blocks * decoder::kBlockSize > output.size()) {
            continue;
        }
        bool matches = true;
        for (size_t index = 0; index < header; ++index) {
            if (LogicalWord(output, recipe_offset, index) !=
                table.slots[table.slots.size() - header + index].rva) {
                matches = false;
                break;
            }
        }
        if (!matches) {
            continue;
        }
        const Record first = RecordAt(output, recipe_offset, header);
        if (first.slot_rva == table.slots[0].rva && first.ordinal == table.slots[0].ordinal) {
            header_dwords = header;
            break;
        }
    }

    if (!header_dwords.has_value()) {
        constexpr size_t kPrefixWords = 5;
        const size_t full_header = kPrefixWords + table.slots.size();
        const size_t first_record_blocks =
            (full_header + kFieldsPerRecord + decoder::kLaneCount - 1) / decoder::kLaneCount;
        if (recipe_offset + first_record_blocks * decoder::kBlockSize > output.size() ||
            LogicalWord(output, recipe_offset, kPrefixWords - 1) != table.slots.size()) {
            return { std::nullopt, DecodeError::None };
        }
        for (size_t index = 0; index < table.slots.size(); ++index) {
            if (LogicalWord(output, recipe_offset, kPrefixWords + index) != table.slots[index].rva) {
                return { std::nullopt, DecodeError::None };
            }
        }
        const Record first = RecordAt(output, recipe_offset, full_header);
        if (first.slot_rva != table.slots[0].rva || first.ordinal != table.slots[0].ordinal) {
            return { std::nullopt, DecodeError::None };
        }
        header_dwords = full_header;
    }

    const size_t header_count = *header_dwords;
    size_t record_words = 0;
    size_t word_count = 0;
    if (!CheckedMul(table.slots.size(), kFieldsPerRecord, record_words) ||
        !CheckedAdd(header_count, record_words, word_count)) {
        return { std::nullopt, DecodeError::None };
    }
    const size_t block_count = (word_count + decoder::kLaneCount - 1) / decoder::kLaneCount;
    size_t byte_count = 0;
    if (!CheckedMul(block_count, decoder::kBlockSize, byte_count) ||
        byte_count > output.size() - recipe_offset) {
        return { std::nullopt, DecodeError::None };
    }

    std::vector<Record> records;
    try {
        records.resize(table.slots.size());
    } catch (const std::bad_alloc&) {
        return { std::nullopt, DecodeError::OutOfMemory };
    }

    size_t module_runs = 0;
    uint64_t prior_module = 0;
    uint64_t prior_metadata = 0;
    for (size_t index = 0; index < records.size(); ++index) {
        Record& record = records[index];
        record = RecordAt(output, recipe_offset, header_count + index * kFieldsPerRecord);
        if (record.slot_rva != table.slots[index].rva ||
            record.ordinal != table.slots[index].ordinal) {
            return { std::nullopt, DecodeError::None };
        }

        if (index == 0 || record.module_hash != prior_module || record.metadata != prior_metadata) {
            if (check_metadata_chain && index != 0) {
                const uint32_t expected_low =
                    static_cast<uint32_t>(prior_metadata) +
                    2U * static_cast<uint32_t>(prior_metadata >> 32);
                if (expected_low != static_cast<uint32_t>(record.metadata)) {
                    return { std::nullopt, DecodeError::None };
                }
            }
            ++module_runs;
            prior_module = record.module_hash;
            prior_metadata = record.metadata;
        }
    }

    if (module_runs != table.groups) {
        return { std::nullopt, DecodeError::None };
    }

    return {
        Decoded{ .records = std::move(records), .module_runs = module_runs },
        DecodeError::None,
    };
}

MaybeDecodeResult DecodeEmbeddedTable(
    uintptr_t base,
    uint32_t image_size,
    std::span<const pe::SectionHeader> sections,
    std::span<const uint8_t> output,
    size_t recipe_offset) noexcept {
    if (recipe_offset + decoder::kBlockSize > output.size()) {
        return { std::nullopt, DecodeError::None };
    }
    const uint32_t count = LogicalWord(output, recipe_offset, 4);
    if (count == 0 || count > 4096) {
        return { std::nullopt, DecodeError::None };
    }
    const size_t header_words = 5 + static_cast<size_t>(count);
    const size_t required_bytes =
        ((header_words + static_cast<size_t>(count) * kFieldsPerRecord + decoder::kLaneCount - 1) /
         decoder::kLaneCount) *
        decoder::kBlockSize;
    if (required_bytes > output.size() - recipe_offset) {
        return { std::nullopt, DecodeError::None };
    }

    const uint32_t first_rva = LogicalWord(output, recipe_offset, 5);
    uint32_t section_rva = 0;
    uint32_t section_size = 0;
    for (const auto& section : sections) {
        const uint32_t rva = section.virtual_address;
        if (rva >= image_size) {
            continue;
        }
        const uint32_t size = std::min(
            std::max(section.virtual_size, section.size_of_raw_data),
            image_size - rva);
        if (first_rva >= rva && first_rva < static_cast<uint64_t>(rva) + size) {
            section_rva = rva;
            section_size = size;
            break;
        }
    }
    if (section_size == 0) {
        return { std::nullopt, DecodeError::None };
    }

    std::vector<Slot> slots;
    try {
        slots.resize(count);
    } catch (const std::bad_alloc&) {
        return { std::nullopt, DecodeError::OutOfMemory };
    }

    size_t groups = 1;
    uint32_t previous_end = first_rva;
    for (size_t index = 0; index < slots.size(); ++index) {
        const uint32_t rva = LogicalWord(output, recipe_offset, 5 + index);
        if (rva < previous_end || (rva & 7U) != 0 ||
            rva < section_rva || rva > static_cast<uint64_t>(section_rva) + section_size - 8) {
            return { std::nullopt, DecodeError::None };
        }
        if (rva - previous_end > 64 * 8) {
            return { std::nullopt, DecodeError::None };
        }
        for (uint32_t gap = previous_end; gap < rva; gap += 8) {
            if (mem::ReadU64At(base + gap) != 0) {
                return { std::nullopt, DecodeError::None };
            }
            ++groups;
        }
        const uint64_t value = mem::ReadU64At(base + rva);
        if (IsOrdinal(value)) {
            slots[index].ordinal = static_cast<uint32_t>(value & 0xFFFFULL);
        } else if (IsRecordPointer(value, section_rva, section_size)) {
            slots[index].ordinal = 0;
        } else {
            return { std::nullopt, DecodeError::None };
        }
        slots[index].rva = rva;
        previous_end = rva + 8;
    }

    return DecodeAt(output, recipe_offset, TableView{ .slots = slots, .groups = groups }, false);
}

DecodeResult Decode(
    uintptr_t base,
    uint32_t import_section_rva,
    uint32_t import_section_size,
    uint32_t table_end_rva,
    size_t expected_records) noexcept {
    if (mem::ReadU16At(base) != pe::kDosMagic) {
        return { {}, DecodeError::InvalidPe };
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature ||
        mem::ReadU16At(pe_hdr + 0x18) != pe::kPe32PlusMagic) {
        return { {}, DecodeError::InvalidPe };
    }

    const uint32_t image_size = mem::ReadU32At(pe_hdr + 0x50);
    const uint32_t entry_rva = mem::ReadU32At(pe_hdr + 0x28);
    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    if (section_count == 0 || section_count > kMaxSections) {
        return { {}, DecodeError::InvalidPe };
    }
    const auto* sections = pe::GetSections(pe_hdr);

    uint32_t entry_section_rva = 0;
    uint32_t entry_section_size = 0;
    for (uint16_t i = 0; i < section_count; ++i) {
        const auto& section = sections[i];
        const uint32_t rva = section.virtual_address;
        if (rva >= image_size) {
            continue;
        }
        const uint32_t size = std::min(section.virtual_size, image_size - rva);
        if (entry_rva >= rva && entry_rva < static_cast<uint64_t>(rva) + size) {
            if (entry_section_size != 0) {
                return { {}, DecodeError::InvalidPe };
            }
            entry_section_rva = rva;
            entry_section_size = size;
        }
    }
    if (entry_section_size < kWrapperSize + 5) {
        return { {}, DecodeError::InvalidPe };
    }

    OwnedTable table;
    const DecodeError shape_err = TableShape(
        base,
        import_section_rva,
        import_section_size,
        table_end_rva,
        expected_records,
        table);
    if (shape_err != DecodeError::None) {
        return { {}, shape_err };
    }

    const auto* section_bytes = reinterpret_cast<const uint8_t*>(base + entry_section_rva);
    const size_t section_len = entry_section_size;
    const TableView table_view{ .slots = table.slots, .groups = table.groups };

    for (size_t candidate = 1; candidate + 4 <= section_len; ++candidate) {
        if (std::memcmp(section_bytes + candidate, "WWWT", 4) != 0) {
            continue;
        }
        if (candidate + kWrapperSize + 4 > section_len) {
            continue;
        }
        const std::span<const uint8_t> wrapper(
            section_bytes + (candidate - 1),
            section_len - (candidate - 1));
        auto res = DecodeCandidate(wrapper, table_view);
        if (res.error != DecodeError::None) {
            return { {}, res.error };
        }
        if (res.decoded.has_value()) {
            return { std::move(*res.decoded), DecodeError::None };
        }
    }

    return { {}, DecodeError::RecipeNotFound };
}

DecodeResult DecodeFromEmbeddedTable(uintptr_t base) noexcept {
    if (mem::ReadU16At(base) != pe::kDosMagic) {
        return { {}, DecodeError::InvalidPe };
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature ||
        mem::ReadU16At(pe_hdr + 0x18) != pe::kPe32PlusMagic) {
        return { {}, DecodeError::InvalidPe };
    }

    const uint32_t image_size = mem::ReadU32At(pe_hdr + 0x50);
    const uint32_t entry_rva = mem::ReadU32At(pe_hdr + 0x28);
    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    if (section_count == 0 || section_count > kMaxSections) {
        return { {}, DecodeError::InvalidPe };
    }
    const auto* sections = pe::GetSections(pe_hdr);

    const uint8_t* entry_bytes = nullptr;
    size_t entry_len = 0;
    for (uint16_t i = 0; i < section_count; ++i) {
        const auto& section = sections[i];
        const uint32_t rva = section.virtual_address;
        if (rva >= image_size) {
            continue;
        }
        const uint32_t size = std::min(section.virtual_size, image_size - rva);
        if (entry_rva >= rva && entry_rva < static_cast<uint64_t>(rva) + size) {
            if (entry_bytes != nullptr) {
                return { {}, DecodeError::InvalidPe };
            }
            entry_bytes = reinterpret_cast<const uint8_t*>(base + rva);
            entry_len = size;
        }
    }
    if (!entry_bytes) {
        return { {}, DecodeError::InvalidPe };
    }

    const std::span<const pe::SectionHeader> sections_span(sections, section_count);
    for (size_t candidate = 1; candidate + 4 <= entry_len; ++candidate) {
        if (std::memcmp(entry_bytes + candidate, "WWWT", 4) != 0) {
            continue;
        }
        if (candidate + kWrapperSize + 4 > entry_len) {
            continue;
        }
        const std::span<const uint8_t> wrapper(
            entry_bytes + (candidate - 1),
            entry_len - (candidate - 1));
        auto decompressed = compression::Decode(wrapper, kOutputLimit);
        if (!decompressed) {
            if (decompressed.error == compression::DecodeError::OutOfMemory) {
                return { {}, DecodeError::OutOfMemory };
            }
            continue;
        }
        for (size_t offset = 0; offset + decoder::kBlockSize <= decompressed.data.size(); offset += decoder::kBlockSize) {
            auto res = DecodeEmbeddedTable(base, image_size, sections_span, decompressed.data, offset);
            if (res.error != DecodeError::None) {
                return { {}, res.error };
            }
            if (res.decoded.has_value()) {
                return { std::move(*res.decoded), DecodeError::None };
            }
        }
    }

    return { {}, DecodeError::RecipeNotFound };
}

} // namespace tpgate::recipe
