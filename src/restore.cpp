#include "restore.hpp"
#include "compression.hpp"
#include "config.hpp"
#include "dumps.hpp"
#include "hooks.hpp"
#include "log.hpp"
#include "pe.hpp"
#include "recipe.hpp"
#include "winapi.hpp"

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <limits>
#include <unordered_set>
#include <vector>

namespace tpgate::restore {

const char* ErrorName(Error err) noexcept {
    switch (err) {
        case Error::None: return "None";
        case Error::OutOfMemory: return "OutOfMemory";
        case Error::InvalidMainModule: return "InvalidMainModule";
        case Error::TlsProtectionFailed: return "TlsProtectionFailed";
        case Error::ProtectedCodeNotFound: return "ProtectedCodeNotFound";
        case Error::TextKeyNotFound: return "TextKeyNotFound";
        case Error::TextProtectionFailed: return "TextProtectionFailed";
        case Error::InvalidWrapper: return "InvalidWrapper";
        case Error::InvalidData: return "InvalidData";
        case Error::SectionProtectionFailed: return "SectionProtectionFailed";
        case Error::EntrySectionNotFound: return "EntrySectionNotFound";
        case Error::SectionPayloadNotFound: return "SectionPayloadNotFound";
        case Error::ImportTableNotFound: return "ImportTableNotFound";
        case Error::InvalidPe: return "InvalidPe";
        case Error::InvalidTable: return "InvalidTable";
        case Error::RecipeNotFound: return "RecipeNotFound";
        case Error::ImportModuleNotFound: return "ImportModuleNotFound";
        case Error::ImportOrdinalNotFound: return "ImportOrdinalNotFound";
        case Error::ImportNameNotFound: return "ImportNameNotFound";
        case Error::ImportAddressNotFound: return "ImportAddressNotFound";
        case Error::ImportProtectionFailed: return "ImportProtectionFailed";
        case Error::OriginalEntryNotFound: return "OriginalEntryNotFound";
        case Error::ModuleEnumerationFailed: return "ModuleEnumerationFailed";
        case Error::HookProtectionFailed: return "HookProtectionFailed";
        case Error::FragmentRestoreFailed: return "FragmentRestoreFailed";
        default: return "UnknownRestoreError";
    }
}

namespace {

struct ProtectedImports {
    uint32_t section_rva = 0;
    uint32_t section_size = 0;
    uint32_t table_end_rva = 0;
    size_t pointer_slots = 0;
    size_t ordinal_slots = 0;
};

struct TextKeyHash {
    size_t operator()(const TextKey& k) const noexcept {
        uint64_t x = k.seed ^ (k.step * 0x9E3779B97F4A7C15ULL);
        x ^= x >> 30;
        x *= 0xBF58476D1CE4E5B9ULL;
        x ^= x >> 27;
        x *= 0x94D049BB133111EBULL;
        x ^= x >> 31;
        return static_cast<size_t>(x);
    }
};

constexpr bool RangeInImage(uint32_t rva, size_t size, uint32_t image_size) noexcept {
    return rva < image_size && size <= static_cast<size_t>(image_size - rva);
}

bool CorroborateSparseTextKey(
    uintptr_t base,
    ProtectedCode code,
    TextKey key,
    uint32_t candidate_rva,
    uint32_t exception_rva,
    uint32_t exception_size) noexcept {
    std::optional<uint32_t> previous_end;
    size_t matches = 0;
    const size_t entry_count = exception_size / 12;

    for (size_t entry_index = 0; entry_index < entry_count; ++entry_index) {
        const uintptr_t entry = base + exception_rva + entry_index * 12;
        const uint32_t begin = mem::ReadU32At(entry);
        const uint32_t end = mem::ReadU32At(entry + 4);
        if (begin < code.rva || begin >= end ||
            static_cast<uint64_t>(end) > static_cast<uint64_t>(code.rva) + code.virtual_size) {
            continue;
        }

        if (previous_end.has_value()) {
            uint32_t rva = (*previous_end + 7U) & ~7U;
            while (static_cast<uint64_t>(rva) + 8 <= begin) {
                if (rva != candidate_rva && rva != candidate_rva + 8) {
                    const uint64_t index = static_cast<uint64_t>(rva - code.rva) / 8;
                    const uint64_t pad = key.seed + key.step * ((index & 511ULL) + 4096ULL * (index >> 9));
                    const uint64_t word = mem::ReadU64At(base + rva) ^ pad;
                    if (word == 0 ||
                        word == 0x9090909090909090ULL ||
                        word == 0xCCCCCCCCCCCCCCCCULL) {
                        ++matches;
                        if (matches == 2) {
                            return true;
                        }
                    }
                }
                rva += 8;
            }
        }
        previous_end = end;
    }
    return false;
}

[[maybe_unused]] bool HasPlainPadding(uintptr_t base, ProtectedCode code) noexcept {
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    const uintptr_t optional = pe_hdr + 0x18;
    const uint32_t image_size = mem::ReadU32At(optional + 0x38);
    const uint32_t exception_rva = mem::ReadU32At(optional + 0x70 + 3 * 8);
    const uint32_t exception_size = mem::ReadU32At(optional + 0x70 + 3 * 8 + 4);
    if (!RangeInImage(exception_rva, exception_size, image_size)) {
        return false;
    }

    std::optional<uint32_t> previous_end;
    size_t matches = 0;
    const size_t entry_count = exception_size / 12;
    for (size_t index = 0; index < entry_count; ++index) {
        const uintptr_t entry = base + exception_rva + index * 12;
        const uint32_t begin = mem::ReadU32At(entry);
        const uint32_t end = mem::ReadU32At(entry + 4);
        if (begin < code.rva || begin >= end ||
            static_cast<uint64_t>(end) > static_cast<uint64_t>(code.rva) + code.virtual_size) {
            continue;
        }
        if (previous_end.has_value()) {
            uint32_t rva = (*previous_end + 7U) & ~7U;
            while (static_cast<uint64_t>(rva) + 8 <= begin) {
                const uint64_t word = mem::ReadU64At(base + rva);
                if (word == 0 ||
                    word == 0x9090909090909090ULL ||
                    word == 0xCCCCCCCCCCCCCCCCULL) {
                    ++matches;
                    if (matches == 16) {
                        return true;
                    }
                }
                rva += 8;
            }
        }
        previous_end = end;
    }
    return false;
}

std::optional<uint32_t> RelativeTarget(uint32_t next_rva, int32_t displacement) noexcept {
    const int64_t result = static_cast<int64_t>(next_rva) + static_cast<int64_t>(displacement);
    if (result < 0 || result > static_cast<int64_t>(std::numeric_limits<uint32_t>::max())) {
        return std::nullopt;
    }
    return static_cast<uint32_t>(result);
}

bool IsCodeTarget(std::optional<uint32_t> target, ProtectedCode code) noexcept {
    if (!target.has_value()) {
        return false;
    }
    const uint32_t rva = *target;
    return rva >= code.rva && rva < static_cast<uint64_t>(code.rva) + code.virtual_size;
}

constexpr bool IsImportOrdinal(uint64_t value) noexcept {
    return (value & pe::kImportOrdinalFlag) != 0 &&
           (value & ~pe::kImportOrdinalFlag) <= 0xFFFFULL;
}

constexpr bool IsImportRecordPointer(uint64_t value, uint32_t section_rva, uint32_t section_size) noexcept {
    const uint64_t section_end = static_cast<uint64_t>(section_rva) + section_size;
    return value >= section_rva && value < section_end;
}

size_t ImportSectionScore(uintptr_t base, uint32_t section_rva, uint32_t section_size) noexcept {
    const size_t slot_count = std::min<size_t>(static_cast<size_t>(section_size) / 8, pe::kImportScoreSlots);
    size_t score = 0;
    for (size_t slot = 0; slot < slot_count; ++slot) {
        const uint64_t value = mem::ReadU64At(base + section_rva + slot * 8);
        if (IsImportRecordPointer(value, section_rva, section_size) || IsImportOrdinal(value)) {
            ++score;
        }
    }
    return score;
}

[[maybe_unused]] std::optional<ProtectedImports> FindProtectedImports(uintptr_t base) noexcept {
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    const uint32_t image_size = mem::ReadU32At(pe_hdr + 0x50);
    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    const auto* sections = pe::GetSections(pe_hdr);

    uint32_t best_rva = 0;
    uint32_t best_size = 0;
    size_t best_score = 0;
    for (uint16_t i = 0; i < section_count; ++i) {
        const auto& section = sections[i];
        const uint32_t rva = section.virtual_address;
        if (rva >= image_size) {
            continue;
        }
        const uint32_t declared_size = std::max(section.virtual_size, section.size_of_raw_data);
        const uint32_t size = std::min(declared_size, image_size - rva);
        if (size < 32 * 8) {
            continue;
        }
        const size_t score = ImportSectionScore(base, rva, size);
        if (score > best_score) {
            best_rva = rva;
            best_size = size;
            best_score = score;
        }
    }
    if (best_score < 32) {
        return std::nullopt;
    }

    size_t pointer_slots = 0;
    size_t ordinal_slots = 0;
    size_t invalid_run = 0;
    size_t table_slots = 0;
    const size_t slot_count = static_cast<size_t>(best_size) / 8;
    for (size_t slot = 0; slot < slot_count; ++slot) {
        const uint64_t value = mem::ReadU64At(base + best_rva + slot * 8);
        const bool is_pointer = IsImportRecordPointer(value, best_rva, best_size);
        const bool is_ordinal = IsImportOrdinal(value);
        if (is_pointer) {
            ++pointer_slots;
        } else if (is_ordinal) {
            ++ordinal_slots;
        }

        if (is_pointer || is_ordinal) {
            invalid_run = 0;
            table_slots = slot + 1;
        } else {
            ++invalid_run;
            if (pointer_slots >= 32 && invalid_run >= pe::kImportInvalidRunLimit) {
                break;
            }
        }
    }
    if (pointer_slots < 32) {
        return std::nullopt;
    }

    return ProtectedImports{
        .section_rva = best_rva,
        .section_size = best_size,
        .table_end_rva = best_rva + static_cast<uint32_t>(table_slots * 8),
        .pointer_slots = pointer_slots,
        .ordinal_slots = ordinal_slots,
    };
}

#if defined(_WIN32)
Error FromCompressionError(compression::DecodeError err) noexcept {
    switch (err) {
        case compression::DecodeError::InvalidWrapper: return Error::InvalidWrapper;
        case compression::DecodeError::InvalidData: return Error::InvalidData;
        case compression::DecodeError::OutOfMemory: return Error::OutOfMemory;
        default: return Error::None;
    }
}

Error FromRecipeError(recipe::DecodeError err) noexcept {
    switch (err) {
        case recipe::DecodeError::InvalidPe: return Error::InvalidPe;
        case recipe::DecodeError::InvalidTable: return Error::InvalidTable;
        case recipe::DecodeError::RecipeNotFound: return Error::RecipeNotFound;
        case recipe::DecodeError::OutOfMemory: return Error::OutOfMemory;
        default: return Error::None;
    }
}

Error FromHookError(hooks::PatchError err) noexcept {
    switch (err) {
        case hooks::PatchError::OutOfMemory: return Error::OutOfMemory;
        case hooks::PatchError::ModuleEnumerationFailed: return Error::ModuleEnumerationFailed;
        case hooks::PatchError::HookProtectionFailed: return Error::HookProtectionFailed;
        case hooks::PatchError::FragmentRestoreFailed: return Error::FragmentRestoreFailed;
        default: return Error::None;
    }
}

Error DecryptText(
    uintptr_t base,
    ProtectedCode code,
    uintptr_t preserved_address,
    size_t preserved_size,
    Mode mode,
    bool dump_contents) noexcept {
    const uintptr_t text = base + code.rva;
    auto* bytes = reinterpret_cast<uint8_t*>(text);

    if (mode == Mode::Tp6 && HasPlainPadding(base, code)) {
        TPGATE_LOG_DEBUG("code RVA 0x%x already plain", code.rva);
        if (dump_contents) {
            dumps::WriteFile("decrypted_text.bin", std::span<const uint8_t>(bytes, code.virtual_size));
        }
        return Error::None;
    }

    const auto key_res = FindTextKey(base, code);
    if (key_res.error != Error::None) {
        return key_res.error;
    }
    if (!key_res.key.has_value()) {
        return Error::TextKeyNotFound;
    }
    const TextKey key = *key_res.key;

    TPGATE_LOG_DEBUG("decrypting code RVA 0x%x, size 0x%x", code.rva, code.virtual_size);
    const uint64_t e_step = key.step * 4096ULL;

    DWORD old_protect = 0;
    if (!::VirtualProtect(reinterpret_cast<void*>(text), code.virtual_size, PAGE_EXECUTE_READWRITE, &old_protect)) {
        TPGATE_LOG_ERR("text protection failed: Win32 %lu", ::GetLastError());
        return Error::TextProtectionFailed;
    }

    const size_t full_qwords = static_cast<size_t>(code.virtual_size) / 8;
    size_t qword_index = 0;
    uint64_t block_pad = key.seed;
    while (qword_index < full_qwords) {
        const size_t block_end = std::min<size_t>(qword_index + 512, full_qwords);
        uint64_t pad = block_pad;
        while (qword_index < block_end) {
            const size_t offset = qword_index * 8;
            const uintptr_t word_address = text + offset;
            if (word_address + 8 <= preserved_address ||
                word_address >= preserved_address + preserved_size) {
                const uint64_t val = mem::ReadLe64(bytes + offset) ^ pad;
                mem::WriteLe64(bytes + offset, val);
            } else {
                for (size_t byte_index = 0; byte_index < 8; ++byte_index) {
                    const uintptr_t address = word_address + byte_index;
                    if (address < preserved_address || address >= preserved_address + preserved_size) {
                        bytes[offset + byte_index] ^= static_cast<uint8_t>(pad >> (byte_index * 8));
                    }
                }
            }
            pad += key.step;
            ++qword_index;
        }
        block_pad += e_step;
    }

    const size_t remainder = static_cast<size_t>(code.virtual_size) & 7ULL;
    if (remainder != 0) {
        const uint64_t b = full_qwords;
        const uint64_t pad = key.seed + (e_step * (b >> 9)) + (key.step * (b & 511ULL));
        for (size_t i = 0; i < remainder; ++i) {
            const size_t offset = full_qwords * 8 + i;
            const uintptr_t address = text + offset;
            if (address < preserved_address || address >= preserved_address + preserved_size) {
                bytes[offset] ^= static_cast<uint8_t>(pad >> (i * 8));
            }
        }
    }

    ::FlushInstructionCache(::GetCurrentProcess(), reinterpret_cast<const void*>(text), code.virtual_size);

    DWORD ignored = 0;
    if (!::VirtualProtect(reinterpret_cast<void*>(text), code.virtual_size, old_protect, &ignored)) {
        TPGATE_LOG_WARN("text protection restore failed: Win32 %lu", ::GetLastError());
    }
    if (dump_contents) {
        dumps::WriteFile("decrypted_text.bin", std::span<const uint8_t>(bytes, code.virtual_size));
    }
    return Error::None;
}

void DumpSection(uint32_t rva, std::span<const uint8_t> output) noexcept {
    char name_buffer[32];
    std::snprintf(name_buffer, sizeof(name_buffer), "section-0x%x.bin", rva);
    dumps::WriteFile(name_buffer, output);
}

Error DecompressSection(
    uintptr_t base,
    uint32_t rva,
    uint32_t raw_size,
    uint32_t virtual_size,
    uint32_t file_alignment,
    bool dump_contents) noexcept {
    const std::span<const uint8_t> source(reinterpret_cast<const uint8_t*>(base + rva), raw_size);
    const size_t limit = mem::AlignForward(virtual_size, file_alignment);
    auto decoded = compression::Decode(source, limit);
    if (!decoded) {
        const Error err = FromCompressionError(decoded.error);
        TPGATE_LOG_ERR("section 0x%x decode failed: %s", rva, ErrorName(err));
        return err;
    }

    const uintptr_t destination = base + rva;
    const size_t restored_size = std::max<size_t>(decoded.data.size(), virtual_size);
    DWORD old_protect = 0;
    if (!::VirtualProtect(reinterpret_cast<void*>(destination), restored_size, PAGE_EXECUTE_READWRITE, &old_protect)) {
        TPGATE_LOG_ERR("section 0x%x protection failed: Win32 %lu", rva, ::GetLastError());
        return Error::SectionProtectionFailed;
    }

    auto* bytes = reinterpret_cast<uint8_t*>(destination);
    std::memcpy(bytes, decoded.data.data(), decoded.data.size());
    if (restored_size > decoded.data.size()) {
        std::memset(bytes + decoded.data.size(), 0, restored_size - decoded.data.size());
    }

    DWORD ignored = 0;
    if (!::VirtualProtect(reinterpret_cast<void*>(destination), restored_size, old_protect, &ignored)) {
        TPGATE_LOG_WARN("section 0x%x protection restore failed: Win32 %lu", rva, ::GetLastError());
    }

    if (dump_contents) {
        DumpSection(rva, decoded.data);
    }
    return Error::None;
}

Error RestoreSections(uintptr_t base, Mode mode, bool dump_contents) noexcept {
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    const auto* sections = pe::GetSections(pe_hdr);
    const uint32_t file_alignment = mem::ReadU32At(pe_hdr + 0x3C);

    for (uint16_t i = 0; i < section_count; ++i) {
        const auto& section = sections[i];
        const uint32_t virtual_size = section.virtual_size;
        const uint32_t rva = section.virtual_address;
        const uint32_t raw_size = section.size_of_raw_data;
        if (raw_size < compression::kHeaderSize || mem::ReadU32At(base + rva) != 0x575757F8U) {
            continue;
        }
        const auto name_sv = mem::SliceToZero(section.name, 8);
        TPGATE_LOG_DEBUG("decompressing %.*s section RVA 0x%x", static_cast<int>(name_sv.size()), name_sv.data(), rva);
        const Error err = DecompressSection(base, rva, raw_size, virtual_size, file_alignment, dump_contents);
        if (err != Error::None) {
            return err;
        }
    }

    if (mode == Mode::Std) {
        return Error::None;
    }

    const uint32_t entry_rva = mem::ReadU32At(pe_hdr + 0x28);
    const uint8_t* entry_bytes = nullptr;
    size_t entry_len = 0;
    for (uint16_t i = 0; i < section_count; ++i) {
        const auto& section = sections[i];
        if (entry_rva >= section.virtual_address &&
            entry_rva < static_cast<uint64_t>(section.virtual_address) + section.virtual_size) {
            entry_bytes = reinterpret_cast<const uint8_t*>(base + section.virtual_address);
            entry_len = section.virtual_size;
            break;
        }
    }
    if (!entry_bytes) {
        return Error::EntrySectionNotFound;
    }

    for (uint16_t i = 0; i < section_count; ++i) {
        const auto& section = sections[i];
        if (section.size_of_raw_data != 0 || section.virtual_size == 0 ||
            std::memcmp(section.name, ".tp6", 4) != 0) {
            continue;
        }
        const auto name_sv = mem::SliceToZero(section.name, 8);
        TPGATE_LOG_DEBUG(
            "restoring embedded %.*s section RVA 0x%x",
            static_cast<int>(name_sv.size()),
            name_sv.data(),
            section.virtual_address);

        const size_t padded_size = mem::AlignForward(section.virtual_size, file_alignment);
        bool restored = false;
        for (size_t candidate = 0; candidate + sizeof(compression::kMagic) <= entry_len; ++candidate) {
            if (std::memcmp(entry_bytes + candidate, compression::kMagic, sizeof(compression::kMagic)) != 0) {
                continue;
            }
            auto decoded = compression::Decode(
                std::span<const uint8_t>(entry_bytes + candidate, entry_len - candidate),
                padded_size);
            if (!decoded) {
                if (decoded.error == compression::DecodeError::OutOfMemory) {
                    return Error::OutOfMemory;
                }
                continue;
            }
            if (decoded.data.size() != padded_size) {
                continue;
            }

            DWORD old_protect = 0;
            auto* destination = reinterpret_cast<uint8_t*>(base + section.virtual_address);
            if (!::VirtualProtect(destination, decoded.data.size(), PAGE_READWRITE, &old_protect)) {
                TPGATE_LOG_ERR("TP6 section 0x%x protection failed: Win32 %lu", section.virtual_address, ::GetLastError());
                return Error::SectionProtectionFailed;
            }
            std::memcpy(destination, decoded.data.data(), decoded.data.size());
            DWORD ignored = 0;
            if (!::VirtualProtect(destination, decoded.data.size(), old_protect, &ignored)) {
                TPGATE_LOG_WARN("TP6 section 0x%x protection restore failed: Win32 %lu", section.virtual_address, ::GetLastError());
            }
            if (dump_contents) {
                DumpSection(section.virtual_address, decoded.data);
            }
            restored = true;
            break;
        }

        if (!restored) {
            TPGATE_LOG_ERR("TP6 section 0x%x payload not found", section.virtual_address);
            return Error::SectionPayloadNotFound;
        }
    }

    return Error::None;
}

HMODULE FindModuleInDirectory(
    std::span<const wchar_t> directory,
    uint64_t wanted_hash,
    size_t expected_name_length) noexcept {
    wchar_t pattern[4096];
    if (directory.size() + 3 > 4096) {
        return nullptr;
    }
    std::memcpy(pattern, directory.data(), directory.size() * sizeof(wchar_t));
    pattern[directory.size()] = L'\\';
    pattern[directory.size() + 1] = L'*';
    pattern[directory.size() + 2] = L'\0';

    WIN32_FIND_DATAW data{};
    HANDLE search = ::FindFirstFileW(pattern, &data);
    if (search == nullptr || search == INVALID_HANDLE_VALUE) {
        return nullptr;
    }
    struct FindGuard {
        HANDLE h;
        ~FindGuard() { ::FindClose(h); }
    } guard{ search };

    while (true) {
        if ((data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
            size_t length = 0;
            while (length < MAX_PATH && data.cFileName[length] != L'\0') {
                ++length;
            }
            const std::span<const uint16_t> filename_u16(
                reinterpret_cast<const uint16_t*>(data.cFileName),
                length);
            if (expected_name_length == 0 || length == expected_name_length) {
                const auto h = CombinedHashWideLower(filename_u16);
                if (h.has_value() && *h == wanted_hash) {
                    wchar_t full_path[4096];
                    if (directory.size() + 1 + length + 1 > 4096) {
                        return nullptr;
                    }
                    std::memcpy(full_path, directory.data(), directory.size() * sizeof(wchar_t));
                    full_path[directory.size()] = L'\\';
                    std::memcpy(full_path + directory.size() + 1, data.cFileName, length * sizeof(wchar_t));
                    full_path[directory.size() + 1 + length] = L'\0';
                    return ::LoadLibraryW(full_path);
                }
            }
        }
        if (!::FindNextFileW(search, &data)) {
            break;
        }
    }
    return nullptr;
}

constexpr bool NamespaceRange(uint32_t offset, size_t length, uint32_t namespace_size) noexcept {
    return offset <= namespace_size && length <= static_cast<size_t>(namespace_size - offset);
}

HMODULE LoadApiSetHost(
    uintptr_t ns,
    uint32_t namespace_size,
    uint32_t value_offset,
    uint32_t value_count) noexcept {
    if (value_count == 0 || value_count > 256 ||
        !NamespaceRange(value_offset, static_cast<size_t>(value_count) * 20, namespace_size)) {
        return nullptr;
    }
    std::optional<uintptr_t> selected;
    for (uint32_t index = 0; index < value_count; ++index) {
        const uintptr_t value = ns + value_offset + index * 20;
        const uint32_t alias_length = mem::ReadU32At(value + 8);
        if (!selected.has_value() || alias_length == 0) {
            selected = value;
        }
        if (alias_length == 0) {
            break;
        }
    }
    if (!selected.has_value()) {
        return nullptr;
    }
    const uintptr_t value = *selected;
    const uint32_t host_offset = mem::ReadU32At(value + 12);
    const uint32_t host_bytes = mem::ReadU32At(value + 16);
    if (host_bytes == 0 || (host_bytes & 1U) != 0 ||
        !NamespaceRange(host_offset, host_bytes, namespace_size)) {
        return nullptr;
    }
    const size_t host_length = static_cast<size_t>(host_bytes) / 2;
    if (host_length + 1 > 260) {
        return nullptr;
    }
    wchar_t host[260];
    std::memcpy(host, reinterpret_cast<const void*>(ns + host_offset), host_length * sizeof(wchar_t));
    host[host_length] = L'\0';
    return ::LoadLibraryW(host);
}

struct ApiSetLookup {
    bool matched = false;
    HMODULE module = nullptr;
};

ApiSetLookup FindApiSetPass(
    uintptr_t ns,
    uint32_t namespace_size,
    uint32_t count,
    uint32_t entries_offset,
    uint64_t wanted_hash,
    size_t expected_name_length,
    bool siblings) noexcept {
    uint16_t candidate[128];
    for (uint32_t index = 0; index < count; ++index) {
        const uintptr_t entry = ns + entries_offset + index * 24;
        const uint32_t name_offset = mem::ReadU32At(entry + 4);
        const uint32_t name_bytes = mem::ReadU32At(entry + 8);
        const uint32_t value_offset = mem::ReadU32At(entry + 16);
        const uint32_t value_count = mem::ReadU32At(entry + 20);
        if (name_bytes == 0 || (name_bytes & 1U) != 0 ||
            !NamespaceRange(name_offset, name_bytes, namespace_size)) {
            continue;
        }
        const size_t name_length = static_cast<size_t>(name_bytes) / 2;
        const size_t dll_length = name_length + 4;
        if (dll_length > 128 ||
            (expected_name_length != 0 && dll_length != expected_name_length)) {
            continue;
        }
        std::memcpy(candidate, reinterpret_cast<const void*>(ns + name_offset), name_length * sizeof(uint16_t));
        candidate[name_length + 0] = '.';
        candidate[name_length + 1] = 'd';
        candidate[name_length + 2] = 'l';
        candidate[name_length + 3] = 'l';

        const std::span<const uint16_t> dll_span(candidate, dll_length);
        if (!siblings) {
            const auto h = CombinedHashWideLower(dll_span);
            if (h.has_value() && *h == wanted_hash) {
                return ApiSetLookup{
                    .matched = true,
                    .module = LoadApiSetHost(ns, namespace_size, value_offset, value_count),
                };
            }
            continue;
        }

        for (size_t char_idx = 0; char_idx < name_length; ++char_idx) {
            const uint16_t original = candidate[char_idx];
            if (original < '0' || original > '9') {
                continue;
            }
            for (uint16_t digit = '0'; digit <= '9'; ++digit) {
                if (digit == original) {
                    continue;
                }
                candidate[char_idx] = digit;
                const auto h = CombinedHashWideLower(dll_span);
                if (h.has_value() && *h == wanted_hash) {
                    return ApiSetLookup{
                        .matched = true,
                        .module = LoadApiSetHost(ns, namespace_size, value_offset, value_count),
                    };
                }
            }
            candidate[char_idx] = original;
        }
    }
    return {};
}

HMODULE FindApiSetModule(uint64_t wanted_hash, size_t expected_name_length) noexcept {
    HMODULE schema = ::LoadLibraryExW(L"apisetschema.dll", nullptr, DONT_RESOLVE_DLL_REFERENCES);
    if (!schema) {
        return nullptr;
    }
    struct SchemaGuard {
        HMODULE m;
        ~SchemaGuard() { ::FreeLibrary(m); }
    } guard{ schema };

    const uintptr_t base = reinterpret_cast<uintptr_t>(schema);
    if (mem::ReadU16At(base) != pe::kDosMagic) {
        return nullptr;
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature) {
        return nullptr;
    }
    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    const auto* sections = pe::GetSections(pe_hdr);

    uintptr_t ns = 0;
    uint32_t section_size = 0;
    for (uint16_t i = 0; i < section_count; ++i) {
        if (std::memcmp(sections[i].name, ".apiset", 7) == 0) {
            ns = base + sections[i].virtual_address;
            section_size = sections[i].virtual_size;
            break;
        }
    }
    if (ns == 0 || section_size < 28 || mem::ReadU32At(ns) < 6) {
        return nullptr;
    }
    const uint32_t namespace_size = mem::ReadU32At(ns + 4);
    const uint32_t count = mem::ReadU32At(ns + 12);
    const uint32_t entries_offset = mem::ReadU32At(ns + 16);
    if (namespace_size > section_size || count == 0 || count > 4096 ||
        !NamespaceRange(entries_offset, static_cast<size_t>(count) * 24, namespace_size)) {
        return nullptr;
    }

    const ApiSetLookup exact = FindApiSetPass(
        ns, namespace_size, count, entries_offset, wanted_hash, expected_name_length, false);
    if (exact.matched) {
        return exact.module;
    }
    return FindApiSetPass(
               ns, namespace_size, count, entries_offset, wanted_hash, expected_name_length, true)
        .module;
}

HMODULE FindModule(uint64_t wanted_hash, size_t expected_name_length) noexcept {
    if (HMODULE api_mod = FindApiSetModule(wanted_hash, expected_name_length)) {
        return api_mod;
    }

    wchar_t game_path[4096];
    const DWORD game_length = ::GetModuleFileNameW(nullptr, game_path, 4096);
    if (game_length != 0 && game_length < 4096) {
        size_t slash = game_length;
        while (slash > 0) {
            --slash;
            if (game_path[slash] == L'\\' || game_path[slash] == L'/') {
                if (HMODULE mod = FindModuleInDirectory(
                        std::span<const wchar_t>(game_path, slash),
                        wanted_hash,
                        expected_name_length)) {
                    return mod;
                }
                break;
            }
        }
    }

    wchar_t system_path[4096];
    const UINT system_length = ::GetSystemDirectoryW(system_path, 4096);
    if (system_length != 0 && system_length < 4096) {
        if (HMODULE mod = FindModuleInDirectory(
                std::span<const wchar_t>(system_path, system_length),
                wanted_hash,
                expected_name_length)) {
            return mod;
        }
    }

    return nullptr;
}

void* WINAPI IosbAssignIdentity(void* self, void* other) noexcept {
    // MSVC's std::_Iosb<int> has no instance state to move.
    (void)other;
    return self;
}

struct NamedImport {
    const char* name = nullptr;
    const void* ptr = nullptr;
};

std::optional<NamedImport> ResolveNamed(HMODULE module, uint64_t wanted_hash) noexcept {
    if (wanted_hash == CombinedHashAscii("LoadLibraryA")) {
        return NamedImport{ "LoadLibraryA", reinterpret_cast<const void*>(&hooks::HookLoadLibraryA) };
    }
    if (wanted_hash == CombinedHashAscii("LoadLibraryW")) {
        return NamedImport{ "LoadLibraryW", reinterpret_cast<const void*>(&hooks::HookLoadLibraryW) };
    }
    if (wanted_hash == CombinedHashAscii("LoadLibraryExA")) {
        return NamedImport{ "LoadLibraryExA", reinterpret_cast<const void*>(&hooks::HookLoadLibraryExA) };
    }
    if (wanted_hash == CombinedHashAscii("LoadLibraryExW")) {
        return NamedImport{ "LoadLibraryExW", reinterpret_cast<const void*>(&hooks::HookLoadLibraryExW) };
    }
    if (wanted_hash == CombinedHashAscii("GetProcAddress")) {
        return NamedImport{ "GetProcAddress", reinterpret_cast<const void*>(&hooks::HookGetProcAddress) };
    }
    if (wanted_hash == CombinedHashAscii("FreeLibrary")) {
        return NamedImport{ "FreeLibrary", reinterpret_cast<const void*>(&hooks::HookFreeLibrary) };
    }
    if (wanted_hash == CombinedHashAscii("??4?$_Iosb@H@std@@QEAAAEAV01@$$QEAV01@@Z")) {
        return NamedImport{
            "??4?$_Iosb@H@std@@QEAAAEAV01@$$QEAV01@@Z",
            reinterpret_cast<const void*>(&IosbAssignIdentity),
        };
    }
    if (wanted_hash == CombinedHashAscii("NtdllDefWindowProc_A")) {
        HMODULE user32 = ::LoadLibraryW(L"user32.dll");
        if (!user32) return std::nullopt;
        return NamedImport{
            "NtdllDefWindowProc_A",
            reinterpret_cast<const void*>(::GetProcAddress(user32, "DefWindowProcA")),
        };
    }
    if (wanted_hash == CombinedHashAscii("NtdllDefWindowProc_W")) {
        HMODULE user32 = ::LoadLibraryW(L"user32.dll");
        if (!user32) return std::nullopt;
        return NamedImport{
            "NtdllDefWindowProc_W",
            reinterpret_cast<const void*>(::GetProcAddress(user32, "DefWindowProcW")),
        };
    }
    if (wanted_hash == CombinedHashAscii("RtlGetCurrentProcessorNumber")) {
        HMODULE ntdll = ::LoadLibraryW(L"ntdll.dll");
        if (!ntdll) return std::nullopt;
        return NamedImport{
            "RtlGetCurrentProcessorNumber",
            reinterpret_cast<const void*>(::GetProcAddress(ntdll, "NtGetCurrentProcessorNumber")),
        };
    }

    const uintptr_t module_base = reinterpret_cast<uintptr_t>(module);
    if (module_base == 0 || mem::ReadU16At(module_base) != pe::kDosMagic) {
        return std::nullopt;
    }
    const uintptr_t pe_hdr = module_base + mem::ReadU32At(module_base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature) {
        return std::nullopt;
    }
    const uintptr_t optional = pe_hdr + 0x18;
    const uint16_t magic = mem::ReadU16At(optional);
    size_t export_dir_offset = 0;
    if (magic == pe::kPe32PlusMagic) {
        export_dir_offset = 0x70;
    } else if (magic == pe::kPe32Magic) {
        export_dir_offset = 0x60;
    } else {
        return std::nullopt;
    }

    const uint32_t image_size = mem::ReadU32At(optional + 0x38);
    const uint32_t export_rva = mem::ReadU32At(optional + export_dir_offset);
    const uint32_t export_size = mem::ReadU32At(optional + export_dir_offset + 4);
    if (!RangeInImage(export_rva, std::max<size_t>(export_size, 40), image_size)) {
        return std::nullopt;
    }

    const uintptr_t exports = module_base + export_rva;
    const uint32_t name_count = mem::ReadU32At(exports + 24);
    const uint32_t names_rva = mem::ReadU32At(exports + 32);
    if (name_count > (1U << 20) ||
        !RangeInImage(names_rva, static_cast<size_t>(name_count) * 4, image_size)) {
        return std::nullopt;
    }

    for (uint32_t index = 0; index < name_count; ++index) {
        const uint32_t name_rva = mem::ReadU32At(module_base + names_rva + index * 4);
        if (!RangeInImage(name_rva, 1, image_size)) {
            continue;
        }
        const size_t maximum = std::min<size_t>(image_size - name_rva, 4096);
        const auto* bytes = reinterpret_cast<const char*>(module_base + name_rva);
        const void* nul = std::memchr(bytes, '\0', maximum);
        if (!nul) {
            continue;
        }
        const size_t length = static_cast<const char*>(nul) - bytes;
        if (CombinedHashAscii(std::string_view(bytes, length)) != wanted_hash) {
            continue;
        }
        return NamedImport{
            bytes,
            reinterpret_cast<const void*>(::GetProcAddress(module, bytes)),
        };
    }

    return std::nullopt;
}

Error WriteImport(uintptr_t base, uint32_t target_rva, uintptr_t address) noexcept {
    const uintptr_t target = base + target_rva;
    DWORD old_protect = 0;
    if (!::VirtualProtect(reinterpret_cast<void*>(target), sizeof(uintptr_t), PAGE_READWRITE, &old_protect)) {
        TPGATE_LOG_ERR("import slot 0x%x protection failed: Win32 %lu", target_rva, ::GetLastError());
        return Error::ImportProtectionFailed;
    }
    mem::WritePtrAt(target, address);
    DWORD ignored = 0;
    if (!::VirtualProtect(reinterpret_cast<void*>(target), sizeof(uintptr_t), old_protect, &ignored)) {
        TPGATE_LOG_WARN("import slot 0x%x protection restore failed: Win32 %lu", target_rva, ::GetLastError());
    }
    return Error::None;
}

struct ModuleCache {
    uint64_t hash = 0;
    HMODULE module = nullptr;
};

Error RestoreImports(uintptr_t base, Mode mode, bool dump) noexcept {
    recipe::DecodeResult recipe_res;
    if (mode == Mode::Std) {
        const auto layout = FindProtectedImports(base);
        if (!layout.has_value()) {
            return Error::ImportTableNotFound;
        }
        TPGATE_LOG_DEBUG(
            "import table RVA 0x%x, %zu slots",
            layout->section_rva,
            layout->pointer_slots + layout->ordinal_slots);
        recipe_res = recipe::Decode(
            base,
            layout->section_rva,
            layout->section_size,
            layout->table_end_rva,
            layout->pointer_slots + layout->ordinal_slots);
    } else {
        TPGATE_LOG_DEBUG("decoding embedded import table");
        recipe_res = recipe::DecodeFromEmbeddedTable(base);
    }

    if (!recipe_res) {
        TPGATE_LOG_ERR("import recipe decode failed: %s", recipe::ErrorName(recipe_res.error));
        return FromRecipeError(recipe_res.error);
    }

    auto& decoded = recipe_res.decoded;
    TPGATE_LOG_DEBUG(
        "restoring %zu imports across %zu modules",
        decoded.records.size(),
        decoded.module_runs);

    std::vector<dumps::ImportRecord> dump_records;
    bool dump_active = false;
    if (dump) {
        try {
            dump_records.resize(decoded.records.size());
            for (size_t i = 0; i < decoded.records.size(); ++i) {
                dump_records[i] = dumps::ImportRecord{
                    .module_hash = decoded.records[i].module_hash,
                    .slot_rva = decoded.records[i].slot_rva,
                    .ordinal = decoded.records[i].ordinal,
                    .name_hash = decoded.records[i].name_hash,
                };
            }
            dump_active = true;
        } catch (...) {
            TPGATE_LOG_WARN("imports dump allocation failed");
        }
    }

    struct DumpOnExit {
        bool active;
        std::vector<dumps::ImportRecord>& records;
        ~DumpOnExit() {
            if (active) {
                dumps::WriteImports(records);
            }
        }
    } dump_guard{ dump_active, dump_records };

    std::vector<ModuleCache> cache;
    try {
        cache.reserve(decoded.module_runs);
    } catch (...) {
        return Error::OutOfMemory;
    }

    for (size_t index = 0; index < decoded.records.size(); ++index) {
        const auto& record = decoded.records[index];
        HMODULE module = nullptr;
        for (const auto& cached : cache) {
            if (cached.hash == record.module_hash) {
                module = cached.module;
                break;
            }
        }
        if (!module) {
            const uint32_t encoded_length = static_cast<uint32_t>(record.metadata >> 32);
            const size_t expected_length = (encoded_length >= 2) ? (encoded_length - 2) : 0;
            module = FindModule(record.module_hash, expected_length);
            if (!module) {
                TPGATE_LOG_ERR(
                    "import module hash 0x%llx not found for slot 0x%x",
                    static_cast<unsigned long long>(record.module_hash),
                    record.slot_rva);
                return Error::ImportModuleNotFound;
            }
            cache.push_back(ModuleCache{ .hash = record.module_hash, .module = module });
        }

        const void* address = nullptr;
        if (record.ordinal != 0) {
            address = reinterpret_cast<const void*>(
                ::GetProcAddress(module, MAKEINTRESOURCEA(record.ordinal)));
            if (!address) {
                TPGATE_LOG_ERR(
                    "import ordinal %u missing in module 0x%llx at slot 0x%x",
                    record.ordinal,
                    static_cast<unsigned long long>(record.module_hash),
                    record.slot_rva);
                return Error::ImportOrdinalNotFound;
            }
        } else {
            const auto named = ResolveNamed(module, record.name_hash);
            if (!named.has_value()) {
                TPGATE_LOG_ERR(
                    "import name hash 0x%llx missing in module 0x%llx at slot 0x%x",
                    static_cast<unsigned long long>(record.name_hash),
                    static_cast<unsigned long long>(record.module_hash),
                    record.slot_rva);
                return Error::ImportNameNotFound;
            }
            if (dump_active) {
                dump_records[index].name = named->name;
            }
            if (!named->ptr) {
                TPGATE_LOG_ERR("import %s has no address at slot 0x%x", named->name, record.slot_rva);
                return Error::ImportAddressNotFound;
            }
            address = named->ptr;
        }

        const uintptr_t addr_int = reinterpret_cast<uintptr_t>(address);
        const Error write_err = WriteImport(base, record.slot_rva, addr_int);
        if (write_err != Error::None) {
            return write_err;
        }
        if (dump_active) {
            dump_records[index].address = addr_int;
        }
    }

    return Error::None;
}

void LogSections(uintptr_t base) noexcept {
    if (!config::kDebug) {
        return;
    }
    if (mem::ReadU16At(base) != pe::kDosMagic) {
        return;
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature) {
        return;
    }
    const uint16_t count = mem::ReadU16At(pe_hdr + 6);
    const auto* sections = pe::GetSections(pe_hdr);
    TPGATE_LOG_DEBUG("executable sections: %u", static_cast<unsigned int>(count));
    for (uint16_t i = 0; i < count; ++i) {
        const auto& section = sections[i];
        const auto name_sv = mem::SliceToZero(section.name, 8);
        TPGATE_LOG_DEBUG(
            "exe section %u %.*s: RVA 0x%x, virtual 0x%x, raw 0x%x, flags 0x%x",
            static_cast<unsigned int>(i),
            static_cast<int>(name_sv.size()),
            name_sv.data(),
            section.virtual_address,
            section.virtual_size,
            section.size_of_raw_data,
            section.characteristics);
    }
}
#endif // defined(_WIN32)

} // namespace

std::optional<ProtectedCode> FindProtectedCode(uintptr_t base) noexcept {
    if (mem::ReadU16At(base) != pe::kDosMagic) {
        return std::nullopt;
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature) {
        return std::nullopt;
    }
    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    const auto* sections = pe::GetSections(pe_hdr);
    const uintptr_t optional = pe_hdr + 0x18;
    const uint32_t image_size = mem::ReadU32At(optional + 0x38);
    const uint32_t exception_rva = mem::ReadU32At(optional + 0x70 + 3 * 8);
    const uint32_t exception_size = mem::ReadU32At(optional + 0x70 + 3 * 8 + 4);
    if (!RangeInImage(exception_rva, exception_size, image_size)) {
        return std::nullopt;
    }

    std::optional<ProtectedCode> result;
    size_t most_functions = 0;
    const size_t entry_count = exception_size / 12;
    for (uint16_t s = 0; s < section_count; ++s) {
        const auto& section = sections[s];
        const bool is_executable_code =
            (section.characteristics & pe::kScnCntCode) != 0 &&
            (section.characteristics & pe::kScnMemExecute) != 0;
        if (!is_executable_code) {
            continue;
        }
        size_t functions = 0;
        for (size_t index = 0; index < entry_count; ++index) {
            const uintptr_t entry = base + exception_rva + index * 12;
            const uint32_t begin = mem::ReadU32At(entry);
            const uint32_t end = mem::ReadU32At(entry + 4);
            if (begin >= section.virtual_address && begin < end &&
                static_cast<uint64_t>(end) <=
                    static_cast<uint64_t>(section.virtual_address) + section.virtual_size) {
                ++functions;
            }
        }
        if (functions > most_functions) {
            most_functions = functions;
            result = ProtectedCode{
                .rva = section.virtual_address,
                .virtual_size = section.virtual_size,
            };
        }
    }
    return result;
}

std::optional<TextKey> TextKeyFromPadding(
    uintptr_t base,
    ProtectedCode code,
    uint32_t padding_rva,
    uint8_t byte) noexcept {
    const uint64_t word_index = static_cast<uint64_t>(padding_rva - code.rva) / 8;
    if ((word_index & 511ULL) > 510ULL) {
        return std::nullopt;
    }

    const uint64_t padding = static_cast<uint64_t>(byte) * 0x0101010101010101ULL;
    const uint64_t first = mem::ReadU64At(base + padding_rva) ^ padding;
    const uint64_t second = mem::ReadU64At(base + padding_rva + 8) ^ padding;
    const uint64_t step = second - first;
    return TextKey{
        .seed = first - (step * ((word_index & 511ULL) + 4096ULL * (word_index >> 9))),
        .step = step,
    };
}

TextKeyResult ScanTextKey(uintptr_t base, ProtectedCode code, bool corroborate_word) noexcept {
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    const uintptr_t optional = pe_hdr + 0x18;
    const uint32_t image_size = mem::ReadU32At(optional + 0x38);
    const uint32_t exception_rva = mem::ReadU32At(optional + 0x70 + 3 * 8);
    const uint32_t exception_size = mem::ReadU32At(optional + 0x70 + 3 * 8 + 4);
    if (!RangeInImage(exception_rva, exception_size, image_size)) {
        return { std::nullopt, Error::None };
    }

    std::unordered_set<TextKey, TextKeyHash> candidates;
    std::optional<uint32_t> previous_end;
    const size_t entry_count = exception_size / 12;
    constexpr uint8_t kPadBytes[3] = { 0xCC, 0x90, 0x00 };

    try {
        for (size_t index = 0; index < entry_count; ++index) {
            const uintptr_t entry = base + exception_rva + index * 12;
            const uint32_t begin = mem::ReadU32At(entry);
            const uint32_t end = mem::ReadU32At(entry + 4);
            if (begin < code.rva || begin >= end ||
                static_cast<uint64_t>(end) > static_cast<uint64_t>(code.rva) + code.virtual_size) {
                continue;
            }

            if (previous_end.has_value()) {
                uint32_t padding_rva = corroborate_word
                                           ? ((*previous_end + 7U) & ~7U)
                                           : (*previous_end & ~7U);
                const uint32_t sample_size = corroborate_word ? 24U : 16U;
                while (static_cast<uint64_t>(padding_rva) + sample_size <= begin) {
                    for (uint8_t byte : kPadBytes) {
                        const auto maybe_key = TextKeyFromPadding(base, code, padding_rva, byte);
                        if (!maybe_key.has_value()) {
                            continue;
                        }
                        const TextKey key = *maybe_key;
                        if (corroborate_word) {
                            const uint64_t pad = static_cast<uint64_t>(byte) * 0x0101010101010101ULL;
                            const uint64_t first = mem::ReadU64At(base + padding_rva) ^ pad;
                            if ((mem::ReadU64At(base + padding_rva + 16) ^ pad) !=
                                (first + key.step * 2ULL)) {
                                continue;
                            }
                        }
                        if (!corroborate_word &&
                            CorroborateSparseTextKey(
                                base, code, key, padding_rva, exception_rva, exception_size)) {
                            return { key, Error::None };
                        }
                        const auto [_, inserted] = candidates.insert(key);
                        if (!inserted) {
                            return { key, Error::None };
                        }
                    }
                    padding_rva += 8;
                }
            }
            previous_end = end;
        }
    } catch (...) {
        return { std::nullopt, Error::OutOfMemory };
    }

    return { std::nullopt, Error::None };
}

TextKeyResult FindTextKey(uintptr_t base, ProtectedCode code) noexcept {
    const auto strict = ScanTextKey(base, code, true);
    if (strict.error != Error::None || strict.key.has_value()) {
        return strict;
    }
    return ScanTextKey(base, code, false);
}

std::optional<uint32_t> FindOriginalEntry(uintptr_t base, ProtectedCode code) noexcept {
    if (code.virtual_size < 20) {
        return std::nullopt;
    }
    const auto* bytes = reinterpret_cast<const uint8_t*>(base + code.rva);
    size_t offset = static_cast<size_t>(code.virtual_size) - 20;
    while (true) {
        const uint8_t* candidate = bytes + offset;
        if (std::memcmp(candidate, "\x48\x83\xec\x28\xe8", 5) == 0 &&
            std::memcmp(candidate + 9, "\x48\x83\xc4\x28\xe9", 5) == 0 &&
            candidate[18] == 0xCC && candidate[19] == 0xCC) {
            const uint32_t candidate_rva = code.rva + static_cast<uint32_t>(offset);
            const auto call_target =
                RelativeTarget(candidate_rva + 9, mem::ReadLeI32(candidate + 5));
            const auto jump_target =
                RelativeTarget(candidate_rva + 18, mem::ReadLeI32(candidate + 14));
            if (IsCodeTarget(call_target, code) && IsCodeTarget(jump_target, code)) {
                return candidate_rva;
            }
        }
        if (offset == 0) {
            break;
        }
        --offset;
    }
    return std::nullopt;
}

std::optional<uint32_t> FindTp6Entry(uintptr_t base, ProtectedCode code) noexcept {
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    const uint32_t image_size = mem::ReadU32At(pe_hdr + 0x50);
    const uint32_t exception_rva = mem::ReadU32At(pe_hdr + 0x18 + 0x70 + 3 * 8);
    const uint32_t exception_size = mem::ReadU32At(pe_hdr + 0x18 + 0x70 + 3 * 8 + 4);
    if (!RangeInImage(exception_rva, exception_size, image_size)) {
        return std::nullopt;
    }

    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    const auto* sections = pe::GetSections(pe_hdr);
    const size_t exc_count = exception_size / 12;

    std::optional<uint32_t> found;
    for (uint16_t s = 0; s < section_count; ++s) {
        const auto& section = sections[s];
        if ((section.characteristics & pe::kScnMemExecute) == 0 ||
            section.virtual_address <= code.rva) {
            continue;
        }
        const uint32_t rva = section.virtual_address;
        if (rva >= image_size) {
            continue;
        }
        const uint32_t size = std::min(section.virtual_size, image_size - rva);
        if (size < 11) {
            continue;
        }
        const auto* bytes = reinterpret_cast<const uint8_t*>(base + rva);
        const size_t max_offset = static_cast<size_t>(size) - 10;
        for (size_t offset = 0; offset < max_offset; ++offset) {
            const uint8_t* candidate = bytes + offset;
            if (candidate[0] != 0x40 || candidate[1] != 0x68 || candidate[6] != 0xE8) {
                continue;
            }
            const uint32_t candidate_rva = rva + static_cast<uint32_t>(offset) + 1;
            const auto target =
                RelativeTarget(candidate_rva + 10, mem::ReadLeI32(candidate + 7));
            if (!target.has_value() ||
                *target < rva ||
                *target >= static_cast<uint64_t>(rva) + size) {
                continue;
            }
            bool covered = false;
            for (size_t index = 0; index < exc_count; ++index) {
                const uintptr_t entry = base + exception_rva + index * 12;
                if (candidate_rva >= mem::ReadU32At(entry) &&
                    candidate_rva < mem::ReadU32At(entry + 4)) {
                    covered = true;
                    break;
                }
            }
            if (covered) {
                continue;
            }
            if (found.has_value()) {
                return std::nullopt;
            }
            found = candidate_rva;
        }
    }
    return found;
}

uint64_t CombinedHashAscii(std::string_view name) noexcept {
    uint32_t fnv = 0x811C9DC5U;
    uint32_t polynomial = 0;
    for (unsigned char byte : name) {
        fnv = (fnv * 0x01000193U) ^ byte;
        polynomial = polynomial * 131U + byte;
    }
    return (static_cast<uint64_t>(fnv) << 32) | polynomial;
}

std::optional<uint64_t> CombinedHashWideLower(std::span<const uint16_t> name) noexcept {
    uint32_t fnv = 0x811C9DC5U;
    uint32_t polynomial = 0;
    for (uint16_t unit : name) {
        if (unit > 0x7FU) {
            return std::nullopt;
        }
        const uint8_t byte = mem::AsciiToLower(static_cast<uint8_t>(unit));
        fnv = (fnv * 0x01000193U) ^ byte;
        polynomial = polynomial * 131U + byte;
    }
    return (static_cast<uint64_t>(fnv) << 32) | polynomial;
}

Mode ProtectionMode() noexcept {
#if defined(_WIN32)
    const uintptr_t base = winapi::MainImageBase();
    if (base == 0 || mem::ReadU16At(base) != pe::kDosMagic) {
        return Mode::Std;
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature) {
        return Mode::Std;
    }
    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    const auto* sections = pe::GetSections(pe_hdr);
    for (uint16_t i = 0; i < section_count; ++i) {
        if (std::memcmp(sections[i].name, ".tp6", 4) == 0) {
            return Mode::Tp6;
        }
    }
    return Mode::Std;
#else
    return Mode::Std;
#endif
}

EntryResult ProtectedEntry() noexcept {
#if defined(_WIN32)
    const uintptr_t base = winapi::MainImageBase();
    if (base == 0 || mem::ReadU16At(base) != pe::kDosMagic) {
        return { 0, Error::InvalidMainModule };
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature) {
        return { 0, Error::InvalidMainModule };
    }
    const uint32_t entry_rva = mem::ReadU32At(pe_hdr + 0x28);
    return { base + entry_rva, Error::None };
#else
    return { 0, Error::InvalidMainModule };
#endif
}

Error DisableTlsCallbacks() noexcept {
#if defined(_WIN32)
    const uintptr_t base = winapi::MainImageBase();
    if (base == 0 || mem::ReadU16At(base) != pe::kDosMagic) {
        return Error::InvalidMainModule;
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature) {
        return Error::InvalidMainModule;
    }
    const uintptr_t optional = pe_hdr + 0x18;
    const uint32_t tls_rva = mem::ReadU32At(optional + 112 + 9 * 8);
    if (tls_rva == 0) {
        return Error::None;
    }
    const uint64_t callbacks = mem::ReadU64At(base + tls_rva + 24);
    if (callbacks == 0) {
        return Error::None;
    }

    auto* callbacks_ptr = reinterpret_cast<void*>(static_cast<uintptr_t>(callbacks));
    DWORD old_protect = 0;
    if (!::VirtualProtect(callbacks_ptr, sizeof(uintptr_t), PAGE_READWRITE, &old_protect)) {
        TPGATE_LOG_ERR("TLS callback protection failed: Win32 %lu", ::GetLastError());
        return Error::TlsProtectionFailed;
    }
    mem::WritePtrAt(static_cast<uintptr_t>(callbacks), 0);
    DWORD ignored = 0;
    if (!::VirtualProtect(callbacks_ptr, sizeof(uintptr_t), old_protect, &ignored)) {
        TPGATE_LOG_WARN("TLS callback protection restore failed: Win32 %lu", ::GetLastError());
    }
    return Error::None;
#else
    return Error::InvalidMainModule;
#endif
}

EntryResult Apply(
    void* self_module,
    uintptr_t preserved_address,
    size_t preserved_size,
    Mode mode,
    const Options& options) noexcept {
#if defined(_WIN32)
    const uintptr_t base = winapi::MainImageBase();
    if (base == 0) {
        return { 0, Error::InvalidMainModule };
    }
    LogSections(base);

    hooks::Initialize(hooks::Options{
        .self = self_module,
        .base = base,
        .blocked_libraries = options.blocked_libraries,
    });

    const auto code = FindProtectedCode(base);
    if (!code.has_value()) {
        return { 0, Error::ProtectedCodeNotFound };
    }
    TPGATE_LOG_DEBUG("protected code RVA 0x%x, size 0x%x", code->rva, code->virtual_size);

    if (const Error err = DecryptText(
            base, *code, preserved_address, preserved_size, mode, options.dump.text);
        err != Error::None) {
        return { 0, err };
    }

    if (const Error err = RestoreSections(base, mode, options.dump.sections);
        err != Error::None) {
        return { 0, err };
    }

    if (const Error err = RestoreImports(base, mode, options.dump.imports);
        err != Error::None) {
        return { 0, err };
    }

    const auto original_entry =
        (mode == Mode::Std) ? FindOriginalEntry(base, *code) : FindTp6Entry(base, *code);
    if (!original_entry.has_value()) {
        return { 0, Error::OriginalEntryNotFound };
    }

    TPGATE_LOG_DEBUG("original entry RVA 0x%x", *original_entry);

    if (const hooks::PatchError hook_err = hooks::PatchLoaded();
        hook_err != hooks::PatchError::None) {
        return { 0, FromHookError(hook_err) };
    }

    return { base + *original_entry, Error::None };
#else
    (void)self_module;
    (void)preserved_address;
    (void)preserved_size;
    (void)mode;
    (void)options;
    return { 0, Error::InvalidMainModule };
#endif
}

} // namespace tpgate::restore
