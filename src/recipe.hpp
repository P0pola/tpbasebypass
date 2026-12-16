#pragma once

#include "pe.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace tpgate::recipe {

inline constexpr size_t kFieldsPerRecord = 8;

struct Record {
    uint64_t name_hash = 0;
    uint32_t ordinal = 0;
    uint32_t slot_rva = 0;
    uint64_t module_hash = 0;
    uint64_t metadata = 0;
};

struct Decoded {
    std::vector<Record> records;
    size_t module_runs = 0;
};

enum class DecodeError {
    None = 0,
    InvalidPe,
    InvalidTable,
    RecipeNotFound,
    OutOfMemory,
};

const char* ErrorName(DecodeError err) noexcept;

struct DecodeResult {
    Decoded decoded;
    DecodeError error = DecodeError::None;

    explicit constexpr operator bool() const noexcept {
        return error == DecodeError::None;
    }
};

struct Slot {
    uint32_t rva = 0;
    uint32_t ordinal = 0;
};

struct TableView {
    std::span<const Slot> slots;
    size_t groups = 0;
};

struct MaybeDecodeResult {
    std::optional<Decoded> decoded;
    DecodeError error = DecodeError::None;
};

MaybeDecodeResult DecodeAt(
    std::span<const uint8_t> output,
    size_t recipe_offset,
    TableView table,
    bool check_metadata_chain) noexcept;

MaybeDecodeResult DecodeEmbeddedTable(
    uintptr_t base,
    uint32_t image_size,
    std::span<const pe::SectionHeader> sections,
    std::span<const uint8_t> output,
    size_t recipe_offset) noexcept;

DecodeResult Decode(
    uintptr_t base,
    uint32_t import_section_rva,
    uint32_t import_section_size,
    uint32_t table_end_rva,
    size_t expected_records) noexcept;

DecodeResult DecodeFromEmbeddedTable(uintptr_t base) noexcept;

} // namespace tpgate::recipe
