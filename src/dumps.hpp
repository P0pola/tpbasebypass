#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace tpgate::dumps {

struct ImportRecord {
    uint64_t module_hash = 0;
    uint32_t slot_rva = 0;
    uint32_t ordinal = 0;
    uint64_t name_hash = 0;
    const char* name = nullptr;
    std::optional<uintptr_t> address = std::nullopt;
};

std::string SerializeImports(std::span<const ImportRecord> records);

void WriteFile(const char* name, std::span<const uint8_t> data) noexcept;

void WriteImports(std::span<const ImportRecord> records) noexcept;

} // namespace tpgate::dumps
