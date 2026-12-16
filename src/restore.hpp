#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace tpgate::restore {

enum class Mode {
    Std,
    Tp6,
};

struct ProtectedCode {
    uint32_t rva = 0;
    uint32_t virtual_size = 0;
};

struct TextKey {
    uint64_t seed = 0;
    uint64_t step = 0;

    constexpr bool operator==(const TextKey& other) const noexcept {
        return seed == other.seed && step == other.step;
    }
};

struct DumpOptions {
    bool text = false;
    bool sections = false;
    bool imports = false;
};

struct Options {
    std::span<const std::string_view> blocked_libraries;
    DumpOptions dump;
};

enum class Error {
    None = 0,
    OutOfMemory,
    InvalidMainModule,
    TlsProtectionFailed,
    ProtectedCodeNotFound,
    TextKeyNotFound,
    TextProtectionFailed,
    InvalidWrapper,
    InvalidData,
    SectionProtectionFailed,
    EntrySectionNotFound,
    SectionPayloadNotFound,
    ImportTableNotFound,
    InvalidPe,
    InvalidTable,
    RecipeNotFound,
    ImportModuleNotFound,
    ImportOrdinalNotFound,
    ImportNameNotFound,
    ImportAddressNotFound,
    ImportProtectionFailed,
    OriginalEntryNotFound,
    ModuleEnumerationFailed,
    HookProtectionFailed,
    FragmentRestoreFailed,
};

const char* ErrorName(Error err) noexcept;

struct TextKeyResult {
    std::optional<TextKey> key;
    Error error = Error::None;
};

struct EntryResult {
    uintptr_t address = 0;
    Error error = Error::None;
};

// Exposed core routines (also used by native unit tests)
std::optional<ProtectedCode> FindProtectedCode(uintptr_t base) noexcept;

std::optional<TextKey> TextKeyFromPadding(
    uintptr_t base,
    ProtectedCode code,
    uint32_t padding_rva,
    uint8_t byte) noexcept;

TextKeyResult ScanTextKey(uintptr_t base, ProtectedCode code, bool corroborate_word) noexcept;

TextKeyResult FindTextKey(uintptr_t base, ProtectedCode code) noexcept;

std::optional<uint32_t> FindOriginalEntry(uintptr_t base, ProtectedCode code) noexcept;

std::optional<uint32_t> FindTp6Entry(uintptr_t base, ProtectedCode code) noexcept;

uint64_t CombinedHashAscii(std::string_view name) noexcept;

std::optional<uint64_t> CombinedHashWideLower(std::span<const uint16_t> name) noexcept;

// Runtime entry points
Mode ProtectionMode() noexcept;

EntryResult ProtectedEntry() noexcept;

Error DisableTlsCallbacks() noexcept;

EntryResult Apply(
    void* self_module,
    uintptr_t preserved_address,
    size_t preserved_size,
    Mode mode,
    const Options& options) noexcept;

} // namespace tpgate::restore
