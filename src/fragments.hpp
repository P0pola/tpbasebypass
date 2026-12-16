#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace tpgate::fragments {

struct Layout {
    uintptr_t base = 0;
    uint32_t tail = 0;
    uint32_t end = 0;
};

struct Record {
    uint32_t thunk = 0;
    uint32_t slot = 0;
    uint32_t continuation = 0;
    uint32_t size = 0;

    static Record Decode(const uint8_t* bytes) noexcept;
    bool Matches(const Layout& layout, size_t remaining) const noexcept;
    bool ReferencesCall(const Layout& layout) const noexcept;
};

struct Run {
    size_t start = 0;
    size_t end = 0;
    size_t code_size = 0;
};

enum class RestoreError {
    None = 0,
    OutOfMemory,
    FragmentAllocationFailed,
    FragmentCodeProtectionFailed,
    FragmentTailProtectionFailed,
};

const char* ErrorName(RestoreError err) noexcept;

std::optional<Run> FindRun(std::span<const uint8_t> data, const Layout& layout) noexcept;

RestoreError Restore(void* module_handle, uintptr_t main_base) noexcept;

} // namespace tpgate::fragments
