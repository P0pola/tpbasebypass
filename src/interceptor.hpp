#pragma once

#include <cstddef>
#include <cstdint>

namespace tpgate::interceptor {

inline constexpr size_t kReplacementSize = 12;

enum class ReplaceError {
    None = 0,
    ProtectionFailed,
};

ReplaceError Replace(uintptr_t address, const void* replacement) noexcept;

} // namespace tpgate::interceptor
