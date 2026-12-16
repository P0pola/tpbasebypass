#pragma once

#include <cstddef>
#include <span>
#include <string_view>

namespace tpgate::config {

// DLL basenames to block when loaded through redirected LoadLibrary* functions
// (e.g., "ACE-Base64.dll", "PerfSight.dll")
inline constexpr std::string_view kBlockedLibraries[] = {
    "ACE-Base64.dll",
};

inline constexpr std::span<const std::string_view> BlockedLibraries() noexcept {
    if constexpr (sizeof(kBlockedLibraries) == 0) {
        return {};
    } else {
        return kBlockedLibraries;
    }
}

// Optional DLL paths to load right before jumping to the reconstructed entry point
inline constexpr const char* const kShims[] = {
    // "my_shim.dll",
    nullptr,
};

// Log executable sections and reconstruction details
#if defined(_DEBUG)
inline constexpr bool kDebug = true;
#else
inline constexpr bool kDebug = false;
#endif

// Write selected dumps to working directory
struct DumpConfig {
    bool text = false;
    bool sections = false;
    bool imports = false;
};

inline constexpr DumpConfig kDumps = {
    .text = false,
    .sections = false,
    .imports = false,
};

// Open a console before reconstruction
inline constexpr bool kConsole = false;

} // namespace tpgate::config
