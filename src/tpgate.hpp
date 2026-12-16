#pragma once

#include "restore.hpp"

#include <cstdint>

namespace tpgate {

enum class ShellMode {
    /// Recognize target TPShell version at runtime and emulate it.
    Detect,
    /// Emulate post-TP6 behavior.
    Std,
    /// Emulate TPShell v6 behavior.
    Tp6,
};

struct ShellOptions {
    ShellMode mode = ShellMode::Detect;
    restore::Options restore;
    bool (*before_restore_begin)() noexcept = nullptr;
    bool (*on_restore_complete)() noexcept = nullptr;
    void (*on_restore_failed)(restore::Error) noexcept = nullptr;
};

enum class InitError {
    None = 0,
    AlreadyInitialized,
    InvalidMainModule,
    TlsProtectionFailed,
    ProtectionFailed,
};

const char* ErrorName(InitError err) noexcept;

InitError InitializeShell(void* self_module, const ShellOptions& options) noexcept;

} // namespace tpgate

#if defined(_WIN32)
#include "winapi.hpp"
extern "C" BOOL WINAPI TpShellEntry() noexcept;
#endif
