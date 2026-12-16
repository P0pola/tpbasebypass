#include "tpgate.hpp"
#include "config.hpp"
#include "interceptor.hpp"
#include "log.hpp"
#include "winapi.hpp"

#include <atomic>

namespace tpgate {

const char* ErrorName(InitError err) noexcept {
    switch (err) {
        case InitError::None: return "None";
        case InitError::AlreadyInitialized: return "AlreadyInitialized";
        case InitError::InvalidMainModule: return "InvalidMainModule";
        case InitError::TlsProtectionFailed: return "TlsProtectionFailed";
        case InitError::ProtectionFailed: return "ProtectionFailed";
        default: return "UnknownInitError";
    }
}

namespace {

std::atomic<bool> g_not_initialized{ true };
uintptr_t g_protected_entry = 0;
void* g_self_module = nullptr;
ShellOptions g_options{};

#if defined(_WIN32)
DWORD WINAPI BootstrapStd() noexcept {
    if (g_options.before_restore_begin && !g_options.before_restore_begin()) {
        return 1;
    }

    const auto res = restore::Apply(
        g_self_module,
        g_protected_entry,
        interceptor::kReplacementSize,
        restore::Mode::Std,
        g_options.restore);
    if (res.error != restore::Error::None) {
        if (g_options.on_restore_failed) {
            g_options.on_restore_failed(res.error);
        }
        return 1;
    }

    if (g_options.on_restore_complete && !g_options.on_restore_complete()) {
        return 1;
    }

    using EntryFn = DWORD(WINAPI*)();
    const auto entry = reinterpret_cast<EntryFn>(res.address);
    return entry();
}

// Note: TP6 entry trampoline begins with `push imm32 ; call rel32` (expects 16-byte aligned RSP + 8 return slot,
// matching tail-call / direct jump stack frame alignment). In x64 MSVC, calling entry(0, 0) as a tail call
// preserves the caller's return address and stack alignment for the TP6 CRT stub.
#pragma optimize("gt", on)
DWORD WINAPI BootstrapTp6(uintptr_t, uintptr_t) noexcept {
    if (g_options.before_restore_begin && !g_options.before_restore_begin()) {
        return 1;
    }

    const auto res = restore::Apply(
        g_self_module,
        g_protected_entry,
        interceptor::kReplacementSize,
        restore::Mode::Tp6,
        g_options.restore);
    if (res.error != restore::Error::None) {
        if (g_options.on_restore_failed) {
            g_options.on_restore_failed(res.error);
        }
        return 1;
    }

    if (g_options.on_restore_complete && !g_options.on_restore_complete()) {
        return 1;
    }

    using Tp6EntryFn = DWORD(WINAPI*)(uintptr_t, uintptr_t);
    const auto entry = reinterpret_cast<Tp6EntryFn>(res.address);
    return entry(0, 0);
}
#endif // defined(_WIN32)

} // namespace

InitError InitializeShell(void* self_module, const ShellOptions& options) noexcept {
    if (!g_not_initialized.exchange(false, std::memory_order_relaxed)) {
        return InitError::AlreadyInitialized;
    }

    g_self_module = self_module;
    g_options = options;

    const restore::Error tls_err = restore::DisableTlsCallbacks();
    if (tls_err != restore::Error::None) {
        return (tls_err == restore::Error::TlsProtectionFailed)
                   ? InitError::TlsProtectionFailed
                   : InitError::InvalidMainModule;
    }

    const auto entry_res = restore::ProtectedEntry();
    if (entry_res.error != restore::Error::None) {
        return InitError::InvalidMainModule;
    }
    g_protected_entry = entry_res.address;

#if defined(_WIN32)
    const void* bootstrap_fn_ptr = nullptr;
    switch (options.mode) {
        case ShellMode::Std:
            bootstrap_fn_ptr = reinterpret_cast<const void*>(&BootstrapStd);
            break;
        case ShellMode::Tp6:
            bootstrap_fn_ptr = reinterpret_cast<const void*>(&BootstrapTp6);
            break;
        case ShellMode::Detect:
            bootstrap_fn_ptr =
                (restore::ProtectionMode() == restore::Mode::Tp6)
                    ? reinterpret_cast<const void*>(&BootstrapTp6)
                    : reinterpret_cast<const void*>(&BootstrapStd);
            break;
    }

    const auto rep_err = interceptor::Replace(g_protected_entry, bootstrap_fn_ptr);
    if (rep_err != interceptor::ReplaceError::None) {
        return InitError::ProtectionFailed;
    }
#endif

    return InitError::None;
}

} // namespace tpgate

#if defined(_WIN32)
extern "C" BOOL WINAPI TpShellEntry() noexcept {
    TPGATE_LOG_INFO("ordinal 1 called");
    return TRUE;
}
#endif
