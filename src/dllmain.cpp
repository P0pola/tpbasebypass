// TPShell entry bootstrap (DllMain)
#include "config.hpp"
#include "console.hpp"
#include "log.hpp"
#include "tpgate.hpp"
#include "winapi.hpp"

#if defined(_WIN32)

namespace {

bool g_console_exists = false;

bool BeforeRestoreBegin() noexcept {
    if constexpr (tpgate::config::kConsole) {
        g_console_exists = tpgate::console::Open();
    } else {
        g_console_exists = false;
    }
    TPGATE_LOG_INFO("entry bootstrap");
    return true;
}

void OnFailure(tpgate::restore::Error err) noexcept {
    TPGATE_LOG_ERR("pre-entry setup failed: %s", tpgate::restore::ErrorName(err));
    if (tpgate::config::kConsole && g_console_exists) {
        tpgate::console::WaitAfterFailure();
    }
}

bool LoadShims() noexcept {
    for (const char* const* it = tpgate::config::kShims; *it != nullptr; ++it) {
        const char* path = *it;
        if (::LoadLibraryA(path) == nullptr) {
            TPGATE_LOG_ERR("DLL %s load failed: Win32 %lu", path, ::GetLastError());
            return false;
        }
    }
    return true;
}

bool OnCompletion() noexcept {
    if (!LoadShims()) {
        if (tpgate::config::kConsole && g_console_exists) {
            tpgate::console::WaitAfterFailure();
        }
        return false;
    }
    TPGATE_LOG_INFO("reconstruction complete");
    return true;
}

} // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID /*reserved*/) {
    if (reason == DLL_PROCESS_ATTACH) {
        ::DisableThreadLibraryCalls(module);
        TPGATE_LOG_INFO("process attach");

        const tpgate::ShellOptions shell_options{
            .mode = tpgate::ShellMode::Detect,
            .restore = {
                .blocked_libraries = tpgate::config::BlockedLibraries(),
                .dump = {
                    .text = tpgate::config::kDumps.text,
                    .sections = tpgate::config::kDumps.sections,
                    .imports = tpgate::config::kDumps.imports,
                },
            },
            .before_restore_begin = &BeforeRestoreBegin,
            .on_restore_complete = &OnCompletion,
            .on_restore_failed = &OnFailure,
        };

        const auto err = tpgate::InitializeShell(module, shell_options);
        if (err != tpgate::InitError::None) {
            TPGATE_LOG_ERR("shell initialization failed: %s", tpgate::ErrorName(err));
            return FALSE;
        }
    }
    return TRUE;
}

#endif // defined(_WIN32)
