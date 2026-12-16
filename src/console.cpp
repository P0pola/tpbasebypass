#include "console.hpp"
#include "config.hpp"
#include "log.hpp"
#include "winapi.hpp"

#include <atomic>

namespace tpgate::console {

namespace {

[[maybe_unused]] std::atomic<bool> g_active{ false };

} // namespace

bool Open() noexcept {
#if defined(_WIN32)
    const bool created = (::GetConsoleWindow() == nullptr);
    if (created && !::AllocConsole()) {
        TPGATE_LOG_ERR("console creation failed: Win32 %lu", ::GetLastError());
        return false;
    }

    if (!::SetConsoleOutputCP(CP_UTF8)) {
        TPGATE_LOG_WARN("console UTF-8 setup failed: Win32 %lu", ::GetLastError());
    }

    g_active.store(true, std::memory_order_release);
    return created;
#else
    return false;
#endif
}

void Write(std::string_view message) noexcept {
#if defined(_WIN32)
    if (!g_active.load(std::memory_order_acquire) || message.empty()) {
        return;
    }
    HANDLE handle = *winapi::StderrSlot();
    if (handle == nullptr || handle == INVALID_HANDLE_VALUE) {
        g_active.store(false, std::memory_order_release);
        TPGATE_LOG_WARN("console output handle unavailable");
        return;
    }

    const char* ptr = message.data();
    size_t remaining = message.size();
    while (remaining != 0) {
        const DWORD count = static_cast<DWORD>(
            remaining > 0xFFFFFFFFULL ? 0xFFFFFFFFULL : remaining);
        DWORD written = 0;
        if (!::WriteFile(handle, ptr, count, &written, nullptr)) {
            g_active.store(false, std::memory_order_release);
            TPGATE_LOG_WARN("console write failed: Win32 %lu", ::GetLastError());
            return;
        }
        if (written == 0) {
            g_active.store(false, std::memory_order_release);
            TPGATE_LOG_WARN("console write stopped");
            return;
        }
        ptr += written;
        remaining -= written;
    }
#else
    (void)message;
#endif
}

void WaitAfterFailure() noexcept {
#if defined(_WIN32)
    Write("Closing in 10 seconds.");
    if (!g_active.load(std::memory_order_acquire)) {
        return;
    }
    for (int i = 0; i < 9; ++i) {
        ::Sleep(1000);
        Write(".");
        if (!g_active.load(std::memory_order_acquire)) {
            return;
        }
    }
    ::Sleep(1000);
#endif
}

void MutedOutput::Restore() const noexcept {
#if defined(_WIN32)
    *winapi::StdoutSlot() = static_cast<HANDLE>(output);
    *winapi::StderrSlot() = static_cast<HANDLE>(error_output);
#endif
}

bool Mute(MutedOutput& out) noexcept {
#if defined(_WIN32)
    HANDLE sink = ::CreateFileA(
        "NUL",
        GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (sink == nullptr || sink == INVALID_HANDLE_VALUE) {
        TPGATE_LOG_WARN("output sink creation failed: Win32 %lu", ::GetLastError());
        return false;
    }
    out.output = *winapi::StdoutSlot();
    out.error_output = *winapi::StderrSlot();
    *winapi::StdoutSlot() = sink;
    *winapi::StderrSlot() = sink;
    return true;
#else
    (void)out;
    return false;
#endif
}

} // namespace tpgate::console
