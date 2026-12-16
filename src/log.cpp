#include "log.hpp"
#include "config.hpp"
#include "console.hpp"
#include "winapi.hpp"

#include <cstdarg>
#include <cstdio>
#include <cstring>

namespace tpgate::log {

namespace {

[[maybe_unused]] const char* LevelText(Level level) noexcept {
    switch (level) {
        case Level::Debug: return "debug";
        case Level::Info: return "info";
        case Level::Warn: return "warning";
        case Level::Error: return "err";
        default: return "info";
    }
}

} // namespace

void WriteRaw(Level level, std::string_view message) noexcept {
    if (level == Level::Debug && !config::kDebug) {
        return;
    }
#if defined(_WIN32)
    char buffer[1024];
    const int n = std::snprintf(
        buffer,
        sizeof(buffer) - 2,
        "TPGate %s: %.*s",
        LevelText(level),
        static_cast<int>(message.size()),
        message.data());
    if (n <= 0) {
        return;
    }
    const size_t len = (static_cast<size_t>(n) < sizeof(buffer) - 2)
                           ? static_cast<size_t>(n)
                           : (sizeof(buffer) - 2);
    buffer[len] = '\0';
    ::OutputDebugStringA(buffer);

    if constexpr (config::kConsole) {
        buffer[len] = '\n';
        console::Write(std::string_view(buffer, len + 1));
    }
#else
    (void)message;
#endif
}

void Format(Level level, const char* fmt, ...) noexcept {
    if (level == Level::Debug && !config::kDebug) {
        return;
    }
    char body[896];
    va_list args;
    va_start(args, fmt);
    const int n = std::vsnprintf(body, sizeof(body), fmt, args);
    va_end(args);
    if (n < 0) {
        return;
    }
    const size_t len = (static_cast<size_t>(n) < sizeof(body))
                           ? static_cast<size_t>(n)
                           : (sizeof(body) - 1);
    WriteRaw(level, std::string_view(body, len));
}

} // namespace tpgate::log
