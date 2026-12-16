#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace tpgate::log {

enum class Level {
    Debug,
    Info,
    Warn,
    Error,
};

void WriteRaw(Level level, std::string_view message) noexcept;

void Format(Level level, const char* fmt, ...) noexcept;

#define TPGATE_LOG_DEBUG(fmt, ...) \
    do {                           \
        if (::tpgate::config::kDebug) { \
            ::tpgate::log::Format(::tpgate::log::Level::Debug, fmt, ##__VA_ARGS__); \
        }                          \
    } while (0)

#define TPGATE_LOG_INFO(fmt, ...) \
    ::tpgate::log::Format(::tpgate::log::Level::Info, fmt, ##__VA_ARGS__)

#define TPGATE_LOG_WARN(fmt, ...) \
    ::tpgate::log::Format(::tpgate::log::Level::Warn, fmt, ##__VA_ARGS__)

#define TPGATE_LOG_ERR(fmt, ...) \
    ::tpgate::log::Format(::tpgate::log::Level::Error, fmt, ##__VA_ARGS__)

} // namespace tpgate::log
