#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace tpgate::compression {

inline constexpr uint8_t kMagic[5] = { 0xF8, 'W', 'W', 'W', 'T' };
inline constexpr size_t kHeaderSize = 16;
inline constexpr size_t kDictionarySize = 1ULL << 26; // 64 MiB

enum class DecodeError {
    None = 0,
    InvalidWrapper,
    InvalidData,
    OutOfMemory,
};

struct DecodeResult {
    std::vector<uint8_t> data;
    DecodeError error = DecodeError::None;

    explicit constexpr operator bool() const noexcept {
        return error == DecodeError::None;
    }
};

std::optional<size_t> OutputSize(std::span<const uint8_t> wrapper) noexcept;

DecodeResult Decode(std::span<const uint8_t> wrapper, size_t limit) noexcept;

} // namespace tpgate::compression
