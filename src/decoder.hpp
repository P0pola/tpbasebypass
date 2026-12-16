#pragma once

#include <cstddef>
#include <cstdint>

namespace tpgate::decoder {

inline constexpr size_t kBlockSize = 0x400;
inline constexpr size_t kLaneCount = 64;

uint32_t DecodeLane(const uint8_t* block, uint8_t lane) noexcept;

void DecodeBlock(const uint8_t* block, uint32_t (&output)[kLaneCount]) noexcept;

} // namespace tpgate::decoder
