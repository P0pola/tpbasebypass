#include "compression.hpp"
#include "pe.hpp"

#include <algorithm>
#include <array>
#include <new>

namespace tpgate::compression {

namespace {

// Raw LZMA decoder (lc = 3, lp = 0, pb = 2) supporting bounded streams without an end marker.
constexpr uint32_t kLzmaLc = 3;
constexpr uint32_t kLzmaLp = 0;
constexpr uint32_t kLzmaPb = 2;

constexpr uint32_t kTopValue = 1U << 24;
constexpr uint16_t kBitModelTotal = 1U << 11;
constexpr uint32_t kNumMoveBits = 5;
constexpr uint16_t kProbInitValue = kBitModelTotal / 2;

constexpr uint32_t kNumStates = 12;
constexpr uint32_t kNumPosStatesMax = 1U << kLzmaPb; // 4
constexpr uint32_t kNumLenToPosStates = 4;
constexpr uint32_t kNumAlignBits = 4;
constexpr uint32_t kStartPosModelIndex = 4;
constexpr uint32_t kEndPosModelIndex = 14;
constexpr uint32_t kNumFullDistances = 1U << (kEndPosModelIndex / 2); // 128
constexpr uint32_t kMatchMinLen = 2;

struct RangeDecoder {
    const uint8_t* data = nullptr;
    size_t size = 0;
    size_t pos = 0;
    uint32_t range = 0xFFFFFFFFU;
    uint32_t code = 0;
    bool corrupted = false;

    bool Init(std::span<const uint8_t> input) noexcept {
        if (input.size() < 5) return false;
        data = input.data();
        size = input.size();
        pos = 0;
        range = 0xFFFFFFFFU;
        code = 0;
        corrupted = false;

        if (data[0] != 0) {
            return false;
        }
        pos = 1;
        for (int i = 0; i < 4; ++i) {
            code = (code << 8) | data[pos++];
        }
        return code < range;
    }

    uint8_t ReadByte() noexcept {
        if (pos < size) {
            return data[pos++];
        }
        // Bounded streams may consume exact bytes as range normalizes on the final symbol;
        // over-reading past input + 1 normalization byte indicates corruption.
        corrupted = true;
        return 0;
    }

    void Normalize() noexcept {
        if (range < kTopValue) {
            range <<= 8;
            code = (code << 8) | ReadByte();
        }
    }

    uint32_t DecodeBit(uint16_t& prob) noexcept {
        Normalize();
        const uint32_t bound = (range >> 11) * prob;
        if (code < bound) {
            range = bound;
            prob = static_cast<uint16_t>(prob + ((kBitModelTotal - prob) >> kNumMoveBits));
            return 0;
        } else {
            range -= bound;
            code -= bound;
            prob = static_cast<uint16_t>(prob - (prob >> kNumMoveBits));
            return 1;
        }
    }

    uint32_t DecodeDirectBits(uint32_t num_bits) noexcept {
        uint32_t res = 0;
        for (uint32_t i = num_bits; i != 0; --i) {
            Normalize();
            range >>= 1;
            code -= range;
            const uint32_t t = 0U - (code >> 31);
            code += range & t;
            res = (res << 1) | (1U - (t & 1U));
        }
        return res;
    }
};

template <size_t NumBits>
struct BitTreeDecoder {
    std::array<uint16_t, (1ULL << NumBits)> probs;

    void Init() noexcept {
        probs.fill(kProbInitValue);
    }

    uint32_t Decode(RangeDecoder& rc) noexcept {
        uint32_t m = 1;
        for (size_t i = 0; i < NumBits; ++i) {
            m = (m << 1) | rc.DecodeBit(probs[m]);
        }
        return m - (1U << NumBits);
    }

    uint32_t ReverseDecode(RangeDecoder& rc) noexcept {
        uint32_t m = 1;
        uint32_t symbol = 0;
        for (size_t i = 0; i < NumBits; ++i) {
            const uint32_t bit = rc.DecodeBit(probs[m]);
            m = (m << 1) | bit;
            symbol |= (bit << i);
        }
        return symbol;
    }
};

uint32_t ReverseDecodeSlice(uint16_t* probs, uint32_t num_bits, RangeDecoder& rc) noexcept {
    uint32_t m = 1;
    uint32_t symbol = 0;
    for (uint32_t i = 0; i < num_bits; ++i) {
        const uint32_t bit = rc.DecodeBit(probs[m]);
        m = (m << 1) | bit;
        symbol |= (bit << i);
    }
    return symbol;
}

struct LenDecoder {
    uint16_t choice = kProbInitValue;
    uint16_t choice2 = kProbInitValue;
    std::array<BitTreeDecoder<3>, kNumPosStatesMax> low_coder;
    std::array<BitTreeDecoder<3>, kNumPosStatesMax> mid_coder;
    BitTreeDecoder<8> high_coder;

    void Init() noexcept {
        choice = kProbInitValue;
        choice2 = kProbInitValue;
        for (auto& c : low_coder) c.Init();
        for (auto& c : mid_coder) c.Init();
        high_coder.Init();
    }

    uint32_t Decode(RangeDecoder& rc, uint32_t pos_state) noexcept {
        if (rc.DecodeBit(choice) == 0) {
            return low_coder[pos_state].Decode(rc);
        }
        if (rc.DecodeBit(choice2) == 0) {
            return 8 + mid_coder[pos_state].Decode(rc);
        }
        return 16 + high_coder.Decode(rc);
    }
};

struct LzmaDecoderState {
    std::array<std::array<uint16_t, kNumPosStatesMax>, kNumStates> is_match;
    std::array<uint16_t, kNumStates> is_rep;
    std::array<uint16_t, kNumStates> is_rep_g0;
    std::array<uint16_t, kNumStates> is_rep_g1;
    std::array<uint16_t, kNumStates> is_rep_g2;
    std::array<std::array<uint16_t, kNumPosStatesMax>, kNumStates> is_rep0_long;

    std::array<BitTreeDecoder<6>, kNumLenToPosStates> pos_slot_decoder;
    std::array<uint16_t, kNumFullDistances - kEndPosModelIndex + 1> pos_decoders;
    BitTreeDecoder<kNumAlignBits> pos_align_decoder;

    LenDecoder len_decoder;
    LenDecoder rep_len_decoder;

    // Literal table: (1 << (lc + lp)) * 0x300 = 8 * 768 = 6144 probs
    std::array<uint16_t, (1ULL << (kLzmaLc + kLzmaLp)) * 0x300ULL> literal_probs;

    void Init() noexcept {
        for (auto& row : is_match) row.fill(kProbInitValue);
        is_rep.fill(kProbInitValue);
        is_rep_g0.fill(kProbInitValue);
        is_rep_g1.fill(kProbInitValue);
        is_rep_g2.fill(kProbInitValue);
        for (auto& row : is_rep0_long) row.fill(kProbInitValue);

        for (auto& d : pos_slot_decoder) d.Init();
        pos_decoders.fill(kProbInitValue);
        pos_align_decoder.Init();

        len_decoder.Init();
        rep_len_decoder.Init();
        literal_probs.fill(kProbInitValue);
    }

    uint8_t DecodeLiteral(RangeDecoder& rc, uint32_t state, uint8_t prev_byte, uint8_t match_byte, uint32_t pos) noexcept {
        const uint32_t lit_state =
            ((pos & ((1U << kLzmaLp) - 1U)) << kLzmaLc) |
            (static_cast<uint32_t>(prev_byte) >> (8U - kLzmaLc));
        uint16_t* probs = &literal_probs[static_cast<size_t>(lit_state) * 0x300ULL];

        uint32_t symbol = 1;
        if (state >= 7) {
            uint32_t match = match_byte;
            do {
                const uint32_t match_bit = (match >> 7) & 1U;
                match <<= 1;
                const uint32_t bit = rc.DecodeBit(probs[((1U + match_bit) << 8) + symbol]);
                symbol = (symbol << 1) | bit;
                if (match_bit != bit) {
                    break;
                }
            } while (symbol < 0x100U);
        }
        while (symbol < 0x100U) {
            symbol = (symbol << 1) | rc.DecodeBit(probs[symbol]);
        }
        return static_cast<uint8_t>(symbol - 0x100U);
    }
};

constexpr uint32_t UpdateStateLiteral(uint32_t state) noexcept {
    if (state < 4) return 0;
    if (state < 10) return state - 3;
    return state - 6;
}

constexpr uint32_t UpdateStateMatch(uint32_t state) noexcept {
    return (state < 7) ? 7 : 10;
}

constexpr uint32_t UpdateStateRep(uint32_t state) noexcept {
    return (state < 7) ? 8 : 11;
}

constexpr uint32_t UpdateStateShortRep(uint32_t state) noexcept {
    return (state < 7) ? 9 : 11;
}

} // namespace

std::optional<size_t> OutputSize(std::span<const uint8_t> wrapper) noexcept {
    if (wrapper.size() < kHeaderSize) {
        return std::nullopt;
    }
    const uint32_t raw_out = mem::ReadLe32(wrapper.data() + 8);
    const uint32_t out_size = (raw_out ^ 0x8A0568C1U) + 0x387C84A4U;
    return static_cast<size_t>(out_size);
}

DecodeResult Decode(std::span<const uint8_t> wrapper, size_t limit) noexcept {
    const auto maybe_out_size = OutputSize(wrapper);
    if (!maybe_out_size.has_value()) {
        return { {}, DecodeError::InvalidWrapper };
    }
    const size_t output_size = *maybe_out_size;
    const uint32_t raw_in = mem::ReadLe32(wrapper.data() + 12);
    const size_t input_size = static_cast<size_t>((raw_in ^ 0x91B06540U) - 0x41CF9040U);

    if (output_size == 0 || output_size > std::min(limit, kDictionarySize) ||
        input_size < 5 || input_size > wrapper.size() - kHeaderSize) {
        return { {}, DecodeError::InvalidWrapper };
    }

    RangeDecoder rc;
    if (!rc.Init(wrapper.subspan(kHeaderSize, input_size))) {
        return { {}, DecodeError::InvalidData };
    }

    auto* lzma = new (std::nothrow) LzmaDecoderState();
    if (!lzma) {
        return { {}, DecodeError::OutOfMemory };
    }
    lzma->Init();

    std::vector<uint8_t> out;
    try {
        out.resize(output_size);
    } catch (const std::bad_alloc&) {
        delete lzma;
        return { {}, DecodeError::OutOfMemory };
    }

    uint32_t state = 0;
    uint32_t rep0 = 0;
    uint32_t rep1 = 0;
    uint32_t rep2 = 0;
    uint32_t rep3 = 0;
    size_t out_pos = 0;
    constexpr uint32_t kPosStateMask = (1U << kLzmaPb) - 1U;

    while (out_pos < output_size) {
        if (rc.corrupted) {
            delete lzma;
            return { {}, DecodeError::InvalidData };
        }

        const uint32_t pos_state = static_cast<uint32_t>(out_pos) & kPosStateMask;
        if (rc.DecodeBit(lzma->is_match[state][pos_state]) == 0) {
            const uint8_t prev_byte = (out_pos > 0) ? out[out_pos - 1] : 0;
            uint8_t match_byte = 0;
            if (state >= 7) {
                const size_t dist = static_cast<size_t>(rep0) + 1;
                if (dist > out_pos) {
                    delete lzma;
                    return { {}, DecodeError::InvalidData };
                }
                match_byte = out[out_pos - dist];
            }
            out[out_pos] = lzma->DecodeLiteral(
                rc, state, prev_byte, match_byte, static_cast<uint32_t>(out_pos));
            ++out_pos;
            state = UpdateStateLiteral(state);
        } else {
            uint32_t len = 0;
            if (rc.DecodeBit(lzma->is_rep[state]) == 1) {
                if (rc.DecodeBit(lzma->is_rep_g0[state]) == 0) {
                    if (rc.DecodeBit(lzma->is_rep0_long[state][pos_state]) == 0) {
                        const size_t dist = static_cast<size_t>(rep0) + 1;
                        if (dist > out_pos) {
                            delete lzma;
                            return { {}, DecodeError::InvalidData };
                        }
                        state = UpdateStateShortRep(state);
                        out[out_pos] = out[out_pos - dist];
                        ++out_pos;
                        continue;
                    }
                } else {
                    uint32_t distance = 0;
                    if (rc.DecodeBit(lzma->is_rep_g1[state]) == 0) {
                        distance = rep1;
                    } else {
                        if (rc.DecodeBit(lzma->is_rep_g2[state]) == 0) {
                            distance = rep2;
                        } else {
                            distance = rep3;
                            rep3 = rep2;
                        }
                        rep2 = rep1;
                    }
                    rep1 = rep0;
                    rep0 = distance;
                }
                len = lzma->rep_len_decoder.Decode(rc, pos_state) + kMatchMinLen;
                state = UpdateStateRep(state);
            } else {
                rep3 = rep2;
                rep2 = rep1;
                rep1 = rep0;
                len = lzma->len_decoder.Decode(rc, pos_state) + kMatchMinLen;
                state = UpdateStateMatch(state);

                const uint32_t len_to_pos_state =
                    (len - kMatchMinLen < kNumLenToPosStates)
                        ? (len - kMatchMinLen)
                        : (kNumLenToPosStates - 1);
                const uint32_t pos_slot = lzma->pos_slot_decoder[len_to_pos_state].Decode(rc);
                if (pos_slot >= kStartPosModelIndex) {
                    const uint32_t num_direct_bits = (pos_slot >> 1) - 1;
                    rep0 = (2U | (pos_slot & 1U)) << num_direct_bits;
                    if (pos_slot < kEndPosModelIndex) {
                        uint16_t* probs = &lzma->pos_decoders[rep0 - pos_slot];
                        rep0 += ReverseDecodeSlice(probs, num_direct_bits, rc);
                    } else {
                        rep0 += rc.DecodeDirectBits(num_direct_bits - kNumAlignBits) << kNumAlignBits;
                        rep0 += lzma->pos_align_decoder.ReverseDecode(rc);
                        if (rep0 == 0xFFFFFFFFU) {
                            // End of stream marker encountered before reaching output_size
                            break;
                        }
                    }
                } else {
                    rep0 = pos_slot;
                }
            }

            if (rc.corrupted) {
                delete lzma;
                return { {}, DecodeError::InvalidData };
            }

            const size_t dist = static_cast<size_t>(rep0) + 1;
            if (dist > out_pos || dist > kDictionarySize) {
                delete lzma;
                return { {}, DecodeError::InvalidData };
            }

            // Note: A match at the end of a bounded stream must not exceed output_size
            // (or in standard LZMA without end-marker, matches fit within output_size;
            //  if len > remaining, clamp or check? Wait: let's check Zig's AccumBuffer behavior!)
            const size_t copy_len = std::min<size_t>(len, output_size - out_pos);
            for (size_t i = 0; i < copy_len; ++i) {
                out[out_pos] = out[out_pos - dist];
                ++out_pos;
            }
        }
    }

    // One final check: rc.Normalize() is only called lazily at the start of DecodeBit/DecodeDirectBits,
    // so rc.corrupted is only true if an actual symbol decode read past the end of the input slice.
    const bool ok = !rc.corrupted && (out_pos == output_size);
    delete lzma;

    if (!ok) {
        return { {}, DecodeError::InvalidData };
    }
    return { std::move(out), DecodeError::None };
}

} // namespace tpgate::compression
