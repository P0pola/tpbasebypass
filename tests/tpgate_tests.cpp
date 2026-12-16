#include "compression.hpp"
#include "decoder.hpp"
#include "dumps.hpp"
#include "fragments.hpp"
#include "hooks.hpp"
#include "pe.hpp"
#include "recipe.hpp"
#include "restore.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <random>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

int g_failures = 0;

#define EXPECT_TRUE(cond)                                                              \
    do {                                                                               \
        if (!(cond)) {                                                                 \
            std::fprintf(stderr, "[FAIL] %s:%d: %s\n", __FILE__, __LINE__, #cond);     \
            ++g_failures;                                                              \
        }                                                                              \
    } while (0)

#define EXPECT_EQ(a, b)                                                                \
    do {                                                                               \
        const auto _va = (a);                                                          \
        const auto _vb = (b);                                                          \
        if (!(_va == _vb)) {                                                           \
            std::fprintf(stderr, "[FAIL] %s:%d: %s == %s\n", __FILE__, __LINE__, #a, #b); \
            ++g_failures;                                                              \
        }                                                                              \
    } while (0)

void TestCompressionBoundedWrapper() {
    static constexpr uint8_t kWrapper[] = {
        0xf8, 0x57, 0x57, 0x57, 0x54, 0x02, 0x00, 0x00,
        0x9d, 0x15, 0x86, 0x4d, 0x09, 0xf5, 0x7f, 0xd0,
        0x00, 0x00, 0x6f, 0xfd, 0xfe, 0xb3, 0x5f, 0xa8, 0x00,
    };

    const auto res = tpgate::compression::Decode(kWrapper, 512);
    EXPECT_TRUE(static_cast<bool>(res));
    EXPECT_EQ(res.data.size(), static_cast<size_t>(512));
    for (uint8_t byte : res.data) {
        EXPECT_EQ(byte, static_cast<uint8_t>(0));
    }

    const auto err_limit = tpgate::compression::Decode(kWrapper, 511);
    EXPECT_EQ(err_limit.error, tpgate::compression::DecodeError::InvalidWrapper);

    const auto err_trunc = tpgate::compression::Decode(
        std::span<const uint8_t>(kWrapper, sizeof(kWrapper) - 1), 512);
    EXPECT_EQ(err_trunc.error, tpgate::compression::DecodeError::InvalidWrapper);
}

void TestDecoderKnownLanes() {
    std::array<uint8_t, tpgate::decoder::kBlockSize> block{};
    tpgate::mem::WriteLe32(block.data() + 0x18c, 0xd5881931U);
    tpgate::mem::WriteLe32(block.data() + 0x17c, 0xa366d5bfU);
    EXPECT_EQ(tpgate::decoder::DecodeLane(block.data(), 0), 0x252bd738U);
    EXPECT_EQ(tpgate::decoder::DecodeLane(block.data(), 63), 0x0000000eU);
}

void TestDumpsJsonSerialization() {
    const tpgate::dumps::ImportRecord records[] = {
        {
            .module_hash = 0x1234,
            .slot_rva = 64,
            .ordinal = 0,
            .name_hash = 0x5678,
            .name = "LoadLibraryA",
            .address = 0x9000,
        },
        {
            .module_hash = 0xabcd,
            .slot_rva = 72,
            .ordinal = 7,
        },
    };
    const std::string json = tpgate::dumps::SerializeImports(records);
    const std::string expected =
        "[{\"module_hash\":\"0x1234\",\"slot_rva\":64,\"name_hash\":\"0x5678\","
        "\"name\":\"LoadLibraryA\",\"address\":\"0x9000\"},"
        "{\"module_hash\":\"0xabcd\",\"slot_rva\":72,\"ordinal\":7}]";
    EXPECT_EQ(json, expected);
}

void TestHooksBlockedMatching() {
    constexpr std::string_view kSample[] = { "ACE-Base64.dll" };
    EXPECT_TRUE(tpgate::hooks::IsBlockedAscii("ACE-Base64.dll", kSample));
    EXPECT_TRUE(tpgate::hooks::IsBlockedAscii("C:\\Game\\AntiCheatExpert\\ace-base64.DLL", kSample));
    EXPECT_TRUE(!tpgate::hooks::IsBlockedAscii("not-ACE-Base64.dll", kSample));
    EXPECT_TRUE(!tpgate::hooks::IsBlockedAscii("ACE-Base64.dll.old", kSample));
    EXPECT_TRUE(!tpgate::hooks::IsBlockedAscii("PerfSight.dll", kSample));

    auto to_u16 = [](std::string_view s) {
        std::vector<uint16_t> out;
        for (unsigned char c : s) out.push_back(c);
        return out;
    };
    const auto ace_wide = to_u16("C:\\Game\\ACE-Base64.dll");
    const auto perfsight_wide = to_u16("PerfSight.dll");
    EXPECT_TRUE(tpgate::hooks::IsBlockedWide(ace_wide, kSample));
    EXPECT_TRUE(!tpgate::hooks::IsBlockedWide(perfsight_wide, kSample));
}

void TestFragmentsFindRun() {
    std::array<uint8_t, 128> image{};
    image[17] = 0xE8;
    tpgate::mem::WriteLe32(image.data() + 18, 80 - 22);

    const tpgate::fragments::Layout layout{
        .base = reinterpret_cast<uintptr_t>(image.data()),
        .tail = 80,
        .end = static_cast<uint32_t>(image.size()),
    };

    std::array<uint8_t, 41> data{};
    const tpgate::fragments::Record items[2] = {
        { .thunk = 80, .slot = 100, .continuation = 24, .size = 1 },
        { .thunk = 86, .slot = 108, .continuation = 40, .size = 1 },
    };
    for (size_t index = 0; index < 2; ++index) {
        const size_t start = 7 + index * 17;
        tpgate::mem::WriteLe32(data.data() + start, (items[index].thunk - 0x762105dfU) ^ 0x64d5e500U);
        tpgate::mem::WriteLe32(data.data() + start + 4, (items[index].slot + 0x26bb8505U) ^ 0x53820949U);
        tpgate::mem::WriteLe32(data.data() + start + 8, (items[index].continuation - 0x43734d1fU) ^ 0xbf362745U);
        tpgate::mem::WriteLe32(data.data() + start + 12, (items[index].size - 0x3e817d55U) ^ 0x9496cc41U);
        data[start + 16] = 0xC3;
    }

    const auto run = tpgate::fragments::FindRun(data, layout);
    EXPECT_TRUE(run.has_value());
    if (run.has_value()) {
        EXPECT_EQ(run->start, static_cast<size_t>(7));
        EXPECT_EQ(run->end, data.size());
        EXPECT_EQ(run->code_size, static_cast<size_t>(40));
    }

    image[17] = 0x90;
    EXPECT_TRUE(!tpgate::fragments::FindRun(data, layout).has_value());

    const auto item = tpgate::fragments::Record::Decode(data.data() + 7);
    EXPECT_TRUE(!item.Matches(tpgate::fragments::Layout{ .base = layout.base, .tail = 80, .end = 107 }, 1));
    EXPECT_TRUE(!item.Matches(layout, 0));
}

void RecipeTestEncoderPut(std::span<uint8_t> output, size_t index, uint32_t value) {
    const size_t start = (index / tpgate::decoder::kLaneCount) * tpgate::decoder::kBlockSize;
    uint8_t* block = output.data() + start;
    const uint8_t lane = static_cast<uint8_t>(index % tpgate::decoder::kLaneCount);
    const uint32_t original = tpgate::decoder::DecodeLane(block, lane);

    size_t offset = 0;
    for (; offset < tpgate::decoder::kBlockSize; offset += 4) {
        const uint32_t saved = tpgate::mem::ReadLe32(block + offset);
        tpgate::mem::WriteLe32(block + offset, saved ^ 1U);
        const bool changed = (tpgate::decoder::DecodeLane(block, lane) != original);
        tpgate::mem::WriteLe32(block + offset, saved);
        if (changed) {
            break;
        }
    }

    tpgate::mem::WriteLe32(block + offset, 0);
    for (uint32_t bit = 0; bit < 32; ++bit) {
        const uint32_t mask = 1U << bit;
        if (((tpgate::decoder::DecodeLane(block, lane) ^ value) & mask) != 0) {
            tpgate::mem::WriteLe32(
                block + offset,
                tpgate::mem::ReadLe32(block + offset) ^ mask);
        }
    }
}

void TestRecipeHeadersAndEmbeddedTable() {
    std::array<tpgate::recipe::Slot, 74> slots{};
    for (size_t i = 0; i < slots.size(); ++i) {
        slots[i] = tpgate::recipe::Slot{
            .rva = static_cast<uint32_t>(0x1000 + i * 8),
            .ordinal = (i == slots.size() - 1) ? 1U : 0U,
        };
    }
    const tpgate::recipe::TableView table{ .slots = slots, .groups = 1 };

    for (size_t header : { static_cast<size_t>(37), static_cast<size_t>(5 + slots.size()) }) {
        std::vector<uint8_t> output(11 * tpgate::decoder::kBlockSize, 0);
        if (header < tpgate::decoder::kLaneCount) {
            for (size_t i = 0; i < header; ++i) {
                RecipeTestEncoderPut(output, i, slots[slots.size() - header + i].rva);
            }
        } else {
            for (size_t i = 0; i < 4; ++i) {
                RecipeTestEncoderPut(output, i, 0xaabbccddU);
            }
            RecipeTestEncoderPut(output, 4, static_cast<uint32_t>(slots.size()));
            for (size_t i = 0; i < slots.size(); ++i) {
                RecipeTestEncoderPut(output, 5 + i, slots[i].rva);
            }
        }
        for (size_t i = 0; i < slots.size(); ++i) {
            const uint32_t record_words[8] = {
                static_cast<uint32_t>(i + 1), 0, slots[i].ordinal, slots[i].rva, 11, 0, 77, 14,
            };
            for (size_t field = 0; field < 8; ++field) {
                RecipeTestEncoderPut(
                    output,
                    header + i * tpgate::recipe::kFieldsPerRecord + field,
                    record_words[field]);
            }
        }

        const auto res = tpgate::recipe::DecodeAt(output, 0, table, true);
        EXPECT_EQ(res.error, tpgate::recipe::DecodeError::None);
        EXPECT_TRUE(res.decoded.has_value());
        if (res.decoded.has_value()) {
            EXPECT_EQ(res.decoded->records.size(), slots.size());
            for (size_t i = 0; i < slots.size(); ++i) {
                EXPECT_EQ(res.decoded->records[i].name_hash, static_cast<uint64_t>(i + 1));
                EXPECT_EQ(res.decoded->records[i].slot_rva, slots[i].rva);
                EXPECT_EQ(res.decoded->records[i].ordinal, slots[i].ordinal);
            }
        }

        if (header >= tpgate::decoder::kLaneCount) {
            RecipeTestEncoderPut(output, 4, static_cast<uint32_t>(slots.size() - 1));
            const auto bad = tpgate::recipe::DecodeAt(output, 0, table, true);
            EXPECT_TRUE(!bad.decoded.has_value());
        }
    }

    // Embedded table rejects truncated recipe
    std::vector<uint8_t> image(0x3000, 0);
    std::array<tpgate::pe::SectionHeader, 1> sections{};
    sections[0].virtual_address = 0x1000;
    sections[0].virtual_size = 0x1000;
    const size_t recipe_offset = 8 * tpgate::decoder::kBlockSize;
    std::vector<uint8_t> trunc_output(9 * tpgate::decoder::kBlockSize, 0);
    std::span<uint8_t> slice(trunc_output.data() + recipe_offset, trunc_output.size() - recipe_offset);
    RecipeTestEncoderPut(slice, 4, 60);
    for (size_t i = 0; i < 59; ++i) {
        const uint32_t rva = static_cast<uint32_t>(0x1000 + i * 8);
        RecipeTestEncoderPut(slice, 5 + i, rva);
        tpgate::mem::WriteLe64(image.data() + rva, tpgate::pe::kImportOrdinalFlag | 1ULL);
    }
    const auto trunc_res = tpgate::recipe::DecodeEmbeddedTable(
        reinterpret_cast<uintptr_t>(image.data()),
        static_cast<uint32_t>(image.size()),
        sections,
        trunc_output,
        recipe_offset);
    EXPECT_TRUE(!trunc_res.decoded.has_value());
}

void TestRestoreTextKeyAndEntries() {
    // 1. Recover text key across cipher blocks
    {
        constexpr uint64_t kSeed = 0x46173b4ae4ee35ceULL;
        constexpr uint64_t kStep = 0x4f6007dcdf78975aULL;
        constexpr uint32_t kCodeRva = 16;
        constexpr uint32_t kPaddingRva = kCodeRva + 512 * 8;
        std::vector<uint8_t> image(kPaddingRva + 24, 0);
        for (size_t i = 0; i < 3; ++i) {
            const uint64_t pad = kSeed + (kStep * (4096ULL + i));
            tpgate::mem::WriteLe64(image.data() + kPaddingRva + i * 8, pad ^ 0xccccccccccccccccULL);
        }
        const auto key = tpgate::restore::TextKeyFromPadding(
            reinterpret_cast<uintptr_t>(image.data()),
            tpgate::restore::ProtectedCode{ .rva = kCodeRva, .virtual_size = 512 * 8 + 24 },
            kPaddingRva,
            0xcc);
        EXPECT_TRUE(key.has_value());
        if (key.has_value()) {
            EXPECT_EQ(key->seed, kSeed);
            EXPECT_EQ(key->step, kStep);
        }
    }

    // 2. Two padding words at end of cipher block
    {
        constexpr uint64_t kSeed = 0x46173b4ae4ee35ceULL;
        constexpr uint64_t kStep = 0x4f6007dcdf78975aULL;
        constexpr uint32_t kPaddingRva = 510 * 8;
        std::vector<uint8_t> image(512 * 8, 0);
        for (size_t i = 0; i < 2; ++i) {
            tpgate::mem::WriteLe64(
                image.data() + kPaddingRva + i * 8,
                (kSeed + kStep * (510ULL + i)) ^ 0xccccccccccccccccULL);
        }
        const auto key = tpgate::restore::TextKeyFromPadding(
            reinterpret_cast<uintptr_t>(image.data()),
            tpgate::restore::ProtectedCode{ .rva = 0, .virtual_size = static_cast<uint32_t>(image.size()) },
            kPaddingRva,
            0xcc);
        EXPECT_TRUE(key.has_value());
        if (key.has_value()) {
            EXPECT_EQ(key->seed, kSeed);
            EXPECT_EQ(key->step, kStep);
        }
    }

    // 3. Protected code unwind coverage & sparse padding recovery
    {
        std::vector<uint8_t> image(0x9000, 0);
        std::memcpy(image.data(), "\x4d\x5a", 2);
        tpgate::mem::WriteLe32(image.data() + 0x3c, 0x80);
        tpgate::mem::WriteLe32(image.data() + 0x80, 0x4550);
        uint16_t sec_cnt = 2;
        uint16_t opt_sz = 0xf0;
        std::memcpy(image.data() + 0x86, &sec_cnt, 2);
        std::memcpy(image.data() + 0x94, &opt_sz, 2);
        tpgate::mem::WriteLe32(image.data() + 0xd0, static_cast<uint32_t>(image.size()));
        tpgate::mem::WriteLe32(image.data() + 0x120, 0x8000);
        tpgate::mem::WriteLe32(image.data() + 0x124, 36);

        auto* sections = reinterpret_cast<tpgate::pe::SectionHeader*>(image.data() + 0x188);
        sections[0].virtual_address = 0x1000;
        sections[0].virtual_size = 0x2000;
        sections[0].characteristics = tpgate::pe::kScnCntCode | tpgate::pe::kScnMemExecute;
        sections[1].virtual_address = 0x4000;
        sections[1].virtual_size = 0x4000;
        sections[1].characteristics = tpgate::pe::kScnCntCode | tpgate::pe::kScnMemExecute;

        const uint32_t entries[3][2] = { { 0x1000, 0x1029 }, { 0x1040, 0x1060 }, { 0x1f00, 0x1f20 } };
        for (size_t i = 0; i < 3; ++i) {
            tpgate::mem::WriteLe32(image.data() + 0x8000 + i * 12, entries[i][0]);
            tpgate::mem::WriteLe32(image.data() + 0x8004 + i * 12, entries[i][1]);
        }

        std::mt19937_64 rng(12345);
        for (size_t pos = 0x1000; pos < 0x3000; pos += 8) {
            tpgate::mem::WriteLe64(image.data() + pos, rng());
        }
        std::memset(image.data() + 0x1028, 0xcc, 16);
        std::memset(image.data() + 0x1200, 0xcc, 8);
        std::memset(image.data() + 0x1800, 0xcc, 8);

        constexpr uint64_t kSeed = 0x46173b4ae4ee35ceULL;
        constexpr uint64_t kStep = 0x4f6007dcdf78975aULL;
        for (size_t i = 0; i < 0x2000 / 8; ++i) {
            uint8_t* word = image.data() + 0x1000 + i * 8;
            const uint64_t pad = kSeed + kStep * ((i & 511ULL) + 4096ULL * (i >> 9));
            tpgate::mem::WriteLe64(word, tpgate::mem::ReadLe64(word) ^ pad);
        }

        const uintptr_t base = reinterpret_cast<uintptr_t>(image.data());
        const auto code = tpgate::restore::FindProtectedCode(base);
        EXPECT_TRUE(code.has_value());
        if (code.has_value()) {
            EXPECT_EQ(code->rva, 0x1000U);
            EXPECT_TRUE(!tpgate::restore::ScanTextKey(base, *code, true).key.has_value());
            const auto key_res = tpgate::restore::FindTextKey(base, *code);
            EXPECT_TRUE(key_res.key.has_value());
            if (key_res.key.has_value()) {
                EXPECT_EQ(key_res.key->seed, kSeed);
                EXPECT_EQ(key_res.key->step, kStep);
            }
        }
    }

    // 4. Original entry uses last valid candidate
    {
        constexpr uint32_t kCodeRva = 16;
        constexpr uint32_t kCodeSize = 96;
        constexpr uint32_t kTargetRva = kCodeRva + 40;
        std::vector<uint8_t> image(kCodeRva + kCodeSize, 0);
        const uintptr_t base = reinterpret_cast<uintptr_t>(image.data());
        const tpgate::restore::ProtectedCode code{ .rva = kCodeRva, .virtual_size = kCodeSize };

        EXPECT_TRUE(!tpgate::restore::FindOriginalEntry(base, code).has_value());

        for (uint32_t cand_rva : { kCodeRva, kCodeRva + kCodeSize - 20 }) {
            uint8_t* cand = image.data() + cand_rva;
            std::memcpy(cand, "\x48\x83\xec\x28\xe8", 5);
            tpgate::mem::WriteLe32(cand + 5, static_cast<uint32_t>(static_cast<int32_t>(kTargetRva) - static_cast<int32_t>(cand_rva + 9)));
            std::memcpy(cand + 9, "\x48\x83\xc4\x28\xe9", 5);
            tpgate::mem::WriteLe32(cand + 14, static_cast<uint32_t>(static_cast<int32_t>(kTargetRva) - static_cast<int32_t>(cand_rva + 18)));
            cand[18] = 0xcc;
            cand[19] = 0xcc;
        }
        EXPECT_EQ(tpgate::restore::FindOriginalEntry(base, code).value_or(0), kCodeRva + kCodeSize - 20);

        uint8_t* last = image.data() + kCodeRva + kCodeSize - 20;
        tpgate::mem::WriteLe32(last + 14, static_cast<uint32_t>(static_cast<int32_t>(kCodeRva + kCodeSize) - static_cast<int32_t>(kCodeRva + kCodeSize - 2)));
        EXPECT_EQ(tpgate::restore::FindOriginalEntry(base, code).value_or(0), kCodeRva);
    }

    // 5. TP6 entry is uncovered trampoline
    {
        std::vector<uint8_t> image(0x800, 0);
        const uintptr_t base = reinterpret_cast<uintptr_t>(image.data());
        const uintptr_t pe_hdr = base + 0x80;
        tpgate::mem::WriteLe32(image.data() + 0x3c, 0x80);
        uint16_t sec_cnt = 2;
        uint16_t opt_sz = 0xf0;
        std::memcpy(reinterpret_cast<void*>(pe_hdr + 6), &sec_cnt, 2);
        std::memcpy(reinterpret_cast<void*>(pe_hdr + 0x14), &opt_sz, 2);
        tpgate::mem::WriteLe32(reinterpret_cast<void*>(pe_hdr + 0x50), static_cast<uint32_t>(image.size()));
        tpgate::mem::WriteLe32(reinterpret_cast<void*>(pe_hdr + 0xa0), 0x280);
        tpgate::mem::WriteLe32(reinterpret_cast<void*>(pe_hdr + 0xa4), 12);

        auto* sections = reinterpret_cast<tpgate::pe::SectionHeader*>(pe_hdr + 0x108);
        sections[0].virtual_address = 0x300;
        sections[0].virtual_size = 0x100;
        sections[0].characteristics = tpgate::pe::kScnMemExecute;
        sections[1].virtual_address = 0x500;
        sections[1].virtual_size = 0x200;
        sections[1].characteristics = tpgate::pe::kScnMemExecute;

        for (uint32_t rva : { 0x520U, 0x5a0U }) {
            image[rva - 1] = 0x40;
            image[rva] = 0x68;
            image[rva + 5] = 0xe8;
            tpgate::mem::WriteLe32(image.data() + rva + 6, static_cast<uint32_t>(static_cast<int32_t>(0x600 - rva - 10)));
        }
        tpgate::mem::WriteLe32(image.data() + 0x280, 0x5a0);
        tpgate::mem::WriteLe32(image.data() + 0x284, 0x5b0);

        const tpgate::restore::ProtectedCode code{ .rva = 0x300, .virtual_size = 0x100 };
        EXPECT_EQ(tpgate::restore::FindTp6Entry(base, code).value_or(0), 0x520U);

        tpgate::mem::WriteLe32(image.data() + 0x280, 0x580);
        tpgate::mem::WriteLe32(image.data() + 0x284, 0x590);
        EXPECT_TRUE(!tpgate::restore::FindTp6Entry(base, code).has_value());

        image[0x51f] = 0;
        image[0x59f] = 0;
        image[0x6f5] = 0x40;
        image[0x6f6] = 0x68;
        image[0x6fb] = 0xe8;
        tpgate::mem::WriteLe32(image.data() + 0x6fc, static_cast<uint32_t>(-0x100));
        EXPECT_EQ(tpgate::restore::FindTp6Entry(base, code).value_or(0), 0x6f6U);

        sections[1].virtual_size = 11;
        image[0x500] = 0x40;
        image[0x501] = 0x68;
        image[0x506] = 0xe8;
        tpgate::mem::WriteLe32(image.data() + 0x507, static_cast<uint32_t>(-11));
        EXPECT_EQ(tpgate::restore::FindTp6Entry(base, code).value_or(0), 0x501U);
    }
}

} // namespace

int main() {
    TestCompressionBoundedWrapper();
    TestDecoderKnownLanes();
    TestDumpsJsonSerialization();
    TestHooksBlockedMatching();
    TestFragmentsFindRun();
    TestRecipeHeadersAndEmbeddedTable();
    TestRestoreTextKeyAndEntries();

    if (g_failures == 0) {
        std::printf("All TPGate C++ unit tests passed!\n");
        return 0;
    }
    std::fprintf(stderr, "%d test assertions failed.\n", g_failures);
    return 1;
}
