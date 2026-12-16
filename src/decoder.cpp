#include "decoder.hpp"
#include "pe.hpp"

namespace tpgate::decoder {

namespace {

inline uint32_t Read(const uint8_t* block, size_t offset) noexcept {
    return mem::ReadLe32(block + offset);
}

} // namespace

uint32_t DecodeLane(const uint8_t* block, uint8_t lane) noexcept {
    switch (lane & 0x3FU) {
        case 0: return (((Read(block, 0x18c) ^ 0xd5c31f79U) - 0x0a9099e4U) ^ 0xd091bb5cU);
        case 1: return ((((Read(block, 0x120) ^ 0xa1e24bbaU) + 0x3895afe1U) ^ 0xe9d30005U) + 0x07f84821U);
        case 2: return ((((Read(block, 0x0fc) - 0x3039cd1aU) ^ 0x474ba8c4U) - 0x73e959dbU) ^ 0x18f86863U);
        case 3: return ((((Read(block, 0x264) ^ 0xf702ef59U) - 0x00e7e91cU) ^ 0xf51f2ae7U) - 0x01d287f0U);
        case 4: return ((((Read(block, 0x378) ^ 0xfb2a0137U) - 0x07873b4dU) ^ 0xb9d09511U) + 0x285954a1U);
        case 5: return ((((Read(block, 0x1e0) ^ 0xccdf2e5cU) - 0x33af55a7U) ^ 0x7c419418U) - 0x1c1fe652U);
        case 6: return ((Read(block, 0x354) - 0x1cca797aU) ^ 0x4e935860U);
        case 7: return ((((Read(block, 0x1b8) ^ 0xf5a14babU) + 0x1f1f2b53U) ^ 0xcace1969U) + 0x5c3877f9U);
        case 8: return (((Read(block, 0x22c) - 0x5c7dc380U) ^ 0xc5616a35U) + 0x582160b4U);
        case 9: return ((Read(block, 0x1f4) + 0x523e69a5U) ^ 0x77371607U);
        case 10: return ((Read(block, 0x0a8) - 0x7989c8eeU) ^ 0xc25da2f3U);
        case 11: return ((Read(block, 0x1c4) - 0x2bd2e412U) ^ 0xe742fb8dU);
        case 12: return ((((Read(block, 0x070) ^ 0x51097330U) - 0x08263282U) ^ 0xcc1a8959U) + 0x4b409059U);
        case 13: return ((((Read(block, 0x0b8) ^ 0x18dda0c9U) - 0x262c5564U) ^ 0x0bd1e364U) - 0x20a8813eU);
        case 14: return ((((Read(block, 0x224) ^ 0x200bfa47U) - 0x4e1fb61fU) ^ 0xd268409aU) + 0x2d31de37U);
        case 15: return ((((Read(block, 0x334) ^ 0x08d17554U) - 0x7d973e48U) ^ 0xf341c081U) + 0x3c7ae112U);
        case 16: return ((((Read(block, 0x3a4) ^ 0x35d0430cU) + 0x61add0abU) ^ 0x203ac303U) + 0x70518ce6U);
        case 17: return ((((Read(block, 0x32c) ^ 0x2fd6e208U) - 0x095436bfU) ^ 0xcb92388eU) + 0x0d1c8509U);
        case 18: return ((((Read(block, 0x08c) - 0x7cd15133U) ^ 0x7211efeaU) + 0x753ec6fcU) ^ 0x7d61330bU);
        case 19: return ((((Read(block, 0x3b8) ^ 0xc1332568U) + 0x14418cb9U) ^ 0xb598eef6U) + 0x34be0e68U);
        case 20: return ((Read(block, 0x10c) - 0x00b8b573U) ^ 0x5c04f5e2U);
        case 21: return ((((Read(block, 0x04c) ^ 0x1e76a1c5U) - 0x5b255ff0U) ^ 0x29a0ec27U) + 0x4a0f4f94U);
        case 22: return (((Read(block, 0x0cc) ^ 0x92e195f8U) + 0x442ec989U) ^ 0x7f94c950U);
        case 23: return (((Read(block, 0x090) ^ 0x394bbd52U) - 0x64b8b22bU) ^ 0xe0732c88U);
        case 24: return ((((Read(block, 0x078) ^ 0xd2229f23U) + 0x414de9c5U) ^ 0xd23d2d63U) + 0x3facf642U);
        case 25: return ((((Read(block, 0x2c4) + 0x1bedc3aaU) ^ 0x69a48341U) - 0x4d094ed9U) ^ 0xf0a8b109U);
        case 26: return ((Read(block, 0x3c8) - 0x2876763cU) ^ 0xed3bddffU);
        case 27: return (((Read(block, 0x09c) - 0x41ec0f84U) ^ 0x1cd3a3c8U) + 0x3cff2ee5U);
        case 28: return ((((Read(block, 0x0c0) - 0x551b54a4U) ^ 0x4118a30aU) - 0x02f03f96U) ^ 0xd7393ee6U);
        case 29: return ((((Read(block, 0x2e4) + 0x121bc76bU) ^ 0x03774cdaU) + 0x3e57a703U) ^ 0x4cc1c54aU);
        case 30: return ((((Read(block, 0x0dc) ^ 0xd9352f6aU) + 0x325410e1U) ^ 0xe8490ddcU) + 0x59988939U);
        case 31: return ((((Read(block, 0x358) ^ 0x79297527U) - 0x389a28e1U) ^ 0x9db51a85U) + 0x0b83f7e3U);
        case 32: return ((Read(block, 0x0e4) + 0x34d6c9f6U) ^ 0x9ffa9a87U);
        case 33: return ((((Read(block, 0x350) ^ 0xeacd3439U) - 0x44674d81U) ^ 0x8cbaafb3U) - 0x67ce9d58U);
        case 34: return (((Read(block, 0x1f8) ^ 0x646f1d40U) - 0x6fe08b48U) ^ 0x492cbef1U);
        case 35: return ((((Read(block, 0x348) + 0x6ea33dadU) ^ 0x3543f2bcU) + 0x6164e623U) ^ 0x8fc23a81U);
        case 36: return (((Read(block, 0x248) - 0x5a4ea31eU) ^ 0x6ab5994eU) - 0x136b2fddU);
        case 37: return ((((Read(block, 0x318) ^ 0xef1b52e6U) - 0x5b396fbaU) ^ 0xc77780f0U) - 0x683cb1beU);
        case 38: return ((((Read(block, 0x290) ^ 0x6518b459U) - 0x6e61929cU) ^ 0x278946b0U) + 0x2141888bU);
        case 39: return ((((Read(block, 0x1fc) - 0x564dab75U) ^ 0xba19b463U) + 0x030c0399U) ^ 0x6325d30eU);
        case 40: return (((Read(block, 0x3f8) - 0x6fa56696U) ^ 0x262610f3U) - 0x2984c787U);
        case 41: return ((((Read(block, 0x20c) ^ 0x2a67f49fU) + 0x61301610U) ^ 0x874df295U) - 0x232785b8U);
        case 42: return (((Read(block, 0x338) ^ 0x5718a361U) + 0x43dbc0caU) ^ 0x9a1b7d08U);
        case 43: return (((Read(block, 0x3b0) ^ 0xbf86dcd7U) - 0x67c2bccaU) ^ 0x87a3b97cU);
        case 44: return ((((Read(block, 0x0d4) + 0x1661524dU) ^ 0x1575515dU) - 0x478dbd93U) ^ 0x7356b1bbU);
        case 45: return (((Read(block, 0x280) ^ 0x27023ee8U) - 0x78bb2db4U) ^ 0x8168599cU);
        case 46: return ((((Read(block, 0x1e8) ^ 0x8bed7368U) + 0x762f30baU) ^ 0x7664b5a7U) - 0x2c97423eU);
        case 47: return ((((Read(block, 0x3dc) ^ 0x71535cf8U) + 0x2542b33cU) ^ 0x14034fbbU) - 0x7294e430U);
        case 48: return ((((Read(block, 0x0e0) ^ 0xfadc6788U) + 0x09c10c2eU) ^ 0x7fa09780U) - 0x1b4d989dU);
        case 49: return ((((Read(block, 0x308) ^ 0xd13ac8b8U) - 0x05e331d6U) ^ 0xc660883fU) - 0x08c904faU);
        case 50: return ((((Read(block, 0x170) ^ 0x58a2c06cU) + 0x159d967eU) ^ 0xadf500adU) + 0x219d3943U);
        case 51: return ((((Read(block, 0x054) + 0x332eb65cU) ^ 0x0b8905b4U) + 0x4286ddf1U) ^ 0xdb1aa208U);
        case 52: return ((((Read(block, 0x2bc) ^ 0x220c0724U) - 0x16dfcc98U) ^ 0xbffc21b1U) - 0x6e7122f0U);
        case 53: return ((((Read(block, 0x344) ^ 0x25420afcU) + 0x1869325bU) ^ 0x43889687U) + 0x048404a2U);
        case 54: return (((Read(block, 0x30c) - 0x13dac708U) ^ 0x13dec24bU) - 0x22d56381U);
        case 55: return ((((Read(block, 0x36c) ^ 0x251bc1f6U) - 0x0212714eU) ^ 0x8cc3a36cU) + 0x5f63bd73U);
        case 56: return ((((Read(block, 0x3bc) ^ 0x704c7830U) - 0x60c0feb3U) ^ 0x88afd714U) + 0x259fc0b8U);
        case 57: return (((Read(block, 0x320) ^ 0x66dce437U) + 0x59479f7fU) ^ 0x3315c9dcU);
        case 58: return (((Read(block, 0x23c) ^ 0x0a5c5094U) - 0x00992fbdU) ^ 0x13728d90U);
        case 59: return (((Read(block, 0x134) - 0x3d6d8755U) ^ 0xae2c38bbU) - 0x40c1b904U);
        case 60: return (((Read(block, 0x3a8) + 0x2d3206a5U) ^ 0xf7e413e3U) - 0x6ad203b6U);
        case 61: return ((((Read(block, 0x2d4) ^ 0x7da944f1U) + 0x0c4613a1U) ^ 0xf1dd92d7U) - 0x4d448df1U);
        case 62: return (((Read(block, 0x0b0) + 0x1cbdfaecU) ^ 0xdd3385cdU) - 0x7d3fa930U);
        case 63: return (((Read(block, 0x17c) ^ 0x1c77c8a0U) - 0x670b3ef8U) ^ 0x5805de29U);
        default: return 0;
    }
}

void DecodeBlock(const uint8_t* block, uint32_t (&output)[kLaneCount]) noexcept {
    for (size_t lane = 0; lane < kLaneCount; ++lane) {
        output[lane] = DecodeLane(block, static_cast<uint8_t>(lane));
    }
}

} // namespace tpgate::decoder
