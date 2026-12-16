#pragma once

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>

namespace tpgate::mem {

inline uint16_t ReadLe16(const void* ptr) noexcept {
    uint16_t v = 0;
    std::memcpy(&v, ptr, sizeof(v));
    return v;
}

inline uint32_t ReadLe32(const void* ptr) noexcept {
    uint32_t v = 0;
    std::memcpy(&v, ptr, sizeof(v));
    return v;
}

inline uint64_t ReadLe64(const void* ptr) noexcept {
    uint64_t v = 0;
    std::memcpy(&v, ptr, sizeof(v));
    return v;
}

inline int32_t ReadLeI32(const void* ptr) noexcept {
    return static_cast<int32_t>(ReadLe32(ptr));
}

inline uintptr_t ReadPtr(const void* ptr) noexcept {
    uintptr_t v = 0;
    std::memcpy(&v, ptr, sizeof(v));
    return v;
}

inline uint16_t ReadU16At(uintptr_t address) noexcept {
    return ReadLe16(reinterpret_cast<const void*>(address));
}

inline uint32_t ReadU32At(uintptr_t address) noexcept {
    return ReadLe32(reinterpret_cast<const void*>(address));
}

inline uint64_t ReadU64At(uintptr_t address) noexcept {
    return ReadLe64(reinterpret_cast<const void*>(address));
}

inline uintptr_t ReadPtrAt(uintptr_t address) noexcept {
    return ReadPtr(reinterpret_cast<const void*>(address));
}

inline void WriteLe32(void* ptr, uint32_t v) noexcept {
    std::memcpy(ptr, &v, sizeof(v));
}

inline void WriteLe64(void* ptr, uint64_t v) noexcept {
    std::memcpy(ptr, &v, sizeof(v));
}

inline void WritePtrAt(uintptr_t address, uintptr_t v) noexcept {
    std::memcpy(reinterpret_cast<void*>(address), &v, sizeof(v));
}

constexpr uintptr_t AlignBackward(uintptr_t value, uintptr_t alignment) noexcept {
    return value & ~(alignment - 1);
}

constexpr size_t AlignForward(size_t value, size_t alignment) noexcept {
    if (alignment == 0) return value;
    return (value + alignment - 1) & ~(alignment - 1);
}

constexpr char AsciiToLower(char c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

constexpr uint8_t AsciiToLower(uint8_t c) noexcept {
    return (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + ('a' - 'A')) : c;
}

inline std::string_view SliceToZero(const char* data, size_t max_len) noexcept {
    size_t len = 0;
    while (len < max_len && data[len] != '\0') {
        ++len;
    }
    return std::string_view(data, len);
}

} // namespace tpgate::mem

namespace tpgate::pe {

#pragma pack(push, 1)
struct SectionHeader {
    char name[8];
    uint32_t virtual_size;
    uint32_t virtual_address;
    uint32_t size_of_raw_data;
    uint32_t pointer_to_raw_data;
    uint32_t pointer_to_relocations;
    uint32_t pointer_to_linenumbers;
    uint16_t number_of_relocations;
    uint16_t number_of_linenumbers;
    uint32_t characteristics;
};
#pragma pack(pop)

static_assert(sizeof(SectionHeader) == 40, "COFF section header must be 40 bytes");

inline constexpr uint16_t kDosMagic = 0x5A4D;
inline constexpr uint32_t kPeSignature = 0x00004550;
inline constexpr uint16_t kPe32Magic = 0x010B;
inline constexpr uint16_t kPe32PlusMagic = 0x020B;

inline constexpr uint32_t kScnCntCode = 0x00000020;
inline constexpr uint32_t kScnMemExecute = 0x20000000;

inline constexpr uint64_t kImportOrdinalFlag = 1ULL << 63;
inline constexpr size_t kImportInvalidRunLimit = 64;
inline constexpr size_t kImportScoreSlots = 2048;

inline const SectionHeader* GetSections(uintptr_t pe_header) noexcept {
    const uint16_t optional_size = mem::ReadU16At(pe_header + 0x14);
    return reinterpret_cast<const SectionHeader*>(pe_header + 0x18 + optional_size);
}

} // namespace tpgate::pe
