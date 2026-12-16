#include "fragments.hpp"
#include "compression.hpp"
#include "config.hpp"
#include "interceptor.hpp"
#include "log.hpp"
#include "pe.hpp"
#include "winapi.hpp"

#include <cstring>

namespace tpgate::fragments {

const char* ErrorName(RestoreError err) noexcept {
    switch (err) {
        case RestoreError::None: return "None";
        case RestoreError::OutOfMemory: return "OutOfMemory";
        case RestoreError::FragmentAllocationFailed: return "FragmentAllocationFailed";
        case RestoreError::FragmentCodeProtectionFailed: return "FragmentCodeProtectionFailed";
        case RestoreError::FragmentTailProtectionFailed: return "FragmentTailProtectionFailed";
        default: return "UnknownFragmentError";
    }
}

Record Record::Decode(const uint8_t* bytes) noexcept {
    return Record{
        .thunk = (mem::ReadLe32(bytes) ^ 0x64D5E500U) + 0x762105DFU,
        .slot = (mem::ReadLe32(bytes + 4) ^ 0x53820949U) - 0x26BB8505U,
        .continuation = (mem::ReadLe32(bytes + 8) ^ 0xBF362745U) + 0x43734D1FU,
        .size = (mem::ReadLe32(bytes + 12) ^ 0x9496CC41U) + 0x3E817D55U,
    };
}

bool Record::Matches(const Layout& layout, size_t remaining) const noexcept {
    if (thunk < layout.tail || static_cast<uint64_t>(thunk) + 6 > layout.end ||
        slot < layout.tail || static_cast<uint64_t>(slot) + 8 > layout.end ||
        size == 0 || size > remaining) {
        return false;
    }
    if (continuation == 0) {
        return true;
    }
    return continuation >= 5 && continuation < layout.tail;
}

bool Record::ReferencesCall(const Layout& layout) const noexcept {
    // The continuation skips junk bytes after the call
    for (uint32_t distance = 5; distance < 17; ++distance) {
        if (continuation < distance) {
            break;
        }
        const uint32_t call_rva = continuation - distance;
        const uintptr_t call = layout.base + call_rva;
        if (*reinterpret_cast<const uint8_t*>(call) == 0xE8 &&
            static_cast<uint32_t>(call_rva + 5U + mem::ReadU32At(call + 1)) == thunk) {
            return true;
        }
    }
    return false;
}

std::optional<Run> FindRun(std::span<const uint8_t> data, const Layout& layout) noexcept {
    for (size_t start = 0; start + 16 <= data.size(); ++start) {
        size_t offset = start;
        size_t code_size = 0;
        bool matched_call = false;
        while (offset + 16 <= data.size()) {
            const Record item = Record::Decode(data.data() + offset);
            if (!item.Matches(layout, data.size() - offset - 16)) {
                break;
            }
            matched_call = matched_call || item.ReferencesCall(layout);
            code_size += static_cast<size_t>(item.size) + 19;
            offset += 16 + static_cast<size_t>(item.size);
        }
        if (matched_call) {
            return Run{ .start = start, .end = offset, .code_size = code_size };
        }
    }
    return std::nullopt;
}

namespace {

#if defined(_WIN32)
RestoreError RestoreRun(std::span<const uint8_t> data, const Run& run, const Layout& layout) noexcept {
    void* allocation = ::VirtualAlloc(nullptr, run.code_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!allocation) {
        TPGATE_LOG_ERR("native fragment allocation failed: Win32 %lu", ::GetLastError());
        return RestoreError::FragmentAllocationFailed;
    }

    auto* code = static_cast<uint8_t*>(allocation);
    size_t offset = run.start;
    size_t cursor = 0;
    while (offset < run.end) {
        const Record item = Record::Decode(data.data() + offset);
        // lea rsp, [rsp + 8]
        std::memcpy(code + cursor, "\x48\x8d\x64\x24\x08", 5);
        std::memcpy(code + cursor + 5, data.data() + offset + 16, item.size);
        const size_t jump = cursor + 5 + item.size;
        // jmp qword ptr [rip + 0]
        std::memcpy(code + jump, "\xff\x25\x00\x00\x00\x00", 6);
        mem::WriteLe64(code + jump + 6, static_cast<uint64_t>(layout.base + item.continuation));
        cursor += static_cast<size_t>(item.size) + 19;
        offset += 16 + static_cast<size_t>(item.size);
    }

    DWORD old_protect = 0;
    if (!::VirtualProtect(allocation, run.code_size, PAGE_EXECUTE_READ, &old_protect)) {
        TPGATE_LOG_ERR("native fragment code protection failed: Win32 %lu", ::GetLastError());
        ::VirtualFree(allocation, 0, MEM_RELEASE);
        return RestoreError::FragmentCodeProtectionFailed;
    }

    auto* tail_ptr = reinterpret_cast<uint8_t*>(layout.base + layout.tail);
    const size_t tail_len = static_cast<size_t>(layout.end - layout.tail);
    if (!::VirtualProtect(tail_ptr, tail_len, PAGE_EXECUTE_READWRITE, &old_protect)) {
        TPGATE_LOG_ERR("native fragment tail protection failed: Win32 %lu", ::GetLastError());
        ::VirtualFree(allocation, 0, MEM_RELEASE);
        return RestoreError::FragmentTailProtectionFailed;
    }

    offset = run.start;
    cursor = 0;
    while (offset < run.end) {
        const Record item = Record::Decode(data.data() + offset);
        auto* thunk = reinterpret_cast<uint8_t*>(layout.base + item.thunk);
        thunk[0] = 0xFF;
        thunk[1] = 0x25;
        mem::WriteLe32(thunk + 2, item.slot - (item.thunk + 6U));
        mem::WritePtrAt(layout.base + item.slot, reinterpret_cast<uintptr_t>(allocation) + cursor);
        cursor += static_cast<size_t>(item.size) + 19;
        offset += 16 + static_cast<size_t>(item.size);
    }

    DWORD ignored = 0;
    if (!::VirtualProtect(tail_ptr, tail_len, old_protect, &ignored)) {
        TPGATE_LOG_WARN("native fragment tail protection restore failed: Win32 %lu", ::GetLastError());
    }

    const HANDLE process = ::GetCurrentProcess();
    if (!::FlushInstructionCache(process, allocation, run.code_size)) {
        TPGATE_LOG_WARN("native fragment code cache flush failed: Win32 %lu", ::GetLastError());
    }
    if (!::FlushInstructionCache(process, tail_ptr, tail_len)) {
        TPGATE_LOG_WARN("native fragment tail cache flush failed: Win32 %lu", ::GetLastError());
    }

    TPGATE_LOG_DEBUG(
        "restored native fragments in module 0x%llx, %zu bytes",
        static_cast<unsigned long long>(layout.base),
        run.code_size);
    return RestoreError::None;
}

RestoreError RestorePayload(const Layout& layout, uintptr_t main_base) noexcept {
    const uintptr_t pe_hdr = main_base + mem::ReadU32At(main_base + 0x3C);
    const uint32_t entry = mem::ReadU32At(pe_hdr + 0x28);
    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    const auto* sections = pe::GetSections(pe_hdr);

    for (uint16_t i = 0; i < section_count; ++i) {
        const auto& section = sections[i];
        if (entry < section.virtual_address ||
            static_cast<uint64_t>(entry) >= static_cast<uint64_t>(section.virtual_address) + section.virtual_size) {
            continue;
        }

        const auto* bytes = reinterpret_cast<const uint8_t*>(main_base + section.virtual_address);
        const size_t len = section.virtual_size;
        for (size_t cursor = 2; cursor + 3 <= len; ++cursor) {
            if (bytes[cursor] != 'W' || bytes[cursor + 1] != 'W' || bytes[cursor + 2] != 'T') {
                continue;
            }
            const size_t start = cursor - 2;
            if (len - start < compression::kHeaderSize) {
                continue;
            }
            const uintptr_t address = main_base + section.virtual_address + start;
            const bool exact_magic =
                std::memcmp(bytes + start, compression::kMagic, sizeof(compression::kMagic)) == 0;
            const bool overlapped_by_entry =
                (address >= main_base + entry) &&
                (address + 2 <= main_base + entry + interceptor::kReplacementSize);
            if (!exact_magic && !overlapped_by_entry) {
                continue;
            }

            auto decoded = compression::Decode(
                std::span<const uint8_t>(bytes + start, len - start),
                compression::kDictionarySize);
            if (!decoded) {
                if (decoded.error == compression::DecodeError::OutOfMemory) {
                    return RestoreError::OutOfMemory;
                }
                continue;
            }

            if (const auto run = FindRun(decoded.data, layout); run.has_value()) {
                return RestoreRun(decoded.data, *run, layout);
            }
        }
    }

    TPGATE_LOG_DEBUG("no native fragment payload for module 0x%llx", static_cast<unsigned long long>(layout.base));
    return RestoreError::None;
}
#endif // defined(_WIN32)

} // namespace

RestoreError Restore(void* module_handle, uintptr_t main_base) noexcept {
#if defined(_WIN32)
    if (!module_handle) {
        return RestoreError::None;
    }
    const uintptr_t base = reinterpret_cast<uintptr_t>(module_handle);
    if (mem::ReadU16At(base) != pe::kDosMagic) {
        return RestoreError::None;
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature) {
        return RestoreError::None;
    }
    const uint16_t section_count = mem::ReadU16At(pe_hdr + 6);
    const auto* sections = pe::GetSections(pe_hdr);

    for (uint16_t i = 0; i < section_count; ++i) {
        const auto& section = sections[i];
        if (std::memcmp(section.name, ".tvm0", 5) != 0 ||
            section.virtual_size <= section.size_of_raw_data) {
            continue;
        }
        const Layout layout{
            .base = base,
            .tail = section.virtual_address + section.size_of_raw_data,
            .end = section.virtual_address + section.virtual_size,
        };
        const auto* tail_bytes = reinterpret_cast<const uint8_t*>(base + layout.tail);
        const size_t tail_len = static_cast<size_t>(layout.end - layout.tail);

        bool already_restored = false;
        for (size_t j = 0; j + 1 < tail_len; ++j) {
            if (tail_bytes[j] == 0xFF && tail_bytes[j + 1] == 0x25) {
                already_restored = true;
                break;
            }
        }
        if (already_restored) {
            continue;
        }

        TPGATE_LOG_DEBUG(
            "module 0x%llx .tvm0 RVA 0x%x, missing 0x%zx bytes",
            static_cast<unsigned long long>(base),
            section.virtual_address,
            tail_len);
        const RestoreError err = RestorePayload(layout, main_base);
        if (err != RestoreError::None) {
            return err;
        }
    }
    return RestoreError::None;
#else
    (void)module_handle;
    (void)main_base;
    return RestoreError::None;
#endif
}

} // namespace tpgate::fragments
