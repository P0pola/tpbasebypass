#include "interceptor.hpp"
#include "config.hpp"
#include "log.hpp"
#include "pe.hpp"
#include "winapi.hpp"

#include <cstring>

namespace tpgate::interceptor {

namespace {

#if defined(_WIN32)
constexpr uintptr_t kPageSize = 4096;

NTSTATUS ProtectPage(uintptr_t address, size_t length, ULONG protection, ULONG* old) noexcept {
    PVOID base = reinterpret_cast<PVOID>(address);
    SIZE_T size = length;
    return winapi::ProtectVirtualMemory(&base, &size, protection, old);
}

void RestoreProtection(uintptr_t address, ULONG original) noexcept {
    ULONG ignored = 0;
    const NTSTATUS status = ProtectPage(address, kPageSize, original, &ignored);
    if (status != 0) {
        TPGATE_LOG_WARN("entry protection restore failed: NTSTATUS 0x%lx", static_cast<unsigned long>(status));
    }
}
#endif

} // namespace

ReplaceError Replace(uintptr_t address, const void* replacement) noexcept {
    uint8_t bytes[kReplacementSize];
    // mov rax, imm64 ; jmp rax
    bytes[0] = 0x48;
    bytes[1] = 0xB8;
    mem::WriteLe64(bytes + 2, static_cast<uint64_t>(reinterpret_cast<uintptr_t>(replacement)));
    bytes[10] = 0xFF;
    bytes[11] = 0xE0;

#if defined(_WIN32)
    const uintptr_t start = mem::AlignBackward(address, kPageSize);
    const uintptr_t end = mem::AlignForward(address + kReplacementSize, kPageSize);

    ULONG first_old = 0;
    const NTSTATUS status = ProtectPage(start, kPageSize, PAGE_EXECUTE_READWRITE, &first_old);
    if (status != 0) {
        TPGATE_LOG_ERR("entry protection failed: NTSTATUS 0x%lx", static_cast<unsigned long>(status));
        return ReplaceError::ProtectionFailed;
    }

    ULONG second_old = 0;
    if (end > start + kPageSize) {
        const NTSTATUS second_status = ProtectPage(start + kPageSize, kPageSize, PAGE_EXECUTE_READWRITE, &second_old);
        if (second_status != 0) {
            TPGATE_LOG_ERR("entry protection failed: NTSTATUS 0x%lx", static_cast<unsigned long>(second_status));
            RestoreProtection(start, first_old);
            return ReplaceError::ProtectionFailed;
        }
    }

    std::memcpy(reinterpret_cast<void*>(address), bytes, kReplacementSize);
    ::FlushInstructionCache(::GetCurrentProcess(), reinterpret_cast<const void*>(address), kReplacementSize);

    if (end > start + kPageSize) {
        RestoreProtection(start + kPageSize, second_old);
    }
    RestoreProtection(start, first_old);
    return ReplaceError::None;
#else
    std::memcpy(reinterpret_cast<void*>(address), bytes, kReplacementSize);
    return ReplaceError::None;
#endif
}

} // namespace tpgate::interceptor
