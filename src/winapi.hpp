#pragma once

#if defined(_WIN32)

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <Windows.h>
#include <Psapi.h>
#include <winternl.h>
#include <intrin.h>

namespace tpgate::winapi {

using NtProtectVirtualMemoryFn = NTSTATUS(NTAPI*)(
    HANDLE ProcessHandle,
    PVOID* BaseAddress,
    PSIZE_T RegionSize,
    ULONG NewAccessProtection,
    PULONG OldAccessProtection);

inline NTSTATUS ProtectVirtualMemory(
    PVOID* base_address,
    PSIZE_T region_size,
    ULONG new_protection,
    PULONG old_protection) noexcept {
    static NtProtectVirtualMemoryFn fn = []() -> NtProtectVirtualMemoryFn {
        HMODULE ntdll = ::GetModuleHandleW(L"ntdll.dll");
        if (!ntdll) return nullptr;
        return reinterpret_cast<NtProtectVirtualMemoryFn>(
            ::GetProcAddress(ntdll, "NtProtectVirtualMemory"));
    }();
    if (fn) {
        return fn(::GetCurrentProcess(), base_address, region_size, new_protection, old_protection);
    }
    DWORD old_dword = 0;
    if (::VirtualProtect(*base_address, *region_size, new_protection, &old_dword)) {
        if (old_protection) *old_protection = old_dword;
        return 0; // STATUS_SUCCESS
    }
    return static_cast<NTSTATUS>(0xC0000001L); // STATUS_UNSUCCESSFUL
}

// Minimal x64 PEB layout matching Windows x64 NT internals
struct PebPrefix {
    BYTE InheritedAddressSpace;
    BYTE ReadImageFileExecOptions;
    BYTE BeingDebugged;
    BYTE BitField;
    BYTE Padding0[4];
    PVOID Mutant;
    PVOID ImageBaseAddress;
    PPEB_LDR_DATA Ldr;
    PRTL_USER_PROCESS_PARAMETERS ProcessParameters;
};

inline PebPrefix* CurrentPeb() noexcept {
#if defined(_M_X64) || defined(__x86_64__)
    return reinterpret_cast<PebPrefix*>(__readgsqword(0x60));
#elif defined(_M_ARM64)
    return reinterpret_cast<PebPrefix*>(__readx18qword(0x60));
#else
    return reinterpret_cast<PebPrefix*>(::NtCurrentTeb()->ProcessEnvironmentBlock);
#endif
}

inline uintptr_t MainImageBase() noexcept {
    PebPrefix* peb = CurrentPeb();
    if (peb && peb->ImageBaseAddress) {
        return reinterpret_cast<uintptr_t>(peb->ImageBaseAddress);
    }
    return reinterpret_cast<uintptr_t>(::GetModuleHandleW(nullptr));
}

// RTL_USER_PROCESS_PARAMETERS standard handle slots on x64:
// StandardInput  @ +0x20
// StandardOutput @ +0x28
// StandardError  @ +0x30
inline HANDLE* StdoutSlot() noexcept {
    auto* params = reinterpret_cast<uint8_t*>(CurrentPeb()->ProcessParameters);
    return reinterpret_cast<HANDLE*>(params + 0x28);
}

inline HANDLE* StderrSlot() noexcept {
    auto* params = reinterpret_cast<uint8_t*>(CurrentPeb()->ProcessParameters);
    return reinterpret_cast<HANDLE*>(params + 0x30);
}

inline constexpr DWORD kFileShareAll = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

} // namespace tpgate::winapi

#endif // defined(_WIN32)
