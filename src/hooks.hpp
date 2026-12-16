#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#endif

namespace tpgate::hooks {

enum class PatchError {
    None = 0,
    OutOfMemory,
    ModuleEnumerationFailed,
    HookProtectionFailed,
    FragmentRestoreFailed,
};

const char* ErrorName(PatchError err) noexcept;

struct Options {
    void* self = nullptr;
    uintptr_t base = 0;
    std::span<const std::string_view> blocked_libraries;
};

void Initialize(const Options& options) noexcept;

uintptr_t Redirect(uintptr_t address) noexcept;

PatchError PatchLoaded() noexcept;

bool IsBlockedAscii(std::string_view path, std::span<const std::string_view> names) noexcept;

bool IsBlockedWide(std::span<const uint16_t> path, std::span<const std::string_view> names) noexcept;

#if defined(_WIN32)
HMODULE WINAPI HookLoadLibraryA(LPCSTR name) noexcept;
HMODULE WINAPI HookLoadLibraryW(LPCWSTR name) noexcept;
HMODULE WINAPI HookLoadLibraryExA(LPCSTR name, HANDLE file, DWORD flags) noexcept;
HMODULE WINAPI HookLoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags) noexcept;
FARPROC WINAPI HookGetProcAddress(HMODULE module, LPCSTR name) noexcept;
BOOL WINAPI HookFreeLibrary(HMODULE module) noexcept;
#endif

} // namespace tpgate::hooks
