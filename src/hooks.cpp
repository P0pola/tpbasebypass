#include "hooks.hpp"
#include "config.hpp"
#include "fragments.hpp"
#include "log.hpp"
#include "pe.hpp"
#include "winapi.hpp"

#include <array>
#include <cstring>
#include <vector>

namespace tpgate::hooks {

const char* ErrorName(PatchError err) noexcept {
    switch (err) {
        case PatchError::None: return "None";
        case PatchError::OutOfMemory: return "OutOfMemory";
        case PatchError::ModuleEnumerationFailed: return "ModuleEnumerationFailed";
        case PatchError::HookProtectionFailed: return "HookProtectionFailed";
        case PatchError::FragmentRestoreFailed: return "FragmentRestoreFailed";
        default: return "UnknownHookError";
    }
}

bool IsBlockedAscii(std::string_view path, std::span<const std::string_view> names) noexcept {
    for (std::string_view name : names) {
        if (path.size() < name.size()) {
            continue;
        }
        const size_t start = path.size() - name.size();
        if (start != 0 && path[start - 1] != '\\' && path[start - 1] != '/') {
            continue;
        }
        bool matched = true;
        for (size_t i = 0; i < name.size(); ++i) {
            if (mem::AsciiToLower(path[start + i]) != mem::AsciiToLower(name[i])) {
                matched = false;
                break;
            }
        }
        if (matched) {
            return true;
        }
    }
    return false;
}

bool IsBlockedWide(std::span<const uint16_t> path, std::span<const std::string_view> names) noexcept {
    for (std::string_view name : names) {
        if (path.size() < name.size()) {
            continue;
        }
        const size_t start = path.size() - name.size();
        if (start != 0 && path[start - 1] != '\\' && path[start - 1] != '/') {
            continue;
        }
        bool matched = true;
        for (size_t i = 0; i < name.size(); ++i) {
            const uint16_t wide = path[start + i];
            if (wide > 0x7FU ||
                mem::AsciiToLower(static_cast<uint8_t>(wide)) !=
                    mem::AsciiToLower(static_cast<uint8_t>(name[i]))) {
                matched = false;
                break;
            }
        }
        if (matched) {
            return true;
        }
    }
    return false;
}

namespace {

#if defined(_WIN32)
constexpr const char* kLoadNames[6] = {
    "LoadLibraryA",
    "LoadLibraryW",
    "LoadLibraryExA",
    "LoadLibraryExW",
    "GetProcAddress",
    "FreeLibrary",
};

HMODULE g_self = nullptr;
uintptr_t g_main_base = 0;
std::span<const std::string_view> g_blocked_libraries;

SRWLOCK g_patch_lock = SRWLOCK_INIT;
std::array<std::array<uintptr_t, 6>, 2> g_original_addresses{};
std::array<HMODULE, 3> g_loader_modules{};

void InitializeLoader(const wchar_t* library_wide, const char* library_ascii, size_t library_index) noexcept {
    HMODULE handle = ::GetModuleHandleW(library_wide);
    if (!handle) {
        TPGATE_LOG_ERR("loader module %s not present", library_ascii);
        return;
    }
    g_loader_modules[library_index] = handle;
    if (library_index >= g_original_addresses.size()) {
        return;
    }
    for (size_t i = 0; i < 6; ++i) {
        FARPROC addr = ::GetProcAddress(handle, kLoadNames[i]);
        g_original_addresses[library_index][i] = addr ? reinterpret_cast<uintptr_t>(addr) : 0;
    }
}

bool IsSystemLoader(HMODULE module) noexcept {
    for (HMODULE loader : g_loader_modules) {
        if (loader != nullptr && loader == module) {
            return true;
        }
    }
    return false;
}

PatchError PatchModule(HMODULE module) noexcept {
    if (!module || module == g_self || IsSystemLoader(module)) {
        return PatchError::None;
    }

    ::AcquireSRWLockExclusive(&g_patch_lock);
    struct LockGuard {
        ~LockGuard() { ::ReleaseSRWLockExclusive(&g_patch_lock); }
    } guard;

    const uintptr_t base = reinterpret_cast<uintptr_t>(module);
    if (mem::ReadU16At(base) != pe::kDosMagic) {
        return PatchError::None;
    }
    const uintptr_t pe_hdr = base + mem::ReadU32At(base + 0x3C);
    if (mem::ReadU32At(pe_hdr) != pe::kPeSignature) {
        return PatchError::None;
    }

    // Only PE32+ (x64) modules have import directory RVA at pe + 0x90 (optional + 0x78)
    if (mem::ReadU16At(pe_hdr + 0x18) != pe::kPe32PlusMagic) {
        return PatchError::None;
    }

    const uint32_t import_rva = mem::ReadU32At(pe_hdr + 0x90);
    if (import_rva != 0) {
        uintptr_t descriptor = base + import_rva;
        while (mem::ReadU32At(descriptor + 12) != 0) {
            const uint32_t thunk_rva = mem::ReadU32At(descriptor + 16);
            if (thunk_rva != 0) {
                uintptr_t slot_addr = base + thunk_rva;
                while (true) {
                    const uintptr_t current = mem::ReadPtrAt(slot_addr);
                    if (current == 0) {
                        break;
                    }
                    const uintptr_t replacement = Redirect(current);
                    if (replacement != current) {
                        DWORD old_protect = 0;
                        if (!::VirtualProtect(
                                reinterpret_cast<void*>(slot_addr),
                                sizeof(uintptr_t),
                                PAGE_READWRITE,
                                &old_protect)) {
                            TPGATE_LOG_ERR(
                                "hook slot 0x%llx protection failed: Win32 %lu",
                                static_cast<unsigned long long>(slot_addr),
                                ::GetLastError());
                            return PatchError::HookProtectionFailed;
                        }
                        mem::WritePtrAt(slot_addr, replacement);
                        DWORD ignored = 0;
                        if (!::VirtualProtect(
                                reinterpret_cast<void*>(slot_addr),
                                sizeof(uintptr_t),
                                old_protect,
                                &ignored)) {
                            TPGATE_LOG_WARN(
                                "hook slot 0x%llx protection restore failed: Win32 %lu",
                                static_cast<unsigned long long>(slot_addr),
                                ::GetLastError());
                        }
                    }
                    slot_addr += sizeof(uintptr_t);
                }
            }
            descriptor += 20;
        }
    }

    const auto frag_err = fragments::Restore(module, g_main_base);
    if (frag_err != fragments::RestoreError::None) {
        TPGATE_LOG_ERR(
            "native fragment restore failed in module 0x%llx: %s",
            static_cast<unsigned long long>(base),
            fragments::ErrorName(frag_err));
        return (frag_err == fragments::RestoreError::OutOfMemory)
                   ? PatchError::OutOfMemory
                   : PatchError::FragmentRestoreFailed;
    }

    return PatchError::None;
}

HMODULE PatchDependencies(HMODULE module) noexcept {
    if (!module) {
        return nullptr;
    }
    if (module == g_self || IsSystemLoader(module)) {
        return module;
    }
    const PatchError err = PatchLoaded();
    if (err != PatchError::None) {
        TPGATE_LOG_ERR("loaded module patch failed: %s", ErrorName(err));
        ::FreeLibrary(module);
        return nullptr;
    }
    return module;
}

std::span<const uint16_t> WideSpan(LPCWSTR str) noexcept {
    if (!str) return {};
    size_t len = 0;
    while (str[len] != L'\0') {
        ++len;
    }
    return std::span<const uint16_t>(reinterpret_cast<const uint16_t*>(str), len);
}
#endif // defined(_WIN32)

} // namespace

void Initialize(const Options& options) noexcept {
#if defined(_WIN32)
    g_self = static_cast<HMODULE>(options.self);
    g_main_base = options.base;
    g_blocked_libraries = options.blocked_libraries;

    g_loader_modules.fill(nullptr);
    for (auto& row : g_original_addresses) {
        row.fill(0);
    }

    InitializeLoader(L"kernel32.dll", "kernel32.dll", 0);
    InitializeLoader(L"kernelbase.dll", "kernelbase.dll", 1);
    InitializeLoader(L"ntdll.dll", "ntdll.dll", 2);
#else
    (void)options;
#endif
}

uintptr_t Redirect(uintptr_t address) noexcept {
#if defined(_WIN32)
    if (address == 0) {
        return 0;
    }
    const uintptr_t replacements[6] = {
        reinterpret_cast<uintptr_t>(&HookLoadLibraryA),
        reinterpret_cast<uintptr_t>(&HookLoadLibraryW),
        reinterpret_cast<uintptr_t>(&HookLoadLibraryExA),
        reinterpret_cast<uintptr_t>(&HookLoadLibraryExW),
        reinterpret_cast<uintptr_t>(&HookGetProcAddress),
        reinterpret_cast<uintptr_t>(&HookFreeLibrary),
    };
    for (size_t index = 0; index < 6; ++index) {
        for (const auto& library : g_original_addresses) {
            if (address == library[index]) {
                return replacements[index];
            }
        }
    }
    return address;
#else
    return address;
#endif
}

PatchError PatchLoaded() noexcept {
#if defined(_WIN32)
    HMODULE stack_modules[1024];
    std::vector<HMODULE> heap_modules;
    HMODULE* modules_ptr = stack_modules;
    size_t modules_cap = 1024;

    while (true) {
        DWORD needed = 0;
        const DWORD bytes_cap = static_cast<DWORD>(modules_cap * sizeof(HMODULE));
        if (!::K32EnumProcessModules(::GetCurrentProcess(), modules_ptr, bytes_cap, &needed)) {
            TPGATE_LOG_ERR("module enumeration failed: Win32 %lu", ::GetLastError());
            return PatchError::ModuleEnumerationFailed;
        }
        if (needed <= bytes_cap) {
            const size_t count = needed / sizeof(HMODULE);
            for (size_t i = 0; i < count; ++i) {
                const PatchError err = PatchModule(modules_ptr[i]);
                if (err != PatchError::None) {
                    return err;
                }
            }
            return PatchError::None;
        }
        const size_t count = (static_cast<size_t>(needed) + sizeof(HMODULE) - 1) / sizeof(HMODULE);
        try {
            heap_modules.resize(count);
        } catch (...) {
            return PatchError::OutOfMemory;
        }
        modules_ptr = heap_modules.data();
        modules_cap = heap_modules.size();
    }
#else
    return PatchError::None;
#endif
}

#if defined(_WIN32)
HMODULE WINAPI HookLoadLibraryA(LPCSTR name) noexcept {
    if (name && !g_blocked_libraries.empty() && IsBlockedAscii(name, g_blocked_libraries)) {
        return g_self;
    }
    return PatchDependencies(::LoadLibraryA(name));
}

HMODULE WINAPI HookLoadLibraryW(LPCWSTR name) noexcept {
    if (name && !g_blocked_libraries.empty() && IsBlockedWide(WideSpan(name), g_blocked_libraries)) {
        return g_self;
    }
    return PatchDependencies(::LoadLibraryW(name));
}

HMODULE WINAPI HookLoadLibraryExA(LPCSTR name, HANDLE file, DWORD flags) noexcept {
    if (name && !g_blocked_libraries.empty() && IsBlockedAscii(name, g_blocked_libraries)) {
        return g_self;
    }
    return PatchDependencies(::LoadLibraryExA(name, file, flags));
}

HMODULE WINAPI HookLoadLibraryExW(LPCWSTR name, HANDLE file, DWORD flags) noexcept {
    if (name && !g_blocked_libraries.empty() && IsBlockedWide(WideSpan(name), g_blocked_libraries)) {
        return g_self;
    }
    return PatchDependencies(::LoadLibraryExW(name, file, flags));
}

FARPROC WINAPI HookGetProcAddress(HMODULE module, LPCSTR name) noexcept {
    if (!g_blocked_libraries.empty() && module == g_self) {
        return nullptr;
    }
    FARPROC address = ::GetProcAddress(module, name);
    if (!address) {
        return nullptr;
    }
    return reinterpret_cast<FARPROC>(Redirect(reinterpret_cast<uintptr_t>(address)));
}

BOOL WINAPI HookFreeLibrary(HMODULE module) noexcept {
    if (!g_blocked_libraries.empty() && module == g_self) {
        return TRUE;
    }
    return ::FreeLibrary(module);
}
#endif // defined(_WIN32)

} // namespace tpgate::hooks
