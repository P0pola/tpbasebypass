# TPGate (C++ Port)

TPShell (and ACE) bypass for x86-64 Windows games — full C++20 port of [DynamiByte/TPGate](https://github.com/DynamiByte/TPGate) configured for **Visual Studio 2026 (`v145`)**.

![Version](https://img.shields.io/badge/version-0.3.0-blue)
![Standard](https://img.shields.io/badge/C%2B%2B-20-blue)
![Visual Studio](https://img.shields.io/badge/Visual%20Studio-2026%20(v145)-purple)
![License](https://img.shields.io/badge/license-AGPL--3.0-green)

## Project Structure

- `TPGate.sln` — Visual Studio 2026 Solution (Version 18, `x64` `Debug` / `Release`)
  - `TPGate.vcxproj` — Builds `tpgate.dll` exporting `TpShellEntry @1 NONAME` via `tpgate.def`
  - `TPGateTests.vcxproj` — Native C++20 unit test runner (`tpgate_tests.exe`)
- `src/config.hpp` — Compile-time configuration (`kBlockedLibraries`, `kShims`, `kDebug`, `kDumps`, `kConsole`)
- `src/` — Reconstructed modules:
  - `tpgate.*` & `dllmain.cpp` — Bootstrap entry redirection & lifecycle hooks (`.std` / `.tp6` universal detection)
  - `restore.*` — `.text` cipher key recovery & decryption, compressed section unpacking, ApiSet / directory hashed import resolution, original entry recovery
  - `recipe.*` & `decoder.*` — 64-lane recipe block decoder & embedded/static import table parser
  - `compression.*` — Bounded raw LZMA (`lc=3, lp=0, pb=2`) `\xf8WWWT` wrapper decoder
  - `fragments.*` — `.tvm0` native fragment payload scanner & executable thunk reconstructor
  - `hooks.*` — IAT loader hooks (`LoadLibrary*`, `GetProcAddress`, `FreeLibrary`) & blocked DLL filter
  - `interceptor.*` — 12-byte x64 entry patch via `NtProtectVirtualMemory`
  - `dumps.*` & `console.*` — Optional JSON/binary dump writer & UTF-8 debug console

## Building (Visual Studio 2026)

1. Edit `src/config.hpp` if needed.
2. Open `TPGate.sln` in **Visual Studio 2026** (or run MSBuild with PlatformToolset `v145`):
   ```powershell
   msbuild TPGate.sln /m /p:Configuration=Release /p:Platform=x64
   ```
3. Output artifacts are generated in `build\bin\x64\Release\tpgate.dll`.

## Usage

1. Back up the game's `*Base.dll` beside its executable.
2. Copy `tpgate.dll` beside the executable under the Base DLL's exact filename.
3. Launch the game normally.

To undo the replacement, remove the copied DLL and restore the backup.

## Notes

- The game must import its Base DLL by ordinal 1 (`TpShellEntry @1 NONAME`). TPGate does not include a launcher or injector.
- The game's imported `*Base.dll` is TPShell; TPGate replaces it.
- TPGate reconstructs the executable's protected code and compressed sections, restores imports from TPShell's recipe, then runs the original entry point.
- It redirects `LoadLibrary*`, `GetProcAddress`, and `FreeLibrary` imports in loaded DLLs and restores TPShell native fragments there, including in DLLs loaded later.
- By default, TPGate blocks `ACE-Base64.dll` when loaded through redirected `LoadLibrary*` functions.
- See tested games [here](TESTED.md).
