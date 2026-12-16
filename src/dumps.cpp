#include "dumps.hpp"
#include "config.hpp"
#include "log.hpp"
#include "winapi.hpp"

#include <cstdio>
#include <cstring>

namespace tpgate::dumps {

namespace {

void AppendJsonEscapedString(std::string& out, std::string_view str) {
    out.push_back('"');
    for (unsigned char c : str) {
        switch (c) {
            case '"': out.append("\\\""); break;
            case '\\': out.append("\\\\"); break;
            case '\b': out.append("\\b"); break;
            case '\f': out.append("\\f"); break;
            case '\n': out.append("\\n"); break;
            case '\r': out.append("\\r"); break;
            case '\t': out.append("\\t"); break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(c));
                    out.append(buf);
                } else {
                    out.push_back(static_cast<char>(c));
                }
                break;
        }
    }
    out.push_back('"');
}

void AppendHex(std::string& out, uint64_t value) {
    char buf[24];
    std::snprintf(buf, sizeof(buf), "\"0x%llx\"", static_cast<unsigned long long>(value));
    out.append(buf);
}

void AppendUint(std::string& out, uint32_t value) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u", static_cast<unsigned int>(value));
    out.append(buf);
}

} // namespace

std::string SerializeImports(std::span<const ImportRecord> records) {
    std::string out;
    out.reserve(records.size() * 96 + 4);
    out.push_back('[');

    for (size_t i = 0; i < records.size(); ++i) {
        if (i != 0) {
            out.push_back(',');
        }
        const auto& record = records[i];
        out.append("{\"module_hash\":");
        AppendHex(out, record.module_hash);
        out.append(",\"slot_rva\":");
        AppendUint(out, record.slot_rva);

        if (record.ordinal != 0) {
            out.append(",\"ordinal\":");
            AppendUint(out, record.ordinal);
        } else {
            out.append(",\"name_hash\":");
            AppendHex(out, record.name_hash);
            if (record.name != nullptr) {
                out.append(",\"name\":");
                AppendJsonEscapedString(out, record.name);
            }
        }

        if (record.address.has_value()) {
            out.append(",\"address\":");
            AppendHex(out, static_cast<uint64_t>(*record.address));
        }

        out.push_back('}');
    }

    out.push_back(']');
    return out;
}

void WriteFile(const char* name, std::span<const uint8_t> data) noexcept {
#if defined(_WIN32)
    HANDLE file = ::CreateFileA(
        name,
        GENERIC_WRITE,
        winapi::kFileShareAll,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (file == nullptr || file == INVALID_HANDLE_VALUE) {
        TPGATE_LOG_WARN("dump %s creation failed: Win32 %lu", name, ::GetLastError());
        return;
    }

    const uint8_t* ptr = data.data();
    size_t remaining = data.size();
    while (remaining != 0) {
        const DWORD count = static_cast<DWORD>(
            remaining > 0xFFFFFFFFULL ? 0xFFFFFFFFULL : remaining);
        DWORD written = 0;
        if (!::WriteFile(file, ptr, count, &written, nullptr)) {
            TPGATE_LOG_WARN("dump %s write failed: Win32 %lu", name, ::GetLastError());
            ::CloseHandle(file);
            return;
        }
        if (written == 0) {
            TPGATE_LOG_WARN("dump %s write stopped", name);
            ::CloseHandle(file);
            return;
        }
        ptr += written;
        remaining -= written;
    }

    ::CloseHandle(file);
#else
    (void)name;
    (void)data;
#endif
}

void WriteImports(std::span<const ImportRecord> records) noexcept {
    try {
        const std::string json = SerializeImports(records);
        WriteFile(
            "imports.json",
            std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(json.data()), json.size()));
    } catch (...) {
        TPGATE_LOG_WARN("dump imports.json serialization failed");
    }
}

} // namespace tpgate::dumps
