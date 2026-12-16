#pragma once

#include <string_view>

namespace tpgate::console {

bool Open() noexcept;

void Write(std::string_view message) noexcept;

void WaitAfterFailure() noexcept;

struct MutedOutput {
    void* output = nullptr;
    void* error_output = nullptr;

    void Restore() const noexcept;
};

bool Mute(MutedOutput& out) noexcept;

} // namespace tpgate::console
