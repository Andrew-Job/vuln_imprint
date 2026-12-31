// Fuzz the first-party ELF code-selection boundary.
// CI builds this target against the pinned upstream ELFIO Git submodule.
#include <cstddef>
#include <cstdint>
#include <stdexcept>
#include <vector>

#include "vulnimprint/elf.h"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data,
                                      std::size_t size) {
    if (size > 1 << 20) return 0;
    std::vector<std::uint8_t> file(data, data + size);
    try {
        std::size_t previous_end = 0;
        for (const auto& region : vulnimprint::inspect_image(file).regions) {
            // Inside the file, ordered and not overlapping.
            if (region.offset < previous_end || region.offset > file.size() ||
                region.length > file.size() - region.offset) {
                __builtin_trap();
            }
            previous_end = region.offset + region.length;
        }
    } catch (const std::runtime_error&) {
        // Input without the ELF magic is an explicit rejection.
    }
    return 0;
}
