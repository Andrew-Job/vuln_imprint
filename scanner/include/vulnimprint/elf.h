#ifndef VULNIMPRINT_SCANNER_INCLUDE_VULNIMPRINT_ELF_H_
#define VULNIMPRINT_SCANNER_INCLUDE_VULNIMPRINT_ELF_H_

#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace vulnimprint {

struct Segment {
    std::size_t offset;
    std::size_t length;
    // ET_REL sections have no linked virtual address. ET_EXEC/ET_DYN hold
    // ELF-defined virtual addresses, not necessarily runtime load addresses.
    std::optional<std::uint64_t> vaddr;
};

// What to scan in one ELF file. At most one of the two reasons is set.
struct Image {
    std::vector<Segment> regions;
    std::string skipped;   // no x86-64 code here: nothing to scan
    std::string unparsed;  // headers unreadable: scan the whole file
};

// Select the bytes a loader or linker would treat as x86-64 code. Throws
// std::runtime_error for input without the ELF magic. A new architecture
// requires a new adapter and independently validated signature profile.
Image inspect_image(const std::vector<std::uint8_t>& file);

}  // namespace vulnimprint

#endif  // VULNIMPRINT_SCANNER_INCLUDE_VULNIMPRINT_ELF_H_
