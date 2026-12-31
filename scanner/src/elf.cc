// Find the code of an ELF file. The goal is to scan every byte that can run,
// not to validate the file: only the headers that select those bytes are read.
// ELFIO provides the ELF structure and constant definitions.
#include "vulnimprint/elf.h"

#include <algorithm>
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <elfio/elfio.hpp>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace vulnimprint {
namespace {

static_assert(std::endian::native == std::endian::little);
using ELFIO::Elf64_Ehdr;
using ELFIO::Elf64_Phdr;
using ELFIO::Elf64_Shdr;
static_assert(sizeof(Elf64_Ehdr) == 64);
static_assert(sizeof(Elf64_Phdr) == 56);
static_assert(sizeof(Elf64_Shdr) == 64);
constexpr std::uint16_t kExtendedCount = 0xffff;
constexpr std::size_t kClassIndex = 4;
constexpr std::size_t kDataIndex = 5;
constexpr std::size_t kMachineOffset = 18;
constexpr std::size_t kMaxSections = 100000;
constexpr std::size_t kMaxSegments = 10000;
// Segments are mapped in whole pages.
constexpr std::uint64_t kPage = 4096;

void VerifyFileSpan(std::size_t file_size, std::uint64_t offset,
                    std::uint64_t length) {
    if (offset > file_size || length > file_size - offset) {
        throw std::runtime_error("ELF region extends beyond the file");
    }
}

// Copy one header table after checking that it lies inside the file.
template <typename Header>
std::vector<Header> ReadTable(const std::vector<std::uint8_t>& file,
                              std::uint64_t offset, std::uint64_t count,
                              std::size_t entry_size, std::size_t maximum) {
    if (offset == 0 || entry_size != sizeof(Header) || count > maximum ||
        offset > file.size() ||
        count > (file.size() - offset) / sizeof(Header)) {
        throw std::runtime_error("Invalid ELF header table");
    }
    std::vector<Header> table(count);
    if (count != 0) {
        std::memcpy(table.data(), file.data() + offset, count * sizeof(Header));
    }
    return table;
}

// Section zero holds the counts that do not fit the file header.
Elf64_Shdr SectionZero(const std::vector<std::uint8_t>& file,
                       const Elf64_Ehdr& header) {
    return ReadTable<Elf64_Shdr>(file, header.e_shoff, 1, header.e_shentsize, 1)
        .front();
}

// Relocatable objects have no segments: the sections say what is code.
std::vector<Segment> SectionRegions(const std::vector<std::uint8_t>& file,
                                    const Elf64_Ehdr& header) {
    std::uint64_t count = header.e_shnum;
    if (count == 0) count = SectionZero(file, header).sh_size;
    std::vector<Segment> regions;
    for (const auto& section : ReadTable<Elf64_Shdr>(
             file, header.e_shoff, count, header.e_shentsize, kMaxSections)) {
        if ((section.sh_flags & ELFIO::SHF_EXECINSTR) == 0 ||
            section.sh_type == ELFIO::SHT_NULL ||
            section.sh_type == ELFIO::SHT_NOBITS || section.sh_size == 0) {
            continue;
        }
        VerifyFileSpan(file.size(), section.sh_offset, section.sh_size);
        regions.push_back({static_cast<std::size_t>(section.sh_offset),
                           static_cast<std::size_t>(section.sh_size),
                           std::nullopt});
    }
    return regions;
}

// Linked images run what PF_X PT_LOAD maps. Section headers are ignored: the
// loader does not read them, so they cannot be used to hide code.
std::vector<Segment> SegmentRegions(const std::vector<std::uint8_t>& file,
                                    const Elf64_Ehdr& header) {
    std::uint64_t count = header.e_phnum;
    if (count == kExtendedCount) count = SectionZero(file, header).sh_info;
    if (count == 0) throw std::runtime_error("No ELF program headers");
    std::vector<Segment> regions;
    for (const auto& segment : ReadTable<Elf64_Phdr>(
             file, header.e_phoff, count, header.e_phentsize, kMaxSegments)) {
        if (segment.p_type != ELFIO::PT_LOAD ||
            (segment.p_flags & ELFIO::PF_X) == 0 || segment.p_filesz == 0) {
            continue;
        }
        VerifyFileSpan(file.size(), segment.p_offset, segment.p_filesz);
        const std::uint64_t begin = segment.p_offset & ~(kPage - 1);
        const std::uint64_t last = segment.p_offset + segment.p_filesz;
        const std::uint64_t end = std::min<std::uint64_t>(
            file.size(), (last + kPage - 1) & ~(kPage - 1));
        const std::uint64_t lead = segment.p_offset - begin;
        std::optional<std::uint64_t> address;
        if (segment.p_vaddr >= lead &&
            segment.p_vaddr - lead <=
                std::numeric_limits<std::uint64_t>::max() - (end - begin)) {
            address = segment.p_vaddr - lead;
        }
        regions.push_back({static_cast<std::size_t>(begin),
                           static_cast<std::size_t>(end - begin), address});
    }
    return regions;
}

// Join overlapping ranges so no byte is scanned or reported twice.
std::vector<Segment> Merge(std::vector<Segment> regions) {
    std::sort(regions.begin(), regions.end(),
              [](const Segment& left, const Segment& right) {
                  return left.offset < right.offset;
              });
    std::vector<Segment> merged;
    for (const auto& next : regions) {
        if (merged.empty() ||
            next.offset >= merged.back().offset + merged.back().length) {
            merged.push_back(next);
            continue;
        }
        Segment& last = merged.back();
        // Two mappings of the same bytes leave no single virtual address.
        if (!last.vaddr || !next.vaddr ||
            *next.vaddr - *last.vaddr != next.offset - last.offset) {
            last.vaddr.reset();
        }
        last.length =
            std::max(last.offset + last.length, next.offset + next.length) -
            last.offset;
    }
    return merged;
}

std::vector<Segment> CodeRegions(const std::vector<std::uint8_t>& file) {
    Elf64_Ehdr header{};
    if (file.size() < sizeof(header)) {
        throw std::runtime_error("Truncated ELF header");
    }
    std::memcpy(&header, file.data(), sizeof(header));
    if (header.e_ident[kClassIndex] != ELFIO::ELFCLASS64 ||
        header.e_ident[kDataIndex] != ELFIO::ELFDATA2LSB) {
        throw std::runtime_error("Unexpected ELF class or byte order");
    }
    return Merge(header.e_type == ELFIO::ET_REL ? SectionRegions(file, header)
                                                : SegmentRegions(file, header));
}

}  // namespace

Image inspect_image(const std::vector<std::uint8_t>& file) {
    if (file.size() < 4 || std::memcmp(file.data(),
                                       "\x7f"
                                       "ELF",
                                       4) != 0) {
        throw std::runtime_error("Not an ELF file");
    }
    Image image;
    // Only the machine field decides: the Linux loader checks it, but not the
    // class or byte-order bytes, so those cannot mark a program as foreign.
    if (file.size() >= kMachineOffset + 2 &&
        (file[kMachineOffset] != ELFIO::EM_X86_64 ||
         file[kMachineOffset + 1] != 0)) {
        image.skipped = "not an x86-64 ELF";
        return image;
    }
    try {
        image.regions = CodeRegions(file);
    } catch (const std::runtime_error& error) {
        image.unparsed = error.what();
        return image;
    }
    if (image.regions.empty()) image.skipped = "no executable code";
    return image;
}

}  // namespace vulnimprint
