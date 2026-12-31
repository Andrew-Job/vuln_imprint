# Architecture

VulnImprint is an extensible, static, CVE-oriented binary signature scanner.
Its platform model identifies the operating system, executable format,
CPU architecture, bitness and ABI separately. Scanner backends and signature
profiles are implemented against those dimensions. Matching uses the
YARA-X C API; executable-format adapters locate the bytes to be scanned
and translate findings to original file offsets. Scanning does not execute
or emulate the target.

```text
Factory (Python): Debian/Ubuntu pairs and multi-compiler source builds, patch mapping, mask mining
      |
      v
signatures/CVE-*/: pack.json + rules-exec.yar
      |
      v
Git source checks -> compile YARA-X rules -> native integration checks
      |
      v
production_db assemble (production records only)
      |
      v
Native Scanner (C++20, YARA-X C API) + compiled DB + metadata
      |
      v
verified release archive and separately attested release assets
```

## Platform model and backend contracts

The available backend is Linux ELF x86-64. A Windows PE backend is planned on
the same model.

Every CVE-owned record carries `platform.os`, `platform.format`,
`platform.arch`, `platform.bits` and `platform.abi`. Compiler/build profiles
and signature alternatives express additional coverage dimensions. A
platform profile is valid for scanning when the corresponding format and
architecture support is implemented and validated across the Scanner,
Factory and database tooling. A new format is added together with its backend
support.

Each backend must correctly select executable ranges, preserve original file
offsets, handle malformed inputs, validate compatible signature profiles and
have representative native tests. Published release assets specify the runtime and target environments
of the distributed packages.

## Executable-range policy: ELF backend

The Scanner selects the bytes that can run, using the ELF structure definitions
provided by ELFIO:

- Linked images (`ET_EXEC`, `ET_DYN` and other non-object types): the file-backed
  part of each executable `PT_LOAD` segment, widened to whole pages as the Linux
  loader maps it. Section headers are not consulted.
- `ET_REL` object files: bytes of sections with `SHF_EXECINSTR`.

Factory selects the same bytes when it validates masks.

| Input | Result |
|---|---|
| ELF for another architecture, or without executable code | Listed as skipped |
| x86-64 ELF whose headers cannot be read | The whole file is scanned: matches are reported, and the file is listed as an error |
| A file that is not ELF, given to `scan` directly | Error |

Offsets refer to the original file. Virtual addresses are reported only when
unambiguously mapped; an `ET_REL` file offset is not a linked virtual address.
Diagnostic `--all-sections` scans the complete file and classifies findings by
executable-range membership.

The JSON schema is `vulnimprint.scan.yarax.v2`. Every machine-rule finding
identifies its CVE, independent `record_id`, pattern and file offset. The
reported `cve_count` counts unique CVEs, not patterns or records. The ELF
implementation preserves Linux pathname bytes in `file_bytes_hex` alongside
the display-oriented `file` value. Errors and truncated results are explicit.

## CVE records and release assembly

A CVE owns one or more independent records, each with a canonical
`record_sha256`, platform profile, alternative machine patterns and channel
`test` or `production`. Reusing the same bytes for another CVE requires a
separately owned record. The channel selects which database includes the
record.

The Factory derives candidate windows from affected/fixed binary pairs
(`tools.mask_miner`) and screens masks on real ELF controls
(`tools.binary_samples`). `production_db assemble` is the release database
builder and reads records from the signature source tree. Factory reports
contain candidate masks; the compiled database contains the selected records.

Each release couples the native Scanner and a compiled production database.
Build/test jobs and publication jobs have separate privileges; release
publication attaches attestations to the product archive, SBOM and checksums. See [Database](DATABASE.md),
[Development](DEVELOPMENT.md) and [Release verification](RELEASE_SIGNING.md).
