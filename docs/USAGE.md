# Using the installed Scanner

Verify and extract the Linux x86-64 release as described in the
[README](../README.md#quick-start). Both installed entrypoints, `vulnimprint`
and `vulnip`, use the same bundled Scanner and production database. The
launcher verifies the database checksums before scanning.

## Scan binaries and root filesystems

From the directory containing the extracted `vulnimprint/` installation:

```bash
./vulnimprint/bin/vulnimprint version
./vulnimprint/bin/vulnimprint scan --json /path/to/program
./vulnimprint/bin/vulnimprint scan --recursive --json /path/to/elf-directory
./vulnimprint/bin/vulnimprint scan-rootfs --json /path/to/rootfs
./vulnimprint/bin/vulnimprint scan-image --json my-local-image:tag
```

`scan` processes a regular file or directory; a directory containing
unsupported files or symbolic links can produce errors. Use `scan-rootfs`
for mixed filesystem trees: it selects regular files with ELF magic without
following symbolic links. `scan-image` requires Docker, creates a container
for the Linux/amd64 image, exports its filesystem and scans it using the same
rootfs procedure. The container is not started. Use an already available
image identified by digest or image ID for reproducible results. `scan-rootfs` scans the original directory without copying ELF files.
`scan-image` uses temporary space for the exported image filesystem. Both
report paths relative to the scanned filesystem. A tree with no ELF files is reported as an error.

Only ELF64, little-endian x86-64 binaries are supported. Scanning does not
execute target binaries. Use unprivileged, isolated environments for
untrusted files and images. For the executable-range policy and diagnostic
`--all-sections` mode, see [Architecture](ARCHITECTURE.md#executable-range-policy-elf-backend).

## Interpreting results and using CI

Use `--json` for machine-readable output (`vulnimprint.scan.yarax.v2`).
The report includes the database version and SHA-256, `files_scanned`,
`errors`, `truncated_files`, `cve_count`, `unique_cves` and per-file results.
Each finding includes a CVE, record ID, pattern, original hexadecimal file
offset, byte length and whether it is executable code. `file_bytes_hex`
preserves the original Linux pathname bytes. Virtual addresses may be null.

Exit code `0` means the scan completed without errors or truncation, **not**
that no CVEs matched. Exit code `2` indicates an error or incomplete scan;
inspect stderr and any returned JSON. A CI consumer must check both scan
completeness and its own policy for findings (for example `cve_count`).
A match establishes the presence of a known machine-code pattern, not runtime
exploitability. No matches do not establish that the target is vulnerability-free.
