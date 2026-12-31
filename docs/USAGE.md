# Using the Scanner

Verify and extract the release as described in the
[README](../README.md#quick-start). `vulnimprint` and `vulnip` are the same
command; it checks the bundled database and then scans.

## Scan binaries, filesystems and images

```bash
./vulnimprint/bin/vulnimprint version
./vulnimprint/bin/vulnimprint scan --json /path/to/program
./vulnimprint/bin/vulnimprint scan --recursive --json /path/to/elf-directory
./vulnimprint/bin/vulnimprint scan-rootfs --json /path/to/rootfs
./vulnimprint/bin/vulnimprint scan-image --json my-local-image:tag
```

| Command | Use it for |
|---|---|
| `scan` | A binary or a directory of regular files (add `--recursive` to include subdirectories); use `scan-rootfs` for trees with symbolic links, such as library directories |
| `scan-rootfs` | A mixed filesystem tree; picks up ELF files and skips symbolic links |
| `scan-image` | A local Docker image; its filesystem is exported and scanned, the container is not started |

For reproducible results, refer to images by digest or image ID. Scanning never
executes the scanned binaries. Scan untrusted files and images in an isolated,
unprivileged environment.

Current input format: Linux ELF for x86-64 (object files, executables and
shared libraries). Windows PE support is planned.

## Reading results

`--json` produces a `vulnimprint.scan.yarax.v2` report with the database version
and SHA-256, `files_scanned`, `files_skipped`, `errors`, `truncated_files`,
`cve_count`, `unique_cves` and per-file findings. A skipped file has no x86-64
code to scan, and its `skipped` field gives the reason. Each finding gives the CVE, record ID,
pattern, file offset and length, so you can inspect the code in question. A CVE
can have several masks for different builds; `pattern` shows which one matched.
Linux path bytes are preserved in `file_bytes_hex`.

## Use in CI

| Exit code | Meaning |
|---|---|
| `0` | The scan completed; skipped files are allowed |
| `2` | An error, an incomplete scan, or every file skipped; see stderr and the JSON |

Apply your policy to the findings, for example fail the job when `cve_count` is
greater than zero.

Files up to 512 MiB are scanned by default; raise the limit with
`--max-file-mib` (up to 4096). `--timeout` sets the matching time per file in
seconds (default 60, up to 120).

The diagnostic `--all-sections` option is described in
[Architecture](ARCHITECTURE.md#executable-range-policy-elf-backend).
