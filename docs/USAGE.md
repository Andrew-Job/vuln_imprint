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
| `scan` | A binary, or a directory of binaries with `--recursive` |
| `scan-rootfs` | A mixed filesystem tree; picks up ELF files and skips symbolic links |
| `scan-image` | A local Docker image; its filesystem is exported and scanned, the container is not started |

For reproducible results, refer to images by digest or image ID. Scanning never
executes the scanned binaries. Scan untrusted files and images in an isolated,
unprivileged environment.

Current input format: Linux ELF for x86-64 (object files, executables and
shared libraries). Windows PE support is planned.

## Reading results

`--json` produces a `vulnimprint.scan.yarax.v2` report with the database version
and SHA-256, `files_scanned`, `errors`, `truncated_files`, `cve_count`,
`unique_cves` and per-file findings. Each finding gives the CVE, record ID,
pattern, file offset and length, so you can inspect the code in question. A CVE
can have several masks for different builds; `pattern` shows which one matched.
Linux path bytes are preserved in `file_bytes_hex`.

## Use in CI

| Exit code | Meaning |
|---|---|
| `0` | The scan completed |
| `2` | An error or incomplete scan; see stderr and the JSON |

Apply your policy to the findings, for example fail the job when `cve_count` is
greater than zero.

The diagnostic `--all-sections` option is described in
[Architecture](ARCHITECTURE.md#executable-range-policy-elf-backend).
