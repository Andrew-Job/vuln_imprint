# Development, native build and testing

## Reference native build environment

The release CI uses Ubuntu 24.04 x86-64, a C++20 compiler, CMake, Ninja,
`pkg-config`, OpenSSL development headers, GNU binutils, Python 3.12+,
Rust 1.99.1, `cargo-c` 0.10.26 and the pinned Git submodules ELFIO 3.12 and
YARA-X 1.23.0. The native Scanner uses
the official YARA-X C API.

A source archive does not contain a compiled C API. VulnImprint builds
`libyara_x_capi.a` from the pinned YARA-X submodule using its `release-lto`
Cargo profile, then links the C++ Scanner against the resulting static
library. Building from source requires the Rust toolchain and Cargo crates.

```bash
git clone --recurse-submodules https://github.com/Andrew-Job/vuln_imprint.git
cd vuln_imprint
python3 -m pip install -r requirements-dev.txt
rustup toolchain install 1.99.1 --profile minimal
cargo +1.99.1 install cargo-c --version 0.10.26 --locked
bash scripts/bootstrap_yarax.sh
make test-native
```

`bootstrap_yarax.sh` builds and installs the pinned YARA-X C API, builds the
Scanner with CMake, and runs a native integration smoke test. Use `--capi-only`
to build only the C API. The script expects initialized Git submodules and an
installed Rust toolchain with `cargo-c`; it does not modify the toolchain or
fetch Git sources. The library is installed under
`${YARAX_PREFIX:-$HOME/.local}`. For direct CMake invocation, point
`PKG_CONFIG_PATH` to that prefix's `lib/pkgconfig` directory. The Scanner
has no dynamic `libyara_x_capi.so` dependency.

## First-party formatting

C++ uses the Google `clang-format` preset with four-space indentation in
`.clang-format`; Python uses YAPF's Google preset in `.style.yapf`.
The formatter versions are pinned in `requirements-format.txt`, separately
from the runtime and test dependencies. On macOS, the corresponding
command-line tools can also be installed with Homebrew.

```bash
python3 -m pip install -r requirements-format.txt
make format
make format-check
```

Formatting targets apply only to first-party C++ and Python source files.

## Functional verification

```bash
make test
# After the native build:
make test-native
```

`make test` executes first-party Python functionality, database and packaging
tests. `make test-native` also runs native integration tests. Missing required
dependencies and skipped tests are errors. `bootstrap_yarax.sh` runs the
YARA-X C API smoke test.

CI checks source records, formatting, security lint and functional tests.
The native job compiles the production database and a test database only if
test-channel records exist. Native CI scans generated ELF fixtures for every
production pattern to verify record identifiers, offsets and executable-range
selection. The same bytes in a non-executable section must produce no findings.
These fixtures test matching mechanics, not CVE detection accuracy.
The signature-source check validates the record structure and canonical YARA
source. It does not establish machine-code anchors or sample labels. Record
CVE-specific fix references, verified sample digests, match offsets and scope
limits with new or modified production signatures.

Install `requirements-coverage.txt` to collect coverage locally with
`make test-coverage`. Coverage percentages do not establish CVE accuracy.
Tests exercise VulnImprint behavior and failure modes, not dependencies or
GitHub workflow settings.

## Signature Factory

`tools.mask_miner` proposes masks from affected/fixed Debian or Ubuntu
packages or source builds; see
[Creating and validating CVE masks](CREATING_AND_VALIDATING_CVE_MASKS.md).
It needs the Factory requirements, GNU binutils (`readelf`), the authenticated
GitHub CLI (`gh`) and HTTPS access to OSV, GitHub and the selected package and
debug-symbol archives. Ubuntu package mining also uses APT, the Ubuntu archive
keyring and `dpkg-deb` with zstd support. `tools.source_build` additionally needs Docker, an
unprivileged user and locally provisioned compiler images. It pins the image
IDs and runs every source build without network access. Keep the `--cache`
directory inside the ignored `.work/` directory. If your network requires a
custom CA bundle, set `SSL_CERT_FILE`.

## Security and release boundaries

The release workflow assembles production-channel records from the
Git-tracked `signatures/` tree and packages the statically linked Scanner
and database together. The Scanner does not carry a YARA-X `.so` dependency;
system runtime libraries may remain dynamically linked.

Publishing requires a verified build and artifact attestations. Before merging
a PR that adds or changes machine-code detections, reproduce the independent
native validation described in the [CVE guide](CREATING_AND_VALIDATING_CVE_MASKS.md).
Configure GitHub branch, tag and production environment protections in the
repository settings.

Run Factory tools that download and unpack third-party packages in disposable
environments without secrets, publication credentials or privileged host
mounts.
