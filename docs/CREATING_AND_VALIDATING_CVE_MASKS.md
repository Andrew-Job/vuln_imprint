# Create and validate a CVE machine-code signature

Use the Factory to propose masks, and the native Scanner to check them on
real binaries. A mask detects a compiled code form, not exploitability.
The Scanner searches executable code in Linux ELF64 x86-64 binaries, including
library code embedded by static linking. A mask can match both shared and
embedded code when the compiled bytes agree. Validate each claimed compiled
form on real binaries; a shared-library sample alone does not establish
coverage of a statically linked build.

## 1. Prepare the inputs

Install the Factory dependencies from the repository root:

```bash
python3 -m pip install -r requirements-factory.txt
```

Identify the CVE, the complete upstream fix (including follow-up patches),
and affected and fixed builds. For distribution packages, use the exact source
package name and distribution-specific versions from the advisory and package
publication history.
For source builds, use exact upstream Git commits. Version numbers alone
are not ground truth: backports and disabled build features may change the
compiled code. Keep downloads, builds and reports under `.work/`.

Reserve independent validation binaries before choosing masks. Use an affected
binary, a fully fixed binary and unrelated ELF controls; include backports,
compiler variants, static hosts and wide-character builds when applicable.
Use linked executables to establish static-link coverage, not just `.o` files.

## 2. Generate candidates

### Debian packages

This route needs GNU binutils, an authenticated GitHub CLI (`gh`), and HTTPS
access to Debian Snapshot, OSV and GitHub. Set `CVE`, `SOURCE`, `AFFECTED` and
`FIXED` to the CVE ID, Debian source package and exact package versions:

```bash
python -m tools.mask_miner --cve "$CVE" --source "$SOURCE" \
  --affected "$AFFECTED" --fixed "$FIXED" \
  --cache .work/cache --output ".work/$CVE.miner.json"
```

Repeat `--affected` for additional affected versions. The miner obtains the
patch, packages and debug symbols, locates changed functions, normalizes
instruction windows and screens them against fixed builds and unrelated
libraries. Shared libraries and archive members are considered separately
for coverage; each candidate is checked against both fixed forms.

For advanced jobs, `--job JOB.json` accepts the same inputs as JSON:

```json
{
  "cve": "CVE-YYYY-NNNN",
  "source": "libxml2",
  "affected_builds": ["AFFECTED_VERSION"],
  "fixed": "FIXED_VERSION"
}
```

Replace the illustrative ID and versions. An optional `max_candidates` limits
candidate enumeration; leaving it unset avoids discarding lower-ranked windows.

### Ubuntu packages

Use an Ubuntu environment with APT, `dpkg-deb` (including zstd support),
`ubuntu-keyring`, GNU binutils, the GitHub CLI and HTTPS access. Identify the
source package and exact affected and fixed versions on the
[Ubuntu CVE tracker](https://ubuntu.com/security/cves) and the package's
Launchpad publishing history. Choose UTC timestamps at which the versions
were published in the [Ubuntu Snapshot Service](https://snapshot.ubuntu.com/).
A single snapshot is enough if it contains both versions. Run a separate job
for each Ubuntu release.

Set `CVE`, `SOURCE`, `AFFECTED`, `FIXED`, `AFFECTED_SNAPSHOT` and
`FIXED_SNAPSHOT` to those values. For Ubuntu 24.04 LTS (`noble`):

```bash
python -m tools.mask_miner --cve "$CVE" --source "$SOURCE" \
  --affected "$AFFECTED" --fixed "$FIXED" \
  --ubuntu-series noble \
  --ubuntu-snapshot "$AFFECTED_SNAPSHOT" \
  --ubuntu-snapshot "$FIXED_SNAPSHOT" \
  --cache .work/cache --output ".work/$CVE.miner.json"
```

Snapshot timestamps have the form `YYYYMMDDTHHMMSSZ`. Repeat
`--ubuntu-snapshot` for additional dates. A JSON job uses `ubuntu_series`
and `ubuntu_snapshots` (a list of timestamps) alongside the package fields.
The miner reads signed archive indexes using APT in its own cache, checks
package SHA-256 values, and retrieves available debug symbols from Ubuntu
by ELF build ID. It does not install or execute the downloaded packages or
modify the system APT configuration. Unrelated controls come from the same
Ubuntu snapshots. If an exact package version or its debug information is
unavailable, use another verified snapshot or the source-build route.

### Source builds

Use this route if the distribution packages or debug symbols are unavailable, or
if more compiler/linkage variants are needed. It requires Docker, Git, an
x86-64 compiler image and the build tools used by the component's recipe.
The example below uses the zlib recipe in `tools/recipes/`. For another
component, choose a recipe that produces static archives at the selected source
revisions. Build compiler images locally. For example:

```dockerfile
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc-12 make binutils libc6-dev cmake && rm -rf /var/lib/apt/lists/*
```

Create `.work/` (`mkdir -p .work`), save this as `.work/Dockerfile.gcc12`,
and build the image with
`docker build --platform linux/amd64 -t vi-gcc-12 -f .work/Dockerfile.gcc12 .work`,
and check the actual compiler version. Use a disposable build environment.

A complete zlib example, `.work/zlib.json`, uses the affected and fully fixed
commits documented for CVE-2022-37434:

```json
{
  "cve": "CVE-2022-37434",
  "recipe": "zlib",
  "affected_commit": "b8bd09801f4a2c224655e14edffc5793943a33d2",
  "fix_commit": "1eb7682f845ac9e9bf9ae35bbfb3bad5dacbd91d",
  "toolchains": ["gcc-12"],
  "optimizations": ["-O2"],
  "positions": ["pie"]
}
```

```bash
CVE=CVE-2022-37434
python -m tools.source_build --spec .work/zlib.json \
  --cache .work/cache --image gcc-12=vi-gcc-12 \
  --output .work/zlib-builds
python -m tools.mask_miner --source-builds .work/zlib-builds/manifest.json \
  --cache .work/cache --output .work/CVE-2022-37434.miner.json
```

The manifest pins compiler identities, container image IDs, source revisions,
flags, archives and linked hosts by SHA-256. A failed/incomplete build matrix
cannot be mined. Mining also needs access to the negative-control corpus.
Debian is the default; pass `--ubuntu-series` and `--ubuntu-snapshot` to
`mask_miner` to use Ubuntu controls instead.
Use `--repository PATH` with a local upstream Git clone.
For a wider matrix, choose available compilers (`gcc-12`, `gcc-14`, `clang-16`,
`clang-19`), optimizations (`-O1`, `-O2`, `-O3`, `-Os`) and positions (`pic`,
`pie`, `nopie`); provide an image for each compiler. Identical machine-code
forms do not need separate masks merely because the distribution differs.

### Interpret the miner report

`coverage` lists selected positive masks, builds covered, `uncovered` builds
and (for package builds) `missing_form`. The selected masks form a greedy
cover, not an optimal or proven CVE detector. `control_failures` identifies incomplete
negative controls. A `NONE` or `NO_FIX_DIFF` result requires another source
build, a different binary pair or manual localization. For source builds,
coverage is measured on the actual linked hosts.

Check that each selected window belongs to the vulnerable operation in the
patch, including inlined code. A pattern absent from fixed builds can still
represent an unrelated compiler change. `fixed_candidates` are diagnostic
only: a fixed-code match must not suppress a separate vulnerable instance.

## 3. Create a test record

For a report containing selected coverage:

```bash
python -m tools.manual_rules init --cve "$CVE" \
  --from-report ".work/$CVE.miner.json" --output ".work/$CVE"
```

This produces `pack.json` and `rules-exec.yar` in a new directory. Report
imports are test-channel records. No machine-code analysis or approval is
implied by their creation. Inspect the selected alternatives and report
before testing them. For an existing CVE, work on a copy of its directory,
retain existing record IDs and masks, and add only justified alternatives.
Import new candidates into a separate empty directory (for example
`.work/$CVE-new`) before combining them with the existing pack.
After editing the pack, regenerate the YARA source:

```bash
python -m tools.manual_rules render --directory ".work/$CVE"
```

If you have reviewed a mask manually, place its hex bytes in `.work/mask.hex`
(the format is hexadecimal bytes and `??` wildcards, at least 28 bytes and
24 completely fixed bytes), and create a test record with:

```bash
python -m tools.manual_rules init --cve "$CVE" \
  --hex "$(cat .work/mask.hex)" --output ".work/$CVE"
```

Repeat `--hex` for distinct alternatives. For a manually selected interval,
use the Factory disassembler (`factory.disasm.disassemble`) on whole,
contiguous instructions; do not concatenate code across sections or objects.
Review wildcarded relocations, branches, data flow and the upstream fix.

## 4. Validate on real binaries

Create a sample manifest, `.work/$CVE.samples.json`, using the actual CVE ID,
paths and hashes (`sha256sum FILE`). Each sample must have a documented source
and reason for its affected/fixed/unrelated classification. For example:

```json
{
  "schema_version": 1,
  "cve": "CVE-YYYY-NNNN",
  "samples": [
    {"id":"a1","path":"affected.so","sha256":"SHA256","label":"affected","origin":"PACKAGE_OR_COMMIT","label_basis":"UNFIXED_CODE"},
    {"id":"f1","path":"fixed.so","sha256":"SHA256","label":"fixed","origin":"PACKAGE_OR_COMMIT","label_basis":"COMPLETE_FIX"},
    {"id":"u1","path":"unrelated.so","sha256":"SHA256","label":"unrelated","origin":"PACKAGE_OR_COMMIT","label_basis":"UNRELATED_COMPONENT"}
  ]
}
```

Paths are relative to the manifest or absolute. `backport` is an additional
negative label for a verified corrected build. Add independent controls for
all claimed profiles. Build the Scanner as described in [Development](DEVELOPMENT.md)
or use the executable `vulnimprint-scan` from a compatible release.

```bash
SCANNER=build/scanner/vulnimprint-scan
python -m tools.binary_samples --cve "$CVE" \
  --pack ".work/$CVE/pack.json" --samples ".work/$CVE.samples.json" \
  --scanner "$SCANNER" --output ".work/$CVE.native.json"
```

The command compiles the candidate's YARA source with the native Scanner in a
temporary directory, checks the reference matcher and compares the native
record, pattern, offset and length for every observation. `--database PATH`
optionally checks the same pack against an existing compiled database instead.
Without `--scanner`, the result is preliminary screening only.

Require `PASS_NATIVE`, correct offsets in the affected operation, no fixed or
unrelated matches, and independent positive evidence for each new pattern.
A failed holdout becomes a discovery sample if it is used to revise a mask;
reserve a new holdout before acceptance. A successful synthetic CI fixture
only proves matching mechanics, not CVE accuracy.

## 5. Contribute production masks

For a validated record, set its `channel` to `production` in `pack.json` and
record the upstream fix, supported compiled forms, sample SHA-256, observed
file offsets and limitations in its `notes`. Run `manual_rules render` after
editing and validate the final combined pack again. Place the accepted
`pack.json` and `rules-exec.yar` under `signatures/$CVE/`. Keep sample binaries
and reports under `.work/`; supply reproducible evidence with the pull request.

Production rules must use positive patterns only. Test-channel fixed-code
vetoes can suppress a separate affected copy and are not permitted in production.
No automatic production admission is performed by the Factory.

## Optional binary comparison tools

Use [Ghidra/ghidriff](https://github.com/clearbluejar/ghidriff) to locate
changed functions when symbols or DWARF are missing. Use
[BinExport](https://github.com/google/binexport) with
[BinDiff](https://github.com/google/bindiff) to compare additional compiled
forms, and [VxSig](https://github.com/google/vxsig) to propose common byte
patterns. Match analysis addresses to the original ELF ranges and review the
patch before importing any bytes. External tool output is a source of
candidates, not production evidence; the Factory and native validation above
apply equally. None of these optional tools is a Scanner or CI dependency.
