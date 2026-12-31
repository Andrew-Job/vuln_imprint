# Create a CVE machine-code signature

A signature is a set of masks: short byte patterns of the affected code. It
finds that code wherever it was compiled into, a shared library or an
executable that links the library statically.

The same source compiles to different machine code. `-O2` and `-O3`, GCC and
Clang, or two distributions can each need their own mask. So a CVE usually
collects several masks, and a match of any one of them reports it. Start with the
builds you have and add masks as you meet new ones. For example,
[CVE-2026-85091](../signatures/CVE-2026-85091/pack.json) has seven: for GCC and
Clang at `-O1` to `-O3`, and for Ubuntu and Debian packages.

The steps are: collect samples, find masks, record them, validate, submit.
The commands below work with Linux ELF x86-64 binaries.

## 1. Set up and collect samples

Work from the repository root on Linux, in an isolated environment. Keep
binaries, builds and reports under `.work/`.

```bash
mkdir -p .work
python3 -m venv .work/venv                          # Python 3.12+
. .work/venv/bin/activate
python -m pip install -r requirements-factory.txt
CVE=CVE-YYYY-NNNN
```

Build the Scanner as described in [Development](DEVELOPMENT.md), or take it
from a release, and point `SCANNER` at it:

```bash
SCANNER=build/scanner/vulnimprint-scan
```

You need three kinds of binaries:

- **affected** — the vulnerable code, in every form you want to detect;
- **fixed** — the same component with the fix. Label distribution backports
  `backport`; they are checked the same way, next to at least one `fixed`
  sample;
- **unrelated** — other components, ideally with similar code.

The more fixed and unrelated binaries you check, the more you can trust the
mask. Check labels against the fix itself: distributions often backport fixes
without changing the upstream version.

List the samples in `.work/$CVE.samples.json`:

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

Paths are absolute or relative to the manifest and point to regular files. Each
`id` and digest (`sha256sum FILE`) appears once. All of `affected`, `fixed` and
`unrelated` must be present.

### Take binaries from packages

Download packages from [Debian Snapshot](https://snapshot.debian.org/) or
[Launchpad](https://launchpad.net/ubuntu), or run Route A first and use what it
saves in `.work/cache/`. Libraries from other source packages make good
unrelated samples.

Extract a package without installing it, one directory per package:

```bash
dpkg-deb -f "$DEB" Package Version Source
dpkg-deb -x "$DEB" .work/package-sample
```

Use the real library file, not the symlink. The `.a` files come from the
matching `-dev` package. The Factory keeps downloaded packages in
`.work/cache/debs/` (Debian) and `.work/cache/ubuntu/debs/` (Ubuntu), named by
digest.

### Make linked samples

To cover statically linked code, link the archive into an empty program. The
program is only scanned, never run:

```bash
printf 'int main(void) { return 0; }\n' > .work/host.c
cc -fPIE -pie -fno-lto .work/host.c \
  -Wl,--whole-archive "$ARCHIVE" -Wl,--no-whole-archive -o .work/host-pie
cc -fno-pie -no-pie -fno-lto .work/host.c \
  -Wl,--whole-archive "$ARCHIVE" -Wl,--no-whole-archive -o .work/host-nopie
```

Add the component's link dependencies after `--no-whole-archive` if it has any.

### Check existing coverage

This step applies when `signatures/$CVE/` already exists; for a new CVE go to
step 2.

```bash
python -m tools.binary_samples --cve "$CVE" \
  --pack "signatures/$CVE/pack.json" --samples ".work/$CVE.samples.json" \
  --scanner "$SCANNER" --output ".work/$CVE.baseline.json"
```

`results` in the report shows what each sample matched. Missed affected samples
are the forms that need a new mask; the status is then `FAIL_NATIVE` with exit
code 2.

## 2. Choose how to find masks

| You have | Use |
|---|---|
| Affected and fixed distribution packages | [Route A](#route-a-mine-from-packages) |
| A fix commit, and want several compilers and `-O` levels | [Route B](#route-b-build-across-compilers-and-optimization-levels) |
| A target binary the automatic routes did not cover | [Route C](#route-c-find-the-mask-by-hand) |

The routes combine: each one can add masks to the same CVE.

### Route A: mine from packages

The miner downloads the patch, packages and debug symbols, finds the changed
functions, builds candidate windows and screens them against fixed and
unrelated code.

It needs `dpkg-deb` with zstd support, an authenticated GitHub CLI (`gh`) and
HTTPS access to the package archives, OSV and GitHub. Use read-only credentials
and keep them out of sample directories and reports.

Debian:

```bash
python -m tools.mask_miner --cve "$CVE" --source "$SOURCE" \
  --affected "$AFFECTED" --fixed "$FIXED" \
  --cache .work/cache --output ".work/$CVE.miner.json"
```

`SOURCE` is the source package name; `AFFECTED` and `FIXED` are exact package
versions. Repeat `--affected` for more versions.

Ubuntu 24.04 (also needs APT and `ubuntu-keyring`):

```bash
python -m tools.mask_miner --cve "$CVE" --source "$SOURCE" \
  --affected "$AFFECTED" --fixed "$FIXED" --ubuntu-series noble \
  --ubuntu-snapshot "$AFFECTED_SNAPSHOT" --ubuntu-snapshot "$FIXED_SNAPSHOT" \
  --cache .work/cache --output ".work/$CVE.miner.json"
```

Find versions in the [Ubuntu CVE tracker](https://ubuntu.com/security/cves).
Snapshots are [Ubuntu Snapshot Service](https://snapshot.ubuntu.com/)
timestamps (`YYYYMMDDTHHMMSSZ`) at which those versions are published; one is
enough if it holds both.

The same options can be given as a file with `--job JOB.json`:

```json
{
  "cve": "CVE-YYYY-NNNN",
  "source": "libxml2",
  "affected_builds": ["AFFECTED_VERSION"],
  "fixed": "FIXED_VERSION"
}
```

### Route B: build across compilers and optimization levels

Source Build compiles the revision before and after a fix with every
combination you ask for. The miner then picks patterns that cover as many of
those builds as possible.

| Option | Values |
|---|---|
| `toolchains` | `gcc-12`, `gcc-14`, `clang-16`, `clang-19` |
| `optimizations` | `-O1`, `-O2`, `-O3`, `-Os` |
| `positions` | `pic`, `pie`, `nopie` |

The build needs Git and Docker with BuildKit, run as a regular user. The mining
step also needs `dpkg-deb` with zstd support and HTTPS access to Debian Snapshot
for the unrelated controls; check `control_failures` in its report. Make one
image per compiler (add CMake or headers if your component needs them):

```bash
for compiler in gcc-12 gcc-14 clang-16 clang-19; do
  printf 'FROM ubuntu:24.04\nRUN apt-get update && apt-get install -y --no-install-recommends %s make cmake binutils libc6-dev\n' "$compiler" |
    docker build --platform linux/amd64 -t "vi-$compiler" -
done
docker image inspect -f '{{.Architecture}}' vi-gcc-12   # expect: amd64
```

Describe the build in `.work/source-spec.json`:

```json
{
  "cve": "CVE-YYYY-NNNN",
  "recipe": "zlib",
  "fix_commit": "FULL_FIX_COMMIT_SHA",
  "toolchains": ["gcc-12", "gcc-14", "clang-16", "clang-19"],
  "optimizations": ["-O1", "-O2", "-O3", "-Os"],
  "positions": ["pie", "pic"]
}
```

`fix_commit` is a full Git hash. The affected revision defaults to its parent;
set `affected_commit` for a fix made of several commits or a merge. The two
revisions should differ only by the fix.

```bash
python -m tools.source_build --spec .work/source-spec.json \
  --cache .work/cache --output ".work/source-builds-$CVE" \
  --image gcc-12=vi-gcc-12 --image gcc-14=vi-gcc-14 \
  --image clang-16=vi-clang-16 --image clang-19=vi-clang-19
python -m tools.mask_miner \
  --source-builds ".work/source-builds-$CVE/manifest.json" \
  --source "$SOURCE" --cache .work/cache --output ".work/$CVE.miner.json"
```

The `source_build` output directory must be empty. `--repository PATH` uses a local clone instead of
downloading. `--source` is the distribution package name (for example
`libpng1.6`), which keeps the component out of the unrelated controls.

Recipes for `zlib`, `expat` and `cjson` are in `tools/recipes/`. To add a
component, write a recipe next to them:

| Field | Meaning |
|---|---|
| `name` | Same as the file name |
| `repository` | GitHub `owner/repo` |
| `build` | Shell build commands that use `CC` and `CFLAGS` |
| `archives` | Paths of the resulting `.a` files |
| `link_flags` | Optional extra linker arguments, such as `-lm` |

### Reading the miner report

- `coverage` — the selected patterns and the builds they cover.
- `uncovered`, `missing_form` — builds still needing a pattern. Try Route B or C.
- `control_failures` — negative controls that could not be checked.
- `fixed_candidates` — patterns of the fixed code, for diagnostics.
- `NONE` — the automatic search found no window. Use Route C.
- `NO_FIX_DIFF` (status of a version under `seeds`) — the CVE record links no
  GitHub commit or pull request. Give the patch in a `--job` file as
  `"diffs": [{"url": "FIX_URL", "diff": "UNIFIED_DIFF_TEXT"}]`, or use Route C.

### Route C: find the mask by hand

1. **Read the fix.** Note which operation changes, not only which function.

2. **Find that code in a binary.** A build with debug information is easiest:

   ```bash
   readelf -Ws "$ELF"                      # symbols
   readelf --debug-dump=decodedline "$ELF" # source line to address
   objdump -d -l "$ELF"                    # disassembly with lines
   ```

   For a stripped target, locate the function in a build with symbols first,
   then find the matching code in the target by its instructions, calls,
   constants and strings. Check the build ID before trusting a separate debug
   file.

3. **List candidate windows.** Save as `.work/find_mask.py`:

   ```python
   from pathlib import Path

   from factory.disasm import disassemble, normalized_windows

   code = disassemble(Path('.work/affected.so'), symbols=['function_name'])
   for pattern, offset, count in normalized_windows(code):
       print(hex(offset), count, pattern.to_hex())
   ```

   ```bash
   PYTHONPATH=. python3 .work/find_mask.py
   ```

   The bytes that depend on addresses are already replaced by `??`. To search an
   address range rather than a named function, pass
   `address_ranges=[(start, end)]`.

4. **Pick a window.** Good windows:

   - include the instructions of the changed operation;
   - are contiguous and start on an instruction boundary;
   - have at least 28 bytes, 24 of them fixed (`??` is not fixed);
   - avoid values that change between releases, such as source line numbers
     passed to logging or allocation macros.

5. **Repeat for other builds.** Check the window against your other affected
   builds, for example `-O2` and `-O3`. Where it does not match, pick another
   window from that build and add it to the same record.

## 3. Create the record

From a miner report:

```bash
python -m tools.manual_rules init --cve "$CVE" \
  --from-report ".work/$CVE.miner.json" --output ".work/$CVE"
```

Or from hand-picked masks, one `--hex` for each:

```bash
python -m tools.manual_rules init --cve "$CVE" \
  --hex "$MASK_O2" --hex "$MASK_O3" --output ".work/$CVE"
```

To extend an existing CVE, or to combine routes, copy its pack to `.work/$CVE/`
and add each new mask to `rules` of the record, keeping existing entries:

```json
{"id": "CVE-YYYY-NNNN-manual-01", "hex": "...", "length": 40, "fixed_bytes": 36}
```

`id` is unique within the record, `length` counts all byte tokens and
`fixed_bytes` those other than `??`. Running `init --hex` into a scratch
directory produces these values for you. Then:

```bash
python -m tools.manual_rules render --directory ".work/$CVE"
python -m tools.manual_rules lint --directory ".work/$CVE"
```

The record format is described in [Database](DATABASE.md).

## 4. Validate

```bash
python -m tools.binary_samples --cve "$CVE" \
  --pack ".work/$CVE/pack.json" --samples ".work/$CVE.samples.json" \
  --scanner "$SCANNER" --output ".work/$CVE.native.json"
```

A record is ready when the status is `PASS_NATIVE`: every affected sample is
found and no fixed, backport or unrelated sample matches. A false match means
the window needs to be more specific.

If the patterns cover only some of the affected forms, validate those in a
second manifest, `.work/$CVE.scoped.samples.json`, that keeps all the negative
controls, and list the covered and remaining forms in `notes`.

To screen a whole filesystem of unrelated software:

```bash
"$SCANNER" scan --rules ".work/$CVE/rules-exec.yar" --rootfs --json \
  "$CONTROL_ROOT" > ".work/$CVE.rootfs.json"
```

Expect `"cve_count": 0` and `"errors": 0` in the report; the exit code reports
scan completion, not matches. One run takes up to 10000 ELF files, so scan large
trees in parts.

## 5. Submit

Set `channel` to `production`, keep only patterns of the affected code (no
`fixed_rules`), and describe the evidence in `notes`: fix reference, sample
versions and digests, match offsets and covered forms.

```bash
python -m tools.manual_rules render --directory ".work/$CVE"
python -m tools.manual_rules lint --directory ".work/$CVE"
mkdir -p "signatures/$CVE"
cp ".work/$CVE/pack.json" ".work/$CVE/rules-exec.yar" "signatures/$CVE/"
python -m scripts.check_cve_source_tree
```

Open a pull request with the two files and the validation report details; see
[Contributing](../CONTRIBUTING.md). Sample binaries stay out of Git.
