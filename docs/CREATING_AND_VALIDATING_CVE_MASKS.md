# Create and validate a CVE machine-code signature

VulnImprint detects known affected machine-code forms in Linux ELF64 x86-64
binaries, including library code embedded by static linking. A signature is
not a version check or a proof of exploitability. A single mask may cover
shared and embedded code; different compiled forms may require alternatives.

The objective is to extend coverage with positive masks attributable to the
target CVE, without introducing matches on fixed or unrelated controls.

## 1. Prepare the inputs

Work from the repository root in an isolated Linux x86-64 environment.
Keep credentials and unrelated private data out of sample and build directories.
Install the Factory requirements and use Python 3.12 or later:

```bash
python3 -m pip install -r requirements-factory.txt
mkdir -p .work
```

Identify the CVE, the complete fix (including follow-ups), the source package
and the exact source revisions or package versions. Verify sample labels
against the fix and distribution backports. A package version alone does not
establish that a particular machine-code form is present.

Collect affected, fixed and unrelated ELF samples. Include the compiled forms
for which coverage is required: shared libraries, linked executables and
relevant compiler or feature variants. Reserve independent samples before
selection when available. Keep binaries, builds and reports under `.work/`.
Use trusted sources; do not execute the sample programs. For negative controls,
include corrected versions of the same component, available backports and
historical fixed builds, as well as other components with similar code or
build configurations. The manifest minimum is not a sufficient measure of
coverage: choose controls for the claimed scope and report their counts.

### Describe the samples

Set `CVE` to the actual CVE ID and create `.work/$CVE.samples.json`. Replace
all illustrative values below with the actual paths, SHA-256 digests, origins
and label evidence. Compute file digests with `sha256sum FILE`.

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

Paths are absolute or relative to the manifest. Each ID and SHA-256 digest
must be unique within the manifest. Use regular files, not symbolic links.
If two packages contain byte-identical ELF files, list the binary once and
retain its provenance; conflicting labels for identical bytes must be
resolved. All three labels `affected`, `fixed` and `unrelated` are required.
Use `backport` for an additional verified corrected build.

### Obtain samples from packages

Use the exact binary packages for each verified source version, including
runtime libraries and development packages containing static archives.
Use packages from the distribution snapshot or the verified package cache
created by section 3. Debian packages are cached in `.work/cache/debs/`;
Ubuntu packages are in `.work/cache/ubuntu/debs/`. Filenames are content
digests, not package names: SHA-1 for Debian (as listed by the archive) and
SHA-256 for Ubuntu. Inspect the package metadata before selecting a
file; the binary package version is not necessarily the source version.
Verify the package digest against the trusted archive record.

For an already verified local DEB file, set `DEB` to its path and choose a
fresh extraction directory. Inspect and extract without installing the package:

```bash
dpkg-deb -f "$DEB" Package Version Architecture Source
sha256sum "$DEB"
dpkg-deb -x "$DEB" .work/package-sample
```

Use a separate extraction directory per package. Select the actual regular
ELF library file rather than a symlink, and use the `.a` files from the
matching development package for linked samples. Record the package identity,
package digest and binary digest. Do not mix runtime and development packages
from different source versions.

### Prepare linked samples from static libraries

Archive members are useful for source mapping, but a linked executable is
needed to demonstrate detection of embedded code. For a trusted, already
built x86-64 static archive, an inert host can be linked without running it:

```bash
printf 'int main(void) { return 0; }\n' > .work/host.c
# Set ARCHIVE to the actual .a file. Add required dependency libraries
# after --no-whole-archive when the component requires them.
cc -fPIE -pie -fno-lto .work/host.c -Wl,--whole-archive \
  "$ARCHIVE" -Wl,--no-whole-archive -o .work/host-pie
cc -fno-pie -no-pie -fno-lto .work/host.c -Wl,--whole-archive \
  "$ARCHIVE" -Wl,--no-whole-archive -o .work/host-nopie
readelf -h .work/host-pie .work/host-nopie
```

Use separate paths for each version and configuration. These examples
embed the component; they do not require a fully static system executable.
Use a compatible toolchain and the component's link dependencies. The
`-fno-lto` link mode requires usable native object code in the archive and
does not establish coverage of LTO-generated code. For LTO-only archives,
use the matching toolchain and explicitly record the linked form.

### Check existing coverage

Build the native Scanner as described in [Development](DEVELOPMENT.md), or
use a compatible released native executable. Set `SCANNER` to its path. For an existing CVE:

```bash
SCANNER=build/scanner/vulnimprint-scan
python -m tools.binary_samples --cve "$CVE" \
  --pack "signatures/$CVE/pack.json" --samples ".work/$CVE.samples.json" \
  --scanner "$SCANNER" --output ".work/$CVE.baseline.json"
```

Inspect `results` in the report, including each
sample's `label`, `matched`, `passed` and `matches`. `FAIL_NATIVE` can indicate
an uncovered affected sample or an unexpected negative match; distinguish
these cases before extending the record. No additional mask is needed if
all required forms are already covered and negative controls pass. Reuse
applicable evidence for unchanged rules, sample digests and Scanner semantics.

## 2. Choose a search route

| Condition | Method |
|---|---|
| Patch and target code can be located in the packages | Package mining |
| Package changes cannot be attributed to the target fix | Controlled source comparison |
| Target code is not directly identifiable in the ELF | Reference-based manual localization |
| Code is localized but mining does not produce a suitable window | Manual candidate selection |

Use the first applicable route and combine routes when necessary. A package
update may contain multiple CVE fixes. Separating two package versions is
not sufficient to establish attribution to one CVE.

## 3. Generate candidates using the Factory

### Debian packages

This route needs `dpkg-deb` (with zstd support), an authenticated GitHub CLI
(`gh`), and HTTPS access to Debian Snapshot, `debuginfod.debian.net`, OSV and GitHub. Use a
separate account or minimally scoped read-only credentials for public
reference retrieval. Keep credentials on the host; do not include them in
compiler images, sample directories, reports or submissions. Set
`SOURCE` to the Debian source package name, and `AFFECTED` and `FIXED` to
exact package versions:

```bash
python -m tools.mask_miner --cve "$CVE" --source "$SOURCE" \
  --affected "$AFFECTED" --fixed "$FIXED" \
  --cache .work/cache --output ".work/$CVE.miner.json"
```

Repeat `--affected` for additional affected versions. The miner obtains the
patch, packages and available debug symbols, locates changed functions,
normalizes windows and screens them against fixed and unrelated code.
Shared libraries and archive members are considered separately for discovery.
Validate embedded-code coverage on linked ELF samples.

For an advanced JSON job, use `--job JOB.json` instead of direct input
options (do not combine them):

```json
{
  "cve": "CVE-YYYY-NNNN",
  "source": "libxml2",
  "affected_builds": ["AFFECTED_VERSION"],
  "fixed": "FIXED_VERSION"
}
```

Supply `--cache` and `--output` as above. The optional `max_candidates` job
field limits the number of accepted candidates per search (0 means no limit).

### Ubuntu packages

Use Ubuntu with APT, `ubuntu-keyring`, `dpkg-deb` with zstd support, `gh` and
HTTPS access (use the host credential precautions above). Identify
exact package versions through the
[Ubuntu CVE tracker](https://ubuntu.com/security/cves) and Launchpad
publishing history. Choose UTC timestamps at which the versions are present
in the [Ubuntu Snapshot Service](https://snapshot.ubuntu.com/).

For Ubuntu 24.04 LTS (`noble`), set `SOURCE`, `AFFECTED`, `FIXED`,
`AFFECTED_SNAPSHOT` and `FIXED_SNAPSHOT` to the selected values:

```bash
python -m tools.mask_miner --cve "$CVE" --source "$SOURCE" \
  --affected "$AFFECTED" --fixed "$FIXED" --ubuntu-series noble \
  --ubuntu-snapshot "$AFFECTED_SNAPSHOT" --ubuntu-snapshot "$FIXED_SNAPSHOT" \
  --cache .work/cache --output ".work/$CVE.miner.json"
```

Use timestamps of the form `YYYYMMDDTHHMMSSZ`. One snapshot suffices if it
contains both versions. Run a separate job for each release. JSON jobs use
`ubuntu_series` and `ubuntu_snapshots` together. The APT index fetch covers
release, updates, security and backports, with `main`, `universe`, `restricted`
and `multiverse` for each timestamp; the update timeout is 600 seconds.
Use only the snapshots needed for the exact versions and reuse the cache.

APT verifies signed indexes in an isolated configuration, and downloaded
packages are verified against their recorded SHA-256. Debug information is sought in matching debug packages, then by ELF
build ID from `debuginfod.ubuntu.com` when available. A
missing debug file is not proof that the target code is absent. If the exact
package cannot be obtained, use another verified snapshot or source builds.
Ubuntu runtime libraries are usually stripped. When no debug file is found
for a shared library, the report lists that library with the reason
`no debug symbols` and does not mine it, while members of the development
package's static archives are still mined. Cover the shared form with the
reference-based route in section 4.

### Source builds

Use paired source builds to localize an isolated fix or obtain controlled
compiler/linkage variants. Use the same architecture, compiler, optimization,
feature configuration and dependencies in both builds. For attribution,
select revisions differing only by the complete target fix; a wider revision
range is suitable for coverage discovery only after its changes are reviewed.
Where the target package is based on an older upstream version, use its
corresponding source and the verified distribution backport, or an equivalent
reviewed fix in an isolated local source tree. Do not equate an unrelated
upstream version with the distribution build.

Source Build needs Docker, Git, an unprivileged user and compiler images
containing the component's build tools and dependency headers. Recipes are
trusted project code in `tools/recipes/RECIPE.json`, not arbitrary external
commands. Select an existing suitable recipe or provide a reviewed recipe
for a new component in a disposable local checkout (which may be located
under `.work/`). The recipe must be in that checkout's `tools/recipes/`;
Source Build has no alternate recipe-directory option. Run the command from
that checkout. Do not place a temporary recipe in the submission. Its fields
are:

| Field | Meaning |
|---|---|
| `name` | Recipe name matching the spec and filename stem |
| `repository` | Upstream GitHub `owner/repo` |
| `build` | Ordered nonempty list of shell build commands using `CC` and `CFLAGS` |
| `archives` | Unique relative paths to the resulting `.a` files |
| `link_flags` | Optional list of additional linker arguments, e.g. `-lm` |

A recipe and image must be suitable for both revisions. The zlib recipe, for
example, can use this compiler image:

```dockerfile
FROM ubuntu:24.04
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc-12 make binutils libc6-dev && rm -rf /var/lib/apt/lists/*
```

Save it as `.work/Dockerfile.gcc12` and build it with:

```bash
docker build --platform linux/amd64 -t vi-gcc-12 \
  - < .work/Dockerfile.gcc12
```

Provision additional images only for the selected compilers. The supported
spec values are `gcc-12`, `gcc-14`, `clang-16`, `clang-19`; `-O1`, `-O2`, `-O3`,
`-Os`; and `pic`, `pie`, `nopie`. The image above provides only gcc-12.
Other recipes may need CMake, development headers or other build dependencies.

Create `.work/source-spec.json` from the following template. It uses the
zlib recipe and one compiler lane. Replace the illustrative CVE and commit
values with the actual CVE and verified single-fix commit for the component.
Use the recipe that matches the component. Set `CVE` and `SOURCE` to the
matching CVE and distribution source package. This is a specification template,
not a prevalidated revision pair.

```json
{
  "cve": "CVE-YYYY-NNNN",
  "recipe": "zlib",
  "fix_commit": "FULL_FIX_COMMIT_SHA",
  "toolchains": ["gcc-12"],
  "optimizations": ["-O2"],
  "positions": ["pie"]
}
```

Both revisions use full Git commit hashes. `affected_commit` must be an
ancestor of `fix_commit`. If omitted, Source Build uses the sole parent of
the fixed commit; specify it for multi-commit fixes or merge commits
when an applicable affected ancestor is known. A root commit has no affected
ancestor and cannot form such a pair. The build tool does not
verify the semantic isolation of the revision range.

```bash
python -m tools.source_build --spec .work/source-spec.json \
  --cache .work/cache --image gcc-12=vi-gcc-12 --output .work/source-builds
python -m tools.mask_miner --source-builds .work/source-builds/manifest.json \
  --source "$SOURCE" --cache .work/cache --output ".work/$CVE.miner.json"
```

Source Build uses `-g` and records compiler identities, flags, image IDs,
source revisions and digests of the archives and linked hosts. Its output
contains `fix.diff` and `manifest.json`; incomplete matrices cannot be mined.
Use `--repository PATH` to select an existing local Git clone containing
both verified revisions. Without it, Source Build clones or updates a GitHub
mirror using host network access. The `--output` directory must be absent or
empty. Supply an `--image COMPILER=IMAGE` for every selected toolchain.

Always specify `--source` with the actual distribution source package name
when mining source builds (e.g. `libpng1.6`, not a recipe named `libpng`).
This excludes the component from the unrelated-control corpus. Without
`--source`, the miner uses the recipe name. Debian controls are the default;
the initial download may be substantial even with a local source clone.
Reuse `.work/cache`. Add the Ubuntu series and snapshot options to use
Ubuntu controls instead.

### Interpret the miner report

`coverage` contains selected positive masks, builds covered, `uncovered`
builds and, for package builds, `missing_form`. Selection is a greedy cover
of available candidates, not an exhaustive proof of all possible signatures.
Review `control_failures` for incomplete negative controls. `fixed_candidates`
are diagnostic only. A `NONE` or `NO_FIX_DIFF` result does not establish that
no mask exists: use the manual route if localization or candidate selection
is incomplete.

## 4. Localize and select masks manually

### Establish a reference

Use an attributed affected/fixed source pair and matching debug information.
Reuse an existing reference when it corresponds to the required source and
build. For a new reference use the controlled source-build procedure above.

1. Identify the changed source operation and its complete fix. Review the
   source diff, including the actual changed lines and surrounding context.
2. Locate the corresponding code using symbols and DWARF line information
   from the exact reference build. GNU binutils can display the symbol
   table, decoded line information and source-associated disassembly:

   ```bash
   readelf -Ws "$REFERENCE_ELF"
   readelf --debug-dump=decodedline "$REFERENCE_ELF"
   objdump -d -l "$REFERENCE_ELF"
   ```

   Set `REFERENCE_ELF` to the reference ELF with debug information; when
   using separate debug files, verify their build identity first.
3. Review the reference affected/fixed disassembly in context. Record which
   operation the changed code represents, not merely which function changed.
   `tools.patch_map` is a Python helper used by Miner: `parse_patch(text)`
   returns pre-image hunk ranges, and `map_patch(debug_file, text)` returns
   candidate function ranges, line addresses and unmatched files. The helper
   handles C/C++ source files and headers, not arbitrary languages. Hunk ranges
   include context; filename basenames and approximate upstream line numbers
   are not exact source attribution. For multi-section relocatable objects,
   the helper may fall back to symbol-based localization.

### Transfer localization to the target ELF

Use the most reliable available evidence: exact matching symbols and debug
information, then correspondence with an identified reference or named
archive member. Inspect the containing function, code references (including
function-pointer references) and inline context. Use the target ELF's own
addresses and section mapping; an analysis tool's image base is not a
universal offset. Code with ambiguous correspondence is not eligible.

When ranking structural correspondences, define the representation,
similarity metric, acceptance criteria and search bounds before selection.
A score ranks possible matches; it does not prove that the matched operation
belongs to the CVE. Retain the source reference and evidence for the selected
region, and record any unresolved compiled form. For each proposed mask,
retain the source revision and fix reference, reference and target ELF digests,
compiler configuration when known, attributed location, and the basis for
accepting the correspondence. Do not use a similarity threshold as the sole
basis for accepting a rule. If the correspondence remains ambiguous, keep the
form outside the claimed coverage.

### Select the machine-code window

Use actual affected ELF bytes in an attributed region. Choose contiguous,
instruction-aligned sequences that preserve a distinguishing affected-code
feature. The Factory's `factory.disasm.disassemble` accepts symbols or
address ranges; coordinates are ELF virtual addresses for linked files and
file offsets for relocatable objects. Keep independent code regions separate.

The `factory.disasm.normalized_windows` defaults are 6–15 instructions,
28–96 bytes, at least 24 fixed bytes, at least 70% fixed bytes and a fixed run
of at least six bytes. These limits define the automatic generator, not every
possible mask. Manual records accept hexadecimal byte tokens and `??`
wildcards with at least 28 bytes and 24 fixed bytes. Do not wildcard away the
distinguishing operation or join disjoint regions.

Among equally covering candidates with the same control results, prefer
those containing more attributed instructions and less incidental code.
Evaluate candidates against the entire executable code of the negative
samples, not just the corresponding function. A candidate that merely
overlaps an attributed instruction is not sufficient. Use the record and
native validation commands below to import and validate the resulting mask.

## 5. Create or extend a test record

Import selected masks from a Miner coverage report into an empty directory:

```bash
python -m tools.manual_rules init --cve "$CVE" \
  --from-report ".work/$CVE.miner.json" --output ".work/$CVE-new"
```

For a manually selected and normalized mask, save the hex tokens in
`.work/mask.hex` and use this import route instead:

```bash
python -m tools.manual_rules init --cve "$CVE" \
  --hex "$(cat .work/mask.hex)" --output ".work/$CVE-new"
```

Repeat `--hex` for additional alternatives. Both routes generate a test pack
with canonical rules. A pattern entry contains `id`, `hex`, `length` (number
of byte tokens) and `fixed_bytes` (number of fully specified byte tokens).
Use the generated entries rather than calculating those counts manually.

For an existing CVE, copy `signatures/$CVE/` to a new `.work/$CVE/` directory.
Append only the new rule entries from the imported pack to the appropriate
existing record; give them IDs unique within that record. A byte pattern that
the record already contains is rejected as a duplicate. Preserve the
existing record ID, pattern IDs, bytes and order. Set the record under
validation to `test`. If a distinct record is needed, use a unique stable
`--record-key` when initializing it; do not replace an existing record's ID.
For a new CVE, rename `.work/$CVE-new` to `.work/$CVE`.

With the resulting candidate at `.work/$CVE/`:

```bash
python -m tools.manual_rules render --directory ".work/$CVE"
python -m tools.manual_rules lint --directory ".work/$CVE"
```

See [Database](DATABASE.md) for the source record format.

## 6. Validate the candidate pack

Use the manifest and native Scanner from section 1 (set `SCANNER` even for
a new CVE):

```bash
python -m tools.binary_samples --cve "$CVE" \
  --pack ".work/$CVE/pack.json" --samples ".work/$CVE.samples.json" \
  --scanner "$SCANNER" --output ".work/$CVE.native.json"
```

The command compiles the candidate rules with the native Scanner and compares
reference and native matches by record, pattern, file offset and length.
`--database PATH` optionally uses an existing compatible compiled database.
Without `--scanner`, results are preliminary only.

Require `PASS_NATIVE`, `native_yara_x_executed: true`, and an attributed
occurrence for every new mask. The final record must find the affected samples
in its declared scope and must not match fixed, backport or unrelated
controls, including available historical fixed builds. The validator returns
`FAIL_NATIVE` (exit 2) if any listed affected sample is missed, a negative
sample matches, or reference and native matches disagree. A manifest that
violates the rules in section 1 (for example a duplicate ID or digest, a
missing file or symbolic link, missing `origin` or `label_basis`, or a missing
label class) is rejected with exit 2 and produces no report.

For partial coverage, retain the full manifest and its report. If the record
adds valid coverage and the only failures are known affected misses, declare
the supported positive subset explicitly. Prepare a second manifest in the
same directory as `.work/$CVE.scoped.samples.json`, retaining every
applicable fixed, backport and unrelated control. Validate that scope:

```bash
python -m tools.binary_samples --cve "$CVE" \
  --pack ".work/$CVE/pack.json" --samples ".work/$CVE.scoped.samples.json" \
  --scanner "$SCANNER" --output ".work/$CVE.scoped.native.json"
```

Require `PASS_NATIVE` on that scope. Record all excluded
affected IDs, digests and forms in the coverage evidence and notes. Do not
remove affected misses from the full coverage account, relabel them or use a
scoped pass to conceal negative matches or native/reference disagreements.
A scoped pass does not establish detection of the excluded forms.

Evaluate reserved samples separately when available. Samples used to select
or modify the mask are not independent holdout controls. Report the actual
scope and do not infer universal detection from a native pass. Native
matching verifies detection behavior, not source attribution by itself. A
passing report is evidence for review, not automatic production admission.

### Optional whole-rootfs negative control

Use a local filesystem whose contents are suitable negative controls for the
target CVE. Use a native Scanner supporting `--rootfs` and scan with the
candidate rules, not the installed production database. Set `CONTROL_ROOT`
to the extracted filesystem directory:

```bash
"$SCANNER" scan --rules ".work/$CVE/rules-exec.yar" --rootfs --json \
  "$CONTROL_ROOT" > ".work/$CVE.rootfs.json"
```

Require a completed scan (exit 0, `errors` and `truncated_files` both zero,
and a nonzero `files_scanned`), and no target-CVE matches. Inspect any
finding and its provenance; a filesystem containing affected code is not an
unrelated control. See [Usage](USAGE.md) for the JSON report fields.

## 7. Publish the accepted signature

Set the accepted record's `channel` to `production` and retain only positive
rules. Production records must not contain `fixed_rules`: a range-wide veto
can suppress a separate affected copy. Add factual `notes` with the fix
reference, sample versions and SHA-256 digests, offsets, covered and uncovered
forms and validation scope. Do not claim independent coverage without
independent samples. Evidence must correspond to the final combined patterns
and record identities; revalidate if matching content or Scanner semantics
change.

Regenerate and lint the final pack, place both `pack.json` and `rules-exec.yar`
in `signatures/$CVE/`, then check the source tree:

```bash
python -m tools.manual_rules render --directory "signatures/$CVE"
python -m tools.manual_rules lint --directory "signatures/$CVE"
python -m scripts.check_cve_source_tree
```

The two signature files and their evidence are the submission. `make format`
applies to Python and C++ source, not signature JSON or YARA; for code changes
follow [Development](DEVELOPMENT.md). The PR's existing CI runs formatting,
functional tests, security lint, database assembly and native fixture checks.
Synthetic fixtures establish Scanner mechanics, not CVE accuracy. Keep sample
binaries and reports under `.work/`. Keep temporary recipes in the disposable
checkout described in section 3, not in the submitted change. Supply
reproducible evidence with the PR. See [Contributing](../CONTRIBUTING.md).

Report the outcome for the full requested scope, separately from validator
statuses:

| Outcome | Meaning |
|---|---|
| Covered | Existing rules pass for the requested scope. |
| Complete | New accepted rules cover every required affected sample. |
| Partial | New accepted rules extend coverage; specified affected forms remain uncovered. |
| Unresolved | No additional rule is admissible; state the specific missing evidence, attribution or search limitation. |

If no acceptable candidate is obtained, leave the production record unchanged.
Claim that no mask exists only within an explicitly defined, fully examined
search space. A CVE with no signature belongs in a proposal, not the signature
tree.
