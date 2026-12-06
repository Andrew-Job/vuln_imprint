# CVE source records and compiled database

## Source model

Each directory `signatures/CVE-YYYY-NNNN.../` contains a schema-version-3
`pack.json` with one or more independent DB records and the canonical
YARA-X source `rules-exec.yar` derived from the pack. One record belongs to
exactly one CVE; patterns shared with another CVE are duplicated in a separate
record.

```json
{
  "schema_version": 3,
  "cve": "CVE-2026-12345",
  "records": [
    {
      "record_id": "VI_0123456789ABCDEF01234567",
      "channel": "test",
      "source_type": "manual",
      "platform": {
        "os": "linux", "format": "ELF", "arch": "x86-64",
        "bits": 64, "abi": "sysv"
      },
      "rules": [{
        "id": "CVE-2026-12345-pattern-0",
        "hex": "90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90 90",
        "length": 28,
        "fixed_bytes": 28
      }]
    }
  ]
}
```

A record may also carry `fixed_rules`: patterns of the *fixed* code at the edit
the patch made. They use the same fields and limits as `rules`, with ids such
as `CVE-2026-12345-fixed-00`. The rule matches when any `rules` pattern is
found and no `fixed_rules` pattern is found in the same executable range
(`any of ($v*) and not any of ($f*)`). This can also suppress a distinct
vulnerable copy in that range, so production records must not use a range-wide
fixed veto. Source validation rejects such records before database assembly.
Use positive patterns specific to the vulnerable operation instead. Fixed
patterns remain useful for test-channel diagnostics and candidate review.
Records without `fixed_rules` match on any vulnerable pattern.

The example bytes are synthetic, **not** a CVE detector. Each `record_id`
is globally unique, stable and deterministic. Its `record_sha256` covers the
canonical content of that record independently of sibling records in the
same CVE. Each pattern has validated syntax, length and fixed-byte metadata.

There are exactly two inclusion channels:

| Channel | Test database | Production database |
|---|---|---|
| `test` | included | excluded |
| `production` | included | included |

Channel assignment makes no claim about accuracy, exploitability, compiler
coverage or the absence of false positives. New manual records default to
`test`. Propose CVEs without masks in GitHub issues, not the signature tree.

## CVE catalog and release coverage

The maintained [CVE source tree](../signatures/README.md) is the source of
truth for individual CVE records. Each published release carries an
`index.json` describing the CVEs, records, channels and patterns included in
that particular compiled database. Consult the corresponding release
artifacts for its exact coverage rather than relying on a static count in
this document.

Record CVE-specific source references, binary sample digests, observed offsets
and coverage scope for newly admitted or modified production signatures.
Keep sample binaries and validation reports under `.work/` and supply
reproducible evidence with the pull request.

## Platform profiles

`platform` has five dimensions: `os`, `format`, `arch`, `bits` and `abi`.
The profile is part of each CVE record's detection scope. Extending the set of
recognized profiles requires coordinated support in Scanner, Factory,
source validation and native integration tests. A JSON metadata edit alone
is insufficient. See [Architecture](ARCHITECTURE.md).

## Assembly

From the repository root, with the native Scanner built:

```bash
python -m tools.production_db assemble --signatures signatures \
  --output build/db-production --scanner build/scanner/vulnimprint-scan
```

The default channel is `production`. Use `--channel test` and a separate empty
output directory to include test records. Assembly checks every source record,
compiles YARA-X rules and verifies the compiled database. To check a database
received from elsewhere:

```bash
python -m tools.production_db verify --database build/db-production \
  --scanner build/scanner/vulnimprint-scan
```

The `pack.json` schema version is **3**. The compiled database index schema
version is **3**. A database directory contains four files:

| Artifact | Purpose |
|---|---|
| `database.yar` | Readable canonical YARA-X source |
| `database.yarc` | Serialized native YARA-X rules |
| `index.json` | Engine, platform, channel, CVEs, record hashes and counts |
| `SHA256SUMS` | SHA-256 of the other three files |

The index is the authoritative list of included records. `source_cves` and
`excluded_from_channel_cves` identify the scope of the source catalog. Use the
Scanner and database from the same release; the installed launcher checks
`SHA256SUMS` before scanning. A match reports its CVE, independent record ID,
pattern and original file offset.

## Author a signature

Use the [CVE signature guide](CREATING_AND_VALIDATING_CVE_MASKS.md). The
`tools.manual_rules` commands create a test record from hex masks or a miner
report (`init`), regenerate its YARA source (`render`) and validate the pack
and rules (`lint`). The native Scanner validates candidate packs directly via
`tools.binary_samples` without assembling a full release database.
