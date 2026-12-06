# CVE signature source tree

Each `signatures/CVE-YYYY-NNNN/` directory contains `pack.json` and
`rules-exec.yar`, defining at least one machine-code record for that CVE.

A CVE may own multiple records. Each record has a stable `record_id`, one
platform profile, one channel (`test` or `production`), and one or more machine
patterns. Records belong to exactly one CVE, even when patterns are identical.

| Channel | Test database | Production database |
|---|---|---|
| `test` | Included | Excluded |
| `production` | Included | Included |

The channel selects which database includes a record; it does not establish
CVE detection quality. The optional `notes` field records supported binary
forms, fix references and sample digests. New or changed production masks
require native validation on real binaries and documented evidence.

For the record format and database assembly, see [Database](../docs/DATABASE.md).
For creating signatures, see the [CVE guide](../docs/CREATING_AND_VALIDATING_CVE_MASKS.md).
