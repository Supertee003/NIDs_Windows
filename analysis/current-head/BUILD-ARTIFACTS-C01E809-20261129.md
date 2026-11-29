# Build artifacts from current source `c01e809` — 2026-11-29

**RECORD-ID:** `BUILD-ARTIFACTS-C01E809-20261129`
**BUILD SOURCE:** `c01e8091995e3afb9e93e48ea3bd1d7cb6ae5cce`
**RECORDS HEAD AT READ TIME:** `b59f2d8d20f356fc4e5d72ffb11b0bf041472551`
**EVIDENCE LEVEL:** E1/E2 local build + read-only hash comparison. Not E5. No soak result.

## Commands run

```powershell
zig build                         # in repo root
go build -o aegis-nose.exe .       # in nose/
cargo build --release             # in repo root
```

`git status --short` was empty before and after; only ignored `zig-out`,
`nose/aegis-nose.exe` (ignored output) and `target/` were written. No tracked
source file changed.

## Resulting hashes

| Artifact | Source path | SHA-256 | Size |
|---|---|---|---|
| daemon | `zig-out\bin\aegis_nids.exe` | `F0E8E4E44C9776F0FC6FF20BF88122C3A08C072F60886A238D7E9AB9BEBD561F` | 5,305,344 |
| nose | `nose\aegis-nose.exe` | `0AC49A044A7D43CD5BD5925F6140E9E7FC471D5011CEBB18A0922250E40E7E5D` | — |
| PEP | `target\release\aegis_pep.dll` | `5E84CFF866660AAE7EEFD87EE8A9D997F52003B9085DC3210F0949AAFC68B178` | — |

String check (latin-1 bytes) on the fresh daemon finds `recovery_state`,
`last_transition_ms` and `data_loss_observed`, consistent with the AEGIS-003
slice at `c01e809`. The installed daemon
`6F548AF7641C1C476FB591D165ED734027ED18D93F980AFEA755C20A716BBB98` (4,978,176
bytes) contains none of those fields.

## Which artifacts are actually installed / to be used

| Component | Hash used by the owner script | Reason |
|---|---|---|
| daemon | `F0E8E4E4…` (fresh build) | only component whose source changed at `c01e809`; installed copy is stale |
| nose | `8C05FE48…` (already installed) | already validated for `c01e809`; fresh `go build` bytes differ from toolchain drift, so NOT installed |
| PEP | `6E05AAE1…` (already installed) | already validated for `c01e809`; fresh `cargo build` bytes differ from toolchain drift, so NOT installed |

The owner script verifies nose and PEP against those expected hashes and fails
closed instead of replacing them.

This record does not close a gate, create an E5/E6/E7 claim, or authorize a
host action.
