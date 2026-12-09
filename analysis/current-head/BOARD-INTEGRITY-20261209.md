# Board integrity — 2026-12-09 (build source `b3a08d0`)

**Status: findings, not a PASS.** This page records two defects found while
turning the phase audit into a current status for build source `b3a08d0`
(`5be4b51` records). Neither defect is a gate relaxation; both make the board
report *less* than it did before, because what it reported was not true.

The committed board at `dde0592` read `release: NOT SHIPPABLE — open gates:
soak_24h` (1/6). Two inputs did not support that reading.

## Defect A — `clean_host_e5` accepted a preflight for different bytes

`evaluate_clean_host` accepted any `PASS` preflight whose loader lived under
`C:\Program Files\AEGIS NIDS` and whose binding checks were present. It never
checked that the preflight measured the runtime that is deployed now.

The preflight the gate cited is
`admin-evidence/e5-preflight-20261206/preflight-postboot.json`. Its
`image_hash_runtime` check recorded `aegis_nids.exe` sha256
`4B61D55CE6B301906744C0C8DE5E039A93A2525FA1AC9AF531E7894C889D3CB2`.
No recent deploy installed those bytes:

| Deploy | Source | Installed `aegis_nids.exe` |
|---|---|---|
| `deploy-bundle-20261208-163855` | `a03cc3f` | `1D0A233BF4F5472C44DD75DD65EDB8C50652FAFDAFE293C366ABC812C1259CF5` |
| `deploy-bundle-20261209-161411` | `0954086` | `279823CB604C5B87F4A9ADE41291A4702D578ADB206C2369CC6CE8417D6C43BA` |
| `deploy-bundle-20261209-173609` | `b3a08d0` | `952E7285AB9EDDFBFAC61204CE6303A3F5E6FBDD83C8A536029B65BF2DDCC4E1` |

So the gate read `PASS` for bytes it had never seen, for at least three
candidates.

**Fix (E2).** `tools/final_audit.py::evaluate_clean_host` now requires the
preflight's observed runtime sha256 to equal the runtime sha256 of a deploy
artifact whose `source_commit` is the current runtime commit
(`_same_commit`, short/full hash safe). No deploy, no recorded hash, or a hash
no deploy installed fails closed. Pinned by four tests in
`tests/release/test_release_board.py` (27/27 pass).

**Consequence:** `clean_host_e5` is OPEN for `b3a08d0` until a fresh preflight
measures `952E7285…` on this host. `tools/host_preflight.py` still carries the
old pins (`4B61D55C…` runtime, `C1CFA83D…` minifilter); both must be updated to
the installed bundle before that preflight can pass.

## Defect B — the newest signature is signed by a key that is not a recorded anchor

The committed board's `release_signature: PASS` was produced by running
`final_audit.py` with
`AEGIS_RELEASE_TRUSTED_PUBLIC_KEY=VC391xIiFu+pztlUMOTGlrpJpOu95cOu1YxI70Sf9Jo=`.
That key is not one of the anchors recorded in
`docs/gates/RELEASE_TRUST_ANCHOR.md`:

| Anchor | Value | Scope |
|---|---|---|
| published v1.1 | `txigrGWzVRf/zJ3OGdrctW2eBqqy18LOJv6dY5keJ6o=` | `release/T20-final/466a226` |
| current source | `DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU=` | `aa3b7b0` / `c01e809` records |

`VC391…` signs `release/T20-final/1d7c2bd`, `9a30b50` and `164fe84`. The anchor
doc's own rotation procedure says a new key must be recorded there "in a commit
that also re-signs the candidate"; that never happened. Supplying the signing
key as its own trust anchor is circular: it proves the tree is self-consistent,
not that the owner approved the key.

**Result under the recorded owner anchor.** Running
`final_audit.py --check` with `AEGIS_RELEASE_TRUSTED_PUBLIC_KEY` set to
`DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU=` reports:

```
OPEN  release_signature  [owner] release\T20-final\164fe84\signatures.json has no
      owner-approved trust anchor: release public key does not match the
      owner-approved trust anchor
```

**Owner decision required.** Either (a) record `VC391…` as an approved anchor
in `docs/gates/RELEASE_TRUST_ANCHOR.md` and accept that the agent generated it,
or (b) sign the current `b3a08d0` tree with the recorded `DCNPph…` key, which
stays outside the tree. The gate is OPEN until one of those happens. This page
does not choose between them.

## The honest board

Running the board with the recorded owner anchor and the freshness fix:

```
release: NOT SHIPPABLE (3/6 gates open)
  PASS  truth_artifacts   TRUTH_VALID at build source b3a08d0; SUMMARY_VALID
  PASS  component_audit   modules 74/74, prod failures 0, part_ii 5/5
  OPEN  release_signature newest tree signed by an unrecorded key (Defect B)
  OPEN  clean_host_e5     no preflight has measured the deployed b3a08d0 bytes (Defect A)
  OPEN  soak_24h          window armed 2026-12-09T17:41:08, IN_PROGRESS
  PASS  evidence_debt     unnamed product files 0 <= baseline 0
```

The earlier "1/6" and "2/6" readings are HISTORICAL. They are not current
truth: one accepted an unrelated preflight, the other accepted a self-supplied
anchor.

## What is actually running

- Deployed bundle: `b3a08d0`, runtime `952E7285…`, installed 2026-12-09T17:36:56.
- Soak window: `admin-evidence/e5-soak-20261209b/`, start `2026-12-09T17:41:08`,
  budgets `--loss-budget 0 --shed-budget 0`, monitor task
  `AegisSoakMonitor_20261209b` every 20 min, `verdict=IN_PROGRESS` with all
  counter deltas 0 at the last check.
- Nothing on the host may restart `AegisNids` or reload `AegisMinifilter` until
  that window closes; a restart makes the counter deltas meaningless.

## Exact path to 6/6 (no gate is relaxed)

1. `soak_24h` — let the `b3a08d0` window reach 24 h with zero budget violations
   and its own `result.json`/`soak-24h-final.json` saying `PASS`.
2. `clean_host_e5` — update `tools/host_preflight.py` pins to the installed
   bundle, run it after the soak closes, and store the `PASS` under
   `admin-evidence/e5-preflight-20261209/`; `evaluate_clean_host` then binds it
   to the `b3a08d0` deploy by hash.
3. `release_signature` — owner records `VC391…` as an approved anchor, or signs
   the `b3a08d0` tree with `DCNPph…`. A new tree alone is not enough; the
   anchors must match.
