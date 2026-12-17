# Release trust anchor (owner approval)

The `release_signature` gate has two independent checks
(`tools/final_audit.py::verify_detached_signature`): the detached Ed25519
signature must verify over the `SHA256SUMS` bytes, and the signing key must
match an owner-approved anchor supplied as `AEGIS_RELEASE_TRUSTED_PUBLIC_KEY`.
The second check is what separates "cryptographically signed" from "signed by
the release key", and it is deliberately fail-closed: no anchor, no pass.

## Approved anchors

Two owner-approved Ed25519 anchors are recorded. Only **public** keys appear
here; private keys never enter the repository.

### Published-release anchor (2026-11-18, immutable identity)

```
txigrGWzVRf/zJ3OGdrctW2eBqqy18LOJv6dY5keJ6o=
```

| Field | Value |
|---|---|
| Algorithm | Ed25519, raw 32-byte public key, base64 |
| Approved by | owner (Supertee003), 2026-11-18 |
| Private key custody | local only, `.keys/aegis-release.ed25519` (git-ignored, never committed) |
| First release signed with this key | `release/T20-final/ad7948c` |
| Historical candidates (superseded) | `7d91e30` (superseded), `bece8f1` (rejected: unsigned drivers), `b597e71` (superseded by `466a226`) — do NOT verify these as current |
| Published candidate signed with this key | `release/T20-final/466a226` (v1.1, build source `a53eda8`) |

This key already signed `ad7948c`, so approving it preserved continuity. The
published `v1.1` / `466a226` / `a53eda8` identity is **not** rewritten by the
record below.

### Current-source anchor (2026-11-26, additive)

The owner explicitly approved generating a **new** Ed25519 key for the current
build source `aa3b7b0`, because the old release record predates that source and
cannot satisfy `commit_contains_runtime`. This is an additional trust anchor,
not a rewrite of history.

```
DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU=
```

| Field | Value |
|---|---|
| Algorithm | Ed25519, raw 32-byte public key, base64 |
| Approved by | owner, 2026-11-26 |
| Private key custody | `D:\aegis-tmp\keys\aegis-release-aa3b7b0.ed25519` (outside the tracked tree, owner-held, never committed) |
| Current candidate signed with this key | `release/T20-final/6c94b47` (digest `94F65BCC7B6D4E9C1CA977D1D74BAE4DCACD85CD4698754FEB3F1985EA15B1AE`) |
| Scope | release-record verification only; not E5/E6/E7 qualification |

Full record: `analysis/current-head/RELEASE-SIGNATURE-AA3B7B0-20261126.md`.

### Owner-delegated current-source signature (2026-11-28)

The owner explicitly authorized the agent to complete the owner-only
`release_signature` work while keeping soak last. The same approved key signed a
new additional candidate tree; no new key was generated and the published
`v1.1` identity was not changed.

| Field | Value |
|---|---|
| Signed tree | `release/T20-final/128c7f5` (270 assembled files, 206 tracked, 241 SHA-256 artifact lines) |
| Signed records commit | `128c7f5` (contains build source `c01e809`) |
| `signed_digest` | `EBE91BB403BFF2488E87A9F7A2E9D78AC566B612197DBE0DFF921196FCB32501` |
| Private key custody | `D:\aegis-tmp\keys\aegis-release-aa3b7b0.ed25519` (outside the tree, never committed) |
| Gate result | `release_signature` PASS with owner anchor; board 5/6, `soak_24h` still OPEN |
| Scope | release-record verification only; not E5/E6/E7, not driver signing, not a soak PASS |

Full record: `analysis/current-head/RELEASE-SIGNATURE-C01E809-20261128.md`.

### Owner-delegated records-tip attestation (2026-11-28)

The owner explicitly authorized signing on their behalf. The same approved key
signed `analysis/current-head/owner-key-attestation-aa3b7b0-20261128/SHA256SUMS`
over `CURRENT-SOURCE-IDENTITY.txt` (`signed_digest`
`A810F023E18714273524A5D3D0FDAB4D22D1D1F9901AF360C5A8B6F5DF67E314`,
`sign_release.py --verify` PASS). This is an **integrity attestation of the
honest records tip**, not a new release, not E7, not a signed-driver claim, and
it does not close `soak_24h`. It lives under `analysis/`, so the release gate's
signature scan is unchanged. Record:
`analysis/current-head/OWNER-KEY-ATTESTATION-AA3B7B0-20261128.md`.

### Unrecorded key observed 2026-12-09 — not an approved anchor

A new Ed25519 key was generated locally and signed `release/T20-final/1d7c2bd`,
`9a30b50` and `164fe84`:

```
VC391xIiFu+pztlUMOTGlrpJpOu95cOu1YxI70Sf9Jo=
```

It is **not** an owner-approved anchor. It is not in the list above, and the
rotation rule in this document says a new key must be recorded here in a commit
that also re-signs the candidate. A board produced with
`AEGIS_RELEASE_TRUSTED_PUBLIC_KEY=VC391…` therefore shows `release_signature`
PASS by supplying the signing key as its own anchor; that is circular and is
not owner approval. Under either recorded anchor the gate is OPEN for these
trees. `analysis/current-head/BOARD-INTEGRITY-20261209.md` records the finding.
The owner must either approve `VC391…` here or sign the current tree with a
recorded key.

## Operator use

```powershell
# Published v1.1 record (unchanged)
$env:AEGIS_RELEASE_TRUSTED_PUBLIC_KEY = 'txigrGWzVRf/zJ3OGdrctW2eBqqy18LOJv6dY5keJ6o='
python tools\sign_release.py --verify --dir release\T20-final\466a226

# Current-source record (historical at c01e809)
$env:AEGIS_RELEASE_TRUSTED_PUBLIC_KEY = 'DCNPphsqfklICz6MxxfS5jP005BOOGbug8Vxgpn8cZU='
python tools\sign_release.py --verify --dir release\T20-final\6c94b47
python tools\final_audit.py --release-check

# Owner-delegated current-source record for build source c01e809
python tools\sign_release.py --verify --dir release\T20-final\128c7f5
```

Use the record matching the build source you are auditing. `sign_release.py
--verify` checks the signature only; `final_audit.py --release-check` is the
gate that also demands the owner anchor, the signed commit to be in HEAD's
history, and that commit to contain the shipped runtime commit. The newest
complete signature (`128c7f5` for build source `c01e809`) is the one judged by
the gate. `release_signature` PASS does not close `soak_24h`; the board remains
NOT SHIPPABLE until a fresh 24 h window is evaluated.

## Rotation

If this key is ever lost or compromised: generate a new one with
`python tools\sign_release.py --generate-key .keys/aegis-release.ed25519`,
record the new public key here in a commit that also re-signs the candidate,
and update CI. The old key keeps verifying old trees — signatures do not
expire — so rotation is a forward operation, not a rewrite.
### Release-6.0.0 anchor (2026-12-16, additive)

The owner personally generated and used this key to sign the deployed
soak-PASS bundle on 2026-12-16 (generate + sign commands run interactively by
the owner; private key written to the owner-custodied `.keys/` path, never
committed). This record documents that event; it does not itself grant trust
— trust is established exclusively by the owner-controlled
`AEGIS_RELEASE_TRUSTED_PUBLIC_KEY` environment variable (fail-closed).

```
+f6RrjIgauqfpnYBbBGseE0GdgjLPtvg/2ZT87QB8Qw=
```

| Field | Value |
|---|---|
| Algorithm | Ed25519, raw 32-byte public key, base64 |
| SHA-256 fingerprint (of raw key) | `FFFB38270E2C6D3C6F66359778A958647FF13506B508D3D8507BB312AAD46494` |
| Owner act | generate + sign, 2026-12-16 ~20:27 +07 (owner-run commands) |
| Signed tree | `release/aegis-nids-windows-6.0.0-20261216_02f1f19c` (SHA256SUMS digest `D339D7722BD8104CE2AC74532AB581AAC3FD541DBD88D7717852EF2F9B0AE63B`) |
| Verification | `tools/sign_release.py --verify` PASS exit 0 (re-verified in Phase 0.1); owner-identity check requires the env anchor (owner-only step) |
| Runtime covered | `runtime/aegis_nids.exe` = `02F1F19CA8DFA2B49970311C416B665809F299E0BC44D2C85179C4D8644684EC` (byte-verified against the deployed install) |
