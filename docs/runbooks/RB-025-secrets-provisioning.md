# RB-025 — Secret provisioning (forensic chain key, brain HMAC, rules HMAC)

Three optional secrets decide whether tamper-evidence and wire authentication
are actually on. All three default to a degraded legacy mode **silently**;
this runbook provisions them and `tools/host_preflight.py` now reports their
presence as warnings so the state is machine-visible. **Secret values are
never printed, logged, committed, or pasted into tickets/chat.** Presence
checks report booleans only.

| Secret | Protects | Unset behavior (today) | Provisioned by |
|---|---|---|---|
| `configs/forensic_chain.key` (install root) | forensic hash chain → HMAC-SHA256 | legacy **unkeyed** chain; a rewritten record set can be re-hashed without the key (finding F-01) | `scripts/provision-forensic-chain-key.ps1` (elevated, soak-guarded) |
| `AEGIS_BRAIN_SECRET` (env, daemon + brain) | Brain UDP offers `127.0.0.1:9999` authenticated `HMAC.<json>` (B2-AUTH-076) | legacy-accept: any local process can send offers (impact bounded: brain is advisory, enforcement gate is closed in the PEP) | env on **both** ends (below) |
| `AEGIS_RULES_HMAC_KEY` (env) | `Rules.json` tamper-evidence check | check skipped | env where the loader runs |

## 1. Forensic chain key (preferred order)

```powershell
# Elevated. Refuses to run while a soak window is in progress unless the
# owner passes -ForcePostSoak. Idempotent: never overwrites a valid key.
powershell -NoProfile -ExecutionPolicy Bypass -File scripts\provision-forensic-chain-key.ps1
Restart-Service AegisNids   # owner window; confirm the diag line below
```

Verify: daemon log contains `forensic chain: KEYED (HMAC-SHA256)` and
`python tools/host_preflight.py` no longer warns on
`secret_forensic_chain_key`. Rollback: stop the service, remove
`configs/forensic_chain.key`, start the service (warn log + unkeyed chain).

## 2. Brain secret (only needed when the Tier-2 brain is enabled)

The daemon only offers detections to the brain when `AEGIS_BRAIN=1`; the
brain itself (`brain/windows_brain.py`) is a separate process. Set the same
value for both sides — machine scope covers the SYSTEM service, user scope
covers an interactive brain:

```powershell
# Generate once (do not reuse the forensic key), store in the password manager:
$bytes = New-Object byte[] 32; [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
$secret = ([BitConverter]::ToString($bytes) -replace '-','').ToLowerInvariant()
setx AEGIS_BRAIN_SECRET $secret          # user scope (brain process)
setx /M AEGIS_BRAIN_SECRET $secret       # machine scope (AegisNids service)
```

Restart `AegisNids` and the brain process. Rotation = set a new value on
both sides and restart both (there is no dual-secret window). With the
secret set, unauthenticated non-HEALTH offers are dropped and counted
(fail-closed matrix in `windows_brain.py` B2-AUTH-076); without it the wire
stays in documented legacy-accept migration mode.

## 3. Rules HMAC key

Set `AEGIS_RULES_HMAC_KEY` in the same scopes as above where the rule loader
runs, using a distinct value from the brain secret. Until set, the tamper
check logs/skips by existing code paths — treat unset as a known gap, not a
pass.

## 4. Verify (all machines, after any change)

```powershell
python tools/host_preflight.py --json preflight.json   # inspect "warnings"
```

Expected after provisioning: no `secret_*` warnings. Warnings never fail the
preflight verdict (they are provisioning debt, not install defects); a
release-grade host should still clear them. Never paste secret values into
`preflight.json` — the tool only ever emits booleans.
