# CTRL-AUTH-MODEL-001 — control-plane authority model and signed-promotion boundary

**PATCH-ID:** `CTRL-AUTH-MODEL-001`
**FLOW-ID:** `CTRL-COMMAND-001`, `AUTH-EVIDENCE-001`
**TARGET HEAD:** `011108f`
**FINAL HEAD:** recorded by the commit titled `PATCH-ID: METR-PROV-001-20261203`

## Problem

The status matrix listed "authenticated rule mutation and signed policy
promotion" as a security-contract gap that "must be verified end to end". The
mechanism existed and was partly pinned in Zig, but there was no single record of
*who* can mutate the daemon, *how* the role is derived, and — more importantly —
no explicit statement that a signed policy **promotion** path does not exist.

Leaving that ambiguous is worse than the absence itself: a reader could assume
`policy.verify` gates promotion.

## Audit result

### Authority that is implemented

| Layer | Mechanism | Source |
|---|---|---|
| Transport | Local named pipe, explicit SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)` — no Everyone/Anonymous/Creator-Owner/Guest ACE | `src/platform/win32_pipe.zig` |
| Role derivation | `ImpersonateNamedPipeClient` → `OpenThreadToken(TOKEN_QUERY)` → `TokenElevation`; elevated → `privileged`, else `operate`; unreadable token → `AUTH_UNAVAILABLE` deny | `src/platform/win32_pipe.zig` |
| Role in the message | **none** — the JSON request never supplies a role | `src/platform/win32_pipe.zig`, `src/control/protocol.zig` |
| Per-command check | `required_role` + `Authorizer.authorize` | `src/control/authorization.zig` |
| Mutation invariant | every `is_mutation = true` command requires `privileged`, asserted for the whole enum | `src/control/protocol.zig` (`contracts: every mutation requires an elevated caller (S1-04)`) |
| Audit | 4096-entry ring → `logs/control_audit.ndjson` with role, pid, request id, command, result, latency | `src/control/audit.zig` |

So "authenticated rule mutation" is real: `rules.reload` is a privileged
mutation, reachable only from an elevated local token, and it is audited. Its
postcondition is `ACTIVE` with the loaded/skipped counts, and a zero-rule reload
retains the previous ruleset and fails.

### Authority that is NOT implemented

- **Per-request signatures, nonces, replay protection.** Control messages are
  authenticated by the OS token on a local pipe. A same-machine elevated process
  can issue any privileged command — the same trust boundary as editing
  `configs/Rules.json` directly.
- **Signed policy promotion.** The TypeScript policy IR mirror is loaded **once at
  startup**. An Ed25519 verdict is computed when a trust anchor exists, but it is
  observe-only: `g_policy_ir_verified` is read by `metrics.snapshot` and
  `policy.verify`, and by no decision path. There is no `policy.promote`,
  `policy.import` or IR reload command.
- **Two-person approval for rule changes.** The ceremony applies only to
  high-severity BLOCKs inside the Rust PEP.
- **Remote/federated control.** No such transport exists.

## Pins

`tests/security/test_control_authority_model.py` (7 tests):

1. The SDDL literal contains `SY`/`BA`/`AU` and none of `;;;WD`, `;;;AN`,
   `;;;CO`, `;;;GU`.
2. The role comes from the impersonated token, and an unreadable token is denied
   with `AUTH_UNAVAILABLE`.
3. The whole-table mutation-role assertion still exists in `protocol.zig`.
4. Audit entries still carry `caller_role`, `caller_pid`, `request_id`,
   `command_name`.
5. No command name contains `promote` or `import`.
6. `g_policy_ir_verified` is referenced only in the four observe-only files
   (`handler_registry.zig`, `daemon.zig`, `runtime_state.zig`,
   `policy_signing.zig`).
7. `docs/CONTROL_AUTHORITY_MODEL.md` states the boundary.

## Verification evidence

- `python -m pytest tests/security/test_control_authority_model.py -q`: **7 passed**.
- `python -m pytest tests/security/test_control_authority_model.py
  tests/security/test_payload_reassembly_limitation.py -q`: **12 passed**.
- The Zig mutation-role assertion runs inside the normal suite; the last full run
  at this tree is **3345/3355 passed, 10 skipped, 8/8 steps** (fresh cache).

## Evidence level and boundary

**E1 + E2** (static authority audit plus source pins). No live pipe was queried
and no token was impersonated in this patch, so there is no E3/E5 claim that a
non-elevated caller is rejected on the host — that behaviour is already covered
by the existing authorization tests and would need a live control session to
re-observe.

## Invariants

- A mutation reachable at `read` or `operate` fails `zig build test`.
- The DACL cannot gain an Everyone/Anonymous ACE without failing a test.
- The signature verdict cannot become a decision input without failing a test.
- No promotion/import command exists; adding one requires this document, the
  pins and signature/trust/audit/rollback evidence in the same patch.

## Rollback and remaining risk

Rollback is the document plus the test file. Remaining risk: the trust boundary
is local-elevated-process, so rule content integrity depends on file ACLs rather
than a signature; that is stated, not hidden, and closing it would require the
signed-promotion slice that is deliberately absent.
