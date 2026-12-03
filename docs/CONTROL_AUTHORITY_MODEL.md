# Control-plane authority model (CTRL-AUTH-MODEL-001)

**Status:** implemented for local OS-authenticated control; signed policy
promotion is **not implemented** and is deliberately absent
**Build source at record time:** `0f290e1`
**Pinned by:** `tests/security/test_control_authority_model.py`,
`src/control/protocol.zig` (`contracts: every mutation requires an elevated
caller`), `tests/security/test_candidate_labels.py`

This document answers one question: *who can make the daemon change state, and
what stops everyone else?* It records the real mechanism, not an aspiration.

## 1. Transport and DACL

The control plane is a Windows named pipe created by
`src/platform/win32_pipe.zig` with an explicit SDDL:

```
D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;AU)
```

That is: full access for `SYSTEM`, Builtin **Administrators**, and
**Authenticated Users**. There is deliberately **no Everyone (`WD`), Anonymous
(`AN`), Creator Owner (`CO`) or Guest (`GU`) ACE**. A remote caller cannot open
it at all; the pipe is local-only.

`Authenticated Users` is not a mistake: the pipe must serve status/health/queue
reads to unelevated operators. Authorization, not the DACL, is what separates a
read from a mutation.

## 2. Role derivation — the token, never the message

`getClientRole()` in `src/platform/win32_pipe.zig`:

1. `ImpersonateNamedPipeClient(pipe)` — act as the connected client.
2. `OpenThreadToken(..., TOKEN_QUERY, ...)` — read that client's token.
3. `GetTokenInformation(..., TokenElevation, ...)` — is the token elevated?
4. Elevated → `privileged`; otherwise → `operate`.

If any step fails, the request is denied with
`{"code":"AUTH_UNAVAILABLE","state":"UNAUTHORIZED"}` and nothing is dispatched.
**The JSON request never supplies a role.** There is no `role` field in the wire
contract and no code path that reads one.

## 3. Per-command contract

Every command declares `required_role` in `src/control/protocol.zig`, and
`src/control/authorization.zig` rejects a caller whose role cannot cover it. The
invariant is asserted for the whole enum, not one command:

> `contracts: every mutation requires an elevated caller (S1-04)` — for every
> command with `is_mutation = true`, `required_role == .privileged`.

So a new mutation added at `read` or `operate` fails `zig build test`.

Mutation classes that exist today:

| Command | Effect | Host effect? |
|---|---|---|
| `rules.reload` | Rebuilds and atomically swaps the detection automaton from the on-disk catalog | No |
| `forensics.export` | Writes the retained ring to a file and re-reads it (digest postcondition) | No |
| `forensics.replay` | Verifies CRC/hash chain; does not re-execute the pipeline | No |
| `runtime.start` / `stop` / `restart` | Idempotent assertion, or `NOT_IMPLEMENTED` | No |
| `daemon.shutdown` | Requests `STOPPING`; the supervisor owns `STOPPED` | No |
| `enforcement.block` / `quarantine` | **Refused** before any gate (`DETECTION_ONLY`) | No |
| `enforcement.unblock` | Removes an existing receipt filter, requires `ABSENT` both ways | Filter removal only |
| `enforcement.two_person` / `approve` | PEP authorization state | No |

## 4. Audit

`src/control/audit.zig` records every dispatch in a 4096-entry ring exported to
`logs/control_audit.ndjson`, with `timestamp_ms`, `request_id`, `command`,
`command_name`, `caller_role`, `caller_pid`, `ok`, `code`, `latency_ms` and
`payload_len`. A mutation without an audit row would be a defect; the fields are
pinned by test.

## 5. What is NOT implemented (do not claim it)

- **Per-request signatures, nonces or replay protection.** Control messages are
  authenticated by the OS token on a local pipe. A same-machine elevated process
  can issue any privileged command — exactly as it could edit
  `configs/Rules.json` directly. That is the trust boundary.
- **Signed policy promotion.** The TypeScript policy IR mirror is loaded **once
  at startup** from `policy_ir.json`. An Ed25519 sidecar verdict is computed when
  a trust anchor exists, but it is **observe-only**: `g_policy_ir_verified` is
  read by `metrics.snapshot` and `policy.verify` and by **no decision path**. No
  control command imports, promotes or reloads the IR.
- **Two-person approval for rule changes.** The two-person ceremony applies only
  to high-severity BLOCKs inside the Rust PEP; it does not gate `rules.reload`.
- **Remote or federated control.** No such transport exists.

A test pins that no command name contains `promote` or `import`, and that
`g_policy_ir_verified` is referenced only in the four observe-only files. Adding
a promotion command therefore requires this document and the tests to change in
the same patch, with signature, trust-anchor, audit and rollback evidence.

## 6. Residual risk statement

The remaining exposure is the one the trust boundary already accepts: a local
administrator (or any process running as one) can reload detection rules or
export forensic data. The mitigations are the DACL, the elevation-derived role,
the audit ring, and the fact that no privileged command can produce a host
effect. Rule content itself is protected by file ACLs, not by a signature.
