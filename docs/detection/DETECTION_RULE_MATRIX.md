# DETECTION_RULE_MATRIX.md — Phase 2 deliverable

**Head:** `9c7ff59` · Canonical source: `configs/Rules.json` (30 rules) · FNV-1a golden table pinned in Zig loader + Python + CLI (contract AC3)

Rule inventory per the Lead's required fields. Positive/Negative test evidence
lives in `docs/DETECTION_VALIDATION.md` (per-rule FX fixture + qualification
level + proof column) — that file is the test evidence twin of this inventory;
rows below are the canonical identity half.

| Rule ID | Name | Layer | Severity | Config action | Match pattern (first 28 chars) |
|---|---|---|---|---|---|
| R0056 | SQL Injection (Auth Bypass) | L7 | Critical | Drop | `' OR 1=1` |
| R9064 | OS Command Injection (Semicolon) | L7 | Critical | Drop | `;whoami` |
| R9059 | Cross-Site Scripting (Basic) | L7 | High | Alert | `<script>` |
| R0088 | Path Traversal (Sensitive) | L7 | Critical | Block | `/etc/passwd` |
| R9002 | ICMP Flood (DoS) | L4 | High | Drop | `PROTO:ICMP` |
| R9006 | TCP SYN Stealth Scan | L4 | Medium | Alert | `FLAGS:S` |
| R9007 | TCP XMAS Scan | L4 | Medium | Alert | `FLAGS:FPU` |
| R1001 | System32 Write Attempt | KERNEL_FILE | Critical | Block | `C:\Windows\System32` |
| R1002 | Ransomware Rename Pattern | KERNEL_FILE | Critical | Drop | `.locked` |
| R1003 | Startup Folder Modification | KERNEL_FILE | High | Block | `Startup` |
| R1004 | DLL Drop in System32 | KERNEL_FILE | Critical | Drop | `.dll` |
| R1005 | hosts File Modification | KERNEL_FILE | High | Block | `hosts` |
| R2001 | Mimikatz Execution | KERNEL_PROCESS | Critical | Drop | `mimikatz` |
| R2002 | svchost Process Hollowing | KERNEL_PROCESS | Critical | Drop | `svchost.exe` |
| R2003 | PowerShell Cradle Download | KERNEL_PROCESS | Critical | Block | `IEX` |
| R2004 | certutil Download Abuse | KERNEL_PROCESS | High | Block | `certutil` |
| R2005 | procdump Credential Harvest | KERNEL_PROCESS | Critical | Drop | `procdump` |
| R3001 | Cobalt Strike Named Pipe | L2_PIPE | Critical | Drop | `MSSE-` |
| R3002 | PsExec Remote Execution | L2_PIPE | High | Block | `psexec` |
| R3003 | Anonymous Pipe Suspicious | L2_PIPE | Medium | Alert | `anonymous` |
| R3004 | Meterpreter Named Pipe | L2_PIPE | Critical | Drop | `meterpreter` |
| R3005 | atexec Scheduled Task Pipe | L2_PIPE | High | Block | `atsvc` |
| R0089 | Remote File Inclusion (RFI) | L7 | Critical | Block | `?file=http://` |
| R9100 | DNS Exfiltration (Long Query) | L4 | Low | Alert | `LEN:20` |
| R9110 | LLMNR Poisoning Setup | L4 | Medium | Alert | `PROTO:UDP` |
| R9111 | DNS Tunneling (Long Label) | L4 | Medium | Alert | `LEN:60` |
| R9112 | DNS Zone Transfer Probe (AXFR) | L4 | Medium | Alert | `PROTO:TCP` |
| R9113 | SMB Share Enumeration Contact | L4 | Low | Alert | `PORT:445` |
| R9114 | Data Staging Archive | KERNEL_FILE | Medium | Alert | `staged.zip` |
| R9115 | ICMP Covert Beacon Cadence | L4 | Low | Alert | `LEN:23` |
## Status discipline (Lead 2.1)
"Rule in manifest ≠ working rule." The proven ladder per row is recorded in
DETECTION_VALIDATION.md: SYN (E1 static) → E2 (golden-table contract) →
LAB (live stimulus + negative control) → E5 (measured host). **No row is marked
Proven without test evidence** — currently: rate-path rules (ICMP flood, SYN
anomaly, port scan family) hold E5 via lab + soak; L7 rows hold E1+E2 pending
host-path L7 stimulus (declared, not hidden).

## FNV-1a rule-id hashes (AC3 golden table — excerpt)
R9110=3822838366 · R9111=3839615985 · R9112=3789283128 · R9113=3806060747 ·
R9114=3889948842 · R9115=3906726461 · (full table: src/pipeline/rule_loader.zig)
