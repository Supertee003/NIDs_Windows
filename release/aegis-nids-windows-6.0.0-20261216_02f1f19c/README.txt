# OWNER SIGNING — bundle 02f1f19c (soak-PASS, 2026-12-16)

This tree is the exact deployed bundle that closed soak window
`e5-soak-20261215` PASS (24.33 h, zero problems). `SHA256SUMS` covers all 11
artifacts; `runtime/aegis_nids.exe` = `02F1F19CA8DFA2B49970311C416B665809F299E0BC44D2C85179C4D8644684EC`.

## Your two commands (run from the repo root, D:\NIDs_Windows)

```powershell
# 1) One time: create YOUR release signing key (private key never leaves the
#    machine, never printed, never committed; .keys/ is git-ignored)
python tools/sign_release.py --generate-key .keys/aegis-release-20261216.ed25519

# 2) Sign the bundle's SHA256SUMS
python tools/sign_release.py --sign --dir release/aegis-nids-windows-6.0.0-20261216_02f1f19c --key-file .keys/aegis-release-20261216.ed25519
```

That's all. After step 2 the tool writes `signatures.json` beside the
`SHA256SUMS` — tell the agent, who will:

```powershell
python tools/sign_release.py --verify --dir release/aegis-nids-windows-6.0.0-20261216_02f1f19c   # must print VERIFIED, exit 0
```

then flip `release/release-status.json` → `shippable: true` and close the
release scorecard at 100/100.

## Why your signature matters
Key custody is the owner's by design (`tools/sign_release.py` header): the
private key never touches the agent, CI, or git. The signature binds the
SHA256SUMS digest (`D339D7722BD8104CE2AC74532AB581AAC3FD541DBD88D7717852EF2F9B0AE63B`)
to YOUR key — anyone can later verify the shipped bundle came from you, byte
for byte.
