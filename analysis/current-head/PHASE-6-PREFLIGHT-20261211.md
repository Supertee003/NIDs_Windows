# Phase 6 current-source preflight — 2026-12-11

**Source:** `86b4d2aa32c8efbd4937a07b3d46e4c29029eb86`  
**Records HEAD at preflight:** `5b91232b233651f0637b16101976ed5be33b0d0d`  
**Disposition:** `PARTIAL / BLOCKED BEFORE HOST INSTALL`

## Completed without host installation

- Zig, Rust, CMake and Go canonical builds passed.
- Current-source bundle was assembled by `scripts/package_release.ps1` at:
  `release/aegis-nids-windows-6.0.0-current-86b4d2a-20261211_024115`
- Bundle archive was written beside the bundle with the same name and `.zip` suffix.
- Both current-source kernel build outputs were test-signed from the pinned CurrentUser certificate stores without exporting a PFX:
  - WFP signer thumbprint: `00E92849867308596564D134BB981EF726798E97`
  - Minifilter signer thumbprint: `60B05537FEB7A40D6F6624FF5C005C09DC245A63`
  - Machine-root trust for the minifilter signer: observed `OK`

## Artifact hashes before/after test signing

| Artifact | SHA-256 | Signature state at preflight |
|---|---|---|
| `zig-out/bin/aegis_nids.exe` | `E02ADFD58CC2FB35453E0B3DC8D3CCB2A4DA6E926FF00DBAAA3C0E977C90C40A` | NotSigned |
| `zig-out/bin/sec_monitor.dll` | `D0727B9127E616C61229FCEF7290434DBCA9472A2FF8715FA2B930E42F7B45A6` | NotSigned |
| `target/release/aegis_pep.dll` | `D8B607C293E34213B5176B3B2E145E8A5D4B8F76C210CEF19F596B8F61E58A28` | NotSigned |
| `nose/aegis-nose.exe` | `EDBE7217441F0DA35CB1C318322D35C0B1C158376DCB6700F367C9D897332CD1` | NotSigned |
| `build/Release/aegis_etw_helper.dll` | `F1095F5348AE50635E00F5B24E89F8289A71FBDAAA4D02EE25CFEB0D1A886BDC` | NotSigned |
| `build/Release/aegis_fim_helper.dll` | `89D9E767DF5E029349A053175515BB635174679A7CE3DFE2B8349C7BF6C879A5` | NotSigned |
| `build/Release/aegis_wfp_user.dll` | `D9B1A3EF808855C2F3B15D12D9D4B98A0EE3A0BC1F1E8A98006FA93711E806F8` | NotSigned |
| `build/x64/wfp/aegis_wfp.sys` | `9AF95C9DA3DDA86DC49E8262446FAA6C7BE2EB263F28C2D2C718B04B393236F3` | Valid, test signer |
| `build/x64/minifilter/aegis_minifilter.sys` | `9E29F603980153C9E083CF15F434196911AF66C9E77E090CEA49F1BA56B1A5C6` | Valid, test signer |

The unsigned WFP digest supplied to the signing guard was
`027CA7AB245D1AA802515C6AC0C73A03E8D2E4B4E803CD598963F65E98A19645`.

## Blockers

1. The current shell is not Administrator (`ADMIN=False`). Service, driver,
   installer, clean-host, upgrade, rollback and uninstall rows cannot be
   honestly executed from this shell.
2. The available signatures are host test signatures for Phase 6 only. They are
   not the owner-trusted Ed25519 release signature required by Phase 7.
3. `tools/installer.py` intentionally refuses to package a release candidate
   unless both driver payloads come from an owner-signed tree. Existing owner
   signed trees are historical and cannot qualify source `86b4d2a`.
4. No current-source host install was performed by this preflight. Therefore
   `clean_host_e5` remains OPEN and no soak was started.

## Next authorized action

Run the current-source Phase 6 matrix from an elevated Windows shell using the
fresh bundle and the two test-signed driver payloads, capture exact installed
hashes and lifecycle results, then perform owner-trusted release signing in the
separate Phase 7 step. Do not reuse this test-signed bundle as a release
candidate and do not start the 24-hour soak until the signed bytes are fixed.
