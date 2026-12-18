# Fresh-Eyes Analysis — จากศูนย์ ในฐานะผู้เข้ามาใหม่ — 2026-12-17

**Baseline ที่วิเคราะห์:** main candidate build source `9c7ff59` (records `d93470a`).
**วิธี:** เริ่มจากโครงสร้าง repo จริง ไม่เชื่อเอกสารลอยๆ — import graph ทั้งต้นไม้,
อ่าน boot sequence และทุก security-boundary path ในโค้ด, census thread/IPC/config/env,
เทียบไบนารีที่ build ใหม่กับตัวที่ติดตั้งจริงแบบ byte-diff, ตรวจ live host แบบ read-only.
รอบนี้ไม่ผูกกับ soak window (ตามคำสั่งผู้ใช้) — ผลข้างล่างใช้ตัดสินทิศทางพัฒนาต่อไปทั้งก้อน

## 1. โปรดักต์นี้คืออะไร (orientation สำหรับคนใหม่)

AEGIS NIDS Windows = kernel-assisted **detection-only** IDS: Go Nose ดักจับ packet →
CanonicalEvent ทาง named pipe → Zig runtime (detection/correlation/policy-assessment/forensics)
→ forensic ring + NDJSON evidence logs; Rust PEP เป็น policy/evidence authority
**แต่ไม่เคยออก host effect**; เสริมด้วย WFP/Minifilter kernel telemetry, ETW/FIM adapters,
Python Tier-2 brain (advisory, opt-in), และ operator surfaces (aegisctl CLI, web/native dashboard, mouth)

| ชั้น | ที่อยู่จริง | บทบาท |
|---|---|---|
| Runtime spine | `src/main.zig` → `platform/win32_service.zig` (SCM), `daemon.zig` | boot, threads, lifecycle |
| Pipeline | `src/pipeline/` (event_queue, event_processor, rule_loader, packet_callback, telemetry_threads) | queue → detect → forensic |
| Acquisition | `nose/*.go`, `src/capture/nose_pipe_reader.zig` + supervisor | canonical packet sensor |
| Kernel | `drivers/wfp_callout/`, `drivers/minifilter/` | telemetry เท่านั้น (PERMIT-only) |
| PEP | `rust-src/lib.rs` → `aegis_pep.dll` | detection-only assessment |
| Brain | `brain/windows_brain.py` | Tier-2 advisory (default OFF) |
| Native adapters | `src/windows/*.c` → 3 DLLs (CMake) | ETW/FIM/WFP-user lifecycle |
| Operator | `tools/aegisctl/`, dashboards, `mouth/` | อ่าน/สั่ง control ผ่าน pipe |
| Policy authoring | `ts_policy/src/*.ts` | advisory, compile เป็น canonical bytes |
| Tests | `tests/` (python) + `src/tests/` (zig, ใน `src/all_tests.zig`) | E2 baseline |

**Build/run/test ที่ถูกต้อง (บทเรียนสด):** `cargo build --release` → `cmake -B build -S . && cmake --build build --config Release` → `zig build`/`zig build test` → `(cd nose && go build/test)` → `pytest <subsets>` ด้วย **default basetemp** (basetemp ยาวใต้ worktree path ลึกจะ ERROR จากความยาว path) — และห้าม reuse `build/Release` เก่าใน worktree ใหม่ (lib ค้างทำให้ `aegis_etw_query_stats` undefined symbol)

## 2. Boot sequence จริง (`src/daemon.zig:294 runDaemon`, อ่านแบบเต็ม)

1. `runtime_identity.initialize()` + diag sink ติดตั้งก่อนงานใดๆ (failures ก่อน control pipe ก็ยังเห็น log)
2. Loss budget จาก env (`AEGIS_LOSS_BUDGET`, default 0 = strict) + boot identity per-boot (BOUND counters กันข้าม generation)
3. ลงทะเบียน subsystems 7 ตัว (zig/go/cpp/rust_pep/**tier3**/control/forensic) — ชื่อ tier3 หมายถึง authorization/pep ขณะที่ brain ถูกเรียก Tier-2 ในเอกสาร: **ชนชื่อกัน (N-04)**
4. **Security self-check แบบ fail-closed** — ไม่ผ่าน = `error.SecurityCheckFailed` ไม่ start (`:349-352`)
5. Capability probe (npcap/etw/fim/wfp) → publish manifest
6. Forensic ring 64 MiB ในหน่วยความจำ + watchdog + perf tracker; ติดตั้ง HMAC chain key ถ้ามีไฟล์ (F-01)
7. **Rules แบบ fail-closed:** load `Rules.json` เข้า Aho-Corasick (capacity 100,000) + layered reload (network/kernel_file/kernel_process/l2_pipe) — **0 rules = refuse to start** (`:526-533`) พร้อมเตือนราย rule ที่ skip
8. Policies จาก `policies.json` — **ตรงกันข้าม: ไฟล์หาย = warn แล้ววิ่งต่อด้วย policy set ว่าง** (`:550`) (N-06) พร้อม trust sidecar แบบ opt-in (`AEGIS_POLICY_ENFORCE_TRUSTED` default off)
9. Threads: pipeline loop, control pipe server, nose reader + **nose supervisor** (respawn sensor — คอมเมนต์ `:888` เล่าว่า reboot เคยทำให้ network plane ดับเงียบ), telemetry threads (ETW/FIM/Registry), forensic pipeline writers — census `Thread.spawn` ใน production graph รวม 26 จุด (daemon 13, forensic_pipeline 5, win32_pipe 3, bridge_init 2, อื่นๆ 3)
10. Opt-ins ที่ default ปิด: brain Tier-2 (`AEGIS_BRAIN=1`), SIEM forwarder (`AEGIS_SIEM=1`), fault injector (env)

## 3. Data path: packet → alert → forensic (ตรวจในโค้ด)

- **Ingress:** Nose (Go) ส่ง length-prefixed CanonicalEvent ผ่าน `\\.\pipe\aegis_nose`; Zig `nose_pipe_reader` รับเข้า `event_queue` (atomic head/tail + per-source counters 256 buckets + kind buckets — loss นับได้แยกต้นทาง)
- **Detect:** pipeline loop (`event_processor.zig:1314 pipelineLoop`) → Aho-Corasick layered rules (30 rules ใน `configs/Rules.json`) → correlation โดย **`correlator.zig`** (ที่ daemon/event_processor import จริง) → verdict/policy assessment ผ่าน Rust PEP (BLOCK/QUARANTINE กลายเป็น ESCALATE เสมอ)
- **Forensic:** เขียนเข้า forensic ring (hash chain; HMAC ถ้ามีคีย์) + NDJSON projection `logs/aegis_core.ndjson` (path absolute ผ่าน `core/log_paths.zig` — แก้ root cause 2026-11-30 ที่เคยเขียนลง System32 จน C: เต็ม) หมุนเวียน 100 MB × 7, fsync เฉพาะ Critical/Block, init พังแบบ bounded retry + counters (ไม่ drop เงียบตลอดกาลอีก) + `logs/alerts.ndjson` แยก; schema บังคับ receipt ครบชุดเท่านั้นถึงจะบันทึก `enforced` ได้ ไม่งั้นเป็น `observed` (`forensic_log.zig:13-20`)
- **Kernel lanes:** WFP callout ส่ง telemetry (classify PERMIT-only ทุก callback) และ startup ลบ persisted block filters ของตัวเองทิ้ง; minifilter ring 16 MiB non-paged + drain cadence แบบ adaptive (5 ms idle/50 ms backoff/interruptible sleep) ตาม DRAIN-CADENCE-001 — teardown มีจริงทั้งคู่ (unregister callout 5 จุดพร้อม log, `FilterUnloadCallback` + `FltUnregisterFilter`)

## 4. IPC + Auth surface (inventoried ทุกจุด)

| ช่องทาง | Path | Auth จริงในโค้ด | สถานะ host ตอนนี้ |
|---|---|---|---|
| Control pipe | `\\.\pipe\aegis_control` | SDDL `SY+BA+AU` (ไม่มี Everyone); role จาก impersonated token + client PID; **ทุก mutation ต้อง privileged** (assert ใน protocol.zig) | เปิดอยู่ (daemon ทำงาน) |
| Nose pipe | `\\.\pipe\aegis_nose` | length-prefixed frames + producer identity (S3) | nose process RUNNING |
| Brain UDP | `127.0.0.1:9999` | HMAC **เฉพาะเมื่อตั้ง secret ทั้งสองฝั่ง**; ไม่ตั้ง = legacy accept ทุก local process (B2-AUTH-076 matrix) | brain ไม่ได้รัน (opt-in ปิด) + secret ไม่ได้ตั้ง |
| Mouth health | `\\.\pipe\aegis-mouth-health` | pipe ภายในเครื่อง (health projection อ่านอย่างเดียว) | ไม่ได้ตรวจ process รอบนี้ |
| Web dashboard | loopback HTTP | CSRF origin check (issue #65 fix ในโค้ด) + daemon บังคับ role จาก token อีกชั้น | console เป็น optional |
| Federation | TCP/TLS (Rust `aegis_fed_*`) | TLS ตาม CONTRACT เสริม | opt-in |

**Security model โดยรวมแข็ง** (pipe DACL + token roles คือจุดที่ทำดีเกินค่าเฉลี่ยของโปรเจกต์ระดับนี้) — ช่องที่ยังอ่อนคือ **secret provisioning ของฝั่ง brain/rules** (N-03) ซึ่งปัจจุบันพึ่ง "ตั้ง env ทั้งสองฝั่งเอง" โดยไม่มีตัวตรวจว่าตั้งแล้ว

## 5. Import-graph census (ข้อเท็จจริงใหม่รอบนี้)

`src/` มีไฟล์ .zig 303 ไฟล์ แต่ **reachable จาก `main.zig` มีเพียง 95 ไฟล์ (31%)**; test graph (`all_tests.zig`) 225 ไฟล์; **ไม่อยู่ในกราฟไหนเลย 78 ไฟล์** แยกเป็น: alternate test/bench/fuzz binaries (`src/tests/cli/*` 15+, proofs, `perf_bench_main`, `fuzz_entry`), และ legacy/alternate implementations ที่ไม่ reachable (`src/policy/dispatcher.zig`, `dispatcher_phase_b.zig`, `src/federation/federation.zig`, `src/reliability/reliability.zig` + `lifecycle.zig`, `src/core/nids_main.zig`, `e2e_harness`) — คนใหม่จะหลงกับไฟล์พวกนี้ทันทีถ้าไม่มีป้ายกำกับ

## 6. Config / env / secrets surface (ของจริงบน host)

| ตัวแปร/ไฟล์ | Default | Host ปัจจุบัน | ผลเมื่อไม่ตั้ง |
|---|---|---|---|
| `forensic_chain.key` | ไม่มี → unkeyed | **ไม่มี (F-01)** | hash chain ไม่มีคีย์ |
| `AEGIS_BRAIN_SECRET` | ไม่ตั้ง → legacy accept | **ไม่ตั้ง** | brain UDP รับทุก local process |
| `AEGIS_RULES_HMAC_KEY` | ไม่ตั้ง → ข้ามการตรวจ | **ไม่ตั้ง** | rules tamper-check ไม่ทำงาน |
| `AEGIS_RELEASE_TRUSTED_PUBLIC_KEY` | ไม่ตั้ง → signature gate OPEN | ตั้งแล้ว | PASS |
| `AEGIS_BRAIN` | off | off (brain ไม่รัน) | Tier-2 ไม่ทำงาน |
| `AEGIS_LOSS_BUDGET` | 0 strict | — | counters เป็นศูนย์จึงผ่าน |
| `AEGIS_EVIDENCE_LOG` | on | on (default) | NDJSON projection ทำงาน |

## 7. Version & reproducibility (ข้อเท็จจริงใหม่รอบนี้)

- **Version authority ไม่เป็นเอกภาพ (N-01):** banner/manifest/subsystem register บอก `5.0.0` (`main.zig:30`, `daemon.zig:337-338`, `runtime_manifest.json`) แต่ release tree ตั้งชื่อ `6.0.0` — ไม่มีไฟล์ version แหล่งเดียวที่ทุกจุดอ่าน
- **Reproducibility เกือบสมบูรณ์:** exe ที่ build ใน worktree กับตัวติดตั้ง **ขนาดเท่ากันเป๊ะ (5,412,864 bytes) และต่างกันเพียง 14 bytes** ใน 3 จุด: PE timestamp (offset 128) และ debug-directory timestamp/GUID (offset ~4869124/4869152) — เนื้อโค้ด deterministic แล้ว เหลือแค่ header nondeterminism จาก linker

## 8. Findings register (ฉบับ fresh-eyes)

| ID | Sev | เรื่อง | สถานะรอบนี้ |
|---|---|---|---|
| F-01 | MEDIUM | forensic chain key ไม่ provision บน host | สคริปต์พร้อม รอ owner window หลัง soak |
| F-02 | LOW | empty catch กลืน error บน production paths | **แก้แล้วบน branch `dev/fresh-eyes-100`** (warn-log 4 จุด, พฤติกรรมเดิม) |
| F-03 | LOW | ไม่เช็ค return `FwpmProviderAdd0/SubLayerAdd0` | **แก้แล้วบน branch** (propagate + ปิด engine) |
| F-04/05/06 | LOW | naming/log text ยุค enforcement (Rust exports, brain log, mouth header) | รอ wording sweep (records) |
| F-07 | INFO | `handler_registry.zig` 3,688 lines | hotspot ระยะยาว |
| F-08 | INFO | alternate implementations ไม่ reachable | มี scope pin; เพิ่มป้าย quarantine (N-05) |
| F-09 | LOW | ป้าย drivers ใน SYSTEM_MAP ต่ำกว่าหลักฐาน | docs sweep |
| N-01 | MEDIUM | version authority ไม่เอกภาพ (5.0.0 vs 6.0.0) | เสนอ single-source version |
| N-02 | MEDIUM | PE timestamp/debug GUID ทำให้ build ไม่ซ้ำ 100% (ต่าง 14 bytes) | เสนอ PATCH-REPRO-001 (spike deterministic timestamp) |
| N-03 | MEDIUM | brain/rules secrets ไม่ถูก provision + ไม่มีตัวตรวจสถานะ | เสนอ preflight presence checks + runbook |
| N-04 | LOW | ชื่อ tier ชนกัน (subsystem tier3=PEP vs brain Tier-2) + brain opt-in ค้นพบยาก | เสนอ health เปิดเผย brain state + rename label |
| N-05 | MEDIUM | 78 ไฟล์ไม่อยู่ในกราฟใด — คนใหม่หลง/เสี่ยง wire ผิด | เสนอ quarantine labeling + import-graph pin test |
| N-06 | LOW | policies หายแล้ววิ่งต่อแบบว่างเงียบ (rules fail-closed แต่ policies ไม่) | เสนอ health field `policies_loaded` + preflight warn |

## 9. Acceptance matrix สู่ 100/100 จริง (นิยามที่วัดได้)

| เกณฑ์ | หลักฐานที่ต้องมี | ปัจจุบัน | ช่องว่าง → งานปิด |
|---|---|---|---|
| Correctness การตรวจจับ | 30 rules ยิงจริงบน golden path ที่ E5 + FP/FN register ที่ source ปัจจุบัน | E5 เคยผ่านที่ยุค bc213; ที่ 9c7ff59 มี preflight+soak counters | รัน residual E5 window ที่ candidate |
| Security boundary | โค้ดไม่มี host-effect reachable (ตรวจแล้ว 4 ชั้น) + negative tests | **CONFIRMED ในโค้ด** | คงเดิม + wording sweep |
| Forensic integrity | keyed chain บน host จริง + file-sink rotation ใต้โหลดที่ E5 | unkeyed (F-01) | provision key + sink load test |
| Kernel qualification | load/unload/teardown ที่ candidate ปัจจุบัน | ผ่านที่ยุคเก่า (E5-01..17) | re-run เฉพาะ residuals (E5-18/19/21) |
| Tests | unit/integration/security + fuzz campaign ที่ source ปัจจุบัน | baseline สดเขียว (zig 1242/cargo/go/pytest subsets) | fuzz smoke + ตัดสินใจ coverage-guided campaign |
| Performance | ตัวเลขวัดจริง (events/s, queue, p95/p99) ที่ candidate | ไม่มีตัวเลขสด | PATCH-PERF-BASELINE |
| Release engineering | build ซ้ำได้ byte-identical + sign + SBOM + install/uninstall | ต่าง 14 bytes (N-02), version drift (N-01) | PATCH-REPRO-001 + version single-source |
| Docs truth | ทุกเอกสาร current-head ตรงโค้ด | addendum แล้ว เหลือ label/wording บางจุด | docs sweep รอบเก็บตก |

## 10. Roadmap พัฒนาต่อให้เข้ารูป (vertical slices เรียงตาม gate)

1. **S1 F-03 + S2 F-02 hygiene** — เสร็จบน branch `dev/fresh-eyes-100` รอบนี้ (build+test ผ่าน) รอ merge พร้อม candidate decision
2. **S3 Secrets provisioning (N-03/F-01):** preflight ตรวจ presence ของ forensic key/brain secret/rules key (bool อย่างเดียว ไม่พิมพ์ค่า) + runbook — tools/records, E2
3. **S4 PATCH-REPRO-001 (N-02):** spike deterministic PE timestamp (zig linker flag) + MSVC `/Brepro` ฝั่ง DLL; acceptance = 3 builds สะอาด byte-identical
4. **S5 Version single-source (N-01):** ไฟล์ version เดียว → generate banner/manifest/installer/release naming จากแหล่งเดียว
5. **S6 Quarantine labeling (N-05):** ติดป้าย 78 ไฟล์ + pin test ห้ามไฟล์ production import กลุ่มนี้โดยไม่ตั้งใจ
6. **S7 Policies health (N-06)** + brain-state ใน health (N-04)
7. **S8 Phase-6 residual E5 window:** E5-18 rollback, E5-19 uninstall, E5-21 browser, file-sink rotation ใต้โหลด — owner host window
8. **S9 Perf baseline (วัดก่อนคิดเรื่อง optimize)**
9. **S10 Fuzz:** smoke run บันทึกผล + ตัดสินใจ coverage-guided campaign (time-boxed)
ลำดับปิดท้ายเสมอ: merge slices → candidate ใหม่ → owner sign → deploy → preflight → soak 24 h → 6/6 จึงพูด 100/100 ได้โดยมีหลักฐานครบทุกแถวในตารางข้อ 9

## 11. ข้อจำกัดของรอบนี้ (พูดตรง)

ไม่ได้ re-derive อัลกอริทึมของ ML detector/correlation engine บรรทัดต่อบรรทัด (ตรวจ import path + พฤติกรรมผ่านเทสต์แทน),
ไม่ได้รัน fuzz campaign, ไม่ได้ตรวจ process ของ mouth/aggregator แบบละเอียด (services/agents ที่ตรวจ: nids+nose RUNNING, brain ไม่รัน),
และตัวเลข perf ยังไม่มี — ทุกข้อที่กล่าวว่า CONFIRMED มาจากโค้ดหรือการรันจริงรอบนี้ ส่วนที่เหลือระบุ UNVERIFIED ไว้ในตารางข้อ 9 แล้ว

## 12. ผลลัพธ์ S3/S4 (เพิ่ม 2026-12-18, branch `dev/fresh-eyes-100`)

- **S3 (secrets preflight, N-03/F-01):** `tools/host_preflight.py` เพิ่ม `secret_facts()` collector (booleans ล้วน ไม่มีค่า secret ใน facts/report เด็ดขาด — มีเทสต์ sentinel พิสูจน์) + warn-level checks สามตัว (`secret_forensic_chain_key`, `secret_brain_hmac`, `secret_rules_hmac`) ที่ไม่เคยทำให้ verdict FAIL (แยกด้วย `verdict_for()`), พร้อม runbook `RB-025-secrets-provisioning.md` และเทสต์ใหม่ 6 ตัวใน `tests/security/test_host_preflight_secrets.py` (รันใน CI จริง ไม่ใช่ shadow dir) — ผล live รอบแรก: forensic key ขาด + rules key ขาด = warnings ตรงความจริง, brain secret พบใน process env
- **S4 (PATCH-REPRO-001 spike → แก้จริง):** Zig 0.13 ไม่มี linker-flag API ให้ใส่ `--no-insert-timestamp` ผ่าน build.zig แต่ linker ที่แถมมาเคารพ `SOURCE_DATE_EPOCH` — พิสูจน์ด้วย fresh-cache double build: ค่า timestamp คงที่เดิม → ไบนารีเหมือนกันทุก byte (hash เดียวกัน), PE TimeDateStamp = ค่านั้น; ความต่าง GUID 8 bytes ที่เห็นครั้งแรกเป็น artifact ของการทดลองที่ใช้ `--cache-dir` คนละตัว ไม่ใช่ของ build canonical. `scripts/build_all.bat` step 5 จึง pin `SOURCE_DATE_EPOCH=0` (เคารพค่าที่ caller ตั้งมา เช่นเวลา commit ใน CI) — ฝั่ง MSVC DLL (`/Brepro`) ยังเป็นงานตามต่อ ไม่ได้เคลมใน slice นี้
- **ข้อค้นพบแถมระหว่างทาง (N-08 ดูข้อ 8):** `tests/release/` ถูก `norecursedirs=release` ใน pytest.ini กลืนจนไม่เคยรันใน CI — การเปิด collection ต้องเคลียร์ disposition enums ใน `release/release-status.json` ให้ตรงความจริงปัจจุบันก่อน จึงแยกเป็น slice S8 ต่างหาก ไม่ปนในรอบนี้
- **S6 (import census pin):** `tests/security/test_import_graph_census.py` คำนวณ closure จาก `@import` จริงทุกครั้งที่รัน — ไฟล์นอก `src/tests/` ที่ไม่อยู่ในกราฟใดต้องอยู่ใน `LEGACY_NEITHER` (18 ไฟล์ มีเหตุผลกำกับ) เปลี่ยนแปลงเมื่อใดเทสต์แดงทันที; dispatcher legacy คู่แฝดถูก pin ให้อยู่นอก production graph ถาวร
- **S8 (N-08 un-shadow):** สาเหตุที่แท้จริงของ failures ใน `tests/release` คือเทสต์สันนิษฐาน signed tree `9ebee9b` ที่มีเฉพาะบนเครื่องเซ็น ไม่ได้อยู่ใน repo — แก้เป็น discovery ของ tracked complete tree (`7234d7a`, verify ผ่าน), เทสต์ EOL แบบ form-agnostic, เทสต์ installer แยกสองสภาพแวดล้อมโดย pin พฤติกรรม fail-closed ไว้ทั้งคู่, disposition ใน `release-status.json` เปลี่ยนเป็น short enums ที่ตรงความจริง ณ branch source (signature OPEN เพราะ signed tree เก่ากว่า runtime) โดยเก็บ prose เดิมไว้ใน `*_note`, vr_truth re-pin ตามนั้น และถอด `release` ออกจาก `norecursedirs` — ผล: `tests/release` 245 passed ทั้งชุดบน fresh checkout และเริ่มถูก CI เก็บรันจริง (ก่อนหน้านี้ CI ไม่เคยรันโฟลเดอร์นี้เลย)
- **S5 (version single-source, N-01):** repo-root `VERSION` (6.0.0 = packaging/installer identity ที่เซ็นและ deploy อยู่จริง; เปลี่ยนที่ไฟล์เดียวถ้า owner ต้องการ 5.0.0) แพร่ผ่าน `build_options` ไปยัง banner, subsystem registrations, state-machine default, version handler (core/nose/pep) และผ่าน Cargo (`aegis_pep` 6.0.0), Nose const, aegisctl table/`__version__`/components, `release_engineering.VERSION`, `create_manifest` runtime_version และ installer `APPVERSION`/VIProductVersion/DisplayVersion — เทสต์ version-truth อ่าน VERSION แบบ dynamic และ pin กลไกฝั่ง daemon handler; banner ที่ build จริงโชว์ v6.0.0
- **S9/S10 (perf/fuzz baseline):** ดู `PERF-BASELINE-20261218.md` — in-process bench ทั้งสอง config (pipeline ~28–34k ops/s, p99 ~34–42 µs) และ fuzz smoke ผ่านแบบ leak-checked; ตัวเลขเหล่านี้ไม่ใช่ live packet rate และ coverage-guided fuzz campaign ยังเป็น owner decision
- **S4b (MSVC repro) + RB-026:** `/Brepro` compile+link ใน CMakeLists — baseline fresh builds ต่างกันทั้ง 3 DLLs, หลังใส่ flag ทั้งสามตัว identical ทุก byte ใน double fresh-build; `docs/runbooks/RB-026-phase6-residuals.md` เตรียมขั้นตอน E5-18/E5-19/E5-21 + file-sink แบบ bounded พร้อมเกณฑ์หลักฐานต่อข้อ (รอ owner host window)
