# Deep Audit — All Layers (code-level) — 2026-12-17

**Scope:** ทุกชั้นของโค้ดจริงที่ candidate บน main (`9c7ff59`, records `fbeb30c`) —
Zig runtime (`src/`, 309 tracked files), Go Nose (`nose/`, 28 tracked source),
kernel drivers (`drivers/`, 10 tracked source), Rust PEP (`rust-src/lib.rs`),
Python brain (`brain/`, 43 tracked py), C++ bridge/shield/mouth, TypeScript policy,
tools (`tools/`, 89 tracked), tests (`tests/`, 222 tracked + `src/tests/` 121 zig test files).
Worktree checkpoint `bc213cc` ใช้เทียบ lineage เท่านั้น ไม่ใช่ candidate ของ audit นี้
(มันคือ ancestor ของ `9c7ff59` ขาดไป 96 commits).

**Method (ขอบเขตความละเอียดที่เคลมได้):** inventory จาก `git ls-files` ทั้ง repo (2,640 files),
อ่าน entrypoints + ทุก security-boundary path แบบเต็ม, grep เป้าหมายเฉพาะทาง
(enforcement APIs, TODO/FIXME, `@panic`, empty catch, CanonicalEvent codecs),
นับสถิติโค้ด production, ตรวจ live host (services, installed hashes, soak counters).
**ไม่ใช่** การอ่านทีละบรรทัดครบ 121k LOC ของ `src/` — รายการที่ยัง UNVERIFIED ระบุชัดท้ายเล่ม

## 1. Production reachability (classification จากโค้ด + maps + imports จริง)

| Component | Classification | หลักฐานในโค้ด |
|---|---|---|
| `zig_core` (`src/main.zig` → `platform/win32_service`, `daemon.zig`, `pipeline/`) | Production runtime | `main.zig:38-39` dispatch SCM; `daemon.zig` orchestration; installed `aegis_nids.exe` 02F1F19C… |
| `go_nose` (`nose/main.go:111 main()`, capture/pipe_writer/collectors) | Production (canonical acquisition) | `\\.\pipe\aegis_nose` → Zig `nose_pipe_reader.zig`; orphan self-exit มีโค้ด+เทสต์จริง |
| `rust_pep` (`rust-src/lib.rs`, 2,855 lines) | Production, detection-only | `aegis_pep.dll` บน detection path; host-effect ถูก retire ในโค้ด (ดู §2) |
| `cpp_native` (`src/windows/*`, ETW/FIM helpers) | Production adapters | CMake สร้าง `aegis_etw_helper/aegis_fim_helper/aegis_wfp_user`; FFI-002 |
| `wfp_kernel_driver`, `minifilter_driver` | Installed + RUNNING (map จัด OPTIONAL_NOT_PROVEN แต่ live evidence ผูกที่ E5 แล้ว — wording ไม่ตรงกัน ดู F-09) | `DriverEntry`/`FltRegisterFilter`, ring 16 MiB non-paged |
| `brain` (Tier-2 advisory) | Production-advisory (optional flow BRAIN-002) | `windows_brain.py` advisory seam + enrichment; enforcement stub (ดู §2) |
| `ts_policy` | Advisory/build-time | compiler + canonical bytes v1; `no_enforcement.test.ts` pin |
| `aggregator`, `aegisctl`, web/native dashboard, `mouth` | SUPPORT/OPTIONAL operator surfaces | `AegisAggregator` RUNNING; mouth ไม่มี executable block/terminate (grep ว่าง) |
| `bridge` (packed 76-byte ABI), `shield` (screening) | SUPPORT-only | shield มี `#[no_mangle]` export เดียว; bridge ไม่ใช่ CanonicalEvent |
| `src/tests/` (121), `tests/` (222), `src/lab/`, XDR-LAB flow | Test-only / Lab-only | `all_tests.zig` graph; scope tests pin unreachable |
| `correlation_engine.zig`, `rag_engine.zig`, `rag_intelligence.zig`, `nose_contract.zig` | Alternate/test — ไม่อยู่บน production path | daemon/pipeline import `correlator.zig` ไม่ใช่ `correlation_engine` (`event_processor.zig:18`, `daemon.zig:59`); pipeline ไม่ import RAG เลย |

## 2. Security boundary verification ในโค้ดจริง (Detection-only)

**CONFIRMED — ไม่มี host-effect ที่ reachable จาก production path ทั้ง 4 ชั้น:**

1. **Kernel WFP callout:** ทุก classify callback ตั้ง `classifyOut->actionType = FWP_ACTION_PERMIT` และลบ `FWPS_RIGHT_ACTION_WRITE`
   (`drivers/wfp_callout/aegis_wfp_callout.c:285-286, 337-338, 407-408, 499-500, 569-570`);
   filters ใช้ `FWPM_FILTER_FLAG_PERMIT_IF_CALLOUT_UNREGISTERED` (`:698,759,817,872`) — observe-only ในโค้ด ไม่ใช่แค่ในเอกสาร
2. **User-mode WFP helper:** `src/windows/aegis_wfp.c` เหลือ lifecycle เท่านั้น; comment `:60-68` ระบุชัดว่า direct filter mutation
   ถูกถอดออกเพราะจะเป็น second authority; export ที่เหลือคือ `aegis_wfp_install/uninstall` → open/close
3. **Rust PEP:** `aegis_pep_assess` คืน `host_effect_confirmed=0` เสมอ (`rust-src/lib.rs:717`);
   `aegis_pep_enforce` แปลง BLOCK/QUARANTINE เป็น `DECISION_ESCALATE reason=8 filter_id=0` โดยไม่โหลด/เรียก adapter (`:832-848`);
   unknown action fail-closed → ESCALATE (`:801-809`); quota exceeded → ESCALATE ไม่ใช่ ALLOW (`:820-825`)
4. **Python brain:** `request_enforcement_via_pep` คืน `("FAILED", "enforcement receipt unavailable; prevention gate is closed")`
   แบบไม่มีเงื่อนไข (`brain/windows_brain.py:478-482`); `apply_firewall_block` (`:485-504`) จึงคืน False เสมอ —
   ไม่มีการเรียก netsh/bridge.block_ip เหลืออยู่ (logic เดิมถูกถอดตาม T8 invariant ที่คอมเมนต์ `:441-450`)

หลักฐานเสริม: `src/policy/wfp_production.zig:16-21` fail-closed คืน `.unavailable` โดยไม่เปิด WFP handle เอง;
`drivers/wfp_callout/quarantined/aegis_wfp_comm.c` ที่มี `FwpmFilterAdd0` **ไม่ถูกคอมไพล์** —
`scripts/wdk_build_production.ps1:188-189` คอมไพล์เฉพาะ `aegis_wfp.c` + `aegis_wfp_callout.c` เท่านั้น

## 3. Acquisition / IPC / Event identity

- Go Nose (`capture.go`, `pipe_writer.go`, `canonical.go`, `collectors.go`): pipe writer มี consumer-stall bookkeeping +
  ORPHAN-SENSOR-125 self-exit (`pipe_writer.go:41-42`, `capture.go:274`) พร้อมเทสต์ pin (`pipe_writer_test.go:182`)
- Zig `nose_pipe_reader.zig` + `event_queue.zig`: atomic head/tail, per-source ingress counters 256 buckets,
  kind buckets, claims-stripped counters (`event_queue.zig:138-171`) — loss วัดได้ทุกทางเข้า
- CanonicalEvent: `src/contract/canonical_event.zig` (extern struct, explicit serialize `serializeToBytes:721`, validate magic/version/size `:351`)
- Minifilter: ring 16 MiB non-paged pool (`drivers/minifilter/aegis_minifilter.h:53`, `aegis_minifilter_comm.c:63`);
  reader ใช้ DRAIN-CADENCE-001 — idle 5 ms, backoff 50 ms, interruptible sleep แก้บั๊ก granularity เดิม
  (`src/capture/minifilter_reader.zig:214-245`) — **INFERRED:** สาเหตุ FAIL วันที่ 2026-12-09 (drain 226 rows/s เทียบ producer)
  ถูกแก้เชิง cadence แล้ว และ soak ปัจจุบัน counters = 0 ที่ 7.66h สนับสนุน; verdict สุดท้ายรอครบ 24h

## 4. Detection / Correlation

- Rules: `configs/Rules.json` → `nids_rules` **30 rules** (CONFIRMED นับจริง); loader `pipeline/rule_loader.zig`
- Detection modules 15 ไฟล์ใน `src/detection/` (signature, anomaly, ML, injection, proto, threat_intel, verdict_aggregator…)
- Production correlation คือ `correlator.zig` (imported โดย daemon + event_processor); `correlation_engine.zig` เป็น alternate ไม่ reachable
- Brain Tier-2: chunked-window regex scan ครอบ UDP payload ถึง 64KB (`windows_brain.py:540-547`, แก้ padding evasion เดิม),
  advisory enrichment seam แบบ no-op fallback ที่ตั้งใจให้ packaging พังไม่ได้หยุด detection (`:34-51`)

## 5. Forensic integrity

- `src/forensic/` 22 ไฟล์ (evidence_record, forensic_log/ring, replay verifier/engine, provenance, decision_trace…)
- **F-01 (MEDIUM, operational):** keyed chain มีโค้ดครบ (`daemon.zig:450-476` FORENSIC-HMAC-001 อ่าน `configs/forensic_chain.key`
  64 hex → HMAC-SHA256) แต่ **ไฟล์คีย์ไม่มีบน installed host** (`C:\Program Files\AEGIS NIDS\configs\forensic_chain.key` = MISSING)
  → production ปัจจุบันใช้ legacy unkeyed chain: rewrite ทั้งสายแล้วคำนวณ hash ใหม่ได้โดยไม่มีคีย์
  - แก้ (หลัง soak, host action ไม่ใช่ source patch): provision คีย์ 32-byte ผ่านช่องทางปลอดภัยของ owner, restart service,
    ยืนยัน diag `KEYED (HMAC-SHA256)`, บันทึก evidence; rollback = ลบไฟล์คีย์แล้ว restart (กลับเป็น unkeyed chain เดิม)

## 6. Memory / Concurrency / Error-handling hygiene (นับจากโค้ด production 184 ไฟล์ .zig ไม่รวม `src/tests/`)

- TODO/FIXME/HACK: **0** ใน `src/`, `nose/`, `brain/` (เหลือ "XXXX" เป็น test data ใน `federation_tcp.zig:871`)
- `@panic`: มี 2 ที่ ทั้งคู่ใน bench timer (`src/core/perf_benchmark.zig:108`, `src/federation/federation_bench.zig:104`) — ไม่ใช่ production path
- `unreachable`: 54 ที่ — ตัวอย่างที่ตรวจเป็น test assert / proof API (`flow_engine` v5.0 proof API, `proto/parsers` test code) เป็นหลัก
- **F-02 (LOW):** empty catch `{}` 72 ที่ (นับรวม test blocks ในไฟล์ production) — ตัวที่อยู่ production path เช่น
  `flow_engine.append catch {}` (`flow_engine.zig:428,468`), `deleteFileAbsolute catch {}` (`handler_registry.zig:2097,2149`),
  error-reply WriteFile (`handler_registry.zig:341`) — พฤติกรรมปัจจุบันกลืน error เงียบ; แนะนำ log ระดับ warn/debug
  ใน patch window ถัดไป (ห้ามแก้ตอน soak freeze)
- Threads: `Thread.spawn` 48 ที่, Mutex 37, Atomic 21 — daemon มี thread lane แยกตามแหล่งข้อมูล (ETW/FIM/Registry/Telemetry/Packet)
  ตามที่ `main.zig` ระบุ; ingress counters ใช้ atomic ต่อ source ทำให้ attribution ไม่ต้อง lock กลาง
- **F-03 (LOW):** `src/windows/aegis_wfp.c:41,49` ไม่ตรวจ return ของ `FwpmProviderAdd0/FwpmSubLayerAdd0` —
  `aegis_wfp_open()` คืนสำเร็จได้แม้ registration พัง (lifecycle helper, ไม่กระทบ enforcement เพราะไม่มี mutation แล้ว);
  แก้ใน source patch รอบถัดไปพร้อม regression test

## 7. Misleading surface (behavior ถูก retire แล้ว แต่ชื่อ/ข้อความยังชวนเข้าใจผิด)

- **F-04 (LOW):** ชื่อ export ใน Rust ยังเป็น `aegis_pep_enforce` / `aegis_pep_unblock_ip` (`lib.rs:723,886`)
  เพื่อ ABI stability (คอมเมนต์ `:837-838` ระบุเหตุผลไว้) — semantics เป็น ESCALATE/evidence เท่านั้น
- **F-05 (LOW):** ข้อความใน brain ยังพิมพ์ `[IPS] Requesting block…` และมี branch `ENFORCED` ที่ unreachable
  (`windows_brain.py:489,500-502`) ทั้งที่ผลจริงคือ FAILED เสมอ — operator อ่านผ่านๆ อาจเข้าใจผิด
- **F-06 (LOW):** header ของ `mouth/windows_sec_monitor.rs` ยังโฆษณา "DEFCON Security Enforcer / IP Block / Process Terminate"
  (และมี mojibake ใน comment ภาษาไทย) ทั้งที่โค้ดจริงไม่มีการเรียก block/terminate ใดๆ (grep ว่าง) — เป็น presenter อ่านอย่างเดียวตาม SYSTEM_MAP
- แก้ทั้งหมดเป็น records/log-wording sweep หลัง freeze (ไม่แตะ semantics ไม่แตะ ABI names)

## 8. Maintainability hotspots

- **F-07 (INFO):** `src/control/handler_registry.zig` 3,688 บรรทัด — ไฟล์ใหญ่สุดของ `src/` เป็น control-plane dispatch;
  มี contract tests (`tests/contracts`, aegisctl) คุมอยู่ ควรพิจารณาแยก module ในงาน refactoring รอบอนาคต (ไม่ใช่ตอนปิด release)
- Build artifacts บนดิสก์ (target/, node_modules/, .pdb, .exe ใน `nose/bridge/shield/mouth/ts_policy`) มีจำนวนมากแต่ **untracked ทั้งหมด**
  (tracked source ของ bridge=9, shield=2+manifest, mouth=1+manifest) — repo hygiene ผ่าน, เป็นแค่ความรกของดิสก์เครื่องนี้
- `F-08 (INFO):` alternate implementations ที่ไม่ reachable (`correlation_engine`, RAG pair, `nose_contract`, event_fabric บางส่วน)
  ถูก pin ด้วย scope/unreachable-registry tests (`tests/security/test_zig_test_scope.py` ตามคอมเมนต์ในโค้ด) — ความเสี่ยงคือการ wire กลับเข้า production ในอนาคตโดยไม่ตั้งใจ; docs sweep ควรติดป้าย quarantine ให้ชัดทุกจุด
- **F-09 (LOW):** SYSTEM_MAP จัด drivers เป็น `OPTIONAL_NOT_PROVEN` ขณะที่ live evidence ปัจจุบัน (preflight PASS ผูก deploy `9c7ff59`,
  services RUNNING) แข็งกว่าป้ายนั้น — ปรับ wording ให้ตรงหลักฐานใน docs sweep

## 9. Tests inventory

- `tests/`: security 45, tools 42, contracts 37, release 30, runtime 28, vectors 24, brain 16, wfp 8, cython 6, integration 6,
  forensics 5, docs 5, lab 3 (+ `src/tests/` zig 121 ไฟล์ใน test graph)
- **CONFIRMED รอบนี้:** `tests/security/test_evidence_index_integrity.py` 8 passed (รันสดที่ main candidate);
  CI ที่ `fbeb30c` เขียวทั้ง 2 workflows (gh API)
- **UNVERIFIED รอบนี้:** full local battery (zig build test / pytest ทั้งชุด / cargo / go) ที่ `9c7ff59` —
  ใช้ CI แทนเพราะต้องปกป้อง soak host; ควร pin เป็น P4 baseline หลัง soak ปิด

## 10. Performance

- **UNVERIFIED (ไม่มีตัวเลขสดรอบนี้ และจะไม่เดา):** ไม่มี events/s, p50/p95/p99 ที่ candidate `9c7ff59` ในหลักฐานปัจจุบัน
- สิ่งที่มีจริงในโค้ด: ingress counters แยก source/kind, queue dropped/shed counters ที่ soak checker อ่านทุก 20 นาที,
  drain cadence แบบ adaptive (`minifilter_reader.zig:239-245`), loop pacing ใน ETW lanes (HISTORICAL ที่ source เก่ากว่า)
- แผน: `PATCH-PERF-BASELINE-001` วัดหลัง soak พร้อม host/workload/duration บันทึกครบ — ห้าม optimize โดยไม่มี profile

## 11. Findings summary

| ID | Severity | เรื่อง | สถานะ |
|---|---|---|---|
| F-01 | MEDIUM | forensic chain key ไม่ถูก provision บน host → unkeyed chain | CONFIRMED (host check) |
| F-02 | LOW | empty catch 72 ที่ กลืน error บางจุดใน production path | CONFIRMED (grep+sample) |
| F-03 | LOW | ไม่ตรวจ return Provider/SubLayer add ใน `aegis_wfp.c:41,49` | CONFIRMED (อ่านโค้ด) |
| F-04 | LOW | Rust export names (`enforce`/`unblock`) เหลือเพื่อ ABI แต่ semantics ถูก retire | CONFIRMED |
| F-05 | LOW | brain log text ชวนเข้าใจว่า block เกิดจริง (ผลจริง FAILED เสมอ) | CONFIRMED |
| F-06 | LOW | mouth header โฆษณา Enforcer/Terminate ทั้งที่โค้ดเป็น presenter อย่างเดียว + mojibake | CONFIRMED |
| F-07 | INFO | `handler_registry.zig` 3,688 lines hotspot | OBSERVED |
| F-08 | INFO | alternate implementations ไม่ reachable แต่ต้อง pin ไม่ให้ wire กลับ | CONFIRMED |
| F-09 | LOW | ป้ายสถานะ drivers ใน SYSTEM_MAP ต่ำกว่าหลักฐาน live | CONFIRMED |
| — | — | Kernel drain deficit (FAIL 2026-12-09) | INFERRED แก้แล้วด้วย DRAIN-CADENCE-001, รอ soak verdict ยืนยัน |

## 12. ข้อจำกัดของ audit รอบนี้ (พูดตรง)

1. ไม่ได้อ่านทีละบรรทัดครบทั้ง 121k LOC ของ `src/` — อ่าน entrypoints, security-boundary paths แบบเต็ม,
   และใช้ grep/counts เป้าหมายทั่วทั้งโค้ด; โมดูลที่ไม่ได้อ่านเต็มถูกจัด UNVERIFIED เป็นรายจุดใน findings ที่เกี่ยวข้อง
2. ไม่ได้รัน full test battery ซ้ำที่ `9c7ff59` (ใช้ CI + integrity test สดแทน) เพื่อไม่รบกวน soak window ที่กำลังวิ่ง
3. ไม่ได้ตรวจสถานะ process ของ `windows_brain.py` บน host รอบนี้ (จัดเป็น Tier-2 advisory ตาม flow; สถานะ live process = UNVERIFIED)
4. ทุก detection-only/clearance ใน §2-§3 ตรวจจากโค้ดที่ candidate `9c7ff59` จริง ไม่ใช่จากเอกสาร
