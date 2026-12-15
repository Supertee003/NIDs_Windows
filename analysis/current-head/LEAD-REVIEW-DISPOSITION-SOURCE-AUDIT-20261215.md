# Lead-Review Disposition + Source Audit — 2026-12-15

> ตอบรับ Technical Lead review (คะแนนรวม ~7.3/10 จากเอกสาร/สถาปัตยกรรม).
> เอกสารนี้: (A) ผล disposition 9 ข้อของ Lead กับหลักฐานจริง, (B) Source Code
> Audit 5 ส่วนตามที่ Lead ขอ, (C) แผน feature ใหม่ 4 อย่างเข้า next-cycle spec.
> บันทึกระดับ records — ไม่มีการแก้ซอร์สระหว่างหน้าต่าง.

---

## A. Disposition 9 ข้อ

| # | งาน (ตาม Lead) | สถานะจริง | หลักฐาน |
|---|---|---|---|
| 1 | ตรวจ Detection Rules กับ Traffic จริง | **ทำอยู่ — คือหน้าต่าง 24 ชม.** | e5-soak-20261212 ผ่าน PASS 24.03 ชม. (bundle 44d8c01); หน้าต่างใหม่ e5-soak-20261215 รอ owner deploy bundle 02f1f19c (SourceCommit 9c7ff59) + 6 กฎ MITRE ใหม่พร้อม lab scripts (R9110–R9115) |
| 2 | ทดสอบ WFP + ETW บน Windows จริง | **ผ่านแล้ว E5** | E5-01..E5-17 PASS 2026-12-11 (signed drivers install/load/unload, observe-only ingress, zero loss) |
| 3 | แก้ Runtime DEGRADED | **ปิดแล้ว — วัด live วันนี้** | health: runtime_state=RUNNING, degraded=false, 7/7 subsystems, 2.79M packets, ring/queue/nose dropped = 0 ทั้งหมด; DEGRADED ใน screenshot เก่า = console สะท้อน health ของ daemon รุ่นก่อน (มี provenance note ใน README แล้ว) |
| 4 | ทดสอบ Event Loss / Queue Overflow | **มีหลักฐาน E2/E4/E5** | event_queue 16384 ช่อง (burst-absorbing, chronic-overflow fix), shed/loss counters แยกตามชนิด; E6 burst tests (elevation-gated); BOOT-RING-LOSS-001 บันทึก loss จาก kernel-ring อย่างซื่อสัตย์ |
| 5 | ตรวจ Forensic Integrity | **ผ่าน + ยกระดับแล้ว** | hash chain verify ทุก record + CRC; FORENSIC-HMAC-001 = keyed option (chain rewrite ต้องมี key) |
| 6 | Install / Upgrade / Uninstall | **Install+Upgrade ผ่าน** (deploy 3 รอบ + bounded-stop #72); **Uninstall = E5-19 owner action** | deploy.json ×3, stop-proof 3.1/4.6/4.6 s |
| 7 | Dashboard / UX | ทำต่อเนื่อง | mTLS metrics, provenance footnotes, aegis_dashboard + mouth build ผ่านทุก CI |
| 8 | เพิ่ม Detection Rules | **ทำแล้ว 24→30** | R9110–R9115 (MITRE T1557.001/T1071.004/AXFR/T1135/T1074+T1560/ICMP cadence) — 8 เดือนขยาย 56% |
| 9 | Source Code Audit 5 ส่วน | **ทำให้ครบแล้ววันนี้** | ดูส่วน B |

**ข้อเสนอแวดรอบของ Lead ("อย่าเพิ่ม feature ใหญ่ก่อนพิสูจน์ของเดิม") — เห็นด้วยเต็มร้อย:**
กติกา repo อยู่แนวนี้อยู่แล้ว (UPGRADE-SPEC รอหลังหน้าต่าง; 4 กลไกใหม่ล่าสุดเน้น
"พิสูจน์ให้แน่น" ไม่ใช่ "ฟีเจอร์ใหม่": HMAC chain, evasion counter, mTLS, reproducible build).

## B. Source Code Audit — 5 ส่วน (วันที่ 2026-12-15, source 399abff → ปัจจุบัน 9c7ff59)

### B1. Zig Runtime — Memory Safety / Concurrency / Event Loss: **สะอาด**
- `catch unreachable`/`orelse unreachable` ทั้ง 26 จุด: ตรวจรายจุด — **ทุกจุดอยู่ใน
  test code หรือ proof-helper ที่มี comment อธิบายการตัดสินใจ** (flow_engine:537
  บังคับ infallible API ของ proof module พร้อม comment; parsers.zig fixture
  4096-byte page alloc) — production detection path ไม่มี panic-on-error เลย
- Saturating arithmetic ทุกจุดต่อนับ (ANOM-COUNT-035 / CORR-SAT-069) — ไม่มี trap ที่ 2^32
- Cross-thread counters เป็น atomic (monotonic/acquire) ตาม comment discipline
- Leak-check: 13 test ไฟล์ใช้ std.testing.allocator (รายงาน leak อัตโนมัติ); fuzz
  harness exit 0 (GPA deinit leak-checked) — 1,000 seeds ต่อรอบ, รันซ้ำทุก commit
- GPA/leak ยืนยันโดย build test 0 errors

### B2. Windows Kernel Drivers — ความถูกต้อง/ความเสถียร: **เสถียรบน host จริง**
- E5-01..E5-17: install/load/unload/reconnect/lifecycle cycles PASS (2026-12-11)
- Ring-teardown race (#50) แก้แล้วที่ cce04ce; client-port race แก้แล้ว
- minifilter ring_dropped = 0 ตลอดหน้าต่าง 24 ชม. (วัด live)
- ที่เหลือ: unload-drain remainder = issue #50 (documented), บังคับ load-test ซ้ำ
  ที่หน้าต่างใหม่

### B3. Go Packet Capture — Throughput / Drop: **มี counter ครบ, drop = 0**
- dropped/sent/canonical นับแบบ atomic ทุกช่วง (capture.go:273-298) + พิมพ์รายงาน
- inject ตรวจ "observe injection incomplete: sent=X expected=Y dropped=Z" —
  ตรวจหายระหว่างทางจริง (inject.go:60-63)
- Live 2.79M packets, nose_frames_dropped=0

### B4. Rust PEP — Trust Boundary: **บังคับจริง (โครงสร้างภาษา)**
- grep host-effect APIs (DeviceIoControl/FwpmFilterAdd/CreateFileW/netsh) ใน
  PEP = **ไม่มีเลย** — PEP ประเมินอย่างเดียว ไม่มี path ไปแตะ host
- `#![deny(unsafe_op_in_unsafe_fn)]`; FFI boundary 101 จุด (เป็น DLL ABI โดยธรรมชาติ)
- CRYPTO-STD-PRIMITIVE-001: SHA-256 = ring (audit-approved), ไม่มี hand-rolled crypto
- receipt-first: `never proves a host effect` ถูก test pin ที่ source

### B5. Python Detection — FP/FN register: **มีระบบเปิดเผย FP จริง (หาได้ยาก)**
- `docs/DETECTION_VALIDATION.md §5` = FP/FN register ตรงไปตรงมา: FP-1 (R2003
  matched TLS bytes 366 rows) — **root-cause + fix + host re-measurement
  บันทึกครบ** (CLOSED at E5)
- กฎ layer-scoped automata (g_layer_ac[4]) กัน cross-layer FP โครงสร้าง
- canary runner ตรวจ definitions + ไม่เขียน enforcement state (test ครบ)
- จุดที่ยังเปิด: FN-1 ของ R2003 (documented OPEN) — ซื่อสัตย์ตาม register

### สรุปคะแนน Lead เทียบสถานะปัจจุบัน
| ด้าน | Lead ให้ | สิ่งที่เปลี่ยนไปตั้งแต่การประเมิน |
|---|---|---|
| Detection Capability | 6/10 | +6 กฎ MITRE, attack-graph scoring, 30-rule census — ควรขยับขึ้นเมื่อ window ผ่าน |
| Windows Integration | 6.5/10 | E5-01..17 + 2.79M packets live + zero drops |
| Production Readiness | 4/10 | = สิ่งที่ E-ladder วัดตรงกัน — หน้าต่าง 02f1f19c คือชิ้นสุดท้ายของข้อนี้ |
| Forensics | 8/10 | + HMAC-keyed chain option (ปิด weakness ที่ Lead อ้างจาก deep review) |

## C. 4 ฟีเจอร์อนาคต → ลงทะเบียนใน UPGRADE-SPEC (รอบถัดไป)
1. **Advanced SOC Dashboard** (network flow, incident timeline, severity, host
   correlation, evidence view) — ฐาน: aegis_dashboard (egui) + alerts.ndjson
   + flows_active + XDR chains มีข้อมูลครบแล้ว ขาด visualization layer
2. **Network Behavioral Analytics** — ฐาน: EWMA/Mahalanobis มีแล้ว (Tier-1/Tier-2)
   ขาด per-host long-term profiles + เส้นฐานเปรียบเทียบข้ามโฮสต์
3. **Incident Investigation view** — ฐาน: XDR cross-layer chains + forensic
   records + receipts ผูก event_id เดียวกันอยู่แล้ว ขาด UI รวมเป็น timeline เดียว
4. **Threat Intelligence / IOC** — ฐาน: taxii_push.py + pir (PIR loaded/hash/
   verified อยู่ใน metrics แล้ว) ขาด IOC ingestion pipeline + provenance fields

ทั้ง 4 เป็น additive layers — **ไม่กระทบ golden path และไม่ต้องแก้ runtime core**
เขียนสเปคละเอียดตอนหน้าต่างปิด (หลัง deploy รอบนี้)

---
*Records-only; แหล่งคะแนน: external lead review 2026-12-15; ผล live วัดจาก
daemon จริงของเครื่องนี้ (uptime 20,520 s, packets 2,793,905)*
