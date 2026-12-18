# Deep Structure & Connection Map — เปิดทุกจุดเชื่อมโยงทั้งระบบ — 2026-12-18

**คำสั่งงาน (owner):** เปิดรายละเอียดการเชื่อมโยงทั้งระบบ ดูโครงสร้างเชิงลึกทุกข้อมูล —
เอกสารที่มีอยู่ไม่ละเอียดเท่าการเข้าไปดูจริง จึงใช้ **โค้ดเป็นหลักฐานสูงสุด** เสมอ
(ลำดับแหล่งความจริงตาม AGENTS.md) พัฒนากระบวนการทำงานให้สมบูรณ์ตามลำดับ ใช้เวลาให้มีประสิทธิภาพ
วัดผลถึง 100/100 ตามหลักการทั้งหมด — รายงานนี้คือแผนที่การเชื่อมโยง + ทะเบียนความคลาดเคลื่อนเอกสาร/โค้ด
+ ลำดับงานพัฒนาที่เหลือ พร้อมหลักฐานการปิดงานแต่ละขั้น

## 1. สายการไหลหลักที่ 1 — Packet → Detection → Forensic (ตรวจครบทุก hop ในโค้ด)

| Hop | จุดเชื่อม (ไฟล์:สัญลักษณ์) | กลไกที่ตรวจพบ |
|---|---|---|
| 1. Capture | `nose/capture.go` (BPF selector, DLT_NULL loopback) → `nose/pipe_writer.go` (consumer-stall/orphan self-exit) | length-prefixed frames; sensor จบตัวเองเมื่อ consumer หาย (ORPHAN-SENSOR-125) |
| 2. Ingress | `src/capture/nose_pipe_reader.zig` (v1 109B / v2 133B / v3 165B+payload ≤1189B, `canonical.validate`, absurd-length = drop connection เพื่อ resync NOSE-DISC-042) | identity_rejected/frames_rejected แยกเคาน์เตอร์ |
| 3. Queue | `src/pipeline/event_queue.zig` (atomic head/tail, ingress counters 256 buckets + kind buckets) | loss วัดแยกต้นทางได้ทุกจุด |
| 4. Pipeline | `src/pipeline/event_processor.zig:283 processEvent` → `:1314 pipelineLoop` (single consumer) | copy ขาเข้า, flow stamp จริง, per-stage latency marks |
| 5. Detect | layered Aho-Corasick (`signature_engine.zig`, matchFirst) + L4 predicates + proto parsers (DNS/HTTP/TLS-SNI/SMB/RDP/Kerberos) + anomaly (per-entity metric) + correlator (slot-window) | upstream verdict ไม่ถูกโปรโมต (ADR-0001), host payload ไม่เข้า AC |
| 6. Policy/PEP | `event_processor.zig:634 evaluateForSource` → `:660 enforce` (เฉพาะ lab gate build) หรือ `:681 assess` (production) | production = evidence-only เสมอ, receipt เก็บ filter_id เฉพาะ lab path |
| 7. Forensic | `ring.append` (`event_processor.zig:158`) → NDJSON projection (`forensic_log.zig`, rotation 100MB×7, fsync Critical) + `alerts.ndjson` | บน host จริง: rotation หมุนวันนี้สองครั้ง, tail สดทั้งสองไฟล์ |
| 8. Observe | aggregator (loopback API), web dashboard (20 routes), mouth (DEFCON จาก health ผู้ authoritative), aegisctl | ทุกตัวอ่านอย่างเดียวจาก daemon truth ยกเว้น control mutations ผ่าน pipe |

## 2. สายการไหลหลักที่ 2 — Control (operator → daemon)

`tools/aegisctl.py` → `tools/aegisctl/client.py` (pipe `\\.\pipe\aegis_control`) →
`src/platform/win32_pipe.zig` (SDDL SY+BA+AU, role จาก impersonated token) →
`src/control/handler_registry.zig` dispatch (35 commands, 11 domains) →
handlers → audit trace ทุกคำสั่ง (`decision_trace`, audit_id ไม่ซ้ำ) →
ตอบ envelope `{ok,code,data}` — คำสั่งกลุ่ม enforcement มีใน enum จริงแต่ปลายทาง PEP แปลงเป็น ESCALATE
และทุก mutation ถูก assert ว่าต้อง privileged ในเทสต์ protocol

## 3. สายการไหลหลักที่ 3 — Brain advisory (opt-in)

pipeline (`bridge_init.zig`, UDP 127.0.0.1:9999, HMAC เมื่อตั้ง secret ทั้งสองฝั่ง — CONTRACT-11 v2
มี explicit `v`, legacy v1 รับแบบ migration, ไม่รู้จัก = ปฏิเสธและนับ) → `brain/windows_brain.py`
(chunked scan 64KB/overlap 1024 + Cython prefilter) → advisory findings กลับทาง sensor pipe
(แยกจาก detection verdict เสมอ) — ปัจจุบัน **ไม่ได้รันอยู่** (daemon opt-in `AEGIS_BRAIN` ปิดเป็นค่าเริ่มต้น,
health เปิดเผยสถานะผ่าน `brain_enabled` แล้วตั้งแต่ N-04)

## 4. ภายในที่เปิดดูรอบนี้ (ส่วนที่รอบก่อนยังไม่ได้อ่าน)

- **ML detector** (`src/detection/ml_detector.zig`): logistic regression บน flow features 8 ตัวแบบ
  standardized + EWMA baseline + hard signatures (port-scan ≥40 ports, SYN-flood), โมเดลเทรนออฟไลน์
  (`scripts/ml_train.py` มีจริง, deterministic) — **แต่ไม่ได้ wire เข้า production pipeline เลย**
  (live anomaly path คือ `AnomalyDetector` แบบ per-entity z-score ใน event_processor);
  EventSource `ml_detector` (11) มีใน contract โดยไม่มี producer — ติดป้ายสถานะที่หัวไฟล์แล้ว (D-C)
- **Packet decoder** (`src/capture/packet_decoder.zig` + `proto/parsers.zig`): IPv4/IPv6 (+ext headers แบบ bounded walk),
  TCP/UDP/ICMP, parsers ระดับแอป: DNS, HTTP request, TLS ClientHello, SMB negotiate, RDP/Kerberos detectors — ไม่มี RTP/SIP (ยืนยัน GAP #32)
- **Federation**: Zig `federation_tcp.zig` เป็น framed transport (magic/version/CRC) สำหรับ lab/cli/bench เท่านั้น,
  kill-switch ปิดเป็นค่าเริ่มต้น, **ไม่มี auth/TLS ในโมดูลนี้** — production status อ่านจาก `cluster_uplink`
  (standalone เป็นค่าเริ่มต้นที่ซื่อสัตย์) และพื้นผิว TLS ตัวจริงคือ Rust `aegis_fed_*` exports;
  ติดป้ายเตือนที่หัวโมดูลแล้ว (D-B)
- **XDR incident graph** (`src/xdr/xdr_incident_graph.zig`): entity graph จริง (upsert/link/attach/ingest/neighbors)
  เป็น incident model ของฝั่ง XDR runtime แยกจาก slot-window correlator ใน hot path
- **Telemetry lanes**: ETW pacing แบบ token-bucket (`shedRefill/shouldPaceEtw/etwRoutedLaneOccupancy`
  รวม occupancy สาม lane ที่ route แล้ว), storm shedding, FIM write admission (`shouldAdmitEtwWrite`)
- **Nose framing**: v3 variable length + drop-connection resync เมื่อ length เพี้ยน (NOSE-DISC-042)

## 5. ทะเบียนเอกสารคลาดเคลื่อนจากโค้ด (doc-vs-code register)

| จุด | เอกสาร/ข้อความเดิม | ความจริงในโค้ด | สถานะ |
|---|---|---|---|
| banner `--version` | "Threads: 5" | spawn sites จริง 26 จุดใน production | **แก้แล้วรอบนี้ (D-A)** ไม่เคลมจำนวน |
| mouth header | "DEFCON Enforcer / IP Block / Process Terminate" | presenter อ่านอย่างเดียว, ไม่มี call เหล่านั้น (grep ว่าง) | ค้าง wording sweep (F-06) |
| windows_brain logs | "[IPS] Requesting block… ENFORCED" | enforcement stub คืน FAILED เสมอ, branch ENFORCED unreachable | ค้าง wording sweep (F-05) |
| daemon subsystem label | capabilities "enforcement,crypto" (`daemon.zig:340`) | Rust PEP ไม่ทำ enforcement แล้ว (ESCALATE only) | ค้าง wording sweep (F-04 ครอบครัว) |
| ml_detector header | usage sketch ราวกับใช้จริง | ไม่ได้ wire ใน production เลย | **แก้แล้วรอบนี้ (D-C)** ป้ายสถานะตรง |
| federation_tcp header | เงียบเรื่อง auth/TLS | CRC integrity อย่างเดียว, lab transport | **แก้แล้วรอบนี้ (D-B)** ป้ายเตือนชัด |
| AGENTS หัวเอกสาร | ข้อความหลายยุคทับกัน (bc213/44d8c01/6c570cf/9c7ff59) | addendum ปัจจุบันกำกับไว้แล้ว | จัดการแล้ว (addendum) |
| COMPONENT_MATRIX | go_nose "Optional packet acquisition" | runtime ปฏิบัติแบบ canonical เมื่อเปิดใช้ (มี supervisor) | ค้าง docs sweep เล็กน้อย |

## 6. ลำดับพัฒนาสู่ 100/100 (ใช้เวลาให้คุ้ม: ปิดความเสี่ยง/หนี้ที่ขวางงานอื่นก่อน)

ที่เสร็จแล้วในสายนี้: S1 F-03 · S2 F-02 · S3 secrets preflight · S4/S4b reproducible builds ·
S5 version single-source · S6 import census · S7 policies warn · S8 un-shadow tests/release ·
S9 perf baseline · S10 fuzz smoke · S11 soak-guard boundary · D-A/D-B/D-C ป้ายเตือนรอบนี้

เหลือตามลำดับ (แต่ละขั้นมีเกณฑ์ปิดงานเป็นหลักฐาน ไม่ใช่ความรู้สึก):

1. **S12 Retention/redaction โปรดักต์** (ปิด Phase-2 residual + curriculum Law/Privacy):
   redaction จาก `src/tests/proofs` เข้า product path + นโยบายเก็บ payload เป็นเอกสาร — เกณฑ์: เทสต์ + ข้อความนโยบาย
2. **S13 SQLite IOC store หลัง ADR** (ปิด DB กลุ่มวิชา): ย้ายเฉพาะ intel store, forensic core ไม่แตะ — เกณฑ์: ADR + เทสต์ parity ของผลลัพธ์เดิม
3. **S14 VoIP parser** (RTP/SIP ใน proto parsers + pcap แล็บ) — เกณฑ์: unit tests + ตัวอย่างจับจริงในแล็บ
4. **S15 Merkle mountain range** ทับ forensic chain — design doc + inclusion-proof tests ก่อนแตะโค้ดจริง
5. **S16 Paradigm & lab guides** (OOP/FP รวมเล่มเดียวกับ lab infra-as-code) — เอกสาร + สคริปต์แล็บที่ track ได้
6. **S17 Wireless inventory ใน preflight** — รายงานชนิด interface (wired/wireless/loopback) เป็น warn-level
7. **S18 ตัดสินใจ ML wiring** — ต้องมี labeled traffic + FP/FN validation ก่อน wire `ml_detector` เข้า pipeline (ห้าม wire มือเปล่า)
8. **S19 Federation production decision** — TLS ผ่าน Rust `aegis_fed_*` ให้จบ หรือ retire Zig transport อย่างเป็นทางการ
9. **Host window:** รัน F-01 (provision + restart + verify KEYED), E5-18/E5-19/E5-21 ตาม RB-026
10. **ปิดท้าย:** merge PR → owner sign → deploy → preflight → **final soak ด้วย guard ที่แก้แล้ว (สุดท้ายตามที่สั่ง)**

## 7. ขอบเขตที่ยังไม่ได้เปิด (บอกตรง)

`ml_detector` ภายในระดับสูตรคณิตศาสตร์เต็ม, federation codec/cluster_coord เต็มไฟล์,
xdr_runtime การรวม incident ข้ามแหล่งแบบลึก, และ coverage รายไฟล์ของเทสต์ 303 ไฟล์ .zig —
ทั้งหมดนี้คือชั้นถัดไปที่เปิดได้ทันทีเมื่อสั่ง (แนะนำลำดับ: packet_decoder ทุก parser → ml/anomaly สูตรเต็ม → federation handshake เต็ม)
