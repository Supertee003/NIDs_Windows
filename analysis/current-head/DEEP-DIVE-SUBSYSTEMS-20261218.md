# Deep Dive — Subsystem Internals (รอบที่ 2, ลงโค้ดจริง) — 2026-12-18

ต่อยอดจาก `FRESH-EYES-ANALYSIS-20261217.md` โดยเปิดดูภายใน subsystem ที่รอบก่อนเห็นแค่ผิว:
detection pipeline, forensic writer path, kernel telemetry fields, brain scan/intel,
control protocol, web/aggregator/mouth/TS/bridge/shield — พร้อมพัฒนาชิ้นส่วนที่เห็นจากข้างในทันที (D2)

## 1. Detection pipeline (`src/pipeline/event_processor.zig:283 processEvent`)

ลำดับจริงต่ออีเวนต์: (1) คัดลอก queue entry (immutable ต่อ consumer) → (2) flow lookup
พร้อม stamp `flow_id` จริงของตาราง (FLOW-ID-051: เดิมอีเวนต์ทุกตัว flow_id=0 ทำให้ threat
tracker ให้คะแนนทั้งโลกบน Flow 0 เดียว) → (3) เลือก automaton **ตาม rule layer ของแหล่ง**
ด้วย fail-closed selection (layer เปิดใช้แล้วแต่ automaton ว่าง = ไม่ match ข้ามเลเยอร์, นับ
skipped ไว้) → (4) `matchFirst` เฉพาะตัวแรก (เทียบเทสต์ equivalence กับ full match — ตัด
tail latency จาก heap enumeration) → (5) L4 predicates → anomaly → correlation → policy/PEP → forensic append

หลักประกันเชิงความถูกต้องที่อ่านเจอในโค้ด:
- **Upstream rule_id ไม่เคยถูกโปรโมตเป็น detection** (PAYLOAD-ENVELOPE-V3/ADR-0001 คอมเมนต์
  `:349-354`): Go Nose/WFP/C++ ส่งได้แค่ evidence, verdict มาจาก Zig stages เท่านั้น
- **host_net payload ไม่เข้า AC matcher** (observation string ไม่ใช่ packet bytes —
  กัน fabricated detections, `:382-389`)
- detector result ถูก persist กลับลง canonical event ก่อนทุก stage ถัดไป (เดิม local
  variable อย่างเดียวจน audit สูญเสีย detection identity — มีคอมเมนต์กำกับ `:400-404`)

## 2. Aho-Corasick มีสองตัว — ตัวที่สองไม่อยู่ใน production

`src/core/nids_analyze.zig` มี AhoCorasick อีกชุด (`insert(pattern, rule_idx)` API คนละแบบกับ
`signature_engine.addPattern(rule_id, pattern)` ที่ daemon ใช้จริง (`daemon.zig:437`)) —
import census พิสูจน์แล้วว่า **ไม่อยู่ใน production closure (95 ไฟล์)** อยู่ได้เฉพาะ test/legacy
harnesses (รวม legacy dispatchers) · **D2 (รอบนี้):** ติดป้าย LEGACY NOTICE ที่หัวไฟล์ให้คนใหม่ไม่ wire กลับผิดตัว
ตัว-pinning ทางเทสต์อยู่ที่ `tests/security/test_import_graph_census.py` (S6)

## 3. Correlation มีสองระบบคนละหน้าที่ (ไม่ใช่ตัวซ้ำพิมพ์)

- **Hot path** ใช้ `correlator.zig`: slot-window matcher (`observe`, `allSlotsMatched`, `prune`,
factory อย่าง `dnsExfilRule()`) — จับรูปแบบหลายขั้นในกรอบเวลา
- `correlation_engine.zig` (อยู่ใน production graph ผ่าน XDR runtime): entity/incident engine —
  `EntityKey` จาก source/dest/session, `Incident` สะสม categories ข้ามแหล่ง (`fromEventSource`)
ภาพรวม: correlator = detector-adjacent sequence logic, correlation_engine = incident model สำหรับ XDR views
ความเสี่ยงเชิงเอกสาร: ชื่อคล้ายกันมาก — รายงานนี้คือคำอธิบายครั้งแรกที่แยกบทบาทชัด

## 4. Forensic write path จริง

`event_processor.zig:158` เรียก `ring.append(...)` (in-memory ring 64 MiB) เป็น record ปลายทางของ
pipeline; การ persist ลงดิสก์คือ NDJSON projection (`forensic_log.zig`: absolute path ผ่าน
`core/log_paths.zig`, rotation 100MB×7, fsync เฉพาะ Critical/Block, bounded init-retry +
failure counters) และ `alerts.ndjson` แยกไฟล์ — **หลักฐานสดจาก host:** ทั้งสองไฟล์หมุนเวียนจริง
ที่ ~100MB (aegis_core.1 หมุน 07:24 วันนี้, alerts.1 หมุน 11:01 วันนี้) และ tail เป็น record สดที่มีชีวิต
working threads ที่เห็นใน `forensic_pipeline.zig` (cncWriterFn/cncReaderFn) เป็น CNC test contexts ในไฟล์เดียวกัน ไม่ใช่ตัวเขียน production

## 5. Kernel telemetry fields (อ่าน classify จริง)

- **WFP** (`aegis_wfp_callout.c:264`): rundown gate ก่อนแตะ ring/engine ทุกครั้ง (unload ปลอดภัย),
  ดึง 5-tuple จาก `incomingValue[]` (protocol/src/dst ip+port), คัดลอก payload แบบ bounded
  (EVT-231 พิสูจน์บน loopback: UDP payload 180 ไบต์มาตรงไม่มี header), gather พัง = degraded เป็น header เปล่า, **PERMIT เสมอแบบ fail-open**
- **Minifilter** (`drivers/minifilter/`): IRP coverage = CREATE (pre+post), WRITE (pre),
  SET_INFORMATION (pre) พร้อม FIM-WRITE-INTENT กรอง self-write ในชั้น file logic — ไม่ใช่ blanket ทุก IRP

## 6. Brain internals

- Scan geometry: `SCAN_CHUNK = MAX_PAYLOAD_SIZE` (64KB) overlap 1024 ไบต์ แทน prefix 4KB เดิม
  (B2-SCANVIS-048 กัน padding evasion), Cython pre-filters รันบนบัฟเฟอร์เต็มก่อน regex ตามลำดับ
- IOC intel store: **`json.load` จากไฟล์ตรงๆ** (ไม่มี DB ใดๆ) — ช่องว่างเชิงสถาปัตยกรรมที่แผน S8/DB slice จะปิด
- Enforcement stub ยืนยันซ้ำที่บรรทัดใช้งานจริง (ดูรายงานรอบก่อน §2)

## 7. Control protocol (35 commands, `src/control/protocol.zig:18`)

โดเมน: system(4) runtime(3) rules(4) events(4) incidents+xdr(4) sensor(2) policy(7) forensics(5)
enforcement(8) metrics/logs(2) federation(1) shutdown(1) — คำสั่งกลุ่ม enforcement
(block/unblock/quarantine/approve) มีอยู่ใน enum จริง แต่ปลายทางคือ Rust PEP ที่แปลงเป็น
ESCALATE เสมอ (ตรวจแล้วรอบก่อน) และทุก mutation ต้อง privileged จาก impersonated token
(มี assertion ในเทสต์ protocol) — พื้นผิวคำสั่งดูกว้าง แต่ขอบอำนาจแคบตามโค้ด

## 8. Operator surfaces ระดับ route

- **Web dashboard** (`tools/aegisctl/web_dashboard/app.py`): 20 routes — GET อ่านภาพรวม 14 เส้น,
  POST ที่เปลี่ยนสถานะ 4 เส้น (`/api/sensor/bind`, `/api/rules/mutate`, `/api/policy/reload`,
  `/api/rules/reload`) ทั้งหมดพึ่งการบังคับ role ฝั่ง daemon + CSRF origin check (issue #65 โค้ดจริง)
- **Aggregator** (Go): bind `127.0.0.1` เท่านั้นโดยไม่มีทางเลือก all-interfaces (`apiAddr`),
  `/api/purge` ยังมี route แต่ handler คืน **410 Gone retired** ชัดเจน พร้อมคอมเมนต์เหตุผล
  (loopback ไม่พิสูจน์ตัวตนผู้เรียก — retention ทำโดย internal purgeLoop เท่านั้น) เอกสาร COMPONENT_MATRIX ตรงกับโค้ดข้อนี้
- **Mouth:** DEFCON หลักมาจาก `system.health` ของ daemon (parse แบบ strict มีเทสต์ปฏิเสธ level ผิด,
// label ไม่ตรง, ขาดฟิลด์) ส่วน log-tail เป็น fallback ที่มีป้ายบอก — mitigation feed เป็นการแสดง log เท่านั้น ไม่มีทางสั่งการ
  (ไฟล์เป็น UTF-8 ไทยถูกต้อง 242 codepoints, ไม่มี mojibake — อาการที่เห็นรอบก่อนคือการแสดงผลของคอนโซล)
- **TS policy:** `compiler.ts` ส่งออก `PolicyCompileError` class + ฟังก์ชันบริสุทธิ์ `compile/makeRule/applyScope`
  (OOP มีเฉพาะจุด error type — สอดคล้องกับข้อค้นพบ curriculum #37)
- **Bridge:** `static_assert(sizeof(IpcEvent)==76)` ใน C++ header ปักหมุด ABI กับฝั่ง ctypes/Cython ด้วยคอมเมนต์สามทาง
- **Shield:** เหลือ predicate เดียว `screen_payload` เช็ค windows(5) เทียบ "DROP!" แบบ advisory —
  เอกสารหัวโมดูลบันทึกการถอด second-PEP (PEP-001) ไว้ชัดและตรงกับเทสต์ pin ภายนอก

## 9. Findings จากรอบลึกนี้

| ID | เรื่อง | สถานะ |
|---|---|---|
| D2 | duplicate Aho-Corasick ใน nids_analyze ไม่มีป้ายเตือน คนใหม่อาจ wire ผิดตัว | **แก้แล้วรอบนี้** (LEGACY NOTICE + census pin เดิม) |
| — | correlation สองระบบชื่อคล้ายจนสับสนบทบาท | บันทึกบทบาทในรายงานนี้ (เอกสาร ไม่ใช่โค้ด) |
| — | polling aggregator purge route ยังอยู่แม้ retired (410) | ยืนยันพฤติกรรมแล้ว ไม่ต้องแก้ — เก็บไว้ให้ client เก่าได้ข้อความชัด |
| — | mouth header โฆษณา "Enforcer/Terminate" (F-06 เดิม) | ค้าง wording sweep ตามแผนเดิม (ไม่แตะพฤติกรรม) |
| — | IOC store เป็น json.load ไฟล์ตรง (ไม่มี schema/version/migration) | รวมในแผน DB slice (curriculum #14) |

## 10. ขอบเขตที่ยังไม่เปิด (พูดตรง)

ไม่ได้อ่านทีละบรรทัด: `ml_detector/anomaly_detector` อัลกอริทึมเต็ม, `packet_decoder` ทุก protocol parser,
`federation_tcp` handshake ฉบับเต็ม, `xdr_incident_graph` การรวม incident ข้ามแหล่งแบบลึก,
และไฟล์ทดสอบ 303 ไฟล์ .zig ในเชิง coverage รายไฟล์ — ทั้งหมดนี้คือชั้นถัดไปถ้าต้องการ (แนะนำลำดับ: packet_decoder → ml/anomaly detectors → federation handshake)
