# FULL-SYSTEM GAP SCAN — 2026-12-13 (สแกนความสมบูรณ์ทั้งระบบ @ build source 44d8c01)

**โหมด:** read-only · ไม่แตะ host/หน้าต่าง · อ้างอิง: ทะเบียน unwired, final_audit,
OPERATOR-SURFACE-MATRIX, SENSOR_COVERAGE, EVIDENCE_INDEX known_gaps, โค้ดจริง

---

## สรุปผู้บริหาร (1 บรรทัด)

ระบบหลัก (capture→detect→forensic→operator) **เดินครบและพิสูจน์สดแล้ว**; สิ่งที่ยังไม่
สมบูรณ์มี 3 กลุ่ม: (A) เกตรอเวลา/เจ้าของ, (B) โมดูลที่ตั้งใจไม่เชื่อม (มีเหตุผลบันทึกไว้),
(C) การพิสูจน์บน Windows ที่ยัง NOT_PROVEN — ไม่มีรายการใดซ่อนอยู่

## A. เกตที่เปิด (ทราบอยู่แล้ว — มีเจ้าของ/เวลา)

| เกต | สถานะ | อะไรจะปิดมัน |
|---|---|---|
| `soak_24h` | กำลังรัน 15 h+/24 h, 0 problems | หน้าต่างปิดเอง ~2026-12-14 00:54 |
| `clean_host_e5` | preflight เก่าผูก bundle 53a04449 | re-preflight บน bundle 04FF9F6C หลัง window |
| `release_signature` | signed tree ยังเป็น bc213cc | owner ลงนาม EV ใหม่บน tree จาก 44d8c01 (การตัดสินใจเจ้าของ) |

## B. ยังไม่ได้เชื่อม (unwired — ทั้งหมด "ตั้งใจ" ไม่ใช่พลาด)

1. **IPv6 ปลายทางยังไม่พลัมเต็ม** — สัญญา v2 decode-ready, nose emit แล้ว,
   แต่ `flow` ยัง hardcode `is_ipv6=false` และ detection/flow/forensic ยังไม่
   รับที่อยู่เต็ม (u32 identity + bit2 guard ยืนอยู่) → ต้อง design slice
   "IPv6 address plumbing" ก่อนแตะ (เขียนไว้ใน UNWIRED_INVENTORY)
2. **policy_signing ฝั่งบังคับ (enforce)** — กลไกครบ: verify ผ่าน Rust FFI,
   trust store, sidecar envelope, aegis-keygen (ceremony tool), opt-in
   `AEGIS_POLICY_ENFORCE_TRUSTED=1` — ที่ขาดคือ **คน** (Key Officer + Witness
   ยังไม่แต่งตั้ง), CNG-backed custody, และ lab exit criteria สำหรับ N=100/60s
3. **compliance_reporter** — TEST-ONLY scaffold, 13/32 controls เป็น
   placeholder, pinned ห้ามเชื่อม production จนแทนที่ครบ (ประกาศชัดใน header)
4. **Federation** — ตัดสินใจ freeze single-host ที่ P4 (daemon ไม่ listen,
   publish-only) — ปิดแล้วตามคำตัดสิน owner ไม่ใช่ช่องว่าง

## C. ยังไม่พิสูจน์บน Windows (NOT_PROVEN — ต้อง host จริง)

1. **E5-18 rollback re-execution / E5-19 uninstall-cleanup** (Phase 6) —
   ทำได้ตอน owner ยอมถอน bundle (หลัง release decision)
2. **E5-21 browser proof (#65)** — console มี cross-site marker กันโจมตี
   แต่ไม่ใช่ authentication; ไม่เคยขับ browser จริงบน elevated session
3. **0x88a8 QinQ live visibility** — Zig decoder แก้แล้ว (cce04ce, deploy
   แล้ว); gopacket (Go) ไม่มี decoder — การมองเห็นจริงบน adapter กำลังถูก
   พิสูจน์โดยปริยายในหน้าต่างนี้ (nose_frames 4.6M, 0 rejected)
4. **Native egui dashboard** — ไม่เคย build/drive บน Windows (census จาก
   ซอร์สเท่านั้น); Flask console ใช้ Flask test client/loopback
5. **Mouth TUI / Bridge sidecar** — lifecycle จริงบน host ไม่เคย observe
6. **Full detection matrix** — 22/23 census + R2003 narrow E5 ยัง HISTORICAL;
   ยังไม่เคย re-measure ที่ source ปัจจุบัน
7. **IPv6 hop-by-hop live visibility** — hermetic E2 เท่านั้น

## D. ใช้งานยังไม่ครบ / จุดอ่อนที่รู้แล้ว

1. **DNS-exfil canary ยังถูก quarantine** — length heuristic แสดงออกไม่ได้
   ใน substring-only tiers → ต้อง design slice "length capability" ก่อน
   (มี RFI จริงแล้ว = R0089)
2. **#53 coverage 37.3%** — ยังไม่มี threshold จนกว่า owner เลือกค่า
3. **Brain wire ยัง permissive/unversioned** — CONTRACT-11 v2 ครอบ
   CanonicalEvent แต่ transport ของ Brain เป็น optional สองทาง ยังไม่มี
   version gate เข้ม
4. **ซอฟต์แวร์ไม่มี TODO/FIXME ค้าง** (สแกน = 0) — สิ่งที่เหลือถูกบันทึก
   เป็นทะเบียนเสมอ ไม่ทิ้งในโค้ด

## E. สิ่งที่สแกนแล้ว "ไม่พบปัญหา"

- 45/45 คำสั่ง control มี handler ต่อจริง (ไม่มี NOT_IMPLEMENTED หลุด golden path)
- Golden path 74/74 modules, prod failures 0 (component_audit)
- 0 secrets ใน repo · 0 ลิงก์เสียใน README · 0 TODO/FIXME
- EventQueue drop เก่า (GAP-016) — ปัจจุบัน 0 drops ตลอดหน้าต่าง

## ลำดับแนะนำหลังหน้าต่างปิด

1. ปิด `soak_24h` + `clean_host_e5` (re-preflight) + #50/#51 → board 6/6
2. Owner: ลงนาม EV ใหม่ (release_signature) → SHIPPABLE decision
3. Design slice ถัดไปเลือกได้: IPv6 plumbing · length-capability (DNS-exfil)
   · browser proof (#65) · ตั้ง threshold coverage (#53)
