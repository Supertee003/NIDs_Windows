# UPGRADE SPEC — 4 slices สำหรับรอบพัฒนาถัดไป (เขียนล่วงหน้า 2026-12-14)

> สเปคนี้คือ "งานเตรียมไว้เสร็จ" — พัฒนาหลังหน้าต่าง e5-soak-20261214 ปิด
> แต่ละ slice ออกแบบให้แก้ครั้งเดียวจบ (ไม่บังคับ deploy ซ้ำหลายรอบ):
> รวมเป็น ONE deploy cycle เมื่อทำครบทั้ง 4

---

## SLICE 1 — HMAC-keyed forensic chain + Merkle checkpoint
**แก้:** `src/forensic/forensic_pipeline.zig`
**ปัญหา (จาก deep review §2.2):** chain เป็น unkeyed SHA-256 — ผู้เขียนทั้งไฟล์
ใหม่ (เช่น admin ที่ถูก compromise) สร้าง chain ปลอมได้ทั้งก้อน
**ดีไซน์:**
```
record_hash = HMAC-SHA256(key, record_bytes || prev_hash)
checkpoint (ทุก 1,000 records): Merkle root ของ record_hash ในหน้าต่าง
  + เขียนลง "anchor log" แยกไฟล์ + ผูกเข้า evidence receipt
key: อ่านจาก configs/policy_trust.json แนวเดียวกับ policy signing
  (มี custody รองรับอยู่แล้ว — CEREMONY-083)
```
**ผล:** tamper-evidence ระดับ: แก้ย้อนหลังต้องมี key — มาตรฐานเดียวกับ
syslog sign / certificate transparency
**ผลเรียนรู้:** HMAC vs hash, Merkle tree, key custody — ตรงวิชา
Cryptography & Blockchain ของคุณโดยตรง
**ผลกระทบ ABI:** ไม่มี (เปลี่ยนใน forensic record เท่านั้น + format version bump)
**ทดสอบ:** tamper test (แก้ 1 บิต → verify ต้อง fail), checkpoint continuity,
key-rotation test

## SLICE 2 — mTLS ให้ operator console
**แก้:** `scripts/aegis_console.py` + reverse proxy config
**ปัญหา:** console ยังไม่มี authentication จริง (cross-site marker ไม่ใช่ auth)
**ดีซนย์:** TLS client certificate (self-signed CA ที่ operator สร้างครั้งเดียว)
— ง่ายกว่า SSO และเหมาะกับ single-operator SOC; ปิด port ที่ไม่มี cert
**ผลเรียนรู้:** TLS handshake จริง, PKI ฝั่งปฏิบัติ — ฐานของ DevSecOps
**ทดสอบ:** no-cert → 403, wrong-cert → 403, valid-cert → 200 (แบบเดียวกับ
marker tests ที่มีอยู่)

## SLICE 3 — Multivariate anomaly (ต่อยอด EWMA/z-score)
**แก้:** `brain/` (Tier-2 — เป็น analytics ไม่แตะ runtime binary)
**ดีไซน์:** ขั้น 1: รวม metric 4 ตัว (pps/bytes/flows/conns) เป็น vector ต่อ IP
+ Mahalanobis distance (ต่อยอดจาก z-score scalar โดยตรง — เรขาคณิตเดียวกัน)
ขั้น 2 (ต่อยอด): isolation forest จาก scikit-learn เฉพาะตอน offline analysis
**ข้อจำกัดที่รักษาไว้:** Tier-1 (Zig) ยังเป็น scalar z-score — ระบบยัง fail-closed
แม้ Tier-2 ล่ม (ขอบเขต Tier มีอยู่แล้ว — tier_routing.py)
**ผลเรียนรู้:** ML-for-security ที่ถูกวิธี (baseline มาจาก data จริง ไม่ใช่
magic threshold)

## SLICE 4 — Attack-graph scoring ใน XDR engine
**แก้:** `src/xdr/xdr_engine.zig`
**ปัญหา:** score ปัจจุบัน additive (30/50 ต่อ event) — ไม่สนใจ "ทิศทาง" ของ chain
**ดีซนย์:** edge มีน้ำหนักตามความสัมพันธ์ (recon→exploit=×1.5, exploit→exfil=×2)
+ path score = Σ(edge weight × confidence) — ต้นแบบ attack graph แบบ
MULVAL/CALDERA ย่อยุค
**ผลเรียนรู้:** threat modeling เป็นกราฟ — สะพานสู่ detection engineering ระดับสูง

---

## แผนรวม (สำคัญ — อ่านก่อนเริ่ม)

1. **ห้ามเริ่มแก้ src/ ก่อนหน้าต่างปิด** — bundle ปัจจุบัน (96E104A5) ต้องได้
  ผลตรวจ 24 ชม. ของมันก่อน ไม่งั้นหน้าต่างเสียเปล่า
2. ทำทั้ง 4 slice ใน **branch เดียว** → build ครั้งเดียว → deploy ครั้งเดียว
   → หน้าต่างเดียว (ตามเป้า "จบในรอบเดียว")
3. ก่อน deploy: รัน fuzz + bench + zig build test + pytest เต็ม (มี checklist ใน
   `analysis/current-head/PATCH-STABILITY-PRE-WINDOW-20261214.md`)
4. ทุก slice ต้องมี tamper/negative test คู่กันเสมอ (วัฒนธรรมของ repo นี้)

## เพิ่มเติม: attack lab ที่เพิ่มแล้ว (อยู่นอก bundle — ใช้ได้ทันที)
ดู `scripts/kali_attacks/` — ชุดใหม่ 6 สคริปต์ map กับ MITRE ATT&CK จริง
(เขียนไว้ในรอบนี้ ใช้ฝึก detection validation ได้ทันทีโดยไม่กระทบ deploy)
