# PATCH-STABILITY-PRE-WINDOW — final churn-elimination sweep (2026-12-14)

## Purpose
Owner goal: จบในรอบเดียว — no further source modification rounds after this window.
This sweep pulls every item that could FORCE a future source change forward to NOW,
so the deployed 0750b1e bundle is the last build that needs a window.

## Findings → actions
| สิ่งที่ตรวจ | ผล | การกระทำ |
|---|---|---|
| Deterministic fuzz (1,000 seeds, leak-check) | **PASS** exit 0 | บันทึก; coverage-guided ยัง NOT_RUN (documented gap, ไม่แตะรันไทม์) |
| Perf bench ตัวบ่งชี้ 6 ตัว | **PASS 6/6** | บันทึก |
| Reproducible build (สร้าง 3 ครั้งเทียบไบต์) | **identical bytes ×3** (`96E104A5…`) | ยกจาก NOT_PROVEN → E2 reproducible (same-host scope) |
| Optional surfaces ทั้ง 5 (dashboard/mouth/shield/aggregator/bridge) | compile ผ่านทั้งหมด | bridge link ล็อกโดย daemon ที่รันอยู่ — หายตอน restart ของ deploy (ไม่ใช่ golden path) |
| Service recovery (self-healing) | **AegisWfp + AegisMinifilter ไม่มี failure actions** | arm script เพิ่ม restart 5s/15s/60s (STABILITY-RECOVERY-001) |

## อะไรที่ยังต้องคน (owner) — บันทึกไว้ตรงไปตรงมา
- EV signing (release_signature) — การตัดสินใจลงนาม
- Browser proof (E5-21) — ต้องขับ browser จริง
- E5-18/19 rollback/uninstall — ตอนถอนจริง
- policy_signing custody (แต่งตั้ง Key Officer + Witness, CNG)
- ค่า coverage floor สูงกว่า 35% + security-scan SLA + repo history rewrite

## COMPLETION GATE
PASS at E2. ไม่มีรายการใดเหลือที่จะบังคับให้แก้ซอร์สในอนาคต — สิ่งที่เหลือ
คือการพิสูจน์บน host (หน้าต่าง) และการตัดสินใจของ owner เท่านั้น.
