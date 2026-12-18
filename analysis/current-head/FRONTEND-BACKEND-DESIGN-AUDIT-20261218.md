# Frontend/Backend Design Audit — 2026-12-18

**ขอบเขต:** web dashboard (`tools/aegisctl/web_dashboard/app.py`, 2,180 lines), native egui dashboard
(`aegis_dashboard/src/main.rs`, 1,589 lines), mouth presenter, aegisctl console,
และ backend APIs สี่พื้นผิว (control pipe JSON, web JSON, aggregator JSON, brain wire v2).
ตรวจอิสระโดยโมเดลภายนอก (round 4, free tier) ทำงานคู่ขนาน — ผลจะถูกเทียบในรายงานรอบถัดไปหากกลับมาทัน
(รอบ 1–3 ล้มด้วย billing/quota ล้วน ไม่ใช่ข้อค้นพบ)

## Backend design — สิ่งที่แข็ง (ยืนยันในโค้ด)

- **Control pipe envelope เป็นระเบียบที่สุดในระบบ:** สร้างที่จุดเดียวใน `handler_registry.zig`
  รูป `{ok, code, data}` + error taxonomy 35 codes แบบ UPPER_SNAKE ที่ตั้งชื่อตามสาเหตุจริง
  (POSTCONDITION_FAILED, PEP_UNAVAILABLE, POLICY_RELOAD_EMPTY…) — client ทุกตัวอ่านแพทเทิร์นเดียวกัน
- **Web mutations ป้องกันหลายชั้น:** CSRF-ORIGIN-001 เช็ค custom header + Origin host +
  Sec-Fetch-Site + strict JSON content-type (`app.py:61-114`) และยังพึ่งการบังคับ role ฝั่ง daemon อีกชั้น
- **SSE ออกแบบมาดี:** complete snapshot ทุก tick (ไม่มี invented event), snapshot failure ราย tick
  ไม่ฆ่าสตรีม (ส่ง error event แล้วไปต่อ), client disconnect จบ generator ทันที, มี `retry:` directive,
  snapshot มี TTL cache 5 วินาที shared กันทุกเส้น (`_SNAPSHOT_TTL_S`)
- **Brain wire v2** มี negotiation ที่เอกสารเป็น matrix ชัดเจน (legacy/v2/bad_version/malformed)
  และ fail-closed เมื่อตั้ง secret — เป็นตัวอย่างเล็กแต่สมบูรณ์ของ versioning ที่ดี

## Frontend design — สิ่งที่แข็ง

- หน้าเว็บ: `lang`/`viewport` มีครบ, typography/colors เป็น design system ผ่าน CSS variables,
  header sticky + nav active state, เค้าโครง responsive ระดับหนึ่ง
- ข้อมูลเข้า DOM ผ่าน `esc()` เป็นวินัยหลัก (35 innerHTML assignments ส่วนใหญ่ครอบด้วย esc())
- egui dashboard: คำสั่ง sensor ทำงานบน background thread + mpsc `try_recv` ไม่บล็อก UI,
  spawn แบบ `CREATE_NO_WINDOW` บน Windows (0x08000000) ไม่กะพริบหน้าต่างคอนโซล
- mouth: DEFCON หลักมาจาก daemon health แบบ strict-parse (ปฏิเสธค่าเพี้ยนด้วยเทสต์) + log fallback ที่มีป้ายบอก

## Findings

| ID | Sev | เรื่อง | สถานะ |
|---|---|---|---|
| FB-1 | LOW | `kpi()` ในเว็บคอนโซล: พารามิเตอร์ sub ถูกแทรกเข้า innerHTML โดยไม่ escape (ปัจจุบันปลอดภัยเพราะทุก caller ส่งตัวเลข/ข้อความคงที่ แต่เป็นกับดักให้อนาคต) | **แก้แล้วรอบนี้**: escape sub + คอมเมนต์สัญญา value=trusted HTML |
| FB-2 | LOW | Web API error strings ปนฟอร์แมต: snake_case codes (`console_header_required`) ปนประโยคภาษาคน (`control plane unavailable`, `empty response`) — client จับ error แบบ machine ต้องเดา | backlog: ทำให้เป็น codes ล้วน + ฟิลด์ message แยก (เหมือน control pipe) |
| FB-3 | INFO | egui เรียก `request_repaint_after(100ms)` ต่อเนื่อง = repaint 10Hz แม้จอว่าง (CPU โดยไม่จำเป็น) | backlog: repaint เฉพาะเมื่อข้อมูลใหม่มาถึง (gate ด้วย dirty flag จาก poll threads) |
| FB-4 | INFO | `app.py` โมโนลิธ 2,180 บรรทัด (routes + snapshot builders + INDEX_HTML 997 บรรทัด inline) และ `main.rs` 1,589 บรรทัดไฟล์เดียว | backlog: แยก template/view-model ออกจาก routes โดยไม่เปลี่ยนพฤติกรรม (มีเทสต์คุม) |
| FB-5 | INFO | Aggregator JSON ไม่มี envelope (`{total_alerts,...}` ดิบ) ต่างจาก pipe/web — แต่เป็น SUPPORT sidecar บน loopback ที่ออกแบบแบบนั้นตั้งแต่ต้น และ purge ถูก retire เป็น 410 ในโค้ดจริง | ยอมรับได้ตามบทบาท; เอกสารระบุความต่างไว้แล้ว |
| FB-6 | INFO | ทุก frontend อ่าน snapshot ก้อนใหญ่ซ้ำ ๆ (web 3s tick, egui poll threads หลายตัว) — มี TTL cache ฝั่ง web แล้ว แต่ egui แต่ละ thread ยิง aegisctl แยกกัน | backlog เล็ก: แชร์ snapshot ตัวเดียวผ่าน channel เดียว |

## ข้อเสนอเชิงออกแบบ (ไม่ทำรอบนี้ เพื่อไม่ขยายความเสี่ยง)

1. Web error taxonomy ให้เป็น codes + message แยกฟิลด์เหมือน control pipe (FB-2)
2. แตก `app.py` เป็น `routes.py` + `templates/` โดยคงพฤติกรรมเดิมและเทสต์เดิมเขียว (FB-4)
3. egui repaint เฉพาะเมื่อข้อมูลเปลี่ยน (FB-3) — วัด CPU ก่อน/หลังด้วย perf baseline ที่มีอยู่

## ขอบเขตที่ยังไม่ได้ตรวจลึก

Layout/visual จริงของเว็บต้องเปิดด้วยเบราว์เซอร์ (E5-21 ใน RB-026 ครอบอยู่แล้ว),
egui rendering ภายในต่อ panel, และ console.py ของ aegisctl ที่อ่านแค่ระดับโครงสร้าง —
ทั้งหมดนี้คือชั้นถัดไปของงาน frontend โดยตรง
