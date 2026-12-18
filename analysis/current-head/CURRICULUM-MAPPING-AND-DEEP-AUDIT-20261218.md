# Curriculum Mapping & Deep Audit — โปรเจกต์ AEGIS เทียบหลักวิชา 53 รายวิชา — 2026-12-18

**วิธีตรวจ:** ไล่หลักฐานในโค้ด/เอกสาร/เทสต์จริงรายวิชา (grep + อ่าน entrypoints + นับ census)
ไม่ยกเว้นวิชาใด — วิชาที่โปรเจกต์ไม่มีก็ระบุ GAP ตรงๆ พร้อมทิศทางพัฒนาปิดช่อง
**เกณฑ์:** `STRONG` = มี production code/หลักฐานรันจริง · `PARTIAL` = มีแนวคิด/ห้องแล็บ/บางส่วน
· `GAP` = ไม่มีในโปรเจกต์ · รายชื่อมี Cybersecurity ซ้ำสองครั้ง (#10/#46) นับเป็นวิชาเดียว → **52 วิชาไม่ซ้ำ**

**สรุปภาพรวม:** STRONG 33 · PARTIAL 15 · GAP 4 → alignment index (STRONG=1, PARTIAL=0.5, GAP=0) = **78%**
(ตัวเลขเชิงพรรณนาเพื่อวางแผนพัฒนา ไม่ใช่เกรด — ช่อง GAP/PARTIAL คือแผนงานภาคเรียนถัดไปด้านล่าง)

## ตารางเทียบรายวิชา

| # | วิชา | ตัดสิน | หลักฐานในโปรเจกต์ (ไฟล์:สัญลักษณ์) | ช่องว่าง / พัฒนาต่อ |
|---|---|---|---|---|
| 1 | Basic Computer Programming | STRONG | หลายภาษาทั้งระบบ: Zig runtime, Go nose, Python brain/tools (514 py), Rust PEP, TS policy | — |
| 2 | Fundamental of Computer and Digital Technology | STRONG | byte-level: CanonicalEvent extern struct + explicit serialize (`src/contract/canonical_event.zig:39,721`), CRC32 slicing-by-8 (`src/forensic/crc32_slicing.zig`), UTF-16 guard ใน CI | — |
| 3 | Computer Networking Fundamentals Laboratory | STRONG | lab จริงบนเครื่อง: loopback capture, canary traffic, `scripts/` lab window, RB-018/021/022 host-only lab proofs | — |
| 4 | Mathematics and Physics for Digital Technology | PARTIAL | คณิตดิจิทัลแน่น (CRC, hash, timing แบบ monotonic_ns, VLAN/QinQ unwrap); ฟิสิกส์สัญญาณมีแค่ระดับ frame timing/DLT | เพิ่มบทวิเคราะห์ timing/jitter จาก capture จริงเป็นเอกสารประกอบ |
| 5 | Operating System Administration | STRONG | SCM service (`platform/win32_service.zig`), scheduled tasks (`AegisBootSequence`), registry env, SDDL DACL (`win32_pipe.zig:87`), ETW providers | — |
| 6 | Computer Network Systems | STRONG | L2–L7: VLAN 802.1Q/QinQ unwrap, IPv6 ext-header walk, L4 matcher (`src/pipeline/l4_matcher.zig`), pipe/TCP/UDP transports | — |
| 7 | Programming for Network Engineering | STRONG | `nose/capture.go` BPF selector (DLT_NULL loopback, `vlan or ip or ip6`), `-inject` mode, federation TCP/TLS (`rust-src/lib.rs` `aegis_fed_*`) | — |
| 8 | Organization Management and Technology | PARTIAL | IT governance จริง: role model (read/operate/privileged) ใน control protocol, phase ledger, ADRs | ไม่มีมิติบริหารองค์กร/HR — ตีความขอบเขตเป็น IT governance |
| 9 | Web Application Development Framework | STRONG | Flask web dashboard (`tools/aegisctl/web_dashboard/app.py`) + CONTRACT-13, TS policy compiler (`ts_policy/src/compiler.ts`) | — |
| 10/46 | Cybersecurity Fundamentals (ซ้ำในรายการ) | STRONG | detection-only architecture, fail-closed ทุก gate, threat model (`docs/SECURITY_THREAT_MODEL.md`), security tests 45 ไฟล์ | — |
| 11 | Linux Enterprise and Services Management | **GAP** | โปรดักต์เป็น Windows-only โดยตั้งใจ; Linux โผล่เฉพาะฝั่งแล็บโจมตี (Kali host-only, RB-018/021) | แผน: tracked Kali lab automation + เอกสาร sensor บน Linux (feasibility) |
| 12 | Network Security | STRONG | ruleset โจมตีเครือข่ายครบ: SYN stealth/XMAS scan, ICMP flood/covert beacon, DNS exfil/tunneling/AXFR, LLMNR poisoning, SMB enum (`configs/Rules.json` 30 rules) | — |
| 13 | Statistics and Probability for Data Analytics | STRONG | multivariate Mahalanobis (`brain/multivariate_anomaly.py`), per-host behavior profiles, FP/FN register (`docs/DETECTION_VALIDATION.md`), baseline-delta counters ใน soak checker | — |
| 14 | On-Premise Relational Database Management | **GAP** | ไม่มี relational DB เลย (sqlite/postgres = 0 hits); ข้อมูลทั้งหมดเป็นไฟล์ NDJSON/JSON + in-memory rings | แผน: เพิ่ม SQLite store สำหรับ IOC intel เป็น slice แยกพร้อม ADR (ไม่แตะ core forensic path) |
| 15 | Windows Enterprise and Services Management | STRONG | services + boot sequence + registry + ACL/SDDL + service recovery actions (installer `sc failure` a=restart) + trust anchor env | GPO ไม่ได้ถูก exercise |
| 16 | Modern Web Development | PARTIAL | Flask server-rendered + SSE streaming, TS toolchain ทันสมัย; แต่ไม่มี SPA framework/bundler ฝั่ง dashboard | แผน: ประเมิน TS bundling สำหรับ web dashboard (แยก slice) |
| 17 | Wireless Network Technology | PARTIAL | Npcap interface enumeration ครอบ wireless adapters (`src/capture/npcap_adapter.zig`) ใช้ดักจับได้ทั่วไป | ไม่มี 802.11 กรอบวิเคราะห์/stealth AP detection — แผน: wireless interface inventory ใน preflight |
| 18 | Cybersecurity Standards and Laws | PARTIAL | `LICENSE` ที่ root, detection-only legal posture, privacy gaps ระบุตรง (retention/redaction ยัง NOT_PROVEN ระดับโปรดักต์) | แผน: เอกสาร compliance mapping (เช่น NIST CSF เบื้องต้น) + retention/redaction slice |
| 19 | Data Center and Virtualization Technology | PARTIAL | VM lab proofs (Kali VM host-only แยกเครือข่าย) เป็นหลักฐาน virtualization ระดับแล็บ | ไม่มี datacenter/virtualization management — แผน: lab topology เป็น infra-as-code (สคริปต์ที่ track) |
| 20 | DevSecOps | STRONG | CI matrix 18 jobs, SBOM (SPDX 2.3), signed releases (Ed25519), drift gates, secret-scan job, Dependabot policy, key-material gitignore guard | — |
| 21 | Network and System Infrastructure Design | STRONG | SYSTEM/FLOW/AUTHORITY/CONTRACT maps (15 components, 22 flows, 13 contracts), lane/quota design แยกแหล่งข้อมูล | — |
| 22 | Project Management | STRONG | phase-gate ledger (`PHASE-GATES`), patch transactions ตามรูปแบบ AGENTS, evidence index 502 entries, rebaseline ทุก slice | — |
| 23 | Software Security | STRONG | fail-closed boot (security self-check + 0-rules refuse), fuzz harness, hardening sweeps (HARDEN-*), authority quarantine (Shield PEP removed + pins) | — |
| 24 | Ethical Hacking and Penetration Testing | STRONG | authorized lab เท่านั้น: Kali attack windows, L4 testnet canary, attack-coverage rules (Mimikatz/Cobalt Strike/Meterpreter/PsExec…) — โจมตีแล็บตัวเองเพื่อวัด detection | ห้ามขยายออกนอกแล็บ — คงกรอบเดิม |
| 25 | Cloud Engineering | **GAP** | ไม่มี cloud deployment/IaC/container infra; federation TLS เป็นแนวคิด remote monitoring เท่านั้น | แผน: lab deployment แบบ containerized collector หรือเอกสาร feasibility — ตัดสินขอบเขตก่อนลงมือ |
| 26 | Network and System Security Audit | STRONG | `tools/final_audit.py` (6 gates), deep-audit tooling (`Invoke-AegisDeepAudit.ps1`), audit trail ใน forensic records, self-audit ทุก slice | — |
| 27 | Security Operations and Monitoring | STRONG | SIEM forwarder (NDJSON/CEF/RFC5424 syslog ผ่าน HTTP/TCP/UDP/file — `src/forensic/siem_forwarder.zig`), mouth DEFCON presenter, alert NDJSON, dashboards | — |
| 28 | Computer System Security | STRONG | pipe DACL + impersonated-token roles, HMAC chain, signed bundles + preflight binding 4 hashes, least-privilege service (demand-start) | — |
| 29 | Incident Response and Digital Forensics | STRONG | forensic ring + hash/HMAC chain + replay verifier (`src/forensic/replay_*`), runbooks RB-001…026, evidence index เป็นห่วงโซ่หลักฐาน | retention/redaction ระดับโปรดักต์ยังเป็นช่อง (Phase 2 residual) |
| 30 | Malware Analysis | PARTIAL | behavior/rule-based วิเคราะห์ครอบครัวมัลแวร์ (ransomware rename, shellcode/NOP-sled scan ใน brain, IOC STIX 2.1/TAXII ingestion) | ไม่มี YARA engine / sandbox detonation — แผน: YARA-rule import slice |
| 31 | System and Network Management Automation | STRONG | boot-sequence automation, nose supervisor respawn, watchdog, deploy/preflight tooling, soak monitor tasks | — |
| 32 | VoIP and Streaming Technology | **GAP** | ไม่มี RTP/SIP decoding เลย (0 hits ใน src/nose); capture เห็นแพ็กเก็ต VoIP แบบ generic L4 เท่านั้น | แผน: RTP/SIP parser ใน proto parsers + ทดสอบด้วยไฟล์ pcap ตัวอย่างในแล็บ |
| 33 | Cryptography and Blockchain Technology | PARTIAL | **Crypto แข็ง:** Ed25519 signing + trust anchor, HMAC-SHA256 chain (FORENSIC-HMAC-001), brain wire HMAC (RFC 4231 pinned), federation TLS · **Blockchain ขาด:** ไม่มี ledger/Merkle (0 hits) — hash-chain อย่างเดียว | แผน: Merkle mountain range ทับ forensic chain (design ก่อน code) |
| 34 | Introduction to Computer Systems | STRONG | ring buffers + atomics (lock-free ingress counters แยก 256 buckets), arena/GPA/page allocator แยกบทบาท, zero-copy frame paths | — |
| 35 | Problem Solving and Computer Programming | STRONG | ทั้งระบบคือหลักฐาน (การแก้ root-cause แบบมีบันทึก: drain deficit, EOL digest, guard boundary race…) | — |
| 36 | Mathematics for Information Technology | STRONG | CRC32 slicing-by-8, SHA-256/HMAC, monotonic vs wall-clock แยกขาด, encoding guards (UTF-16/BOM ใน CI) | — |
| 37 | OOP | PARTIAL | Python ใช้ dataclasses 12 ไฟล์ + Zig structs/เมธอดสไตล์ data-oriented; **ไม่มี class เลยทั้งระบบ** (0 class defs) — เป็นการออกแบบโดยตั้งใจ ไม่ใช่ตัววัด OOP ตรงๆ | แผน: คู่มือ paradigm ของโปรเจกต์ (เมื่อใด dataclass/structs) มากกว่า refactor เป็น class |
| 38 | Probability and Statistics | STRONG | Mahalanobis + behavior baselines + delta counters ใน soak checker (ทุก pass เทียบ baseline) | — |
| 39 | Data Structures and Algorithms | STRONG | Aho-Corasick 100,000 patterns, ring buffer O(1), hash maps, registry trie, incident graph (`src/xdr/xdr_incident_graph.zig`), priority queues ของ SIEM spool | — |
| 40 | Digital Intelligence Quotient | PARTIAL | ตีความเป็นการรู้ข้อมูล/วิเคราะห์: dashboards, FP/FN metrics, perf baselines ที่วัดจริงรอบนี้ | ไม่มีเครื่องมือวัด DQ ตรงตัว — ระบุการตีความไว้ ไม่เคลมเกิน |
| 41 | Physical Computing | PARTIAL | kernel drivers + Npcap อ่านฮาร์ดแวร์เครือข่ายจริง, ETW kernel providers | ไม่มี embedded/IoT — แผน (ถ้าต้องการ): sensor node ขนาดเล็กทดลอง |
| 42 | Introduction to Network Systems | STRONG | layered rules (network/kernel_file/kernel_process/l2_pipe), L4 matcher, pipe vs TCP transport แยกบทบาทชัด | — |
| 43 | Discrete Mathematics | STRONG | finite-state machine ฉบับเต็ม (`src/control/state_machine.zig`), incident graph, set-based contracts, boolean fail-closed logic ทุก gate | — |
| 44 | Database System Concepts | PARTIAL | แนวคิด schema/versioning (CanonicalEvent 128-byte + serializeV2), batching/rotation ของ NDJSON store; แต่ไม่มี DBMS/transaction/query | คู่กับ #14: SQLite slice จะปิดทั้งคู่ |
| 45 | Information System Analysis and Design | STRONG | เอกสารออกแบบครบวงจร: maps 4 เล่ม + contracts 13 + supplementary, canonical event เป็นสัญญาข้อมูลกลางทุกภาษา | — |
| 47 | Software Engineering | STRONG | vertical-slice workflow, patch transactions, test hygiene 3 ชั้น (import-time, tree-state, schema codecs), CI gates | — |
| 48 | Computer Organization and Operating System | STRONG | memory model/atomic lanes, thread-per-lane (26 spawn sites), SCM service model, kernel ring ใน non-paged pool | — |
| 49 | Fundamental Web Programming | STRONG | Flask app + HTTP contract (CONTRACT-13), SSE streaming tests, CSRF origin defense (issue #65 fix ในโค้ด) | — |
| 50 | NoSQL Database Systems | PARTIAL | document-style NDJSON stores พร้อม rotation/view (alerts, core evidence, IOC json) — แนวคิด document store ครบ แต่ไม่มี engine | คู่กับ #14 |
| 51 | Functional Programming | PARTIAL | Zig comptime + pure transforms ใน TS compiler + ฟังก์ชันบริสุทธิ์ใน brain helpers; ไม่มีภาษา/โมดูล FP แท้ — สไตล์ผสมผสาน | แผน: เอกสาร paradigm guide (รวมกับ #37) |
| 52 | Law for New Generation | PARTIAL | `LICENSE` + posture detection-only (ไม่แตะระบบผู้อื่น เป็นฐานกฎหมายเชิงออกแบบ) + privacy gaps ประกาศตรง | แผน: legal/privacy note ฉบับสั้นใน docs (retention, การเก็บ payload) |
| 53 | Professional Communication and Presentation | STRONG | README แบบมืออาชีพ, runbooks RB-001…026, CHANGELOG + CITATION.cff, dashboards สำหรับนำเสนอผู้บริหาร/ผู้ปฏิบัติงาน, รายงาน audit ชุดนี้ | — |

## ธีมข้ามวิชา (สิ่งที่โค้ดพิสูจน์เองโดยไม่ต้องเคลม)

- **ความปลอดภัยแบบ fail-closed คือลายเซ็นของทั้งระบบ** — boot ปฏิเสธตัวเองเมื่อ self-check ตกหรือ rules เป็นศูนย์, gate ทุกตัวอ่านค่าไม่ได้ = ตก, PEP แปลง block/quarantine เป็น escalate เสมอ
- **คณิตศาสตร์/สถิติมีงานจริง ไม่ใช่ตกแต่ง:** CRC slicing, HMAC chain, Mahalanobis, baseline-delta ใน soak checker ทุก 20 นาที
- **ระบบไฟล์คือฐานข้อมูล** — จุดแข็ง (rotation 100MB×7 พิสูจน์สดบน host, NDJSON schema ขยายได้) และจุดที่วิชา DB ชี้ว่าต้องโต (ไม่มี query/transaction/index)
- **วิชาที่ขาดจริงมีแค่ 4:** Linux enterprise (#11), Relational DB (#14), Cloud (#25), VoIP (#32) — ทั้งหมดเป็นขอบเขตที่ตัดสินใจไว้ (Windows-first, ไฟล์แทน DB) มากกว่าข้อบกพร่องลืมทำ

## แผนพัฒนาปิดช่องว่าง (เรียงตามผลกระทบต่อโปรดักต์ ไม่ใช่ตามลำดับวิชา)

1. **Retention/redaction ระดับโปรดักต์** (ปิด #18/#52 + Phase-2 residual เดิม) — ชิ้นงาน vertical slice: forensic payload filter → redaction ใน product path → เทสต์
2. **SQLite IOC store** (#14/#44/#50) — ADR ก่อน: ย้ายเฉพาะ intel store ไม่แตะ forensic core, อ่านกลับผ่าน API เดิม
3. **VoIP parser** (#32) — RTP/SIP detection ใน proto parsers + pcap แล็บทดสอบ
4. **Merkle mountain range** ทับ hash chain (#33) — design doc ก่อน, พิสูจน์ inclusion proof ด้วยเทสต์
5. **Paradigm guide** (#37/#51) — เอกสารสั้น: dataclass data-oriented ใน Python, structs ใน Zig, pure transforms ใน TS
6. **Lab infra-as-code** (#11/#19/#25) — สคริปต์แล็บ Kali/VM ที่ track ได้จริงชุดเดียว แทนไฟล์กระจัดกระจาย
7. **Wireless inventory** (#17) — preflight รายงานชนิด interface (wired/wireless/loopback) เพิ่มมิติ #42

## ข้อจำกัดของรายงานนี้

ตัดสินจากโค้ด/เอกสาร/เทสต์ ณ build source `021bf62` (branch) และพฤติกรรม host ที่สังเกตได้ —
วิชาที่ตีความกว้าง (#8, #40) ระบุการตีความไว้ชัด ไม่เคลมเกินหลักฐาน คำว่า STRONG หมายถึง
“มีหลักฐานproductionในโปรเจกต์” ไม่ใช่ “สมบูรณ์แบบ” — ช่องว่างย่อยยังระบุไว้ในคอลัมน์ขวาทุกแถว
