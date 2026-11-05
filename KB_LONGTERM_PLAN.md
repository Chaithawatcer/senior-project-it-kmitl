# แผนแก้ KB ระยะยาว

อัปเดต: 2026-11-02 · branch `rag-fix`

แผนนี้รวบรวมงานที่ต้องทำเพื่อให้ KB (`Project/playbooks/`) ขยายต่อได้โดยไม่ต้องตามแก้เป็นจุดๆ
ทุกข้อในแผนนี้เป็น **ทางแก้ระยะยาว** (แก้ที่ต้นเหตุ) — งานอุดช่องที่ทำไปแล้วระหว่างทดสอบอยู่ในหัวข้อ 4 พร้อมวิธีถอนออก

---

## 1. หลักการ

1. **แก้ที่ต้นเหตุ ไม่แก้ตาม output รอบเดียว** — เมื่อ playbook ที่เจนออกมาขาดอะไร ให้ถามก่อนว่าต้นเหตุคือโครงสร้าง KB, กฎ retrieval หรือ prompt แล้วแก้ให้ครอบคลุมทุกไฟล์ที่เป็นแบบเดียวกัน ไม่ใช่เฉพาะไฟล์ที่ทดสอบ
2. **กฎของ KB ต้องถูกบังคับด้วยโค้ด** ไม่ใช่ความจำของคนเขียน — ถ้าผิดกฎ ingest ต้องไม่ผ่าน
3. **ข้อมูลที่ระบบต้องใช้ตัดสินใจต้องเป็น metadata** (tag, stance, ป้าย) ไม่ใช่ประโยคที่หวังให้ LLM ตีความ
4. **ทุกข้อเสนอแก้ปัญหาต้องติดป้าย** `[ระยะยาว]` หรือ `[เฉพาะหน้า]` — ถ้าเป็นเฉพาะหน้าต้องบอกว่าทางแก้ระยะยาวคืออะไร

## 2. กฎ KB ปัจจุบัน (ตกลงแล้ว)

| กฎ | ที่มา |
|---|---|
| ตำแหน่งไฟล์ `playbooks/<doc_type>/<TAxxxx_tactic>/<Txxxx_technique>/<file>.md` | โครงสร้างเดิม |
| **1 file = 1 technique** (และ sub-technique ของตัวนั้น) ทั้ง `technique_ids` และ tag ระดับ sub | ตกลง 2026-10-29 |
| MITRE Mitigations ใช้เฉพาะฝั่งเชิงรุก (stance proactive) | ตัดสินใจ A3 |
| phase มี 5 ค่า: `preparation`, `detection_analysis`, `containment`, `eradication`, `recovery` | api.py `SECTIONS` |
| stance: `reactive` / `proactive` / `both` (ค่าเริ่มต้น playbook=reactive, defense=both, mitre=proactive) | 01_ingest.py |
| ห้ามมี editor note / blockquote ใต้ `## Phase:` (ถูก ingest เข้า chunk) | รีวิว KB |
| reset รหัสอยู่ Eradication, งานสืบสวนอยู่ D&A, Containment ไม่มี hardening ถาวร | `ACTION_PHASE_RULES` |

## 3. งานที่ต้องทำ (เรียงตามลำดับที่ควรทำ)

### W1. บังคับกฎ KB ใน `01_ingest.py` `[ระยะยาว]` — ✅ เสร็จ 2026-10-29
- `Project/kb_lint.py` ถือกฎทั้งหมด + regex/parser ที่ ingest ใช้ (ที่เดียว) · `01_ingest.py` เรียก `lint_kb()` ก่อนแตะ ChromaDB — ผิดกฎแล้วหยุด (exit 1) collection เดิมยังใช้ได้ · รันเดี่ยว: `python kb_lint.py`
- กฎที่ตรวจ: ตำแหน่งไฟล์ `<doc_type>/<TAxxxx>/<Txxxx>/`, frontmatter ครบ (`threat_name`, `technique_ids`, `severity`, `source_doc`), doc_type ตรงโฟลเดอร์บนสุด, 1 file = 1 technique (frontmatter และแท็ก Sub), แท็ก Sub ต้องอยู่ใน frontmatter, phase/stance เป็นค่าที่อนุญาต, phase ไม่ซ้ำ, playbook/defense ครบ 5 phase, ไม่มี blockquote/หัวข้ออื่น/ข้อความนอก Sub ใต้ Phase, Sub ไม่ว่างและไม่ซ้ำใน phase, source_doc ไม่ซ้ำข้ามไฟล์
- ตอนเปิดใช้เจอ editor note ใต้ Phase 3 จุด (02, 01, 03) — แปลงเป็น bullet แล้ว
- ทดสอบ: ไฟล์ที่ผิดแต่ละกฎ 17 กรณีถูกจับครบ, ไฟล์ผิดทำให้ ingest หยุดโดย collection เดิมไม่หาย, KB จริงผ่านและได้ 638 chunks เท่าเดิม
- ชุดทดสอบของกฎอยู่ใน repo: `python Project/kb_lint_test.py` (รวมกฎของ W3/W4/W10) — รันทุกครั้งที่แก้กฎ

### W2. รายงาน coverage อัตโนมัติ `[ระยะยาว]` — ✅ เสร็จ 2026-10-29
- `Project/kb_coverage.py`: นับ chunk ต่อ technique × phase × pipeline (reactive = stance reactive/both ทุก doc_type · proactive = stance proactive/both เฉพาะ defense/mitre) แยก **เจาะจง** (exact/child) กับ **ภาพรวม** (parent) และชี้ช่องที่ไม่มี chunk เจาะจง (`!`) — ช่องนี้คือที่ playbook จะขึ้นธง ⚠️ partial/missing
- `01_ingest.py` พิมพ์รายงานท้ายทุกรอบ · ดูทุกแถว: `python kb_coverage.py --all`
- กฎจับคู่ technique ย้ายจาก api.py ไป `Project/technique_family.py` ให้ `/retrieve` กับรายงานใช้ตัวเดียวกัน (`reports/flow-compare/kb_coverage.py` ตัวเก่าที่ยังจับคู่แบบ substring ถูกแก้ให้ใช้ตัวนี้ด้วย — ไม่ได้ย้ายตาม W9 เพราะ `Project/kb_coverage.py` ทำหน้าที่แทนแล้ว)

### W3. มาตรฐานโครงสร้าง playbook `[ระยะยาว]` — ✅ เสร็จ 2026-10-29
- `kb_lint.py` (`PLAYBOOK_REQUIRED_SUBS`) บังคับให้ playbook ทุกไฟล์มี Sub ตามบทบาท (จับด้วยชื่อ):

| Phase | Sub ที่ต้องมี |
|---|---|
| preparation | `incident_readiness`, `team_and_communication` |
| detection_analysis | `*_analysis` (ยืนยันเหตุ/ต้นเหตุ), `*_scope` (ต้นทางบัญชี, สิ่งที่ทำต่อ, ขอบเขต) |
| containment | `short_term` |
| eradication | `*reset*`, `*_removal`, `*hardening*` |
| recovery | `service_restoration`, `validation_monitoring`, `closure` |

- เติมของที่ขาดจริง: `persistence_removal` ใน 05 (เครื่องมือปลอม ticket + persistence ระดับโดเมน), `tool_removal` ใน 07 และ 09, `credential_reset` แยกจาก `persistence_removal` ใน 01/03, แถวคืนเครื่องต้นทางใน Recovery ของ 09
- เปลี่ยนชื่อ Sub ให้ตรงบทบาท (เนื้อหาเดิม): 01/03 `patching`→`hardening`, 04 `identify_roasted_accounts`→`roasted_accounts_scope`, 07 `identify_poisoner`→`poisoner_analysis` · `relay_assessment`→`relay_outcome_and_scope` · `disable_fallback_protocols`→`fallback_protocol_hardening` · `relay_protection`→`relay_hardening`, 08 `identify_exposed_accounts`→`gpp_exposure_analysis` · `exposed_account_usage`→`exposed_account_scope`, 09 `identify_abused_certs`→`abused_cert_analysis`, 10 `relay_protection`→`relay_hardening`
- คู่มือเขียนไฟล์ + template: `Project/playbooks/README.md` (รวมเนื้อหา README เดิมเรื่องโครงสร้างโฟลเดอร์ไว้แล้ว)

### W4. ข้อยกเว้น "ทำเร็วกว่าเฟสปกติ" เป็น metadata `[ระยะยาว]` — ✅ เสร็จ 2026-10-29 (รอผล regression ยืนยัน)
- ป้าย `{early}` ท้ายหัวข้อ Sub (หลังป้าย stance) — `kb_lint.py` อนุญาตเฉพาะ phase containment และห้ามใช้กับ mitre/`{proactive}`
- `01_ingest.py` เก็บเป็น metadata `early_action` → `/retrieve` คืนใน chunk → node Build Prompt (n8n-workflow.json) ติดป้าย `[ข้อยกเว้นเฟสที่อนุมัติ]` หน้า chunk → `phase_rules_text` และ fill_instruction ของ Containment บอก LLM ว่าป้ายนี้คือข้อยกเว้นเดียวที่ทำได้
- แปลงประโยค "ทำเร็วกว่าเฟส Eradication เพราะ…" ทั้ง 15 จุดใน 13 ไฟล์เป็น Sub `*_urgent_reset`/`*_key_rotation` ที่ติด `{early}` พร้อมบรรทัด "เหตุที่ทำใน Containment" — ไม่เหลือประโยคแบบเดิมใน KB

### W5. ชุดทดสอบ regression `[ระยะยาว]` — ✅ เสร็จ 2026-10-29
- `tools/flow-compare/regression.py run|score` — 14 case (1 alert ต่อ playbook) ผ่าน `compare_flows.py` (เพิ่ม env `CASE` เลือก alert ได้) + `assemble_playbooks.py` ไปที่ `reports/flow-compare/regression-out/<case>/`
- เกณฑ์: G0 ทุกเฟสมีตาราง · G1 Preparation ไม่แก้ระบบ · G2 D&A ไม่ทำงาน Containment · G3 Containment มี reset เฉพาะเมื่อมี chunk `{early}` ของ technique นั้น (และต้องมีถ้ามี) · G4 Recovery ไม่ reset ซ้ำ · C เนื้อหาที่ทุก playbook ต้องมี (W3) + เนื้อหาเฉพาะ scenario
- แก้ KB / prompt / retrieval แล้วรันทั้งชุด ไม่ใช่เฉพาะ technique ที่กำลังแก้
- **ผลรอบแรก (gpt-6-luna): ผ่าน 12/13** — W4 ยืนยันแล้ว: T1558.003 มีแถว reset ด่วนใน Containment และ case ที่ไม่มี chunk `{early}` ไม่มี reset ใน Containment
- ✗ **T1649 Eradication ไม่มี strong certificate mapping (KB5014754)**: top_k = 5 ต่อเฟส แต่ Eradication ของ 09 มี 4 Sub แล้ว (เพิ่ม `tool_removal` ใน W3) และ defense T1649 มีอีกหลาย Sub ที่คล้ายกว่า — Sub `hardening` ของ 09 หลุดจาก top 5 → ดู W8

### W6. เขียน playbook ให้ technique ที่ยังไม่มี `[ระยะยาว]` — ชุดแรกเสร็จ 2026-10-29 · ชุดถัดไปตามร่าง D2 (หัวข้อ 5.1) รอทีมรีวิว
- เขียนแล้ว 4 เล่มตามมาตรฐาน W3 (ผ่าน lint): `11_pass_the_hash` (T1550.002/.003), `12_compromised_account` (T1078, .002, .004), `13_remote_service_lateral_movement` (T1021.001/.002/.006), `14_mfa_fatigue` (T1621 — มี Sub `{early}` reset ด่วน)
- ยังไม่ได้ถอด Sub `{reactive}` ออกจาก defense ของ T1550/T1078/T1021 — รอ D1 (ถ้า reactive ยังใช้ defense เป็นแหล่งเสริม Sub เหล่านี้ก็ไม่ใช่การอุดช่องแล้ว)
- technique ที่ยังไม่มี playbook (มีแค่ defense): T1003.002–.006, T1040, T1056, T1110.002/.004, T1111, T1528, T1552.001/.002/.004, T1555, T1556, T1558.005, T1606 — รายการนี้กว้างกว่าขอบเขต D2 · เป้าหมายดูหัวข้อ 5.1

### W8. retrieval แบบ tier: playbook ก่อน defense ฝั่ง reactive `[ระยะยาว]` — ✅ เสร็จ 2026-10-29 · regression 13/13
- `/retrieve`: ในแต่ละกลุ่ม (เจาะจง → ภาพรวม) chunk ของ playbook มาก่อน defense/mitre · ฝั่ง proactive ไม่มี playbook ใน pool ลำดับจึงเหมือนเดิม
- รอบแรกหลังเปลี่ยน T1649 ผ่าน (strong mapping กลับมา) แต่ T1558.003 รอบหนึ่งไม่มีแถว reset ด่วนทั้งที่ chunk `{early}` มาครบ — ป้ายบน chunk อย่างเดียวไม่เสถียร
  → Build Prompt เพิ่มบล็อก "✅ ต้องมีแถวของข้อยกเว้นที่อนุมัติจาก chunk [n]" เมื่อมี chunk `{early}` (แบบเดียวกับบล็อก missing) · รัน 3 case ที่มี chunk `{early}` ซ้ำ 2 รอบ ผ่านทั้งสองรอบ
- ปรับตัวตรวจ G3/G4 ใน regression.py ที่นับแถว "โดยไม่ reset" / "บัญชีอื่นทำใน Eradication" / แถวเฝ้าระวังเป็นการสั่ง reset
- รันเต็มชุดยืนยันอีกรอบหลังเพิ่มบล็อก ✅: 13/13 (lint ผ่าน, `kb_lint_test.py` 22/22)
- regression ใช้ intel คงที่จาก `tools/flow-compare/regression-fixture/` (MISP event ทดสอบ `[TEST]`, IP/โดเมนเป็นช่วงสำหรับเอกสาร) (เดิมพึ่ง report เก่า `out-T1003-001-gpt-v6`)
- ~~`reports/` อยู่ใน `.gitignore` ทั้งโฟลเดอร์ — เครื่องมือจึงไม่อยู่ใน git~~ → แก้แล้วใน W9

ต้นเรื่องของ W8 (พบจาก W5):
- ต้นเหตุ: `/retrieve` จัดอันดับ playbook กับ defense ปนกันด้วยความคล้ายอย่างเดียว (docstring ของ `retrieve` บอกไว้ว่ายังไม่ได้ทำ tiering ตาม ARCHITECTURE.md หัวข้อ 4) — พอ playbook มี Sub ครบตามมาตรฐาน W3 Sub ของ playbook เองถูก defense แย่งที่ใน top_k
- ทางแก้: ฝั่ง reactive ให้ chunk ของ playbook ที่ตรง technique ได้ที่ก่อน แล้ว defense เติมที่เหลือ — สอดคล้องทั้งสองทางเลือกของ D1 · การเพิ่ม top_k เป็นแค่การเลื่อนปัญหาออกไป `[เฉพาะหน้า]`
- **เสร็จเมื่อ:** regression ผ่าน 13/13 โดยไม่เพิ่ม top_k

### W9. ย้ายเครื่องมือทดสอบออกจากโฟลเดอร์ที่ git ignore `[ระยะยาว]` — ✅ เสร็จ 2026-10-29
- เดิม `reports/` ถูก ignore ทั้งโฟลเดอร์ เครื่องมือทดสอบจึงอยู่แค่บนเครื่องเดียว
- ย้ายสคริปต์ทั้งหมด (`compare_flows.py`, `regression.py`, `assemble_playbooks.py`, `run_*.js`, `run_saved_prompts.py`, `score_outputs.py`, `cutoff_check.py`, `phase_dup_check.py`, `embed_experiment.py`) และ `regression-fixture/` ไปที่ `tools/flow-compare/` ซึ่ง track
- ผลรัน (`out*/`, `regression-out/`, log) ยังเขียนลง `reports/flow-compare/` และ `reports/` ยัง ignore ทั้งโฟลเดอร์ตามที่ทีมตั้งใจ (HANDOFF หัวข้อ 0.7)

### W7. อัปเดตเอกสารทีม `[ระยะยาว]`
- ✅ บางส่วน 2026-10-29: HANDOFF.md หัวข้อ 1/หัวข้อ 3/หัวข้อ 4.4/หัวข้อ 4.8/หัวข้อ 5/หัวข้อ 9 และ USAGE.md ชี้ไปที่ `playbooks/README.md`, `kb_lint.py`, `kb_coverage.py` แทนการคัดลอกตัวเลข/กฎ (เลิกเก็บตัวเลขที่โค้ดรู้อยู่แล้วในเอกสาร) · README.md เป็นหน้าแรกชี้ไปเอกสารแต่ละฉบับ
- เหลือ: ARCHITECTURE.md — รอทีมตัดสินข้อที่ของจริงเบี่ยงจากแผน (3→5 phase, NCSC/Escalation deterministic, facts ด้วย regex, MISP แทน RSS, `threat_type`, coverage tier, D1)
- ใส่กฎในหัวข้อ 2 และมาตรฐาน W3 ลง `ARCHITECTURE.md` / `HANDOFF.md`

### W10. หมวดภัยคุกคาม AD ของ technique `[ระยะยาว]`: ✅ ทำแล้ว 2026-11-06 บนบรานช์ `kb-ad-category` (ยังไม่ commit · รอทีมรีวิว `review` ใน `kb_taxonomy.json`)
- ต้นเรื่อง: `kb_coverage.py` นับเฉพาะ technique ที่ KB ติดแท็กไว้แล้ว technique ในขอบเขต D2 ที่ยังไม่มีไฟล์เลยจึงไม่ปรากฏ และดูไม่ได้ว่าภัยคุกคามกลุ่มไหนของ AD ว่างทั้งกลุ่ม
- `Project/kb_taxonomy.json` จัด technique เป็น 14 หมวด (แกนแยกจาก tactic: โฟลเดอร์ไม่เปลี่ยน) พร้อมหมวดรองและธง `d2` · `Project/kb_taxonomy.py` อ่านและจับหมวดของ chunk (หมวดหลัก = ของ technique ตัวแรก)
- `kb_lint.py` บังคับ: technique ทุกตัวใน KB ต้องมีหมวด · ตัวไฟล์ taxonomy ต้องถูกกฎ (`lint_taxonomy`) รวมชุด `d2: true` ต้องตรงกับ `docs/reference/ad-server-techniques-v19.md` พอดี
- `01_ingest.py` เก็บ metadata `ad_category` / `ad_secondary` · `/retrieve` ไม่กรองด้วยหมวดและไม่คืนฟิลด์นี้ (เวกเตอร์คำนวณจากเนื้อหาอย่างเดียว ผลค้นจึงไม่เปลี่ยน)
- `kb_coverage.py --by-category` (และท้ายรายงานของ `01_ingest.py`): ต่อหมวด จำนวน technique ใน D2 ที่เจาะจง/ภาพรวมอย่างเดียว/ไม่มีเลย และ chunk แยก doc_type
- หมวดของบางรายการเป็นดุลยพินิจ ติดฟิลด์ `review` ใน `kb_taxonomy.json` ให้ทีมรีวิว · รายการที่ไม่เฉพาะ AD (T1486, T1489, T1490, T1071.004, T1006) ยังรอคำตอบ D2 ข้อ 2

## 4. งานอุดช่องที่ทำไปแล้ว และวิธีถอน

| งาน | ทำไมเป็นการอุดช่อง | ถอนเมื่อ |
|---|---|---|
| ไฟล์ defense T1550 / T1078 / T1021 มี sub `{reactive}` (scope, containment, restoration) | เขียนเพื่อให้ reactive ไม่ได้ 0 chunk แทน playbook | playbook ของทั้ง 3 technique มีแล้ว (W6) — ถอนตาม D1 |
| ~~ประโยค "ทำเร็วกว่าเฟส Eradication เพราะ…" ใน KB 13 ไฟล์~~ | ปรับถ้อยคำให้ผ่านกฎ prompt | ✅ ถอนแล้ว — แทนด้วยป้าย `{early}` (W4) |
| ~~เนื้อหาที่เพิ่มเฉพาะไฟล์ที่ทดสอบ (`tool_removal` ใน 04, `requester_and_follow_on` ใน 09)~~ | แก้ตาม output รอบเดียว | ✅ W3 บังคับให้ครบทุกไฟล์แล้ว |
| ~~lint ใน scratchpad~~ | ไม่ถูกบังคับ | ✅ ถอนแล้ว — แทนด้วย `Project/kb_lint.py` (W1) |

ถอนไปแล้ว: tag ข้าม technique ระดับ sub (A4) — แทนด้วยกฎ 1 file = 1 technique

ข้อเสนอที่ยกเลิก: A2 (เพิ่ม readiness ใน defense) — รอ D1; แถวคืนเครื่องต้นทางใน Recovery ของ 09 — ต้นเหตุ (chunk coercion ปน) หายแล้วจากกฎ 1 file = 1 technique

## 5. เรื่องที่ทีมต้องตัดสินใจ

| # | คำถาม | ผลต่อแผน |
|---|---|---|
| D1 | ฝั่ง reactive ใช้ไฟล์ defense เป็นแหล่งเสริมต่อไปไหม หรือให้ reactive มาจาก playbook เท่านั้น — **แผนเดิมใน ARCHITECTURE.md คือ playbook เท่านั้น** (ท่อ 1 ขั้น 7 ค้นด้วยประเภทภัยคุกคาม + phase; defense + MITRE เป็นบริบทของท่อ 2 ขั้น 6 และ coverage tier full/partial/none อยู่ในท่อ 2) · การใช้ defense ใน reactive มาจาก commit 0f85f04 ที่ระบุใน header ไฟล์ defense ว่าเป็น tier "technique_composed" ตาม หัวข้อ 4 แต่ ARCHITECTURE.md ไม่มี tier นี้ | ถ้าใช้ต่อ: sub readiness ใน defense (A2) เป็นงานระยะยาว · ถ้าไม่ใช้: ถอด sub `{reactive}` ออกจาก defense ทุกไฟล์หลัง W6 |
| D2 | รายการ technique/scenario ที่ระบบต้องรองรับ — **ร่างแล้ว รอทีมรีวิว (หัวข้อ 5.1):** ยึดตาม attack surface ของ AD server 51 รายการ (31 technique) ยังไม่มีแผนเรื่อง rule ของ Wazuh | กำหนดขอบเขต W6 และเติม defense ฝั่งเชิงรุก |
| D3 | กฎ NCSC: ESC1 ที่ได้ administrator และ Kerberoasting ได้ C6 ต่ำเกินจริง — นับ PKINIT/4768 เป็น attack_success หรือตั้งขั้นต่ำเมื่อเป้าหมายเป็น privileged | ไม่เกี่ยวกับ KB แต่กระทบ output |

### 5.1 ร่าง D2 `[ระยะยาว]` — 2026-11-02 · รอทีมรีวิว

**ขอบเขต:** 51 technique/sub-technique ใน [`docs/reference/ad-server-techniques-v19.md`](docs/reference/ad-server-techniques-v19.md) (ตรงกับระดับ ★★★ ใน node `Normalize MISP Events`) การตรวจจับจริงด้วย Wazuh อยู่นอกขอบเขตรอบนี้ การทดสอบเชิงรับจึงใช้ alert จำลอง และเมื่อมีแผน Wazuh ให้เทียบรายการนี้อีกครั้ง

**สถานะ KB:** นับจาก frontmatter ยังไม่ได้ตรวจคุณภาพเนื้อหา

| สถานะ | รายการ |
|---|---:|
| มีทั้ง playbook และ defense | 17 |
| มีแค่ defense | 8 |
| มีแค่ playbook | 2 |
| ยังไม่มีทั้งคู่ (18 ตระกูล) | 24 |

**เป้าหมาย:** playbook ครอบคลุม 31 technique (รวม sub-technique ของ 51 รายการเข้ากับ technique หลัก) · ครบแล้ว 10 · มีบางส่วน 1 (T1003) · ยังไม่มี 20 · จึงต้องเขียนเพิ่มอย่างน้อย 21 technique จำนวนไฟล์จริงอาจมากกว่านี้ถ้าต้องแยกตาม scenario ส่วน defense ที่ขาดดูจากตารางสถานะ KB ด้านบน

**การแบ่งกลุ่ม:** ผลกระทบสูง = กระทบทั้งโดเมนหรือบริการหลัก (ดุลพินิจที่ทีมต้องรีวิว) · พบซ้ำ = 5 event ขึ้นไปใน MISP (ใช้ประกอบ ไม่ได้ใช้ตัดออกจากขอบเขต) ตัวเลขคือ event ไม่ซ้ำของ ID ในขอบเขต ไม่ใช่ลำดับงาน

| กลุ่ม | รวม | มี playbook แล้ว | ต้องเขียนเพิ่ม |
|---|---:|---|---|
| A. ผลกระทบสูง + พบซ้ำ | 4 | - | T1003 `.003` `.006` (7), T1068 (8), T1486 (17), T1490 (12) |
| B. ผลกระทบสูง + พบน้อย | 10 | T1078 `.002` (1), T1098 `.007` (10*), T1550 `.002` `.003` (0), T1558 (1), T1649 (1) | T1134 `.005` (0), T1207 (0), T1484 (2), T1556 (1), T1606 `.002` (0) |
| C. ผลกระทบรองลงมา + พบซ้ำ | 7 | T1021 `.002` (8), T1110 `.003` (6) | T1069 (5), T1071 `.004` (7), T1087 (37*), T1222 (12), T1489 (11) |
| D. ผลกระทบรองลงมา + พบน้อย | 10 | T1187 (1), T1552 `.006` (1), T1557 (4) | T1006 (0), T1036 `.010` (1), T1136 `.002` (1), T1482 (2), T1531 (0), T1615 (0), T1685 `.001` `.005` (3) |

`*` ตัวเลขดิบจาก tag · ตรวจชื่อ event, tag และ comment แล้วน่าจะเกี่ยวกับ AD ราว T1098 1–3 event (จึงอยู่กลุ่มพบน้อย) และ T1087 2–7 event · technique อื่นยังไม่ได้ตรวจรายตัว

**หลักฐานจาก MISP ของ สกมช.:** event ที่ published ตั้งแต่ 2025-11-07 ถึง 2026-10-28 รวม 11,651 ตัว มี ATT&CK tag 36% (4,239) พบ 24 จาก 31 technique ส่วน 7 technique ที่ไม่พบใน ID ที่อยู่ในขอบเขต (T1006, T1134, T1207, T1531, T1550, T1606, T1615) ยังคงอยู่ในขอบเขต MISP เป็นหลักฐานประกอบว่ามีการรายงาน ไม่ได้ยืนยันว่าเกิดบ่อยหรือเกิดบน AD จริง รันซ้ำด้วย `tools/misp-stats/technique_frequency.py` ส่วนผลรันอยู่ใน `reports/misp-stats/` ที่ไม่ขึ้น git

**ที่ต้องตกลงเพื่อปิด D2:**
1. รีวิวการจัดกลุ่มตามผลกระทบ
2. จะคงรายการที่ไม่ได้เฉพาะ AD จริงไว้ไหม เช่น T1486, T1489, T1490, T1071.004 และ T1006 (ถ้าตัดออก เป้าเหลือ 26 technique และต้องเขียนเพิ่ม 16)
3. เช็กไฟล์ตัวอย่าง 11 ไฟล์ใน `D:\senior project\AD-Attack-Coverage-Expansion\ATTACK-DETAILS.md` (นอก repo) ว่าใช้กับรายการนี้ได้ไหม
