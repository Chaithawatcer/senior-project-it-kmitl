# คู่มือเขียน KB (`Project/playbooks/`)

ไฟล์นี้ไม่ถูก ingest · กฎทั้งหมดในหน้านี้ถูกบังคับโดย `Project/kb_lint.py` — ผิดกฎแล้ว `01_ingest.py` จะหยุดก่อนแตะ ChromaDB
ตรวจเองก่อน ingest: `cd Project && python kb_lint.py` · ดูช่องที่ยังไม่มีเนื้อหาหลัง ingest: `python kb_coverage.py --all` · ตามหมวดภัยคุกคาม AD: `python kb_coverage.py --by-category`

## 1. KB มี 3 ส่วน

| doc_type | โฟลเดอร์ | เขียนอะไร | ใช้กับ | stance เริ่มต้น |
|---|---|---|---|---|
| `playbook` | `playbook/` | ขั้นตอนตอบสนองเหตุตาม **scenario จริง** (เครื่องมือ, Event ID, ลำดับงาน) | reactive | `reactive` |
| `defense` | `defense/` | แนวทางป้องกัน/ตรวจจับ **ระดับ technique** ไม่ผูก scenario | proactive (และเสริม reactive — รอ D1 ใน KB_LONGTERM_PLAN.md) | `both` |
| `mitre` | `mitre/` | MITRE Mitigations ทางการ — สร้างด้วย `gen_mitre_kb.py` ห้ามแก้มือ | proactive เท่านั้น | `proactive` |

## 2. ตำแหน่งไฟล์และ technique

```
playbooks/<doc_type>/<TAxxxx_tactic>/<Txxxx_technique>/<file>.md
```

- **1 file = 1 technique** — `technique_ids` และแท็กทุก Sub ต้องเป็น technique ของโฟลเดอร์หรือ sub-technique ของมันเท่านั้น
  เหตุการณ์ที่ลามไป technique อื่น (เช่น dump แล้ว Pass-the-Hash) ให้อ้างถึงในเนื้อหา "(ดู T1550.002)" ไม่ใช่ติดแท็ก
- technique ที่อยู่หลาย tactic (เช่น T1078) วางไว้ที่ tactic หลักตาม ATT&CK
- ชื่อไฟล์: playbook `0x_*.md`, defense `T....*_defense.md`, mitre `t...._mitigations.md` — technique ที่ sub-technique ต่างกันมาก (T1003, T1110, T1556, T1558) แยกไฟล์ defense ตามกลุ่ม sub-technique ได้ ภายในโฟลเดอร์ technique เดียวกัน
- doc_type ของ chunk อ่านจาก frontmatter และต้องตรงกับโฟลเดอร์บนสุด · `tactic_id`/`tactic_name` ใน metadata อ่านจากชื่อโฟลเดอร์ (แสดงผลเท่านั้น retrieval จับคู่ด้วย technique)
- เพิ่ม technique ใหม่ฝั่ง mitre: เพิ่มใน `TECHNIQUE_DIR` ของ `gen_mitre_kb.py` (ไฟล์ออกไปที่ `mitre/` อัตโนมัติ) และเพิ่มหมวดใน `kb_taxonomy.json` (หัวข้อ 2.1)

โครงสร้างปัจจุบัน (2026-10-29):

```
playbook/TA0001_initial_access/     T1078
playbook/TA0003_persistence/        T1098
playbook/TA0006_credential_access/  T1003 T1110 T1187 T1552 T1557 T1558 T1621 T1649
playbook/TA0008_lateral_movement/   T1021 T1550
defense/TA0001_initial_access/      T1078
defense/TA0006_credential_access/   T1003 T1040 T1056 T1110 T1111 T1187 T1528 T1552 T1555 T1556 T1557 T1558 T1606 T1621 T1649
defense/TA0008_lateral_movement/    T1021 T1550
mitre/TA0001_initial_access/        T1078
mitre/TA0006_credential_access/     T1003 T1040 T1110 T1111 T1187 T1528 T1552 T1555 T1556 T1557 T1558 T1606 T1621 T1649
                                    (ครบ 36 รายการ TA0006 ของ AD attack surface — ATT&CK v19; T1056.001 ไม่มี MITRE mitigation)
mitre/TA0008_lateral_movement/      T1021 T1550
```

### 2.1 หมวดภัยคุกคาม AD ของ technique

โฟลเดอร์จัดตาม tactic แต่ KB ยังจัดกลุ่มตามภัยคุกคามของ AD อีกแกนหนึ่ง (เช่น "Kerberos Ticket Attacks", "AD CS Abuse") ข้อมูลอยู่ที่ `Project/kb_taxonomy.json` ที่เดียว และ `kb_lint.py` บังคับ:

- **technique ทุกตัวใน `technique_ids` ต้องมีหมวดใน `techniques` ของ `kb_taxonomy.json`** (ใส่ ID ตรงตัว หรือมี parent ของมันอยู่ก็ได้) ไม่มี = lint ล้ม ingest หยุด
- เพิ่ม technique ใหม่: เพิ่มบรรทัดใน `techniques` ก่อนเขียนไฟล์

  ```json
  "T1558.003": {"primary": "AD-04", "secondary": [], "d2": true}
  ```
- **`primary` = หมวดที่การแก้ตรงนั้นกำจัดต้นเหตุ** (ถ้าเสมอ เลือกหมวดที่ความเสียหายกว้างกว่า) หมวดอื่นที่เกี่ยวข้องใส่ใน `secondary` · รายชื่อหมวดอยู่ใน `categories` (`axis` บอกว่าหมวดนั้นแบ่งด้วยแกนไหน: ต้นเหตุ, ช่วงโจมตี, วิธีแก้, เจ้าของระบบ หรือผลลัพธ์)
- `d2: true` เฉพาะ technique ในเอกสารขอบเขต `docs/reference/ad-server-techniques-v19.md`: ชุดนี้ต้องตรงกับเอกสารพอดี (lint ตรวจ) เอกสารเปลี่ยนก็แก้ธงตาม
- ฟิลด์ `review` (ไม่บังคับ) = หมวดที่ยังเป็นดุลยพินิจ รอทีมรีวิว
- chunk ติด metadata `ad_category` (หมวดหลักของ technique ตัวแรกของ Sub) และ `ad_secondary` อัตโนมัติ · **ใช้รายงานเท่านั้น `/retrieve` ไม่กรองด้วยหมวด** (ผลค้นจับคู่ด้วย technique, phase, doc_type, stance)

## 3. รูปแบบไฟล์

```markdown
---
threat_name: Kerberoasting & AS-REP Roasting
technique_ids: ["T1558.003", "T1558.004"]
severity: High
source_doc: Kerberoasting_IR_Playbook_v1      ← ห้ามซ้ำกับไฟล์อื่น
doc_type: defense                              ← ไม่ใส่ = playbook
---

ส่วนหัว (ไม่ถูก ingest): playbook = Scenario / Lessons learned / Improvements · defense = หลักคิดของเทคนิค
blockquote และหมายเหตุผู้เขียนใส่ได้เฉพาะตรงนี้

## Phase: preparation
### Sub: incident_readiness [T1558.003, T1558.004]
- เนื้อหา...
### Sub: hardening_baseline [T1558] {proactive}
- เนื้อหา...
```

- **1 Sub = 1 chunk** ที่ retrieval ดึง — เขียนให้ Sub หนึ่งอ่านเข้าใจได้โดยไม่ต้องเห็น Sub อื่น
- `[...]` = technique ของ Sub นี้ (ไม่ใส่ = ใช้ `technique_ids` ของไฟล์) ต้องประกาศไว้ใน frontmatter แล้ว
- `{reactive|proactive|both}` = ใช้กับ pipeline ไหน (ไม่ใส่ = ค่าเริ่มต้นตาม doc_type)
- phase มีแค่ `preparation`, `detection_analysis`, `containment`, `eradication`, `recovery` และต้องครบ 5 phase (playbook/defense)
- ใต้ `## Phase:` มีได้แค่ `### Sub:` และเนื้อหาใน Sub — ห้ามหัวข้ออื่น, blockquote หรือข้อความนอก Sub

## 4. Sub ที่ playbook ทุกไฟล์ต้องมี

| Phase | Sub (ชื่อ) | เนื้อหา |
|---|---|---|
| preparation | `incident_readiness` | ยืนยันความพร้อม **ไม่แก้ไขระบบ**: log/telemetry ที่ต้องใช้, เครื่องมือเก็บหลักฐาน, ผู้มีสิทธิ์ดำเนินการ |
| | `team_and_communication` | ทีมที่ต้องเรียกและบทบาท |
| detection_analysis | `*_analysis` | ยืนยันเหตุ: Event ID, process ต้นเหตุ (command line/parent), ไฟล์ที่ถูกสร้าง |
| | `*_scope` | ต้นทางบัญชี, สิ่งที่ผู้โจมตีทำต่อ, ขอบเขตและ timeline ที่ส่งต่อ Containment |
| containment | `short_term` | เก็บหลักฐาน → หยุด process → isolate → disable/revoke ตามขอบเขต |
| eradication | `*reset*` | reset credential ตามขอบเขต (ที่เดียวในเล่ม) |
| | `*_removal` | ลบเครื่องมือ/ไฟล์/persistence ที่ผู้โจมตีทิ้งไว้ |
| | `*hardening*` | ปิดวิธีที่ใช้โจมตีถาวร |
| recovery | `service_restoration` | คืนระบบ, บัญชี และ**เครื่องที่ isolate ใน Containment** |
| | `validation_monitoring` | ยืนยันผลของ Eradication และเฝ้าระวังหลังเหตุ |
| | `closure` | บันทึกและเงื่อนไขปิดเคส |

## 5. กฎแยกเฟส (ตรงกับ `ACTION_PHASE_RULES` ใน api.py)

- **Preparation** ยืนยันความพร้อมเท่านั้น — ไม่แก้ระบบ ไม่วิเคราะห์ log ของเหตุนี้
- **Detection & Analysis** สืบสวนและสรุปขอบเขต — ไม่ block/isolate/disable
- **Containment** หยุดผู้โจมตีชั่วคราวตามขอบเขต — ไม่สืบสวนใหม่, ไม่ reset รหัส, ไม่ hardening ถาวร
  บัญชีที่ระบบพึ่ง (built-in Administrator, service account) ให้จำกัดการใช้แทน disable
- **Eradication** reset credential, ลบของที่ผู้โจมตีทิ้งไว้, hardening ถาวร
- **Recovery** คืนระบบและ "ยืนยันผล" — ไม่สั่งงานของเฟสก่อนซ้ำ
- ถ้ากรณีนี้ต้องทำงานเร็วกว่าเฟสปกติ (เช่น reset service account ที่ถูก roast ทันที) ให้แยกเป็น Sub ของตัวเองและติดป้าย `{early}` พร้อมเขียนเหตุผลในเนื้อหา — ดูข้อ 6

## 6. ข้อยกเว้นเฟส `{early}`

```markdown
## Phase: containment
### Sub: urgent_reset [T1558.003] {reactive} {early}
- reset ทันทีเฉพาะบัญชีที่ถูก roast ซึ่งสิทธิ์สูงและรหัสอ่อน — แครกออฟไลน์อาจสำเร็จภายในไม่กี่ชั่วโมง
```

ingest เก็บเป็น metadata `early_action` และ prompt บอก LLM ว่า chunk นี้เป็นข้อยกเว้นที่อนุมัติแล้ว — **ห้ามเขียนข้อยกเว้นเป็นประโยคปนใน Sub อื่น** เพราะ LLM จะยึดกฎของ prompt แทน
