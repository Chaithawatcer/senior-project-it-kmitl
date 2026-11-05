# วิธีใช้งาน Omnissiah (สถานะปัจจุบัน) (docker start omnissiah-n8n)

> ขอบเขตที่ทำได้ตอนนี้ (สถานะละเอียดและเหตุผลอยู่ใน HANDOFF.md หัวข้อ 2 — เอกสารนี้บอกแค่วิธีรัน):
> **Pipeline 1 เชิงรับ** ครบเส้น (mock Wazuh alert → `/alerts/ingest` → CTI Enrichment (VirusTotal/AbuseIPDB) →
> NCSC/Escalation (deterministic) → RAG playbook 5 phase → Export Markdown) + webhook รับ alert จริงแยก (หัวข้อ 3.5)
> **Pipeline 2 เชิงรุก** ครบเส้น (MISP ของ สกมช. ตามรอบ + Mock CTI Feed → `/intel/ingest` → แยกรายเทคนิค → RAG playbook → ข้อความแจ้งเตือน)
> ยังไม่มี: ส่ง Teams/LINE จริง, Human Review Gate

---

## 1. โครงสร้างไฟล์

ทุกคำสั่งในเอกสารนี้รันจาก **root ของ repo** (โฟลเดอร์ที่มี `requirements.txt`) — path ทั้งหมดเป็น relative จึงใช้ได้เหมือนกันทุกเครื่อง

```
<repo root>/
├─ requirements.txt          Python dependencies
├─ ARCHITECTURE.md           สถาปัตยกรรมเป้าหมาย 6 layers
├─ n8n-workflow.json         workflow เชิงรับเต็มเส้น (mock alert → ingest → CTI → NCSC → RAG playbook) — LLM: OpenAI
├─ n8n-workflow-reactive-ingest.json  workflow แยก — Webhook จริง → /alerts/ingest
├─ n8n-workflow-proactive.json  workflow เชิงรุกเต็มเส้น (MISP + mock feed → dedup → RAG → notify)
└─ Project/
   ├─ central_schema.py      Central Schema ทั้ง 2 ท่อ: CaseRecord (เชิงรับ) + IntelRecord (เชิงรุก)
   ├─ 01_ingest.py           ตรวจกฎ KB (kb_lint.py) → chunk → embed → ChromaDB → พิมพ์ coverage (kb_coverage.py)
   ├─ kb_lint.py             กฎโครงสร้าง KB — ผิดกฎแล้ว ingest หยุด · ทดสอบกฎ: kb_lint_test.py
   ├─ kb_coverage.py         นับ chunk ต่อ technique × phase × pipeline (ดูช่องที่ KB ยังไม่มีเนื้อหา)
   ├─ technique_family.py    กฎจับคู่ technique แบบตระกูล ที่ /retrieve และ kb_coverage.py ใช้ร่วมกัน
   ├─ kb_taxonomy.json       หมวดภัยคุกคาม AD ของ technique ทุกตัวใน KB (+ ธง d2 ของขอบเขต D2), kb_lint.py บังคับ · kb_taxonomy.py อ่าน/จับหมวด
   ├─ gen_mitre_kb.py        ดึง MITRE Mitigations ทางการเข้า KB (ต้องดาวน์โหลด STIX data ก่อน)
   ├─ api.py                 FastAPI ให้ n8n เรียก (รายการ endpoint: หัวข้อ 6 หรือ http://localhost:8000/docs)
   ├─ playbooks/             Knowledge Base 3 ส่วน: playbook/ defense/ mitre/ — วิธีเขียนและกฎ: playbooks/README.md
   ├─ mitre_data/            STIX data ดิบ (~50MB, ไม่ commit — .gitignore ไว้แล้ว)
   └─ chroma_db/             vector store (ถูกสร้างโดย 01_ingest.py)
```

---

## 2. ติดตั้งครั้งแรก

```bash
git clone https://github.com/Chaithawatcer/senior-project-it-kmitl.git
cd senior-project-it-kmitl
python -m venv .venv
```

activate venv (เลือกตามระบบ):

| ระบบ | คำสั่ง |
|---|---|
| Windows PowerShell | `.\.venv\Scripts\Activate.ps1` |
| Windows CMD | `.venv\Scripts\activate.bat` |
| macOS / Linux | `source .venv/bin/activate` |

แล้วติดตั้ง:

```bash
pip install -r requirements.txt
```

ถ้า PowerShell บล็อก script: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` แล้ว activate ใหม่

macOS/Linux บางเครื่องต้องใช้ `python3` แทน `python`

> ครั้งแรกที่รัน `01_ingest.py` (หรือ start `api.py`) จะดาวน์โหลด embedding model `intfloat/multilingual-e5-small` (~470 MB) จาก Hugging Face อัตโนมัติ ต้องต่อเน็ต — ต้องติดตั้ง `sentence-transformers` ตาม `requirements.txt` ก่อน (ดึง PyTorch มาด้วย; มี GPU ให้ติดตั้ง torch แบบ CUDA เอง) · เปลี่ยนโมเดลเมื่อไหร่ต้องรัน `01_ingest.py` ใหม่ (HANDOFF.md หัวข้อ 4.1)
>
> `.venv/` และ `chroma_db/` เป็นของใครของมัน ไม่ต้อง commit — แต่ละคนสร้างเองบนเครื่องตัวเอง

---

## 3. ลำดับการรัน

### ขั้นที่ 0 (ทำครั้งเดียว, ทางเลือก) — สร้าง MITRE Mitigations เข้า KB

```bash
cd Project
mkdir -p mitre_data
curl -L -o mitre_data/enterprise-attack.json \
  https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json
python gen_mitre_kb.py
```

สร้างไฟล์ `.md` ใน `playbooks/mitre/` จาก MITRE ATT&CK official Mitigations (offline หลังดาวน์โหลด STIX แล้ว) — ข้ามขั้นนี้ได้ถ้าไม่อยากรอโหลดไฟล์ 50MB แต่ KB จะไม่ครบ 3 ส่วนตาม proposal หัวข้อ 3.2

### ขั้นที่ 1 — Ingest Knowledge Base

```bash
cd Project
python 01_ingest.py
```

ผลลัพธ์: `✅ KB ผ่านกฎโครงสร้าง`, ตารางสรุปจำนวน chunks แยกตาม phase (5 phase: preparation/detection_analysis/containment/eradication/recovery), โฟลเดอร์ `chroma_db/` และรายงาน coverage (technique/phase ที่ยังไม่มี chunk เจาะจง)

ถ้า KB ผิดกฎ สคริปต์จะพิมพ์รายการไฟล์/บรรทัดที่ผิดแล้วหยุด **โดยไม่แตะ `chroma_db/` เดิม** — แก้ตามข้อความแล้วรันใหม่ (ตรวจอย่างเดียวไม่ ingest: `python kb_lint.py`)

**ต้องรันขั้นนี้ก่อนเสมอ** — `api.py` ใช้ `get_collection()` ถ้ายังไม่มี collection ชื่อ `omnissiah_procedures` จะ crash ตอน startup ทันที

รันซ้ำเมื่อไหร่: ทุกครั้งที่แก้ไฟล์ใน `playbooks/` (สคริปต์ลบ collection เก่าทิ้งแล้วสร้างใหม่ทั้งหมด รวม subfolder `defense/` และ `mitre/`)

### ขั้นที่ 2 — เปิด API server

ตั้ง API key ก่อน (ทีมต้องนัดใช้ค่าเดียวกัน):

| ระบบ | คำสั่ง |
|---|---|
| PowerShell | `$env:OMNISSIAH_API_KEY = "รหัสลับของทีม"` |
| CMD | `set OMNISSIAH_API_KEY=รหัสลับของทีม` |
| macOS / Linux | `export OMNISSIAH_API_KEY="รหัสลับของทีม"` |

แล้วรัน (อยู่ในโฟลเดอร์ `Project/`):

```bash
python -m uvicorn api:app --host 0.0.0.0 --port 8000
```

เช็คว่าขึ้นแล้ว: เปิด http://localhost:8000/docs (Swagger UI ของ FastAPI)

ถ้าไม่ตั้ง `OMNISSIAH_API_KEY` ค่า default คือ `REPLACE_WITH_SHARED_SECRET` — ใช้ทดสอบได้แต่อย่าปล่อยไว้ตอนส่งจริง

### ขั้นที่ 3 — Import workflow เข้า n8n

1. เปิด n8n → เมนู ⋯ มุมขวาบน → **Import from File** → เลือก `n8n-workflow.json`
2. แก้ค่าใน node ที่เรียก backend ให้ตรงกับที่ตั้งไว้ขั้นที่ 2 (header `X-API-Key`):
   `Ingest Alert`, `CTI Enrichment`, `Assess Severity`, `Get Sections`, `Retrieve Chunks`, `Assemble Playbook`, `Save Draft`
3. node `OpenAI Generate` → แก้ header `Authorization` จาก `Bearer OPENAI-API` เป็น `Bearer <API key จริงจาก OpenAI>`
   (⚠️ คนละ header name กับ node อื่น — ห้าม copy header ของ node นี้ไปวาง node อื่น)
4. กด **Execute Workflow** (Manual Trigger)

### ขั้นที่ 3.5 — Reactive Ingest Workflow (webhook จริง)

`n8n-workflow-reactive-ingest.json` เป็น workflow **แยกต่างหาก** — สาธิตการรับ alert ผ่าน Webhook node
จริง (แทน Mock Wazuh Alert) เข้า `/alerts/ingest` เดียวกันกับ workflow หลัก ใช้ตอนจะต่อ SIEM จริง

1. Import `n8n-workflow-reactive-ingest.json` เข้า n8n เหมือนขั้นที่ 3
2. แก้ header `X-API-Key` ใน node `Ingest Alert` ให้ตรงกับที่ตั้งไว้
3. **Activate** workflow (toggle มุมขวาบนของหน้า editor — ต่างจาก `n8n-workflow.json` ที่ใช้ Manual Trigger กดรันเอง เพราะอันนี้ใช้ Webhook node ต้อง activate ก่อน webhook ถึงจะรับ request ได้จริง)
4. ยิง POST ไปที่ URL ที่ node `Webhook` แสดง (ปกติ `http://localhost:5678/webhook/alerts/ingest`) ด้วย mock Wazuh alert (ดูตัวอย่าง JSON ใน `Project/central_schema.py`'s `AlertIngestRequest` หรือใน HANDOFF.md)
5. ยิงซ้ำด้วย payload เดิมอีกครั้ง — ต้องได้ `"status": "dedup_hit"` คืน `case_id` เดิม เป็นการยืนยันว่า dedup ทำงาน

### ขั้นที่ 3.6 — Proactive Workflow (Pipeline 2 เชิงรุก)

`n8n-workflow-proactive.json` คือ Pipeline 2 ทั้งเส้น: ข่าวกรองภัยคุกคาม → playbook ป้องกันล่วงหน้า (1 ใบต่อ technique) +
ข้อความแจ้งผู้บริหาร + ข้อความแจ้งฝ่ายไอที — มีทางเข้า 2 ทาง (ลำดับ node: หัวข้อ 5.2)
- **ของจริง:** `Schedule Trigger` → `Fetch MISP Events` (MISP ของ สกมช.) — ค่าที่ต้องตั้ง: HANDOFF.md หัวข้อ 0.4(จ)
- **demo/fallback:** `Manual Trigger` → `Mock CTI Feed` — ข่าว 2 ชิ้นที่เป็น**เรื่องเดียวกันคนละสำนัก** (The Hacker News + CISA อ้าง CVE เดียวกัน)
  สาธิต dedup ข้ามแหล่งข่าว: ชิ้นแรก `created` ชิ้นที่สอง `dedup_hit` แล้วถูก Filter ตัดทิ้ง

1. Import `n8n-workflow-proactive.json` เข้า n8n
2. แก้ header `X-API-Key` ในทุก node ที่เรียก backend (HTTP Request ที่ชี้ `host.docker.internal:8000` — เช่น `Ingest Intel`,
   `Get Sections`, `Retrieve Chunks`, `Assemble Playbook`, `Save Draft`, `Notify Messages`, `Enrich Hashes (VT)`, `Mark Processed`, `Reset Intel Store (DEV)`)
3. node `OpenAI Generate` → ใส่ OpenAI key จริง (header `Authorization` เหมือน workflow หลัก)
4. กด **Execute Workflow** — ผลลัพธ์สุดท้ายอยู่ที่ node `Prepare Notifications`:
   `playbook_id` + `executive_message` (ผู้บริหาร — ไม่มีศัพท์เทคนิค/IoC) + `it_message` (ฝ่ายไอที — technique + IoC แบบ defang + ขั้นตอนถัดไป)

ยังไม่ได้ทำ: ต่อ `Prepare Notifications` เข้า Teams/LINE node — logic ที่เหลือไม่ต้องแก้

---

## 4. เรื่อง network ระหว่าง n8n กับ API

workflow ตั้ง URL เป็น `http://host.docker.internal:8000` ซึ่งแปลว่า **n8n รันใน Docker ส่วน API รันบน Windows โดยตรง**

| n8n รันแบบไหน | ต้องแก้ URL เป็น |
|---|---|
| Docker (ค่าปัจจุบัน) | `http://host.docker.internal:8000` — ใช้ได้เลย |
| ติดตั้งด้วย npm บนเครื่องเดียวกัน | `http://localhost:8000` |
| n8n Cloud | ต้องเปิด tunnel (เช่น ngrok) แล้วใช้ URL สาธารณะ |

ถ้า n8n อยู่ใน Docker ต้องรัน uvicorn ด้วย `--host 0.0.0.0` (ไม่ใช่ `127.0.0.1`) ไม่งั้น container เข้าไม่ถึง

---

## 5. Flow การทำงาน

ลำดับ node ด้านล่างสรุปจาก `connections` ของไฟล์ workflow — ถ้าแก้ workflow แล้วไม่ตรง ให้ถือไฟล์ JSON เป็นหลัก
(ค่าพารามิเตอร์ เช่นชื่อโมเดล/maxOutputTokens/top_k ดูใน node นั้นโดยตรง ไม่คัดลอกมาไว้ที่นี่)

### 5.1 เชิงรับ — `n8n-workflow.json`

```
Manual Trigger
  → Mock Wazuh Alert        สร้าง alert ปลอม: Windows AD Event 4625+4740, admin_somchai, T1110.001
  → Ingest Alert            POST /alerts/ingest     normalize → CaseRecord + dedup + t0/t1 + observables
  → CTI Enrichment          POST /cti/enrich        เช็ค IP กับ VirusTotal + AbuseIPDB → cti_verdict
  → Assess Severity         POST /assess/severity   ได้ NCSC category + Escalation Matrix (ใช้ cti_verdict จริง)
  → Get Sections            GET /template/sections   ได้ 5 phase (preparation/detection_analysis/containment/eradication/recovery)
  → Split Out Sections      แตกเป็น 5 item
  ┌─ Loop Over Phases (ทีละ phase) ────────────────┐
  │ → Retrieve Chunks       POST /retrieve         phase + technique + stances ["reactive","both"]
  │ → Rate Guard            หน่วงเวลากัน LLM rate limit
  │ → Build Prompt          fill_instruction + กฎกลาง + alert context + RAG chunks + ขั้นตอนของเฟสก่อนหน้า
  │ → OpenAI Generate
  │ → Extract Section       ดึงข้อความออกจาก response
  └────────────────────────────────────────────────┘
  → Aggregate Sections      รวม 5 phase + แนบผล CTI + Assess Severity
  → Assemble Playbook       POST /playbooks/assemble   ได้ markdown (มี CTI + NCSC/Escalation table)
  → Save Draft              POST /playbooks            เก็บสถานะ draft + ncsc_category + escalation_tier
  → Export Markdown         ไฟล์ .md ของ playbook
```

### 5.2 เชิงรุก — `n8n-workflow-proactive.json`

```
Schedule Trigger → Fetch MISP Events → Normalize MISP Events ─┐   (ของจริง: MISP ของ สกมช.)
Manual Trigger → Reset Intel Store (DEV) → Mock CTI Feed ─────┤   (demo/fallback)
  → Ingest Intel            POST /intel/ingest      normalize → IntelRecord + dedup ข้ามแหล่งข่าว
                                                     + สกัด facts (verbatim) / IoCs / techniques
  → Filter New Intel        เอาเฉพาะ status=created (ข่าวซ้ำโดน dedup_hit ตัดทิ้งตรงนี้)
  → Enrich Hashes (VT) → Apply Enrichment   เช็ค hash ใน IoC กับ VirusTotal
  → Split by Technique      1 ข่าว → 1 item ต่อ technique (1 technique = 1 playbook)
  ┌─ Loop Over Items (ทีละ technique) ───────────────────────────────────┐
  │ → Get Sections          GET /template/sections?pipeline=proactive  5 sections (Part 1-5)
  │ → Split Out Sections → Retrieve Chunks   doc_types ["defense","mitre"] + stances ["proactive","both"]
  │ → Rate Guard → Build Prompt (facts+IoCs+chunks) → OpenAI Generate → Extract Section
  │ → Aggregate Sections → Assemble Playbook → Save Draft
  │ → Notify Messages       POST /notify/messages   ข้อความผู้บริหาร + ข้อความฝ่ายไอที
  │ → Prepare Notifications → Render Markdown → Markdown to File → Mark Processed
  └──────────────────────────────────────────────────────────────────────┘
```

ผลลัพธ์: ไฟล์ markdown ต่อ technique + ข้อความแจ้งเตือนใน output ของ node `Prepare Notifications`

---

## 6. API endpoints

ทุกตัวต้องส่ง header `X-API-Key` ยกเว้นจะโดน 401

| Method | Path | หน้าที่ |
|---|---|---|
| POST | `/alerts/ingest` | เชิงรับ [1-3] — รับ SIEM alert → normalize เป็น CaseRecord + dedup + t0/t1 + สกัด observables |
| GET | `/alerts/{case_id}` | ดึง case ที่ ingest ไว้ด้วย case_id |
| POST | `/intel/ingest` | ⭐ ใหม่ — เชิงรุก [1-3]: รับข่าวจาก feed → IntelRecord + dedup ข้ามแหล่งข่าว + สกัด facts (verbatim)/IoCs/techniques |
| GET | `/intel/{intel_id}` | ⭐ ใหม่ — ดึง intel record ที่ ingest ไว้ |
| POST | `/cti/enrich` | เช็ค IP กับ VirusTotal + AbuseIPDB → `cti_verdict` (ต้องตั้ง env key ทั้งสอง ไม่งั้นได้ `unknown`) |
| GET | `/template/sections` | คืนโครง 5 sections (NIST SP 800-61) — default เชิงรับ (Phase 1-5), `?pipeline=proactive` ได้ชุดเชิงป้องกัน (Part 1-5) |
| POST | `/assess/severity` | NCSC Categorisation (C2–C6) + Escalation Matrix แบบ deterministic |
| POST | `/retrieve` | hybrid retrieval — กรอง `phase` (+ `doc_types` ถ้าระบุ) ที่ Chroma แล้วกรอง `technique_ids` ที่ Python |
| POST | `/playbooks/assemble` | ประกอบ markdown + ธง DRAFT / Coverage Warning / CTI / NCSC-Escalation + Escalation Matrix รายขั้นตอน (ใครรับผิดชอบ/อนุมัติ/escalate แต่ละขั้น) — ฝั่งรุกส่ง `playbook_type: "proactive"` + `intel_source` + `iocs` ได้ IoC table (defanged) |
| GET | `/playbooks/lookup` | เช็ค dedup ด้วย `technique_ids` + `threat_name` |
| POST | `/playbooks` | บันทึก playbook (รวม `ncsc_category`, `escalation_tier`, `case_id`/`intel_id`) |
| POST | `/notify/messages` | ⭐ ใหม่ — สร้างข้อความแจ้ง 2 ฉบับ: ผู้บริหาร (ไม่มีศัพท์เทคนิค) + ฝ่ายไอที (technique/IoC defanged/ขั้นตอน) — deterministic template ไม่ใช่ LLM |

> `/alerts/ingest` กับ `/playbooks/lookup` เป็น dedup คนละชั้นกัน — `/alerts/ingest` กัน SIEM alert ซ้ำ
> ตั้งแต่ต้นทาง (ก่อนรู้ด้วยซ้ำว่าจะสร้าง playbook ไหม) ส่วน `/playbooks/lookup` กัน generate playbook
> ซ้ำสำหรับ technique ชุดเดียวกัน — คนละ dedup_key คนละ store กัน (`_CASES` vs `_STORE`)

วิธีทดสอบที่ง่ายที่สุดและใช้ได้ทุกระบบ: เปิด http://localhost:8000/docs แล้วกด **Authorize** / ใส่ header `X-API-Key` ผ่าน Swagger UI

หรือทดสอบผ่าน command line:

```bash
# macOS / Linux
curl -H "X-API-Key: $OMNISSIAH_API_KEY" http://localhost:8000/template/sections

curl -X POST http://localhost:8000/retrieve \
  -H "X-API-Key: $OMNISSIAH_API_KEY" -H "Content-Type: application/json" \
  -d '{"phase":"containment","technique_ids":["T1110.001"],"query":"block source ip","top_k":3}'

curl -X POST http://localhost:8000/assess/severity \
  -H "X-API-Key: $OMNISSIAH_API_KEY" -H "Content-Type: application/json" \
  -d '{"account_privilege":"domain_admin","attack_success":false,"distinct_accounts":1,"cti_verdict":"unknown"}'

curl -X POST http://localhost:8000/alerts/ingest \
  -H "X-API-Key: $OMNISSIAH_API_KEY" -H "Content-Type: application/json" \
  -d '{
    "rule": {"level": 10, "description": "Multiple Windows Logon Failures", "id": "60122",
      "mitre": {"id": ["T1110.001"], "technique": ["Brute Force: Password Guessing"]}},
    "agent": {"name": "DC01"},
    "data": {"win": {"system": {"eventID": "4625"},
      "eventdata": {"targetUserName": "admin_somchai", "ipAddress": "185.15.58.22", "logonType": "3", "subStatus": "0xC000006A"}}},
    "full_log": "test alert"
  }'
# ยิงซ้ำด้วย body เดิม -> ต้องได้ "status": "dedup_hit" คืน case_id เดิม

# เชิงรุก: ingest ข่าวจาก CTI feed (mock) — ระบบสกัด IoCs/CVE/techniques + facts ให้เอง
curl -X POST http://localhost:8000/intel/ingest \
  -H "X-API-Key: $OMNISSIAH_API_KEY" -H "Content-Type: application/json" \
  -d '{
    "source": "The Hacker News",
    "title": "New Brute-Force Campaign Targets Active Directory",
    "link": "https://example.com/news",
    "content": "Attackers perform password spraying (T1110.003) from 45.155.205[.]233. Patch CVE-2025-21298 urgently."
  }'
# ยิงข่าว "เรื่องเดียวกันจากสำนักอื่น" (อ้าง CVE ชุดเดียวกัน) -> ต้องได้ "status": "dedup_hit"
```

```powershell
# Windows PowerShell
curl.exe -H "X-API-Key: $env:OMNISSIAH_API_KEY" http://localhost:8000/template/sections

curl.exe -X POST http://localhost:8000/retrieve `
  -H "X-API-Key: $env:OMNISSIAH_API_KEY" -H "Content-Type: application/json" `
  -d '{\"phase\":\"containment\",\"technique_ids\":[\"T1110.001\"],\"query\":\"block source ip\",\"top_k\":3}'
```

---

## 7. เพิ่ม playbook ใหม่เข้า Knowledge Base

**คู่มือ + template + กฎทั้งหมดอยู่ที่ [`Project/playbooks/README.md`](Project/playbooks/README.md) ที่เดียว** — กฎถูกบังคับโดย `Project/kb_lint.py` (ingest หยุดถ้าผิด) ไม่ต้องจำ

สรุปสั้น:

- วางไฟล์ที่ `Project/playbooks/<playbook|defense|mitre>/<TAxxxx_tactic>/<Txxxx_technique>/<file>.md`
- **1 file = 1 technique** (และ sub-technique ของมัน) — ทั้ง `technique_ids` และแท็ก `[...]` ท้าย `### Sub:`
- technique ใหม่ต้องมีหมวดภัยคุกคาม AD ใน `Project/kb_taxonomy.json` ก่อน ไม่งั้น lint ล้ม (วิธีเลือกหมวด: README หัวข้อ 2.1) · ดูหมวดที่ยังว่าง: `python kb_coverage.py --by-category`
- ต้องมีครบ 5 phase และ playbook ต้องมี Sub ตามบทบาทที่กำหนด (ดูตารางใน README)
- 1 `### Sub:` = 1 chunk
- ตรวจก่อน: `cd Project && python kb_lint.py` → แล้ว `PYTHONIOENCODING=utf-8 python 01_ingest.py`
- แก้ KB แล้วรันชุด regression ทั้งชุด (KB_LONGTERM_PLAN.md W5)

---

## 8. ปัญหาที่เจอบ่อย

| อาการ | สาเหตุ / วิธีแก้ |
|---|---|
| `uvicorn is not recognized` | ยังไม่ activate venv — ใช้ `python -m uvicorn` แทน |
| API crash ตอน startup | ยังไม่ได้รัน `01_ingest.py` หรือ path `chroma_db/` ไม่ตรง |
| 401 invalid api key | `OMNISSIAH_API_KEY` ในเครื่องไม่ตรงกับ header ใน n8n |
| n8n ต่อ API ไม่ได้ | uvicorn ผูกกับ `127.0.0.1` แทน `0.0.0.0` หรือ URL ไม่ตรงกับวิธีรัน n8n (ดูข้อ 4) |
| `chunks: []` + `missing_techniques` เต็ม | technique ใน alert ไม่มีใน KB — พฤติกรรมนี้ตั้งใจ ไม่มี silent fallback ระบบจะแปะธง ⚠️ แทนการเดา |
| retrieval คืนผลมั่วโดยไม่ error | เปลี่ยน embedding model หลัง ingest — ต้องใช้ตัวเดียวกันทั้ง `01_ingest.py` และ `api.py` แล้ว ingest ใหม่ |
| OpenAI ตอบ 429 | เพิ่มเวลาหน่วงใน node `Rate Guard` |

---

## 9. ข้อจำกัดที่ต้องรู้

- `_STORE` ใน `api.py` เป็น dict ในหน่วยความจำ — **restart แล้วข้อมูลหายหมด** ยังไม่ได้ต่อฐานข้อมูลจริง
- `fallback_used` hardcode เป็น `False` ตลอด
- Coverage tier (full / partial / none) ตาม ARCHITECTURE.md หัวข้อ 4 ยังไม่ได้ implement เต็มรูปแบบ — ตอนนี้มี `missing_techniques` / `partial_techniques` จาก `/retrieve`
- workflow สร้าง playbook (`n8n-workflow.json`) รับ alert จาก `Mock Wazuh Alert` — สลับเป็น Webhook จริงแบบ `n8n-workflow-reactive-ingest.json` ได้โดยไม่ต้องแก้ node อื่น (ทั้งสองเรียก `/alerts/ingest` ตัวเดียวกัน)
- `_CASES` ใน `api.py` (store ของ `/alerts/ingest`) เป็น dict ในหน่วยความจำเหมือน `_STORE` — restart แล้วหายหมด และยังไม่มี unique index กัน race condition ตอนสอง request เข้าพร้อมกัน
- `cti_verdict` ได้ค่า `"unknown"` เมื่อไม่ได้ตั้ง `VIRUSTOTAL_API_KEY` / `ABUSEIPDB_API_KEY` หรือเป็น private IP (rubric NCSC ตีความ unknown แบบระมัดระวัง — HANDOFF.md หัวข้อ 4.6)
- `account_privilege` มาจาก lookup table hardcode (`ACCOUNT_PRIVILEGE_LOOKUP` ใน `central_schema.py`) — ยังไม่ได้ถาม AD group membership จริง
