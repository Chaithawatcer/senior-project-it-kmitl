# senior-project-it-kmitl

## Omnissiah — AI-Driven SOC Copilot

สร้าง Incident Response playbook (เชิงรับ จาก SIEM alert) และ playbook ป้องกันล่วงหน้า (เชิงรุก จากข่าวกรองภัยคุกคาม)
ด้วย RAG บนฐานความรู้การโจมตี Active Directory — orchestrate ด้วย n8n, logic อยู่ที่ FastAPI (`Project/api.py`)

| อ่านอะไร | เพื่อ |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | สถาปัตยกรรมเป้าหมาย (แผนตอนเริ่มโปรเจกต์ — ข้อที่ของจริงเบี่ยงไปบันทึกไว้ใน HANDOFF.md) |
| [docs/architecture-diagram.html](docs/architecture-diagram.html) | แผนภาพสถาปัตยกรรม (เปิดในเบราว์เซอร์ — คลิกดูรายละเอียดแต่ละ component ได้) |
| [HANDOFF.md](HANDOFF.md) | สถานะปัจจุบัน, เหตุผลของการตัดสินใจ, ข้อตกลงที่ห้ามพัง |
| [USAGE.md](USAGE.md) | ติดตั้งและรัน |
| [Project/playbooks/README.md](Project/playbooks/README.md) | วิธีเขียน Knowledge Base และกฎที่ `kb_lint.py` บังคับ |
| [KB_LONGTERM_PLAN.md](KB_LONGTERM_PLAN.md) | แผนพัฒนา KB และเรื่องที่รอทีมตัดสินใจ |
| [tools/flow-compare/](tools/flow-compare/) | ชุดทดสอบ regression (`regression.py run` แล้ว `score`) และเครื่องมือเทียบ flow — ผลรันเขียนลง `reports/flow-compare/` (ไม่ขึ้น git) |
| [docs/reference/](docs/reference/) | ATT&CK v19 ที่เกี่ยวกับ AD: `ad-attack-surface-attack-v19.md` (ทั้งหมด 184 technique) และ `ad-server-techniques-v19.md` (51 technique ที่โจมตี DC โดยตรง ใช้เป็นตัวกรอง MISP) |
