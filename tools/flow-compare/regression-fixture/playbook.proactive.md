# 📡 Proactive Defense Playbook: [TEST] AD domain compromise chain — Kerberoast → DCSync → Golden Ticket → ransomware (ATT&CK v19)

> [!CAUTION]
> **สถานะ: DRAFT** — ยังไม่ผ่าน human review ห้ามนำไปใช้จริงก่อนได้รับการอนุมัติ

## Threat Summary

| Field | Value |
|---|---|
| Threat | [TEST] AD domain compromise chain — Kerberoast → DCSync → Golden Ticket → ransomware (ATT&CK v19) |
| Severity | advisory (proactive) |
| Techniques | T1003 |

## Threat Intelligence Source

| Field | Value |
|---|---|
| Feed | MISP — สกมช/NCSA (OMNISSIAH) |
| Title | [TEST] AD domain compromise chain — Kerberoast → DCSync → Golden Ticket → ransomware (ATT&CK v19) |
| Link | https://localhost/events/view/1683 |
| Published | 2026-09-21T10:49:39.000Z |

## IoC Table (Indicators of Compromise)

| Type | Indicator (defanged) |
|---|---|
| IP | 198.51.100[.]23 |
| Hash | 44d88612fea8a8f36de82e1278abb02f000000000000000000000000abcdef12 |

## Escalation Matrix (ขอบเขตความรับผิดชอบของแต่ละทีม)

> คอลัมน์ผู้รับผิดชอบในแต่ละ phase จับคู่ด้วยกฎตายตัว (ไม่ใช่ LLM) — แถวที่ขึ้น ⚠️ ต้องมอบหมายทีมก่อนเริ่มงาน; ติดขัดให้ escalate ตามตารางนี้

| ประเภทขั้นตอน | ผู้รับผิดชอบ (R) | ผู้อนุมัติ (A) | Escalate ไปที่ |
|---|---|---|---|
| แยกเครื่อง/กักกันออกจากเครือข่าย (isolate, VLAN กักกัน) | Infrastructure / Network Team | Incident Commander | Infrastructure Manager |
| บล็อก IP/พอร์ต/ช่องทางเข้าที่ firewall, WAF, VPN | Infrastructure / Network Team | Tier 2 (Incident Responder) | Incident Commander |
| สื่อสารผู้บริหาร/ฝ่ายกฎหมาย/หน่วยงานภายนอก | Incident Commander | CISO | ผู้บริหารระดับสูง / Legal |
| เก็บรักษาหลักฐาน (log, memory dump, chain of custody) | Forensic Analyst | Incident Commander | Legal / Compliance |
| กำจัดมัลแวร์/process/persistence บนเครื่อง | Endpoint / System Admin | Tier 2 (Incident Responder) | Incident Commander |
| จัดการบัญชี/รหัสผ่าน/สิทธิ์/session (AD, IAM) | IAM / Active Directory Admin | Incident Commander | IT Security Manager |
| แพตช์/ปรับคอนฟิก/hardening ระบบ | System Admin / Infrastructure Team | Change Advisory Board (CAB) | IT Manager |
| คืนระบบ/แจ้งผู้ใช้และเจ้าของระบบ | Application Owner + Help Desk | Incident Commander | IT Manager |
| เฝ้าระวัง/ตรวจ log/threat hunting/กฎตรวจจับ | Tier 1 (Triage Analyst) | Tier 2 (Incident Responder) | Incident Commander |
