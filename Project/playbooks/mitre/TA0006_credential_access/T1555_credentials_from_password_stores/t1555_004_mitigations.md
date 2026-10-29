---
threat_name: "Windows Credential Manager"
technique_ids: ["T1555.004"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1555.004"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1555.004 — Windows Credential Manager) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: eradication
### Sub: disable_or_remove_feature_or_program [T1555.004]
**M1042 — Disable or Remove Feature or Program**

Consider enabling the “Network access: Do not allow storage of passwords and credentials for network authentication” setting that will prevent network credentials from being stored by the Credential Manager.
