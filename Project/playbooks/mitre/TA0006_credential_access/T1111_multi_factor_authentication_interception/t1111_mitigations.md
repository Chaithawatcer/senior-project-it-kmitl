---
threat_name: "Multi-Factor Authentication Interception"
technique_ids: ["T1111"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1111"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1111 — Multi-Factor Authentication Interception) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: user_training [T1111]
**M1017 — User Training**

Remove smart cards when not in use.
