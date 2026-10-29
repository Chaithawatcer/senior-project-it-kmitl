---
threat_name: "Password Cracking"
technique_ids: ["T1110.002"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1110.002"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1110.002 — Password Cracking) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1110.002]
**M1027 — Password Policies**

Refer to NIST guidelines when creating password policies.

## Phase: containment
### Sub: multi-factor_authentication [T1110.002]
**M1032 — Multi-factor Authentication**

Use multi-factor authentication. Where possible, also enable multi-factor authentication on externally facing services.

## Phase: eradication
### Sub: password_policies [T1110.002]
**M1027 — Password Policies**

Refer to NIST guidelines when creating password policies.

### Sub: multi-factor_authentication [T1110.002]
**M1032 — Multi-factor Authentication**

Use multi-factor authentication. Where possible, also enable multi-factor authentication on externally facing services.
