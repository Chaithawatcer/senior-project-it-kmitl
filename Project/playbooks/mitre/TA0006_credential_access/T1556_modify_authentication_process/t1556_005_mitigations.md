---
threat_name: "Reversible Encryption"
technique_ids: ["T1556.005"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1556.005"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1556.005 — Reversible Encryption) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1556.005]
**M1027 — Password Policies**

Ensure that <code>AllowReversiblePasswordEncryption</code> property is set to disabled unless there are application requirements.

### Sub: privileged_account_management [T1556.005]
**M1026 — Privileged Account Management**

Audit domain and local accounts as well as their permission levels routinely to look for situations that could allow an adversary to gain wide access by obtaining credentials of a privileged account. These audits should also include if default accounts have been enabled, or if new local accounts are created that have not be authorized. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.

## Phase: eradication
### Sub: password_policies [T1556.005]
**M1027 — Password Policies**

Ensure that <code>AllowReversiblePasswordEncryption</code> property is set to disabled unless there are application requirements.

### Sub: privileged_account_management [T1556.005]
**M1026 — Privileged Account Management**

Audit domain and local accounts as well as their permission levels routinely to look for situations that could allow an adversary to gain wide access by obtaining credentials of a privileged account. These audits should also include if default accounts have been enabled, or if new local accounts are created that have not be authorized. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.
