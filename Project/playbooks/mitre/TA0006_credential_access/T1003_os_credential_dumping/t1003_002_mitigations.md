---
threat_name: "Security Account Manager"
technique_ids: ["T1003.002"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1003.002"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1003.002 — Security Account Manager) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: user_training [T1003.002]
**M1017 — User Training**

Limit credential overlap across accounts and systems by training users and administrators not to use the same password for multiple accounts.

### Sub: password_policies [T1003.002]
**M1027 — Password Policies**

Ensure that local administrator accounts have complex, unique passwords across all systems on the network.

### Sub: privileged_account_management [T1003.002]
**M1026 — Privileged Account Management**

Do not put user or admin domain accounts in the local administrator groups across systems unless they are tightly controlled, as this is often equivalent to having a local administrator account with the same password on all systems. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.

## Phase: eradication
### Sub: operating_system_configuration [T1003.002]
**M1028 — Operating System Configuration**

Consider disabling or restricting NTLM.

### Sub: password_policies [T1003.002]
**M1027 — Password Policies**

Ensure that local administrator accounts have complex, unique passwords across all systems on the network.

### Sub: privileged_account_management [T1003.002]
**M1026 — Privileged Account Management**

Do not put user or admin domain accounts in the local administrator groups across systems unless they are tightly controlled, as this is often equivalent to having a local administrator account with the same password on all systems. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.
