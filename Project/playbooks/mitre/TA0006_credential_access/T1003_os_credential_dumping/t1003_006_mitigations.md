---
threat_name: "DCSync"
technique_ids: ["T1003.006"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1003.006"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1003.006 — DCSync) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1003.006]
**M1027 — Password Policies**

Ensure that local administrator accounts have complex, unique passwords across all systems on the network.

### Sub: privileged_account_management [T1003.006]
**M1026 — Privileged Account Management**

Do not put user or admin domain accounts in the local administrator groups across systems unless they are tightly controlled, as this is often equivalent to having a local administrator account with the same password on all systems. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.

## Phase: eradication
### Sub: password_policies [T1003.006]
**M1027 — Password Policies**

Ensure that local administrator accounts have complex, unique passwords across all systems on the network.

### Sub: active_directory_configuration [T1003.006]
**M1015 — Active Directory Configuration**

Manage the access control list for "Replicating Directory Changes" and other permissions associated with domain controller replication.

### Sub: privileged_account_management [T1003.006]
**M1026 — Privileged Account Management**

Do not put user or admin domain accounts in the local administrator groups across systems unless they are tightly controlled, as this is often equivalent to having a local administrator account with the same password on all systems. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.
