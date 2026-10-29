---
threat_name: "Network Sniffing"
technique_ids: ["T1040"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1040"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1040 — Network Sniffing) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: containment
### Sub: network_segmentation [T1040]
**M1030 — Network Segmentation**

Deny direct access of broadcasts and multicast sniffing, and prevent attacks such as [Name Resolution Poisoning and SMB Relay](https://attack.mitre.org/techniques/T1557/001)

### Sub: multi-factor_authentication [T1040]
**M1032 — Multi-factor Authentication**

Use multi-factor authentication wherever possible.

## Phase: eradication
### Sub: user_account_management [T1040]
**M1018 — User Account Management**

In cloud environments, ensure that users are not granted permissions to create or modify traffic mirrors unless this is explicitly required.

### Sub: multi-factor_authentication [T1040]
**M1032 — Multi-factor Authentication**

Use multi-factor authentication wherever possible.

### Sub: encrypt_sensitive_information [T1040]
**M1041 — Encrypt Sensitive Information**

Ensure that all wired and/or wireless traffic is encrypted appropriately. Use best practices for authentication protocols, such as Kerberos, and ensure web traffic that may contain credentials is protected by SSL/TLS.

## Phase: recovery
### Sub: user_account_management [T1040]
**M1018 — User Account Management**

In cloud environments, ensure that users are not granted permissions to create or modify traffic mirrors unless this is explicitly required.
