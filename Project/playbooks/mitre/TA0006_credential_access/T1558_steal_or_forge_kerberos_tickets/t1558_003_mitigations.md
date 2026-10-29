---
threat_name: "Kerberoasting"
technique_ids: ["T1558.003"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1558.003"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1558.003 — Kerberoasting) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1558.003]
**M1027 — Password Policies**

Ensure strong password length (ideally 25+ characters) and complexity for service accounts and that these passwords periodically expire. Also consider using Group Managed Service Accounts or another third party product such as password vaulting.

### Sub: privileged_account_management [T1558.003]
**M1026 — Privileged Account Management**

Limit service accounts to minimal required privileges, including membership in privileged groups such as Domain Administrators.

## Phase: eradication
### Sub: password_policies [T1558.003]
**M1027 — Password Policies**

Ensure strong password length (ideally 25+ characters) and complexity for service accounts and that these passwords periodically expire. Also consider using Group Managed Service Accounts or another third party product such as password vaulting.

### Sub: privileged_account_management [T1558.003]
**M1026 — Privileged Account Management**

Limit service accounts to minimal required privileges, including membership in privileged groups such as Domain Administrators.

### Sub: encrypt_sensitive_information [T1558.003]
**M1041 — Encrypt Sensitive Information**

Enable AES Kerberos encryption (or another stronger encryption algorithm), rather than RC4, where possible.
