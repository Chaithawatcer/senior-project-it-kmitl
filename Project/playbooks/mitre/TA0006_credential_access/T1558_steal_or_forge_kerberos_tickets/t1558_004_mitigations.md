---
threat_name: "AS-REP Roasting"
technique_ids: ["T1558.004"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1558.004"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1558.004 — AS-REP Roasting) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1558.004]
**M1027 — Password Policies**

Ensure strong password length (ideally 25+ characters) and complexity for service accounts and that these passwords periodically expire. Also consider using Group Managed Service Accounts or another third party product such as password vaulting.

## Phase: detection_analysis
### Sub: audit [T1558.004]
**M1047 — Audit**

Kerberos preauthentication is enabled by default. Older protocols might not support preauthentication therefore it is possible to have this setting disabled. Make sure that all accounts have preauthentication whenever possible and audit changes to setting. Windows tools such as PowerShell may be used to easily find which accounts have preauthentication disabled.

## Phase: eradication
### Sub: password_policies [T1558.004]
**M1027 — Password Policies**

Ensure strong password length (ideally 25+ characters) and complexity for service accounts and that these passwords periodically expire. Also consider using Group Managed Service Accounts or another third party product such as password vaulting.

### Sub: encrypt_sensitive_information [T1558.004]
**M1041 — Encrypt Sensitive Information**

Enable AES Kerberos encryption (or another stronger encryption algorithm), rather than RC4, where possible.

## Phase: recovery
### Sub: audit [T1558.004]
**M1047 — Audit**

Kerberos preauthentication is enabled by default. Older protocols might not support preauthentication therefore it is possible to have this setting disabled. Make sure that all accounts have preauthentication whenever possible and audit changes to setting. Windows tools such as PowerShell may be used to easily find which accounts have preauthentication disabled.
