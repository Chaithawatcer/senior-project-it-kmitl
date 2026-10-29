---
threat_name: "Multi-Factor Authentication"
technique_ids: ["T1556.006"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1556.006"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1556.006 — Multi-Factor Authentication) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: detection_analysis
### Sub: audit [T1556.006]
**M1047 — Audit**

Review MFA actions alongside authentication logs to ensure that MFA-based logins are functioning as intended. Review user accounts to ensure that all accounts have MFA enabled.

## Phase: containment
### Sub: multi-factor_authentication [T1556.006]
**M1032 — Multi-factor Authentication**

Ensure that MFA and MFA policies and requirements are properly implemented for existing and deactivated or dormant accounts and devices. If possible, consider configuring MFA solutions to "fail closed" rather than grant access in case of serious errors.

## Phase: eradication
### Sub: user_account_management [T1556.006]
**M1018 — User Account Management**

Ensure that proper policies are implemented to dictate the secure enrollment and deactivation of MFA for user accounts.

### Sub: multi-factor_authentication [T1556.006]
**M1032 — Multi-factor Authentication**

Ensure that MFA and MFA policies and requirements are properly implemented for existing and deactivated or dormant accounts and devices. If possible, consider configuring MFA solutions to "fail closed" rather than grant access in case of serious errors.

## Phase: recovery
### Sub: user_account_management [T1556.006]
**M1018 — User Account Management**

Ensure that proper policies are implemented to dictate the secure enrollment and deactivation of MFA for user accounts.

### Sub: audit [T1556.006]
**M1047 — Audit**

Review MFA actions alongside authentication logs to ensure that MFA-based logins are functioning as intended. Review user accounts to ensure that all accounts have MFA enabled.
