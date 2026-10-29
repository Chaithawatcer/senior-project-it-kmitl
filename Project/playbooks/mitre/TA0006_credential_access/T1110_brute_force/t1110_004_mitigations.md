---
threat_name: "Credential Stuffing"
technique_ids: ["T1110.004"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1110.004"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1110.004 — Credential Stuffing) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1110.004]
**M1027 — Password Policies**

Refer to NIST guidelines when creating password policies.

## Phase: containment
### Sub: multi-factor_authentication [T1110.004]
**M1032 — Multi-factor Authentication**

Use multi-factor authentication. Where possible, also enable multi-factor authentication on externally facing services.

### Sub: account_use_policies [T1110.004]
**M1036 — Account Use Policies**

Set account lockout policies after a certain number of failed login attempts to prevent passwords from being guessed. Too strict a policy may create a denial of service condition and render environments un-usable, with all accounts used in the brute force being locked-out. Use conditional access policies to block logins from non-compliant devices or from outside defined organization IP ranges. Consider blocking risky authentication requests, such as those originating from anonymizing services/proxies.

## Phase: eradication
### Sub: password_policies [T1110.004]
**M1027 — Password Policies**

Refer to NIST guidelines when creating password policies.

### Sub: user_account_management [T1110.004]
**M1018 — User Account Management**

Proactively reset accounts that are known to be part of breached credentials either immediately, or after detecting bruteforce attempts.

### Sub: multi-factor_authentication [T1110.004]
**M1032 — Multi-factor Authentication**

Use multi-factor authentication. Where possible, also enable multi-factor authentication on externally facing services.

## Phase: recovery
### Sub: user_account_management [T1110.004]
**M1018 — User Account Management**

Proactively reset accounts that are known to be part of breached credentials either immediately, or after detecting bruteforce attempts.
