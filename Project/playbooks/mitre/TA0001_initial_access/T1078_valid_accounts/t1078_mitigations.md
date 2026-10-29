---
threat_name: "Valid Accounts"
technique_ids: ["T1078"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1078"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1078 — Valid Accounts) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: application_developer_guidance [T1078]
**M1013 — Application Developer Guidance**

Ensure that applications do not store sensitive data or credentials insecurely. (e.g. plaintext credentials in code, published credentials in repositories, or credentials in public cloud storage).

### Sub: user_training [T1078]
**M1017 — User Training**

Applications may send push notifications to verify a login as a form of multi-factor authentication (MFA). Train users to only accept valid push notifications and to report suspicious push notifications.

### Sub: password_policies [T1078]
**M1027 — Password Policies**

Applications and appliances that utilize default username and password should be changed immediately after the installation, and before deployment to a production environment. When possible, applications that use SSH keys should be updated periodically and properly secured.

Policies should minimize (if not eliminate) reuse of passwords between different user accounts, especially employees using the same credentials for personal accounts that may not be defended by enterprise security resources.

### Sub: privileged_account_management [T1078]
**M1026 — Privileged Account Management**

Audit domain and local accounts as well as their permission levels routinely to look for situations that could allow an adversary to gain wide access by obtaining credentials of a privileged account. These audits should also include if default accounts have been enabled, or if new local accounts are created that have not been authorized. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.

## Phase: containment
### Sub: multi-factor_authentication [T1078]
**M1032 — Multi-factor Authentication**

Implement multi-factor authentication (MFA) across all account types, including default, local, domain, and cloud accounts, to prevent unauthorized access, even if credentials are compromised. MFA provides a critical layer of security by requiring multiple forms of verification beyond just a password. This measure significantly reduces the risk of adversaries abusing valid accounts to gain initial access, escalate privileges, maintain persistence, or evade defenses within your network.

### Sub: account_use_policies [T1078]
**M1036 — Account Use Policies**

Use conditional access policies to block logins from non-compliant devices or from outside defined organization IP ranges.

## Phase: eradication
### Sub: password_policies [T1078]
**M1027 — Password Policies**

Applications and appliances that utilize default username and password should be changed immediately after the installation, and before deployment to a production environment. When possible, applications that use SSH keys should be updated periodically and properly secured.

Policies should minimize (if not eliminate) reuse of passwords between different user accounts, especially employees using the same credentials for personal accounts that may not be defended by enterprise security resources.

### Sub: user_account_management [T1078]
**M1018 — User Account Management**

Regularly audit user accounts for activity and deactivate or remove any that are no longer needed.

### Sub: privileged_account_management [T1078]
**M1026 — Privileged Account Management**

Audit domain and local accounts as well as their permission levels routinely to look for situations that could allow an adversary to gain wide access by obtaining credentials of a privileged account. These audits should also include if default accounts have been enabled, or if new local accounts are created that have not been authorized. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.

### Sub: multi-factor_authentication [T1078]
**M1032 — Multi-factor Authentication**

Implement multi-factor authentication (MFA) across all account types, including default, local, domain, and cloud accounts, to prevent unauthorized access, even if credentials are compromised. MFA provides a critical layer of security by requiring multiple forms of verification beyond just a password. This measure significantly reduces the risk of adversaries abusing valid accounts to gain initial access, escalate privileges, maintain persistence, or evade defenses within your network.

### Sub: active_directory_configuration [T1078]
**M1015 — Active Directory Configuration**

Disable legacy authentication, which does not support MFA, and require the use of modern authentication protocols instead.

## Phase: recovery
### Sub: user_account_management [T1078]
**M1018 — User Account Management**

Regularly audit user accounts for activity and deactivate or remove any that are no longer needed.
