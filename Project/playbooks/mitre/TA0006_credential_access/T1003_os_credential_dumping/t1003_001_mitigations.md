---
threat_name: "LSASS Memory"
technique_ids: ["T1003.001"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1003.001"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1003.001 — LSASS Memory) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: user_training [T1003.001]
**M1017 — User Training**

Limit credential overlap across accounts and systems by training users and administrators not to use the same password for multiple accounts.

### Sub: password_policies [T1003.001]
**M1027 — Password Policies**

Ensure that local administrator accounts have complex, unique passwords across all systems on the network.

### Sub: privileged_account_management [T1003.001]
**M1026 — Privileged Account Management**

Do not put user or admin domain accounts in the local administrator groups across systems unless they are tightly controlled, as this is often equivalent to having a local administrator account with the same password on all systems. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.

## Phase: detection_analysis
### Sub: behavior_prevention_on_endpoint [T1003.001]
**M1040 — Behavior Prevention on Endpoint**

On Windows 10, enable Attack Surface Reduction (ASR) rules to secure LSASS and prevent credential stealing.

## Phase: containment
### Sub: behavior_prevention_on_endpoint [T1003.001]
**M1040 — Behavior Prevention on Endpoint**

On Windows 10, enable Attack Surface Reduction (ASR) rules to secure LSASS and prevent credential stealing.

## Phase: eradication
### Sub: operating_system_configuration [T1003.001]
**M1028 — Operating System Configuration**

Consider disabling or restricting NTLM. Consider disabling WDigest authentication.

### Sub: credential_access_protection [T1003.001]
**M1043 — Credential Access Protection**

With Windows 10, Microsoft implemented new protections called Credential Guard to protect the LSA secrets that can be used to obtain credentials through forms of credential dumping. It is not configured by default and has hardware and firmware system requirements. It also does not protect against all forms of credential dumping.

### Sub: privileged_process_integrity [T1003.001]
**M1025 — Privileged Process Integrity**

On Windows 8.1 and Windows Server 2012 R2, enable Protected Process Light for LSA.

### Sub: password_policies [T1003.001]
**M1027 — Password Policies**

Ensure that local administrator accounts have complex, unique passwords across all systems on the network.

### Sub: privileged_account_management [T1003.001]
**M1026 — Privileged Account Management**

Do not put user or admin domain accounts in the local administrator groups across systems unless they are tightly controlled, as this is often equivalent to having a local administrator account with the same password on all systems. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.
