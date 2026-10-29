---
threat_name: "Domain Controller Authentication"
technique_ids: ["T1556.001"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1556.001"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1556.001 — Domain Controller Authentication) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: user_training [T1556.001]
**M1017 — User Training**

Train users to recognize and handle suspicious email attachments. Emphasize the importance of caution when opening attachments from unknown or unexpected sources, even if they appear legitimate. Implement email warning banners to alert users about emails originating from outside the organization or containing attachments, reinforcing awareness and helping users identify potential spearphishing attempts.

### Sub: privileged_account_management [T1556.001]
**M1026 — Privileged Account Management**

Audit domain and local accounts as well as their permission levels routinely to look for situations that could allow an adversary to gain wide access by obtaining credentials of a privileged account. These audits should also include if default accounts have been enabled, or if new local accounts are created that have not be authorized. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.

## Phase: containment
### Sub: multi-factor_authentication [T1556.001]
**M1032 — Multi-factor Authentication**

Integrating multi-factor authentication (MFA) as part of organizational policy can greatly reduce the risk of an adversary gaining control of valid credentials that may be used for additional tactics such as initial access, lateral movement, and collecting information. MFA can also be used to restrict access to cloud resources and APIs.

## Phase: eradication
### Sub: privileged_process_integrity [T1556.001]
**M1025 — Privileged Process Integrity**

Enabled features, such as Protected Process Light (PPL), for LSA.

### Sub: privileged_account_management [T1556.001]
**M1026 — Privileged Account Management**

Audit domain and local accounts as well as their permission levels routinely to look for situations that could allow an adversary to gain wide access by obtaining credentials of a privileged account. These audits should also include if default accounts have been enabled, or if new local accounts are created that have not be authorized. Follow best practices for design and administration of an enterprise network to limit privileged account use across administrative tiers.

### Sub: multi-factor_authentication [T1556.001]
**M1032 — Multi-factor Authentication**

Integrating multi-factor authentication (MFA) as part of organizational policy can greatly reduce the risk of an adversary gaining control of valid credentials that may be used for additional tactics such as initial access, lateral movement, and collecting information. MFA can also be used to restrict access to cloud resources and APIs.
