---
threat_name: "Remote Desktop Protocol"
technique_ids: ["T1021.001"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1021.001"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1021.001 — Remote Desktop Protocol) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: privileged_account_management [T1021.001]
**M1026 — Privileged Account Management**

Consider removing the local Administrators group from the list of groups allowed to log in through RDP.

## Phase: detection_analysis
### Sub: audit [T1021.001]
**M1047 — Audit**

Audit the Remote Desktop Users group membership regularly. Remove unnecessary accounts and groups from Remote Desktop Users groups.

## Phase: containment
### Sub: limit_access_to_resource_over_network [T1021.001]
**M1035 — Limit Access to Resource Over Network**

Use remote desktop gateways.

### Sub: network_segmentation [T1021.001]
**M1030 — Network Segmentation**

Do not leave RDP accessible from the internet. Enable firewall rules to block RDP traffic between network security zones within a network.

### Sub: multi-factor_authentication [T1021.001]
**M1032 — Multi-factor Authentication**

Use multi-factor authentication for remote logins.

## Phase: eradication
### Sub: operating_system_configuration [T1021.001]
**M1028 — Operating System Configuration**

Change GPOs to define shorter timeouts sessions and maximum amount of time any single session can be active. Change GPOs to specify the maximum amount of time that a disconnected session stays active on the RD session host server.

### Sub: user_account_management [T1021.001]
**M1018 — User Account Management**

Limit remote user permissions if remote access is necessary.

### Sub: privileged_account_management [T1021.001]
**M1026 — Privileged Account Management**

Consider removing the local Administrators group from the list of groups allowed to log in through RDP.

### Sub: multi-factor_authentication [T1021.001]
**M1032 — Multi-factor Authentication**

Use multi-factor authentication for remote logins.

### Sub: disable_or_remove_feature_or_program [T1021.001]
**M1042 — Disable or Remove Feature or Program**

Disable the RDP service if it is unnecessary.

## Phase: recovery
### Sub: user_account_management [T1021.001]
**M1018 — User Account Management**

Limit remote user permissions if remote access is necessary.

### Sub: audit [T1021.001]
**M1047 — Audit**

Audit the Remote Desktop Users group membership regularly. Remove unnecessary accounts and groups from Remote Desktop Users groups.
