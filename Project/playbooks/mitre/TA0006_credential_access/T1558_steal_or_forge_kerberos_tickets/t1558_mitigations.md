---
threat_name: "Steal or Forge Kerberos Tickets"
technique_ids: ["T1558"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1558"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1558 — Steal or Forge Kerberos Tickets) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1558]
**M1027 — Password Policies**

Ensure strong password length (ideally 25+ characters) and complexity for service accounts and that these passwords periodically expire. Also consider using Group Managed Service Accounts or another third party product such as password vaulting.

### Sub: privileged_account_management [T1558]
**M1026 — Privileged Account Management**

Limit domain admin account permissions to domain controllers and limited servers. Delegate other admin functions to separate accounts.

Limit service accounts to minimal required privileges, including membership in privileged groups such as Domain Administrators.

## Phase: detection_analysis
### Sub: audit [T1558]
**M1047 — Audit**

Perform audits or scans of systems, permissions, insecure software, insecure configurations, etc. to identify potential weaknesses.

## Phase: eradication
### Sub: active_directory_configuration [T1558]
**M1015 — Active Directory Configuration**

For containing the impact of a previously generated golden ticket, reset the built-in KRBTGT account password twice, which will invalidate any existing golden tickets that have been created with the KRBTGT hash and other Kerberos tickets derived from it. For each domain, change the KRBTGT account password once, force replication, and then change the password a second time. Consider rotating the KRBTGT account password every 180 days.

### Sub: credential_access_protection [T1558]
**M1043 — Credential Access Protection**

On Linux systems, protect resources with Security Enhanced Linux (SELinux) by defining entry points, process types, and file labels.

### Sub: encrypt_sensitive_information [T1558]
**M1041 — Encrypt Sensitive Information**

Enable AES Kerberos encryption (or another stronger encryption algorithm), rather than RC4, where possible.

### Sub: password_policies [T1558]
**M1027 — Password Policies**

Ensure strong password length (ideally 25+ characters) and complexity for service accounts and that these passwords periodically expire. Also consider using Group Managed Service Accounts or another third party product such as password vaulting.

### Sub: privileged_account_management [T1558]
**M1026 — Privileged Account Management**

Limit domain admin account permissions to domain controllers and limited servers. Delegate other admin functions to separate accounts.

Limit service accounts to minimal required privileges, including membership in privileged groups such as Domain Administrators.

## Phase: recovery
### Sub: audit [T1558]
**M1047 — Audit**

Perform audits or scans of systems, permissions, insecure software, insecure configurations, etc. to identify potential weaknesses.
