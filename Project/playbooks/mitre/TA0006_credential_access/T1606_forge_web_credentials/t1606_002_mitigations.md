---
threat_name: "SAML Tokens"
technique_ids: ["T1606.002"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1606.002"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1606.002 — SAML Tokens) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: privileged_account_management [T1606.002]
**M1026 — Privileged Account Management**

Restrict permissions and access to the AD FS server to only originate from privileged access workstations.

## Phase: detection_analysis
### Sub: audit [T1606.002]
**M1047 — Audit**

Enable advanced auditing on AD FS. Check the success and failure audit options in the AD FS Management snap-in. Enable Audit Application Generated events on the AD FS farm via Group Policy Object.

## Phase: eradication
### Sub: user_account_management [T1606.002]
**M1018 — User Account Management**

Ensure that user accounts with administrative rights follow best practices, including use of privileged access workstations, Just in Time/Just Enough Administration (JIT/JEA), and strong authentication. Reduce the number of users that are members of highly privileged Directory Roles.

### Sub: privileged_account_management [T1606.002]
**M1026 — Privileged Account Management**

Restrict permissions and access to the AD FS server to only originate from privileged access workstations.

### Sub: active_directory_configuration [T1606.002]
**M1015 — Active Directory Configuration**

For containing the impact of a previously forged SAML token, rotate the token-signing AD FS certificate in rapid succession twice, which will invalidate any tokens generated using the previous certificate.

## Phase: recovery
### Sub: user_account_management [T1606.002]
**M1018 — User Account Management**

Ensure that user accounts with administrative rights follow best practices, including use of privileged access workstations, Just in Time/Just Enough Administration (JIT/JEA), and strong authentication. Reduce the number of users that are members of highly privileged Directory Roles.

### Sub: audit [T1606.002]
**M1047 — Audit**

Enable advanced auditing on AD FS. Check the success and failure audit options in the AD FS Management snap-in. Enable Audit Application Generated events on the AD FS farm via Group Policy Object.
