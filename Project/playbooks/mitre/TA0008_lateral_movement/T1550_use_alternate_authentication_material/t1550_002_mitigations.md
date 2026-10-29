---
threat_name: "Pass the Hash"
technique_ids: ["T1550.002"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1550.002"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1550.002 — Pass the Hash) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: privileged_account_management [T1550.002]
**M1026 — Privileged Account Management**

Limit credential overlap across systems to prevent the damage of credential compromise and reduce the adversary's ability to perform Lateral Movement between systems.

## Phase: eradication
### Sub: user_account_control [T1550.002]
**M1052 — User Account Control**

Enable pass the hash mitigations to apply UAC restrictions to local accounts on network logon. The associated Registry key is located <code>HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\LocalAccountTokenFilterPolicy</code>.

Through GPO: Computer Configuration > [Policies] > Administrative Templates > SCM: Pass the Hash Mitigations: Apply UAC restrictions to local accounts on network logons.

### Sub: user_account_management [T1550.002]
**M1018 — User Account Management**

Do not allow a domain user to be in the local administrator group on multiple systems.

### Sub: privileged_account_management [T1550.002]
**M1026 — Privileged Account Management**

Limit credential overlap across systems to prevent the damage of credential compromise and reduce the adversary's ability to perform Lateral Movement between systems.

### Sub: update_software [T1550.002]
**M1051 — Update Software**

Apply patch KB2871997 to Windows 7 and higher systems to limit the default access of accounts in the local administrator group.

## Phase: recovery
### Sub: user_account_management [T1550.002]
**M1018 — User Account Management**

Do not allow a domain user to be in the local administrator group on multiple systems.
