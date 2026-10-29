---
threat_name: "Golden Ticket"
technique_ids: ["T1558.001"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1558.001"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1558.001 — Golden Ticket) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: privileged_account_management [T1558.001]
**M1026 — Privileged Account Management**

Limit domain admin account permissions to domain controllers and limited servers. Delegate other admin functions to separate accounts.

## Phase: eradication
### Sub: privileged_account_management [T1558.001]
**M1026 — Privileged Account Management**

Limit domain admin account permissions to domain controllers and limited servers. Delegate other admin functions to separate accounts.

### Sub: active_directory_configuration [T1558.001]
**M1015 — Active Directory Configuration**

For containing the impact of a previously generated golden ticket, reset the built-in KRBTGT account password twice, which will invalidate any existing golden tickets that have been created with the KRBTGT hash and other Kerberos tickets derived from it. For each domain, change the KRBTGT account password once, force replication, and then change the password a second time. Consider rotating the KRBTGT account password every 180 days.
