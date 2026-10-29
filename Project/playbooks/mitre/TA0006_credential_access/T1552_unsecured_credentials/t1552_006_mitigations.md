---
threat_name: "Group Policy Preferences"
technique_ids: ["T1552.006"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1552.006"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1552.006 — Group Policy Preferences) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: detection_analysis
### Sub: audit [T1552.006]
**M1047 — Audit**

Search SYSVOL for any existing GGPs that may contain credentials and remove them.

## Phase: eradication
### Sub: active_directory_configuration [T1552.006]
**M1015 — Active Directory Configuration**

Remove vulnerable Group Policy Preferences.

### Sub: update_software [T1552.006]
**M1051 — Update Software**

Apply patch KB2962486 which prevents credentials from being stored in GPPs.

## Phase: recovery
### Sub: audit [T1552.006]
**M1047 — Audit**

Search SYSVOL for any existing GGPs that may contain credentials and remove them.
