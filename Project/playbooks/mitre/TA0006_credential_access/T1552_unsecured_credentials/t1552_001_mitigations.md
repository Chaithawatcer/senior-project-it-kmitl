---
threat_name: "Credentials In Files"
technique_ids: ["T1552.001"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1552.001"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1552.001 — Credentials In Files) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: user_training [T1552.001]
**M1017 — User Training**

Ensure that developers and system administrators are aware of the risk associated with having plaintext passwords in software configuration files that may be left on endpoint systems or servers.

### Sub: password_policies [T1552.001]
**M1027 — Password Policies**

Establish an organizational policy that prohibits password storage in files.

## Phase: detection_analysis
### Sub: audit [T1552.001]
**M1047 — Audit**

Preemptively search for files containing passwords and take actions to reduce the exposure risk when found.

## Phase: eradication
### Sub: password_policies [T1552.001]
**M1027 — Password Policies**

Establish an organizational policy that prohibits password storage in files.

### Sub: restrict_file_and_directory_permissions [T1552.001]
**M1022 — Restrict File and Directory Permissions**

Restrict file shares to specific directories with access only to necessary users.

## Phase: recovery
### Sub: audit [T1552.001]
**M1047 — Audit**

Preemptively search for files containing passwords and take actions to reduce the exposure risk when found.
