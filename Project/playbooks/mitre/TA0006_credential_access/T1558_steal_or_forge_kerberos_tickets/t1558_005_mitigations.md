---
threat_name: "Ccache Files"
technique_ids: ["T1558.005"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1558.005"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1558.005 — Ccache Files) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: detection_analysis
### Sub: audit [T1558.005]
**M1047 — Audit**

Enable and perform audits or scans of systems, permissions, insecure software, insecure configurations, etc. to identify potential weaknesses. For example, use <code>auditd</code> to audit access to hashes, machine tickets, or <code>/tmp</code> files. If using sssd and Vintela, ensure kerberos is disabled if not being used.

## Phase: eradication
### Sub: credential_access_protection [T1558.005]
**M1043 — Credential Access Protection**

Protect resources with Security Enhanced Linux (SELinux) by defining entry points, process types, and file labels.

## Phase: recovery
### Sub: audit [T1558.005]
**M1047 — Audit**

Enable and perform audits or scans of systems, permissions, insecure software, insecure configurations, etc. to identify potential weaknesses. For example, use <code>auditd</code> to audit access to hashes, machine tickets, or <code>/tmp</code> files. If using sssd and Vintela, ensure kerberos is disabled if not being used.
