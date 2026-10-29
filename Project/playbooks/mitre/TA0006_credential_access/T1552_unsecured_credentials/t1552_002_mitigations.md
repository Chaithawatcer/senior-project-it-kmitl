---
threat_name: "Credentials in Registry"
technique_ids: ["T1552.002"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1552.002"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1552.002 — Credentials in Registry) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1552.002]
**M1027 — Password Policies**

Do not store credentials within the Registry.

### Sub: privileged_account_management [T1552.002]
**M1026 — Privileged Account Management**

If it is necessary that software must store credentials in the Registry, then ensure the associated accounts have limited permissions so they cannot be abused if obtained by an adversary.

## Phase: detection_analysis
### Sub: audit [T1552.002]
**M1047 — Audit**

Proactively search for credentials within the Registry and attempt to remediate the risk.

## Phase: eradication
### Sub: password_policies [T1552.002]
**M1027 — Password Policies**

Do not store credentials within the Registry.

### Sub: privileged_account_management [T1552.002]
**M1026 — Privileged Account Management**

If it is necessary that software must store credentials in the Registry, then ensure the associated accounts have limited permissions so they cannot be abused if obtained by an adversary.

## Phase: recovery
### Sub: audit [T1552.002]
**M1047 — Audit**

Proactively search for credentials within the Registry and attempt to remediate the risk.
