---
threat_name: "Private Keys"
technique_ids: ["T1552.004"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1552.004"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1552.004 — Private Keys) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1552.004]
**M1027 — Password Policies**

Use strong passphrases for private keys to make cracking difficult.

## Phase: detection_analysis
### Sub: audit [T1552.004]
**M1047 — Audit**

Ensure only authorized keys are allowed access to critical resources and audit access lists regularly.

## Phase: eradication
### Sub: password_policies [T1552.004]
**M1027 — Password Policies**

Use strong passphrases for private keys to make cracking difficult.

### Sub: restrict_file_and_directory_permissions [T1552.004]
**M1022 — Restrict File and Directory Permissions**

Ensure permissions are properly set on folders containing sensitive private keys to prevent unintended access. Additionally, on Cisco devices, set the `nonexportable` flag during RSA key pair generation.

### Sub: encrypt_sensitive_information [T1552.004]
**M1041 — Encrypt Sensitive Information**

When possible, store keys on separate cryptographic hardware instead of on the local system. For example, on Windows systems use a TPM to secure keys and other sensitive credential material.

## Phase: recovery
### Sub: audit [T1552.004]
**M1047 — Audit**

Ensure only authorized keys are allowed access to critical resources and audit access lists regularly.
