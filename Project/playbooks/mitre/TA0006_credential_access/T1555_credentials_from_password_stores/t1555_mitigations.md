---
threat_name: "Credentials from Password Stores"
technique_ids: ["T1555"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1555"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1555 — Credentials from Password Stores) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1555]
**M1027 — Password Policies**

The password for the user's login keychain can be changed from the user's login password. This increases the complexity for an adversary because they need to know an additional password.

Organizations may consider weighing the risk of storing credentials in password stores and web browsers. If system, software, or web browser credential disclosure is a significant concern, technical controls, policy, and user training may be used to prevent storage of credentials in improper locations.

### Sub: privileged_account_management [T1555]
**M1026 — Privileged Account Management**

Limit the number of accounts and services with permission to query information from password stores to only those required. Ensure that accounts and services with permissions to query password stores only have access to the secrets they require.

## Phase: eradication
### Sub: password_policies [T1555]
**M1027 — Password Policies**

The password for the user's login keychain can be changed from the user's login password. This increases the complexity for an adversary because they need to know an additional password.

Organizations may consider weighing the risk of storing credentials in password stores and web browsers. If system, software, or web browser credential disclosure is a significant concern, technical controls, policy, and user training may be used to prevent storage of credentials in improper locations.

### Sub: privileged_account_management [T1555]
**M1026 — Privileged Account Management**

Limit the number of accounts and services with permission to query information from password stores to only those required. Ensure that accounts and services with permissions to query password stores only have access to the secrets they require.

### Sub: update_software [T1555]
**M1051 — Update Software**

Perform regular software updates to mitigate exploitation risk.
