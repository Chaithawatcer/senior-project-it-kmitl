---
threat_name: "Forced Authentication"
technique_ids: ["T1187"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1187"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1187 — Forced Authentication) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: password_policies [T1187]
**M1027 — Password Policies**

Use strong passwords to increase the difficulty of credential hashes from being cracked if they are obtained.

## Phase: containment
### Sub: filter_network_traffic [T1187]
**M1037 — Filter Network Traffic**

Block SMB traffic from exiting an enterprise network with egress filtering or by blocking TCP ports 139, 445 and UDP port 137. Filter or block WebDAV protocol traffic from exiting the network. If access to external resources over SMB and WebDAV is necessary, then traffic should be tightly limited with allowlisting.

## Phase: eradication
### Sub: filter_network_traffic [T1187]
**M1037 — Filter Network Traffic**

Block SMB traffic from exiting an enterprise network with egress filtering or by blocking TCP ports 139, 445 and UDP port 137. Filter or block WebDAV protocol traffic from exiting the network. If access to external resources over SMB and WebDAV is necessary, then traffic should be tightly limited with allowlisting.

### Sub: password_policies [T1187]
**M1027 — Password Policies**

Use strong passwords to increase the difficulty of credential hashes from being cracked if they are obtained.
