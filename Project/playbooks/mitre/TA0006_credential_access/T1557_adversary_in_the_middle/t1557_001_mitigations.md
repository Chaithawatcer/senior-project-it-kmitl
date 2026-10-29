---
threat_name: "Name Resolution Poisoning and SMB Relay"
technique_ids: ["T1557.001"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1557.001"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1557.001 — Name Resolution Poisoning and SMB Relay) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: detection_analysis
### Sub: network_intrusion_prevention [T1557.001]
**M1031 — Network Intrusion Prevention**

Network intrusion detection and prevention systems that can identify traffic patterns indicative of AiTM activity can be used to mitigate activity at the network level.

## Phase: containment
### Sub: network_intrusion_prevention [T1557.001]
**M1031 — Network Intrusion Prevention**

Network intrusion detection and prevention systems that can identify traffic patterns indicative of AiTM activity can be used to mitigate activity at the network level.

### Sub: filter_network_traffic [T1557.001]
**M1037 — Filter Network Traffic**

Use host-based security software to block LLMNR/NetBIOS/mDNS traffic. Enabling SMB Signing can stop NTLMv2 relay attacks.

### Sub: network_segmentation [T1557.001]
**M1030 — Network Segmentation**

Network segmentation can be used to isolate infrastructure components that do not require broad network access. This may mitigate, or at least alleviate, the scope of AiTM activity.

## Phase: eradication
### Sub: filter_network_traffic [T1557.001]
**M1037 — Filter Network Traffic**

Use host-based security software to block LLMNR/NetBIOS/mDNS traffic. Enabling SMB Signing can stop NTLMv2 relay attacks.

### Sub: disable_or_remove_feature_or_program [T1557.001]
**M1042 — Disable or Remove Feature or Program**

Disable LLMNR, mDNS, and NetBIOS in local computer security settings or by group policy if they are not needed within an environment.
