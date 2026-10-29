---
threat_name: "Adversary-in-the-Middle"
technique_ids: ["T1557"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1557"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1557 — Adversary-in-the-Middle) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: user_training [T1557]
**M1017 — User Training**

Train users to be suspicious about certificate errors. Adversaries may use their own certificates in an attempt to intercept HTTPS traffic. Certificate errors may arise when the application’s certificate does not match the one expected by the host.

## Phase: detection_analysis
### Sub: network_intrusion_prevention [T1557]
**M1031 — Network Intrusion Prevention**

Network intrusion detection and prevention systems that can identify traffic patterns indicative of AiTM activity can be used to mitigate activity at the network level.

## Phase: containment
### Sub: network_intrusion_prevention [T1557]
**M1031 — Network Intrusion Prevention**

Network intrusion detection and prevention systems that can identify traffic patterns indicative of AiTM activity can be used to mitigate activity at the network level.

### Sub: limit_access_to_resource_over_network [T1557]
**M1035 — Limit Access to Resource Over Network**

Limit access to network infrastructure and resources that can be used to reshape traffic or otherwise produce AiTM conditions.

### Sub: filter_network_traffic [T1557]
**M1037 — Filter Network Traffic**

Use network appliances and host-based security software to block network traffic that is not necessary within the environment, such as legacy protocols that may be leveraged for AiTM conditions.

### Sub: network_segmentation [T1557]
**M1030 — Network Segmentation**

Network segmentation can be used to isolate infrastructure components that do not require broad network access. This may mitigate, or at least alleviate, the scope of AiTM activity.

## Phase: eradication
### Sub: filter_network_traffic [T1557]
**M1037 — Filter Network Traffic**

Use network appliances and host-based security software to block network traffic that is not necessary within the environment, such as legacy protocols that may be leveraged for AiTM conditions.

### Sub: disable_or_remove_feature_or_program [T1557]
**M1042 — Disable or Remove Feature or Program**

Disable legacy network protocols that may be used   to intercept network traffic if applicable, especially those that are not needed within an environment.

### Sub: encrypt_sensitive_information [T1557]
**M1041 — Encrypt Sensitive Information**

Ensure that all wired and/or wireless traffic is encrypted appropriately. Use best practices for authentication protocols, such as Kerberos, and ensure web traffic that may contain credentials is protected by SSL/TLS.
