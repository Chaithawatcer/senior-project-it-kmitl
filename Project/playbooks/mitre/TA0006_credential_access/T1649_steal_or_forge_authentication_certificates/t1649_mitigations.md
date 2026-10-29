---
threat_name: "Steal or Forge Authentication Certificates"
technique_ids: ["T1649"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1649"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1649 — Steal or Forge Authentication Certificates) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: detection_analysis
### Sub: audit [T1649]
**M1047 — Audit**

Check and remediate unneeded existing authentication certificates as well as common abusable misconfigurations of CA settings and permissions, such as AD CS certificate enrollment permissions and published overly permissive certificate templates (which define available settings for created certificates). For example, available AD CS certificate templates can be checked via the Certificate Authority MMC snap-in (`certsrv.msc`). `certutil.exe` can also be used to examine various information within an AD CS CA database.

## Phase: eradication
### Sub: active_directory_configuration [T1649]
**M1015 — Active Directory Configuration**

Ensure certificate authorities (CA) are properly secured, including treating CA servers (and other resources hosting CA certificates) as tier 0 assets. Harden abusable CA settings and attributes.

For example, consider disabling the usage of AD CS certificate SANs within relevant authentication protocol settings to enforce strict user mappings and prevent certificates from authenticating as other identifies. Also consider enforcing CA Certificate Manager approval for the templates that include SAN as an issuance requirement.

### Sub: disable_or_remove_feature_or_program [T1649]
**M1042 — Disable or Remove Feature or Program**

Consider disabling old/dangerous authentication protocols (e.g. NTLM), as well as unnecessary certificate features, such as potentially vulnerable AD CS web and other enrollment server roles.

### Sub: encrypt_sensitive_information [T1649]
**M1041 — Encrypt Sensitive Information**

Ensure certificates as well as associated private keys are appropriately secured. Consider utilizing additional hardware credential protections such as trusted platform modules (TPM) or hardware security modules (HSM). Enforce HTTPS and enable Extended Protection for
Authentication.

## Phase: recovery
### Sub: audit [T1649]
**M1047 — Audit**

Check and remediate unneeded existing authentication certificates as well as common abusable misconfigurations of CA settings and permissions, such as AD CS certificate enrollment permissions and published overly permissive certificate templates (which define available settings for created certificates). For example, available AD CS certificate templates can be checked via the Certificate Authority MMC snap-in (`certsrv.msc`). `certutil.exe` can also be used to examine various information within an AD CS CA database.
