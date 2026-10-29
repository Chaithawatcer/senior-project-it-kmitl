---
threat_name: "Unsecured Credentials"
technique_ids: ["T1552"]
severity: Medium
source_doc: "MITRE_ATTACK_Mitigations_T1552"
doc_type: mitre
---

> ที่มา: MITRE ATT&CK (T1552 — Unsecured Credentials) ดึงผ่าน mitreattack-python (offline)
> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK
> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)
> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง
> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py

## Phase: preparation
### Sub: user_training [T1552]
**M1017 — User Training**

Ensure that developers and system administrators are aware of the risk associated with having plaintext passwords in software configuration files that may be left on endpoint systems or servers.

### Sub: password_policies [T1552]
**M1027 — Password Policies**

Use strong passphrases for private keys to make cracking difficult. Do not store credentials within the Registry. Establish an organizational policy that prohibits password storage in files.

### Sub: privileged_account_management [T1552]
**M1026 — Privileged Account Management**

If it is necessary that software must store credentials in the Registry, then ensure the associated accounts have limited permissions so they cannot be abused if obtained by an adversary.

## Phase: detection_analysis
### Sub: audit [T1552]
**M1047 — Audit**

Preemptively search for files containing passwords or other credentials and take actions to reduce the exposure risk when found.

## Phase: containment
### Sub: limit_access_to_resource_over_network [T1552]
**M1035 — Limit Access to Resource Over Network**

Limit network access to sensitive services, such as the Instance Metadata API.

### Sub: filter_network_traffic [T1552]
**M1037 — Filter Network Traffic**

Limit access to the Instance Metadata API. A properly configured Web Application Firewall (WAF) may help prevent external adversaries from exploiting Server-side Request Forgery (SSRF) attacks that allow access to the Cloud Instance Metadata API.

## Phase: eradication
### Sub: filter_network_traffic [T1552]
**M1037 — Filter Network Traffic**

Limit access to the Instance Metadata API. A properly configured Web Application Firewall (WAF) may help prevent external adversaries from exploiting Server-side Request Forgery (SSRF) attacks that allow access to the Cloud Instance Metadata API.

### Sub: operating_system_configuration [T1552]
**M1028 — Operating System Configuration**

There are multiple methods of preventing a user's command history from being flushed to their .bash_history file, including use of the following commands:
<code>set +o history</code> and <code>set -o history</code> to start logging again;
<code>unset HISTFILE</code> being added to a user's .bash_rc file; and
<code>ln -s /dev/null ~/.bash_history</code> to write commands to <code>/dev/null</code>instead.

### Sub: password_policies [T1552]
**M1027 — Password Policies**

Use strong passphrases for private keys to make cracking difficult. Do not store credentials within the Registry. Establish an organizational policy that prohibits password storage in files.

### Sub: restrict_file_and_directory_permissions [T1552]
**M1022 — Restrict File and Directory Permissions**

Restrict file shares to specific directories with access only to necessary users.

### Sub: privileged_account_management [T1552]
**M1026 — Privileged Account Management**

If it is necessary that software must store credentials in the Registry, then ensure the associated accounts have limited permissions so they cannot be abused if obtained by an adversary.

### Sub: active_directory_configuration [T1552]
**M1015 — Active Directory Configuration**

Remove vulnerable Group Policy Preferences.

### Sub: update_software [T1552]
**M1051 — Update Software**

Apply patch KB2962486 which prevents credentials from being stored in GPPs.

### Sub: encrypt_sensitive_information [T1552]
**M1041 — Encrypt Sensitive Information**

When possible, store keys on separate cryptographic hardware instead of on the local system.

## Phase: recovery
### Sub: audit [T1552]
**M1047 — Audit**

Preemptively search for files containing passwords or other credentials and take actions to reduce the exposure risk when found.
