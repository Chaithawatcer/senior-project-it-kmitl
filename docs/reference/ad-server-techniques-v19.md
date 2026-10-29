# Technique ที่โจมตี AD server (Domain Controller) โดยตรง

> คัดจาก ad-attack-surface-attack-v19.md เฉพาะระดับ ★★★ (AD-specific — ไม่มีความหมายถ้าไม่มี AD)
> MITRE ATT&CK Enterprise v19.2 · เรียงตาม technique ID · ใช้เป็น reference สำหรับ detection/gap analysis
> **51 technique/sub-technique ไม่ซ้ำ · 67 รายการ (บางตัวอยู่หลาย tactic)**


## Initial Access (TA0001)  (1)

| ID | Technique |
|---|---|
| `T1078.002` | Valid Accounts: Domain Accounts |

## Persistence (TA0003)  (9)

| ID | Technique |
|---|---|
| `T1078.002` | Valid Accounts: Domain Accounts |
| `T1098` | Account Manipulation |
| `T1098.007` | Account Manipulation: Additional Local or Domain Groups |
| `T1136.002` | Create Account: Domain Account |
| `T1556` | Modify Authentication Process |
| `T1556.001` | Modify Authentication Process: Domain Controller Authentication |
| `T1556.002` | Modify Authentication Process: Password Filter DLL |
| `T1556.005` | Modify Authentication Process: Reversible Encryption |
| `T1556.007` | Modify Authentication Process: Hybrid Identity |

## Privilege Escalation (TA0004)  (8)

| ID | Technique |
|---|---|
| `T1068` | Exploitation for Privilege Escalation |
| `T1078.002` | Valid Accounts: Domain Accounts |
| `T1098` | Account Manipulation |
| `T1098.007` | Account Manipulation: Additional Local or Domain Groups |
| `T1134.005` | Access Token Manipulation: SID-History Injection |
| `T1484` | Domain or Tenant Policy Modification |
| `T1484.001` | Domain or Tenant Policy Modification: Group Policy Modification |
| `T1484.002` | Domain or Tenant Policy Modification: Trust Modification |

## Credential Access (TA0006)  (16)

| ID | Technique |
|---|---|
| `T1003` | OS Credential Dumping |
| `T1003.003` | OS Credential Dumping: NTDS |
| `T1003.006` | OS Credential Dumping: DCSync |
| `T1110.003` | Brute Force: Password Spraying |
| `T1187` | Forced Authentication |
| `T1552.006` | Unsecured Credentials: Group Policy Preferences |
| `T1556` | Modify Authentication Process |
| `T1557` | Adversary-in-the-Middle |
| `T1557.001` | Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay |
| `T1558` | Steal or Forge Kerberos Tickets |
| `T1558.001` | Steal or Forge Kerberos Tickets: Golden Ticket |
| `T1558.002` | Steal or Forge Kerberos Tickets: Silver Ticket |
| `T1558.003` | Steal or Forge Kerberos Tickets: Kerberoasting |
| `T1558.004` | Steal or Forge Kerberos Tickets: AS-REP Roasting |
| `T1606.002` | Forge Web Credentials: SAML Tokens |
| `T1649` | Steal or Forge Authentication Certificates |

## Discovery (TA0007)  (6)

| ID | Technique |
|---|---|
| `T1069` | Permission Groups Discovery |
| `T1069.002` | Permission Groups Discovery: Domain Groups |
| `T1087` | Account Discovery |
| `T1087.002` | Account Discovery: Domain Account |
| `T1482` | Domain Trust Discovery |
| `T1615` | Group Policy Discovery |

## Lateral Movement (TA0008)  (4)

| ID | Technique |
|---|---|
| `T1021` | Remote Services |
| `T1021.002` | Remote Services: SMB/Windows Admin Shares |
| `T1550.002` | Use Alternate Authentication Material: Pass the Hash |
| `T1550.003` | Use Alternate Authentication Material: Pass the Ticket |

## Stealth (TA0005)  (4)

| ID | Technique |
|---|---|
| `T1006` | Direct Volume Access |
| `T1036.010` | Masquerading: Masquerade Account Name |
| `T1078.002` | Valid Accounts: Domain Accounts |
| `T1134.005` | Access Token Manipulation: SID-History Injection |

## Defense Impairment (TA0112)  (13)

| ID | Technique |
|---|---|
| `T1207` | Rogue Domain Controller |
| `T1222` | File and Directory Permissions Modification |
| `T1222.001` | File and Directory Permissions Modification: Windows Permissions |
| `T1484` | Domain or Tenant Policy Modification |
| `T1484.001` | Domain or Tenant Policy Modification: Group Policy Modification |
| `T1484.002` | Domain or Tenant Policy Modification: Trust Modification |
| `T1556` | Modify Authentication Process |
| `T1556.001` | Modify Authentication Process: Domain Controller Authentication |
| `T1556.002` | Modify Authentication Process: Password Filter DLL |
| `T1556.005` | Modify Authentication Process: Reversible Encryption |
| `T1556.007` | Modify Authentication Process: Hybrid Identity |
| `T1685.001` | Disable or Modify Tools: Disable or Modify Windows Event Log |
| `T1685.005` | Disable or Modify Tools: Clear Windows Event Logs |

## Collection (TA0009)  (1)

| ID | Technique |
|---|---|
| `T1557.001` | Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay |

## Command and Control (TA0011)  (1)

| ID | Technique |
|---|---|
| `T1071.004` | Application Layer Protocol: DNS |

## Impact (TA0040)  (4)

| ID | Technique |
|---|---|
| `T1486` | Data Encrypted for Impact |
| `T1489` | Service Stop |
| `T1490` | Inhibit System Recovery |
| `T1531` | Account Access Removal |
