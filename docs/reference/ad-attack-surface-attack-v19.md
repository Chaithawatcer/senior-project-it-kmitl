# Active Directory Attack Surface — MITRE ATT&CK Enterprise v19

> เอกสารอ้างอิงสำหรับ threat modeling, detection engineering และ gap analysis บนสภาพแวดล้อม Active Directory  
> **ATT&CK version:** v19 (ปล่อย 28 เมษายน 2026) · **ขอบเขต:** AD DS on-prem + AD CS + AD FS / hybrid identity  
> **จำนวน:** 184 technique/sub-technique ไม่ซ้ำ · 210 รายการ (บางตัวอยู่หลาย tactic) · ครบทั้ง 15 tactics

## ⚠️ สิ่งที่ต้องรู้ก่อนใช้: ATT&CK v19 เปลี่ยนโครงสร้าง

tactic **Defense Evasion (TA0005) ถูกยกเลิก** แยกเป็นสองตัวตามเจตนาของผู้โจมตี:

| Tactic | ID | เจตนา | การป้องกันที่ต้องใช้ |
|---|---|---|---|
| **Stealth** | TA0005 (สืบทอด ID เดิม) | ซ่อนตัว — ระบบป้องกันยังทำงานปกติ แต่แยกของจริงกับของปลอมไม่ออก | behavioural baselining, anomaly detection, correlation |
| **Defense Impairment** | TA0112 (ID ใหม่) | ทำลายระบบป้องกัน — ฆ่า EDR, ล้าง log, ตัด audit pipeline | tamper protection, agent heartbeat, log volume baseline |

**ผลกระทบ:** SIEM rule ที่ map ไว้ที่ TA0005 จะยังยิงเหมือนเดิม แต่ครอบคลุมแคบลงกว่าเดิม และถ้าไม่เพิ่ม TA0112 จะเกิด blind spot ระดับ tactic ที่เมื่อก่อนไม่มี

### ID ที่เปลี่ยน (revoked / merged / reissued)

| ID เดิม (v18) | ID ใหม่ (v19) | หมายเหตุ |
|---|---|---|
| T1562 / T1562.001 / T1562.006 | **T1685** | Disable or Modify Tools (ยุบรวมเป็น parent เดียว) |
| T1562.002 Disable Windows Event Logging | **T1685.001** | Disable or Modify Windows Event Log |
| T1070.001 Clear Windows Event Logs | **T1685.005** | ย้ายจาก Stealth → Defense Impairment |
| T1562.008 Disable or Modify Cloud Logs | **T1685.002** | Disable or Modify Cloud Log |
| T1070.002 Clear Linux or Mac System Logs | **T1685.006** | ย้ายไป Defense Impairment |
| T1562.012 Disable or Modify Linux Audit System | **T1685.004** |  |
| T1562.011 Spoof Security Alerting | **T1685.003** | Modify or Spoof Tool UI |
| T1562.004 Disable or Modify System Firewall | **T1686** | ขึ้นเป็น technique เต็ม (+ .003 Windows Host Firewall ใหม่) |
| T1562.007 Disable or Modify Cloud Firewall | **T1686.001** |  |
| T1562.013 Disable or Modify Network Device Firewall | **T1686.002** |  |
| T1562.009 Safe Mode Boot | **T1688** |  |
| T1562.010 Downgrade Attack | **T1689** |  |
| T1562.003 Impair Command History Logging | **T1690** | Prevent Command History Logging |
| T1211 Exploitation for Defense Evasion | T1211 | เปลี่ยนชื่อเป็น **Exploitation for Stealth** |
| — | **T1687** | Exploitation for Defense Impairment (technique ใหม่) |

### ID เดิม แต่ย้าย tactic

| Technique | v18 | v19 |
|---|---|---|
| T1207 Rogue Domain Controller | Defense Evasion | **Defense Impairment** |
| T1484 Domain or Tenant Policy Modification | Defense Evasion + PrivEsc | **Defense Impairment** + PrivEsc |
| T1556 Modify Authentication Process | CredAccess + DefEvasion + Persistence | **Defense Impairment** + Persistence + CredAccess |
| T1222 File and Directory Permissions Modification | Defense Evasion | **Defense Impairment** |
| T1553 Subvert Trust Controls | Defense Evasion | **Defense Impairment** |
| T1112 Modify Registry | Defense Evasion + Persistence | **Defense Impairment** + Persistence |
| T1550 Use Alternate Authentication Material | Defense Evasion + Lateral Movement | **Lateral Movement** เท่านั้น |
| T1548 Abuse Elevation Control Mechanism | Defense Evasion + PrivEsc | **Privilege Escalation** เท่านั้น |
| T1574 Hijack Execution Flow | DefEvasion + Persistence + PrivEsc | **Stealth + Execution** |
| T1134 Access Token Manipulation | Defense Evasion + PrivEsc | **Stealth** + PrivEsc |
| T1078 Valid Accounts | DefEvasion + Persist + PrivEsc + IA | **Stealth** + Persist + PrivEsc + IA |
| T1070 Indicator Removal | Defense Evasion | **Stealth** (แต่ .001/.002 ย้ายออกไป T1685) |

> แหล่งอ้างอิงเดียวที่ควรเชื่อคือ crosswalk ทางการ ไม่ใช่ blog (รวมถึงเอกสารนี้):  
> `https://attack.mitre.org/docs/subtechniques/de-split-crosswalk.csv`

---

## สารบัญ

- [Reconnaissance (TA0043)](#reconnaissance-ta0043) — 6 รายการ
- [Resource Development (TA0042)](#resource-development-ta0042) — 4 รายการ
- [Initial Access (TA0001)](#initial-access-ta0001) — 7 รายการ
- [Execution (TA0002)](#execution-ta0002) — 8 รายการ
- [Persistence (TA0003)](#persistence-ta0003) — 25 รายการ
- [Privilege Escalation (TA0004)](#privilege-escalation-ta0004) — 15 รายการ
- [Credential Access (TA0006)](#credential-access-ta0006) — 36 รายการ
- [Discovery (TA0007)](#discovery-ta0007) — 15 รายการ
- [Lateral Movement (TA0008)](#lateral-movement-ta0008) — 13 รายการ
- [Stealth (TA0005)](#stealth-ta0005) — 24 รายการ
- [Defense Impairment (TA0112)](#defense-impairment-ta0112) — 30 รายการ
- [Collection (TA0009)](#collection-ta0009) — 7 รายการ
- [Command and Control (TA0011)](#command-and-control-ta0011) — 7 รายการ
- [Exfiltration (TA0010)](#exfiltration-ta0010) — 4 รายการ
- [Impact (TA0040)](#impact-ta0040) — 9 รายการ
- [Technique ที่มีเฉพาะใน AD](#technique-ที่มีเฉพาะใน-ad)
- [Detection: Event ID ที่ควรเก็บ](#detection-event-id-ที่ควรเก็บ)
- [ช่องว่างของ ATT&CK: เทคนิคที่ไม่มี ID ของตัวเอง](#ช่องว่างของ-attck-เทคนิคที่ไม่มี-id-ของตัวเอง)
- [ข้อจำกัดและข้อควรระวัง](#ข้อจำกัดและข้อควรระวัง)

---

## Reconnaissance (TA0043)

*ก่อนแตะโดเมน — ยังไม่ใช่ attack surface ของ AD โดยตรง แต่เป็นข้อมูลตั้งต้นของ password spraying*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1589.001` | Gather Victim Identity Information: Credentials | เป้าหมาย: เก็บ credential ที่หลุด/รั่วไว้ล่วงหน้า — กลไก: ค้นจากข้อมูลรั่ว/repo สาธารณะ เพื่อใช้ spray/stuffing ภายหลัง |
| `T1589.002` | Gather Victim Identity Information: Email Addresses | เป้าหมาย: ได้ email pattern ขององค์กร — กลไก: รวบรวมอีเมลเพื่ออนุมาน sAMAccountName/รูปแบบ username |
| `T1589.003` | Gather Victim Identity Information: Employee Names | เป้าหมาย: ได้รายชื่อพนักงาน — กลไก: เก็บชื่อจริงจากเว็บ/LinkedIn แปลงเป็น username ตามรูปแบบโดเมน |
| `T1590` | Gather Victim Network Information | เป้าหมาย: เข้าใจเครือข่าย — กลไก: เก็บ DNS domain/naming convention/ช่วง IP เพื่อวางแผนเข้าถึง DC |
| `T1591` | Gather Victim Org Information | เป้าหมาย: เข้าใจองค์กร — กลไก: หาแผนก/ลำดับชั้น เพื่ออนุมานโครงสร้าง OU และกลุ่มสิทธิ์ |
| `T1595.002` | Active Scanning: Vulnerability Scanning | เป้าหมาย: หา DC/บริการที่มีช่องโหว่ — กลไก: สแกนหาเวอร์ชันที่ยังไม่ patch (ZeroLogon/PrintNightmare) |

## Resource Development (TA0042)

*การเตรียมเครื่องมือและ exploit ที่เล็ง AD โดยเฉพาะ*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1587.003` | Develop Capabilities: Digital Certificates | เป้าหมาย: สร้าง certificate ไว้ล่วงหน้า — กลไก: ออก cert เองไว้ปลอมตัว/เซ็นโค้ดภายหลัง |
| `T1588.002` | Obtain Capabilities: Tool | เป้าหมาย: เตรียมเครื่องมือโจมตี AD — กลไก: จัดหา Mimikatz/Rubeus/Impacket/BloodHound/Certipy |
| `T1588.004` | Obtain Capabilities: Digital Certificates | เป้าหมาย: จัดหา certificate — กลไก: ได้ cert น่าเชื่อถือไว้ใช้กับการ abuse AD CS |
| `T1588.006` | Obtain Capabilities: Vulnerabilities | เป้าหมาย: เตรียม exploit เจาะ DC — กลไก: จัดหา PoC ของ CVE (ZeroLogon/noPac/Certifried/PrintNightmare) |

## Initial Access (TA0001)

*DC ไม่ควรเป็นทางเข้า — ทางเข้าจริงคือ credential ที่ถูกต้องและบริการที่ต่อกับ AD*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1078.001` | Valid Accounts: Default Accounts | เป้าหมาย: ใช้บัญชี default — กลไก: ล็อกอินด้วยบัญชีติดตั้งมากับระบบที่ไม่ถูกปิด/เปลี่ยนรหัส |
| `T1078.002` | Valid Accounts: Domain Accounts | เป้าหมาย: เข้าโดเมนด้วยตัวตนถูกต้อง — กลไก: ล็อกอินด้วย domain account ที่ขโมยมา ทำให้ traffic ดูปกติ (ทางเข้าอันดับ 1) |
| `T1078.003` | Valid Accounts: Local Accounts | เป้าหมาย: ใช้บัญชี local — กลไก: ใช้ local admin ที่รหัสซ้ำทุกเครื่อง (ไม่มี LAPS) กระโดดข้ามเครื่อง |
| `T1133` | External Remote Services | เป้าหมาย: เข้าจากภายนอก — กลไก: ล็อกอินผ่าน VPN/RDGW/Citrix/Exchange ที่ผูกกับ AD ด้วย credential ที่ได้มา |
| `T1190` | Exploit Public-Facing Application | เป้าหมาย: เจาะบริการที่ expose — กลไก: โจมตีช่องโหว่ของ AD CS web enrollment/ADFS/Exchange ที่เปิดออกเน็ต |
| `T1199` | Trusted Relationship | เป้าหมาย: ใช้ความสัมพันธ์ที่ไว้ใจ — กลไก: เข้าผ่าน trust ข้าม forest หรือผ่าน MSP/vendor ที่มีสิทธิ์อยู่แล้ว |
| `T1566` | Phishing | เป้าหมาย: ได้ foothold แรก — กลไก: ล่อผู้ใช้เปิดไฟล์/ลิงก์ ยึด workstation แล้ว pivot เข้า AD |

## Execution (TA0002)

*ส่วนใหญ่เป็น native tooling ที่ admin ใช้อยู่ทุกวัน แยกจาก traffic ปกติยาก*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1047` | Windows Management Instrumentation | เป้าหมาย: สั่งรันจากระยะไกล — กลไก: ใช้ WMI รันคำสั่ง/query LDAP กลืนกับงาน admin ปกติ |
| `T1053.005` | Scheduled Task/Job: Scheduled Task | เป้าหมาย: รันโค้ด/คงอยู่ — กลไก: สร้าง Scheduled Task ในเครื่องหรือสั่งทั้งโดเมนผ่าน GPO |
| `T1059.001` | Command and Scripting Interpreter: PowerShell | เป้าหมาย: รัน payload/สำรวจ — กลไก: ใช้ PowerShell + AD module/ADSI/PowerView/Rubeus ที่มีอยู่แล้ว |
| `T1059.003` | Command and Scripting Interpreter: Windows Command Shell | เป้าหมาย: รันคำสั่ง — กลไก: ใช้ cmd.exe รัน script/คำสั่งแบบ batch |
| `T1059.005` | Command and Scripting Interpreter: Visual Basic | เป้าหมาย: รันผ่านมาโคร — กลไก: ใช้ VBScript/VBA มักมากับเอกสาร phishing |
| `T1127.001` | Trusted Developer Utilities Proxy Execution: MSBuild | เป้าหมาย: รันเลี่ยง allowlist — กลไก: ใช้ MSBuild (เครื่องมือ dev ที่เซ็นแล้ว) proxy การรัน |
| `T1569.002` | System Services: Service Execution | เป้าหมาย: รันในสิทธิ์ SYSTEM — กลไก: สร้าง/สั่ง service จากระยะไกลแบบ PsExec |
| `T1574.001` | Hijack Execution Flow: DLL | เป้าหมาย: รันโค้ดแฝง — กลไก: วาง DLL ปลอมให้โปรแกรมที่เชื่อถือโหลด (DLL search-order hijack) |

## Persistence (TA0003)

*จุดที่ AD ต่างจากทุกระบบ — persistence ระดับโดเมนที่ format DC ใหม่ก็ไม่หาย*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1037.001` | Boot or Logon Initialization Scripts: Logon Script (Windows) | เป้าหมาย: รันตอนล็อกอิน — กลไก: วาง Logon Script ใน SYSVOL ให้รันทุกครั้งที่ผู้ใช้ล็อกอิน |
| `T1037.003` | Boot or Logon Initialization Scripts: Network Logon Script | เป้าหมาย: รันตอนเชื่อมเครือข่าย — กลไก: ตั้ง Network Logon Script ให้รันเมื่อ map drive/ล็อกอิน |
| `T1053.005` | Scheduled Task/Job: Scheduled Task | เป้าหมาย: รันโค้ด/คงอยู่ — กลไก: สร้าง Scheduled Task ในเครื่องหรือสั่งทั้งโดเมนผ่าน GPO |
| `T1078.002` | Valid Accounts: Domain Accounts | เป้าหมาย: เข้าโดเมนด้วยตัวตนถูกต้อง — กลไก: ล็อกอินด้วย domain account ที่ขโมยมา ทำให้ traffic ดูปกติ (ทางเข้าอันดับ 1) |
| `T1098` | Account Manipulation | เป้าหมาย: คงสิทธิ์/การเข้าถึง — กลไก: แก้ attribute หรือสมาชิกภาพของบัญชีให้ผู้โจมตีคงอำนาจ |
| `T1098.005` | Account Manipulation: Device Registration | เป้าหมาย: คงอยู่แบบ hybrid — กลไก: ลงทะเบียน device ปลอมใน hybrid join เพื่อผ่านเงื่อนไข device-trust |
| `T1098.007` | Account Manipulation: Additional Local or Domain Groups | เป้าหมาย: ยกสิทธิ์ถาวร — กลไก: ยัดบัญชีตัวเองเข้า Domain Admins/Enterprise Admins/DnsAdmins/Backup Operators |
| `T1112` | Modify Registry | เป้าหมาย: คงอยู่/ปิด audit — กลไก: แก้ registry ฝัง config หรือปิดการป้องกัน (เช่น LSA protection) |
| `T1136.002` | Create Account: Domain Account | เป้าหมาย: มีบัญชีสำรองไว้กลับเข้ามา — กลไก: สร้าง domain account ทิ้งไว้เป็น backdoor (Event 4720/4741) |
| `T1505.005` | Server Software Component: Terminal Services DLL | เป้าหมาย: คงอยู่บน RDS — กลไก: วาง Terminal Services DLL ให้โหลดเมื่อมี session |
| `T1543.003` | Create or Modify System Process: Windows Service | เป้าหมาย: คงอยู่ระดับ SYSTEM — กลไก: สร้าง/แก้ Windows Service ให้รัน payload ทุกครั้งที่ boot |
| `T1546.003` | Event Triggered Execution: WMI Event Subscription | เป้าหมาย: รันเมื่อเกิดเหตุการณ์ — กลไก: ตั้ง WMI Event Subscription ให้ trigger payload อัตโนมัติ |
| `T1547.001` | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | เป้าหมาย: คงอยู่ระดับผู้ใช้ — กลไก: เพิ่ม Run key/Startup folder ให้รัน payload ตอนล็อกอิน |
| `T1547.002` | Boot or Logon Autostart Execution: Authentication Package | เป้าหมาย: คงอยู่ใน LSA — กลไก: ลงทะเบียน Authentication Package ให้ LSA โหลด DLL ตอน boot |
| `T1547.003` | Boot or Logon Autostart Execution: Time Providers | เป้าหมาย: คงอยู่ผ่าน time service — กลไก: แก้ Time Provider DLL (DC เป็น time source ของโดเมน) |
| `T1547.005` | Boot or Logon Autostart Execution: Security Support Provider | เป้าหมาย: คงอยู่ใน LSASS — กลไก: ลงทะเบียน SSP (mimilib/memssp) ดัก credential + รันตอน boot |
| `T1547.008` | Boot or Logon Autostart Execution: LSASS Driver | เป้าหมาย: คงอยู่ระดับ driver — กลไก: ลงทะเบียน LSASS driver ให้โหลดอัตโนมัติ |
| `T1556` | Modify Authentication Process | เป้าหมาย: ควบคุมกระบวนการ auth — กลไก: แทรก/แก้กลไกยืนยันตัวตนให้ยอมรับ credential ผู้โจมตีหรือดัก plaintext |
| `T1556.001` | Modify Authentication Process: Domain Controller Authentication | เป้าหมาย: รับ master password บน DC — กลไก: Skeleton Key แก้ LSASS บน DC ให้ทุกบัญชีล็อกอินด้วยรหัสเดียว |
| `T1556.002` | Modify Authentication Process: Password Filter DLL | เป้าหมาย: ดักรหัสตอนเปลี่ยน — กลไก: Password Filter DLL อ่าน plaintext ขณะผู้ใช้ตั้งรหัสใหม่ |
| `T1556.005` | Modify Authentication Process: Reversible Encryption | เป้าหมาย: ถอดรหัสกลับได้ — กลไก: เปิด reversible encryption บนบัญชี ทำให้ได้ plaintext จากฐานข้อมูล |
| `T1556.006` | Modify Authentication Process: Multi-Factor Authentication | เป้าหมาย: ลดทอน MFA — กลไก: แก้กระบวนการ auth ให้ข้าม/ปิด MFA ของบัญชีเป้าหมาย |
| `T1556.007` | Modify Authentication Process: Hybrid Identity | เป้าหมาย: ปลอม token ระดับ federation — กลไก: ขโมย token-signing key ของ AD FS / แทรก Azure AD Connect/PTA |
| `T1556.008` | Modify Authentication Process: Network Provider DLL | เป้าหมาย: ดัก credential — กลไก: ลงทะเบียน Network Provider DLL ให้รับ credential ตอน logon |
| `T1556.009` | Modify Authentication Process: Conditional Access Policies | เป้าหมาย: เปิดช่องให้ตัวเอง — กลไก: แก้ Conditional Access Policy (Entra) ยกเว้นเงื่อนไขกับบัญชีผู้โจมตี |

## Privilege Escalation (TA0004)

*เน้น abuse สิทธิ์ที่ถูกต้องตามกฎ ไม่ใช่การ exploit เพียงอย่างเดียว*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1053.005` | Scheduled Task/Job: Scheduled Task | เป้าหมาย: รันโค้ด/คงอยู่ — กลไก: สร้าง Scheduled Task ในเครื่องหรือสั่งทั้งโดเมนผ่าน GPO |
| `T1055` | Process Injection | เป้าหมาย: รันแฝงในสิทธิ์อื่น — กลไก: inject โค้ดเข้า process ที่ถูกต้องเพื่อซ่อนและยืมสิทธิ์ |
| `T1068` | Exploitation for Privilege Escalation | เป้าหมาย: ยกสิทธิ์ผ่านช่องโหว่ — กลไก: exploit บริการ DC (ZeroLogon/noPac/PrintNightmare/Certifried) |
| `T1078.002` | Valid Accounts: Domain Accounts | เป้าหมาย: เข้าโดเมนด้วยตัวตนถูกต้อง — กลไก: ล็อกอินด้วย domain account ที่ขโมยมา ทำให้ traffic ดูปกติ (ทางเข้าอันดับ 1) |
| `T1098` | Account Manipulation | เป้าหมาย: คงสิทธิ์/การเข้าถึง — กลไก: แก้ attribute หรือสมาชิกภาพของบัญชีให้ผู้โจมตีคงอำนาจ |
| `T1098.007` | Account Manipulation: Additional Local or Domain Groups | เป้าหมาย: ยกสิทธิ์ถาวร — กลไก: ยัดบัญชีตัวเองเข้า Domain Admins/Enterprise Admins/DnsAdmins/Backup Operators |
| `T1134` | Access Token Manipulation | เป้าหมาย: ยกสิทธิ์ด้วย token — กลไก: ขโมย/ปลอม access token ของ process สิทธิ์สูงมาสวมรอย |
| `T1134.001` | Access Token Manipulation: Token Impersonation/Theft | เป้าหมาย: สวมรอยสิทธิ์ — กลไก: ขโมย token ของ process อื่นมา impersonate |
| `T1134.002` | Access Token Manipulation: Create Process with Token | เป้าหมาย: รันในบริบทอื่น — กลไก: สร้าง process ใหม่โดยใช้ token ที่ขโมยมา |
| `T1134.003` | Access Token Manipulation: Make and Impersonate Token | เป้าหมาย: สร้าง token เอง — กลไก: ประกอบ token ด้วย credential ที่มีแล้ว impersonate |
| `T1134.005` | Access Token Manipulation: SID-History Injection | เป้าหมาย: ได้สิทธิ์ DA แบบแฝง — กลไก: ฝัง SID ของกลุ่มสิทธิ์สูงใน SID-History ของบัญชีธรรมดา |
| `T1484` | Domain or Tenant Policy Modification | เป้าหมาย: ยกสิทธิ์ผ่านนโยบาย — กลไก: แก้ GPO/trust เพื่อสั่งงานหรือออก token ที่โดเมนเชื่อ |
| `T1484.001` | Domain or Tenant Policy Modification: Group Policy Modification | เป้าหมาย: ควบคุมทั้งโดเมน — กลไก: แก้ GPO เดียวเพื่อสั่งรัน/ตั้ง scheduled task ทุกเครื่องในขอบเขต |
| `T1484.002` | Domain or Tenant Policy Modification: Trust Modification | เป้าหมาย: ปลอมความเชื่อถือข้ามโดเมน — กลไก: แก้ trust/federation ให้ยอมรับ token ที่ผู้โจมตีออกเอง |
| `T1548.002` | Abuse Elevation Control Mechanism: Bypass User Account Control | เป้าหมาย: ข้าม UAC — กลไก: ใช้ช่อง auto-elevate ของ Windows ยกสิทธิ์โดยไม่เตือน |

## Credential Access (TA0006)

*surface ที่หนาที่สุดของ DC — คุณค่าของ asset คือตัวตนและอำนาจ ไม่ใช่ข้อมูลธุรกิจ*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1003` | OS Credential Dumping | เป้าหมาย: ได้ credential จากระบบ — กลไก: ดึง hash/password จากหน่วยความจำหรือฐานข้อมูลของ OS |
| `T1003.001` | OS Credential Dumping: LSASS Memory | เป้าหมาย: ได้ credential ที่ใช้งานอยู่ — กลไก: dump หน่วยความจำ LSASS (บน DC มี credential ของ DA/service account) |
| `T1003.002` | OS Credential Dumping: Security Account Manager | เป้าหมาย: ได้ hash local — กลไก: ดึงจาก SAM hive ของเครื่อง |
| `T1003.003` | OS Credential Dumping: NTDS | เป้าหมาย: ได้ hash ทั้งโดเมน — กลไก: คัดลอก NTDS.dit (ฐานข้อมูล AD ที่เก็บ hash ของทุกบัญชี) |
| `T1003.004` | OS Credential Dumping: LSA Secrets | เป้าหมาย: ได้รหัส service account — กลไก: ดึง LSA Secrets ที่เก็บ credential ของบริการ |
| `T1003.005` | OS Credential Dumping: Cached Domain Credentials | เป้าหมาย: ใช้ offline เมื่อ DC ไม่ถึง — กลไก: ดึง cached domain credential (DCC2/mscash) |
| `T1003.006` | OS Credential Dumping: DCSync | เป้าหมาย: ได้ hash โดยไม่แตะไฟล์บน DC — กลไก: DCSync ขอ replication ผ่าน DRSUAPI ด้วยสิทธิ์ replication จึงตรวจยาก (Event 4662 + replication GUID) |
| `T1040` | Network Sniffing | เป้าหมาย: ดักข้อมูล auth บนสาย — กลไก: sniff NTLM/LDAP cleartext ที่วิ่งในเครือข่าย |
| `T1056.001` | Input Capture: Keylogging | เป้าหมาย: ดักรหัสที่พิมพ์ — กลไก: keylogger บันทึกการพิมพ์ (เน้น session RDP ของ admin) |
| `T1110` | Brute Force | เป้าหมาย: เดารหัสผ่าน — กลไก: ลองรหัสซ้ำๆ กับบริการ auth (SMB/RDP/LDAP/Kerberos) |
| `T1110.001` | Brute Force: Password Guessing | เป้าหมาย: เจาะบัญชีเดียว — กลไก: ยิงหลายรหัสไปที่บัญชีเดียว (เสี่ยงโดน lockout) |
| `T1110.002` | Brute Force: Password Cracking | เป้าหมาย: ถอดรหัสจาก hash — กลไก: crack hash ที่ dump มา (เช่นจาก NTDS) แบบ offline |
| `T1110.003` | Brute Force: Password Spraying | เป้าหมาย: เจาะหลายบัญชีเลี่ยง lockout — กลไก: ใช้รหัสเดียวยิงหลายบัญชี (password spraying) |
| `T1110.004` | Brute Force: Credential Stuffing | เป้าหมาย: ใช้รหัสที่รั่วมาก่อน — กลไก: นำคู่ user/pass จากข้อมูลรั่วมาลองล็อกอิน (credential stuffing) |
| `T1111` | Multi-Factor Authentication Interception | เป้าหมาย: ข้าม MFA — กลไก: ดัก/ขโมยรหัส OTP หรือ token ระหว่างทาง |
| `T1187` | Forced Authentication | เป้าหมาย: บังคับให้เครื่องส่ง credential — กลไก: coerce (PetitPotam/printer bug) ให้ DC auth มาหาผู้โจมตีแล้ว relay |
| `T1528` | Steal Application Access Token | เป้าหมาย: ได้ token ของแอป — กลไก: ขโมย application access token เข้าถึง resource cloud |
| `T1552` | Unsecured Credentials | เป้าหมาย: หา credential ที่วางไม่ปลอดภัย — กลไก: ค้นไฟล์/registry/share ที่เก็บรหัสเป็น plaintext |
| `T1552.001` | Unsecured Credentials: Credentials In Files | เป้าหมาย: ได้รหัสจากไฟล์ — กลไก: ค้น script/unattend.xml/config ที่มี credential |
| `T1552.002` | Unsecured Credentials: Credentials in Registry | เป้าหมาย: ได้รหัสจาก registry — กลไก: ค้นค่า registry ที่เก็บ credential |
| `T1552.004` | Unsecured Credentials: Private Keys | เป้าหมาย: ได้ private key — กลไก: ดึง key ของ AD CS/บริการเพื่อปลอม cert/ถอดรหัส |
| `T1552.006` | Unsecured Credentials: Group Policy Preferences | เป้าหมาย: ได้รหัสจาก GPP — กลไก: อ่าน cpassword ใน SYSVOL (ถอดได้ด้วย key สาธารณะ) ด้วยสิทธิ์ user ธรรมดา |
| `T1555` | Credentials from Password Stores | เป้าหมาย: ได้รหัสจาก password store — กลไก: ดึงรหัสที่เก็บไว้ในแอป/ระบบ |
| `T1555.004` | Credentials from Password Stores: Windows Credential Manager | เป้าหมาย: ได้รหัสที่ผู้ใช้บันทึก — กลไก: ดึงจาก Windows Credential Manager |
| `T1556` | Modify Authentication Process | เป้าหมาย: ควบคุมกระบวนการ auth — กลไก: แทรก/แก้กลไกยืนยันตัวตนให้ยอมรับ credential ผู้โจมตีหรือดัก plaintext |
| `T1557` | Adversary-in-the-Middle | เป้าหมาย: แทรกกลางการสื่อสาร — กลไก: วางตัวเป็นคนกลางเพื่อดัก/relay การยืนยันตัวตน |
| `T1557.001` | Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay | เป้าหมาย: เก็บ/relay NTLM — กลไก: poison LLMNR/NBT-NS ให้เครื่องส่ง auth มาหา แล้ว relay ไป LDAP/AD CS |
| `T1558` | Steal or Forge Kerberos Tickets | เป้าหมาย: ปลอม/ขโมย ticket Kerberos — กลไก: สร้างหรือขโมย ticket เข้าถึงบริการโดยไม่ต้องรู้รหัส |
| `T1558.001` | Steal or Forge Kerberos Tickets: Golden Ticket | เป้าหมาย: ปลอม TGT ได้ทุกบัญชี — กลไก: Golden Ticket ใช้ hash ของ krbtgt (ต้อง reset krbtgt 2 รอบจึงหาย) |
| `T1558.002` | Steal or Forge Kerberos Tickets: Silver Ticket | เป้าหมาย: ปลอม ticket เฉพาะบริการ — กลไก: Silver Ticket ใช้ hash ของ service account เข้าบริการนั้นตรงๆ |
| `T1558.003` | Steal or Forge Kerberos Tickets: Kerberoasting | เป้าหมาย: ได้รหัส service account — กลไก: Kerberoasting ขอ TGS (RC4) ของ SPN แล้ว crack offline (Event 4769) |
| `T1558.004` | Steal or Forge Kerberos Tickets: AS-REP Roasting | เป้าหมาย: ได้รหัสบัญชีไม่มี pre-auth — กลไก: AS-REP Roasting ขอ AS-REP ของบัญชีที่ปิด pre-auth แล้ว crack |
| `T1558.005` | Steal or Forge Kerberos Tickets: Ccache Files | เป้าหมาย: ได้ ticket จากเครื่อง Linux — กลไก: ขโมยไฟล์ ccache ของเครื่องที่ join domain |
| `T1606.002` | Forge Web Credentials: SAML Tokens | เป้าหมาย: ปลอม session cloud — กลไก: Golden SAML ปลอม SAML token ด้วย key ของ AD FS |
| `T1621` | Multi-Factor Authentication Request Generation | เป้าหมาย: ให้เหยื่อกดอนุมัติ MFA — กลไก: ส่งคำขอ MFA ซ้ำๆ (MFA fatigue) จนผู้ใช้กดยอมรับ |
| `T1649` | Steal or Forge Authentication Certificates | เป้าหมาย: ปลอมตัวด้วย cert — กลไก: abuse AD CS (ESC1-ESC13)/Golden Certificate ออก cert แทนบัญชีอื่น (Event 4886/4887) |

## Discovery (TA0007)

*เกือบทั้งหมดคือ LDAP query ที่ถูกต้องตาม protocol ทำได้ด้วยสิทธิ์ user ธรรมดา*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1016` | System Network Configuration Discovery | เป้าหมาย: รู้ค่าเครือข่าย — กลไก: อ่าน config IP/DNS/route ของเครื่อง |
| `T1018` | Remote System Discovery | เป้าหมาย: รู้เครื่องในเครือข่าย — กลไก: enumerate host จาก AD/DNS เพื่อวางแผน lateral movement |
| `T1033` | System Owner/User Discovery | เป้าหมาย: หา session ของ DA — กลไก: หาว่าผู้ใช้สิทธิ์สูงล็อกอินอยู่เครื่องไหน (แกนของ BloodHound) |
| `T1040` | Network Sniffing | เป้าหมาย: ดักข้อมูล auth บนสาย — กลไก: sniff NTLM/LDAP cleartext ที่วิ่งในเครือข่าย |
| `T1046` | Network Service Discovery | เป้าหมาย: รู้บริการที่เปิด — กลไก: สแกนพอร์ต/บริการเพื่อหาเป้าโจมตี |
| `T1049` | System Network Connections Discovery | เป้าหมาย: รู้การเชื่อมต่อ — กลไก: ดู session/connection ปัจจุบันของเครื่อง |
| `T1069` | Permission Groups Discovery | เป้าหมาย: รู้กลุ่มสิทธิ์ — กลไก: query สมาชิกของกลุ่มเพื่อหาเป้าหมายสิทธิ์สูง |
| `T1069.002` | Permission Groups Discovery: Domain Groups | เป้าหมาย: map สิทธิ์ในโดเมน — กลไก: LDAP query หากลุ่ม domain และสมาชิก (ลายเซ็น BloodHound) |
| `T1087` | Account Discovery | เป้าหมาย: รู้รายชื่อบัญชี — กลไก: enumerate บัญชีเพื่อวางแผน spray/หาเป้า |
| `T1087.002` | Account Discovery: Domain Account | เป้าหมาย: ได้รายชื่อ domain account — กลไก: LDAP query ด้วยสิทธิ์ user ธรรมดา (ถูกต้องตาม protocol จึงแยกยาก) |
| `T1135` | Network Share Discovery | เป้าหมาย: หา share สำคัญ — กลไก: enumerate SYSVOL/NETLOGON/admin share หา credential/ไฟล์ |
| `T1201` | Password Policy Discovery | เป้าหมาย: รู้ lockout threshold — กลไก: อ่าน password policy ก่อน spray เพื่อไม่ให้บัญชีโดนล็อก |
| `T1482` | Domain Trust Discovery | เป้าหมาย: หาเส้นทางข้าม forest — กลไก: enumerate trust relationship ของโดเมน |
| `T1615` | Group Policy Discovery | เป้าหมาย: เข้าใจ GPO — กลไก: อ่าน Group Policy เพื่อหา misconfig/ช่องสั่งงาน |
| `T1652` | Device Driver Discovery | เป้าหมาย: หา driver ของ EDR — กลไก: enumerate driver ก่อนทำ BYOVD เพื่อปิดการป้องกัน |

## Lateral Movement (TA0008)

*credential ที่ได้จาก DC ใช้ต่อได้ทั้งโดเมนทันที*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1021` | Remote Services | เป้าหมาย: ย้ายไปเครื่องอื่น — กลไก: ใช้บริการ remote ที่ถูกต้องด้วย credential ที่ได้มา |
| `T1021.001` | Remote Services: Remote Desktop Protocol | เป้าหมาย: เข้าควบคุมหน้าจอ — กลไก: RDP เข้าเครื่องด้วยบัญชีที่ขโมยมา (Logon Type 10) |
| `T1021.002` | Remote Services: SMB/Windows Admin Shares | เป้าหมาย: รันบนเครื่องปลายทาง — กลไก: เข้าผ่าน SMB/Admin share (ADMIN$/C$) แบบ PsExec (Event 5140) |
| `T1021.003` | Remote Services: Distributed Component Object Model | เป้าหมาย: รันผ่าน DCOM — กลไก: เรียก object DCOM จากระยะไกลเพื่อรันคำสั่ง |
| `T1021.006` | Remote Services: Windows Remote Management | เป้าหมาย: รันผ่าน WinRM — กลไก: ใช้ PowerShell Remoting เข้าเครื่อง (เงียบกว่า RDP) |
| `T1072` | Software Deployment Tools | เป้าหมาย: กระจายทั้งองค์กร — กลไก: abuse SCCM/ConfigMgr ที่ผูกกับ AD ส่ง payload |
| `T1210` | Exploitation of Remote Services | เป้าหมาย: ย้ายผ่านช่องโหว่ — กลไก: exploit บริการ remote ของเครื่องปลายทาง |
| `T1534` | Internal Spearphishing | เป้าหมาย: แพร่ภายในองค์กร — กลไก: ส่ง phishing จากบัญชีภายในที่ยึดได้ (ดูน่าเชื่อถือ) |
| `T1550` | Use Alternate Authentication Material | เป้าหมาย: ใช้วัสดุ auth ทางเลือก — กลไก: ใช้ hash/ticket แทนรหัสผ่านเพื่อ authenticate |
| `T1550.002` | Use Alternate Authentication Material: Pass the Hash | เป้าหมาย: เข้าโดยไม่รู้รหัส — กลไก: Pass the Hash ใช้ NTLM hash authenticate ตรงๆ (Logon Type 9) |
| `T1550.003` | Use Alternate Authentication Material: Pass the Ticket | เป้าหมาย: เข้าด้วย ticket ที่มี — กลไก: Pass the Ticket/overpass-the-hash ใช้ Kerberos ticket ที่ขโมยมา |
| `T1563.002` | Remote Service Session Hijacking: RDP Hijacking | เป้าหมาย: ขี่ session ที่มีอยู่ — กลไก: hijack RDP session ของ DA ที่ยังค้างอยู่ |
| `T1570` | Lateral Tool Transfer | เป้าหมาย: ส่งเครื่องมือข้ามเครื่อง — กลไก: คัดลอก tool/payload ไปเครื่องปลายทางในเครือข่าย |

## Stealth (TA0005)

*TA0005 เดิมชื่อ Defense Evasion — ระบบป้องกันยังทำงานปกติ แต่พฤติกรรมกลืนไปกับของจริง*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1006` | Direct Volume Access | เป้าหมาย: เลี่ยง file lock/monitor — กลไก: อ่าน volume ระดับ raw/VSS คัดลอก NTDS.dit ขณะ AD DS ทำงาน |
| `T1014` | Rootkit | เป้าหมาย: ซ่อนตัวระดับ kernel — กลไก: rootkit ปิดบัง process/ไฟล์/การเชื่อมต่อ |
| `T1027` | Obfuscated Files or Information | เป้าหมาย: หลบการวิเคราะห์ — กลไก: obfuscate/encode payload ให้ signature จับยาก |
| `T1036` | Masquerading | เป้าหมาย: กลืนกับของจริง — กลไก: ตั้งชื่อ/วางไฟล์ให้ดูเหมือน component ที่ถูกต้อง |
| `T1036.004` | Masquerading: Masquerade Task or Service | เป้าหมาย: ซ่อน task/service — กลไก: ตั้งชื่อ task/service ให้เหมือนของระบบ |
| `T1036.005` | Masquerading: Match Legitimate Resource Name or Location | เป้าหมาย: ปลอมตำแหน่ง/ชื่อ — กลไก: วางไฟล์ในพาธหรือใช้ชื่อเดียวกับ resource ที่ถูกต้อง |
| `T1036.010` | Masquerading: Masquerade Account Name | เป้าหมาย: ซ่อนบัญชีปลอม — กลไก: ตั้งชื่อบัญชีให้เหมือน service account จริงจนแยกไม่ออก |
| `T1070` | Indicator Removal | เป้าหมาย: ลบร่องรอย — กลไก: ลบ artifact/log บนเครื่องเพื่อขัดขวางการสืบสวน |
| `T1070.003` | Indicator Removal: Clear Command History | เป้าหมาย: ลบประวัติคำสั่ง — กลไก: เคลียร์ command history ของ shell |
| `T1070.004` | Indicator Removal: File Deletion | เป้าหมาย: ลบไฟล์หลักฐาน — กลไก: ลบ tool/payload/log ที่ทิ้งไว้ |
| `T1070.006` | Indicator Removal: Timestomp | เป้าหมาย: ปลอมเวลาไฟล์ — กลไก: timestomp แก้ timestamp ให้หลบ timeline analysis |
| `T1070.009` | Indicator Removal: Clear Persistence | เป้าหมาย: ลบกลไกคงอยู่ — กลไก: เคลียร์ร่องรอย persistence หลังใช้งานเสร็จ |
| `T1078.002` | Valid Accounts: Domain Accounts | เป้าหมาย: เข้าโดเมนด้วยตัวตนถูกต้อง — กลไก: ล็อกอินด้วย domain account ที่ขโมยมา ทำให้ traffic ดูปกติ (ทางเข้าอันดับ 1) |
| `T1134` | Access Token Manipulation | เป้าหมาย: ยกสิทธิ์ด้วย token — กลไก: ขโมย/ปลอม access token ของ process สิทธิ์สูงมาสวมรอย |
| `T1134.005` | Access Token Manipulation: SID-History Injection | เป้าหมาย: ได้สิทธิ์ DA แบบแฝง — กลไก: ฝัง SID ของกลุ่มสิทธิ์สูงใน SID-History ของบัญชีธรรมดา |
| `T1202` | Indirect Command Execution | เป้าหมาย: รันเลี่ยงการตรวจ — กลไก: เรียกคำสั่งทางอ้อมผ่าน utility อื่น |
| `T1211` | Exploitation for Stealth | เป้าหมาย: ปิดการตรวจจับผ่านช่องโหว่ — กลไก: exploit เพื่อหลบ/ทำให้ sensor ไม่เห็น |
| `T1216` | System Script Proxy Execution | เป้าหมาย: รันผ่าน script ที่เชื่อถือ — กลไก: ใช้ signed script host proxy การรัน |
| `T1218.005` | System Binary Proxy Execution: Mshta | เป้าหมาย: รันเลี่ยง allowlist — กลไก: ใช้ mshta.exe รัน HTA/สคริปต์ |
| `T1218.011` | System Binary Proxy Execution: Rundll32 | เป้าหมาย: รันเลี่ยง allowlist — กลไก: ใช้ rundll32.exe รัน DLL/สคริปต์ |
| `T1218.014` | System Binary Proxy Execution: MMC | เป้าหมาย: รันเลี่ยง allowlist — กลไก: ใช้ mmc.exe proxy การรัน |
| `T1497` | Virtualization/Sandbox Evasion | เป้าหมาย: หลบ sandbox — กลไก: ตรวจว่าอยู่ใน VM/analysis แล้วหยุดทำงาน |
| `T1564.002` | Hide Artifacts: Hidden Users | เป้าหมาย: ซ่อนบัญชี — กลไก: ตั้งค่าให้บัญชีผู้โจมตีไม่แสดงในหน้า logon |
| `T1574.001` | Hijack Execution Flow: DLL | เป้าหมาย: รันโค้ดแฝง — กลไก: วาง DLL ปลอมให้โปรแกรมที่เชื่อถือโหลด (DLL search-order hijack) |

## Defense Impairment (TA0112)

*TA0112 tactic ใหม่ใน v19 — ผู้โจมตีทำลายระบบป้องกันตรงๆ ต้องตรวจจับด้วย 'การขาดหายของ telemetry'*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1112` | Modify Registry | เป้าหมาย: คงอยู่/ปิด audit — กลไก: แก้ registry ฝัง config หรือปิดการป้องกัน (เช่น LSA protection) |
| `T1207` | Rogue Domain Controller | เป้าหมาย: เขียน directory เลี่ยง audit — กลไก: Rogue DC/DCShadow ปลอมเป็น DC แล้ว push เปลี่ยนแปลงโดยไม่ผ่าน log ปกติ |
| `T1222` | File and Directory Permissions Modification | เป้าหมาย: เปิดช่องผ่านสิทธิ์ไฟล์ — กลไก: แก้ permission ของไฟล์/object เพื่อเข้าถึงหรือซ่อน |
| `T1222.001` | File and Directory Permissions Modification: Windows Permissions | เป้าหมาย: ยึดผ่าน ACL — กลไก: abuse DACL (AdminSDHolder/ACL บน domain object/RBCD) ให้ตัวเองมีสิทธิ์ |
| `T1484` | Domain or Tenant Policy Modification | เป้าหมาย: ยกสิทธิ์ผ่านนโยบาย — กลไก: แก้ GPO/trust เพื่อสั่งงานหรือออก token ที่โดเมนเชื่อ |
| `T1484.001` | Domain or Tenant Policy Modification: Group Policy Modification | เป้าหมาย: ควบคุมทั้งโดเมน — กลไก: แก้ GPO เดียวเพื่อสั่งรัน/ตั้ง scheduled task ทุกเครื่องในขอบเขต |
| `T1484.002` | Domain or Tenant Policy Modification: Trust Modification | เป้าหมาย: ปลอมความเชื่อถือข้ามโดเมน — กลไก: แก้ trust/federation ให้ยอมรับ token ที่ผู้โจมตีออกเอง |
| `T1553` | Subvert Trust Controls | เป้าหมาย: ทำให้ของปลอมถูกเชื่อ — กลไก: แก้กลไก trust control (code signing/cert) |
| `T1553.002` | Subvert Trust Controls: Code Signing | เป้าหมาย: ให้ไฟล์ดูถูกเซ็น — กลไก: ปลอม/abuse code signing |
| `T1553.004` | Subvert Trust Controls: Install Root Certificate | เป้าหมาย: ให้ cert ปลอมถูกเชื่อ — กลไก: ยัด root CA ปลอมเข้า NTAuth/trust store |
| `T1553.006` | Subvert Trust Controls: Code Signing Policy Modification | เป้าหมาย: ลดการบังคับลายเซ็น — กลไก: แก้นโยบาย code signing ให้รันโค้ดไม่เซ็นได้ |
| `T1556` | Modify Authentication Process | เป้าหมาย: ควบคุมกระบวนการ auth — กลไก: แทรก/แก้กลไกยืนยันตัวตนให้ยอมรับ credential ผู้โจมตีหรือดัก plaintext |
| `T1556.001` | Modify Authentication Process: Domain Controller Authentication | เป้าหมาย: รับ master password บน DC — กลไก: Skeleton Key แก้ LSASS บน DC ให้ทุกบัญชีล็อกอินด้วยรหัสเดียว |
| `T1556.002` | Modify Authentication Process: Password Filter DLL | เป้าหมาย: ดักรหัสตอนเปลี่ยน — กลไก: Password Filter DLL อ่าน plaintext ขณะผู้ใช้ตั้งรหัสใหม่ |
| `T1556.005` | Modify Authentication Process: Reversible Encryption | เป้าหมาย: ถอดรหัสกลับได้ — กลไก: เปิด reversible encryption บนบัญชี ทำให้ได้ plaintext จากฐานข้อมูล |
| `T1556.006` | Modify Authentication Process: Multi-Factor Authentication | เป้าหมาย: ลดทอน MFA — กลไก: แก้กระบวนการ auth ให้ข้าม/ปิด MFA ของบัญชีเป้าหมาย |
| `T1556.007` | Modify Authentication Process: Hybrid Identity | เป้าหมาย: ปลอม token ระดับ federation — กลไก: ขโมย token-signing key ของ AD FS / แทรก Azure AD Connect/PTA |
| `T1556.008` | Modify Authentication Process: Network Provider DLL | เป้าหมาย: ดัก credential — กลไก: ลงทะเบียน Network Provider DLL ให้รับ credential ตอน logon |
| `T1556.009` | Modify Authentication Process: Conditional Access Policies | เป้าหมาย: เปิดช่องให้ตัวเอง — กลไก: แก้ Conditional Access Policy (Entra) ยกเว้นเงื่อนไขกับบัญชีผู้โจมตี |
| `T1600` | Weaken Encryption | เป้าหมาย: ลดความแข็งแรง crypto — กลไก: แก้ให้ใช้การเข้ารหัสที่อ่อนลง |
| `T1685` | Disable or Modify Tools | เป้าหมาย: ปิดการป้องกัน — กลไก: ฆ่า/แก้ EDR/AV/logging (รวม BYOVD ใช้ driver มีช่องโหว่) |
| `T1685.001` | Disable or Modify Tools: Disable or Modify Windows Event Log | เป้าหมาย: ตัด telemetry — กลไก: ปิด/แก้ Windows Event Log ให้หยุดบันทึก |
| `T1685.003` | Disable or Modify Tools: Modify or Spoof Tool UI | เป้าหมาย: ปิดบังการแจ้งเตือน — กลไก: แก้/ปลอม UI ของ security tool ให้ดูเหมือนปกติ |
| `T1685.005` | Disable or Modify Tools: Clear Windows Event Logs | เป้าหมาย: ลบหลักฐาน auth — กลไก: ล้าง Windows Security log ทั้งองค์กร (Event 1102) |
| `T1686` | Disable or Modify System Firewall | เป้าหมาย: เปิดทางเครือข่าย — กลไก: ปิด/แก้ firewall เพื่อให้ traffic ผู้โจมตีผ่าน |
| `T1686.003` | Disable or Modify System Firewall: Windows Host Firewall | เป้าหมาย: เปิดทางบน host — กลไก: ปิด/แก้ Windows host firewall |
| `T1687` | Exploitation for Defense Impairment | เป้าหมาย: ทำลายการป้องกันผ่านช่องโหว่ — กลไก: exploit ตัว security component เพื่อปิดการทำงาน |
| `T1688` | Safe Mode Boot | เป้าหมาย: บูตเลี่ยง EDR — กลไก: บังคับเข้า Safe Mode ที่ security tool ไม่สตาร์ท |
| `T1689` | Downgrade Attack | เป้าหมาย: บังคับโหมดอ่อนแอ — กลไก: downgrade ให้ใช้ RC4/NTLMv1 ที่โจมตีง่ายกว่า |
| `T1690` | Prevent Command History Logging | เป้าหมาย: ซ่อนคำสั่งที่รัน — กลไก: ปิด command history logging ของ shell |

## Collection (TA0009)

*DC ไม่ควรเก็บข้อมูลธุรกิจ — ของที่ถูกเก็บคือ NTDS.dit, SYSVOL, registry hive*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1005` | Data from Local System | เป้าหมาย: เก็บข้อมูลจากเครื่อง — กลไก: รวบรวม NTDS.dit/SYSVOL/registry hive จาก local |
| `T1039` | Data from Network Shared Drive | เป้าหมาย: เก็บจาก share — กลไก: ดึงข้อมูลจาก network share |
| `T1056.001` | Input Capture: Keylogging | เป้าหมาย: ดักรหัสที่พิมพ์ — กลไก: keylogger บันทึกการพิมพ์ (เน้น session RDP ของ admin) |
| `T1074.001` | Data Staged: Local Data Staging | เป้าหมาย: พักข้อมูลก่อนส่งออก — กลไก: stage ไฟล์ไว้ที่ local ก่อน exfiltrate |
| `T1119` | Automated Collection | เป้าหมาย: เก็บอัตโนมัติ — กลไก: ใช้ script ไล่เก็บข้อมูลตามเงื่อนไข |
| `T1557.001` | Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay | เป้าหมาย: เก็บ/relay NTLM — กลไก: poison LLMNR/NBT-NS ให้เครื่องส่ง auth มาหา แล้ว relay ไป LDAP/AD CS |
| `T1560` | Archive Collected Data | เป้าหมาย: เตรียมส่งออก — กลไก: บีบอัด/เข้ารหัสข้อมูลที่เก็บเพื่อย่อขนาด/ซ่อน |

## Command and Control (TA0011)

*DC มักเป็น DNS server ขององค์กร ทำให้ DNS tunneling กลืนได้ดีเป็นพิเศษ*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1071.001` | Application Layer Protocol: Web Protocols | เป้าหมาย: C2 ผ่านเว็บ — กลไก: ใช้ HTTP/HTTPS กลืนกับ traffic เว็บ |
| `T1071.004` | Application Layer Protocol: DNS | เป้าหมาย: C2 กลืน traffic — กลไก: tunnel ผ่าน DNS (DC มักเป็น DNS server จึงดูปกติ) |
| `T1090` | Proxy | เป้าหมาย: ซ่อนต้นทาง — กลไก: ส่ง traffic ผ่าน proxy/relay |
| `T1105` | Ingress Tool Transfer | เป้าหมาย: นำ tool เข้ามา — กลไก: ดาวน์โหลด payload/tool เพิ่มเข้าสู่เครื่อง |
| `T1205` | Traffic Signaling | เป้าหมาย: ปลุก C2 แบบซ่อน — กลไก: ใช้ traffic signaling (port knocking) เปิดช่องเมื่อถึงสัญญาณ |
| `T1219` | Remote Access Tools | เป้าหมาย: ควบคุมระยะไกล — กลไก: ติดตั้ง remote access tool (RMM) ใช้เป็นช่องควบคุม |
| `T1572` | Protocol Tunneling | เป้าหมาย: ซ่อน C2 ใน protocol — กลไก: tunnel ข้อมูลภายใน protocol ที่อนุญาต |

## Exfiltration (TA0010)

*ปริมาณข้อมูลไม่มาก (ไฟล์เดียวคือ NTDS.dit) ทำให้ threshold แบบ volume-based มักไม่จับ*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1030` | Data Transfer Size Limits | เป้าหมาย: เลี่ยง threshold ปริมาณ — กลไก: แบ่งส่งทีละน้อยให้ต่ำกว่าเกณฑ์ตรวจจับ |
| `T1041` | Exfiltration Over C2 Channel | เป้าหมาย: ส่งข้อมูลออกผ่าน C2 — กลไก: exfiltrate ผ่านช่อง C2 ที่มีอยู่ |
| `T1048` | Exfiltration Over Alternative Protocol | เป้าหมาย: ส่งออกทาง protocol อื่น — กลไก: ใช้ช่องนอก C2 (FTP/DNS) ส่งข้อมูล |
| `T1567` | Exfiltration Over Web Service | เป้าหมาย: ส่งออกผ่านบริการเว็บ — กลไก: อัปโหลดไป cloud/เว็บที่ดูถูกต้อง |

## Impact (TA0040)

*blast radius ระดับองค์กร ไม่ใช่ระดับเครื่อง*

| ID | Technique | หมายเหตุ |
|---|---|---|
| `T1485` | Data Destruction | เป้าหมาย: ทำลายข้อมูล — กลไก: ลบ/ทำลายข้อมูลถาวร |
| `T1486` | Data Encrypted for Impact | เป้าหมาย: เรียกค่าไถ่ — กลไก: เข้ารหัสข้อมูล มักกระจายทั้งองค์กรผ่าน GPO/PsExec จาก DC |
| `T1489` | Service Stop | เป้าหมาย: ทำให้ธุรกิจล่ม — กลไก: หยุดบริการสำคัญ (หยุด AD DS = ทั้งโดเมนใช้ไม่ได้) |
| `T1490` | Inhibit System Recovery | เป้าหมาย: กันการกู้คืน — กลไก: ลบ shadow copy/ปิด WinRE ให้ย้อนกลับไม่ได้ |
| `T1499` | Endpoint Denial of Service | เป้าหมาย: ทำให้บริการไม่ตอบสนอง — กลไก: ถล่ม resource ของ endpoint |
| `T1531` | Account Access Removal | เป้าหมาย: ขัดขวาง IR — กลไก: ล็อก/ปิดบัญชีผู้ดูแลเพื่อกันการตอบสนองเหตุ |
| `T1561.001` | Disk Wipe: Disk Content Wipe | เป้าหมาย: ลบข้อมูลในดิสก์ — กลไก: wipe เนื้อหาในดิสก์ |
| `T1561.002` | Disk Wipe: Disk Structure Wipe | เป้าหมาย: ทำให้บูตไม่ได้ — กลไก: ทำลายโครงสร้างดิสก์ (MBR/partition) |
| `T1565.001` | Data Manipulation: Stored Data Manipulation | เป้าหมาย: บิดเบือนข้อมูล — กลไก: แก้ attribute/ข้อมูลใน directory ให้ผิดไปจากจริง |

---

## Technique ที่มีเฉพาะใน AD

ตัวที่ไม่มีความหมายเลยถ้าไม่มี Active Directory — ถ้าจะเริ่มทำ detection ที่ไหน เริ่มที่นี่

| ID | Technique |
|---|---|
| `T1003` | OS Credential Dumping |
| `T1003.003` | OS Credential Dumping: NTDS |
| `T1003.006` | OS Credential Dumping: DCSync |
| `T1006` | Direct Volume Access |
| `T1021` | Remote Services |
| `T1021.002` | Remote Services: SMB/Windows Admin Shares |
| `T1036.010` | Masquerading: Masquerade Account Name |
| `T1068` | Exploitation for Privilege Escalation |
| `T1069` | Permission Groups Discovery |
| `T1069.002` | Permission Groups Discovery: Domain Groups |
| `T1071.004` | Application Layer Protocol: DNS |
| `T1078.002` | Valid Accounts: Domain Accounts |
| `T1087` | Account Discovery |
| `T1087.002` | Account Discovery: Domain Account |
| `T1098` | Account Manipulation |
| `T1098.007` | Account Manipulation: Additional Local or Domain Groups |
| `T1110.003` | Brute Force: Password Spraying |
| `T1134.005` | Access Token Manipulation: SID-History Injection |
| `T1136.002` | Create Account: Domain Account |
| `T1187` | Forced Authentication |
| `T1207` | Rogue Domain Controller |
| `T1222` | File and Directory Permissions Modification |
| `T1222.001` | File and Directory Permissions Modification: Windows Permissions |
| `T1482` | Domain Trust Discovery |
| `T1484` | Domain or Tenant Policy Modification |
| `T1484.001` | Domain or Tenant Policy Modification: Group Policy Modification |
| `T1484.002` | Domain or Tenant Policy Modification: Trust Modification |
| `T1486` | Data Encrypted for Impact |
| `T1489` | Service Stop |
| `T1490` | Inhibit System Recovery |
| `T1531` | Account Access Removal |
| `T1550.002` | Use Alternate Authentication Material: Pass the Hash |
| `T1550.003` | Use Alternate Authentication Material: Pass the Ticket |
| `T1552.006` | Unsecured Credentials: Group Policy Preferences |
| `T1556` | Modify Authentication Process |
| `T1556.001` | Modify Authentication Process: Domain Controller Authentication |
| `T1556.002` | Modify Authentication Process: Password Filter DLL |
| `T1556.005` | Modify Authentication Process: Reversible Encryption |
| `T1556.007` | Modify Authentication Process: Hybrid Identity |
| `T1557` | Adversary-in-the-Middle |
| `T1557.001` | Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay |
| `T1558` | Steal or Forge Kerberos Tickets |
| `T1558.001` | Steal or Forge Kerberos Tickets: Golden Ticket |
| `T1558.002` | Steal or Forge Kerberos Tickets: Silver Ticket |
| `T1558.003` | Steal or Forge Kerberos Tickets: Kerberoasting |
| `T1558.004` | Steal or Forge Kerberos Tickets: AS-REP Roasting |
| `T1606.002` | Forge Web Credentials: SAML Tokens |
| `T1615` | Group Policy Discovery |
| `T1649` | Steal or Forge Authentication Certificates |
| `T1685.001` | Disable or Modify Tools: Disable or Modify Windows Event Log |
| `T1685.005` | Disable or Modify Tools: Clear Windows Event Logs |

---

## Detection: Event ID ที่ควรเก็บ

เรียงตามความคุ้มค่าในการลงทุน (ผลตอบแทนสูง / effort ต่ำ อยู่บน)

| Event ID / แหล่ง | สิ่งที่มองหา | Technique |
|---|---|---|
| `4662` | Access to AD object พร้อม replication GUID `1131f6aa-` / `1131f6ad-` / `89e95b76-` จาก principal ที่ไม่ใช่ DC | T1003.006 |
| `4769` | TGS request ที่ encryption type = RC4 (0x17) ยิงถี่หลาย SPN | T1558.003 |
| `4768` | AS-REQ ที่ไม่มี pre-authentication | T1558.004 |
| `5136 / 5137 / 5141` | Directory Service Changes — **ไม่ได้เปิดมาโดย default** ต้องตั้ง audit เพิ่ม | T1207, T1484.001 |
| `4728 / 4732 / 4756` | เพิ่มสมาชิกเข้ากลุ่มสิทธิ์สูง — ควร alert ทุกครั้ง | T1098.007 |
| `4886 / 4887` | AD CS certificate request/issue ที่ SAN มี UPN ของ account อื่น | T1649 |
| `1102 / 517` | Audit log ถูกล้าง | T1685.005 |
| `4616` | System time เปลี่ยน | T1070.006 |
| `1644 / ETW` | LDAP query ปริมาณมากจาก workstation — ลายเซ็นของ BloodHound/SharpHound | T1087.002, T1069.002, T1482 |
| `4624 / 4625` | Logon type 3 จาก host เดียวไปหลายเป้า / spray pattern | T1110.003, T1550.002 |
| `7045 / 4697` | ติดตั้ง service ใหม่บน DC | T1543.003, T1569.002 |
| `File/GPO` | การเปลี่ยนแปลงใน SYSVOL, GPO version bump, object ใหม่ใน Configuration partition | T1484.001, T1207 |

**Defense Impairment (TA0112) ต้องเพิ่มใหม่** — ส่วนใหญ่องค์กรยังไม่มี:

- EDR agent heartbeat monitoring + alert เมื่อ beacon ขาด
- Log volume baseline ต่อ source + alert เมื่อปริมาณตกฮวบ
- Driver load ของ vulnerable signed driver (cross-ref กับ LOLDrivers)
- `auditd` / audit policy configuration change

---

## ช่องว่างของ ATT&CK: เทคนิคที่ไม่มี ID ของตัวเอง

เทคนิคที่พบจริงในการโจมตี AD แต่ ATT&CK ยัง map ลงเทคนิคที่กว้างกว่า — **ไม่มี ID ไม่ได้แปลว่าไม่มีความเสี่ยง**

| เทคนิคจริง | Map ลง | หมายเหตุ |
|---|---|---|
| RBCD (Resource-Based Constrained Delegation) | `T1222.001 + T1550.003` | เขียน `msDS-AllowedToActOnBehalfOfOtherIdentity` |
| Unconstrained Delegation abuse | `T1187 + T1550.003` | คู่กับ printer bug / PetitPotam |
| AdminSDHolder / ACL backdoor | `T1222.001` | ACL ที่ propagate กลับมาทุก 60 นาที |
| DSRM account abuse | `T1078.003 + T1112` | ต้องแก้ registry ให้ DSRM logon ผ่าน network ได้ |
| GPO immediate scheduled task | `T1484.001 + T1053.005` | ช่องทางกระจาย payload ที่นิยมที่สุด |
| Shadow Credentials (msDS-KeyCredentialLink) | `T1098 + T1649` | ยัด key เข้า attribute แล้วขอ TGT ด้วย PKINIT |
| sIDHistory ข้าม forest | `T1134.005` | ต้องปิด SID filtering จึงใช้ได้ |

---

## ข้อจำกัดและข้อควรระวัง

1. **ATT&CK ไม่มี "AD matrix" แยก** — AD on-prem อยู่ใต้ platform `Windows` ส่วน Entra ID อยู่ใต้ `Identity Provider` ถ้าเป็น hybrid ต้อง filter สองอันรวมกัน
2. **v19 เป็นเฟสแรก** — MITRE ระบุว่าคำอธิบาย technique, การปรับ scope และการ deprecate เพิ่มเติมจะมาในรีลีสต่อไป ควร pin เวอร์ชันไว้ในเอกสารทุกฉบับ
3. **การ remap ต้องดูที่เจตนา ไม่ใช่ string match** — คำถามคือ "rule นี้ยิงเพราะผู้โจมตีซ่อนตัว หรือเพราะเขาพัง sensor?" คำตอบจะบอกว่าไป Stealth หรือ Defense Impairment
4. **การ migrate ครึ่งๆ กลางๆ แย่กว่าไม่ migrate เลย** — rule ที่ยังใช้ ID เก่าจะยังยิงตรง event แต่จะหายไปจาก coverage report ที่ filter ด้วย tactic ใหม่
5. **persistence ระดับโดเมนล้างไม่ออกด้วยการ rebuild DC** — T1207, T1556.001, T1558.001, T1484.002 ฝังอยู่ใน directory หรือ key material ต้อง reset `krbtgt` สองรอบ หรือในกรณีหนักต้อง rebuild forest

---

## ไฟล์ที่เกี่ยวข้อง

- `ad-attack-surface-attack-v19.json` — ATT&CK Navigator layer (schema 4.5) เปิดที่ `mitre-attack.github.io/attack-navigator` → Open Existing Layer → Upload from local

## อ้างอิง

- MITRE ATT&CK Enterprise Matrix — <https://attack.mitre.org/matrices/enterprise/>
- ATT&CK v19 release notes — <https://attack.mitre.org/resources/updates/>
- Defense Evasion split crosswalk (CSV) — <https://attack.mitre.org/docs/subtechniques/de-split-crosswalk.csv>
- v18.1 → v19.0 detailed changelog — <https://attack.mitre.org/docs/changelogs/v18.1-v19.0/changelog-detailed.html>
