---
threat_name: Kerberoasting & AS-REP Roasting
technique_ids: ["T1558.003", "T1558.004"]
severity: High
source_doc: Kerberoasting_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

> ระบบเปลี่ยนเป็น 5 phase (NIST SP 800-61) แล้ว — Preparation และ Detection & Analysis ย้ายไปอยู่ใต้หัวข้อ Phase ด้านล่าง
> ส่วนนี้เหลือเฉพาะบริบทที่ไม่ใช่ขั้นตอนตอบสนอง จึงไม่ถูก `01_ingest.py` ดึงเข้า ChromaDB

**Scenario:** ผู้โจมตีที่มี domain user ธรรมดาขอ TGS ของทุกบัญชีที่มี SPN (Rubeus `kerberoast`, impacket `GetUserSPNs.py`) หรือขอ AS-REP ของบัญชีที่ปิด pre-auth (`GetNPUsers.py`, Rubeus `asreproast`) แล้วนำไปแครกออฟไลน์ด้วย hashcat (mode 13100 / 18200) — ไม่มี failed logon ให้เห็นเลย

**Lessons learned:** service account ใดยังใช้รหัสสั้น/ไม่เคยหมุน, ทำไมยังรองรับ RC4, ใครตั้ง DONT_REQUIRE_PREAUTH และทำไม

**Improvements ที่ควรผลักดันต่อ:** ย้าย service account เป็น gMSA, บังคับ AES-only, honeypot SPN account สำหรับจับ kerberoast, audit SPN รายไตรมาส

## Phase: preparation
### Sub: incident_readiness [T1558.003, T1558.004]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: DC ทุกตัวบันทึก Event 4768/4769 อยู่ ("Audit Kerberos Service Ticket Operations") และเข้าถึง log ช่วงเวลาที่สงสัยได้, มี EDR/Sysmon บนเครื่องต้นทางที่ส่งคำขอ และ PowerShell AD module สำหรับดึงข้อมูลบัญชี
- มี **รายการบัญชีที่มี SPN และบัญชี DONT_REQUIRE_PREAUTH** พร้อมสิทธิ์ของแต่ละบัญชีและ **Application Owner ที่ต้องประสานก่อน reset** (reset แล้วบริการอาจล่ม)
- ยืนยันผู้มีสิทธิ์: AD Admin พร้อมลดสิทธิ์/reset service account และมี gMSA infrastructure (KDS root key) ถ้าจะย้ายบัญชีใน Eradication

### Sub: team_and_communication [T1558.003, T1558.004]
- ทีม: Incident Commander, AD Admin (reset รหัส service account/ลบ SPN), SOC Analyst (hunt 4769), Application Owner ของ service ที่ใช้บัญชีเป้าหมาย (ประสานการเปลี่ยนรหัสไม่ให้ระบบล่ม)

## Phase: detection_analysis
### Sub: roasting_activity_analysis [T1558.003, T1558.004]
- ยืนยัน pattern จาก **Event 4769**: บัญชีเดียวขอ TGS หลาย SPN ในเวลาสั้นด้วย `TicketEncryptionType` 0x17 (RC4) ทั้งที่โดเมนรองรับ AES, และ **Event 4768 ที่ PreAuthType 0** (AS-REP roasting) — ตัด false positive จาก scanner/แอปเก่าที่รู้จัก
- หา **process ต้นเหตุบนเครื่องต้นทาง**: Sysmon 1/Event 4688 และ PowerShell 4104 ของ Rubeus `kerberoast`/`asreproast`, impacket `GetUserSPNs.py`/`GetNPUsers.py`, `Invoke-Kerberoast`, LDAP query `servicePrincipalName=*` จาก workstation (Event 1644 ถ้าเปิด) และไฟล์ผลลัพธ์เช่น `hashes.kerberoast`
- ตรวจว่า **บัญชีต้นทางเป็นผู้ใช้จริงหรือถูกยึด** (4624 ต้นทาง, เวลา, เครื่องที่ใช้ปกติ) — การ roast ต้องใช้ credential โดเมนที่ใช้งานได้

### Sub: roasted_accounts_scope [T1558.003, T1558.004]
- ดึงรายการ **service/บัญชีที่ถูกขอ ticket** จาก Event 4769/4768 ช่วงเหตุการณ์ของบัญชีต้นทาง:
  ```powershell
  Get-WinEvent -ComputerName <DC> -FilterHashtable @{LogName='Security';Id=4769;StartTime=(Get-Date).AddHours(-24)} |
    Where-Object { $_.Properties[5].Value -eq 0x17 } | Select-Object TimeCreated,@{n='Account';e={$_.Properties[0].Value}},@{n='Service';e={$_.Properties[2].Value}}
  ```
- จัดลำดับความเสี่ยง: บัญชี SPN ที่อยู่ใน Domain Admins/สิทธิ์สูง หรือรหัสไม่ได้เปลี่ยนนาน (`pwdLastSet` เก่า) หรือรองรับแค่ RC4 (`msDS-SupportedEncryptionTypes`) คือบัญชีที่ต้องถือว่าแตกแล้ว
- ตรวจว่า **บัญชีที่ถูก roast ถูกใช้ล็อกอินแล้วหรือยัง** (Event 4624 ของ service account จาก host ที่ไม่ใช่ server ปกติ) — ถ้ามี ยกระดับเป็น credential compromise และ scope lateral movement ต่อ แล้วสรุปขอบเขตส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1558.003, T1558.004]
1. **Disable บัญชีต้นทางที่ใช้ roast** และ isolate เครื่องที่รันเครื่องมือหลังเก็บ memory/EDR telemetry: `Disable-ADAccount -Identity <attacker_account>`
2. **ลดสิทธิ์ชั่วคราว** ของ service account ที่ถูก roast ที่มีสิทธิ์สูง (ถอดออกจากกลุ่ม privileged ถ้าทำได้โดยไม่กระทบบริการ) ระหว่างรอ reset ใน Eradication

### Sub: roasted_account_urgent_reset [T1558.003, T1558.004] {early}
- **reset ทันทีเฉพาะบัญชีที่ถูก roast ซึ่งสิทธิ์สูงและรหัสสั้น/เก่าหรือรองรับแค่ RC4** — ประสาน Application Owner ก่อน; บัญชีที่เหลือ reset ใน Eradication
- เหตุที่ทำใน Containment: แครกออฟไลน์อาจสำเร็จภายในไม่กี่ชั่วโมง และการลดสิทธิ์ชั่วคราวใช้ไม่ได้ถ้าบริการพึ่งสิทธิ์นั้น

## Phase: eradication
### Sub: credential_reset [T1558.003, T1558.004]
- **Reset รหัส service account ทุกตัวที่ถูก roast** เป็นรหัสสุ่มยาว 25+ ตัว (ประสาน Application Owner อัปเดตรหัสใน service/app pool/scheduled task):
  ```powershell
  Set-ADAccountPassword -Identity <svc_account> -Reset -NewPassword (Read-Host -AsSecureString)
  ```
- บัญชีที่ถูก AS-REP roast: reset รหัสและ **เปิด pre-auth กลับ**: `Set-ADAccountControl -Identity <user> -DoesNotRequirePreAuth $false`
- **บัญชีต้นทางที่ใช้ roast**: การ roast ต้องใช้ credential โดเมนที่ใช้งานได้ ถ้าไม่ใช่งาน pentest ที่ได้รับอนุมัติ ให้ถือว่าบัญชีนั้นถูกยึด — reset รหัสบัญชีนั้นด้วย

### Sub: tool_removal [T1558.003, T1558.004]
- ลบ **เครื่องมือ roast และไฟล์ผลลัพธ์** บนเครื่องต้นทางหลังเก็บเป็นหลักฐาน (Rubeus, `GetUserSPNs.py`/impacket, `Invoke-Kerberoast`, ไฟล์ hash เช่น `hashes.kerberoast`) และตรวจ persistence ที่ผู้โจมตีวางไว้ (scheduled task, service, Run key) — ถ้ายืนยันความสะอาดไม่ได้ให้ reimage ใน Recovery

### Sub: hardening [T1558.003, T1558.004]
- ย้าย service account เป็น **gMSA** (`New-ADServiceAccount`) ที่หมุนรหัสสุ่มยาว 240 ไบต์อัตโนมัติ (ค่าเริ่มต้นทุก 30 วัน) — Kerberoast แล้วแครกไม่ได้
- **ลบ SPN ที่ไม่จำเป็น** (`setspn -D <SPN> <account>`) และถอดบัญชี SPN ออกจากกลุ่ม privileged
- บังคับ **AES**: ตั้ง `msDS-SupportedEncryptionTypes` = 0x18 บนบัญชี service และ GPO "Network security: Configure encryption types allowed for Kerberos" ปิด RC4
- ค้นและปิด **DONT_REQUIRE_PREAUTH** ทั้งโดเมน: `Get-ADUser -Filter 'DoesNotRequirePreAuth -eq $true'`

## Phase: recovery
### Sub: service_restoration [T1558.003, T1558.004]
- ทดสอบว่า **บริการที่ใช้ service account ที่ reset ทำงานปกติ** (start service, ทดสอบ application) ก่อนคืนสิทธิ์ที่ถอดชั่วคราว
- คืนบัญชีต้นทาง (ถ้าเป็นผู้ใช้จริงที่ถูกยึด) หลัง reset รหัสและเครื่องผ่านการ reimage/สแกน

### Sub: validation_monitoring [T1558.003, T1558.004]
- เฝ้า **Event 4769 RC4 และ volume TGS ต่อบัญชี** ต่ออย่างน้อย 30 วัน และตั้ง **honeypot SPN account** (รหัสยาว, ไม่มีสิทธิ์) — ใครขอ TGS ของบัญชีนี้คือการ kerberoast แน่นอน
- เฝ้าการใช้รหัสเก่าของบัญชีที่ reset (Event 4625/4771 ของ service account) เพื่อยืนยันว่ารหัสที่แครกได้ใช้ไม่ได้แล้ว

### Sub: closure [T1558.003, T1558.004]
- บันทึกรายการ service account ที่ reset/ย้ายเป็น gMSA/ลบ SPN ลง incident ticket และส่งต่อบัญชีที่ยังย้ายไป gMSA ไม่ได้เป็น follow-up พร้อมกำหนดเวลา
