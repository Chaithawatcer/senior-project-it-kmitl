---
threat_name: "Unsecured Credentials (Technique Defense Guide)"
technique_ids: ["T1552", "T1552.001", "T1552.002", "T1552.004", "T1552.006"]
severity: High
source_doc: "T1552_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตี **ไม่ต้องเจาะอะไรเลย แค่อ่าน credential ที่องค์กรวางทิ้งไว้เอง** —
> GPP `cpassword` ใน SYSVOL (.006) ที่ **authenticated user ทุกคนอ่านได้** และถอดรหัสได้ทันทีเพราะ
> Microsoft เผยแพร่ AES key ไว้แล้ว, รหัสผ่านใน script/unattend.xml/config (.001), AutoAdminLogon
> และค่าใน registry (.002), private key ของ certificate/AD CS (.004) การกระทำคือ "อ่านไฟล์ที่มีสิทธิ์อ่าน"
> จึงแยกจากงานปกติยาก — การป้องกันหลักคือ **หาและลบ credential ที่วางทิ้งให้หมดก่อน** แล้ว **หมุนรหัส
> ทุกตัวที่เคยถูกเปิดเผย** (ลบไฟล์อย่างเดียวไม่พอ ถ้ารหัสยังเหมือนเดิม) และย้ายไปใช้ระบบที่ไม่ต้องเก็บ
> รหัสแบบอ่านได้ (LAPS, gMSA, vault, HSM)

> **หมายเหตุการจัดหัวข้อ:** section ที่ tag `[T1552]` คือ control ระดับครอบทั้งเทคนิค ส่วน
> `[T1552.00x]` คือ control เจาะจงตามที่เก็บ credential (SYSVOL/GPP, ไฟล์, registry, private key)
> — โครงนี้ช่วยให้ retrieval ดึงได้ถูกชั้น ไม่ว่า alert จะ map มาที่ base technique หรือลงลึกถึง sub
> (ARCHITECTURE.md หัวข้อ 4.3–4.4)

## Phase: preparation
### Sub: credential_exposure_inventory [T1552] {proactive}
- **สแกนหา credential ที่วางทิ้งเชิงรุก** ก่อนผู้โจมตีหา: SYSVOL/NETLOGON, file share ที่ทุกคนอ่านได้, deployment share (MDT/SCCM), repository ของ script — ใช้เครื่องมือชุดเดียวกับผู้โจมตี (เช่น `findstr /S /I cpassword`, Snaffler, PingCastle) จะเห็นสิ่งที่ผู้โจมตีเห็น
- กำหนด **นโยบายห้ามเก็บรหัสผ่านใน script/config/GPO** และเตรียมทางเลือก (LAPS สำหรับ local admin, gMSA สำหรับ service, secret vault สำหรับ application)

### Sub: gpp_readiness [T1552.006] {proactive}
- ตรวจว่าเครื่องที่ใช้แก้ GPO (DC/เครื่องที่มี GPMC/RSAT) ติดตั้ง **MS14-025 (KB2962486)** แล้ว — patch นี้ **กันไม่ให้สร้าง GPP password ใหม่เท่านั้น ไม่ลบของเดิม** ต้องค้น `Groups.xml`, `Services.xml`, `ScheduledTasks.xml`, `DataSources.xml`, `Drives.xml`, `Printers.xml` ที่มี `cpassword` ใน `\\<domain>\SYSVOL\<domain>\Policies\` ทุกตัว
- พิจารณาวาง **honeytoken GPP** (`cpassword` ของบัญชีล่อที่ไม่มีสิทธิ์และ deny logon) แล้ว alert เมื่อมีคนพยายามใช้บัญชีนั้น — ได้สัญญาณการ recon SYSVOL ที่ปกติจับยาก

### Sub: private_key_protection_prep [T1552.004] {proactive}
- เก็บ **private key ของ CA ใน HSM** และตั้ง certificate template ให้ **private key ห้าม export** สำหรับ certificate สิทธิ์สูง — ลดโอกาสที่ key จะอยู่ในรูปไฟล์ให้ขโมย (เชื่อมกับ T1649 Golden Certificate)
- เปิด audit การเข้าถึง key (Event 5058/5059 key file operation/migration) บน CA และ server สำคัญ

## Phase: detection_analysis
### Sub: credential_hunting_detection [T1552]
- เฝ้าการ **ค้นไฟล์จำนวนมากด้วยคำสำคัญ** (`findstr`/`Select-String` ที่มี `password`, `cpassword`, `pwd`, `connectionString`), เครื่องมือ Snaffler/SharpShares/Seatbelt และ **การอ่านไฟล์จำนวนมากจาก share ในเวลาสั้น** (Event 5145 ปริมาณผิดปกติจาก user เดียว)
- ยืนยันขอบเขต: ไฟล์/คีย์ที่ถูกอ่าน, credential ที่อยู่ในนั้นเป็นของบัญชีใด และบัญชีนั้นถูกใช้ล็อกอินหลังเวลาที่อ่านหรือไม่

### Sub: sysvol_gpp_access_detection [T1552.006]
- เฝ้า **Event 5145 บน DC ที่อ่าน `*.xml` ใต้ `SYSVOL\...\Policies\`** จากเครื่องที่ไม่ใช่ปกติ (client ปกติอ่าน GPO ผ่าน gpsvc ตามรอบ แต่การไล่อ่าน XML ทุก policy ในทีเดียวคือลายเซ็นของ Get-GPPPassword / gpp-decrypt) และ logon ของบัญชีที่อยู่ใน cpassword

### Sub: registry_credential_detection [T1552.002]
- เฝ้า `reg query` / PowerShell ที่ค้น `password` ทั้ง hive (`reg query HKLM /f password /t REG_SZ /s`) และการอ่าน `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` (`DefaultPassword`), session ของ PuTTY/WinSCP/VNC

### Sub: private_key_theft_detection [T1552.004]
- เฝ้า **การ export certificate พร้อม private key** (mimikatz `crypto::capi`/`crypto::certificates /export`, SharpDPAPI `certificates`, `certutil -exportPFX`), การอ่านไฟล์ `.pfx/.p12/.pem/.key` และไฟล์ใต้ `%APPDATA%\Microsoft\Crypto\RSA\` จาก process ที่ไม่ใช่ปกติ, รวมถึง Event 5058/5059 บน CA

## Phase: containment
### Sub: exposed_credential_containment [T1552] {reactive}
- **ถือว่า credential ทุกตัวในไฟล์ที่ถูกอ่านหลุดแล้ว** — **disable/ระงับบัญชีที่เกี่ยวข้องทันที** เริ่มจากบัญชีสิทธิ์สูงและ service account แล้ว reset ใน Eradication และเพิกถอน session ที่เปิดหลังเวลาที่ไฟล์ถูกอ่าน
- จำกัดสิทธิ์อ่านของ share/ไฟล์ที่รั่วชั่วคราว (แต่เก็บสำเนาไว้เป็นหลักฐานก่อน) และ isolate เครื่องที่ใช้ค้น credential

### Sub: undisableable_account_urgent_reset [T1552] {reactive} {early}
- บัญชีจากไฟล์ที่ถูกอ่านซึ่ง **disable ไม่ได้เพราะบริการหยุดไม่ได้**: reset รหัสทันที และประสานเจ้าของบริการอัปเดตรหัสที่ระบบปลายทาง
- เหตุที่ทำใน Containment: รหัส plaintext ในไฟล์ใช้ได้ทันที และบัญชีนี้หยุดด้วยการ disable ไม่ได้

### Sub: gpp_containment [T1552.006] {reactive}
- **บล็อกการใช้ทุกบัญชีที่อยู่ใน cpassword ทันที** (มักเป็น local admin ที่ตั้งเหมือนกันทุกเครื่อง → ผู้โจมตีใช้ Pass-the-Hash/ล็อกอินได้ทั้ง fleet): disable บัญชี domain/service และปิด network logon ของ local account ชั่วคราว ("Deny access to this computer from the network" = `Local account` / S-1-5-113) — reset รหัสและเปลี่ยนเป็น LAPS ทำใน Eradication

### Sub: private_key_containment [T1552.004] {reactive}
- **revoke certificate** ของ private key ที่ถูกขโมยและเผยแพร่ CRL ใหม่ทันที — certificate ใช้ authenticate (PKINIT/TLS client auth) ได้จนกว่าจะหมดอายุแม้ reset รหัสผ่านแล้ว; ถ้าเป็น **key ของ CA** ให้ยกระดับเป็นเหตุ T1649 Golden Certificate

## Phase: eradication
### Sub: remove_stored_credentials [T1552]
- **ลบ credential ออกจากไฟล์/registry/GPO ทั้งหมดที่พบ และหมุนรหัสทุกตัว** — ลบอย่างเดียวไม่พอเพราะสำเนา (backup, version history, Git history) อาจยังอยู่
- ย้ายไปใช้ **LAPS** (local admin), **gMSA** (service/scheduled task), **secret vault/managed identity** (application) และจำกัดสิทธิ์ไฟล์ด้วย least privilege (M1022)

### Sub: gpp_cleanup [T1552.006]
- **ลบ GPP preference ที่มี `cpassword`** ออกจาก GPO ทุกตัว (หรือลบไฟล์ XML ใน SYSVOL ที่ไม่ได้ใช้) แล้วยืนยันด้วยการค้นซ้ำว่าไม่เหลือ — replication ของ SYSVOL จะกระจายการลบไปทุก DC

### Sub: files_and_registry_cleanup [T1552.001, T1552.002]
- ล้าง **unattend.xml / sysprep.inf / autounattend.xml** ที่เหลือจาก deployment (`C:\Windows\Panther\`, `C:\Windows\System32\sysprep\`), script ใน NETLOGON, `web.config`/connection string, PowerShell history (`ConsoleHost_history.txt`)
- ปิด **AutoAdminLogon** และลบ `DefaultPassword` ใน Winlogon key; ตั้งค่า client SSH/VNC ไม่ให้บันทึกรหัสผ่าน

### Sub: private_key_hardening [T1552.004]
- ออก certificate ใหม่โดย **key ห้าม export / เก็บใน TPM หรือ HSM**, จำกัด ACL ของ key container และลบไฟล์ `.pfx` ที่ค้างใน share/desktop

## Phase: recovery
### Sub: credential_exposure_monitoring [T1552]
- **สแกน credential ที่วางทิ้งเป็นรอบ** (รายเดือน/หลัง deployment ใหญ่) และเพิ่ม secret scanning ใน pipeline/Git repository กันไม่ให้กลับมา
- คง alert บน **การไล่อ่าน SYSVOL XML**, การค้น `password` ทั้ง hive/share, และการใช้บัญชี honeytoken

### Sub: certificate_lifecycle_monitoring [T1552.004]
- ตรวจ **การใช้ certificate ที่ถูก revoke** และ PKINIT logon (Event 4768 ที่มี Certificate Information) ของบัญชีที่ certificate รั่ว เพื่อยืนยันว่าไม่มีการใช้ key เก่าต่อ
