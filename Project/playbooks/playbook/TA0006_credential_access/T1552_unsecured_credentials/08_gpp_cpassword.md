---
threat_name: GPP cpassword & Unsecured Credentials in SYSVOL
technique_ids: ["T1552.006", "T1552.001"]
severity: High
source_doc: GPP_Unsecured_Credentials_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

> ระบบเปลี่ยนเป็น 5 phase (NIST SP 800-61) แล้ว — Preparation และ Detection & Analysis ย้ายไปอยู่ใต้หัวข้อ Phase ด้านล่าง
> ส่วนนี้เหลือเฉพาะบริบทที่ไม่ใช่ขั้นตอนตอบสนอง จึงไม่ถูก `01_ingest.py` ดึงเข้า ChromaDB

**Scenario (ระดับพฤติกรรม):** องค์กรเคยตั้งรหัสผ่าน (มัก local admin) ผ่าน Group Policy Preferences ไฟล์ `Groups.xml`/`Services.xml` ฯลฯ ใน SYSVOL ที่มี field `cpassword` — **authenticated user ทุกคนอ่าน SYSVOL ได้** และ AES key ที่ใช้ถอดถูก Microsoft เผยแพร่ไว้แล้ว ผู้โจมตีจึงได้รหัส plaintext โดยไม่ต้องเจาะ แล้วนำไปใช้ซ้ำทั้ง fleet (รหัส local admin มักเหมือนกันทุกเครื่อง → Pass-the-Hash/ล็อกอินได้หมด)

**Lessons learned:** ทำไมยังมี GPP cpassword ค้าง, LAPS deploy ครบหรือยัง, รหัส local admin ซ้ำกันกี่เครื่อง

**Improvements:** ลบ GPP cpassword ทั้งหมด, deploy LAPS ทุกเครื่อง, สแกน SYSVOL/share หา credential เป็นรอบ, honeytoken GPP

## Phase: preparation
### Sub: incident_readiness [T1552.006]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: DC บันทึก Event 5145 (Detailed File Share auditing) ของ SYSVOL อยู่, เข้าถึง Security log ของ DC และเครื่องปลายทาง (4624/4672) ได้, มี script ค้น `cpassword` ใน SYSVOL พร้อมใช้
- รู้สถานะปัจจุบัน: รายการบัญชี local admin และเครื่องที่ใช้รหัสเดียวกัน, สถานะ LAPS และการติดตั้ง MS14-025 บนเครื่องที่ใช้แก้ GPO
- ยืนยันผู้มีสิทธิ์: AD Admin (แก้ GPO/reset บัญชี) และ Desktop Engineering (ประสานเปลี่ยนรหัส local admin ทั้ง fleet)

### Sub: team_and_communication [T1552.006]
- ทีม: Incident Commander, AD Admin, SOC Analyst (hunt การใช้บัญชีที่หลุด), Desktop Engineering

## Phase: detection_analysis
### Sub: gpp_exposure_analysis [T1552.006]
- ค้น **ไฟล์ GPP ที่มี `cpassword`** ใน SYSVOL ทุก DC (`findstr /S /I cpassword \\<domain>\SYSVOL\<domain>\Policies\*.xml`) และถอดรายชื่อบัญชีที่อยู่ในนั้น — ถือว่าทุกบัญชีที่พบ **หลุดแล้ว**
- ตรวจ **การไล่อ่าน SYSVOL**: Event 5145 บน DC ที่อ่าน `*.xml` ทุก policy ในทีเดียวจาก host เดียว (ลายเซ็น Get-GPPPassword/gpp-decrypt) — ระบุ host และบัญชีที่อ่าน

### Sub: exposed_account_scope [T1552.006]
- ตรวจจาก Event 4624 (Logon Type 3/9) และ 4672 ว่าบัญชีที่หลุดถูกใช้ล็อกอินจากเครื่องใดบ้าง โดยเฉพาะ **บัญชี local admin ชื่อเดียวกันล็อกอินข้ามหลายเครื่องในเวลาใกล้กัน**
- สรุป **ขอบเขต** (บัญชีที่หลุด, เครื่องที่ถูกใช้ล็อกอิน, เครื่องที่ใช้รหัส local admin เดียวกัน) และ timeline ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1552.006]
1. **เก็บสำเนาไฟล์ GPP ที่มี `cpassword` เป็นหลักฐาน** (พร้อม hash และ GPO GUID) ก่อนแก้ไข
2. **บล็อกการใช้บัญชีที่หลุดทันที**: disable บัญชี domain/service ที่อยู่ใน cpassword และปิด network logon ของ local account ทั้ง fleet ชั่วคราวผ่าน GPO ("Deny access to this computer from the network" = `Local account` / S-1-5-113) — หยุด lateral movement ด้วยรหัส local admin ที่ซ้ำกันระหว่างรอ reset ใน Eradication
3. **isolate เครื่องที่ใช้บัญชีที่หลุดเคลื่อนไหวผิดปกติ** หลังเก็บหลักฐาน

## Phase: eradication
### Sub: gpp_removal [T1552.006]
- **ลบ GPP preference ที่มี `cpassword`** ออกจาก GPO (หรือลบไฟล์ XML ใน SYSVOL ที่ไม่ใช้แล้ว) — SYSVOL replication กระจายการลบไปทุก DC แล้วค้นซ้ำยืนยันว่าไม่เหลือ

### Sub: credential_reset [T1552.006, T1552.001]
- เปลี่ยนรหัส **local admin ทุกเครื่องที่ใช้รหัสจาก GPP** ให้ไม่ซ้ำกัน และ reset service/domain account ที่พบใน SYSVOL
- scan SYSVOL/NETLOGON และ share อื่นหา credential ที่วางทิ้งเพิ่ม (unattend.xml, script) แล้วลบ/หมุน

### Sub: hardening [T1552.006]
- **Deploy LAPS** (หรือ Windows LAPS) ให้ local admin ทุกเครื่องมีรหัสสุ่มไม่ซ้ำและหมุนอัตโนมัติ — ตัดการใช้รหัสเดียวทั้ง fleet ที่ต้นเหตุ
- ติดตั้ง **MS14-025** บนเครื่องที่ใช้แก้ GPO/RSAT (patch นี้ถอดช่องใส่รหัสใน GPP editor — กันการสร้างใหม่ แต่ไม่ลบของเดิม) และคงนโยบาย deny network logon ของ local account ไว้ถาวรบนเครื่องที่ไม่จำเป็นต้องใช้

## Phase: recovery
### Sub: service_restoration [T1552.006]
- คืนเครื่องที่ isolate หลังยืนยันว่ารหัส local admin เปลี่ยนและ LAPS ทำงาน
- ทดสอบว่าระบบที่เคยพึ่งรหัสจาก GPP (service/scheduled task) ทำงานได้ด้วย credential ใหม่

### Sub: validation_monitoring [T1552.006]
- เฝ้า **การไล่อ่าน SYSVOL XML** และ **การใช้ local admin ข้ามเครื่อง** ต่ออย่างน้อย 30 วัน
- ตั้ง honeytoken GPP (บัญชีล่อ deny logon) แล้ว alert เมื่อมีคนพยายามใช้

### Sub: closure [T1552.006]
- บันทึกบัญชีที่ reset, ไฟล์ GPP ที่ลบ, สถานะ LAPS rollout และส่งต่อเครื่องที่ยังไม่มี LAPS เป็น follow-up
