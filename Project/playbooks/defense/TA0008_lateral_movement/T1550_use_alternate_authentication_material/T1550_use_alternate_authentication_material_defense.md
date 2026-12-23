---
threat_name: "Use Alternate Authentication Material (Technique Defense Guide)"
technique_ids: ["T1550", "T1550.002", "T1550.003"]
severity: High
source_doc: "T1550_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตี **ไม่ต้องรู้รหัสผ่าน** แต่ใช้ของที่ได้จากการ dump แทน —
> **Pass-the-Hash (T1550.002)** ใช้ NT hash ทำ NTLM authentication ตรงๆ (mimikatz `sekurlsa::pth`,
> impacket `psexec.py -hashes`, CrackMapExec) และ **Pass-the-Ticket (T1550.003)** ฉีด Kerberos TGT/TGS
> ที่ขโมยมาเข้า session (mimikatz `kerberos::ptt`, Rubeus `ptt`) — hash ใช้ได้ **จนกว่าจะเปลี่ยนรหัสผ่าน**
> ส่วน ticket ใช้ได้ **จนหมดอายุ** (ค่าเริ่มต้น TGT 10 ชั่วโมง ต่ออายุได้ถึง 7 วัน) การป้องกันตัดที่
> (1) ไม่ให้ hash/ticket ของบัญชีสิทธิ์สูงค้างบนเครื่องที่เสี่ยง (tiering, Protected Users, Credential Guard)
> (2) ไม่ให้บัญชี local admin รหัสเดียวกันใช้ข้ามเครื่องได้ (LAPS, deny network logon ของ local account)

## Phase: preparation
### Sub: alt_auth_readiness [T1550] {reactive}
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: DC บันทึก Event 4768/4769/4776 และเครื่องปลายทางบันทึก 4624/4648/4672 (Audit Logon, Audit Kerberos Authentication Service), มี Sysmon (Event 10 การเปิด handle ไปที่ lsass) ถ้าติดตั้งไว้ บน workstation และ server
- มี **baseline ว่าบัญชี admin ใช้ล็อกอินจากเครื่องไหน** (admin workstation/jump host) และรายการ **local admin ที่ใช้รหัสเดียวกันหลายเครื่อง** — ใช้แยก lateral movement ออกจากงานปกติ
- ยืนยันผู้มีสิทธิ์: AD Admin ที่ disable/reset บัญชีได้ทันที และ Network Admin ที่ย้ายเครื่องเข้า VLAN กักกันหรือปิด port ได้

### Sub: alt_auth_hardening_baseline [T1550] {proactive}
- ใช้ **LAPS** ให้ local administrator ทุกเครื่องมีรหัสไม่ซ้ำ และตั้ง GPO **"Deny access to this computer from the network"** ให้ `Local account and member of Administrators group` (S-1-5-114) — hash ของ local admin เครื่องหนึ่งใช้กับเครื่องอื่นไม่ได้
- แยก **tier ของบัญชี admin** (Tier 0 ล็อกอินได้เฉพาะ DC/PAW), เพิ่มบัญชี privileged เข้า **Protected Users** (ไม่ใช้ NTLM, ไม่ cache credential, TGT อายุ 4 ชั่วโมง) และเปิด **Credential Guard** บน workstation

## Phase: detection_analysis
### Sub: pass_the_hash_detection [T1550.002] {both}
- บนเครื่องปลายทาง: **Event 4624 Logon Type 3 ที่ AuthenticationPackage = NTLM** ของบัญชี admin ที่ปกติใช้ Kerberos, หรือ **local admin (RID 500) ล็อกอินข้ามหลายเครื่อง** ในเวลาสั้นจาก host เดียว — ตามด้วย 4672 (special privileges) และ 7045/5145 (`ADMIN$`) ถ้าใช้ PsExec
- บนเครื่องต้นทาง: **Event 4624 Logon Type 9 (NewCredentials) ที่ LogonProcessName = `seclogo`** คู่กับ 4648 — เป็นลายเซ็นของ `sekurlsa::pth`; Sysmon 10 ที่ process แปลกเปิด lsass ก่อนหน้า
- บน DC: **Event 4776** (NTLM validation) ของบัญชีสิทธิ์สูงจาก workstation ที่ไม่ใช่เครื่องประจำของบัญชีนั้น

### Sub: pass_the_ticket_detection [T1550.003] {both}
- **ticket ถูกใช้จาก IP ที่ไม่ได้ขอ TGT**: Event 4769 ของบัญชีจาก host หนึ่ง โดยไม่มี 4768 ของบัญชีนั้นจาก host เดียวกันก่อนหน้า หรือบัญชีเดียวขอ TGS จากหลาย IP พร้อมกัน
- บน endpoint: process `Rubeus.exe`/`mimikatz` (คำสั่ง `ptt`, `kerberos::ptt`, `sekurlsa::tickets /export`), ไฟล์ `.kirbi`/`.ccache` ที่ถูกสร้าง และ `klist` ใน session ที่มี ticket ของบัญชีอื่น
- ก่อนสรุปว่าเป็น Pass-the-Ticket ให้ **เทียบ Client Address ของ 4768/4769/4770 จาก DC ทุกตัว** และตัดกรณีที่ IP เปลี่ยนตามปกติ (DHCP, VPN, NAT) — ถ้าผู้โจมตีใช้ ticket บนเครื่องเดิมที่ขโมยมา IP จะตรงกัน ต้องอาศัยหลักฐานบน endpoint แทน

### Sub: alt_auth_scope [T1550] {reactive}
- หา **ต้นทางของ hash/ticket**: เครื่องที่ถูก dump ก่อนหน้า (Sysmon 10 ไป lsass, T1003) และบัญชีที่ credential ค้างอยู่บนเครื่องนั้น — ทุกบัญชีที่เคยล็อกอินบนเครื่องที่ถูก dump ถือว่า hash/ticket หลุด
- ไล่ **เส้นทาง lateral movement** (ต้นทาง → ปลายทาง → บัญชี → เวลา) และสิ่งที่ทำบนปลายทาง (service ใหม่, scheduled task, เพิ่มสมาชิกกลุ่ม 4728/4732/4756) แล้วสรุปขอบเขตส่งต่อ Containment

## Phase: containment
### Sub: alt_auth_containment [T1550] {reactive}
- **isolate เครื่องต้นทางที่ใช้ hash/ticket** และเครื่องที่ถูก dump (ย้ายเข้า VLAN กักกันหรือปิด port ที่ switch) หลังเก็บ memory (เช่น winpmem) และ Security/Sysmon log
- **disable หรือระงับบัญชีที่ hash/ticket หลุด** ตามขอบเขตที่สรุปจาก Detection & Analysis — สำหรับ Pass-the-Ticket การ disable ทำให้ KDC ปฏิเสธการขอ TGS ใหม่ ส่วนการ `klist purge` บนเครื่องเราไม่ได้ทำให้ ticket ที่ผู้โจมตีถือไว้ใช้ไม่ได้; ถ้าเป็นบัญชีที่ระบบพึ่ง ให้จำกัดการล็อกอิน (logon hours/workstation) แทนการ disable ระหว่างรอ reset ใน Eradication
- ถ้าเป็น **local admin รหัสเดียวกันหลายเครื่อง**: ใส่ GPO deny network logon ของ local account (S-1-5-114) เป็นมาตรการฉุกเฉินเพื่อตัด Pass-the-Hash ข้ามเครื่องทันที

## Phase: eradication
### Sub: alt_auth_credential_reset [T1550] {both}
- **reset รหัสทุกบัญชีที่ hash/ticket หลุด** — Pass-the-Hash หยุดได้ด้วยการเปลี่ยนรหัสเท่านั้น; บัญชี service ประสาน Application Owner ก่อน
- local admin: เปลี่ยนรหัสทุกเครื่องผ่าน **LAPS** (`Reset-LapsPassword` หรือบังคับ rotate) แทนการตั้งรหัสใหม่ค่าเดียวกัน
- ถ้าพบ ticket ที่ไม่ได้ออกจาก DC (Golden/Silver Ticket) ให้หมุน krbtgt/computer account ตามแนวทาง T1558.001/T1558.002

### Sub: alt_auth_artifact_removal [T1550.002, T1550.003] {both}
- ลบ **เครื่องมือและไฟล์ credential** บนเครื่องต้นทางหลังเก็บเป็นหลักฐาน (mimikatz, Rubeus, impacket, ไฟล์ `.kirbi`/`.ccache`/hash dump) และ service/scheduled task ที่ PsExec หรือผู้โจมตีสร้างบนปลายทาง — ถ้ายืนยันความสะอาดไม่ได้ให้ reimage

### Sub: alt_auth_hardening [T1550] {both}
- เปิด **LAPS** และ deny network logon ของ local account ให้เป็นค่าถาวร, เพิ่มบัญชี privileged เข้า **Protected Users**, เปิด **Credential Guard** บน workstation และ **Restricted Admin / Remote Credential Guard** สำหรับ RDP ของ admin
- บังคับ **admin tiering** (บัญชี Tier 0 ห้ามล็อกอิน workstation) และเริ่มลด NTLM ทั้งโดเมน (audit แล้วค่อย deny ที่ Tier 0)

## Phase: recovery
### Sub: alt_auth_restoration [T1550] {reactive}
- คืนบัญชีที่ disable หลัง reset รหัสแล้ว และคืนเครื่องที่ isolate หลัง reimage/สแกนผ่าน
- ยืนยันว่า hash เดิมใช้ไม่ได้แล้วจากการเฝ้าระวัง: ไม่มี 4624/4776 ที่สำเร็จของบัญชีที่ reset จากเครื่องผู้โจมตี

### Sub: alt_auth_monitoring [T1550] {both}
- ตั้ง alert ถาวรบน **4624 Logon Type 9 + `seclogo`**, **NTLM logon ของบัญชี Tier 0**, **local admin ล็อกอินข้ามหลายเครื่อง** และ **4769 ที่ไม่มี 4768 จาก IP เดียวกัน** และเฝ้าต่ออย่างน้อย 30 วัน
