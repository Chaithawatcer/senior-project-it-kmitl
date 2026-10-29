---
threat_name: Pass-the-Hash / Pass-the-Ticket Lateral Movement
technique_ids: ["T1550.002", "T1550.003"]
severity: High
source_doc: Pass_the_Hash_Ticket_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

**Scenario:** ผู้โจมตีได้ NT hash หรือ Kerberos ticket จากการ dump หน่วยความจำเครื่องหนึ่ง (T1003) แล้วใช้เคลื่อนที่ไปเครื่องอื่นโดยไม่รู้รหัสผ่าน — **Pass-the-Hash** ด้วย mimikatz `sekurlsa::pth`, impacket `psexec.py -hashes`/`wmiexec.py`, CrackMapExec ซึ่งมักใช้ **local Administrator ที่รหัสเหมือนกันทุกเครื่อง** และ **Pass-the-Ticket** ด้วย mimikatz `kerberos::ptt` / Rubeus `ptt` ฉีด TGT/TGS ที่ขโมยมา; hash ใช้ได้จนกว่าจะเปลี่ยนรหัส ส่วน ticket ใช้ได้จนหมดอายุ

**Lessons learned:** ทำไม local admin ยังใช้รหัสเดียวกันหลายเครื่อง (ไม่มี LAPS), ทำไมบัญชี admin ไปล็อกอินทิ้ง credential ไว้บนเครื่องที่ถูก dump, Credential Guard/Protected Users เปิดอยู่หรือไม่, ตรวจพบช้าเพราะอะไร

**Improvements:** LAPS ทุกเครื่อง, deny network logon ของ local account, admin tiering + PAW, Protected Users, Credential Guard, Restricted Admin/Remote Credential Guard สำหรับ RDP

## Phase: preparation
### Sub: incident_readiness [T1550.002, T1550.003]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เครื่องปลายทางบันทึก Event 4624/4648/4672 และ 7045, DC บันทึก 4768/4769/4776 และเข้าถึง log ช่วงที่สงสัยได้, มี EDR/Sysmon (Event 1, 10) บนเครื่องต้นทางและปลายทางสำหรับเก็บ memory และ process tree
- มี **baseline ว่าบัญชี admin ล็อกอินจากเครื่องไหน** (admin workstation/jump host) และรายการเครื่องที่ใช้ **local Administrator รหัสเดียวกัน** — ใช้แยก lateral movement ออกจากงาน admin ปกติ
- ยืนยันผู้มีสิทธิ์: AD Admin ที่ disable/reset บัญชีโดเมนได้, Endpoint Admin ที่ isolate เครื่องและหมุนรหัส local admin (LAPS) ได้

### Sub: team_and_communication [T1550.002, T1550.003]
- ทีม: Incident Commander, SOC Analyst (ไล่ logon ข้ามเครื่อง), Endpoint/EDR Admin (isolate, เก็บ memory), AD Admin (บัญชีโดเมน, krbtgt ถ้าพบ ticket ปลอม), เจ้าของระบบของ server ที่ถูกเข้าถึง (ประสานผลกระทบตอน isolate)

## Phase: detection_analysis
### Sub: pass_the_hash_analysis [T1550.002]
- ยืนยันลายเซ็น **Pass-the-Hash บนปลายทาง**: Event 4624 Logon Type 3 ที่ AuthenticationPackage = NTLM ของบัญชีที่ปกติใช้ Kerberos หรือ **local Administrator ล็อกอินเครื่องหลายเครื่องในเวลาสั้นจาก host เดียว** ตามด้วย 4672 และ 7045 (service เช่น `PSEXESVC` หรือชื่อสุ่ม) / 5145 (`ADMIN$`)
- ยืนยันบน **เครื่องต้นทาง**: Event 4624 Logon Type 9 ที่ LogonProcessName = `seclogo` คู่กับ 4648 (ลายเซ็นของ `sekurlsa::pth`), Sysmon 1 ของ mimikatz/impacket/CrackMapExec พร้อม command line และ parent process, Sysmon 10 ที่ process แปลกเปิด lsass ก่อนหน้า
- บน DC: Event 4776 (NTLM validation) ของบัญชีสิทธิ์สูงจาก workstation ที่ไม่ใช่เครื่องประจำ

### Sub: pass_the_ticket_analysis [T1550.003]
- ยืนยัน **ticket ถูกใช้จาก host ที่ไม่ได้ขอ TGT**: Event 4769 ของบัญชีจาก IP หนึ่งโดยไม่มี 4768 ของบัญชีนั้นจาก IP เดียวกันก่อนหน้า หรือบัญชีเดียวขอ TGS จากหลาย IP พร้อมกัน
- บน endpoint: Rubeus/mimikatz (`ptt`, `kerberos::ptt`, `sekurlsa::tickets /export`), ไฟล์ `.kirbi`/`.ccache` ที่ถูกสร้าง และ session ที่ถือ ticket ของบัญชีอื่น (`klist` จาก EDR live response)
- ถ้า ticket มีอายุผิดปกติหรือบัญชีไม่มีอยู่จริง ให้แยกเป็น Golden/Silver Ticket (ดู T1558.001/T1558.002)

### Sub: credential_source_and_scope [T1550.002, T1550.003]
- หา **เครื่องที่ hash/ticket ถูกขโมยมา**: Sysmon 10 ไป lsass, ไฟล์ dump หรือเครื่องมือ dump บนเครื่องต้นทางและเครื่องก่อนหน้า (T1003) — ทุกบัญชีที่เคยล็อกอินบนเครื่องที่ถูก dump ถือว่า hash/ticket หลุด
- ไล่ **ผังการเคลื่อนที่** (ต้นทาง → ปลายทาง → บัญชี → เวลา) จาก 4624 Type 3/10 และ network flow และ **สิ่งที่ทำบนแต่ละปลายทาง** (service/scheduled task ใหม่, เครื่องมือที่วาง, การเพิ่มสมาชิกกลุ่ม 4728/4732/4756)
- สรุปขอบเขต (เครื่องต้นทาง, ปลายทางทั้งหมด, บัญชีที่หลุด, local admin ที่ใช้ร่วม) และ timeline ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1550.002, T1550.003]
1. **เก็บหลักฐานก่อน** — memory และ EDR telemetry ของเครื่องต้นทางและปลายทางที่ถูกใช้ (hash/ticket และเครื่องมืออยู่ในหน่วยความจำ)
2. **isolate เครื่องต้นทาง** และปลายทางที่ผู้โจมตีวางเครื่องมือไว้ผ่าน EDR network containment ตามขอบเขตจาก Detection & Analysis
3. **disable หรือระงับบัญชีโดเมนที่ hash/ticket หลุด** — สำหรับ Pass-the-Ticket การ disable ทำให้ KDC ปฏิเสธการขอ TGS ใหม่ (การ `klist purge` บนเครื่องเราไม่ทำให้ ticket ที่ผู้โจมตีถือไว้ใช้ไม่ได้); บัญชีที่ระบบพึ่งให้จำกัดการล็อกอิน (logon workstations/hours) แทนการ disable ระหว่างรอ reset ใน Eradication
4. ถ้าใช้ **local Administrator ที่รหัสเดียวกันหลายเครื่อง**: ใส่ GPO "Deny access to this computer from the network" ให้ `Local account and member of Administrators group` (S-1-5-114) เป็นมาตรการชั่วคราวเพื่อตัด Pass-the-Hash ข้ามเครื่องทันที — ทดสอบก่อนว่าไม่มีงานที่พึ่ง local admin ผ่านเครือข่าย
5. ยุติ session ที่ผู้โจมตีเปิดค้างบนปลายทาง (logoff, ปิด service ที่เพิ่งติดตั้ง เช่น `PSEXESVC`)

## Phase: eradication
### Sub: credential_reset [T1550.002, T1550.003]
- **reset รหัสทุกบัญชีโดเมนที่ hash/ticket หลุด** ตามขอบเขต — Pass-the-Hash หยุดได้ด้วยการเปลี่ยนรหัสเท่านั้น; บัญชี service ประสาน Application Owner
- **หมุนรหัส local Administrator ทุกเครื่องผ่าน LAPS** (ไม่ตั้งรหัสใหม่ค่าเดียวกันทุกเครื่อง)
- ถ้าพบ ticket ที่ไม่ได้ออกจาก DC ให้หมุน krbtgt/computer account ตามแนวทาง T1558.001/T1558.002

### Sub: tool_removal [T1550.002, T1550.003]
- ลบ **เครื่องมือและไฟล์ credential** บนเครื่องต้นทางหลังเก็บเป็นหลักฐาน (mimikatz, Rubeus, impacket, CrackMapExec, ไฟล์ `.kirbi`/`.ccache`/hash dump)
- ลบ **service, scheduled task และไฟล์ที่ผู้โจมตีวางบนปลายทาง** (`PSEXESVC` และ service จาก Event 7045, binary ใน `ADMIN$`) และย้อนบัญชี/สมาชิกกลุ่มที่เพิ่มช่วงเหตุ — เครื่องที่ยืนยันความสะอาดไม่ได้ให้ reimage ใน Recovery

### Sub: hardening [T1550.002, T1550.003]
- ทำให้ **LAPS** และ **deny network logon ของ local account (S-1-5-114)** เป็นค่าถาวรทุกเครื่อง
- บังคับ **admin tiering** (บัญชี Tier 0/1 ห้ามล็อกอิน workstation), ใช้ **PAW/jump host**, เพิ่มบัญชี privileged เข้า **Protected Users**, เปิด **Credential Guard** บน workstation และ **Restricted Admin / Remote Credential Guard** สำหรับ RDP ของ admin
- เริ่มลด NTLM ทั้งโดเมน (audit ก่อนแล้วค่อย deny ที่ Tier 0)

## Phase: recovery
### Sub: service_restoration [T1550.002, T1550.003]
- คืนเครื่องที่ isolate หลังลบเครื่องมือหรือ reimage และคืนบัญชีที่ disable หลัง reset รหัสแล้ว
- ยืนยันว่างานที่พึ่ง local admin ผ่านเครือข่ายย้ายไปใช้บัญชีโดเมน/LAPS แล้วก่อนยกเลิกข้อยกเว้นชั่วคราว

### Sub: validation_monitoring [T1550.002, T1550.003]
- ยืนยันว่า hash เดิมใช้ไม่ได้: ไม่มี 4624/4776 สำเร็จของบัญชีที่ reset จากเครื่องผู้โจมตี และ LAPS หมุนรหัสครบทุกเครื่อง
- เฝ้า **4624 Logon Type 9 + `seclogo`**, **NTLM logon ของบัญชี Tier 0**, **local admin ล็อกอินข้ามหลายเครื่อง** และ **4769 ที่ไม่มี 4768 จาก IP เดียวกัน** ต่ออย่างน้อย 30 วัน

### Sub: closure [T1550.002, T1550.003]
- บันทึกบัญชีที่ reset, เครื่องที่ reimage, ผังการเคลื่อนที่ และส่งต่องาน tiering/Credential Guard ที่ยังไม่ครบเป็น follow-up พร้อมกำหนดเวลา
