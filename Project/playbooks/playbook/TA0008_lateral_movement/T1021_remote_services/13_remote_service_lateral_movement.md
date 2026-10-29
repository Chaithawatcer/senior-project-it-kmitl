---
threat_name: Lateral Movement via Remote Services (PsExec / SMB Admin Shares, RDP, WinRM)
technique_ids: ["T1021.001", "T1021.002", "T1021.006"]
severity: High
source_doc: Remote_Service_Lateral_Movement_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

**Scenario:** ผู้โจมตีที่มี credential ใช้ remote service ปกติขององค์กรเคลื่อนที่จากเครื่องที่ยึดได้ไป server — **PsExec/impacket `psexec.py`/`smbexec.py` ผ่าน `ADMIN$` (T1021.002)** ซึ่งเขียน binary ลง share แล้วติดตั้ง service, **RDP (T1021.001)** และ **WinRM (T1021.006)** เช่น `Enter-PSSession`/evil-winrm — ทราฟฟิกดูเหมือนงาน admin สัญญาณหลักคือต้นทางที่ไม่ใช่ admin host และ service ชื่อสุ่ม

**Lessons learned:** ทำไม workstation ทั่วไปเชื่อม 445/3389/5985 ไป server ได้, ทำไมบัญชี admin ถูกใช้จากเครื่องที่ไม่ใช่ PAW, credential มาจากไหน

**Improvements:** firewall ระหว่าง segment, remote admin ผ่าน jump host/PAW เท่านั้น, JIT, Restricted Admin/Remote Credential Guard, LAPS

## Phase: preparation
### Sub: incident_readiness [T1021.001, T1021.002, T1021.006]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: server บันทึก Event 4624/4672, 5140/5145 (file share), 7045/4697 (service ใหม่), `TerminalServices-LocalSessionManager` (21/24/25), `WinRM/Operational` และเข้าถึง network flow ระหว่าง segment ได้
- มี **baseline ว่าเครื่องใดควรเชื่อม remote ไป server ใด** (jump host/PAW → server) และรายชื่อบัญชี admin กับเครื่องที่ใช้ประจำ
- ยืนยันผู้มีสิทธิ์: EDR Admin ที่ network-contain เครื่องได้, Network Engineer ที่ใส่ ACL ระหว่าง segment ได้, AD Admin สำหรับบัญชีที่ถูกใช้

### Sub: team_and_communication [T1021.001, T1021.002, T1021.006]
- ทีม: Incident Commander, SOC Analyst (ผังการเคลื่อนที่), EDR/Endpoint Admin, Network Engineer, AD Admin, เจ้าของระบบของ server ที่ถูกเข้าถึง (ประสานผลกระทบตอน contain)

## Phase: detection_analysis
### Sub: lateral_movement_analysis [T1021.001, T1021.002, T1021.006]
- **SMB/PsExec (T1021.002)**: Event 5145 ที่เขียนไฟล์ลง `ADMIN$`/`C$` จาก workstation ตามด้วย **7045/4697 service ใหม่** (`PSEXESVC` หรือชื่อสุ่ม, ImagePath ชี้ไฟล์ใน `%SystemRoot%`) และ process ลูกของ `services.exe` — ดู command line และ parent process ด้วย Sysmon 1/4688
- **RDP (T1021.001)**: Event 4624 Logon Type 10, `LocalSessionManager` 21/25 และ `RemoteConnectionManager` 1149 จากต้นทางที่ไม่ใช่ jump host
- **WinRM (T1021.006)**: `WinRM/Operational` และ process ลูกของ `wsmprovhost.exe` บนปลายทาง
- เก็บ **binary/สคริปต์ที่ถูกวาง** (hash, path) จากปลายทางไว้วิเคราะห์

### Sub: movement_and_credential_scope [T1021.001, T1021.002, T1021.006]
- สร้าง **ผังการเคลื่อนที่** (ต้นทาง → ปลายทาง → บัญชี → โปรโตคอล → เวลา) จาก 4624 Type 3/10 และ network flow เพื่อหา **เครื่องแรกที่ถูกยึด** และปลายทางทั้งหมด
- ตรวจ **credential ที่ใช้มาจากไหน**: บัญชีโดเมนที่ถูกยึด (T1078), Pass-the-Hash ของ local admin (T1550.002 — NTLM + Logon Type 9 บนต้นทาง) หรือ credential dump บนเครื่องต้นทาง (T1003)
- ตรวจ **สิ่งที่ทำบนแต่ละปลายทาง** (เครื่องมือ, persistence, credential dump, การเข้าถึงข้อมูล) แล้วสรุปขอบเขตและ timeline ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1021.001, T1021.002, T1021.006]
1. **เก็บหลักฐานก่อน** — memory/EDR telemetry และ binary ที่ถูกวางบนต้นทางและปลายทาง
2. **network-contain เครื่องต้นทางและปลายทางที่ถูกเข้าถึง** ผ่าน EDR ตามขอบเขตจาก Detection & Analysis — server ที่ให้บริการสำคัญให้ประสานเจ้าของระบบเรื่องผลกระทบก่อน
3. **หยุด service และ process ที่ผู้โจมตีติดตั้ง** (เช่น `PSEXESVC` หรือ service ชื่อสุ่มจาก Event 7045) และ logoff session ที่ยังเปิด (`query session`/`logoff`, ปิด PSSession)
4. **ระงับบัญชีที่ใช้เคลื่อนที่** (บัญชีที่ระบบพึ่งให้จำกัดการล็อกอินแทน) — reset ทำใน Eradication
5. **block 445/3389/5985/5986 ระหว่าง workstation กับ server ใน segment ที่ได้รับผลกระทบเป็นการชั่วคราว** (ยกเว้นจาก jump host)

## Phase: eradication
### Sub: credential_reset [T1021.001, T1021.002, T1021.006]
- **reset รหัสบัญชีที่ใช้เคลื่อนที่** และบัญชีที่ credential หลุดจากเครื่องต้นทาง ตามขอบเขต และหมุนรหัส local admin ผ่าน **LAPS** บนเครื่องที่ถูกเข้าถึง

### Sub: artifact_removal [T1021.001, T1021.002, T1021.006]
- ลบ **service และ binary ที่ผู้โจมตีติดตั้ง** บนทุกปลายทาง (`sc delete <service>`, ไฟล์ใน `ADMIN$`/`%SystemRoot%`), scheduled task, Run key และเครื่องมือบนเครื่องต้นทาง
- ย้อน **การเปิด remote access ที่ผู้โจมตีทำเอง** (เปิด RDP `fDenyTSConnections`, firewall rule ใหม่, เพิ่มสมาชิก Remote Desktop Users/Administrators) — เครื่องที่ยืนยันความสะอาดไม่ได้ให้ reimage ใน Recovery

### Sub: hardening [T1021.001, T1021.002, T1021.006]
- ทำ **firewall rule ถาวร** ที่ block 445/3389/5985/5986 ระหว่าง workstation และอนุญาต remote admin เฉพาะจาก **jump host/PAW**, ใช้ **JIT** สำหรับ RDP/WinRM ของ server
- ตั้ง `LocalAccountTokenFilterPolicy = 0` ให้ local account ใช้ admin share ระยะไกลไม่ได้, ใช้ **LAPS**, เปิด **Restricted Admin / Remote Credential Guard** สำหรับ RDP ของ admin และ NLA บนทุก RDP host

## Phase: recovery
### Sub: service_restoration [T1021.001, T1021.002, T1021.006]
- คืนเครื่องที่ contain หลังลบ artifact หรือ reimage และคืนบัญชีหลัง reset รหัส
- ยกเลิก block ชั่วคราวระหว่าง segment เมื่อ firewall rule ถาวรใช้งานแล้ว และยืนยันว่า admin ยังทำงานผ่าน jump host ได้

### Sub: validation_monitoring [T1021.001, T1021.002, T1021.006]
- ยืนยันว่าไม่มี service/ไฟล์ของผู้โจมตีเหลือบนปลายทาง และไม่มี remote logon จากต้นทางเดิมหลัง contain
- ตั้ง alert ถาวรบน **7045 service ใหม่ที่มาคู่กับ 5145 `ADMIN$`**, **remote logon (Type 10, Type 3, WinRM) ที่ไม่ได้มาจาก jump host** และ **workstation-to-workstation บน 445/3389/5985** และเฝ้าต่ออย่างน้อย 30 วัน

### Sub: closure [T1021.001, T1021.002, T1021.006]
- บันทึกผังการเคลื่อนที่, เครื่องที่ reimage, บัญชีที่ reset และส่งต่องาน segmentation/jump host ที่ยังไม่ครบเป็น follow-up
