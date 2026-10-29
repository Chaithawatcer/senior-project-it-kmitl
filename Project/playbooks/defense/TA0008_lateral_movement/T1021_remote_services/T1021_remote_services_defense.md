---
threat_name: "Remote Services (Technique Defense Guide)"
technique_ids: ["T1021", "T1021.001", "T1021.002", "T1021.004", "T1021.006"]
severity: High
source_doc: "T1021_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตีที่มี credential ใช้ **บริการ remote ปกติขององค์กร** เคลื่อนที่ข้ามเครื่อง —
> **RDP (T1021.001)**, **SMB/Windows Admin Shares (T1021.002)** เช่น PsExec ผ่าน `ADMIN$`,
> **SSH (T1021.004)** และ **WinRM (T1021.006)** เช่น `Enter-PSSession`/evil-winrm — ทราฟฟิกดูเหมือนงาน admin
> ปกติ การตรวจจับจึงดู **ใครเชื่อมจากไหนไปไหน** เทียบ baseline และการป้องกันตัดที่ (1) จำกัดว่า
> remote service รับการเชื่อมจากเครื่องใดได้ (jump host, firewall ระหว่าง workstation) (2) ไม่ให้ credential
> ของ admin ค้างบนเครื่องปลายทาง (Restricted Admin, Remote Credential Guard)

## Phase: preparation
### Sub: remote_services_readiness [T1021]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เครื่องปลายทางบันทึก 4624/4778/4779, `TerminalServices-LocalSessionManager` (21/24/25), `RemoteConnectionManager` (1149), 5140/5145 (file share), 7045 (service ใหม่), `WinRM/Operational` และ SSH auth log; มี network telemetry ระหว่าง segment
- มี **baseline ว่าเครื่องใดควรเชื่อม remote ไปเครื่องใด** (admin workstation/jump host → server) — workstation ไป workstation ผ่าน 445/3389/5985 ถือว่าผิดปกติ
- ยืนยันผู้มีสิทธิ์: EDR admin ที่ network-contain เครื่องได้ และ Network Engineer ที่ใส่ ACL ระหว่าง segment ได้

### Sub: remote_services_hardening_baseline [T1021] {proactive}
- บังคับ **remote admin ผ่าน jump host/PAW เท่านั้น** และใช้ host firewall block 445/3389/5985/5986/22 ขาเข้าจาก workstation ไป workstation
- RDP: เปิด **NLA**, ให้บริการผ่าน **RD Gateway + MFA** และไม่เปิด 3389 สู่อินเทอร์เน็ต; SSH: ใช้ key-only และปิด root login

## Phase: detection_analysis
### Sub: rdp_detection [T1021.001]
- **Event 4624 Logon Type 10** (หรือ Type 7 เมื่อ reconnect) และ 4778/4779, `LocalSessionManager` 21/25, `RemoteConnectionManager` 1149 จากต้นทางที่ไม่ใช่ jump host หรือบัญชีที่ปกติไม่ใช้ RDP
- **RDP chain**: เครื่องที่รับ RDP แล้วเปิด RDP ต่อออกไปเครื่องอื่น (`mstsc.exe` จาก session ที่เพิ่งเข้ามา)

### Sub: smb_admin_share_detection [T1021.002]
- **Event 5140/5145** ที่เข้าถึง `ADMIN$`/`C$`/`IPC$` จาก workstation ตามด้วย **7045/4697** (service ใหม่ เช่น `PSEXESVC` หรือชื่อสุ่ม) และ process ที่เกิดจาก `services.exe` — ลายเซ็นของ PsExec/impacket `psexec.py`/`smbexec.py`
- **4624 Logon Type 3** ของบัญชี admin เดียวไปหลายเครื่องในเวลาสั้น

### Sub: winrm_ssh_detection [T1021.004, T1021.006]
- WinRM: `WinRM/Operational` (Event 6/91), process ลูกของ **`wsmprovhost.exe`** และ 4624 Logon Type 3 บนปลายทางจากต้นทางที่ไม่ใช่ admin host
- SSH: `Accepted password/publickey` ใน `/var/log/auth.log`/`secure` จากต้นทางที่ผิด baseline, key ใหม่ใน `~/.ssh/authorized_keys` และ SSH ออกจาก server ที่ปกติไม่ได้ SSH ไปไหน

### Sub: lateral_movement_scope [T1021] {reactive}
- สร้าง **ผังการเคลื่อนที่** (ต้นทาง → ปลายทาง → บัญชี → โปรโตคอล → เวลา) จาก logon event และ network flow เพื่อหา **เครื่องแรกที่ถูกยึด** และเครื่องทั้งหมดที่ผู้โจมตีเข้าถึง
- ตรวจ **สิ่งที่ทำบนแต่ละปลายทาง** (เครื่องมือที่วาง, service/scheduled task, credential dump) และ **credential ที่ใช้มาจากไหน** (Pass-the-Hash T1550, valid accounts T1078) แล้วสรุปขอบเขตส่งต่อ Containment

## Phase: containment
### Sub: remote_services_containment [T1021] {reactive}
- **network-contain เครื่องต้นทางและปลายทางที่ถูกเข้าถึง** ผ่าน EDR หลังเก็บ memory/EDR telemetry และ **block 445/3389/5985/5986/22 ระหว่าง segment ที่ได้รับผลกระทบเป็นการชั่วคราว** (ยกเว้นจาก jump host)
- **ระงับบัญชีที่ใช้เคลื่อนที่** และ logoff session ที่ยังเปิด (`query session` / `logoff <id>` บน RDP host, ปิด PSSession, kill SSH session) ตามขอบเขตที่สรุปจาก Detection & Analysis — reset รหัสทำใน Eradication

## Phase: eradication
### Sub: remote_services_artifact_removal [T1021]
- ลบ **service และเครื่องมือที่ผู้โจมตีวาง** บนทุกปลายทาง (`PSEXESVC` และ service จาก Event 7045, binary ใน `ADMIN$`, scheduled task), ลบ **SSH key ที่ไม่ได้รับอนุญาต** ใน `authorized_keys` และย้อนการเปิด RDP/WinRM ที่ผู้โจมตีเปิดเอง (`fDenyTSConnections`, firewall rule ใหม่) — เครื่องที่ยืนยันความสะอาดไม่ได้ให้ reimage
- **reset รหัสบัญชีที่ใช้เคลื่อนที่** และหมุนรหัส local admin ผ่าน LAPS บนเครื่องที่ถูกเข้าถึง

### Sub: remote_services_hardening [T1021]
- ทำ **firewall rule ถาวร** block remote service ระหว่าง workstation และอนุญาตเฉพาะจาก jump host/PAW, ใช้ **JIT** สำหรับ RDP/WinRM ของ server
- RDP: NLA + RD Gateway + MFA และ **Restricted Admin / Remote Credential Guard** สำหรับบัญชี admin; SMB: ตั้ง `LocalAccountTokenFilterPolicy = 0` ให้ local account ใช้ admin share ระยะไกลไม่ได้; SSH: key-only, ปิด root login และจำกัด `AllowUsers`

## Phase: recovery
### Sub: remote_services_restoration [T1021] {reactive}
- คืนเครื่องที่ contain หลัง reimage/สแกนผ่าน และยกเลิก block ชั่วคราวระหว่าง segment เมื่อ firewall rule ถาวรใช้งานแล้ว
- ยืนยันว่า admin ยังทำงานผ่าน jump host ได้ และไม่มี service/key ของผู้โจมตีเหลือบนปลายทาง

### Sub: remote_services_monitoring [T1021]
- ตั้ง alert ถาวรบน **remote logon (Type 10, Type 3 + 7045, WinRM, SSH) ที่ไม่ได้มาจาก jump host** และ **workstation-to-workstation บน 445/3389/5985** และเฝ้าเครื่องที่ได้รับผลกระทบต่ออย่างน้อย 30 วัน
