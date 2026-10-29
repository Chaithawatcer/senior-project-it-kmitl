---
threat_name: RDP Brute Force
technique_ids: ["T1110.001"]
severity: High
source_doc: RDP_Brute_Force_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

> ระบบเปลี่ยนเป็น 5 phase (NIST SP 800-61) แล้ว — Preparation และ Detection & Analysis ย้ายไปอยู่ใต้หัวข้อ Phase ด้านล่าง
> ส่วนนี้เหลือเฉพาะบริบทที่ไม่ใช่ขั้นตอนตอบสนอง จึงไม่ถูก `01_ingest.py` ดึงเข้า ChromaDB

**Lessons learned:** RDP expose ตรงจาก internet เพราะอะไรและใครอนุมัติ, Account Lockout Policy ทำงานและ threshold เหมาะสมหรือไม่, มีการใช้ MFA สำหรับ RDP หรือไม่, SIEM alert trigger ทันทีหรือล่าช้า, ผลกระทบ downstream ของ successful login

**Improvements ที่ควรผลักดันต่อ:** ปิด RDP จาก internet ทันทีบังคับ VPN+MFA ทุกกรณี, deploy RDP Gateway พร้อม MFA, เพิ่ม SIEM alert สำหรับ RDP brute force + login จากประเทศใหม่, ทำ external port scan สม่ำเสมอ, จัด security awareness training

## Phase: preparation
### Sub: incident_readiness [T1110.001]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: audit policy บันทึก 4624/4625/4740/4778 อยู่, เข้าถึง TerminalServices log (RemoteConnectionManager 1149, LocalSessionManager 21/23/24/25), Sysmon และ firewall log ของ port 3389 ได้ครบช่วงเวลา
- มีเครื่องมือตรวจว่า **RDP expose สู่อินเทอร์เน็ตหรือไม่** (Shodan/Censys, external port scan), GeoIP และรายการ Tor exit node/commercial VPN
- ยืนยันผู้มีสิทธิ์: Network Engineer ที่ปิด/จำกัด 3389 ได้ทันที, Windows/AD Admin, Forensic Analyst สำหรับ session ที่ login สำเร็จ

### Sub: team_and_communication [T1110.001]
- ทีม: Incident Commander (ตัดสินใจปิด RDP จากอินเทอร์เน็ตทันทีหรือเฝ้าต่อ), Windows/AD Admin, Network Engineer, SOC Analyst L2/L3, Forensic Analyst, Help Desk
- แจ้ง Windows Admin เมื่อ 4625 > 50 ครั้ง/5 นาทีจาก IP เดียว และส่ง **P1 alert ทันทีถ้าพบ 4624 Logon Type 10 จาก IP ที่ไม่เคยเห็น**

## Phase: detection_analysis
### Sub: rdp_attack_analysis [T1110.001]
- ยืนยัน pattern จาก Event 4625 Logon Type 10 / Event 1149 ที่ล้มเหลวเป็นชุดต่อ IP (เช่น > 20 ครั้ง/5 นาที), username pattern (Administrator, admin, Guest, backup) และต้นทาง (ประเทศ, Tor/scanner/VPN)
- ตรวจว่า **RDP เปิดตรงสู่อินเทอร์เน็ต** หรือผ่าน VPN/gateway (firewall log, external scan) — กำหนดว่าต้องปิดช่องทางใดใน Containment

### Sub: rdp_compromise_and_scope [T1110.001]
- หา **login สำเร็จ**: Event 4624 Logon Type 10 / 4778 จาก IP ที่ไม่เคย login และ LocalSessionManager 21/25 — จดบัญชี (โดเมนหรือ local) และ LogonId ของ session
- ตรวจ **สิ่งที่ทำใน session นั้น**: process ที่รัน (Sysmon EID 1 กรองด้วย LogonId), local user ใหม่ / การเพิ่มเข้า Administrators หรือ Remote Desktop Users (4720/4732), ไฟล์ที่ถูกวางใน `%TEMP%`/Desktop และการเชื่อมต่อไปเครื่องอื่นต่อ
- สรุป **timeline และขอบเขต** ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1110.001]
1. **Block source IP** ที่ Firewall ทันที: `netsh advfirewall firewall add rule name="Block RDP Attacker" dir=in action=block remoteip=<attacker_ip> protocol=TCP localport=3389`
2. **ปิด RDP จาก internet** โดย restrict inbound 3389 เฉพาะ VPN IP range หรือ jump host IP
3. **ระงับเฉพาะบัญชีที่ login สำเร็จหรือบัญชี high-value ที่เป็นเป้า** (ไม่ disable ทุกบัญชีที่ถูกลอง — เสี่ยง self-DoS): บัญชีโดเมนใช้ `Disable-ADAccount -Identity <username>`, บัญชี local บนเครื่อง RDP ใช้ `Disable-LocalUser -Name <username>`
4. **Terminate RDP session** ที่สงสัย: `logoff <session_id> /server:<hostname>` — การ reset รหัสผ่านของบัญชีที่ login สำเร็จทำใน Eradication

### Sub: long_term [T1110.001]
- long-term ในเฟสนี้คือมาตรการ**ชั่วคราว**ระหว่างสอบสวน — การย้าย RDP ไป gateway/VPN, MFA และ lockout policy ถาวรอยู่ใน Eradication (patching)
- **long-term — คง inbound 3389 ปิดจากอินเทอร์เน็ต** (ข้อ 2) และให้ผู้ใช้ที่จำเป็นเข้าผ่าน VPN ชั่วคราวระหว่างสอบสวน
- **long-term — เฝ้าระวังเพิ่มชั่วคราว** บน Event 4625/4624 Type 10 ของ host ที่ถูกยิงและบัญชีที่ถูกเล็ง เพื่อจับความพยายามรอบใหม่

### Sub: evidence_preservation [T1110.001]
- Export **Windows Security Event Log**: `wevtutil epl Security C:\evidence\security_rdp.evtx`
- Export **TerminalServices log**: `wevtutil epl "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" C:\evidence\rdp_session.evtx`
- บันทึก **RDP session activity** หลัง successful login: Sysmon log, prefetch files ใน `%WINDIR%\Prefetch`
- เก็บ **Firewall log** ที่แสดง source IP และ connection pattern
- หากมี RDP session recording solution บันทึก **session replay** ของ attacker session

## Phase: eradication
### Sub: credential_reset [T1110.001]
- **Reset password** ของบัญชีที่ login สำเร็จ (บัญชีโดเมนและ local) และ force password change at next logon — RDP session ถูก terminate แล้วใน Containment
- local administrator ที่ถูกใช้: เปลี่ยนรหัสผ่าน **LAPS** แทนการตั้งรหัสใหม่ค่าเดียวกันทุกเครื่อง

### Sub: process_removal [T1110.001]
- ตรวจสอบ **process ที่ถูก launch ใน RDP session** ของ attacker โดยกรองด้วย LogonId ของ session นั้น (จาก Event 4624 Logon Type 10 ของบัญชีที่ login สำเร็จ):
  ```powershell
  Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Sysmon/Operational'; Id=1} |
    Where-Object {$_.Message -match "LogonId: <LogonId จาก 4624 Type 10>"} | Select-Object TimeCreated, Message | Format-List
  ```
- Kill **backdoor process** ที่อาจถูก install ผ่าน RDP session
- ลบ **tool ที่ถูก upload** ผ่าน RDP clipboard/file transfer: ตรวจสอบ `%TEMP%` และ Desktop

### Sub: persistence_removal [T1110.001]
- ลบ **local user** ที่ attacker สร้างผ่าน RDP session: `Get-LocalUser | Where-Object {$_.Enabled -eq $true}`
- ลบ **scheduled task** ที่สร้างผ่าน RDP session
- ตรวจสอบ **registry Run key** ที่อาจถูก set สำหรับ persistence
- ตรวจสอบ **Remote Desktop Users group**: `Get-LocalGroupMember -Group "Remote Desktop Users"`

### Sub: hardening [T1110.001]
- อัปเดต **Windows** โดยเฉพาะ patch สำหรับ RDP vulnerability (BlueKeep CVE-2019-0708, DejaBlue)
- ตรวจสอบและ apply **RDP-related KB** ทั้งหมดที่ยังไม่ได้ install
- บังคับ **NLA** บน RDP host ทุกเครื่อง: `Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'UserAuthentication' -Value 1`
- ทบทวน **Firewall rule** ให้ RDP เข้าถึงได้เฉพาะ authorized IP range เท่านั้น
- **ย้าย RDP ไปหลัง VPN/RD Gateway** และบังคับ **MFA สำหรับ RDP** (Duo, Entra ID MFA ผ่าน NPS Extension) — ไม่ expose 3389 ตรงสู่อินเทอร์เน็ต
- ตั้ง **Account Lockout Policy** (เช่น lockout หลัง 5–10 failures, duration 30 นาที) และพิจารณา **Just-in-Time RDP access** (Microsoft Defender for Cloud JIT VM access/AWS SSM); การเปลี่ยน port จาก 3389 ลด noise ได้แต่ไม่ใช่ security

## Phase: recovery
### Sub: service_restoration [T1110.001]
- **เปิด RDP กลับมาผ่าน RDP Gateway/VPN เท่านั้น** ห้าม expose port 3389 ตรงสู่ internet เหมือนก่อนเกิดเหตุ
- **Unlock/คืนบัญชี** (reset ทำแล้วใน Eradication) เฉพาะหลัง verify identity ผ่านช่องทาง out-of-band และยืนยันว่าเปิด NLA + MFA แล้ว
- แจ้ง **Application Owner** ว่า server กลับมาใช้งานได้ พร้อมเงื่อนไขใหม่ (ต้องผ่าน gateway, ต้องมี MFA)
- ทยอย **คืน Firewall rule** ให้ RDP เข้าถึงได้เฉพาะ IP range ที่ได้รับอนุญาต ไม่เปิดกว้างเหมือนเดิม

### Sub: validation_monitoring [T1110.001]
- เฝ้าระวัง **Event 4625/4624 Type 10 ซ้ำ** จาก IP หรือ account เดิมอีกอย่างน้อย 7 วัน
- ยืนยันว่า **NLA + MFA บังคับใช้จริง** ด้วยการทดสอบ login จริงหนึ่งรอบผ่าน gateway ใหม่
- ตรวจสอบว่าไม่มี **RDP session ค้าง** หรือ scheduled task ที่ attacker สร้างไว้หลงเหลือ
- ทำ **external port scan ซ้ำ** ยืนยันว่า 3389 ไม่ expose ตรงสู่ internet อีกแล้ว

### Sub: closure [T1110.001]
- บันทึก **สรุปเหตุการณ์และมาตรการที่คงไว้ถาวร** (RDP Gateway, MFA, Firewall rule ใหม่) ลง incident ticket
- ยืนยันกับ **Network Engineer** ว่า config การ block/gateway ผ่านการตรวจทานแล้วไม่ใช่แค่ตั้งชั่วคราว
- ส่งต่อ **RDP Gateway/MFA rollout ที่ยังไม่ครบทุกเครื่อง** เป็น follow-up item พร้อมกำหนดเวลา
