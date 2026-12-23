---
threat_name: Credential Dumping
technique_ids: ["T1003.001"]
severity: Critical
source_doc: Credential_Dumping_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

> ระบบเปลี่ยนเป็น 5 phase (NIST SP 800-61) แล้ว — Preparation และ Detection & Analysis ย้ายไปอยู่ใต้หัวข้อ Phase ด้านล่าง
> ส่วนนี้เหลือเฉพาะบริบทที่ไม่ใช่ขั้นตอนตอบสนอง จึงไม่ถูก `01_ingest.py` ดึงเข้า ChromaDB

**Lessons learned:** RunAsPPL/Credential Guard เปิดอยู่หรือไม่และทำไมไม่เปิด, SIEM alert สำหรับ LSASS process access ทำงานก่อนเหตุการณ์หรือไม่, attacker ได้ privilege escalation มาได้อย่างไรก่อนถึงขั้น dump, dwell time นานแค่ไหนก่อนตรวจพบ, ผลกระทบต่อระบบอื่น (lateral movement scope)

**Improvements ที่ควรผลักดันต่อ:** บังคับ RunAsPPL ทุกเครื่องและ Credential Guard บนเครื่องที่ไม่ใช่ DC ผ่าน Group Policy, ส่ง Security log ของ DC ทุกตัว (4662/4768/4769/4776) เข้า SIEM พร้อม rule จับ DCSync และการใช้บัญชีสิทธิ์สูงจากเครื่องแปลก, เพิ่ม SIEM rule สำหรับ Sysmon Event 10 GrantedAccess=0x1010, implement LAPS, ทบทวน Tier model ของ AD administration

## Phase: preparation
### Sub: incident_readiness [T1003.001]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เข้าถึง Sysmon (EID 1/7/10/11) และ Security log (4624/4656/4672/4688) ของเครื่องที่โดนและ DC ได้ครบช่วงเวลาที่สงสัย
- มี **เครื่องมือเก็บ memory** (เช่น winpmem) และพื้นที่เก็บหลักฐานแยกจากระบบที่โดน, มี hashcat บนเครื่อง air-gapped ไว้ประเมินว่า hash ที่หลุดแครกได้ง่ายแค่ไหน
- ยืนยันว่า **AD Admin พร้อม disable/reset บัญชี** (และ reset krbtgt ถ้าขอบเขตเป็นทั้งโดเมน) และ Forensic Analyst พร้อมเก็บ memory ตาม chain of custody

### Sub: team_and_communication [T1003.001]
- ทีม: Incident Commander (ตัดสินขอบเขต credential ที่ถูก dump), Windows/AD Specialist, SOC Analyst L2/L3 (hunt Sysmon EID 10), Threat Intelligence Analyst (ระบุ Mimikatz/SharpKatz/SafetyKatz), Forensic Analyst, CISO
- ใช้ **ช่องทางสื่อสารนอกระบบ (out-of-band)** เพราะผู้โจมตีที่มี credential อาจอ่านอีเมล/แชตได้, แจ้งผู้บริหารถ้า credential ผู้บริหารหลุด และประสานฝ่ายกฎหมายเรื่องหน้าที่แจ้งเหตุ data breach

## Phase: detection_analysis
### Sub: lsass_dump_analysis [T1003.001]
- **process ต้นเหตุ**: Sysmon EID 10 ที่ target `lsass.exe` ด้วย GrantedAccess 0x1010/0x1410 จาก process แปลก, command line และ parent จาก Sysmon EID 1 / Event 4688 (เช่น `rundll32.exe comsvcs.dll, MiniDump`, `procdump -ma lsass.exe`), การโหลด `comsvcs.dll` (Sysmon EID 7) และ Event 4656 ที่ขอ handle ไป LSASS
- **สิ่งที่ผู้โจมตีได้ไป**: ไฟล์ `.dmp` ใน temp/staging (Sysmon EID 11) และถูกส่งออกนอกเครื่องหรือไม่, ค่า `WDigest\UseLogonCredential = 1` (แปลว่ามีรหัส plaintext อยู่ในหน่วยความจำ), alert ของ antivirus (Windows Defender) ที่จับ Mimikatz/WCE/PWDumpX

### Sub: account_origin_and_scope [T1003.001]
- **ต้นทางของบัญชีที่ใช้ dump**: Event 4624 ของบัญชีนั้นบนเครื่องที่โดน (Logon Type, IpAddress, WorkstationName) และ Event 4672/4673 ที่ได้หรือใช้ SeDebugPrivilege
- **ขอบเขต**: บัญชีที่เคยล็อกอินเครื่องนั้นตั้งแต่ reboot ล่าสุด (Event 4624) ถือว่าหลุด → ตรวจ lateral movement ด้วยบัญชีเหล่านั้น (4624 Logon Type 3/9/10 บนเครื่องอื่น, 4648); ถ้าเครื่องที่โดนเป็น DC ให้ยกระดับเป็น domain compromise
- สรุป **timeline และขอบเขต** (host เดียว vs domain compromise) ส่งต่อ Containment

## Phase: containment
### Sub: evidence_preservation [T1003.001]
- เก็บหลักฐาน**ก่อน**แก้ไขระบบ: ทำ **memory dump** ของเครื่องที่ถูก compromise: `winpmem_mini.exe -o C:\evidence\memory.dmp`
- Export **Sysmon log** ช่วง incident (Event ID 1/10/11): `wevtutil epl "Microsoft-Windows-Sysmon/Operational" C:\evidence\sysmon.evtx`
- เก็บ **Security Event Log** (Event 4624, 4625, 4648, 4662, 4672): `wevtutil epl Security C:\evidence\security.evtx`
- Hash ทุก evidence file และบันทึกใน chain of custody document
- เก็บ **dump file** (ถ้าพบ) พร้อม hash เพื่อ analyze offline

### Sub: short_term [T1003.001]
- ทำตามขอบเขตที่ได้จาก Detection & Analysis (host เดียว หรือ domain compromise) — การ reset รหัสผ่าน/krbtgt อยู่ใน Eradication
1. **หยุด process ที่ใช้ dump** หลังเก็บ memory แล้ว (เช่น rundll32 ที่โหลด comsvcs.dll MiniDump, procdump):
   ```powershell
   Stop-Process -Id <PID ของ process ที่เปิด lsass.exe ตาม Sysmon Event 10> -Force
   ```
2. **Isolate เครื่องที่ถูก compromise** จาก network: ปิด network adapter หรือ ย้ายเข้า VLAN กักกัน — ถ้าเครื่องเป็น **Domain Controller** ให้ยืนยันก่อนว่ามี DC ตัวอื่นรับการยืนยันตัวตนแทนได้ (การตัด DC ทำให้ผู้ใช้ที่พึ่ง DC ตัวนั้นล็อกอินไม่ได้)
3. **Disable account** ที่ถูก dump โดยเฉพาะ privileged account และ service account ที่ไม่จำเป็นต้องใช้ระหว่างเหตุ: `Disable-ADAccount -Identity <account>`
4. **Force logoff** session ของ compromised account ทุก session
5. **ล้าง Kerberos ticket ที่ค้างบนเครื่องที่ถูก compromise** (`klist purge` ของแต่ละ logon session หลังเก็บหลักฐาน) — คำสั่งนี้ล้างแค่ cache บนเครื่องนั้น **ไม่ได้ revoke ticket** ที่ถูกคัดลอกออกไปแล้ว ซึ่งยังใช้ได้จนหมดอายุ จึงต้องพึ่ง disable บัญชีและ force logoff ในข้อ 3–4 ควบคู่
6. **Block SMB outbound** จากเครื่องที่ถูก compromise เพื่อหยุดการนำ hash ไปใช้ต่อ (Pass-the-Hash): `netsh advfirewall firewall add rule name="Block SMB Out" dir=out action=block protocol=TCP remoteport=445`

## Phase: eradication
### Sub: credential_reset [T1003.001]
- **Reset password ตามขอบเขต (ทำที่ phase นี้ที่เดียว)**: host เดียว → ทุก account ที่เคยล็อกอินเครื่องนั้น + service account บนเครื่อง; domain compromise (DCSync/NTDS หรือ dump บน DC) → privileged account, service account ทั้งชุด และ mass password reset
- **เฉพาะ domain compromise** (DCSync/NTDS หรือ dump บน DC — krbtgt hash หลุด): **Reset krbtgt account password 2 ครั้ง** (เพื่อ invalidate Kerberos ticket ทั้งหมด) เว้นระยะอย่างน้อยเท่า maximum ticket lifetime (ค่าเริ่มต้น 10 ชม.) และรอ replicate ครบทุก DC ก่อนรอบที่สอง:
  ```powershell
  Set-ADAccountPassword -Identity krbtgt -Reset -NewPassword (Read-Host -AsSecureString)
  ```

### Sub: artifact_removal [T1003.001]
- ลบ **เครื่องมือ dump ที่พบ** (เช่น mimikatz/wce/pwdump/procdump ที่ไม่ได้รับอนุญาต) และ **malware payload** จาก disk รวมถึง dump files (.dmp) ที่ยังหลงเหลือ หลังเก็บเป็นหลักฐานแล้ว:
  ```powershell
  Get-Process | Where-Object {$_.Name -match "mimikatz|wce|pwdump"} | Stop-Process -Force
  ```
- ลบ **scheduled task** ที่ถูกสร้างสำหรับ re-dump credential และตรวจ **registry Run keys** / **startup folder**:
  ```powershell
  Get-ScheduledTask | Where-Object {$_.Actions.Execute -match "mimikatz|procdump|rundll32"} | Select-Object TaskPath, TaskName, @{n='Exec';e={$_.Actions.Execute}}, @{n='Args';e={$_.Actions.Arguments}}
  reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run
  ```
  ตรวจรายการก่อน แล้วลบเฉพาะ task ที่ยืนยันว่าเป็นของผู้โจมตีทีละตัว (`Unregister-ScheduledTask -TaskPath <path> -TaskName <name>`) — task ปกติของ Windows หลายตัวรันผ่าน `rundll32` ห้ามลบทั้งรายการที่กรองได้
- Scan ด้วย **Windows Defender Offline scan** เพื่อหาเครื่องมือหรือ payload ที่ผู้โจมตีทิ้งไว้

### Sub: privileged_account_hardening [T1003.001]
- ย้าย privileged account เข้า **Protected Users Security Group** เพื่อบังคับ Kerberos และ block NTLM
- ตรวจสอบและจำกัด **SeDebugPrivilege** ในทุก machine
- Implement **Privileged Access Workstation (PAW)** สำหรับ admin account
- ใช้ **LAPS (Local Administrator Password Solution)** เพื่อ randomize local admin password ทุกเครื่อง และทบทวน **local admin rights** ให้เหลือเท่าที่จำเป็น

## Phase: recovery
### Sub: service_restoration [T1003.001]
- **คืนสิทธิ์บัญชีทีละขั้น** หลังยืนยันว่า RunAsPPL เปิดแล้ว (และ Credential Guard บนเครื่องที่ไม่ใช่ DC) และ **WDigest ถูกปิด** (`UseLogonCredential=0`) บนเครื่องที่เกี่ยวข้องแล้วเท่านั้น
- **ยืนยัน (ไม่ทำซ้ำ) ว่าการ reset ใน Eradication สำเร็จ**: บัญชีในขอบเขตเปลี่ยนรหัสครบ และถ้าเป็น domain compromise ให้ยืนยันว่า krbtgt ครบ 2 ครั้งและ replicate ไปทุก Domain Controller ก่อนประกาศว่าปิดเคส (`repadmin /replsummary`)
- **ถ้าเครื่องที่โดนเป็น DC**: อย่าคืน DC เดิมด้วย offline scan อย่างเดียว — promote DC ใหม่จาก media สะอาด แล้ว demote/ลบ DC เดิมพร้อม metadata cleanup; **เครื่องทั่วไป**: reimage หรือคืนเครือข่ายหลังผ่าน offline scan ด้วย antivirus ยืนยันสะอาด
- แจ้ง **Application Owner / CISO** ว่าระบบกลับมาปกติ พร้อมระบุ credential ชุดใดถูก rotate ไปแล้วบ้าง

### Sub: validation_monitoring [T1003.001]
- เฝ้าระวัง **Sysmon Event ID 10** (LSASS access) และ **Event 4672** ต่ออีกอย่างน้อย 14 วันหลังปิดเคส (มัลแวร์ตระกูลนี้มักกลับมาลองซ้ำ)
- ถ้ามีการ reset krbtgt: ยืนยันว่า **Kerberos ticket เก่าถูก invalidate จริง** — เฝ้า 4769 ที่ไม่มี 4768 คู่กันหลังเวลาที่ reset (ticket ที่ไม่ได้ออกจาก DC)
- เฝ้า **การใช้ credential เดิมหลังเวลาที่ reset** (Event 4624/4625 ด้วยบัญชีที่ rotate แล้ว, Logon Type 9) เพื่อยืนยันว่า credential ที่หลุดใช้ไม่ได้แล้ว
- ทดสอบ login จริงของบัญชีที่ reset password เพื่อยืนยันว่าใช้งานได้ปกติ

### Sub: closure [T1003.001]
- บันทึก **credential ทั้งหมดที่ถูก rotate** (user, service account, krbtgt) ลง incident ticket พร้อมเวลา
- ยืนยันกับ **Forensic Analyst** ว่าหลักฐาน (memory dump, log) ถูกเก็บและ hash ครบตาม chain of custody ก่อนปิดเคส
- ส่งต่อ **Credential Guard / LAPS rollout ที่ยังไม่ครบทุกเครื่อง** เป็น follow-up item พร้อมกำหนดเวลา
