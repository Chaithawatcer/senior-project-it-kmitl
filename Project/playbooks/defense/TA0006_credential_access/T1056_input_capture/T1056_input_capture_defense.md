---
threat_name: "Input Capture (Technique Defense Guide)"
technique_ids: ["T1056", "T1056.001"]
severity: Medium
source_doc: "T1056_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตีที่ยึดเครื่องได้แล้ว **รอให้ผู้ใช้พิมพ์รหัสผ่านเอง** — keylogger
> (.001) ผ่าน `SetWindowsHookEx`/`GetAsyncKeyState`/raw input, หน้าต่าง credential prompt ปลอม หรือ
> hook ในแอป ในบริบท AD เป้าหมายคือ **session ของ admin ที่ RDP/ล็อกอินเข้ามาเครื่องที่ถูกยึด** แล้วพิมพ์
> รหัส Domain Admin (หรือ PIN smartcard, รหัส `runas`) — ได้ plaintext ที่ใช้ได้ทุกที่ แม้องค์กรเปิด
> Credential Guard แล้วก็ตาม เพราะดักก่อนถึง LSASS การป้องกันหลักจึงเป็น **tiering: อย่าพิมพ์ credential
> สิทธิ์สูงบนเครื่องที่ไว้ใจไม่ได้** และใช้ authentication ที่ไม่มีอะไรให้ดัก (smartcard/FIDO2/WHfB)

> **หมายเหตุ:** ATT&CK ไม่มี mitigation อย่างเป็นทางการสำหรับ T1056.001 (จึงไม่มีไฟล์ `_mitigations.md`
> ของ sub นี้) เอกสารนี้เป็นแหล่ง control หลักของ technique นี้ใน KB

## Phase: preparation
### Sub: admin_tiering_prep [T1056] {proactive}
- บังคับ **administrative tier model**: บัญชี Tier 0 (DA/EA) ล็อกอินได้เฉพาะ DC/PAW (GPO "Deny log on locally / through Remote Desktop" บน Tier 1/2) — ถ้า admin ไม่เคยพิมพ์รหัสบนเครื่อง user ที่ถูกยึด keylogger ก็ไม่มีอะไรให้ดัก
- ให้ admin ใช้ **phishing-resistant authentication** (smartcard, FIDO2, Windows Hello for Business) แทนการพิมพ์รหัสผ่าน

## Phase: detection_analysis
### Sub: input_capture_detection [T1056]
- เฝ้า **credential prompt ปลอม**: PowerShell ที่เรียก `Get-Credential`/`$Host.UI.PromptForCredential` หรือ `CredUIPromptForCredentials` จาก process ที่ไม่ใช่แอปที่ควรขอ, และแอป/HTA ที่จำลองหน้าต่าง Windows Security
- ยืนยันขอบเขต: ใคร (โดยเฉพาะ admin) ล็อกอินหรือ RDP เข้าเครื่องนั้นระหว่างที่ keylogger ทำงาน (Event 4624 Logon Type 2/10/11)

### Sub: keylogger_detection [T1056.001]
- ใช้ EDR จับ **API ของ keylogger** (`SetWindowsHookEx` WH_KEYBOARD_LL, `GetAsyncKeyState` แบบวนถี่, `RegisterRawInputDevices`) จาก process ที่ไม่มีหน้าต่าง/ไม่ใช่ input method ปกติ, เครื่องมือรู้จัก (PowerSploit `Get-Keystrokes`, Cobalt Strike `keylogger`, Meterpreter `keyscan_start`)
- เฝ้า **ไฟล์ log ที่ถูกเขียนต่อเนื่องในโฟลเดอร์ temp** โดย process ที่ฉีดเข้า `explorer.exe`/`winlogon.exe` และ process injection (Sysmon 8/10) เข้า process ของ session admin

## Phase: containment
### Sub: input_capture_containment [T1056] {reactive}
- **isolate เครื่องที่มี keylogger**
- ถ้ามีบัญชี Tier 0 ถูกพิมพ์บนเครื่องนั้น ให้ยกระดับเป็นเหตุ privileged credential compromise: ตรวจการใช้บัญชีนั้นจากที่อื่น และเพิกถอน session/ticket ที่เปิดอยู่

### Sub: keylogged_account_urgent_reset [T1056] {reactive} {early}
- **reset รหัสทุกบัญชีที่พิมพ์บนเครื่องที่มี keylogger ระหว่างช่วงเวลาที่ถูกดัก** โดยเริ่มจากบัญชี admin — ดูจาก logon interactive/RDP ใน Event 4624 และ RDP log (TerminalServices-LocalSessionManager 21/25)
- เหตุที่ทำใน Containment: keylogger ได้รหัส plaintext ไปแล้ว ผู้โจมตีใช้ได้ทันที

## Phase: eradication
### Sub: input_capture_cleanup [T1056] {reactive}
- ลบ keylogger และ persistence ที่ใช้โหลดมัน (Run key, scheduled task, service, DLL ที่ inject) หรือ reimage เครื่องถ้ายืนยันความสะอาดไม่ได้

### Sub: remove_typed_credential_exposure [T1056.001]
- ใช้ **Remote Credential Guard / Restricted Admin mode** สำหรับ RDP ของ admin, ห้ามใช้บัญชี privileged ทำงานทั่วไป และบังคับ smartcard/WHfB สำหรับ Tier 0 — ลดจำนวนครั้งที่รหัสสิทธิ์สูงถูกพิมพ์ลงคีย์บอร์ดจริง
- จำกัด **local admin บน workstation** และใช้ application control (WDAC/AppLocker) กันการติดตั้งเครื่องมือ hook

## Phase: recovery
### Sub: input_capture_monitoring [T1056]
- คง detection ของ **keyboard hook API จาก process ผิดปกติ** และ alert เมื่อ **บัญชี Tier 0 ล็อกอินเครื่องที่ไม่ใช่ PAW/DC** (ทั้งเป็นการละเมิด tiering และเป็นจังหวะที่ keylogger จะได้ของ)
