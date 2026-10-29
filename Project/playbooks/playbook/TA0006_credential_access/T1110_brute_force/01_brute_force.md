---
threat_name: Brute Force
technique_ids: ["T1110.001", "T1110.003"]
severity: Medium
source_doc: Brute_Force_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

> ระบบเปลี่ยนเป็น 5 phase (NIST SP 800-61) แล้ว — Preparation และ Detection & Analysis ย้ายไปอยู่ใต้หัวข้อ Phase ด้านล่าง
> ส่วนนี้เหลือเฉพาะบริบทที่ไม่ใช่ขั้นตอนตอบสนอง จึงไม่ถูก `01_ingest.py` ดึงเข้า ChromaDB

**Lessons learned (ทำหลังปิดเคส):** เช็คว่า Lockout Policy มีอยู่แล้วหรือไม่และทำไมไม่ block ทัน, MFA ถูก enforce กับบัญชีที่ถูก target หรือไม่, ประเมิน MTTD ว่า SIEM alert เร็วพอไหม, ผลกระทบต่อ business operations, มี password reuse ข้ามระบบหรือไม่

**Improvements ที่ควรผลักดันต่อ:** บังคับ MFA ทุกบัญชีโดยเฉพาะ privileged ภายใน 30 วัน, เพิ่ม SIEM rule ตรวจ password spray pattern, deploy Identity Protection, ทำ Privileged Access Workstation (PAW), จัด training เรื่อง password manager

## Phase: preparation
### Sub: incident_readiness [T1110.001, T1110.003]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เข้าถึง Security log ของ DC (4624/4625/4740/4771), Linux auth log (`/var/log/auth.log`, `/var/log/secure`), web/VPN/RADIUS log และ Entra ID sign-in log ได้ครบช่วงเวลา พร้อมเครื่องมือ GeoIP
- ยืนยันว่ามี **ช่องทาง reset รหัส/unlock ที่ verify ตัวตนผ่าน out-of-band** และระบบ MFA ที่เปิดใช้ฉุกเฉินกับบัญชีเป้าหมายได้ทันที
- ยืนยันผู้มีสิทธิ์: Network Engineer ที่ block IP ได้, AD Admin ที่ระงับ/reset บัญชีได้, Help Desk ที่ verify ตัวตนก่อน unlock

### Sub: team_and_communication [T1110.001, T1110.003]
- ทีม: Incident Commander (ตัดสินใจ block IP/lockout), SOC Analyst L2, AD Admin, Network Engineer, Application Owner, Help Desk
- แจ้ง AD Admin ทันทีเมื่อมีบัญชีถูก lock > 10 บัญชี, ส่ง P2 alert ถึง CISO ถ้าบัญชี admin ถูกเล็ง, แจ้งรหัสใหม่ผ่าน secure channel, ประสาน HR ถ้าบัญชีผู้บริหารถูกเล็ง

## Phase: detection_analysis
### Sub: attack_pattern_analysis [T1110.001, T1110.003]
- แยกมิติการโจมตีจาก Event 4625/4771 และ log ของช่องทางที่ถูกยิง: **depth** (failure ต่อ IP สูง เช่น > 50 ครั้ง/5 นาทีที่บัญชีเดียว, Kerberos error 0x18) กับ **breadth/spraying** (บัญชี distinct ต่อ IP สูงแต่แต่ละบัญชีลองน้อย, low-and-slow) — ใช้เลือกมาตรการใน Containment
- ตรวจ **ต้นทาง**: IP/ASN/ประเทศ, Tor exit node/VPN, ช่องทาง (VPN, OWA, RDP, SSH, Entra) และ username pattern (admin, administrator, admin1…)

### Sub: compromise_and_scope [T1110.001, T1110.003]
- หา **บัญชีที่ login สำเร็จหลังถูกลอง** (Event 4624 จาก IP เดียวกันตามหลัง 4625, sign-in สำเร็จใน Entra/VPN) — บัญชีเหล่านี้คือบัญชีที่หลุด
- ตรวจ **สิ่งที่ทำหลัง login สำเร็จ**: process ใหม่, local user ใหม่, scheduled task, การเข้าถึงระบบอื่นด้วยบัญชีนั้น และสิทธิ์ของบัญชี (privileged หรือไม่)
- สรุป **timeline และขอบเขต** (บัญชี, IP, ช่องทาง, ระบบที่ถูกเข้าถึง) ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1110.001, T1110.003]
1. **ระงับเฉพาะบัญชีที่ login สำเร็จหลังถูก brute force หรือบัญชี high-value ที่เป็นเป้าโดยตรง** ชั่วคราว: `Disable-ADAccount -Identity <username>` — ห้าม disable ทุกบัญชีที่ถูกลอง เพราะตอนโดน spraying จะกลายเป็น self-DoS (ผู้โจมตี lock ผู้ใช้จริงยกแผง) ให้ตัดที่ IP/behavior ในข้อ 2–4 ก่อน
2. **Block source IP** ที่ Firewall ทันที: `netsh advfirewall firewall add rule name="Block Brute Force" dir=in action=block remoteip=<attacker_ip>`
3. **เปิด fail2ban** สำหรับ SSH บน Linux หากยังไม่ได้เปิด: `systemctl enable --now fail2ban`
4. **บังคับ CAPTCHA** ที่ login page สำหรับ IP ที่มี failure > 5 ครั้ง
5. **Revoke active session/refresh token** ของบัญชีที่ login สำเร็จ (Event 4624 หลังถูก brute force) — การ reset รหัสผ่านทำใน Eradication
6. **เปิด MFA ฉุกเฉิน** สำหรับ privileged account ทุก account ที่ยังไม่มี MFA

### Sub: long_term [T1110.001, T1110.003]
- long-term ในเฟสนี้คือมาตรการ**ชั่วคราว**ระหว่างสอบสวน — policy ถาวรอยู่ใน Eradication (patching)
- **long-term — เข้ม threshold ชั่วคราว** ที่ช่องทางที่ถูกยิง (lockout/rate limit/CAPTCHA) และ **geo-block ชั่วคราว** ประเทศ/ASN ต้นทาง จนกว่าจะยืนยันว่าการโจมตีหยุด
- **long-term — เฝ้าระวังเพิ่มชั่วคราว** บนบัญชีที่ถูกเล็งและ IP/ASN ต้นทาง เพื่อจับความพยายามรอบใหม่ระหว่างสอบสวน

### Sub: evidence_preservation [T1110.001, T1110.003]
- Export **Windows Security Event Log** ทั้งหมด ช่วง incident: `wevtutil epl Security C:\evidence\security_log.evtx`
- เก็บ **auth.log** บน Linux: `cp /var/log/auth.log /evidence/auth.log && sha256sum /evidence/auth.log`
- บันทึก **IP list ที่เกี่ยวข้อง** พร้อม timestamp และ GeoIP ลงใน CSV
- เก็บ **AD audit log** โดยเฉพาะ Event 4625, 4740, 4624 ช่วง incident
- Screenshot **SIEM dashboard** ที่แสดง attack pattern

## Phase: eradication
### Sub: credential_reset [T1110.001, T1110.003]
- **Reset password** ทุก account ที่ถูก brute force สำเร็จ และ force password change at next logon — session/token ถูก revoke แล้วใน Containment
- ถ้าบัญชีนั้นใช้รหัสเดียวกันกับระบบอื่น (password reuse) ให้เปลี่ยนรหัสที่ระบบนั้นด้วย

### Sub: process_removal [T1110.001, T1110.003]
- ยืนยันว่าไม่มี **backdoor process** ที่ถูกสร้างหลัง successful login:
  ```powershell
  Get-Process | Where-Object {$_.StartTime -gt (Get-Date).AddHours(-24)} | Select-Object Name, Id, StartTime, Path
  ```
- ตรวจสอบ **scheduled task** ที่สร้างโดย account ที่ถูก compromise:
  ```powershell
  Get-ScheduledTask | Where-Object {$_.Principal.UserId -eq "<compromised_user>"}
  ```
- ตรวจสอบ **new local user** ที่ถูกสร้างหลัง brute force สำเร็จ: `net user` และ `Get-LocalUser`

### Sub: persistence_removal [T1110.001, T1110.003]
- ลบ **SSH authorized_keys** ที่ถูกเพิ่มโดย attacker: `cat ~/.ssh/authorized_keys` และลบ key ที่ไม่รู้จัก
- ตรวจสอบ **sudoers file** บน Linux: `cat /etc/sudoers` และ `/etc/sudoers.d/`
- ลบ **registry Run key** ที่ถูกเพิ่มโดย account ที่ถูก compromise:
  ```powershell
  Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
  ```

### Sub: hardening [T1110.001, T1110.003]
- **อัปเดต Account Lockout Policy** ผ่าน Group Policy: Computer Configuration → Windows Settings → Security Settings → Account Policies (เช่น lockout หลัง 5–10 failures, reset counter ทุก 30 นาที — ระวัง threshold ต่ำเกินจนผู้โจมตีใช้ lock ผู้ใช้จริงได้)
- ติดตั้ง **MFA สำหรับ remote access ทุก protocol** (VPN, RDP, OWA, SSH): Entra ID MFA, Duo
- ใช้ **Geo-blocking ถาวร** สำหรับประเทศที่ไม่มี business relationship และ **Adaptive Authentication** ที่เพิ่ม friction เมื่อ login จาก IP/device ใหม่
- ติดตั้ง **Honeypot account** (เช่น account ชื่อ "admin" ที่ไม่ได้ใช้จริง) สำหรับ early warning
- อัปเดต **SSH configuration**: ปิดการล็อกอินด้วยรหัสผ่าน (ตั้ง `PasswordAuthentication no` ใน `/etc/ssh/sshd_config`) ใช้ key-based auth เท่านั้น
- ทบทวน **password complexity policy**: minimum 14 characters, check against HaveIBeenPwned wordlist

## Phase: recovery
### Sub: service_restoration [T1110.001, T1110.003]
- **Unlock account** เฉพาะหลัง verify identity เจ้าของบัญชีผ่านช่องทาง out-of-band (โทรศัพท์/ต่อหน้า) ไม่ใช่ตาม request ทาง email/chat เพียงอย่างเดียว
- **คืนสิทธิ์ทีละขั้น**: เปิด MFA ให้บัญชีที่ถูก target ก่อน แล้วค่อย unlock ไม่ปลด lockout ก่อนมี MFA
- ทยอย **ผ่อนคลาย geo-block/CAPTCHA ชั่วคราว** ที่เปิดไว้ตอน containment กลับสู่ policy ปกติ เมื่อยืนยันว่าการโจมตีหยุดแล้วอย่างน้อย 24–48 ชั่วโมง
- แจ้ง **Application Owner / Help Desk** ว่าบัญชีกลับมาใช้งานได้แล้ว พร้อมสรุปเงื่อนไขที่เปลี่ยน (เช่น ต้องใช้ MFA ทุกครั้ง)

### Sub: validation_monitoring [T1110.001, T1110.003]
- ยืนยันว่าไม่มี **session ค้าง** หรือ token เก่าที่ยังใช้ได้หลัง reset password: ตรวจว่า refresh token/session บน cloud identity และ VPN ถูก revoke แล้ว (ทำใน Containment) และเฝ้า 4624/4769 ของบัญชีนั้นหลังเวลาที่ reset (`klist purge` ล้างแค่ cache บนเครื่องที่รัน ไม่ได้ revoke ticket ที่ถูกนำไปใช้ที่อื่น)
- เฝ้าระวัง **Event ID 4625/4740 ซ้ำ** จาก IP หรือบัญชีเดิมต่ออีกอย่างน้อย 7 วัน ก่อนปิดเคส
- ยืนยันว่า **MFA enrollment** ของบัญชีที่ถูก target สำเร็จจริง (ทดสอบ login จริงหนึ่งรอบ)
- เทียบ **baseline การล็อกอิน** ของบัญชีก่อน/หลังเหตุการณ์ว่ากลับสู่ภาวะปกติ

### Sub: closure [T1110.001, T1110.003]
- บันทึก **สรุปเหตุการณ์และเงื่อนไขการปิดเคส** ลง incident ticket (เวลาเริ่ม/จบ, บัญชี/IP ที่เกี่ยวข้อง, มาตรการที่คงไว้ถาวร)
- ยืนยันกับ **Application Owner** ว่า business operations กลับมาปกติ ไม่มี ticket ค้างจากผู้ใช้ที่ถูกกระทบ
- ส่งต่อรายการ **มาตรการระยะยาวที่ยังไม่เสร็จ** (เช่น MFA ทุก account, geo-blocking ถาวร) เป็น follow-up item ไม่ใช่ปิดเงียบ
