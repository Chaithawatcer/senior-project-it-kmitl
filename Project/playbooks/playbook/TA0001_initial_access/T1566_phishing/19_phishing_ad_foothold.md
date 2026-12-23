---
threat_name: Phishing Leading to AD Foothold
technique_ids: ["T1566"]
severity: High
source_doc: Phishing_AD_Foothold_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

**Scenario:** ผู้โจมตีส่งอีเมลหลอกให้ผู้ใช้เปิดไฟล์แนบหรือลิงก์ ผลมี 2 ทาง: (1) **รันโค้ดบน workstation** แล้วใช้เครื่องที่ join โดเมนนั้นสำรวจและเข้าสู่ AD ต่อ หรือ (2) **ผู้ใช้กรอกรหัสผ่านโดเมน** ในหน้าเว็บปลอม แล้วผู้โจมตีนำไปล็อกอินจากภายนอก (ดู T1078.002/T1133) อีเมลหนึ่งแคมเปญมักส่งถึงหลายคน จึงต้องหาผู้รับทุกคน ไม่ใช่แค่คนที่ขึ้น alert

**Lessons learned:** อีเมลผ่าน filter มาได้อย่างไร, ผู้ใช้รายงานช้าหรือเร็วแค่ไหน, ทำไมไฟล์รันได้บนเครื่อง, ผู้ใช้มีสิทธิ์ local admin หรือไม่

**Improvements:** บล็อก macro จากอินเทอร์เน็ต, ASR rules, ปุ่มรายงาน phishing, MFA, LAPS และ admin tiering เพื่อไม่ให้ workstation เครื่องเดียวพาไปถึง AD

## Phase: preparation
### Sub: incident_readiness [T1566]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เข้าถึง log ของ mail gateway/mail server (message trace), web proxy/DNS, Security log ของ workstation (4688 พร้อม command line) และ Sysmon ถ้าติดตั้งไว้ และ Security log ของ DC (4624/4768/4769)
- มีสิทธิ์ **ค้นและดึงอีเมลออกจากทุก mailbox**, เครื่องวิเคราะห์ไฟล์แนบ/URL ที่แยกจากเครือข่าย และช่องทางให้ผู้ใช้รายงานอีเมล
- ยืนยันผู้มีสิทธิ์: Network Admin ที่ย้าย workstation เข้า VLAN กักกันหรือปิด port ได้, Endpoint Admin ที่เก็บ memory และเข้าถึงเครื่องได้, AD Admin ที่ disable/reset บัญชีได้ และ Mail Admin

### Sub: team_and_communication [T1566]
- ทีม: Incident Commander, SOC Analyst, Mail Admin, Endpoint Admin, Network Admin, AD Admin, Help Desk (รับแจ้งและติดต่อผู้ใช้)
- แจ้งผู้ใช้ที่ได้รับอีเมลผ่าน **ช่องทางอื่นที่ไม่ใช่การตอบอีเมลฉบับนั้น** และไม่ตำหนิผู้ที่คลิก เพื่อให้กล้ารายงาน

## Phase: detection_analysis
### Sub: phishing_email_analysis [T1566]
- วิเคราะห์อีเมลต้นเหตุ: ผู้ส่งจริงและ header, ผล SPF/DKIM/DMARC, URL, ไฟล์แนบ (ชื่อ, hash) — เปิดไฟล์หรือลิงก์ใน **sandbox** เท่านั้น และระวังว่าการอัปโหลดไฟล์ขึ้นบริการสาธารณะทำให้ข้อมูลองค์กรรั่วหรือผู้โจมตีรู้ตัว
- ค้นจาก message trace หา **ผู้รับทุกคนในแคมเปญเดียวกัน** ด้วยผู้ส่ง, หัวเรื่อง, URL และ hash แล้วแยกเป็น ได้รับ / เปิดหรือคลิก / กรอกรหัสหรือรันไฟล์
- ตรวจจาก web proxy/DNS ว่าเครื่องใดเข้า URL นั้น และสอบถามผู้ใช้ว่ากรอกรหัสหรืออนุญาตให้ไฟล์ทำงานหรือไม่

### Sub: workstation_execution_analysis [T1566]
- ตรวจ **process ที่เกิดจากไฟล์แนบหรือลิงก์**: Sysmon 1/4688 ที่ parent เป็น Outlook, Word, Excel หรือ browser แล้วเกิด `powershell.exe`, `cmd.exe`, `mshta.exe`, `wscript.exe`, `rundll32.exe` พร้อม command line
- ตรวจกรณีที่ **parent เป็น `explorer.exe`** ด้วย — เกิดเมื่อผู้ใช้เปิดไฟล์ LNK, ไฟล์ใน ZIP/ISO หรือวางคำสั่งใน Run เอง ให้ดู command line และเวลาเทียบกับการเปิดอีเมลหรือดาวน์โหลด เพราะ `explorer.exe` เป็น parent ของโปรแกรมปกติด้วย
- ตรวจ **ไฟล์ที่ถูกวาง** (Sysmon 11), **การติดต่อออกภายนอก** (Sysmon 3/22) และ **persistence** (scheduled task 4698, Run key — Sysmon 13, service 7045)

### Sub: ad_pivot_scope [T1566]
- ตรวจว่า **เครื่องหรือบัญชีนั้นถูกใช้เข้าสู่ AD ต่อหรือไม่**: 4624/4648 จาก workstation ไปเครื่องอื่น, 4769 จำนวนผิดปกติ (roasting — ดู T1558.003), การ query LDAP จำนวนมาก และ Sysmon 10 ไป `lsass.exe` (ดู T1003.001)
- ถ้ามีการกรอกรหัส: ตรวจ logon ของบัญชีนั้นจาก IP ภายนอกหลังเวลาที่กรอก ทั้ง VPN และ webmail (ดู T1078.002/T1133) และตรวจ mailbox ว่ามี **inbox rule, การ forward ออกภายนอก หรือสิทธิ์ delegate** ที่เพิ่มหลังเวลานั้นหรือไม่ รวมถึงอีเมลหลอกที่ส่งต่อจากบัญชีนี้
- ทำรายการ **บัญชีที่เคยล็อกอินบน workstation ที่ถูกยึด** โดยเฉพาะบัญชี admin/Help Desk — ถือว่า credential อาจหลุด
- สรุปขอบเขต (ผู้รับ, เครื่องที่รันไฟล์, บัญชีที่หลุด, การเข้าถึง AD) และ timeline ส่งต่อ Containment

## Phase: containment
### Sub: evidence_preservation [T1566]
- เก็บ **อีเมลต้นฉบับพร้อม header** และไฟล์แนบ (ใส่ไฟล์ zip ที่มีรหัสผ่าน) ก่อนดึงออกจาก mailbox
- เก็บ memory (เช่น winpmem) และ export Security/Sysmon log ของ workstation ที่รันไฟล์ก่อนหยุด process หรือปิดเครื่อง พร้อม hash

### Sub: short_term [T1566]
1. **isolate workstation ที่รันไฟล์** (ย้ายเข้า VLAN กักกันหรือปิด port ที่ switch; เครื่องที่ใช้ Wi-Fi ให้ตัดออกจาก wireless) หยุด process ของผู้โจมตี — ไม่ปิดเครื่องก่อนเก็บ memory
2. **disable บัญชีที่กรอกรหัสหรือถูกใช้ต่อ** และตัด session ที่เปิดอยู่ ระหว่างรอ reset ใน Eradication
3. **กักอีเมลออกจากทุก mailbox** ที่ได้รับแคมเปญเดียวกัน รวมถึงอีเมลที่ถูกส่งต่อภายใน
4. **block ผู้ส่งและ hash ไฟล์แนบ** ที่ mail gateway, **โดเมน/URL** ที่ web proxy/DNS และ **IP** ที่ firewall — การห้ามรันไฟล์ตาม hash บนเครื่องใช้ AppLocker/WDAC ผ่าน GPO
5. แจ้งเตือนผู้ใช้ที่ได้รับอีเมลและให้ผู้ที่คลิกติดต่อ Help Desk ทันที

## Phase: eradication
### Sub: credential_reset [T1566]
- reset รหัส **ทุกบัญชีที่กรอกรหัส** และ **ทุกบัญชีที่เคยล็อกอินบน workstation ที่ถูกยึด** โดยเริ่มจากบัญชีสิทธิ์สูง และหมุนรหัส local admin ของเครื่องนั้นผ่าน LAPS
- ถ้าพบการเข้าถึง DC หรือ dump credential ของโดเมน ให้ขยายการ reset ตามแนวทาง T1003.006/T1558.001

### Sub: payload_removal [T1566]
- ลบ **ไฟล์, scheduled task, service และ Run key** ที่มากับ phishing บนทุกเครื่องที่รันไฟล์ — เครื่องที่มีการรันโค้ดสำเร็จให้ reimage ใน Recovery แทนการล้างด้วยมือ
- ลบอีเมลที่กักไว้ถาวรหลังเก็บหลักฐาน และค้นซ้ำว่าไม่เหลือใน mailbox ใด
- ลบ **inbox rule, การ forward และสิทธิ์ delegate** ที่ผู้โจมตีเพิ่มใน mailbox หลังเก็บเป็นหลักฐาน — การ reset รหัสไม่ลบสิ่งเหล่านี้

### Sub: hardening [T1566]
- **บล็อก macro ในไฟล์ที่มาจากอินเทอร์เน็ต** ผ่าน GPO และเปิด ASR rule ที่ห้าม Office สร้าง child process — ทดสอบโหมด audit ก่อน
- ตั้ง **DMARC/SPF/DKIM** และกฎ mail gateway สำหรับชนิดไฟล์ที่ใช้โจมตี
- ลดทางจาก workstation ไป AD: ถอดสิทธิ์ local admin ของผู้ใช้, LAPS, ห้ามบัญชี Tier 0 ล็อกอิน workstation และบังคับ MFA ช่องทางภายนอก

## Phase: recovery
### Sub: service_restoration [T1566]
- **reimage workstation ที่รันไฟล์** แล้วคืนเครือข่ายหลัง patch, antivirus อัปเดตแล้ว และ log ของเครื่องเข้า SIEM ปกติ
- คืนบัญชีหลัง reset และยืนยันตัวตนเจ้าของผ่านช่องทางที่ไม่ใช่อีเมล

### Sub: validation_monitoring [T1566]
- ยืนยันว่าไม่มีเครื่องใดติดต่อ โดเมน/IP ของแคมเปญ และไม่มี logon ด้วยรหัสเดิมหลังเวลาที่ reset
- เฝ้าอีเมลรูปแบบเดียวกัน, process ลูกของ Office และ logon ของบัญชีที่ได้รับผลกระทบต่ออย่างน้อย 30 วัน

### Sub: closure [T1566]
- **ปิดเคสได้เมื่อ**: ผู้รับทุกคนในแคมเปญถูกตรวจครบ, อีเมลถูกลบครบ, บัญชีและเครื่องในขอบเขต reset/reimage แล้ว, ยืนยันได้ว่าผู้โจมตีไปถึง AD หรือไม่ และไม่พบกิจกรรมใหม่ตลอดช่วงเฝ้าระวัง
- บันทึก IoC, จำนวนผู้รับ/ผู้คลิก, ข้อมูลที่อาจรั่ว (ส่งต่อฝ่ายกฎหมาย/PDPA ถ้ามีข้อมูลส่วนบุคคล) และส่งต่อการอบรมผู้ใช้กับงาน hardening ที่ยังไม่ครบเป็น follow-up พร้อมกำหนดเวลา
