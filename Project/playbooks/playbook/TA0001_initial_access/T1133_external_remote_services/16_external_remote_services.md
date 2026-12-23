---
threat_name: External Remote Service Access (VPN / RD Gateway / Citrix / Exchange)
technique_ids: ["T1133"]
severity: High
source_doc: External_Remote_Services_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

**Scenario:** ผู้โจมตีเข้าองค์กรจากอินเทอร์เน็ตผ่านบริการ remote access ที่ผูกการยืนยันตัวตนกับ AD — VPN, RD Gateway, Citrix หรือ Exchange (OWA/ECP) — ด้วย credential ที่ได้มา แล้วใช้ช่องทางนั้นเป็นฐานเข้าถึงเครือข่ายภายในและกลับเข้ามาซ้ำ เล่มนี้เน้นที่ **ตัวบริการและ session** ส่วนการสืบบัญชีที่หลุดดู T1078 และการเจาะช่องโหว่ของบริการดู T1190

**Lessons learned:** บริการใดเปิดสู่อินเทอร์เน็ตโดยไม่มี MFA, มีช่องทาง remote access ที่ไม่ได้อนุมัติหรือไม่, ผู้ใช้จาก VPN เข้าถึงเครือข่ายภายในได้กว้างเกินไปหรือไม่

**Improvements:** MFA ทุกบริการภายนอก, ทะเบียนบริการที่เปิดสู่อินเทอร์เน็ต, แบ่ง segment ของ VPN pool, external port scan เป็นรอบ

## Phase: preparation
### Sub: incident_readiness [T1133]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เข้าถึง log ของบริการที่เกี่ยวข้อง — VPN gateway, RD Gateway (`Microsoft-Windows-TerminalServices-Gateway/Operational`), Citrix gateway, IIS log ของ Exchange — และ log การยืนยันตัวตน RADIUS/NPS (6272/6273) กับ Security log ของ DC
- มี **ทะเบียนบริการ remote access ที่เปิดสู่อินเทอร์เน็ต** พร้อมเจ้าของ, วิธียืนยันตัวตน และสถานะ MFA รวมถึงตาราง IP ของ VPN pool
- ยืนยันผู้มีสิทธิ์: Network Admin ที่ตัด session, block IP และปิดบริการได้ทันที และผู้มีอำนาจอนุมัติการปิดบริการที่กระทบผู้ใช้ทั้งองค์กร พร้อมช่องทาง remote access สำรองสำหรับทีมตอบสนองเหตุ

### Sub: team_and_communication [T1133]
- ทีม: Incident Commander (ตัดสินใจปิดบริการ), Network Admin (VPN/gateway), AD Admin, SOC Analyst, ผู้ดูแล Exchange/Citrix ตามบริการที่โดน, Help Desk (รับผลกระทบจากผู้ใช้ remote)

## Phase: detection_analysis
### Sub: remote_session_analysis [T1133]
- ยืนยัน **session ที่ผิดปกติ** จาก log ของบริการ: บัญชี, IP/ประเทศ/ASN ต้นทาง, อุปกรณ์หรือ client, เวลาเริ่ม-จบ และปริมาณข้อมูล เทียบกับการใช้งานปกติของบัญชีนั้น
- ดู log ตามชนิดบริการ: **VPN** — การเชื่อมต่อและ IP ที่ได้รับ, NPS 6272/6273; **RD Gateway** — Event 302/303 (เชื่อมต่อ/ตัดการเชื่อมต่อ พร้อมเครื่องปลายทาง); **Exchange** — IIS log ของ `/owa`, `/ecp`, `/ews`; **Citrix** — log การล็อกอินและแอปที่เปิด
- ตรวจว่า session ผ่าน **MFA** หรือเข้าทาง profile/protocol ที่ได้รับยกเว้น และมี login ไม่สำเร็จจำนวนมากก่อนหน้าหรือไม่
- แยกว่าเป็น **การใช้ credential** หรือ **การเจาะตัวอุปกรณ์/บริการ** — ถ้าพบ session ที่ไม่มีการยืนยันตัวตนคู่กัน หรือมีบัญชี/การตั้งค่าใหม่บน gateway ให้ทำตามแนวทาง T1190 ด้วย
- ถ้าเข้าทาง **Exchange/OWA**: ตรวจ mailbox ของบัญชีที่ถูกใช้ — inbox rule, การ forward ออกภายนอก, สิทธิ์ delegate และอุปกรณ์ ActiveSync ที่เพิ่มช่วงเหตุ — เพราะผู้โจมตียังได้รับอีเมลต่อผ่าน rule/forwarding แม้ reset รหัสแล้ว

### Sub: internal_access_scope [T1133]
- โยง **IP ที่ session ได้รับกับกิจกรรมภายใน**: Event 4624 (Logon Type 3/10) บน server, 4768/4769/4776 บน DC และ firewall log จาก VPN pool เพื่อทำรายการระบบที่ถูกเข้าถึง
- หา **บัญชีอื่นที่เชื่อมต่อจาก IP หรืออุปกรณ์เดียวกัน** และ session อื่นของบัญชีเดียวกันบนบริการภายนอกทุกตัว ไม่ใช่เฉพาะบริการที่ขึ้น alert
- ค้นหา **ช่องทาง remote access ที่ไม่ได้อนุมัติ** ซึ่งผู้โจมตีอาจเปิดไว้ เช่น โปรแกรม remote support, บัญชี VPN ใหม่ หรือ RDP ที่เปิดตรงสู่อินเทอร์เน็ต
- ตรวจว่า **ลามถึงระดับโดเมนหรือไม่**: DCSync (Event 4662 บน DC — ดู T1003.006), การล็อกอินเข้า DC และการเพิ่มสมาชิกกลุ่มสิทธิ์สูง (4728/4732/4756)
- สรุปขอบเขต (บริการ, บัญชี, IP ผู้โจมตี, ระบบภายในที่ถูกเข้าถึง) และ timeline ส่งต่อ Containment

## Phase: containment
### Sub: evidence_preservation [T1133]
- **ก่อนตัด session**: export log และรายการ session ที่เปิดอยู่ของ gateway (บัญชี, IP ต้นทาง, IP ที่ได้รับ, เวลา) เพราะข้อมูล session อาจหายเมื่อตัดการเชื่อมต่อหรือ restart อุปกรณ์
- เก็บ configuration ปัจจุบันของ gateway และ Security log ของ DC/server ที่ถูกเข้าถึง พร้อม hash

### Sub: short_term [T1133]
1. **disable บัญชีที่ถูกใช้** หรือถอนสิทธิ์ remote access ของบัญชีที่ระบบพึ่ง ระหว่างรอ reset ใน Eradication และตรวจว่ามีผลที่ DC ที่ gateway ใช้ยืนยันตัวตนแล้ว — ทำก่อนตัด session เพื่อไม่ให้ผู้โจมตีต่อกลับด้วยรหัสเดิม; บัญชี local บน gateway ต้องปิดที่ตัวอุปกรณ์
2. **ตัด session ของผู้โจมตีที่ gateway ทันทีหลังข้อ 1** และ logoff session ที่ต่อเข้า server ภายในแล้ว — การ disable บัญชีไม่ตัด session ที่เปิดอยู่ และการตัด VPN อย่างเดียวไม่ปิด session บน server; ถ้า disable ได้ไม่ทันทีขณะข้อมูลกำลังรั่ว ให้ตัด session หรือ block IP ก่อน แล้วตัดซ้ำหลัง disable
3. **block IP ต้นทาง** ที่ gateway/firewall และจำกัดการเข้าถึงจาก VPN pool ไปยัง server สำคัญเป็นการชั่วคราว
4. ถ้าหลายบัญชีถูกใช้หรือสงสัยว่าอุปกรณ์ถูกเจาะ ให้ **ปิดบริการนั้นชั่วคราว** โดย Incident Commander อนุมัติ และแจ้งผู้ใช้ถึงช่องทางสำรอง
5. **หยุด process ของผู้โจมตีและ isolate เครื่องภายในที่ผู้โจมตีรันคำสั่งหรือวางเครื่องมือ** (ย้ายเข้า VLAN กักกันหรือปิด port ที่ switch) หลังเก็บหลักฐาน

## Phase: eradication
### Sub: credential_reset [T1133]
- **reset รหัสทุกบัญชีที่ถูกใช้ผ่านบริการ** และให้ลงทะเบียน MFA ใหม่หลังยืนยันตัวตนเจ้าของ
- เพิกถอนและออกใหม่ **certificate หรือ pre-shared key ของ VPN** ที่ผู้โจมตีอาจได้ไป
- ถ้าอุปกรณ์ gateway ถูกเจาะ ให้ reset **service account ที่ gateway ใช้ต่อกับ AD** (LDAP bind) และ RADIUS shared secret เพราะเก็บอยู่ในอุปกรณ์
- ถ้าพบการยึดระดับโดเมน ให้ขยายการ reset ตามแนวทาง domain compromise (ดู T1003.006/T1558.001)

### Sub: unauthorized_access_removal [T1133]
- ลบ **บัญชี, profile, กฎ firewall และการตั้งค่าที่ผู้โจมตีเพิ่ม** บน gateway โดยเทียบกับ configuration ที่อนุมัติไว้
- ลบ **โปรแกรม remote access ที่ไม่ได้อนุมัติ** และเครื่องมือที่วางบนเครื่องภายใน หลังเก็บเป็นหลักฐาน — เครื่องที่ยืนยันความสะอาดไม่ได้ให้ reimage ใน Recovery
- ลบ **inbox rule, การ forward, สิทธิ์ delegate และอุปกรณ์ ActiveSync** ที่ผู้โจมตีเพิ่มใน mailbox ของบัญชีที่ถูกใช้ หลังเก็บเป็นหลักฐาน

### Sub: hardening [T1133]
- บังคับ **MFA ทุกบริการที่เปิดสู่อินเทอร์เน็ต** และยกเลิก profile ที่ได้รับยกเว้น
- **ปิดบริการที่ไม่จำเป็น** และไม่เปิด RDP หรือหน้า admin ของ gateway ตรงสู่อินเทอร์เน็ต — ให้ผ่าน VPN/RD Gateway
- จำกัด **ผู้มีสิทธิ์ใช้ remote access เป็นกลุ่ม** และจำกัดปลายทางที่ VPN pool เข้าถึงได้เท่าที่งานต้องใช้
- ติดตั้ง patch ล่าสุดของ gateway และส่ง log เข้า SIEM ให้ครบทุกบริการ

## Phase: recovery
### Sub: service_restoration [T1133]
- เปิดบริการที่ปิดชั่วคราวเมื่อ MFA และข้อจำกัดใหม่ใช้งานแล้ว เริ่มจากกลุ่มผู้ใช้ที่จำเป็นก่อน
- คืนบัญชีหลัง reset และยืนยันกับเจ้าของ และคืนเครื่องที่ isolate หลังลบเครื่องมือครบหรือ reimage แล้ว

### Sub: validation_monitoring [T1133]
- ทดสอบว่า **ล็อกอินโดยไม่มี MFA ไม่สำเร็จ** ทุกบริการ และทำ external port scan ยืนยันว่าไม่มีบริการที่ไม่ได้อนุมัติเปิดอยู่
- ยืนยันว่าไม่มี session ใหม่จาก IP/อุปกรณ์ของผู้โจมตี และเฝ้า session ผิดปกติของทุกบริการภายนอกต่ออย่างน้อย 30 วัน

### Sub: closure [T1133]
- **ปิดเคสได้เมื่อ**: รู้ว่าผู้โจมตีเข้าทางบริการใดและด้วยวิธีใด, บัญชีและ secret ในขอบเขตเปลี่ยนครบ, ช่องทางที่ไม่ได้อนุมัติถูกปิด และไม่พบการใช้งานผิดปกติตลอดช่วงเฝ้าระวัง
- บันทึก session ของผู้โจมตี, ระบบที่ถูกเข้าถึง และส่งต่องาน MFA/แบ่ง segment ที่ยังไม่ครบเป็น follow-up พร้อมกำหนดเวลา
