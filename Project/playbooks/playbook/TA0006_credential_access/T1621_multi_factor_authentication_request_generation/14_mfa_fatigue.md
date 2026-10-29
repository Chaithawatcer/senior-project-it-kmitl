---
threat_name: MFA Fatigue (Push Bombing)
technique_ids: ["T1621"]
severity: High
source_doc: MFA_Fatigue_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

**Scenario:** ผู้โจมตีที่รู้รหัสผ่านแล้ว (phishing, รหัสรั่ว, spraying) สั่ง sign-in ซ้ำๆ เพื่อส่ง **MFA push** ไปหาผู้ใช้จำนวนมาก บางครั้งโทรหรือส่งข้อความแอบอ้างเป็น IT ให้กด "อนุมัติ" — เมื่อผู้ใช้เผลออนุมัติ ผู้โจมตีได้ session ที่ผ่าน MFA แล้วและมักเพิ่มวิธี MFA ของตัวเองเพื่อกลับมาอีก การที่ push ถูกสร้างได้แปลว่ารหัสผ่านหลุดแล้วแม้ผู้ใช้ไม่ได้อนุมัติ

**Lessons learned:** ทำไม push ยังเป็นแบบกดอนุมัติธรรมดา (ไม่มี number matching), ทำไมไม่มี alert เมื่อ push ถูกปฏิเสธหลายครั้ง, รหัสหลุดทางไหน

**Improvements:** number matching + additional context, phishing-resistant MFA (FIDO2/passkey) สำหรับ admin, จำกัดจำนวน push ต่อช่วงเวลา, alert เมื่อมีการปฏิเสธต่อเนื่อง, ซ้อมผู้ใช้ให้รายงาน push ที่ไม่ได้ขอ

## Phase: preparation
### Sub: incident_readiness [T1621]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เข้าถึง sign-in log และ MFA/authentication method log ของ identity provider (Entra ID/Okta/Duo) ย้อนหลังได้ และเห็นจำนวน push ที่ถูกปฏิเสธ/อนุมัติต่อบัญชีพร้อม IP และตำแหน่ง
- มีช่องทางติดต่อผู้ใช้ที่ไม่ผ่านบัญชีที่อาจถูกยึด (โทรศัพท์/หัวหน้างาน) เพื่อยืนยันว่าเขาไม่ได้เป็นผู้ sign-in เอง
- ยืนยันผู้มีสิทธิ์: Identity Admin ที่ block sign-in, revoke session, ลบวิธี MFA และ reset รหัสได้ทันที

### Sub: team_and_communication [T1621]
- ทีม: Incident Commander, SOC Analyst, Identity Admin, Service Desk (รับแจ้งจากผู้ใช้และกันการแอบอ้างเป็น IT), เจ้าของบัญชีและหัวหน้างาน

## Phase: detection_analysis
### Sub: push_activity_analysis [T1621]
- ยืนยันรูปแบบ **push bombing**: push ที่ถูกปฏิเสธหรือไม่ตอบจำนวนมากต่อบัญชีในเวลาสั้น จาก IP/ASN/ประเทศที่บัญชีไม่เคยใช้ และดูว่ามี **push ที่ถูกอนุมัติ** ตามมาหรือไม่ (sign-in success หลังการปฏิเสธต่อเนื่อง)
- **ยืนยันกับผู้ใช้** ว่าเขาเป็นผู้ sign-in เองหรือไม่ และมีใครติดต่อมาขอให้กดอนุมัติหรือไม่

### Sub: approved_session_scope [T1621]
- ถ้ามีการอนุมัติ: ไล่ **สิ่งที่ session นั้นทำ** — แอป/ข้อมูลที่เข้าถึง (Exchange, SharePoint, VPN), **วิธี MFA หรืออุปกรณ์ที่ถูกเพิ่ม** (audit log ของ authentication methods — T1556.006), mailbox rule/forwarding และ app consent ใหม่
- หา **ต้นทางที่รหัสหลุด** (phishing, spraying ก่อนหน้า — T1110.003, infostealer) และบัญชีอื่นที่ถูก push จาก IP เดียวกัน
- สรุปขอบเขต (บัญชี, IP ผู้โจมตี, session ที่อนุมัติ, สิ่งที่ถูกแก้) และ timeline ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1621]
1. **block sign-in ของบัญชีชั่วคราว** และ **revoke session/refresh token ทั้งหมด** — ตัด session ที่ผ่าน MFA ไปแล้ว
2. **ลบวิธี MFA/อุปกรณ์ที่ผู้โจมตีเพิ่ม** และปิด mailbox rule/forwarding หรือ app consent ที่เกิดช่วงเหตุ ตามที่พบใน Detection & Analysis
3. **block IP/ASN ต้นทาง** ใน conditional access/firewall และแจ้ง Service Desk ให้เฝ้าการติดต่อที่แอบอ้างเป็น IT

### Sub: compromised_password_urgent_reset [T1621] {early}
- **reset รหัสผ่านของบัญชีทันที** แม้ผู้ใช้ไม่ได้อนุมัติ push — การที่ push ถูกสร้างได้แปลว่าผู้โจมตีผ่านขั้นรหัสผ่านแล้ว
- เหตุที่ทำใน Containment: ผู้โจมตีรู้รหัสแล้วและจะ push ต่อจนผู้ใช้เผลอกด การ block sign-in ชั่วคราวต้องปลดเพื่อให้ผู้ใช้กลับมาทำงาน

## Phase: eradication
### Sub: credential_reset [T1621]
- **reset รหัสบัญชีอื่นที่หลุดจากต้นทางเดียวกัน** (บัญชีที่ถูก push จาก IP เดียวกัน, บัญชีที่ตกเป็นเหยื่อ phishing แคมเปญเดียวกัน) และให้บัญชีที่ได้รับผลกระทบ **ลงทะเบียน MFA ใหม่** หลังยืนยันตัวตน

### Sub: persistence_removal [T1621]
- ตรวจซ้ำและลบ **วิธี MFA, อุปกรณ์, app consent/OAuth grant และ mailbox rule** ที่ผู้โจมตีสร้างไว้ในทุกบัญชีที่ได้รับผลกระทบ และกำจัดต้นทางที่ทำให้รหัสหลุด (ลบอีเมล phishing, reimage เครื่องที่ติด infostealer)

### Sub: hardening [T1621]
- เปิด **number matching + additional context (แอป, ตำแหน่ง)** ใน push ทุกบัญชี, ใช้ **phishing-resistant MFA (FIDO2/passkey)** กับบัญชี admin และบัญชีที่เข้าถึงข้อมูลสำคัญ
- จำกัด **จำนวน push ต่อช่วงเวลา** และตั้ง conditional access บล็อก sign-in จากตำแหน่ง/อุปกรณ์ที่ไม่น่าเชื่อถือ

## Phase: recovery
### Sub: service_restoration [T1621]
- ปลด block sign-in หลัง reset รหัสและลงทะเบียน MFA ใหม่ และยืนยันกับผู้ใช้ว่าใช้งานได้ปกติ

### Sub: validation_monitoring [T1621]
- ยืนยันว่าไม่มี sign-in สำเร็จจาก IP/อุปกรณ์ของผู้โจมตีหลัง revoke และไม่มีวิธี MFA ใหม่ที่ไม่ได้ลงทะเบียนโดยผู้ใช้
- ตั้ง alert ถาวรเมื่อ **push ถูกปฏิเสธหลายครั้งติดกัน** และเมื่อ **มีการเพิ่มวิธี MFA** และเฝ้าบัญชีที่ได้รับผลกระทบต่ออย่างน้อย 30 วัน

### Sub: closure [T1621]
- บันทึกบัญชีที่ได้รับผลกระทบ, session ที่ถูกอนุมัติ, สิ่งที่ถูกแก้ และส่งต่องาน number matching/FIDO2 ที่ยังไม่ครบเป็น follow-up
