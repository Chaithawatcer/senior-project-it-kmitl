---
threat_name: Compromised Account Used for Remote Access (VPN / Cloud)
technique_ids: ["T1078", "T1078.002", "T1078.004"]
severity: High
source_doc: Compromised_Account_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

**Scenario:** ผู้โจมตีได้รหัสผ่านของผู้ใช้จริง (phishing, password spraying, รหัสที่รั่วจากบริการอื่น, infostealer) แล้วล็อกอินผ่านช่องทางที่องค์กรเปิดให้ใช้ — **VPN ด้วยบัญชีโดเมน (T1078.002)** หรือ **cloud identity เช่น Entra ID/Microsoft 365 (T1078.004)** — ทุก logon ดูถูกต้องในสายตาระบบ สัญญาณมาจากความผิดปกติเทียบ baseline เช่นประเทศ/ASN ใหม่, impossible travel, เวลาที่ไม่เคยใช้ และการเข้าถึงระบบที่ผู้ใช้ไม่เคยใช้

**Lessons learned:** credential หลุดทางไหน, ทำไม MFA ไม่กัน (ไม่ได้บังคับ, legacy authentication, MFA fatigue), ทำไมตรวจพบช้า

**Improvements:** MFA ทุกช่องทางภายนอก + conditional access, ปิด legacy authentication, ตรวจรหัสที่รั่ว (leaked credential detection), ลดสิทธิ์บัญชีผู้ใช้ทั่วไปที่เข้าถึงระบบสำคัญ

## Phase: preparation
### Sub: incident_readiness [T1078]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เข้าถึง log ของ VPN gateway, sign-in log และ audit log ของ cloud identity (Entra ID/Okta) และ Event 4624/4625/4648/4672 ของ DC และ server ย้อนหลังอย่างน้อย 30 วัน
- มี **baseline การล็อกอินของบัญชี** (ประเทศ/IP ปกติ, เวลา, อุปกรณ์) และช่องทางติดต่อเจ้าของบัญชีที่ไม่ผ่านบัญชีที่อาจถูกยึด (โทรศัพท์/หัวหน้างาน)
- ยืนยันผู้มีสิทธิ์: Identity Admin ที่ disable บัญชีและ revoke session/refresh token ได้ทันที, Network Admin ที่ตัด VPN session และ block IP ได้

### Sub: team_and_communication [T1078]
- ทีม: Incident Commander, SOC Analyst, Identity/AD Admin, Network Admin (VPN), เจ้าของบัญชีและหัวหน้างาน (ยืนยันว่าเป็นการใช้งานจริงหรือไม่), เจ้าของข้อมูลของระบบที่ถูกเข้าถึง (ประเมินผลกระทบ)

## Phase: detection_analysis
### Sub: anomalous_logon_analysis [T1078]
- ยืนยัน **logon ที่ผิด baseline**: ประเทศ/ASN ที่บัญชีไม่เคยใช้, **impossible travel** (สองตำแหน่งที่เดินทางไม่ทันในช่วงเวลานั้น), เวลานอกงาน, อุปกรณ์/user agent ใหม่ — จาก VPN log, sign-in log และ Event 4624
- **ยืนยันกับเจ้าของบัญชี** ผ่านช่องทางที่ไม่ใช้บัญชีนั้นว่า logon ดังกล่าวเป็นของเขาหรือไม่ — ถ้าไม่ใช่ ถือว่าบัญชีถูกยึด
- cloud (T1078.004): ตรวจว่าใช้ **legacy authentication** ที่เลี่ยง MFA หรือ MFA ถูกอนุมัติหลังการปฏิเสธหลายครั้ง (ดู T1621)

### Sub: credential_source_and_scope [T1078]
- หา **ต้นทางที่ credential หลุด**: อีเมล phishing และการคลิก/กรอกรหัส, failed logon จำนวนมากก่อนหน้า (spraying — T1110.003), infostealer บนเครื่องของผู้ใช้, รหัสที่รั่วจากบริการภายนอก
- ไล่ **สิ่งที่ผู้โจมตีทำด้วยบัญชีนั้น**: เครื่อง/ระบบที่เข้าถึงต่อ (4624 จาก VPN pool), ไฟล์ที่เปิดหรือดาวน์โหลด, การสร้างบัญชีหรือเพิ่มสมาชิกกลุ่ม (4720/4728/4732/4756)
- cloud (T1078.004): **mailbox rule/forwarding** ใหม่, **วิธี MFA หรืออุปกรณ์ที่ถูกเพิ่ม**, **app consent/OAuth grant** และการเข้าถึง SharePoint/OneDrive ช่วงเหตุ
- สรุปขอบเขต (บัญชี, IP ของผู้โจมตี, ระบบที่ถูกเข้าถึง, ข้อมูลที่อาจรั่ว) และ timeline ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1078]
1. **disable บัญชีที่ถูกยึด** และ **revoke session ที่เปิดอยู่ทั้งหมด**: ตัด VPN session ที่ค้าง, cloud ใช้ `Revoke-MgUserSignInSession` (ยกเลิก refresh token) — ถ้าเป็นบัญชีที่ระบบพึ่งให้จำกัดการล็อกอินแทนการ disable ระหว่างรอ reset ใน Eradication
2. **block IP/ASN ต้นทาง** ของผู้โจมตีที่ VPN gateway/firewall และใน conditional access
3. **ระงับสิ่งที่ผู้โจมตีสร้างไว้และกำลังใช้** ตามที่พบใน Detection & Analysis: ปิด mailbox forwarding/rule, ระงับบัญชีที่สร้างใหม่, ถอนสมาชิกกลุ่มที่เพิ่ม
4. **isolate เครื่องที่ผู้โจมตีเข้าไปใช้งาน** ด้วยบัญชีนั้น (ถ้ามีการวางเครื่องมือหรือรันคำสั่ง) หลังเก็บหลักฐาน

## Phase: eradication
### Sub: credential_reset [T1078]
- **reset รหัสบัญชีที่ถูกยึด** หลังยืนยันตัวตนเจ้าของ และให้ **ลงทะเบียน MFA ใหม่** — ลบวิธี MFA/อุปกรณ์ที่ผู้โจมตีเพิ่ม
- ถ้า credential หลุดจากแหล่งที่กระทบหลายบัญชี (phishing แคมเปญเดียวกัน, infostealer, spraying ที่สำเร็จหลายบัญชี) ให้ reset **ทุกบัญชีที่หลุดจากต้นทางเดียวกัน** ไม่ใช่แค่บัญชีใน alert

### Sub: persistence_removal [T1078]
- ลบ **สิ่งที่ผู้โจมตีทิ้งไว้ด้วยบัญชีนั้น**: mailbox rule/forwarding, app consent/OAuth grant ที่ไม่ได้รับอนุญาต, บัญชีและสมาชิกกลุ่มที่สร้าง/เพิ่มช่วงเหตุ, SSH key หรือ scheduled task บนเครื่องที่เข้าไป
- กำจัด **ต้นทางที่ทำให้รหัสหลุด**: ลบอีเมล phishing ที่เหลือจากทุก mailbox, จัดการเครื่องที่ติด infostealer (reimage)

### Sub: hardening [T1078]
- บังคับ **MFA ทุกช่องทางที่เปิดสู่ภายนอก** (VPN, webmail, cloud portal) พร้อม **conditional access** ตามตำแหน่ง/อุปกรณ์ และ **ปิด legacy authentication**
- เปิด **leaked credential / risky sign-in detection** และจำกัดการเข้าถึงระบบสำคัญจาก VPN ให้เฉพาะกลุ่มที่จำเป็น

## Phase: recovery
### Sub: service_restoration [T1078]
- คืนบัญชีหลัง reset รหัสและลงทะเบียน MFA ใหม่ และยืนยันกับเจ้าของว่าใช้งานได้ปกติ, คืนเครื่องที่ isolate หลังสแกน/reimage
- ยกเลิก block ชั่วคราวที่ไม่จำเป็นต่อเมื่อ hardening ใช้งานแล้ว

### Sub: validation_monitoring [T1078]
- ยืนยันว่า session/token เดิมใช้ไม่ได้: ไม่มี sign-in สำเร็จจาก IP/อุปกรณ์ของผู้โจมตีหลัง revoke และไม่มี mailbox rule/consent ใหม่เกิดขึ้นอีก
- เฝ้า **logon ผิด baseline, impossible travel, legacy auth และการเปลี่ยนวิธี MFA** ของบัญชีที่ได้รับผลกระทบต่ออย่างน้อย 30 วัน

### Sub: closure [T1078]
- บันทึกต้นทางที่ credential หลุด, บัญชีที่ reset, ข้อมูลที่อาจรั่ว (ส่งต่อฝ่ายกฎหมาย/PDPA ถ้ามีข้อมูลส่วนบุคคล) และงาน MFA/conditional access ที่ยังไม่ครบเป็น follow-up
