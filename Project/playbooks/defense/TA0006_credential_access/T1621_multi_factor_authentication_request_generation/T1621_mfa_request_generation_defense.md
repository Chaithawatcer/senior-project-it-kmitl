---
threat_name: "Multi-Factor Authentication Request Generation (Technique Defense Guide)"
technique_ids: ["T1621"]
severity: Medium
source_doc: "T1621_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** "MFA fatigue / push bombing" — ผู้โจมตี **รู้รหัสผ่านถูกต้องแล้ว** (จาก
> spray, stuffing, phishing) และยิง MFA push ซ้ำๆ จนผู้ใช้กด Approve เพราะรำคาญหรือถูกหลอก (มักโทรมา
> แอบอ้างเป็น IT helpdesk ประกอบ) สิ่งสำคัญที่สุดคือ **push ที่ผู้ใช้ไม่ได้ขอ = รหัสผ่านหลุดแล้ว** แม้ผู้ใช้จะ
> กด Deny ทุกครั้งก็ต้อง reset รหัส การป้องกันตัดที่ (1) **ทำให้ approve โดยไม่ตั้งใจไม่ได้** (number matching,
> phishing-resistant MFA) (2) **จำกัดจำนวน push** (3) **ให้ผู้ใช้รายงานได้ง่าย** และรายงานนั้นกลายเป็น alert

## Phase: preparation
### Sub: push_mfa_hardening_prep [T1621] {proactive}
- เปิด **number matching และแสดง context (แอป/ตำแหน่ง)** ใน push MFA (Microsoft Authenticator, Duo Verified Push) — ผู้ใช้ต้องพิมพ์ตัวเลขจากหน้าจอ login จึง approve ทั้งที่ไม่ได้ล็อกอินเองไม่ได้
- เปิด **"Report suspicious activity"** ให้ผู้ใช้กดรายงาน push ที่ไม่ได้ขอ และอบรมผู้ใช้ว่า **IT ไม่มีวันขอให้กด approve ทางโทรศัพท์** (M1017)

## Phase: detection_analysis
### Sub: mfa_fatigue_detection [T1621]
- เฝ้า **MFA request/deny จำนวนมากต่อบัญชีในเวลาสั้น** (Entra sign-in logs: result "MFA denied; user declined the authentication" / "MFA request timed out" ซ้ำหลายครั้ง, Duo/NPS extension log) และ **approve ที่ตามหลังการ deny ต่อเนื่อง**
- ยืนยันขอบเขต: IP/ASN/ประเทศของ sign-in ที่สร้าง push, ช่องทาง (VPN, OWA, Entra), และว่ามี sign-in สำเร็จแล้วหรือยัง

## Phase: containment
### Sub: mfa_fatigue_containment [T1621] {reactive}
- ถ้ามีการ approve: **เพิกถอน session/refresh token**, ตรวจและลบ MFA method/device ที่ถูกเพิ่ม (T1556.006), inbox rule และ OAuth consent ที่เกิดหลัง approve, และ block IP ต้นทาง

### Sub: mfa_fatigue_urgent_reset [T1621] {reactive} {early}
- **reset รหัสผ่านของบัญชีทันที** แม้ผู้ใช้ไม่ได้ approve — การที่ push ถูกสร้างได้แปลว่าผู้โจมตีผ่านขั้นรหัสผ่านแล้ว
- เหตุที่ทำใน Containment: ผู้โจมตีรู้รหัสแล้วและจะ push ต่อจนผู้ใช้เผลอกด

## Phase: eradication
### Sub: mfa_request_limits [T1621]
- ตั้ง **จำกัดจำนวน MFA request และ lockout ชั่วคราว** เมื่อถูก deny/timeout ติดกัน เท่าที่ผู้ให้บริการรองรับ (เช่น Duo, NPS extension) และเชื่อม **Report suspicious activity** ของ Entra ให้ยกระดับ user risk อัตโนมัติ, ปิด MFA แบบ approve/deny ล้วน และย้ายบัญชีสิทธิ์สูงไป **FIDO2/WHfB** ที่ไม่มี push ให้ bomb (M1032)
- บังคับ **Conditional Access** ให้ sign-in จาก location/อุปกรณ์ที่ไม่ไว้ใจต้องใช้ phishing-resistant MFA หรือถูกบล็อก — ผู้โจมตีที่รู้รหัสก็ไปไม่ถึงขั้นส่ง push

## Phase: recovery
### Sub: mfa_fatigue_monitoring [T1621]
- คง alert บน **MFA deny/timeout ซ้ำต่อบัญชี** และ **รายงาน suspicious activity จากผู้ใช้** (ส่งเข้า SIEM เป็น incident อัตโนมัติ) และตรวจหาที่มาของรหัสที่หลุด (spray/stuffing — ดู T1110) เพื่อปิดต้นทาง
