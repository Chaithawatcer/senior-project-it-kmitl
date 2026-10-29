---
threat_name: "Multi-Factor Authentication Interception (Technique Defense Guide)"
technique_ids: ["T1111"]
severity: Medium
source_doc: "T1111_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตีมีรหัสผ่านอยู่แล้ว และ **ดักปัจจัยที่สอง** — OTP ทาง SMS (SIM swap,
> SS7), รหัส TOTP ที่ผู้ใช้พิมพ์ลงหน้า phishing แบบ reverse proxy (AiTM เช่น Evilginx ซึ่งได้ session cookie
> ไปด้วย), keylogger ที่จับ PIN ตอน smartcard เสียบอยู่ หรือมัลแวร์บนมือถืออ่าน OTP ในบริบท AD/hybrid
> เป้าหมายคือ VPN/RDGW/Citrix ที่ผูก AD และ Entra ID — MFA แบบที่ **ส่งรหัสที่คนพิมพ์ได้ (OTP/SMS)** ถูกดัก
> ได้เสมอ การป้องกันที่ได้ผลจริงคือ **phishing-resistant MFA ที่ผูกกับ origin/อุปกรณ์** (FIDO2, Windows Hello
> for Business, certificate-based) และ **ผูก session กับอุปกรณ์** ให้ cookie/token ที่ขโมยไปใช้ที่อื่นไม่ได้

## Phase: preparation
### Sub: mfa_strength_inventory [T1111] {proactive}
- ทำ **inventory วิธี MFA ที่แต่ละช่องทางยอมรับ** (VPN, RDGW, OWA, Entra, AD FS) และระบุจุดที่ยังใช้ **SMS/voice/OTP** — โดยเฉพาะกับบัญชี admin ซึ่งควรใช้ FIDO2/WHfB/smartcard เท่านั้น
- เตรียม **Conditional Access authentication strength** (phishing-resistant) และ device compliance สำหรับบัญชี privileged ไว้ล่วงหน้า

## Phase: detection_analysis
### Sub: mfa_interception_detection [T1111]
- เฝ้า **sign-in ที่ผ่าน MFA แล้วแต่มาจาก IP/ASN/อุปกรณ์ที่ต่างจากที่ผู้ใช้เพิ่งยืนยัน** ในช่วงนาทีเดียวกัน (ลายเซ็น AiTM proxy), session cookie ถูกใช้จาก IP ใหม่โดยไม่มี interactive sign-in (Entra ID Protection: "Anomalous token", "Attacker in the Middle")
- เฝ้า **การเปลี่ยนเบอร์โทร/วิธี MFA** ก่อน sign-in ผิดปกติ (สัญญาณ SIM swap หรือการสลับปัจจัย) และ OTP ถูกใช้สำเร็จจากหลายที่พร้อมกัน

### Sub: mfa_interception_scope [T1111] {reactive}
- ระบุ **session/refresh token ที่ออกให้หลัง MFA ถูกดัก** และสิ่งที่ผู้โจมตีทำต่อ: inbox rule, เพิ่ม MFA method ของตัวเอง (T1556.006), OAuth consent (T1528), เข้าถึง VPN ภายใน

## Phase: containment
### Sub: mfa_interception_containment [T1111] {reactive}
- **เพิกถอน session/refresh token ทั้งหมด** ของบัญชี (Entra: Revoke sessions; AD FS/VPN: ตัด session ที่เปิดอยู่)
- **ลบ MFA method ที่ผู้โจมตีเพิ่ม** และยืนยันเบอร์โทร/อุปกรณ์กับผู้ใช้ผ่านช่องทางนอกระบบ, block โดเมน/IP ของ phishing proxy

### Sub: mfa_interception_urgent_reset [T1111] {reactive} {early}
- **reset รหัสผ่านพร้อมกับการเพิกถอน session** ของบัญชีที่ถูกดัก — reset อย่างเดียวไม่ตัด session cookie ที่ขโมยไป และเพิกถอน session อย่างเดียวไม่กันการล็อกอินใหม่ด้วยรหัสที่ผู้โจมตีถือไว้
- เหตุที่ทำใน Containment: ผู้โจมตีถือทั้งรหัสและ session ที่ผ่าน MFA แล้ว ต้องตัดพร้อมกัน

## Phase: eradication
### Sub: phishing_resistant_mfa [T1111]
- ย้ายไป **phishing-resistant MFA** (FIDO2 security key, Windows Hello for Business, certificate/smartcard) และ **เลิกใช้ SMS/voice** โดยเฉพาะกับ admin และ remote access (M1032)
- เปิด **number matching + additional context** สำหรับ push MFA, **token protection / device-bound session** และ Conditional Access ที่บังคับ compliant/hybrid-joined device — cookie ที่ดักได้ใช้บนเครื่องผู้โจมตีไม่ได้

## Phase: recovery
### Sub: mfa_interception_monitoring [T1111]
- คง alert บน **sign-in หลัง MFA จาก location/อุปกรณ์ที่ไม่สอดคล้อง**, การเปลี่ยน/เพิ่ม MFA method และ risk detection ของ Entra ID Protection, ทบทวนสัดส่วนผู้ใช้ที่ยังใช้ MFA แบบดักได้เป็นรอบ
