---
threat_name: "Valid Accounts (Technique Defense Guide)"
technique_ids: ["T1078", "T1078.001", "T1078.002", "T1078.003", "T1078.004"]
severity: High
source_doc: "T1078_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตีล็อกอินด้วย **บัญชีจริงที่ credential หลุด** — ได้มาจาก brute force/
> spraying, phishing, credential dump, รหัสที่รั่วบนอินเทอร์เน็ต หรือบัญชี default ที่ไม่เคยเปลี่ยนรหัส
> แบ่งเป็น **default (T1078.001)**, **domain (T1078.002)**, **local (T1078.003)** และ **cloud (T1078.004)**
> ทุก logon ดู "ถูกต้อง" ในสายตาระบบ การตรวจจับจึงพึ่ง **ความผิดปกติเทียบ baseline** (เวลา, ต้นทาง, เครื่อง,
> ตำแหน่ง) และงานตอบสนองต้องตอบให้ได้ว่า **credential หลุดมาทางไหน** ไม่อย่างนั้น reset แล้วก็หลุดซ้ำ

## Phase: preparation
### Sub: valid_accounts_readiness [T1078]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เข้าถึง Event 4624/4625/4648/4672 ของ DC และ server, log ของ VPN/remote access และ sign-in log ของ cloud identity (Entra ID/Okta) ย้อนหลังอย่างน้อย 30 วัน
- มี **baseline การล็อกอินต่อบัญชี** (เครื่องประจำ, ช่วงเวลา, ประเทศ/IP) และรายการ **บัญชีสิทธิ์สูง, บัญชี service และบัญชี default** (built-in Administrator, Guest, บัญชีผู้ผลิตบนอุปกรณ์)
- ยืนยันผู้มีสิทธิ์: AD/Identity Admin ที่ disable บัญชีและ revoke session ได้ทันที และช่องทางติดต่อเจ้าของบัญชีเพื่อยืนยันตัวตน

### Sub: valid_accounts_hardening_baseline [T1078] {proactive}
- บังคับ **MFA ทุกช่องทางที่เปิดสู่ภายนอก** (VPN, webmail, cloud portal, RDP gateway) และ conditional access ตามตำแหน่ง/อุปกรณ์
- **ปิดหรือเปลี่ยนรหัสบัญชี default** ทุกตัว, ใช้ LAPS กับ local admin และ disable บัญชีที่ไม่ได้ใช้เกิน 90 วันเป็นรอบ

## Phase: detection_analysis
### Sub: anomalous_logon_detection [T1078]
- หา **logon ที่ผิด baseline**: Event 4624 จาก IP/เครื่องที่บัญชีไม่เคยใช้, นอกเวลาทำงาน, หลัง 4625 จำนวนมาก (สัญญาณว่า credential ได้จาก brute force) และ 4672 ของบัญชีที่ไม่ควรมีสิทธิ์พิเศษ
- cloud (T1078.004): **impossible travel**, sign-in จากประเทศ/ASN ที่ไม่เคยใช้, legacy authentication ที่เลี่ยง MFA และ MFA ที่ถูกอนุมัติหลังการปฏิเสธหลายครั้ง
- default/local (T1078.001/.003): logon ของ built-in Administrator, Guest หรือ local account ผ่านเครือข่าย (4624 Logon Type 3/10 ที่ TargetDomainName เป็นชื่อเครื่อง)

### Sub: credential_source_and_scope [T1078] {reactive}
- ยืนยันกับ **เจ้าของบัญชี** ว่า logon นั้นเป็นของเขาหรือไม่ แล้วหา **ต้นทางที่ credential หลุด**: phishing (mail log, การคลิกลิงก์), brute force (4625/4771 ก่อนหน้า), credential dump บนเครื่องที่บัญชีเคยล็อกอิน (T1003) หรือรหัสรั่วจากภายนอก
- ไล่ **สิ่งที่ผู้โจมตีทำด้วยบัญชีนั้น**: เครื่องที่เข้าไป (4624 ต่อเนื่อง), การสร้างบัญชี/เพิ่มสมาชิกกลุ่ม (4720/4728/4732/4756), mailbox rule/forwarding, การเพิ่มวิธี MFA หรือ app consent ใน cloud แล้วสรุปขอบเขตส่งต่อ Containment

## Phase: containment
### Sub: valid_accounts_containment [T1078] {reactive}
- **disable บัญชีที่ถูกใช้โดยผู้โจมตี** และ **revoke session ที่เปิดอยู่**: cloud ใช้ `Revoke-MgUserSignInSession` (ยกเลิก refresh token), ตัด VPN session ที่ค้าง และ logoff session บน server — ถ้าเป็นบัญชีที่ระบบพึ่ง (service/built-in Administrator) ให้จำกัดการล็อกอินแทนการ disable ระหว่างรอ reset ใน Eradication
- **block IP/ASN ต้นทาง** ของผู้โจมตีที่ firewall/conditional access และ isolate เครื่องที่ผู้โจมตีเข้าไปใช้งานด้วยบัญชีนั้นหลังเก็บหลักฐาน
- ระงับ **บัญชีหรือสิทธิ์ที่ผู้โจมตีสร้าง/เพิ่ม** ตามที่พบใน Detection & Analysis (บัญชีใหม่, สมาชิกกลุ่มที่เพิ่ม, mailbox forwarding)

## Phase: eradication
### Sub: valid_accounts_credential_reset [T1078]
- **reset รหัสบัญชีที่ถูกใช้** และให้ **ลงทะเบียน MFA ใหม่** หลังยืนยันตัวตนกับเจ้าของ — ลบวิธี MFA/อุปกรณ์ที่ผู้โจมตีเพิ่มเอง
- ถ้า credential หลุดจาก credential dump หรือจุดที่ใช้รหัสร่วมกัน ให้ reset **ทุกบัญชีที่หลุดจากต้นทางเดียวกัน** ไม่ใช่แค่บัญชีที่เห็นใน alert

### Sub: valid_accounts_persistence_removal [T1078]
- ลบ **สิ่งที่ผู้โจมตีทิ้งไว้ด้วยบัญชีนั้น**: บัญชีที่สร้างใหม่, สมาชิกกลุ่มที่เพิ่ม, mailbox rule/forwarding, app consent/OAuth grant, SSH key ใน `authorized_keys`, scheduled task/service บนเครื่องที่เข้าไป
- แก้ **ต้นทางที่ credential หลุด** (ปิดช่องทาง phishing, แก้เครื่องที่ถูก dump ตามแนวทาง T1003, ปิด legacy authentication)

### Sub: valid_accounts_hardening [T1078]
- บังคับ **MFA + conditional access** ทุกช่องทางภายนอก, ปิด **legacy authentication**, ปิด/เปลี่ยนรหัส **บัญชี default** และใช้ **LAPS** กับ local admin
- จำกัดบัญชีสิทธิ์สูงด้วย **PAM/JIT** และ admin tiering และ disable บัญชีที่ไม่ได้ใช้งาน

## Phase: recovery
### Sub: valid_accounts_restoration [T1078] {reactive}
- คืนบัญชีหลัง reset รหัสและลงทะเบียน MFA ใหม่แล้ว และยืนยันกับเจ้าของว่าใช้งานได้ปกติ
- ยืนยันว่า session/token เดิมใช้ไม่ได้: ไม่มี sign-in สำเร็จจาก IP/อุปกรณ์ของผู้โจมตีหลังการ revoke

### Sub: valid_accounts_monitoring [T1078]
- เฝ้า **logon ผิด baseline, impossible travel, legacy auth และการเปลี่ยนวิธี MFA** ของบัญชีที่ได้รับผลกระทบต่ออย่างน้อย 30 วัน และตั้ง alert ถาวรบน logon ของบัญชี default/break-glass
