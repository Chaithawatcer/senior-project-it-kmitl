---
threat_name: "Steal Application Access Token (Technique Defense Guide)"
technique_ids: ["T1528"]
severity: Medium
source_doc: "T1528_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตีไม่เอารหัสผ่าน แต่เอา **OAuth access/refresh token** ที่แอปถืออยู่ —
> ทางหลักคือ **illicit consent grant** (หลอกให้ผู้ใช้ consent แอปของผู้โจมตีที่ขอ scope เช่น `Mail.Read`,
> `Files.ReadWrite.All`, `offline_access`), device code phishing, หรือดึง token จาก metadata service/
> ไฟล์ cache บนเครื่อง/คลาวด์ token ที่ได้ **ผ่าน MFA มาแล้ว และไม่หายเมื่อ reset รหัสผ่าน** (refresh token
> ของแอปที่ได้ consent ใช้ต่อได้จนกว่าจะ revoke consent) ในโลก hybrid AD นี่คือทางเข้า M365/Entra ที่ไม่ต้องแตะ
> DC เลย การป้องกันจึงตัดที่ **ใครมีสิทธิ์ consent**, **อายุ/การผูก token** และ **เฝ้า service principal/grant ใหม่**

## Phase: preparation
### Sub: consent_governance_prep [T1528] {proactive}
- **ปิด user consent** หรือจำกัดเฉพาะ publisher ที่ verified + scope ความเสี่ยงต่ำ และเปิด **admin consent workflow** — ผู้ใช้ทั่วไปจะ consent แอปที่ขอ scope สูงเองไม่ได้
- ทำ **inventory enterprise application / service principal และ OAuth grant** ที่มีอยู่ เป็น baseline ว่าแอปใดได้ scope อะไร (โดยเฉพาะ application permission ระดับ tenant)
- ปิด **device code flow** ใน Conditional Access สำหรับผู้ใช้ที่ไม่จำเป็น

## Phase: detection_analysis
### Sub: token_theft_detection [T1528]
- เฝ้า Entra audit log **"Consent to application"**, **"Add service principal"**, **"Add delegated permission grant"**, **"Add app role assignment to service principal"** โดยเฉพาะแอปจาก publisher ที่ไม่ verified, ชื่อเลียนแบบแอปจริง, หรือขอ `offline_access` + scope อ่านเมล/ไฟล์
- เฝ้า **sign-in ของ service principal / non-interactive sign-in** จาก IP ผิดปกติ, การใช้ Graph API ปริมาณสูง (MicrosoftGraphActivityLogs) และ device code authentication จาก location แปลก

### Sub: token_theft_scope [T1528] {reactive}
- ระบุ **ผู้ใช้ทุกคนที่ consent แอปนั้น**, scope ที่ได้, และข้อมูลที่ถูกเข้าถึงผ่าน token (Unified Audit Log: MailItemsAccessed, FileAccessed ที่ AppId ตรงกับแอปผู้โจมตี)

## Phase: containment
### Sub: token_revocation [T1528] {reactive}
- **ลบ OAuth grant และ disable/ลบ service principal** ของแอปผู้โจมตี (การ reset รหัสผู้ใช้ **ไม่** ตัด token ที่แอปถืออยู่) แล้ว **revoke refresh token/sign-in session** ของผู้ใช้ที่ได้รับผลกระทบ (`Revoke-MgUserSignInSession`)
- ถ้า token ถูกขโมยจากเครื่อง/คลาวด์ workload: หมุน credential/secret ของ app registration/managed identity ที่เกี่ยวข้องและ isolate เครื่องต้นทาง

## Phase: eradication
### Sub: token_hardening [T1528]
- บังคับ **admin consent สำหรับ scope ความเสี่ยงสูง**, ทบทวนและลบแอปที่ไม่ใช้/ได้สิทธิ์เกินจำเป็น (M1018), จำกัด redirect URI ของ app registration ภายใน
- เปิด **Continuous Access Evaluation**, ลด lifetime ของ session ใน Conditional Access, ใช้ **token protection (device-bound)** และจำกัด web content/โดเมน phishing ที่ใช้หลอก consent (M1021)

## Phase: recovery
### Sub: token_monitoring_baseline [T1528]
- ตั้ง alert ถาวรบน **consent/grant/service principal ใหม่ที่มี scope สูง** และทบทวน OAuth grant ทั้ง tenant เป็นรอบ (เช่นรายไตรมาส) เทียบ baseline
