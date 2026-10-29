---
threat_name: AD CS Certificate Abuse (ESC / Golden Certificate)
technique_ids: ["T1649"]
severity: Critical
source_doc: ADCS_Certificate_Abuse_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

> ระบบเปลี่ยนเป็น 5 phase (NIST SP 800-61) แล้ว — Preparation และ Detection & Analysis ย้ายไปอยู่ใต้หัวข้อ Phase ด้านล่าง
> ส่วนนี้เหลือเฉพาะบริบทที่ไม่ใช่ขั้นตอนตอบสนอง จึงไม่ถูก `01_ingest.py` ดึงเข้า ChromaDB

**Scenario (ระดับพฤติกรรม):** Active Directory Certificate Services ที่ตั้งค่า template/สิทธิ์ผิด (กลุ่ม ESC1–ESC13) เปิดทางให้ผู้โจมตีขอ certificate ที่ **ระบุ identity ของบัญชีอื่น** (เช่น Domain Admin ผ่าน SAN/UPN) แล้วใช้ certificate นั้น authenticate (PKINIT/Schannel) เป็นบัญชีนั้น — certificate **ใช้ได้จนหมดอายุแม้เปลี่ยนรหัสผ่านแล้ว** กรณีหนักสุดคือ **private key ของ CA หลุด** (Golden Certificate) ผู้โจมตีออก certificate เองได้ทั้งโดเมน การป้องกันตัดที่ config ของ template, การปกป้อง CA key และการเฝ้าการออก cert ที่ SAN ไม่ตรงผู้ขอ

**Lessons learned:** template ใดตั้งค่าเสี่ยง, ใครมีสิทธิ์ enroll/แก้ template, CA key เก็บใน HSM หรือไม่, web enrollment เปิด NTLM หรือไม่ (ESC8)

**Improvements:** แก้ template ที่เสี่ยงทุกตัว, บังคับ manager approval/ปิด ENROLLEE_SUPPLIES_SUBJECT, เปิด EPA/ปิด NTLM ที่ web enrollment, เก็บ CA key ใน HSM, ตั้ง alert 4886/4887 SAN mismatch

## Phase: preparation
### Sub: incident_readiness [T1649]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: CA บันทึก Event 4886/4887 อยู่ (CA audit), เข้าถึง CA database (`certutil -view`), Security log ของ DC (4768) และ Event 5058/5059 บน CA ได้
- มี **รายการ CA/issuing CA ทั้งหมด**, baseline template ที่อนุญาต enrollment และ Certify/Certipy ในโหมด audit (`find -vulnerable`) พร้อมใช้
- ยืนยันผู้มีสิทธิ์: PKI/AD CS Admin ที่ revoke cert และแก้ template ได้, และผู้มีอำนาจตัดสินใจกรณี CA key หลุด

### Sub: team_and_communication [T1649]
- ทีม: Incident Commander, PKI/AD CS Admin (revoke cert, แก้ template, หมุน CA key), AD Admin (reset บัญชีที่ถูกปลอม), SOC Analyst, CISO (ตัดสินใจกรณี CA key หลุด)

## Phase: detection_analysis
### Sub: abused_cert_analysis [T1649]
- ดึงรายการ **certificate ที่ออกผิดปกติ** จาก Event 4886/4887 และ CA database (`certutil -view`) โดยเฉพาะที่ SAN/UPN ไม่ตรงกับผู้ขอ หรือออกจาก template ที่เสี่ยง — ถือว่า identity ที่ถูกระบุใน cert เหล่านั้นถูกยึด
- ตรวจ **PKINIT logon** (Event 4768 ที่มี Certificate Information) ของบัญชี privileged เพื่อดูว่า cert ถูกใช้ไปแล้วหรือยัง และจาก host ใด
- ไล่ **certificate อื่นที่ออกจาก template เดียวกันหรือโดยผู้ขอคนเดียวกัน** ในช่วงเวลาที่สงสัย — ผู้โจมตีมักขอไว้หลายใบหรือหลาย identity

### Sub: requester_and_follow_on [T1649]
- ตรวจ **เครื่องและบัญชีที่ขอ cert**: process บนเครื่องต้นทาง (Sysmon 1/Event 4688 ของ Certipy/Certify/`certreq`, ไฟล์ `.pfx` ที่ถูกสร้าง) และบัญชีผู้ขอเป็นผู้ใช้จริงหรือถูกยึด (4624 ต้นทาง, เวลา, เครื่องที่ใช้ปกติ)
- ตรวจ **สิ่งที่ identity ที่ถูกสวมทำต่อหลัง PKINIT**: Event 4624/4672 ของบัญชีนั้นบนเครื่องอื่น, 4769 ไปยัง service สำคัญ (DC, file server), การแก้กลุ่มหรือ object ใน AD (4728/4732/4756/5136)

### Sub: abuse_type_and_scope [T1649]
- **แยกให้ออกว่าเป็น template abuse หรือ CA key theft**: ตรวจ template ที่ถูกใช้ด้วย Certipy `find -vulnerable` (ESC1–ESC8), การเปลี่ยน template ACL/setting และ Event 5058/5059 (key operation) บน CA — ถ้าพบการเข้าถึง CA private key ให้ถือเป็น Golden Certificate (domain-wide)
- ตรวจว่าได้สิทธิ์ไปทำอะไรต่อ (เช่น DCSync — Event 4662 replication GUID) แล้วสรุปขอบเขตและ timeline ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1649]
1. **Revoke certificate ที่ถูกออกโดยมิชอบทันที** และเผยแพร่ CRL ใหม่ (`certutil -revoke <serial> <reason>` แล้ว `certutil -crl`) — การ reset รหัสไม่ทำให้ cert ใช้ไม่ได้ ต้อง revoke; ระวังว่า DC/client อาจ cache CRL เดิมจนถึงรอบ refresh
2. **ปิด/จำกัด template ที่เสี่ยง** หรือหยุด web enrollment ชั่วคราวเพื่อตัดการออก cert เพิ่ม
3. ถ้าสงสัย **CA key หลุด (Golden Certificate):** ยกระดับเป็น domain-wide — revoke CRL กันไม่ได้เพราะผู้โจมตีออก cert เอง ต้องเตรียมเปลี่ยน CA key/ตั้ง CA ใหม่
4. **disable บัญชีที่ใช้ขอ cert** และ revoke session/ticket ของบัญชี privileged ที่ถูกปลอมใน cert (ถ้าบัญชีที่ถูกปลอมเป็น built-in Administrator หรือบัญชีที่ระบบพึ่ง ให้ revoke session/ticket และจำกัดการใช้แทนการ disable) ตามขอบเขตที่สรุปจาก Detection & Analysis

## Phase: eradication
### Sub: template_hardening [T1649]
- แก้ **template ที่เสี่ยง**: ปิด `ENROLLEE_SUPPLIES_SUBJECT` ที่ไม่จำเป็น, ลบ client authentication EKU ออกจาก template ที่ผู้ใช้ทั่วไป enroll ได้, บังคับ **manager approval**, จำกัด enrollment permission ให้เหลือเฉพาะที่จำเป็น
- ปิด **ESC8**: เปิด EPA (Require) + ปิด NTLM/บังคับ HTTPS ที่ web enrollment, CES, NDES หรือถอด role ที่ไม่ใช้

### Sub: credential_and_key_reset [T1649]
- reset รหัสบัญชีที่ถูกปลอม และบัญชีที่ใช้ขอ cert (ถ้าไม่ใช่งานที่ได้รับอนุมัติ ให้ถือว่าถูกยึด); ถ้าได้สิทธิ์ถึง krbtgt ให้ทำ krbtgt double reset (ดู T1558.001)
- ถ้า **CA key หลุด:** ติดตั้ง CA/issuing CA ใหม่ด้วย key ใน HSM, เพิกถอน trust ของ CA เก่า, ออก cert ใหม่ให้ระบบที่พึ่ง PKI — เป็นงานใหญ่ระดับ rebuild PKI

### Sub: tool_removal [T1649]
- ลบ **เครื่องมือและไฟล์ certificate** บนเครื่องที่ขอ cert หลังเก็บเป็นหลักฐาน (Certipy, Certify, ไฟล์ `.pfx`/`.pem` และ `.ccache` ที่ได้จาก PKINIT) และตรวจ persistence ที่ผู้โจมตีวางไว้ (scheduled task, service, Run key) — ยืนยันความสะอาดไม่ได้ให้ reimage ใน Recovery
- ย้อน **สิ่งที่ identity ที่ถูกสวมทำไว้ใน AD** ตามที่พบใน Detection & Analysis (สมาชิกกลุ่มที่เพิ่ม, object/ACL ที่แก้)

### Sub: hardening [T1649]
- เก็บ **private key ของ CA ใน HSM**, ตั้ง template ให้ private key ห้าม export สำหรับ cert สิทธิ์สูง, เปิด CA audit ครบ และเปิด strong certificate mapping (KB5014754)

## Phase: recovery
### Sub: service_restoration [T1649]
- คืนเครื่องต้นทางที่ isolate หลังลบเครื่องมือหรือ reimage และคืนบัญชีผู้ขอหลัง reset รหัส
- คืนบริการ enrollment หลังแก้ template และยืนยันด้วยเครื่องมือ audit (Certipy `find -vulnerable`) ว่าไม่มี template เสี่ยงเหลือ
- ยืนยันว่า cert ที่ revoke ไม่สามารถใช้ authenticate ได้แล้ว

### Sub: validation_monitoring [T1649]
- เฝ้า **Event 4886/4887 ที่ SAN mismatch** และ **PKINIT logon ของบัญชี privileged** ต่ออย่างน้อย 30 วัน
- ทบทวน template และสิทธิ์ enrollment เป็นรอบ

### Sub: closure [T1649]
- บันทึก cert ที่ revoke, template ที่แก้, สถานะ CA key และส่งต่องาน HSM/strong mapping ที่ยังไม่ครบเป็น follow-up
