---
threat_name: Unauthorized Addition to Privileged AD Groups
technique_ids: ["T1098", "T1098.007"]
severity: Critical
source_doc: Privileged_Group_Addition_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

**Scenario:** ผู้โจมตีที่ได้บัญชีที่มีสิทธิ์จัดการกลุ่ม (เช่น Account Operators, บัญชีที่มีสิทธิ์ WriteMember/GenericAll บนกลุ่ม หรือ Domain Admin ที่ถูกยึด) เพิ่มบัญชีที่ตัวเองคุมเข้า **กลุ่มสิทธิ์สูง** — Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account Operators, Backup Operators, DnsAdmins, Group Policy Creator Owners — เพื่อให้มีสิทธิ์ระดับโดเมนค้างไว้แม้ credential เดิมถูกเปลี่ยน มักใช้ `net group "Domain Admins" <user> /add /domain`, `Add-ADGroupMember`, PowerView `Add-DomainGroupMember` หรือแก้ attribute `member` ผ่าน LDAP โดยตรง บางครั้งเพิ่มแล้วลบออกภายในไม่กี่นาทีหลังใช้สิทธิ์เสร็จ

**Lessons learned:** ใครมีสิทธิ์แก้สมาชิกกลุ่มสิทธิ์สูงบ้าง (รวมสิทธิ์ที่ได้ผ่าน ACL), ทำไม alert การเพิ่มสมาชิกกลุ่มไม่ถูกตรวจทันที, มี change request ประกอบการเพิ่มสมาชิกทุกครั้งหรือไม่

**Improvements:** alert ทุกครั้งที่สมาชิกกลุ่ม Tier 0 เปลี่ยน, ลดจำนวนผู้มีสิทธิ์จัดการกลุ่ม, PAM/JIT membership แทนสมาชิกถาวร, audit ACL ของกลุ่มและ AdminSDHolder เป็นรอบ

## Phase: preparation
### Sub: incident_readiness [T1098.007]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: DC ทุกตัวบันทึก Event 4728/4732/4756 (เพิ่มสมาชิก) และ 4729/4733/4757 (ลบสมาชิก) — "Audit Security Group Management" เปิดอยู่ — และ 5136 ถ้าเปิด "Audit Directory Service Changes", เข้าถึง log ย้อนหลังช่วงเหตุได้
- มี **รายชื่อสมาชิกที่ได้รับอนุมัติของกลุ่มสิทธิ์สูง** (baseline) และ change request ที่เกี่ยวข้อง เพื่อแยกการเพิ่มที่ถูกต้องออกจากการโจมตี
- ยืนยันผู้มีสิทธิ์: AD Admin (Tier 0) ที่ถอดสมาชิก, disable บัญชี และ reset รหัสได้ทันที และผู้อนุมัติ change ของกลุ่ม Tier 0

### Sub: team_and_communication [T1098.007]
- ทีม: Incident Commander, AD Admin (Tier 0), SOC Analyst, เจ้าของบัญชีที่ทำการเพิ่ม (ยืนยันว่าเป็นคนทำจริงหรือไม่), ผู้อนุมัติ change ของกลุ่มสิทธิ์สูง — กรณีเป็น Domain/Enterprise Admins แจ้ง CISO ทันที

## Phase: detection_analysis
### Sub: group_change_analysis [T1098.007]
- ยืนยันการเปลี่ยนแปลงจาก **Event 4728 (global), 4732 (domain local/builtin), 4756 (universal)**: กลุ่มเป้าหมาย, บัญชีที่ถูกเพิ่ม (Member), บัญชีที่ทำการเพิ่ม (Subject) และ DC ที่บันทึก — ตรวจ 4729/4733/4757 ด้วยว่าถูกลบออกภายหลังหรือไม่ (เพิ่มชั่วคราวแล้วลบเพื่อลบร่องรอย)
- เทียบกับ **change request และ baseline** — ไม่มีคำขอรองรับ, ทำนอกเวลา หรือบัญชีที่ถูกเพิ่มเป็นบัญชีใหม่/บัญชีบริการ ถือว่าผิดปกติ
- หา **process และ command line ต้นเหตุ** บนเครื่องที่สั่ง: Sysmon 1/Event 4688 ของ `net.exe group ... /add`, PowerShell 4104 ของ `Add-ADGroupMember`/`Add-DomainGroupMember` และ parent process

### Sub: actor_and_scope [T1098, T1098.007]
- ตรวจ **บัญชีที่ทำการเพิ่ม (Subject)**: ล็อกอินมาจากเครื่อง/IP ไหน (4624 บน DC, 4769), ปกติมีหน้าที่จัดการกลุ่มหรือไม่, ได้สิทธิ์แก้กลุ่มมาอย่างไร (สมาชิกกลุ่ม หรือ ACL ที่ถูกแก้ — 5136 บน object กลุ่ม/AdminSDHolder) และถือว่าบัญชีนี้ถูกยึดถ้าเจ้าของไม่ได้ทำ
- ตรวจ **สิ่งที่บัญชีที่ถูกเพิ่มทำด้วยสิทธิ์ใหม่**: 4672 (special privileges) และ 4624 บน DC/server สำคัญ, DCSync (4662 replication GUID), สร้างบัญชี (4720), แก้ GPO, เพิ่มสมาชิกกลุ่มอื่นต่อ
- ไล่ **การเปลี่ยนสมาชิกกลุ่มสิทธิ์สูงทั้งหมด** ในช่วงเวลาเดียวกัน (ผู้โจมตีมักเพิ่มหลายบัญชีหรือหลายกลุ่ม) แล้วสรุปขอบเขต (บัญชี, กลุ่ม, ช่วงเวลาที่มีสิทธิ์, สิ่งที่ทำ) และ timeline ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1098.007]
1. **เก็บหลักฐานก่อน** — export Security log ของ DC ที่เกี่ยวข้อง (4728/4732/4756, 4624, 4672, 4662) และ memory/EDR telemetry ของเครื่องที่สั่งเพิ่มสมาชิก
2. **ถอดบัญชีที่ถูกเพิ่มออกจากกลุ่มสิทธิ์สูง** (`Remove-ADGroupMember`) และ **disable บัญชีนั้น** ถ้าเป็นบัญชีที่ผู้โจมตีสร้างหรือคุม — สิทธิ์ใน ticket ที่ออกไปแล้วยังใช้ได้จนหมดอายุ จึงต้อง disable ด้วยเพื่อให้ KDC ปฏิเสธการขอ ticket ใหม่
3. **disable หรือระงับบัญชีที่ทำการเพิ่ม (Subject)** ถ้าเจ้าของไม่ได้ทำ — ถ้าเป็นบัญชีที่ระบบพึ่งให้จำกัดการล็อกอินแทน ระหว่างรอ reset ใน Eradication
4. **isolate เครื่องที่ใช้สั่งเพิ่มสมาชิก** ตามขอบเขตจาก Detection & Analysis และ logoff session ของบัญชีทั้งสองบน DC/server ที่ยังเปิดอยู่
5. ถ้าบัญชีที่ถูกเพิ่มได้ทำ DCSync หรือแก้ GPO ไปแล้ว **ยกระดับเป็น domain compromise** และใช้แนวทาง T1003.006 / T1558.001 ต่อ

## Phase: eradication
### Sub: credential_reset [T1098, T1098.007]
- **reset รหัสบัญชีที่ทำการเพิ่ม** และ **บัญชีที่ถูกเพิ่ม** (ถ้ายังเก็บไว้ใช้งาน) — บัญชีที่ผู้โจมตีสร้างเองให้ลบทิ้งหลังเก็บหลักฐาน
- ถ้าบัญชีที่ถูกเพิ่มได้ทำ DCSync หรืออยู่ในกลุ่มสิทธิ์สูงนานพอจะดึง hash ได้ ให้ถือว่า credential ของโดเมนหลุดและ reset krbtgt สองรอบตามแนวทาง T1558.001

### Sub: persistence_removal [T1098, T1098.007]
- ไล่และย้อน **การเปลี่ยนแปลงทั้งหมดที่ทำด้วยสิทธิ์ที่ได้มา**: สมาชิกกลุ่มสิทธิ์สูงอื่นที่เพิ่มช่วงเหตุ (เทียบ baseline ทุกกลุ่ม Tier 0), บัญชีที่สร้างใหม่ (4720), ACL ที่แก้บนกลุ่มหรือ AdminSDHolder (5136), GPO ที่ถูกแก้ และ SID History ที่เพิ่ม
- ลบ **เครื่องมือและสคริปต์** ที่ใช้บนเครื่องต้นทาง (PowerView, SharpHound, สคริปต์ `net group`) หลังเก็บเป็นหลักฐาน — เครื่องที่ยืนยันความสะอาดไม่ได้ให้ reimage ใน Recovery

### Sub: hardening [T1098.007]
- ลดจำนวน **ผู้มีสิทธิ์แก้สมาชิกกลุ่ม Tier 0** (ตรวจทั้งสมาชิก Account Operators และ ACL WriteMember/GenericAll บนกลุ่มและ AdminSDHolder) และใช้ **PAM/JIT membership** แทนสมาชิกถาวรเมื่อทำได้
- ตั้ง **alert ถาวร** บน 4728/4732/4756 ของกลุ่มสิทธิ์สูงทุกกลุ่ม และเปิด "Audit Directory Service Changes" (5136) ถ้ายังไม่เปิด
- ให้บัญชี Tier 0 ล็อกอินได้เฉพาะ DC/PAW (admin tiering) และเพิ่มบัญชี privileged เข้า **Protected Users**

## Phase: recovery
### Sub: service_restoration [T1098.007]
- คืนเครื่องที่ isolate หลังลบเครื่องมือหรือ reimage และคืนบัญชีที่ระงับหลัง reset รหัสและเจ้าของยืนยันตัวตนแล้ว
- ยืนยันว่าสมาชิกกลุ่มสิทธิ์สูงทุกกลุ่มตรงกับ baseline ที่อนุมัติ

### Sub: validation_monitoring [T1098.007]
- ยืนยันว่าไม่มีการเพิ่มสมาชิกกลุ่มสิทธิ์สูงที่ไม่มี change request รองรับหลังเหตุ และบัญชีที่ถอดออกไม่กลับเข้ากลุ่ม (เฝ้าการ propagate ของ AdminSDHolder ทุก 60 นาทีด้วย)
- เฝ้า 4728/4732/4756, 4672 และ logon ของบัญชีที่เกี่ยวข้องต่ออย่างน้อย 30 วัน

### Sub: closure [T1098.007]
- บันทึกบัญชีและกลุ่มที่ได้รับผลกระทบ, การเปลี่ยนแปลงที่ย้อนแล้ว และส่งต่องาน PAM/JIT และลดผู้มีสิทธิ์จัดการกลุ่มเป็น follow-up พร้อมกำหนดเวลา
