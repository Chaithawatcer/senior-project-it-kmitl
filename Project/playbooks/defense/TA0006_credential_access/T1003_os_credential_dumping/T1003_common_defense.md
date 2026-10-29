---
threat_name: "OS Credential Dumping (Technique Defense Guide — ส่วนกลาง)"
technique_ids: ["T1003"]
severity: High
source_doc: "T1003_Technique_Defense_Guide_v2_common"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> แยกเป็นไฟล์ละ sub-technique ใน `TA0006_credential_access/T1003_os_credential_dumping/`
> ไฟล์นี้เก็บเฉพาะ control ที่ใช้ได้กับ **ทุก variant** (แท็ก `[T1003]`) — สิ่งที่ต่างกันตามแหล่งที่ดึง
> credential (หลักฐาน, ที่มาของสิทธิ์, การคืนระบบ) อยู่ในไฟล์ของ sub-technique นั้นๆ
> retrieval ดึง chunk ของ sub-technique ที่ตรงก่อน แล้วค่อยเติมด้วย chunk ส่วนกลางนี้ (api.py technique_match)
> จึงต้องเขียนส่วนกลางให้ไม่ลำเอียงไปทาง variant ใด (เดิมเขียนโดยคิดถึง LSASS ทำให้ DCSync ได้ขั้นตอนผิด)

> **หลักคิดหลักของเทคนิคนี้:** การ dump credential ทุก variant ต้องการ **สิทธิ์ระดับ SYSTEM/
> local admin บน host** หรือ **สิทธิ์ที่ DC/replication** เป็นเงื่อนไขก่อนเสมอ — จึงต้องถามเสมอว่า
> "ผู้โจมตีได้สิทธิ์นั้นมาจากไหน" และแยกขอบเขตของ credential ที่หลุด: dump บน host เดียว
> (LSASS/SAM/LSA/cached) = เฉพาะบัญชีที่เคยล็อกอินเครื่องนั้น แต่ **NTDS/DCSync = ทั้งโดเมน** (รวม krbtgt)

> **แบ่งงานรายเฟส (กันขั้นตอนซ้ำ/ผิดเฟส):** Detection & Analysis = ตัดสินขอบเขตและที่มาของสิทธิ์ ·
> Containment = หยุดผู้โจมตีโดย**ยังไม่ reset รหัสผ่าน** · Eradication = reset credential ตามขอบเขต
> (รวม krbtgt) + hardening · Recovery = ยืนยันผล, คืนระบบ, เฝ้าระวังต่อ

## Phase: preparation
### Sub: incident_readiness_check [T1003] {reactive}
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เข้าถึง log ที่ต้องใช้ได้ครบ (Sysmon Operational และ Security log บน DC และ host ที่เกี่ยวข้อง), มีเครื่องมือเก็บหลักฐาน/live response พร้อมใช้ และมีผู้มีสิทธิ์ AD พร้อมดำเนินการ
- ระบุ **DC ทั้งหมดในโดเมนและตัวที่รับงานแทนได้** และยืนยันว่ามี backup ของ AD (system state) ที่ทำ**ก่อน**ช่วงเวลาที่สงสัย เก็บแยกจากระบบที่โดน
- เตรียม **ช่องทางสื่อสารนอกระบบ (out-of-band)** เพราะผู้โจมตีที่มี credential ของโดเมนอาจอ่านอีเมล/แชตภายในได้

### Sub: credential_exposure_baseline [T1003] {proactive}
- จัดทำ **inventory ระบบที่เก็บ credential material** (DC, member server, workstation) และ map บัญชี privileged กับจุดที่ credential ถูก cache — รู้ล่วงหน้าว่าจุดใดเสี่ยงถูก dump
- ตั้ง **baseline ว่ากระบวนการและบัญชีใดควรเข้าถึง LSASS/SAM/NTDS/replication** ตามปกติ และเก็บรายการงานที่ได้รับอนุมัติ (change ticket, ตาราง backup) ไว้ให้ analyst เทียบตอนเกิดเหตุ

## Phase: detection_analysis
### Sub: scope_determination [T1003] {reactive}
- **ตัดสินขอบเขตก่อนส่งต่อ containment**: ถ้าพบหลักฐาน NTDS/DCSync หรือ dump เกิดบน DC ให้ถือว่า **ทุก credential ในโดเมนหลุด** (รวม krbtgt) → ยกระดับเป็น domain compromise; ถ้าเป็น dump บน host เดียว blast radius = เฉพาะบัญชีที่เคยล็อกอินเครื่องนั้น
- ตรวจ **lateral movement** ด้วย credential ที่อาจหลุด: Event 4624 Logon Type 3/9/10 ของบัญชีเหล่านั้นบนเครื่องอื่น, Event 4648 (explicit credentials) และ 4769 ที่ผิดปกติ — สรุปรายชื่อ host และบัญชีที่ได้รับผลกระทบพร้อม timeline

### Sub: privilege_origin [T1003] {reactive}
- **ถามเสมอว่าผู้โจมตีได้สิทธิ์ที่ใช้ dump มาจากไหน** — ทุก variant ต้องมีสิทธิ์สูงก่อน ถ้าไม่หาต้นทางของสิทธิ์ ผู้โจมตีจะกลับมาด้วยช่องทางเดิมหลัง reset
- ตรวจ **Event 4672 (special privileges assigned)** ของบัญชีที่ใช้ dump ว่าได้สิทธิ์อย่าง SeDebugPrivilege/SeBackupPrivilege ตอนไหน, การเปลี่ยน group membership ของบัญชีนั้น (Event 4728/4732/4756 เพิ่มเข้า Domain Admins/Administrators/Backup Operators) และการยกระดับสิทธิ์บนเครื่อง (service ใหม่ Event 7045/4697, scheduled task 4698)
- **เทียบกับงานที่ได้รับอนุมัติ**: บัญชีนี้ควรมีสิทธิ์นี้ตามหน้าที่ไหม และมี change ticket/ตารางงานรองรับกิจกรรมนี้หรือไม่ — ถ้ามีงานรองรับจริงให้บันทึกเป็น false positive พร้อมหลักฐาน ไม่ใช่ปิดเคสเงียบๆ

## Phase: containment
### Sub: immediate_threat_response [T1003] {proactive}
- **ทำได้ทันทีภายใน 24 ชม. เมื่อได้ข่าวกรอง (ยังไม่ถูกโจมตี)**: บล็อก IoC ที่เกี่ยวกับการ dump/DCSync ในข่าว (IP ต้นทางที่ firewall, hostname/domain ที่ DNS/proxy) และเพิ่มเข้า watchlist ของ SIEM
- **ตรวจสิทธิ์ replication ทันที**: ดึงรายชื่อ principal ที่ถือ "Replicating Directory Changes / All" บน domain object — ถ้าพบบัญชีที่ไม่ใช่ DC ให้ถอนสิทธิ์และส่งต่อเป็น incident
- **เปิดการมองเห็นก่อน**: เปิด audit policy "Directory Service Access" (ให้ DC บันทึก Event 4662) และยืนยันว่า Sysmon Event ID 10 ที่เล็ง `lsass.exe` ส่งเข้า SIEM จากทุก DC
- **เปิด ASR rule "Block credential stealing from lsass.exe" ในโหมด audit ก่อน** เพื่อดูผลกระทบกับ process ที่ถูกต้อง แล้วค่อยสลับเป็น block

### Sub: scope_and_isolate [T1003] {reactive}
- **เลือกมาตรการตามขอบเขตที่ได้จาก Detection & Analysis** (host เดียว vs domain compromise) — ไม่ประเมินขอบเขตใหม่ในขั้นนี้
- **เก็บหลักฐานก่อนแก้ไขระบบเสมอ** และ hash ตาม chain of custody — หลักฐานที่ต้องเก็บต่างกันตาม variant (ดู Sub ของ sub-technique นั้น): เก็บจาก **เครื่องที่ผู้โจมตีรันเครื่องมือจริง** ซึ่งไม่จำเป็นต้องเป็นเครื่องใน alert เสมอไป
- **ตัด follow-on ที่เป็นเป้าหมายจริง**: hash/secret ที่ dump ได้จะถูกเอาไปใช้เป็น Use Alternate Authentication Material (T1550 — Pass-the-Hash / Ticket) — disable บัญชีที่ใช้ dump และบัญชีที่หลุด, force logoff และ revoke session/Kerberos ticket ที่ปลายทาง ไม่ใช่แค่ล้างเครื่องมือ dump

## Phase: eradication
### Sub: credential_reset_by_scope [T1003] {reactive}
- **รีเซ็ต credential ตามขอบเขตที่ตัดสินไว้ (ทำที่ phase นี้ที่เดียว)** หลังตัดช่องทางผู้โจมตีแล้ว — ถ้า reset ขณะผู้โจมตียังอยู่ในระบบ รหัสใหม่จะถูก dump ซ้ำได้: host เดียว → บัญชีที่เคยล็อกอินเครื่องนั้น + local admin; domain-wide (NTDS/DCSync หรือ dump บน DC) → บัญชี privileged, service account ทั้งชุด และ mass password reset
- **เฉพาะขอบเขต domain-wide** (NTDS/DCSync หรือ dump บน DC — krbtgt hash หลุด): **reset krbtgt สองรอบ** โดยเว้นระยะอย่างน้อยเท่า maximum ticket lifetime (ค่าเริ่มต้น 10 ชม.) ระหว่างรอบ และรอให้ replicate ครบทุก DC ก่อนรอบที่สอง

### Sub: privileged_access_hardening [T1003]
- **จำกัด local admin และทำ tiered admin model** (M1026): การ dump ทุก variant ต้องมีสิทธิ์สูงก่อน — บังคับ LAPS ให้รหัส local admin ต่างกันทุกเครื่อง, ห้าม domain admin ล็อกอิน workstation ทั่วไป (กันไม่ให้ hash สิทธิ์สูงไปนอนบนเครื่องเสี่ยง) และให้ admin ทำงานจาก Privileged Access Workstation (PAW)
- ย้ายบัญชี privileged เข้า **Protected Users group**, ปิด delegation ที่ไม่จำเป็น และจำกัดผู้ถือ **SeDebugPrivilege/SeBackupPrivilege** ผ่าน GPO User Rights Assignment — ลดทั้ง credential ที่ถูก cache และมูลค่าของสิ่งที่ dump ได้
- **ปิดช่องทางที่ได้สิทธิ์มา** ตามที่พบใน privilege_origin (ถอดบัญชีออกจากกลุ่มที่ถูกเพิ่ม, ลบ service/scheduled task ที่ใช้ยกระดับสิทธิ์)

## Phase: recovery
### Sub: credential_reset_verification [T1003] {reactive}
- **ยืนยันผลการ reset ที่ทำใน Eradication (ไม่ reset ซ้ำ)**: ตรวจว่าบัญชีในขอบเขตเปลี่ยนรหัสครบ, krbtgt reset ครบสองรอบและ replicate ครบทุก DC (`repadmin /replsummary`) ถ้าขอบเขตเป็น domain-wide และไม่พบการล็อกอินด้วย credential เดิมหลังเวลาที่ reset (Event 4624/4625, Logon Type 9)
- ตั้ง **least-privilege + tiered admin เป็น baseline ใหม่** และทบทวนสิทธิ์สูงเป็นรอบ เพื่อลด credential ที่จะ dump ได้ในอนาคต

### Sub: return_to_service [T1003] {reactive}
- **คืนระบบตามเครื่องที่ผู้โจมตีรันโค้ดได้จริง** ไม่ใช่ตามชื่อเครื่องใน alert อย่างเดียว: เครื่องที่ผู้โจมตีรันเครื่องมือ dump ต้อง reimage หรือผ่าน offline scan ด้วย EDR/AV และยืนยันว่าสะอาดก่อนคืนเครือข่าย
- การตัดสินว่าต้องสร้างเครื่องใหม่หรือไม่ ให้ดู Sub return_to_service ของ sub-technique นั้น (เช่น DCSync ไม่ได้รันโค้ดบน DC จึงไม่ต้องสร้าง DC ใหม่)
- คืนบริการเป็นลำดับและเฝ้าระวังเข้มข้นอย่างน้อย 30 วันหลังคืนระบบ
