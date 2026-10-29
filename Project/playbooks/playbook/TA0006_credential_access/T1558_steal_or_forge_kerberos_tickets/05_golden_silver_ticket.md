---
threat_name: Golden & Silver Ticket
technique_ids: ["T1558.001", "T1558.002"]
severity: Critical
source_doc: Golden_Silver_Ticket_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

> ระบบเปลี่ยนเป็น 5 phase (NIST SP 800-61) แล้ว — Preparation และ Detection & Analysis ย้ายไปอยู่ใต้หัวข้อ Phase ด้านล่าง
> ส่วนนี้เหลือเฉพาะบริบทที่ไม่ใช่ขั้นตอนตอบสนอง จึงไม่ถูก `01_ingest.py` ดึงเข้า ChromaDB

**Scenario (ระดับพฤติกรรม):** หลังผู้โจมตีได้ key material ของ **krbtgt** (จาก DCSync/NTDS — ดู T1003.003/.006) ก็ปลอม TGT เป็น identity ใดก็ได้ อายุยาวผิดปกติ (Golden Ticket) หรือได้ hash ของ service/computer account แล้วปลอม TGS เข้าบริการนั้นโดย **ไม่คุยกับ DC** (Silver Ticket) แล้วนำ ticket ไปใช้ต่อแบบ Pass-the-Ticket — จุดสำคัญเชิงป้องกันคือ **ticket ปลอม revoke ทีละใบไม่ได้** ต้องตัดที่ key ต้นทาง

**Lessons learned:** krbtgt hash หลุดเมื่อไรและทางไหน, krbtgt หมุนล่าสุดเมื่อไร, ใครมีสิทธิ์ replication/เข้าถึง DC

**Improvements:** หมุน krbtgt ตามรอบ (เช่นทุก 180 วัน), Tier 0 isolation, บังคับ AES, PAC validation, Defender for Identity

## Phase: preparation
### Sub: incident_readiness [T1558.001, T1558.002]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: เข้าถึง Security log ของ **DC ทุกตัว** (4768/4769/4624/4662) และ Defender for Identity ได้ — forged ticket ต้องใช้ log ทุก DC ประกอบกัน; รู้ค่า `MaxTicketAge` ของโดเมนไว้เทียบ
- มี **รายชื่อ DC/RODC ทั้งหมด**, `repadmin` และ script หมุน krbtgt ของ Microsoft (`New-KrbtgtKeys.ps1`) ที่ทดสอบโหมด simulate แล้ว และมี EDR live response สำหรับเก็บ memory ของเครื่องที่ใช้ ticket
- ยืนยันว่า **CISO/ผู้มีอำนาจพร้อมตัดสินใจ domain-wide reset** และ AD Admin พร้อมดำเนินการ

### Sub: team_and_communication [T1558.001, T1558.002]
- ทีม: Incident Commander, AD Admin (reset krbtgt/service account, ตรวจ replication), Forensic Analyst (memory ของเครื่องที่ใช้ ticket), SOC Analyst, CISO (ตัดสินใจ domain-wide reset)
- ใช้ช่องทางสื่อสารนอกระบบ เพราะผู้โจมตีที่ปลอม ticket ได้เข้าถึงอีเมล/แชตภายในได้

## Phase: detection_analysis
### Sub: forged_ticket_analysis [T1558.001, T1558.002]
- **Golden Ticket**: Event 4769 ที่ไม่มี 4768 ของบัญชีเดียวกันก่อนหน้าบน DC ใดเลย (TGT ไม่ได้ออกจาก DC), logon ด้วย username ที่ไม่มีอยู่จริงหรือบัญชีที่ถูก disable แต่สำเร็จ, ticket RC4 ทั้งที่บัญชีตั้ง AES, lifetime เกิน `MaxTicketAge` (ดูจาก Defender for Identity/`klist` — ไม่อยู่ใน event)
- **Silver Ticket**: Event 4624 Logon Type 3 แบบ Kerberos บนเครื่องปลายทางที่ไม่มี 4769 ของ service นั้นบน DC ในช่วงเวลาเดียวกัน (TGS ปลอมไม่ผ่าน DC) — ต้อง scope จาก log ของเครื่อง/service ปลายทาง
- หา **เครื่องที่ใช้ ticket ปลอม** (IP ใน 4769/4624) และไฟล์ `.kirbi`/`.ccache` บน disk

### Sub: key_source_and_scope [T1558.001, T1558.002]
- หา **ที่มาของ key**: Event 4662 ที่มี replication GUID จากบัญชีที่ไม่ใช่ DC (DCSync), การเข้าถึง NTDS.dit หรือ LSASS บน DC (ดู T1003.003/.006) — สำหรับ Silver Ticket ดูว่า hash ของ service/computer account หลุดจากเครื่องไหน
- **ตัดสินขอบเขต**: Golden Ticket = domain compromise (krbtgt หลุด) ส่วน Silver Ticket = เฉพาะ service/host ที่ key หลุด — สรุปบัญชีที่ถูกสวม, เครื่องที่ใช้ ticket และ timeline ส่งต่อ Containment

## Phase: containment
### Sub: evidence_preservation [T1558.001, T1558.002]
- เก็บ **memory ของเครื่องที่ใช้ ticket ปลอม** (ticket อยู่ใน LSASS) และ export ticket ที่ cache อยู่เป็นหลักฐานก่อน purge ผ่าน EDR live response
- export **Security log ของ DC ทุกตัว** (4768/4769/4624/4662) ช่วงที่สงสัย — forged ticket ไม่มี 4768 ให้เห็น ต้องใช้ log ทุก DC ประกอบกัน

### Sub: short_term [T1558.001, T1558.002]
1. **Isolate เครื่องที่ใช้ ticket ปลอม** (VLAN กักกัน) หลังเก็บหลักฐาน และ purge Kerberos ticket ของทุก session บนเครื่องนั้น (`klist purge`)
2. **Golden Ticket = domain compromise:** ไม่มีทาง revoke ticket ทีละใบ ทุก TGT ที่ปลอมด้วย krbtgt เดิมยังใช้ได้จนกว่าจะหมุน krbtgt — เตรียม krbtgt double reset ทันที และตัดเส้นทางที่ผู้โจมตีได้ krbtgt (เพิกถอนสิทธิ์ replication ที่ผิดปกติ, disable บัญชีที่ใช้ DCSync)
3. Disable บัญชี privileged ที่ถูกอ้างใน ticket ผิดปกติ และบัญชีที่ใช้ดึง krbtgt

### Sub: silver_ticket_key_rotation [T1558.002] {early}
- **Silver Ticket — หมุน key ของ service ปลายทางทันที**: ระบุ service/host เป้าหมายจาก log ของ **ปลายทาง** แล้วหมุนรหัส computer account (`Reset-ComputerMachinePassword` บนเครื่องปลายทาง **2 รอบ** — เครื่องเก็บรหัสก่อนหน้าไว้และยังรับ ticket ที่เข้ารหัสด้วย key เก่า) หรือ service account (`Set-ADAccountPassword`)
- เหตุที่ทำใน Containment: TGS ปลอมไม่ผ่าน DC จึง disable บัญชีหรือ revoke ticket ไม่มีผล ทางเดียวที่หยุดได้คือเปลี่ยน key

## Phase: eradication
### Sub: krbtgt_double_reset [T1558.001, T1558.002]
- **Reset krbtgt สองครั้ง** โดยรอบที่สองห่างจากรอบแรกอย่างน้อย **เท่ากับ max ticket lifetime (ค่าเริ่มต้น 10 ชม.)** และรอ replication ครบทุก DC ระหว่างรอบ — ใช้ `New-KrbtgtKeys.ps1` (โหมด simulate ก่อน) และตรวจ `repadmin /replsummary`
- ถ้ามี **RODC** ให้หมุนบัญชี `krbtgt_<number>` ของ RODC แต่ละตัวด้วย

### Sub: credential_reset [T1558.001, T1558.002]
- Reset รหัส **บัญชี privileged ทุกตัว** และ service/computer account ที่ถูกใช้ปลอม Silver Ticket; ถ้าที่มาคือ DCSync/NTDS ให้ทำ mass reset ตามแนวทาง T1003.003/.006

### Sub: persistence_removal [T1558.001, T1558.002]
- ลบ **เครื่องมือและไฟล์ ticket** บนเครื่องที่ใช้ปลอมหรือฉีด ticket หลังเก็บเป็นหลักฐาน (mimikatz `kerberos::golden`, Rubeus `golden`/`silver`/`ptt`, impacket `ticketer.py`, ไฟล์ `.kirbi`/`.ccache`) — ยืนยันความสะอาดไม่ได้ให้ reimage ใน Recovery
- ลบ **persistence ระดับโดเมนที่มักมาคู่กับ Golden Ticket** ตามที่พบใน Detection & Analysis: บัญชีหรือสมาชิกกลุ่ม privileged ที่เพิ่มช่วงเหตุ (4720/4728/4732/4756), ACL ที่แก้บน AdminSDHolder หรือ root ของโดเมน เช่นสิทธิ์ replication สำหรับ DCSync (5136), SID History ที่ถูกเพิ่ม และ GPO ที่ถูกแก้ — ถ้าไม่ลบ ผู้โจมตีกลับมาดึง krbtgt ใหม่ได้หลัง double reset

### Sub: hardening [T1558.001, T1558.002]
- เพิกถอนสิทธิ์ **Replicating Directory Changes** ที่ผิดปกติ, ทบทวน ACL ของ domain object/AdminSDHolder, บังคับ **AES ปิด RC4**, ย้ายบัญชี privileged เข้า **Protected Users**, ถอด unconstrained delegation

## Phase: recovery
### Sub: service_restoration [T1558.001, T1558.002]
- ยืนยันว่า **krbtgt หมุนครบสองรอบและ replicate ทุก DC** (`repadmin /showobjmeta` ดู version ของ `unicodePwd` เพิ่มขึ้น 2) ก่อนคืนเครื่อง/บัญชีที่ isolate ไว้
- reimage เครื่องที่ใช้ ticket ปลอมแล้วคืนเครือข่ายหลังยืนยันสะอาด

### Sub: validation_monitoring [T1558.001, T1558.002]
- เฝ้า **4769 ที่ไม่มี 4768 คู่กัน** (Golden), **logon แบบ Kerberos บนเครื่องปลายทางที่ไม่มี 4769 คู่กัน** (Silver), ticket lifetime เกิน policy (Defender for Identity), logon ของบัญชีที่ disable/ไม่มีอยู่จริง ต่ออย่างน้อย 30 วัน — ถ้ายังพบหลัง reset แปลว่ายังมีทางดึง key ใหม่
- ยืนยันจากการเฝ้าระวังว่าหลังหมุน key แล้วไม่มี ticket ที่ไม่ได้ออกจาก DC ถูกใช้อีก และไม่มี alert forged PAC/ticket จาก Defender for Identity

### Sub: closure [T1558.001, T1558.002]
- บันทึกเวลา reset krbtgt ทั้งสองรอบ, บัญชีที่ rotate, และกำหนด **รอบการหมุน krbtgt ปกติ** เป็น follow-up ใน policy
