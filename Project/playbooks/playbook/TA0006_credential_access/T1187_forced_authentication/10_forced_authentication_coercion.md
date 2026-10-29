---
threat_name: Forced Authentication (Coercion) & Relay
technique_ids: ["T1187"]
severity: Critical
source_doc: Forced_Authentication_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

> ระบบเปลี่ยนเป็น 5 phase (NIST SP 800-61) แล้ว — Preparation และ Detection & Analysis ย้ายไปอยู่ใต้หัวข้อ Phase ด้านล่าง
> ส่วนนี้เหลือเฉพาะบริบทที่ไม่ใช่ขั้นตอนตอบสนอง จึงไม่ถูก `01_ingest.py` ดึงเข้า ChromaDB

**Scenario (ระดับพฤติกรรม):** ผู้โจมตีใช้ RPC coercion (ตระกูล PetitPotam/PrinterBug/DFSCoerce) หรือไฟล์ที่ชี้ UNC path **บังคับให้เครื่องเป้าหมาย — มักเป็น DC — authenticate กลับมาหาเครื่องที่ผู้โจมตีคุม** แล้ว relay authentication นั้นไปบริการที่ไม่บังคับ signing จุดที่อันตรายสุดคือ relay machine account ของ DC ไป **AD CS web enrollment (ESC8)** ได้ certificate ของ DC → DCSync ทั้งโดเมน หรือ coercion เข้าเครื่อง **unconstrained delegation** เพื่อเก็บ TGT ของ DC การป้องกันเน้นชั้น **ทำให้ authentication ที่ถูกบังคับเอาไปใช้ต่อไม่ได้** เพราะ coercion primitive ใหม่ถูกค้นพบเรื่อยๆ (เชื่อมกับ T1557 relay และ T1649 cert abuse)

**Lessons learned:** Spooler/EFSRPC เปิดบน DC หรือไม่, signing/EPA บังคับครบหรือยัง, มี unconstrained delegation เหลือหรือไม่

**Improvements:** ปิด Spooler บน DC, บังคับ SMB/LDAP signing + channel binding, เปิด EPA/ปิด NTLM ที่ AD CS, ถอด unconstrained delegation, block SMB/WebDAV ขาออกสู่อินเทอร์เน็ต

## Phase: preparation
### Sub: incident_readiness [T1187]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: DC บันทึก Event 5145 (Detailed File Share auditing) ของ named pipe อยู่, เข้าถึง Security log ของ DC และ AD CS (4624/4662/4886/4887/5136) และ network telemetry (Zeek DCE-RPC/EDR) ได้
- รู้ **baseline เครื่องที่ตั้ง unconstrained delegation** และปลายทางที่รับ relay ได้ (AD CS web enrollment, LDAP/SMB ที่ไม่บังคับ signing)
- ยืนยันผู้มีสิทธิ์: AD Admin, PKI Admin (ถ้า relay ไป AD CS), Network Engineer ที่ block IP/segment ได้

### Sub: team_and_communication [T1187]
- ทีม: Incident Commander, AD Admin (reset/hardening), PKI Admin, Network Engineer, SOC Analyst, Forensic Analyst

## Phase: detection_analysis
### Sub: coercion_analysis [T1187]
- ยืนยัน coercion จาก **Event 5145 บน DC** ที่เปิด named pipe `efsrpc`, `lsarpc`, `spoolss`, `netdfs`, `FssagentRpc` จาก host ที่ไม่ใช่ admin และ RPC telemetry (`EfsRpcOpenFileRaw`, `RpcRemoteFindFirstPrinterChangeNotificationEx`, `NetrDfsAddStdRoot`)
- ระบุ **เครื่องผู้โจมตี (ปลายทางที่ DC auth ไปหา)**: Event 4624 Logon Type 3 แบบ NTLM ของ DC machine account (`DC01$`) บนเครื่องที่ไม่ใช่ DC หรือ outbound SMB/HTTP จาก DC ไปหา workstation

### Sub: relay_outcome_and_scope [T1187]
- ตรวจ **ปลายทางที่ถูก relay** (AD CS, LDAP, SMB) ว่าสำเร็จหรือไม่: certificate ที่ออกให้ DC machine account จาก IP ที่ไม่ใช่ DC (4886/4887), การแก้ LDAP object (5136: RBCD `msDS-AllowedToActOnBehalfOfOtherIdentity`, shadow credentials `msDS-KeyCredentialLink`), DCSync ที่ตามมา (4662 replication GUID) และ 4769 ของ DC$ ไปยังเครื่อง unconstrained delegation
- **ตัดสินขอบเขต**: relay สำเร็จถึง cert ของ DC / DCSync / RBCD ให้ถือเป็น domain compromise — สรุปเครื่องผู้โจมตี, ปลายทาง, object ที่ถูกแก้ และ timeline ส่งต่อ Containment

## Phase: containment
### Sub: evidence_preservation [T1187]
- เก็บหลักฐานก่อนแก้ไขระบบ: ฝั่ง DC (5145 บน coercion pipe, 4624) และ memory/EDR ของเครื่องผู้โจมตี

### Sub: short_term [T1187]
1. **Isolate เครื่องผู้โจมตีและ block IP** ที่ firewall ภายในหลังเก็บหลักฐาน
2. ถ้า relay ไป AD CS สำเร็จ: **revoke certificate** ที่ออกให้ DC/บัญชีเป้าหมายทันทีและหยุด web enrollment ชั่วคราว (ดู T1649)
3. **ปิด Spooler บน DC ทันที** ถ้ายังเปิด และใส่ RPC filter block EFSRPC interface บน DC ระหว่างรอ hardening ถาวร
4. ถ้ามีสัญญาณ DCSync/RBCD/shadow credentials: ยกระดับเป็น **domain compromise** — ล้างค่า RBCD/`msDS-KeyCredentialLink` ที่ผู้โจมตีเขียน, disable บัญชีที่เกี่ยวข้อง และวางแผน krbtgt double reset ในเฟส Eradication (ดู T1003.006/T1558.001)

## Phase: eradication
### Sub: credential_reset [T1187]
- หมุนรหัส **machine account ของเครื่องที่ถูกบังคับ authenticate** และบัญชีที่ถูกยึดผ่าน relay; ถ้าเกิด DCSync ให้ reset krbtgt สองรอบและ mass reset ตาม T1003.006

### Sub: relay_hardening [T1187]
- บังคับ **SMB signing (Required)**, **LDAP signing = Require** และ **LdapEnforceChannelBinding = 2** บน DC — ตัดการ relay ไปบริการเหล่านี้
- AD CS: **ปิด NTLM / เปิด EPA (Require) + HTTPS** ที่ web enrollment/CES/NDES หรือถอด role ที่ไม่ใช้ (ปิด ESC8)
- เริ่ม **ลด NTLM** ที่ DC/Tier 0 และเพิ่มบัญชี privileged เข้า Protected Users

### Sub: coercion_trigger_removal [T1187]
- **ปิด Print Spooler บน DC/server ที่ไม่พิมพ์งาน**, ปิด **WebClient service** (coercion ผ่าน WebDAV เลี่ยง SMB signing ได้)
- **ถอด unconstrained delegation** จากเครื่องที่ไม่ใช่ DC และตั้งบัญชี privileged เป็น "sensitive and cannot be delegated"
- ลบไฟล์ล่อที่ชี้ UNC path ใน share ที่เขียนได้ทุกคน และติดตั้ง patch ที่เกี่ยวข้อง (M1051)

## Phase: recovery
### Sub: service_restoration [T1187]
- คืน web enrollment หลังเปิด EPA/ปิด NTLM และยืนยันว่า cert ที่ revoke ใช้ไม่ได้
- คืนเครื่องที่ isolate หลัง reimage และยืนยัน signing บังคับใช้ครบ

### Sub: validation_monitoring [T1187]
- เฝ้า **DC machine account auth ออกไปหาเครื่องที่ไม่ใช่ DC**, **5145 บน coercion pipe จาก non-admin host**, **cert ออกให้ machine account จาก IP ไม่ตรงเครื่อง** ต่ออย่างน้อย 30 วัน
- ทดสอบซ้ำเป็นรอบด้วยเครื่องมือตรวจ (Coercer scan, Certipy `find -vulnerable`) ว่าไม่มี coercion primitive/ESC8 ใหม่ — พึ่งชั้น relay protection มากกว่าการปิดทีละ RPC

### Sub: closure [T1187]
- บันทึก cert ที่ revoke, object ที่ย้อน, บัญชีที่ reset และส่งต่อการ rollout signing/ปิด NTLM/ถอด delegation ที่ยังไม่ครบเป็น follow-up
