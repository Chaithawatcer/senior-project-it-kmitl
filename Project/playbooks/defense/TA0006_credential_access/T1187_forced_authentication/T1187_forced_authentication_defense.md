---
threat_name: "Forced Authentication (Technique Defense Guide)"
technique_ids: ["T1187"]
severity: High
source_doc: "T1187_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตี **บังคับให้เครื่องเป้าหมาย (มักเป็น DC หรือ server สิทธิ์สูง)
> authenticate กลับมาหาเครื่องที่ผู้โจมตีคุม** แล้วเอา NTLM authentication นั้นไป relay หรือแครก —
> ช่องทางยอดนิยมคือ RPC coercion: **PetitPotam** (MS-EFSRPC), **PrinterBug** (MS-RPRN / Print Spooler),
> **ShadowCoerce** (MS-FSRVP), **DFSCoerce** (MS-DFSNM) และไฟล์ที่ชี้ UNC path (.scf/.url/.lnk/
> .library-ms ใน share, Outlook reminder UNC) ผลที่อันตรายที่สุดคือ **relay NTLM ของ DC machine account
> ไป AD CS web enrollment (ESC8) หรือ LDAP** ได้ certificate/สิทธิ์ของ DC → DCSync ทั้งโดเมน หรือ coercion
> เข้าเครื่องที่มี **unconstrained delegation** เพื่อเก็บ TGT ของ DC การป้องกันจึงตัดที่ 2 ชั้น:
> (1) **ปิดตัวกระตุ้น** (Spooler บน DC, RPC filter, WebClient) (2) **ทำให้ authentication ที่ถูกบังคับ
> เอาไปใช้ต่อไม่ได้** (SMB/LDAP signing, channel binding, EPA, ปิด NTLM ที่ AD CS) — ชั้นที่ 2 สำคัญกว่าเพราะ
> coercion primitive ใหม่ถูกค้นพบเรื่อยๆ

## Phase: preparation
### Sub: coercion_surface_inventory [T1187]
- ทำ **inventory บริการที่เป็นตัวกระตุ้น coercion** บน DC และ Tier 0 server: Print Spooler, EFSRPC, File Server VSS Agent (FSRVP), DFS Namespace — ระบุว่าตัวไหนจำเป็นจริง
- ทำ **inventory ปลายทางที่รับ relay ได้**: AD CS web enrollment (`/certsrv`) และ CES/CEP ที่ยังรับ NTLM, LDAP ที่ไม่บังคับ signing/channel binding, SMB ที่ไม่บังคับ signing, และ **เครื่องที่ตั้ง unconstrained delegation** (`userAccountControl` มี TRUSTED_FOR_DELEGATION ที่ไม่ใช่ DC)

### Sub: relay_hardening_baseline [T1187] {proactive}
- **ปิด Print Spooler บน DC** (และ server ที่ไม่ได้พิมพ์งาน) ด้วย GPO — ตัด PrinterBug ซึ่งเป็น coercion ที่ใช้ได้ด้วยสิทธิ์ authenticated user ธรรมดา
- **บังคับ SMB signing** ทุก server, **LDAP signing + LDAP channel binding** บน DC และ **เปิด EPA + ปิด NTLM บน AD CS web enrollment** (หรือปิด web enrollment ถ้าไม่ใช้) — แม้ coercion สำเร็จ authentication ที่ได้ก็ relay ไม่ผ่าน
- block **SMB (445) และ WebDAV ขาออกไปอินเทอร์เน็ต** ที่ perimeter — กัน coercion ผ่านไฟล์/อีเมลส่ง NTLM ออกนอกองค์กร

## Phase: detection_analysis
### Sub: coercion_rpc_detection [T1187]
- เฝ้า **Event 5145 (detailed file share)** บน DC/server ที่มีการเปิด named pipe `\pipe\efsrpc`, `\pipe\lsarpc` (EFSRPC), `\pipe\spoolss`, `\pipe\netdfs`, `\pipe\FssagentRpc` จากเครื่องที่ไม่ใช่ admin workstation — เป็นจุดเริ่มของ coercion
- ใช้ RPC/network telemetry (Zeek DCE-RPC, EDR) จับ call `EfsRpcOpenFileRaw` / `EfsRpcEncryptFileSrv`, `RpcRemoteFindFirstPrinterChangeNotificationEx`, `NetrDfsAddStdRoot`/`NetrDfsRemoveStdRoot`

### Sub: coerced_auth_correlation [T1187]
- จับ **DC machine account (`DC01$`) authenticate ด้วย NTLM ออกไปยังเครื่องที่ไม่ใช่ DC** (Event 4624 Logon Type 3, AuthenticationPackage = NTLM บนเครื่องปลายทาง หรือ outbound SMB/HTTP จาก DC) — DC ไม่ควร authenticate ไปหา workstation
- ต่อเนื่องกับ **AD CS Event 4886/4887** ที่ออก certificate ให้ DC machine account จาก request ที่มาจาก IP ไม่ใช่ DC (ลายเซ็น PetitPotam → ESC8) และ **Event 4769 ของ DC$ ไปยังเครื่อง unconstrained delegation**

### Sub: coerced_auth_scope [T1187] {reactive}
- ระบุ **เครื่องผู้โจมตี (listener/relay)** จาก IP ปลายทางที่ DC authenticate ไปหา และ **ปลายทางที่ถูก relay ต่อ** (AD CS, LDAP, SMB server) — ดูว่า relay สำเร็จหรือไม่: มี certificate ออก, มีการแก้ object ใน LDAP (Event 5136 เช่น `msDS-AllowedToActOnBehalfOfOtherIdentity` = RBCD, `msDS-KeyCredentialLink` = shadow credentials), หรือมี DCSync ตามมา (Event 4662 replication GUID)

## Phase: containment
### Sub: coercion_containment [T1187] {reactive}
- **isolate เครื่องที่เป็น listener/relay** ของผู้โจมตีหลังเก็บ memory/EDR telemetry และ block IP นั้นที่ firewall ภายใน
- ถ้า relay ไป AD CS สำเร็จ: **revoke certificate ที่ออกให้ DC/บัญชีเป้าหมาย** ทันที และหยุด web enrollment ชั่วคราว — certificate ใช้ขอ TGT (PKINIT) ได้จนกว่าจะหมดอายุแม้เปลี่ยนรหัสแล้ว
- ถ้ามีสัญญาณ DCSync/RBCD/shadow credentials ตามมา ให้ยกระดับเป็น **domain compromise** — ล้าง attribute ที่ถูกแก้ (RBCD/`msDS-KeyCredentialLink`) ทันที แล้วใช้แนวทาง T1003.006 / T1649 ต่อ (reset krbtgt สองรอบทำใน Eradication)

### Sub: coercion_emergency_controls [T1187] {reactive}
- ปิด Spooler บน DC ทันทีถ้ายังเปิด, ใส่ **RPC filter (`netsh rpc filter`) block interface EFSRPC** (`c681d488-d850-11d0-8c52-00c04fd90f7e`, `df1941c5-fe89-4e79-bf10-463657acf44d`) บน DC ระหว่างรอ patch/hardening ถาวร

## Phase: eradication
### Sub: relay_protection [T1187]
- บังคับ **SMB signing (Required)** ทั้งฝั่ง client/server, **LDAP signing = Require** และ **LdapEnforceChannelBinding = 2** บน DC — ทำให้ NTLM ที่ถูกบังคับมาถูก relay ไปบริการเหล่านี้ไม่ได้
- AD CS: **ปิด NTLM / เปิด EPA (Require) + บังคับ HTTPS** ที่ web enrollment, CES, NDES หรือถอด role web enrollment ที่ไม่ได้ใช้ — ปิด ESC8 ซึ่งเป็นเป้าหลักของ PetitPotam
- **ลด NTLM ทั้งโดเมน**: audit ด้วย "Network security: Restrict NTLM" แล้วค่อยๆ deny ที่ DC/Tier 0 และเพิ่มบัญชี privileged เข้า **Protected Users** (ไม่ใช้ NTLM)

### Sub: coercion_trigger_removal [T1187]
- **ถอด unconstrained delegation** จากเครื่องที่ไม่ใช่ DC (ใช้ constrained/RBCD แทน) และตั้งบัญชี privileged เป็น "Account is sensitive and cannot be delegated" — ตัดทางเก็บ TGT ของ DC ผ่าน coercion
- ปิด **WebClient service** บน server (coercion ผ่าน HTTP/WebDAV เลี่ยง SMB signing ได้) และลบไฟล์ล่อ `.scf/.url/.lnk/.library-ms` ที่ชี้ UNC path ใน share ที่เขียนได้ทุกคน
- ติดตั้ง patch ที่เกี่ยวข้องกับ coercion/relay ทุกตัว (เช่น KB5005413 PetitPotam guidance, Outlook CVE-2023-23397)

## Phase: recovery
### Sub: coercion_monitoring_baseline [T1187]
- ตั้ง alert ถาวรบน **DC machine account ทำ NTLM auth ออกไปยังเครื่องที่ไม่ใช่ DC**, **5145 บน coercion pipe จาก non-admin host**, และ **AD CS ออก cert ให้ machine account จาก IP ที่ไม่ตรงกับเครื่องนั้น**
- ทดสอบซ้ำเป็นรอบด้วยเครื่องมือตรวจ (เช่น Coercer ในโหมด scan, Certipy `find -vulnerable`) ว่ายังไม่มี coercion primitive/ESC8 ใหม่ — primitive ใหม่ถูกค้นพบเรื่อยๆ จึงต้องพึ่งชั้น relay protection มากกว่าการปิดทีละ RPC
