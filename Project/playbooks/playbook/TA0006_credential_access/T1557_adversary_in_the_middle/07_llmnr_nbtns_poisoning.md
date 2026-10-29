---
threat_name: LLMNR/NBT-NS Poisoning & SMB Relay
technique_ids: ["T1557.001"]
severity: High
source_doc: LLMNR_Poisoning_Relay_IR_Playbook_v1
---

## เอกสารอ้างอิง — Scenario & Post-Incident Review (ไม่ถูก ingest เป็น RAG chunk)

> ระบบเปลี่ยนเป็น 5 phase (NIST SP 800-61) แล้ว — Preparation และ Detection & Analysis ย้ายไปอยู่ใต้หัวข้อ Phase ด้านล่าง
> ส่วนนี้เหลือเฉพาะบริบทที่ไม่ใช่ขั้นตอนตอบสนอง จึงไม่ถูก `01_ingest.py` ดึงเข้า ChromaDB

**Scenario (ระดับพฤติกรรม):** เมื่อ client resolve ชื่อที่ DNS ไม่มีคำตอบ Windows จะ fallback ไป **LLMNR/NBT-NS/mDNS** แบบ broadcast ผู้โจมตีบน segment เดียวกันตอบปลอมว่า "เครื่องนั้นคือฉัน" ทำให้ client ส่ง **NetNTLM authentication** มาให้ แล้วนำไป **แครกออฟไลน์** หรือ **relay** ไปยังบริการที่ไม่บังคับ signing (SMB/LDAP/AD CS) การป้องกันตัดที่ (1) ปิด fallback protocol (2) บังคับ signing/EPA ให้ relay ไม่ผ่าน

**Lessons learned:** ทำไม LLMNR/NBT-NS ยังเปิด, SMB/LDAP signing บังคับครบหรือยัง, มี unconstrained delegation/AD CS web enrollment ที่รับ relay ได้หรือไม่

**Improvements:** ปิด LLMNR/NBT-NS/mDNS ทั้งองค์กร, บังคับ SMB signing + LDAP signing + channel binding, เปิด EPA/ปิด NTLM ที่ AD CS, ลด NTLM โดยรวม

## Phase: preparation
### Sub: incident_readiness [T1557.001]
- **ยืนยันความพร้อมก่อนลงมือ (ไม่แก้ไขระบบในขั้นนี้)**: มี network sensor/packet capture บน segment ที่สงสัย (เช่น Zeek ที่เห็น LLMNR UDP 5355 / NBT-NS UDP 137), เข้าถึง switch เพื่อไล่ MAC/port ได้ และ DC บันทึก Event 2889 (unsigned LDAP bind)
- รู้ baseline ว่า **host ใดควรตอบ name resolution** (DNS server จริง) และรายชื่อปลายทางที่รับ relay ได้ (SMB ที่ไม่บังคับ signing, LDAP, AD CS web enrollment)
- ยืนยันผู้มีสิทธิ์: Network Engineer ที่ตัด port/VLAN ได้ทันที และ AD Admin

### Sub: team_and_communication [T1557.001]
- ทีม: Incident Commander, Network Engineer (หา port/switch ของเครื่องผู้โจมตี), AD Admin (reset บัญชีที่หลุด, บังคับ signing), SOC Analyst

## Phase: detection_analysis
### Sub: poisoner_analysis [T1557.001]
- หา **เครื่องที่ตอบ name resolution ผิดปกติ** จาก network capture: host เดียวตอบ LLMNR/NBT-NS หลาย query ทั้งที่ไม่ใช่ DNS server แล้วไล่ MAC/IP/switch port ของเครื่องนั้น
- ระบุ **บัญชีที่ authentication ถูกดักไป** จาก pcap/NDR (NTLMSSP AUTHENTICATE ที่ส่งไปเครื่อง poisoner), log ของเครื่องมือบนเครื่องผู้โจมตีที่ยึดมา (เช่น Responder log) และ client ที่ส่ง LLMNR/NBT-NS query ช่วงนั้น — auth ที่ถูกดักวิ่งไปเครื่องผู้โจมตี จึง**ไม่มี Event 4624 ฝั่งเรา**

### Sub: relay_outcome_and_scope [T1557.001]
- ตรวจว่า **relay สำเร็จหรือไม่**: Event 4624 Logon Type 3 แบบ NTLM บนปลายทางที่ถูก relay (SMB server, LDAP, AD CS) จาก IP ของเครื่อง poisoner, machine account ที่ authenticate ไปเครื่องที่ไม่ใช่ปลายทางปกติ, Event 2889 บน DC
- ตรวจ **สิ่งที่ผู้โจมตีได้จาก relay**: Event 5136 ที่แก้ `msDS-AllowedToActOnBehalfOfOtherIdentity` (RBCD) / `msDS-KeyCredentialLink` (shadow credentials), certificate ที่ออกจาก AD CS (4886/4887)
- สรุป **ขอบเขต** (segment, บัญชีที่หลุด, ปลายทางที่ถูก relay, object ที่ถูกแก้) ส่งต่อ Containment

## Phase: containment
### Sub: short_term [T1557.001]
1. **ตัด port/VLAN ของเครื่องผู้โจมตี** ที่ switch เพื่อหยุดการ poison ทันที หลังเก็บหลักฐาน (memory/EDR telemetry ของเครื่องนั้น, pcap ของ segment)
2. **disable/ระงับบัญชี privileged/service ที่ authentication หลุด และ revoke session ที่เปิดอยู่** ระหว่างรอ reset ใน Eradication — NetNTLM ที่ดักไปอาจแครกได้ภายในชั่วโมงถ้ารหัสอ่อน
3. ถ้า relay สำเร็จ: **ถอนสิทธิ์ที่ผู้โจมตีได้มา** — ล้างค่า RBCD (`msDS-AllowedToActOnBehalfOfOtherIdentity`) และ shadow credentials (`msDS-KeyCredentialLink`) ที่ถูกเขียนใหม่ และถ้า relay ไป AD CS ให้ **revoke certificate** ที่ออกให้ (ดู T1649)

## Phase: eradication
### Sub: credential_reset [T1557.001]
- **reset รหัสบัญชีที่ authentication ถูกดัก/relay** ทั้งหมด เริ่มจาก privileged/service account และหมุนรหัส **machine account** ที่ถูกดัก (`Reset-ComputerMachinePassword` บนเครื่องนั้น)

### Sub: tool_removal [T1557.001]
- ถ้าเครื่องที่รัน poisoner เป็น **เครื่องภายในที่ถูกยึด**: ลบเครื่องมือและผลลัพธ์หลังเก็บเป็นหลักฐาน (Responder, Inveigh, `ntlmrelayx.py`, ไฟล์ hash/log ที่ดักได้ เช่น `Responder/logs/`) และตรวจ persistence (scheduled task, service, Run key) — ยืนยันความสะอาดไม่ได้ให้ reimage ใน Recovery
- ถ้าเป็น **อุปกรณ์แปลกปลอม** ที่นำมาเสียบเครือข่าย: ถอดออกถาวรและเก็บเป็นหลักฐาน แล้วไล่ว่าเข้ามาเสียบที่ไหน/เมื่อไร

### Sub: fallback_protocol_hardening [T1557.001]
- **ปิด LLMNR** ผ่าน GPO (`Turn off multicast name resolution = Enabled`), **ปิด NBT-NS** (DHCP option / registry `NetbiosOptions=2`) และปิด mDNS ที่ไม่จำเป็น — ตัดช่องที่ผู้โจมตีใช้ตอบปลอม
- ตรวจว่า DNS resolve ชื่อภายในได้ครบเพื่อลด fallback (แก้ต้นเหตุที่ client ต้อง broadcast)

### Sub: relay_hardening [T1557.001]
- บังคับ **SMB signing (Required)** ทั้ง client/server, **LDAP signing = Require** และ **LdapEnforceChannelBinding = 2** บน DC, เปิด **EPA + ปิด NTLM ที่ AD CS web enrollment** — ทำให้ authentication ที่ดักได้ relay ไม่ผ่าน
- เพิ่มบัญชี privileged เข้า **Protected Users** (ไม่ใช้ NTLM) และเริ่มลด NTLM ทั้งโดเมน

## Phase: recovery
### Sub: service_restoration [T1557.001]
- คืน port/เครื่องที่ isolate หลัง reimage และยืนยันว่า signing/EPA บังคับใช้ครบ
- ยืนยันว่าบัญชีที่ reset ใช้งานได้ปกติและ object ที่ถูกแก้ถูกย้อนครบ

### Sub: validation_monitoring [T1557.001]
- เฝ้า **LLMNR/NBNS response ผิดปกติ** และ **NetNTLM auth ข้ามเครื่อง** ต่ออย่างน้อย 30 วัน และตรวจว่าไม่มี host ถอยกลับไปเปิด fallback protocol
- ตั้ง alert ถาวรบน Event 2889 (unsigned LDAP bind) และการแก้ `msDS-AllowedToActOnBehalfOfOtherIdentity`/`msDS-KeyCredentialLink`

### Sub: closure [T1557.001]
- บันทึกบัญชีที่ reset, object ที่ย้อน, cert ที่ revoke และส่งต่อการ rollout signing/ปิด NTLM ที่ยังไม่ครบเป็น follow-up
