---
threat_name: "Network Sniffing (Technique Defense Guide)"
technique_ids: ["T1040"]
severity: Medium
source_doc: "T1040_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตีที่อยู่บนเครื่องหรือ segment เดียวกับ traffic **ดักจับข้อมูล
> authentication ที่วิ่งผ่านเครือข่าย** — ในสภาพแวดล้อม AD ของที่มีค่าคือ **LDAP simple bind แบบ cleartext
> (389)**, NTLMv1/NTLMv2 challenge-response (แครกออฟไลน์ได้), Kerberos AS-REP/TGS ที่เข้ารหัส RC4,
> และโปรโตคอลเก่า (FTP/Telnet/HTTP basic/SNMP community) ต่างจาก T1557 ตรงที่ **ไม่ได้แทรกตัว/หลอก
> ให้ traffic มาหา** แค่ฟังสิ่งที่ผ่านอยู่แล้ว (ต้องมีสิทธิ์ admin บนเครื่อง หรืออยู่ที่ SPAN/hub/wireless)
> การป้องกันจึงเน้น **เข้ารหัส/ลงลายเซ็น authentication ทุกเส้นทาง** ให้สิ่งที่ดักได้ไม่มีค่า มากกว่าพยายาม
> จับการดัก ซึ่งเป็นพฤติกรรม passive ที่เห็นยาก

## Phase: preparation
### Sub: cleartext_auth_inventory [T1040] {proactive}
- ทำ **inventory โปรโตคอล authentication ที่ยัง cleartext/อ่อน** ในองค์กร: เปิด **Event 2889 บน DC** (ตั้ง `HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Diagnostics\16 LDAP Interface Events` = 2) เพื่อดู client ที่ยังทำ simple bind หรือ unsigned bind, audit NTLMv1 (Event 4624 ที่ `LmPackageName` = NTLM V1), อุปกรณ์/แอปที่ใช้ LDAP 389 แบบ bind ด้วยรหัสผ่าน
- กำหนด baseline ว่า host ใดได้รับอนุญาตให้ capture packet (เช่นเครื่องทีม network/NDR sensor) เพื่อจับเครื่องอื่นที่เริ่มดักภายหลัง

## Phase: detection_analysis
### Sub: sniffing_tool_detection [T1040]
- เฝ้า **process/การติดตั้ง packet capture** บน endpoint/server: Wireshark/tshark/dumpcap, tcpdump, WinPcap/Npcap driver ใหม่, `pktmon start`, `netsh trace start capture=yes`, และ Responder/Inveigh ในโหมด analyze (Event 4688/Sysmon 1, Event 7045 สำหรับ driver/service ใหม่)
- เฝ้า **NIC เข้า promiscuous mode** (Linux: kernel log `entered promiscuous mode`; network switch: MAC flooding/port mirror ที่ไม่ได้อนุมัติ)

### Sub: sniffing_scope [T1040] {reactive}
- ระบุ **segment/VLAN ที่เครื่องดักมองเห็นได้** และโปรโตคอล cleartext ที่วิ่งผ่านช่วงเวลานั้น → ลิสต์บัญชีที่ credential อาจหลุด (เช่นบัญชีใน Event 2889 ที่ bind ผ่าน segment นั้น, service account ที่ใช้ LDAP simple bind)
- ตรวจไฟล์ capture (`.pcap/.pcapng/.etl/.cap`) บนเครื่องและว่ามีการส่งออกนอกเครื่องหรือไม่

## Phase: containment
### Sub: sniffing_containment [T1040] {reactive}
- **isolate เครื่องที่ดัก** หลังเก็บหลักฐาน (memory, ไฟล์ capture) และถอด port mirror/SPAN ที่ไม่ได้อนุมัติบน switch

### Sub: cleartext_credential_urgent_reset [T1040] {reactive} {early}
- **reset รหัสบัญชีที่ authenticate แบบ cleartext/NTLMv1** ผ่าน segment ที่ถูกดักในช่วงเวลาที่เกี่ยวข้อง — โดยเฉพาะ service account ที่ทำ LDAP simple bind ซึ่งรหัสผ่านถูกส่งแบบอ่านได้ตรงๆ
- เหตุที่ทำใน Containment: รหัสที่ดักได้อ่านได้ตรงๆ ผู้โจมตีใช้ล็อกอินได้ทันทีโดยไม่ต้องแครก

## Phase: eradication
### Sub: encrypt_auth_channels [T1040]
- บังคับ **LDAP signing + channel binding และย้ายแอปที่ bind ด้วยรหัสผ่านไป LDAPS (636)**, ปิด NTLMv1 (`LmCompatibilityLevel` = 5) และลด NTLM โดยรวม, บังคับ **AES สำหรับ Kerberos** (ปิด RC4) — สิ่งที่ดักได้จะเหลือแค่ข้อมูลเข้ารหัสที่แครกไม่คุ้ม (M1041)
- เปิด **SMB encryption** สำหรับ share สำคัญ, ปิดโปรโตคอล cleartext (Telnet/FTP/HTTP basic/SNMPv1-2c) และใช้ SSH/SFTP/SNMPv3 แทน
- ใช้ **MFA** กับช่องทางที่ยังหลีกเลี่ยงการส่งรหัสไม่ได้ (M1032) ให้รหัสที่ดักได้ใช้คนเดียวไม่พอ

### Sub: network_layer_hardening [T1040]
- แบ่ง **network segmentation** แยก Tier 0 (DC/AD CS/AD FS) และ management network ออกจาก user VLAN (M1030), เปิด port security/DHCP snooping/Dynamic ARP Inspection บน switch, จำกัดว่าใครตั้ง port mirror ได้
- จำกัดสิทธิ์ติดตั้ง capture driver ด้วย application control และไม่ให้ user ทั่วไปเป็น local admin

## Phase: recovery
### Sub: cleartext_auth_monitoring [T1040]
- คง **Event 2889/2887 บน DC** และรายงาน NTLMv1/simple bind ประจำเพื่อยืนยันว่าไม่มีแอปใหม่ถอยกลับไปใช้ cleartext และตั้ง alert เมื่อมี capture tool/driver ใหม่บนเครื่องที่ไม่อยู่ใน baseline
