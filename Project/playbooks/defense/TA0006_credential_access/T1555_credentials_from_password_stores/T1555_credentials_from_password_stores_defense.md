---
threat_name: "Credentials from Password Stores (Technique Defense Guide)"
technique_ids: ["T1555", "T1555.004"]
severity: Medium
source_doc: "T1555_Technique_Defense_Guide_v1"
doc_type: defense
---

> เอกสารนี้คือ KB ส่วนที่ 2 ตามขอบเขต proposal หัวข้อ 3.2 — "เอกสารแนวทางป้องกันรายเทคนิค"
> ต่างจาก threat playbook (`playbooks/*.md`) ตรงที่ไม่ผูกกับ threat scenario ใดโดยเฉพาะ
> เป็นแนวทางระดับ technique ล้วนๆ ใช้ประกอบกับ threat playbook เมื่อ alert ไม่ตรง threat
> เล่มไหนเป๊ะ แต่ technique ตรง (grounding tier "technique_composed" ตาม ARCHITECTURE.md หัวข้อ 4)

> **หลักคิดหลักของเทคนิคนี้:** ผู้โจมตีดึง credential ที่ **ผู้ใช้หรือแอปสั่งให้ระบบจำไว้** — Windows
> Credential Manager (.004: รหัส RDP/SMB/web ที่บันทึกไว้), browser, password manager — ซึ่งบน Windows
> ป้องกันด้วย **DPAPI** ผูกกับรหัสผ่านของ user คนนั้น ดังนั้นใครก็ตามที่รันโค้ดใน context ของ user
> (หรือเป็น admin ที่ดึง masterkey ได้) ก็ถอดได้ จุดที่อันตรายระดับโดเมนคือ **DPAPI domain backup key
> บน DC** — ถ้าหลุด (`lsadump::backupkeys`) ผู้โจมตีถอด masterkey ของ **ทุก user ในโดเมน** ได้ตลอดไป
> และ key นี้หมุนไม่ได้ตามปกติ การป้องกันจึงตัดที่ (1) **ลดสิ่งที่ถูกจำไว้** โดยเฉพาะ credential ของ admin
> (2) **ปกป้อง session/เครื่องของ admin** ไม่ให้มีโค้ดผู้โจมตีรันใน context นั้น (3) **ปกป้อง DC** ที่ถือ backup key

> **หมายเหตุการจัดหัวข้อ:** `[T1555]` คือ control ครอบทุกชนิด password store ส่วน `[T1555.004]`
> เจาะจง Windows Credential Manager / Vault — โครงนี้ช่วยให้ retrieval ดึงได้ถูกชั้น (ARCHITECTURE.md หัวข้อ 4.3–4.4)

## Phase: preparation
### Sub: stored_credential_policy [T1555] {proactive}
- กำหนด **นโยบายห้ามบันทึกรหัสผ่านของบัญชี privileged** ในเบราว์เซอร์/Credential Manager/ไฟล์ RDP และให้ admin ใช้ **PAW** (privileged access workstation) แยกจากเครื่องใช้งานทั่วไป
- ใช้ password manager องค์กรที่มี master password + MFA แทนการเก็บในเบราว์เซอร์ (M1027)

### Sub: credential_manager_policy [T1555.004] {proactive}
- เปิด GPO **"Network access: Do not allow storage of passwords and credentials for network authentication"** (`DisableDomainCreds` = 1) บนเครื่อง admin/server และปิด "Allow saved credentials" ของ RDP client — ไม่ให้มี domain credential ค้างใน Vault

## Phase: detection_analysis
### Sub: password_store_access_detection [T1555]
- เฝ้า **process ที่ไม่ใช่เบราว์เซอร์อ่านไฟล์ credential ของเบราว์เซอร์** (`Login Data`, `logins.json`, `key4.db`, `Local State`) และเครื่องมือ LaZagne/SharpChromium/SharpDPAPI/mimikatz `dpapi::*`
- เฝ้า **Event 4692/4693 (DPAPI backup/recovery of master key)** และโดยเฉพาะ **Event 4662 บน DC ที่อ่าน object `BCKUPKEY_*` ใน `CN=System`** หรือ LSARPC `LsaRetrievePrivateData` ของ backup key จากเครื่องที่ไม่ใช่ DC — สัญญาณการขโมย DPAPI domain backup key

### Sub: credential_manager_access_detection [T1555.004]
- เฝ้าคำสั่ง **`vaultcmd /listcreds`, `cmdkey /list`**, PowerShell ที่เรียก `Windows.Security.Credentials.PasswordVault`, mimikatz `vault::cred`/`vault::list`, และการอ่านไฟล์ใต้ `%LOCALAPPDATA%\Microsoft\Credentials\`, `%APPDATA%\Microsoft\Credentials\`, `%APPDATA%\Microsoft\Protect\` จาก process ผิดปกติ
- Event 5379 (Credential Manager credentials were read) — ปริมาณสูงผิดปกติจาก process เดียวคือสัญญาณการ dump

### Sub: password_store_scope [T1555] {reactive}
- ระบุ **credential ที่ถูกเก็บอยู่ในเครื่อง/บัญชีที่ถูกดึง** (รายการ target ใน Credential Manager, เว็บที่บันทึกรหัสไว้) → ลิสต์บัญชีที่ต้องถือว่าหลุด และตรวจว่าถูกใช้ล็อกอินจากที่อื่นหลังเวลานั้นหรือไม่

## Phase: containment
### Sub: password_store_containment [T1555] {reactive}
- **เพิกถอน session/refresh token** ของบัญชีที่อยู่ใน store ที่ถูกดึง — รหัสที่บันทึกไว้ไม่ได้หมดค่าเมื่อ isolate เครื่อง
- isolate เครื่องที่ถูก dump และล้าง credential ที่ค้างใน Vault (`cmdkey /delete`) ของบัญชีที่ reset แล้ว

### Sub: password_store_urgent_reset [T1555] {reactive} {early}
- **reset รหัสทุกบัญชีที่อยู่ใน store ที่ถูกดึง** ทั้ง domain และบริการภายนอก/SaaS
- เหตุที่ทำใน Containment: รหัส plaintext ใช้ได้ทันที และบัญชีบริการภายนอกองค์กร disable เองไม่ได้

### Sub: dpapi_backup_key_containment [T1555] {reactive}
- ถ้าพบว่า **DPAPI domain backup key ถูกดึง**: ถือว่า **ทุก secret ที่ป้องกันด้วย DPAPI ของทุก user ในโดเมนถอดได้** (รหัสที่บันทึกไว้, private key ของ certificate ผู้ใช้, Wi-Fi/VPN credential) — ยกระดับเป็น domain compromise และวางแผนเปลี่ยนรหัส/ออก certificate ใหม่ในวงกว้างใน Eradication — Detection & Analysis ต้องสืบต่อว่าผู้โจมตีได้สิทธิ์ระดับ DC มาอย่างไร (มักมาพร้อม T1003.006/.003)

## Phase: eradication
### Sub: reduce_stored_credentials [T1555]
- **ลบรหัสผ่านที่บันทึกไว้** ของบัญชี privileged ออกจากเบราว์เซอร์/Vault ทุกเครื่อง, ปิด password saving ของเบราว์เซอร์ผ่าน GPO สำหรับกลุ่ม admin และย้ายไป password manager องค์กร
- **ไม่ให้ user ทั่วไปเป็น local admin** (M1026) — admin ดึง DPAPI masterkey ของทุก user ที่เคยล็อกอินเครื่องนั้นได้

### Sub: dpapi_backup_key_eradication [T1555] {reactive}
- **DPAPI domain backup key หมุนเองไม่ได้ด้วยวิธีที่ Microsoft รองรับ** — key เดิมยังถอด masterkey ที่ backup ไว้ได้ต่อไป การเปลี่ยนรหัสผ่านอย่างเดียวจึงไม่ปิดเรื่อง ต้องถือว่า secret ทุกตัวที่เคยป้องกันด้วย DPAPI ในโดเมนหลุดถาวร: หมุน secret ปลายทาง (รหัสที่บันทึกไว้, private key/certificate, VPN/Wi-Fi credential) และให้ฝ่ายบริหารตัดสินใจเรื่องการย้ายไปโดเมนใหม่ ซึ่งเป็นทางแก้ที่ Microsoft แนะนำ

### Sub: credential_manager_hardening [T1555.004]
- บังคับ `DisableDomainCreds` และใช้ **Remote Credential Guard / Restricted Admin mode** สำหรับ RDP ของ admin แทนการบันทึก credential, เปิด **Credential Guard** บนเครื่อง Windows ที่รองรับเพื่อลด secret ที่อยู่ใน LSASS ให้ขโมยไปถอด

## Phase: recovery
### Sub: password_store_monitoring [T1555]
- คง alert บน **การอ่าน DPAPI backup key จาก DC**, เครื่องมือ dump credential store และการอ่านไฟล์ Credentials/Protect/Login Data ข้าม user
- ตรวจเป็นรอบว่า **เครื่อง PAW/server ไม่มี domain credential ค้างใน Vault** และนโยบาย no-save ยังบังคับใช้อยู่
