"""
gen_mitre_kb.py — ดึง MITRE ATT&CK Mitigations อย่างเป็นทางการ (offline ผ่าน mitreattack-python)
เข้า KB ส่วนที่ 3 ตามขอบเขต proposal §3.2 (IR playbook เอง + defense doc รายเทคนิค + MITRE Mitigations)

ก่อนรันต้องดาวน์โหลด STIX data ก่อน (ครั้งเดียว ~50MB ไม่ต้อง commit เข้า git):
  curl -L -o mitre_data/enterprise-attack.json \
    https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json

รัน:  python gen_mitre_kb.py
แล้วรัน 01_ingest.py ใหม่เพื่อ ingest ไฟล์ที่ได้เข้า ChromaDB
ไฟล์ออกไปอยู่ในโฟลเดอร์ technique ตาม TECHNIQUE_DIR (playbooks/mitre/<tactic>/<technique>/)
— KB แยกโฟลเดอร์บนสุดตาม doc_type (playbook/ defense/ mitre/) แล้วใต้นั้นจัด tactic/technique แบบเดียวกัน
"""

import re
import sys
from pathlib import Path


STIX_FILE = Path(__file__).parent / "mitre_data" / "enterprise-attack.json"
KB_DIR = Path(__file__).parent / "playbooks" / "mitre"

# technique แม่ → โฟลเดอร์ใน KB (tactic หลักตาม ATT&CK) — technique ใหม่ต้องเพิ่มที่นี่ก่อนรัน
TECHNIQUE_DIR = {
    "T1003": "TA0006_credential_access/T1003_os_credential_dumping",
    "T1110": "TA0006_credential_access/T1110_brute_force",
    "T1040": "TA0006_credential_access/T1040_network_sniffing",  # อยู่ Discovery ด้วย
    "T1056": "TA0006_credential_access/T1056_input_capture",  # อยู่ Collection ด้วย
    "T1111": "TA0006_credential_access/T1111_multi_factor_authentication_interception",
    "T1187": "TA0006_credential_access/T1187_forced_authentication",
    "T1528": "TA0006_credential_access/T1528_steal_application_access_token",
    "T1552": "TA0006_credential_access/T1552_unsecured_credentials",
    "T1555": "TA0006_credential_access/T1555_credentials_from_password_stores",
    "T1556": "TA0006_credential_access/T1556_modify_authentication_process",
    "T1557": "TA0006_credential_access/T1557_adversary_in_the_middle",
    "T1558": "TA0006_credential_access/T1558_steal_or_forge_kerberos_tickets",
    "T1606": "TA0006_credential_access/T1606_forge_web_credentials",
    "T1621": "TA0006_credential_access/T1621_multi_factor_authentication_request_generation",
    "T1649": "TA0006_credential_access/T1649_steal_or_forge_authentication_certificates",
    "T1021": "TA0008_lateral_movement/T1021_remote_services",
    "T1550": "TA0008_lateral_movement/T1550_use_alternate_authentication_material",
    "T1078": "TA0001_initial_access/T1078_valid_accounts",  # อยู่ 4 tactic ใน ATT&CK — วางที่ Initial Access
}


def out_path(tid: str) -> Path:
    return KB_DIR / TECHNIQUE_DIR[tid.split(".")[0]] / f"{slug(tid)}_mitigations.md"

# technique ที่ KB ปัจจุบันครอบคลุม (credential attack บน AD) — เพิ่มได้เรื่อยๆ ตาม KB ที่โต
TECHNIQUES = ["T1110", "T1110.001", "T1110.003", "T1078", "T1003", "T1003.001", "T1003.006", "T1550.002",
              "T1021.001",
              # TA0006 Credential Access ที่เหลือตาม AD attack surface (ATT&CK v19)
              "T1003.002", "T1003.003", "T1003.004", "T1003.005", "T1110.002", "T1110.004",
              "T1040", "T1056.001", "T1111", "T1187", "T1528", "T1621",
              "T1552", "T1552.001", "T1552.002", "T1552.004", "T1552.006", "T1555", "T1555.004",
              "T1556", "T1556.001", "T1556.002", "T1556.005", "T1556.006", "T1556.007", "T1556.008", "T1556.009",
              "T1557", "T1557.001", "T1558", "T1558.001", "T1558.002", "T1558.003", "T1558.004", "T1558.005",
              "T1606.002", "T1649"]

# 5 phase NIST IR Lifecycle — ตรงกับ SECTIONS/PROACTIVE_SECTIONS ใน api.py
# (slug ต้องตรงเป๊ะกับค่า phase ใน api.py: detection_analysis ใช้ _ ไม่ใช่ช่องว่าง/&)
PHASES = ["preparation", "detection_analysis", "containment", "eradication", "recovery"]

# หมายเหตุออกแบบ: MITRE Mitigations ไม่ได้ผูกกับ phase โดยธรรมชาติ แต่ /retrieve กรอง phase แบบ exact match
# เดิมจึง "ซ้ำเนื้อหาเดิม" ลงทั้ง 5 phase — ผลคือ mitigation ตัวเดียวกัน (เช่น M1043, M1017) ติดมาทุก phase
# และ playbook เขียนเรื่องเดิมซ้ำทุก Part (ดู reports/flow-compare) ตอนนี้จึงวางแต่ละ mitigation เฉพาะ phase
# ที่เหมาะกับงานของมัน (≤ 2 phase) ตาม PHASE_MAP:
#   preparation        = นโยบาย/การเตรียมคนและสิทธิ์ที่ต้องมีก่อนเกิดเหตุ
#   detection_analysis = การ audit/เฝ้าพฤติกรรม
#   containment        = มาตรการจำกัดการเข้าถึงที่ทำได้ทันที
#   eradication        = hardening/ปิดช่องโหว่ถาวร
#   recovery           = การดูแลบัญชีและ audit ต่อเนื่องหลังกลับสู่ปกติ
# mitigation ที่ไม่อยู่ใน PHASE_MAP ยังลงครบ 5 phase (พฤติกรรมเดิม) และขึ้นคำเตือนให้มาเพิ่มใน map
PHASE_MAP = {
    "M1013": ["preparation"],                       # Application Developer Guidance
    "M1015": ["eradication"],                       # Active Directory Configuration
    "M1017": ["preparation"],                       # User Training
    "M1018": ["eradication", "recovery"],           # User Account Management
    "M1021": ["containment"],                       # Restrict Web-Based Content
    "M1022": ["eradication"],                       # Restrict File and Directory Permissions
    "M1024": ["eradication"],                       # Restrict Registry Permissions
    "M1025": ["eradication"],                       # Privileged Process Integrity
    "M1026": ["preparation", "eradication"],        # Privileged Account Management
    "M1027": ["preparation", "eradication"],        # Password Policies
    "M1028": ["eradication"],                       # Operating System Configuration
    "M1030": ["containment"],                       # Network Segmentation
    "M1031": ["detection_analysis", "containment"], # Network Intrusion Prevention
    "M1032": ["containment", "eradication"],        # Multi-factor Authentication
    "M1035": ["containment"],                       # Limit Access to Resource Over Network
    "M1036": ["containment"],                       # Account Use Policies
    "M1037": ["containment", "eradication"],        # Filter Network Traffic
    "M1040": ["detection_analysis", "containment"], # Behavior Prevention on Endpoint
    "M1041": ["eradication"],                       # Encrypt Sensitive Information
    "M1042": ["eradication"],                       # Disable or Remove Feature or Program
    "M1043": ["eradication"],                       # Credential Access Protection
    "M1047": ["detection_analysis", "recovery"],    # Audit
    "M1051": ["eradication"],                       # Update Software
    "M1052": ["eradication"],                       # User Account Control
}


def clean_citations(text: str) -> str:
    """ตัด "(Citation: ...)" ของ ATT&CK ออก — ไม่มีประโยชน์ต่อ LLM และกิน token"""
    return re.sub(r"\s*\(Citation:[^)]*\)", "", text or "").strip()


# ชื่อ registry ที่พิมพ์ผิดมาจาก STIX ของ MITRE เอง — แก้ตอนสร้างไฟล์ ไม่อย่างนั้นการ generate ใหม่จะทำให้ผิดซ้ำ
STIX_TYPOS = {
    "CurrentC ontrolSet": "CurrentControlSet",
    "Windows NT\\Current Version\\": "Windows NT\\CurrentVersion\\",
    "cachedlogonscountvalue": "CachedLogonsCount",
}


def fix_stix_typos(text: str) -> str:
    for wrong, right in STIX_TYPOS.items():
        text = text.replace(wrong, right)
    return text


def slug(text: str) -> str:
    return re.sub(r"[^a-zA-Z0-9_-]", "_", text.lower()).strip("_")


def render(tid: str, tech_name: str, mitigations: list[tuple[str, str, str]]) -> str:
    """เขียนไฟล์ KB ของ technique หนึ่ง — mitigations = [(M-id, ชื่อ, คำอธิบาย)] ตามลำดับของ ATT&CK"""
    lines = [
        "---",
        f'threat_name: "{tech_name}"',
        f'technique_ids: ["{tid}"]',
        "severity: Medium",
        f'source_doc: "MITRE_ATTACK_Mitigations_{tid}"',
        "doc_type: mitre",
        "---",
        "",
        f"> ที่มา: MITRE ATT&CK ({tid} — {tech_name}) ดึงผ่าน mitreattack-python (offline)",
        "> เนื้อหาด้านล่างคือคำอธิบายทางการจาก ATT&CK โดยตรง ไม่ได้เรียบเรียงใหม่ (ใช้ข้อความที่ ATT&CK",
        "> เขียนเจาะจงให้ technique นี้ ไม่ใช่คำอธิบายกลางของ mitigation)",
        "> เพื่อให้อ้างอิงย้อนกลับไปยังเอกสารต้นฉบับได้ตรง",
        "> แต่ละ mitigation อยู่เฉพาะ phase ตาม PHASE_MAP ใน gen_mitre_kb.py",
        "",
    ]
    for mid, name, _ in mitigations:
        if mid not in PHASE_MAP:
            print(f"⚠ {tid}: {mid} ({name}) ไม่อยู่ใน PHASE_MAP — ลงครบ 5 phase ไปก่อน")
    for phase in PHASES:
        in_phase = [m for m in mitigations if phase in PHASE_MAP.get(m[0], PHASES)]
        if not in_phase:
            continue
        lines.append(f"## Phase: {phase}")
        for mid, name, desc in in_phase:
            lines.append(f"### Sub: {slug(name)} [{tid}]")
            lines.append(f"**{mid} — {name}**")
            lines.append("")
            lines.append(desc.strip())
            lines.append("")
    return "\n".join(lines)


def relayout_existing():
    """จัดไฟล์ *_mitigations.md ใน KB ใหม่ตาม PHASE_MAP โดยไม่ต้องมี STIX data — อ่าน mitigation ทุกตัวจาก
    ไฟล์เดิม (เก็บครั้งแรกที่เจอของแต่ละ M-id เพราะไฟล์รุ่นเก่าคัดลอกเนื้อหาเดียวกันซ้ำทุก phase)"""
    head_re = re.compile(r"^\*\*(M\d{4}) — (.+)\*\*$")
    for path in sorted(KB_DIR.rglob("*_mitigations.md")):
        text = path.read_text(encoding="utf-8")
        tid = re.search(r'technique_ids: \["([^"]+)"\]', text).group(1)
        tech_name = re.search(r'threat_name: "([^"]*)"', text).group(1)
        mitigations, seen = [], set()
        for block in re.split(r"^### Sub: .*$", text, flags=re.M)[1:]:
            block = re.split(r"^## Phase: .*$", block, flags=re.M)[0].strip("\n")
            first, _, desc = block.partition("\n")
            m = head_re.match(first.strip())
            if not m or m.group(1) in seen:
                continue
            seen.add(m.group(1))
            mitigations.append((m.group(1), m.group(2), desc.strip()))
        path.write_text(render(tid, tech_name, mitigations), encoding="utf-8")
        print(f"✓ {path.name}: {len(mitigations)} mitigations")
    print("รัน `python 01_ingest.py` ใหม่เพื่อ ingest เข้า ChromaDB")


def main():
    if "--relayout" in sys.argv:
        relayout_existing()
        return
    if not STIX_FILE.exists():
        print(f"❌ ไม่พบ {STIX_FILE}")
        print("ดาวน์โหลดก่อน:")
        print("  curl -L -o mitre_data/enterprise-attack.json \\")
        print("    https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json")
        return

    from mitreattack.stix20 import MitreAttackData  # import ที่นี่ — --relayout ไม่ต้องติดตั้ง mitreattack-python

    print("กำลังโหลด MITRE ATT&CK STIX data (~50MB, ใช้เวลาสักครู่) ...")
    attack = MitreAttackData(str(STIX_FILE))

    written = 0
    for tid in TECHNIQUES:
        tech = attack.get_object_by_attack_id(tid, "attack-pattern")
        if tech is None:
            print(f"⚠ ไม่พบ technique {tid} ใน STIX data — ข้าม")
            continue

        mitigations = attack.get_mitigations_mitigating_technique(tech.id)
        if not mitigations:
            print(f"⚠ {tid} ({tech.name}) ไม่มี mitigation ใน ATT&CK — ข้าม")
            continue

        # ใช้คำอธิบายของ relationship (mitigation → technique) ที่ ATT&CK เขียนเจาะจงให้ technique นี้
        # ไม่ใช้ m["object"].description ซึ่งเป็นคำอธิบายกลางของ mitigation ที่ใช้ร่วมทุก technique
        # (เช่น M1040 กลางพูดถึง buffer overflow/WriteProcessMemory, M1017 กลางพูดถึงฟิชชิ่ง — LLM หยิบไปเขียน
        # เป็นขั้นตอนที่ไม่เกี่ยวกับ T1003 ดู reports/flow-compare/out-ragfix) — ถ้า relationship ไม่มีคำอธิบาย
        # ค่อยถอยไปใช้คำอธิบายกลาง
        rows = []
        for m in mitigations:
            specific = " ".join(fix_stix_typos(clean_citations(r.description)) for r in m["relationships"]
                                if getattr(r, "description", None)).strip()
            rows.append((attack.get_attack_id(m["object"].id) or "M????", m["object"].name,
                         specific or fix_stix_typos(m["object"].description)))
        out_file = out_path(tid)
        out_file.parent.mkdir(parents=True, exist_ok=True)
        out_file.write_text(render(tid, tech.name, rows), encoding="utf-8")
        written += 1
        print(f"✓ {tid} ({tech.name}): {len(mitigations)} mitigations -> {out_file.relative_to(KB_DIR)}")

    print(f"\nเสร็จแล้ว — เขียน {written} ไฟล์ลงโฟลเดอร์ technique ใน {KB_DIR}")
    print("รัน `python 01_ingest.py` ใหม่เพื่อ ingest เข้า ChromaDB")


if __name__ == "__main__":
    main()
