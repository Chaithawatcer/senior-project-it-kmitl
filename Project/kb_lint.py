"""
kb_lint.py — กฎโครงสร้าง KB (playbooks/) ที่ 01_ingest.py บังคับก่อน ingest
ผิดกฎข้อใดข้อหนึ่ง ingest จะหยุดโดยไม่แตะ ChromaDB เดิม (KB_LONGTERM_PLAN.md W1)

รันเดี่ยวได้: python kb_lint.py  (exit 1 ถ้ามีข้อผิดพลาด)

กฎทั้งหมดอยู่ใน lint_file() — เพิ่มกฎใหม่ที่นั่นแทนการจำไว้ในหัวคนเขียน
regex และ parse_frontmatter อยู่ที่นี่ที่เดียว 01_ingest.py import ไปใช้ — กฎกับ parser จึงอ่านไฟล์แบบเดียวกันเสมอ
"""

import json
import re
import sys
from collections import Counter
from pathlib import Path

PLAYBOOKS_DIR = Path(__file__).parent / "playbooks"

# regex สำหรับแท็กเทคนิคระดับ Sub: จับ [...] ที่ท้ายหัวข้อ + ดึง T-code รูปแบบ MITRE
SUB_TECH_TAG_RE = re.compile(r"\[([^\]]*)\]\s*$")
MITRE_TECH_RE = re.compile(r"T\d{4}(?:\.\d{3})?")
TECH_ID_RE = re.compile(r"^T\d{4}(?:\.\d{3})?$")

# stance ของ chunk — แยกเนื้อหาที่ "ต้องมีเหตุเกิดก่อน" (isolate, reset krbtgt หลังรั่ว, ล้างบัญชีที่ถูกยึด)
# ออกจากมาตรการที่ทำล่วงหน้าได้ เพื่อให้ pipeline เชิงรุกไม่ดึงขั้นตอนตอบสนองเหตุไปเขียนในแผนป้องกัน
#   reactive  = ใช้ได้เฉพาะเชิงรับ   proactive = เชิงป้องกันล้วน   both = ใช้ได้ทั้งสองฝั่ง
# ระบุราย Sub ด้วยป้ายท้ายหัวข้อ (หลังแท็กเทคนิค): "### Sub: domain_db_containment [T1003.003] {reactive}"
# ไม่มีป้าย → ค่า default ตาม doc_type ใน DEFAULT_STANCE
SUB_STANCE_RE = re.compile(r"\{(reactive|proactive|both)\}\s*$")
DEFAULT_STANCE = {"playbook": "reactive", "mitre": "proactive", "defense": "both"}

# ป้าย {early} = ข้อยกเว้นเฟสที่อนุมัติแล้ว: งานที่ปกติอยู่เฟสหลัง (เช่น reset รหัสใน Eradication) แต่กรณีนี้ต้องทำใน
# Containment พร้อมเหตุผลในเนื้อหา — ingest เก็บเป็น metadata early_action แล้ว prompt บอก LLM ตรงๆ
# เดิมเขียนเป็นประโยค "ทำเร็วกว่าเฟส Eradication เพราะ…" ปนใน Sub อื่น LLM ยึดกฎของ prompt แทน (T1558.003 v3 ไม่มีแถว reset ด่วน)
# วางท้ายสุดของหัวข้อ: "### Sub: urgent_reset [T1558.003] {reactive} {early}" (KB_LONGTERM_PLAN.md W4)
SUB_EARLY_RE = re.compile(r"\{early\}\s*$")
EARLY_PHASES = ("containment",)

# KB แยกโฟลเดอร์ตาม doc_type แล้วจัดตาม MITRE ATT&CK: playbooks/<doc_type>/<tactic>/<technique>/*.md เช่น
#   playbooks/defense/TA0006_credential_access/T1003_os_credential_dumping/T1003.006_dcsync_defense.md
# tactic ของ chunk อ่านจากชื่อโฟลเดอร์ (TA + 4 หลัก) — ใช้แสดง/กรองได้ ไม่ได้ใช้ตัดสิน retrieval
# technique ที่อยู่หลาย tactic (เช่น T1078) วางไว้ที่ tactic หลัก
TACTIC_DIR_RE = re.compile(r"^(TA\d{4})_(.+)$")
TECHNIQUE_DIR_RE = re.compile(r"^(T\d{4})_.+$")

# phase ต้องตรงกับ SECTIONS ใน api.py — /retrieve กรองด้วยค่านี้ตรงตัว สะกดผิดแล้ว chunk หายเงียบ
PHASES = ("preparation", "detection_analysis", "containment", "eradication", "recovery")
DOC_TYPES = ("playbook", "defense", "mitre")
REQUIRED_META = ("threat_name", "technique_ids", "severity", "source_doc")

# ชุด Sub ที่ playbook (doc_type playbook) ทุกไฟล์ต้องมี — จับด้วยชื่อ Sub (KB_LONGTERM_PLAN.md W3)
# เดิมแก้ playbook ตาม output ทดสอบทีละไฟล์ เช่น tool_removal มีแค่ใน 04 จน T1649 ไม่มีขั้นลบ Certipy/.pfx
# (phase, ชื่อบทบาท, regex ชื่อ Sub) — คู่มือและตัวอย่างอยู่ใน playbooks/README.md
PLAYBOOK_REQUIRED_SUBS = [
    ("preparation", "incident_readiness (ยืนยันความพร้อม: log, เครื่องมือ, ผู้มีสิทธิ์)", r"^incident_readiness$"),
    ("preparation", "team_and_communication (ทีมและช่องทางสื่อสาร)", r"^team_and_communication$"),
    ("detection_analysis", "*_analysis (ยืนยันเหตุและต้นเหตุ)", r"_analysis$"),
    ("detection_analysis", "*_scope (ต้นทางบัญชี, สิ่งที่ผู้โจมตีทำต่อ, ขอบเขตที่ส่งต่อ Containment)", r"_scope$"),
    ("containment", "short_term (หยุดผู้โจมตีตามขอบเขต)", r"^short_term$"),
    ("eradication", "*reset* (reset credential ตามขอบเขต)", r"reset"),
    ("eradication", "*_removal (ลบเครื่องมือ/ไฟล์/persistence)", r"_removal$"),
    ("eradication", "*hardening* (ปิดวิธีที่ใช้โจมตีถาวร)", r"hardening"),
    ("recovery", "service_restoration (คืนระบบ/บัญชี/เครื่องที่ isolate)", r"^service_restoration$"),
    ("recovery", "validation_monitoring (ยืนยันผลและเฝ้าระวัง)", r"^validation_monitoring$"),
    ("recovery", "closure (บันทึกและเงื่อนไขปิดเคส)", r"^closure$"),
]


def parse_frontmatter(text: str) -> tuple[dict, str]:
    """แยก YAML frontmatter และ body ออกจากไฟล์ markdown"""
    if not text.startswith("---"):
        return {}, text
    end = text.find("---", 3)
    if end == -1:
        return {}, text
    fm_text = text[3:end].strip()
    body = text[end + 3:].strip()
    meta = {}
    for line in fm_text.splitlines():
        if ":" in line:
            key, _, val = line.partition(":")
            val = val.strip().strip('"')
            # parse list values like ["T1486", "T1190"]
            if val.startswith("["):
                val = json.loads(val)
            meta[key.strip()] = val
    return meta, body


def phase_key(heading: str) -> str:
    """ชื่อ phase จากหัวข้อ "## Phase: ..." แบบเดียวกับที่ 01_ingest.py ใช้เป็น metadata"""
    return heading.strip().lower().replace(" ", "_")


def lint_file(path: Path, root: Path = PLAYBOOKS_DIR) -> list[str]:
    """คืนรายการข้อผิดพลาดของไฟล์เดียว (ว่าง = ผ่าน)"""
    errors = []
    parts = path.relative_to(root).parts

    # ตำแหน่งไฟล์: <doc_type>/<TAxxxx_tactic>/<Txxxx_technique>/<file>.md
    if len(parts) != 4:
        return [f"ต้องอยู่ที่ <doc_type>/<TAxxxx_tactic>/<Txxxx_technique>/<file>.md (ตอนนี้ลึก {len(parts) - 1} ชั้น)"]
    folder_doc_type, tactic_dir, technique_dir, _ = parts
    if not TACTIC_DIR_RE.match(tactic_dir):
        errors.append(f"โฟลเดอร์ tactic '{tactic_dir}' ต้องขึ้นต้นด้วย TAxxxx_")
    tech_dir = TECHNIQUE_DIR_RE.match(technique_dir)
    if not tech_dir:
        return errors + [f"โฟลเดอร์ technique '{technique_dir}' ต้องขึ้นต้นด้วย Txxxx_"]
    folder_tech = tech_dir.group(1)

    # frontmatter
    try:
        meta, body = parse_frontmatter(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        return errors + [f"frontmatter: technique_ids ไม่ใช่ JSON list ({e})"]
    if not meta:
        return errors + ["ไม่มี frontmatter (ingest จะข้ามทั้งไฟล์)"]
    errors += [f"frontmatter ขาด '{k}'" for k in REQUIRED_META if not meta.get(k)]

    doc_type = meta.get("doc_type", "playbook")
    if doc_type not in DOC_TYPES:
        errors.append(f"doc_type '{doc_type}' ไม่ใช่ {DOC_TYPES}")
    elif doc_type != folder_doc_type:
        errors.append(f"doc_type '{doc_type}' ไม่ตรงโฟลเดอร์บนสุด '{folder_doc_type}'")

    # 1 file = 1 technique: technique ทุกตัวต้องเป็น technique ของโฟลเดอร์หรือ sub-technique ของมัน
    file_techs = meta.get("technique_ids", [])
    if isinstance(file_techs, str):
        file_techs = [t.strip() for t in file_techs.split(",") if t.strip()]
    errors += [f"technique_ids: '{t}' ไม่ใช่รูปแบบ Txxxx หรือ Txxxx.xxx" for t in file_techs if not TECH_ID_RE.match(t)]
    errors += [
        f"technique_ids: '{t}' ไม่ใช่ {folder_tech} หรือ sub-technique ของมัน (1 file = 1 technique)"
        for t in file_techs if TECH_ID_RE.match(t) and t.split(".")[0] != folder_tech
    ]

    # หัวข้อ Phase / Sub
    phase = None
    seen_phases = []
    subs_in_phase = Counter()
    sub_names: dict[str, list[str]] = {}
    sub_line = None
    sub_has_content = False

    def close_sub():
        if sub_line is not None and not sub_has_content:
            errors.append(f"บรรทัด {sub_line}: Sub ไม่มีเนื้อหา (ingest จะทิ้ง)")

    for n, line in enumerate(body.splitlines(), start=1):
        s = line.strip()
        if s.startswith("## Phase:"):
            close_sub()
            sub_line = None
            phase = phase_key(s[len("## Phase:"):])
            if phase not in PHASES:
                errors.append(f"บรรทัด {n}: phase '{phase}' ไม่ใช่ {PHASES}")
            if phase in seen_phases:
                errors.append(f"บรรทัด {n}: phase '{phase}' ซ้ำ")
            seen_phases.append(phase)
            subs_in_phase = Counter()
            continue
        if phase is None:
            # ส่วนหัวก่อน Phase แรกไม่ถูก ingest — Sub ที่อยู่ตรงนี้จะหายเงียบ
            if s.startswith("### Sub:"):
                errors.append(f"บรรทัด {n}: Sub อยู่ก่อน '## Phase:' แรก (ingest จะทิ้ง)")
            continue

        if s.startswith("### Sub:"):
            close_sub()
            sub_line, sub_has_content = n, False
            raw = s[len("### Sub:"):].strip()
            early = SUB_EARLY_RE.search(raw)
            raw = SUB_EARLY_RE.sub("", raw).strip()
            stance = SUB_STANCE_RE.search(raw)
            raw = SUB_STANCE_RE.sub("", raw).strip()
            if re.search(r"\{[^}]*\}", raw):
                # ป้ายผิดค่าหรือผิดลำดับ ingest ไม่รู้จัก — จะกลายเป็นส่วนหนึ่งของชื่อ Sub และป้ายไม่มีผล
                errors.append(f"บรรทัด {n}: ป้ายท้ายหัวข้อต้องเป็น {{reactive}}, {{proactive}} หรือ {{both}} แล้วตามด้วย {{early}} ถ้ามี")
            if early and phase not in EARLY_PHASES:
                errors.append(f"บรรทัด {n}: ป้าย {{early}} ใช้ได้เฉพาะ phase {EARLY_PHASES}")
            if early and (doc_type == "mitre" or (stance and stance.group(1) == "proactive")):
                errors.append(f"บรรทัด {n}: ป้าย {{early}} เป็นข้อยกเว้นของการตอบสนองเหตุ ใช้กับ mitre หรือ {{proactive}} ไม่ได้")
            tag = SUB_TECH_TAG_RE.search(raw)
            if "[" in raw and not tag:
                errors.append(f"บรรทัด {n}: แท็กเทคนิค [...] ต้องอยู่ท้ายหัวข้อ (ก่อนป้าย stance)")
            if tag:
                inner = tag.group(1)
                if re.sub(r"T\d{4}(?:\.\d{3})?|[,\s]", "", inner):
                    errors.append(f"บรรทัด {n}: แท็ก [{inner}] มีข้อความที่ไม่ใช่ technique ID")
                for t in MITRE_TECH_RE.findall(inner):
                    if t.split(".")[0] != folder_tech:
                        errors.append(f"บรรทัด {n}: แท็ก '{t}' ไม่ใช่ {folder_tech} หรือ sub-technique ของมัน (1 file = 1 technique)")
                    elif t not in file_techs:
                        errors.append(f"บรรทัด {n}: แท็ก '{t}' ไม่อยู่ใน frontmatter technique_ids")
                raw = SUB_TECH_TAG_RE.sub("", raw).strip()
            name = raw.lower().replace(" ", "_")
            sub_names.setdefault(phase, []).append(name)
            subs_in_phase[name] += 1
            if subs_in_phase[name] == 2:
                errors.append(f"บรรทัด {n}: Sub '{name}' ซ้ำใน phase '{phase}' (chunk id ชนกัน)")
            continue

        if s.startswith("#"):
            # หัวข้ออื่นใต้ Phase ไม่ถูกตัดเป็น chunk — เนื้อหาจะไปต่อท้าย Sub ก่อนหน้าหรือหายถ้ายังไม่มี Sub
            errors.append(f"บรรทัด {n}: หัวข้อ '{s[:60]}' ใต้ Phase ต้องเป็น '### Sub:' เท่านั้น")
            continue
        if s.startswith(">"):
            # editor note ใต้ Phase ถูก ingest เข้า chunk และส่งไปถึง LLM
            errors.append(f"บรรทัด {n}: blockquote/editor note ใต้ Phase (ย้ายไปไว้ก่อน '## Phase:' แรก)")
            continue
        if sub_line is None and s:
            errors.append(f"บรรทัด {n}: เนื้อหาใต้ Phase ที่ไม่อยู่ใน Sub (ingest จะทิ้ง)")
        if s:
            sub_has_content = True
    close_sub()

    if doc_type in ("playbook", "defense"):
        missing = [p for p in PHASES if p not in seen_phases]
        if missing:
            errors.append(f"{doc_type} ต้องมีครบ 5 phase — ขาด {missing}")
    if doc_type == "playbook":
        for ph, role, pattern in PLAYBOOK_REQUIRED_SUBS:
            if ph in seen_phases and not any(re.search(pattern, n) for n in sub_names.get(ph, [])):
                errors.append(f"playbook ต้องมี Sub {role} ใน phase '{ph}'")
    return errors


def lint_kb(root: Path = PLAYBOOKS_DIR) -> dict[str, list[str]]:
    """lint ทุกไฟล์ใน KB คืน {path: [errors]} เฉพาะไฟล์ที่มีข้อผิดพลาด"""
    files = sorted(f for f in root.rglob("*.md") if f.name.lower() != "readme.md")
    result = {}
    source_docs: dict[str, list[str]] = {}
    for f in files:
        rel = f.relative_to(root).as_posix()
        errors = lint_file(f, root)
        if errors:
            result[rel] = errors
        try:
            meta, _ = parse_frontmatter(f.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        source_docs.setdefault(meta.get("source_doc", f.stem), []).append(rel)
    # source_doc ใช้แยกที่มาของ chunk ใน output — ซ้ำกันแล้วแยกไม่ออกว่ามาจากไฟล์ไหน
    for doc, rels in source_docs.items():
        for rel in rels if len(rels) > 1 else []:
            others = [r for r in rels if r != rel]
            result.setdefault(rel, []).append(f"source_doc '{doc}' ซ้ำกับ {others}")
    return result


def format_report(result: dict[str, list[str]]) -> str:
    return "\n".join(f"{rel}\n" + "\n".join(f"  - {e}" for e in errors) for rel, errors in result.items())


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    result = lint_kb()
    if result:
        print(format_report(result))
        print(f"\n❌ KB ผิดกฎ {sum(map(len, result.values()))} จุดใน {len(result)} ไฟล์")
        sys.exit(1)
    print("✅ KB ผ่านทุกกฎ")
