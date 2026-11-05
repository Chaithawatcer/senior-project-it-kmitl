"""
kb_lint_test.py — ทดสอบว่า kb_lint.py จับไฟล์ที่ผิดแต่ละกฎได้ (และไม่จับไฟล์ที่ถูก)
รัน: python kb_lint_test.py  (exit = จำนวนกรณีที่ไม่ผ่าน) — รันทุกครั้งที่แก้กฎใน kb_lint.py
"""

import copy
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import kb_taxonomy
from kb_lint import lint_kb, lint_taxonomy

# ไฟล์ defense ที่ถูกทุกกฎ — แต่ละกรณีแก้ทีละจุดให้ผิดกฎเดียว ({src}/{dt} เติมตอนเขียนไฟล์, {{...}} = ป้ายจริง)
GOOD = """---
threat_name: X
technique_ids: ["T1550.002"]
severity: High
source_doc: {src}
doc_type: {dt}
---

intro

## Phase: preparation
### Sub: a [T1550.002]
- x
## Phase: detection_analysis
### Sub: b
- x
## Phase: containment
### Sub: c {{reactive}}
- x
## Phase: eradication
### Sub: d
- x
## Phase: recovery
### Sub: e
- x
"""
F = "defense/TA0008_x/T1550_x/f.md"

# ชื่อกรณี: (path ใน KB, เนื้อไฟล์, ข้อความที่ต้องอยู่ใน error — None = ต้องไม่มี error)
CASES = {
    "ok": (F, GOOD, None),
    "cross technique in frontmatter": (F, GOOD.replace('["T1550.002"]', '["T1550.002", "T1078"]'), "1 file = 1 technique"),
    "cross technique in sub tag": (F, GOOD.replace("### Sub: a [T1550.002]", "### Sub: a [T1078]"), "1 file = 1 technique"),
    "tag not in frontmatter": (F, GOOD.replace("### Sub: a [T1550.002]", "### Sub: a [T1550.003]"), "ไม่อยู่ใน frontmatter"),
    "bad phase": (F, GOOD.replace("## Phase: recovery", "## Phase: recover"), "phase 'recover'"),
    "missing phase": (F, GOOD.split("## Phase: recovery")[0], "ครบ 5 phase"),
    "bad stance": (F, GOOD.replace("{reactive}", "{reactve}"), "ป้ายท้ายหัวข้อ"),
    "blockquote under phase": (F, GOOD.replace("### Sub: b\n- x", "### Sub: b\n> note\n- x"), "blockquote"),
    "empty sub": (F, GOOD.replace("### Sub: b\n- x", "### Sub: b"), "ไม่มีเนื้อหา"),
    "dup sub": (F, GOOD.replace("### Sub: e\n- x", "### Sub: e\n- x\n### Sub: e\n- y"), "ซ้ำใน phase"),
    "other heading": (F, GOOD.replace("### Sub: b\n- x", "### Sub: b\n- x\n#### note"), "ต้องเป็น '### Sub:'"),
    "text outside sub": (F, GOOD.replace("## Phase: eradication\n", "## Phase: eradication\nloose\n"), "ไม่อยู่ใน Sub"),
    "doc_type vs folder": ("playbook/TA0008_x/T1550_x/f.md", GOOD, "ไม่ตรงโฟลเดอร์"),
    "wrong depth": ("defense/T1550_x/f.md", GOOD, "ลึก"),
    "no frontmatter": (F, "## Phase: preparation\n", "ไม่มี frontmatter"),
    "missing key": (F, GOOD.replace("severity: High\n", ""), "ขาด 'severity'"),
    "early ok in containment": (F, GOOD.replace("### Sub: c {{reactive}}", "### Sub: c {{reactive}} {{early}}"), None),
    "early outside containment": (F, GOOD.replace("### Sub: d", "### Sub: d {{early}}"), "ใช้ได้เฉพาะ phase"),
    "early with proactive": (F, GOOD.replace("### Sub: c {{reactive}}", "### Sub: c {{proactive}} {{early}}"), "ใช้กับ mitre หรือ"),
    "early before stance": (F, GOOD.replace("### Sub: c {{reactive}}", "### Sub: c {{early}} {{reactive}}"), "ป้ายท้ายหัวข้อ"),
    "playbook missing required subs": ("playbook/TA0008_x/T1550_x/f.md", GOOD, "playbook ต้องมี Sub"),
    # หมวดภัยคุกคาม AD (kb_taxonomy.json): technique ที่ไม่มีหมวดต้องถูกจับ: ใช้ T9999 ทั้งโฟลเดอร์ frontmatter และแท็ก Sub
    # ให้เหลือข้อผิดพลาดเดียว
    "technique without category": ("defense/TA0008_x/T9999_x/f.md", GOOD.replace("T1550.002", "T9999"), "ยังไม่มีใน kb_taxonomy.json"),
}

# taxonomy ขั้นต่ำที่ถูกทุกกฎ: แต่ละกรณีแก้ทีละจุดให้ผิดกฎเดียว (ไม่ใส่ d2_reference = ข้ามการเทียบกับเอกสาร D2)
TAX_OK = {
    "version": 1,
    "categories": {
        "AD-01": {"slug": "recon", "name": "Recon", "axis": "stage"},
        "AD-02": {"slug": "password", "name": "Password", "axis": "root_cause"},
    },
    "techniques": {
        "T1087": {"primary": "AD-01", "secondary": [], "d2": False},
        "T1110": {"primary": "AD-02", "secondary": ["AD-01"], "d2": False},
    },
}
DOC_ROWS = ["T1087", "T1069"]  # แถวตารางของเอกสาร D2 จำลอง (ใช้กับกรณี d2)


def tax_with(change) -> dict:
    tax = copy.deepcopy(TAX_OK)
    change(tax)
    return tax


def tax_d2(d2_ids: list[str]) -> dict:
    """TAX_OK + T1069 (ให้ตรงกับ DOC_ROWS) ที่อ้างเอกสาร D2 จำลอง และติด d2 เฉพาะ technique ใน d2_ids"""
    tax = copy.deepcopy(TAX_OK)
    tax["techniques"]["T1069"] = {"primary": "AD-01", "secondary": [], "d2": False}
    tax["d2_reference"] = "docs/ref.md"
    for tid, info in tax["techniques"].items():
        info["d2"] = tid in d2_ids
    return tax


# ชื่อกรณี: (taxonomy, แถวของเอกสาร D2 จำลอง (None = ไม่สร้างไฟล์), ข้อความที่ต้องอยู่ใน error (None = ต้องไม่มี error))
TAX_CASES = {
    "taxonomy ok": (TAX_OK, None, None),
    "taxonomy unknown primary": (tax_with(lambda t: t["techniques"]["T1087"].update(primary="AD-99")), None, "'AD-99' ไม่มีใน categories"),
    "taxonomy unknown secondary": (tax_with(lambda t: t["techniques"]["T1110"].update(secondary=["AD-77"])), None, "'AD-77' ไม่มีใน categories"),
    "taxonomy secondary equals primary": (tax_with(lambda t: t["techniques"]["T1110"].update(secondary=["AD-02"])), None, "ซ้ำกับหมวดหลัก"),
    "taxonomy bad technique id": (tax_with(lambda t: t["techniques"].update({"T10": {"primary": "AD-01", "secondary": [], "d2": False}})), None, "ไม่ใช่รูปแบบ"),
    "taxonomy bad axis": (tax_with(lambda t: t["categories"]["AD-01"].update(axis="vibes")), None, "axis 'vibes'"),
    "taxonomy duplicate slug": (tax_with(lambda t: t["categories"]["AD-02"].update(slug="recon")), None, "ซ้ำกันหลายหมวด"),
    "taxonomy d2 matches doc": (tax_d2(["T1087", "T1069"]), DOC_ROWS, None),
    "taxonomy d2 differs from doc": (tax_d2(["T1087", "T1110"]), DOC_ROWS, "ขาด ['T1069'] เกิน ['T1110']"),
    "taxonomy d2 reference missing": (tax_d2([]), None, "ไม่พบไฟล์"),
}

# กฎจับหมวดของ chunk (kb_taxonomy.py): ชื่อกรณี: (ผลจริง, ผลที่ต้องได้)
UNIT_CASES = {
    "resolve exact": (kb_taxonomy.resolve("T1110", TAX_OK), ("AD-02", ["AD-01"])),
    "resolve falls back to parent": (kb_taxonomy.resolve("T1110.009", TAX_OK), ("AD-02", ["AD-01"])),
    "resolve unknown": (kb_taxonomy.resolve("T9999", TAX_OK), None),
    "chunk first technique is primary": (kb_taxonomy.chunk_categories(["T1087", "T1110"], TAX_OK), ("AD-01", ["AD-02"])),
    "chunk secondary excludes primary": (kb_taxonomy.chunk_categories(["T1110", "T1087"], TAX_OK), ("AD-02", ["AD-01"])),
    "chunk skips unknown technique": (kb_taxonomy.chunk_categories(["T9999", "T1087"], TAX_OK), ("AD-01", [])),
    "chunk without technique": (kb_taxonomy.chunk_categories([], TAX_OK), None),
}


def errors_for(files: dict[str, str]) -> list[str]:
    root = Path(tempfile.mkdtemp())
    try:
        for rel, text in files.items():
            p = root / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
        return [e for es in lint_kb(root).values() for e in es]
    finally:
        shutil.rmtree(root)


def taxonomy_errors(tax: dict, doc_rows: list[str] | None) -> list[str]:
    root = Path(tempfile.mkdtemp())
    try:
        if doc_rows is not None:
            (root / "docs").mkdir()
            (root / "docs" / "ref.md").write_text("\n".join(f"| `{t}` | x |" for t in doc_rows), encoding="utf-8")
        return lint_taxonomy(tax, root)
    finally:
        shutil.rmtree(root)


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    fails = 0
    for name, (rel, text, expect) in CASES.items():
        # doc_type ตรงกับโฟลเดอร์ ยกเว้นกรณีที่ทดสอบว่าไม่ตรง
        dt = "defense" if name == "doc_type vs folder" else rel.split("/")[0]
        errs = errors_for({rel: text.format(src="S", dt=dt) if "{src}" in text else text})
        ok = not errs if expect is None else any(expect in e for e in errs)
        fails += not ok
        print("PASS" if ok else "FAIL", name, "" if ok else f"| {errs[:2]}")
    dup = GOOD.format(src="SAME", dt="defense")
    errs = errors_for({"defense/TA0008_x/T1550_x/a.md": dup, "defense/TA0008_x/T1550_x/b.md": dup})
    ok = any("source_doc" in e for e in errs)
    fails += not ok
    print("PASS" if ok else "FAIL", "duplicate source_doc")
    for name, (tax, doc_rows, expect) in TAX_CASES.items():
        errs = taxonomy_errors(tax, doc_rows)
        ok = not errs if expect is None else any(expect in e for e in errs)
        fails += not ok
        print("PASS" if ok else "FAIL", name, "" if ok else f"| {errs[:2]}")
    for name, (actual, expected) in UNIT_CASES.items():
        ok = actual == expected
        fails += not ok
        print("PASS" if ok else "FAIL", name, "" if ok else f"| ได้ {actual} ต้องได้ {expected}")
    total = len(CASES) + 1 + len(TAX_CASES) + len(UNIT_CASES)
    print(f"\n{total - fails}/{total} ผ่าน")
    return fails


if __name__ == "__main__":
    sys.exit(main())
