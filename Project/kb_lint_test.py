"""
kb_lint_test.py — ทดสอบว่า kb_lint.py จับไฟล์ที่ผิดแต่ละกฎได้ (และไม่จับไฟล์ที่ถูก)
รัน: python kb_lint_test.py  (exit = จำนวนกรณีที่ไม่ผ่าน) — รันทุกครั้งที่แก้กฎใน kb_lint.py
"""

import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
from kb_lint import lint_kb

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
    print(f"\n{len(CASES) + 1 - fails}/{len(CASES) + 1} ผ่าน")
    return fails


if __name__ == "__main__":
    sys.exit(main())
