"""Count in which phases each kind of action shows up (step-name column only).

usage: python tools/flow-compare/phase_dup_check.py <out_dir> [<out_dir> ...]
A step whose name starts with a check/confirm verb counts as "verify" (allowed in later phases); anything else is "do".
Goal per action: "do" in exactly the owning phase from api.ACTION_PHASE_RULES.
"""
import os
import re
import sys

PHASES = ["preparation", "detection_analysis", "containment", "eradication", "recovery"]
SHORT = {"preparation": "P1", "detection_analysis": "P2", "containment": "P3", "eradication": "P4", "recovery": "P5"}
ACTIONS = {
    # action: (owner phase, regex on the step name)
    "แยกเครื่อง/isolate": ("containment", r"แยก.*(เครือข่าย|ออกจาก|DC01|เครื่อง)|isolate|VLAN|กักกัน"),
    "สร้าง DC ใหม่/reimage": ("recovery", r"promote|สร้าง\s*DC|DC\s*(ใหม่|ทดแทน)|ทดแทน\s*DC|reimage|นำ DC01 ออก"),
    "reset credential/krbtgt": ("eradication", r"reset|รีเซ็ต|เปลี่ยนรหัส|เปลี่ยน credential|rotate|krbtgt"),
    "RunAsPPL/LSA Protection": ("eradication", r"RunAsPPL|LSA Protection"),
    "ลบไฟล์/เครื่องมือ": ("eradication", r"ลบ|กำจัด|ล้าง"),
}
VERIFY = r"^\s*(\*\*)?(ยืนยัน|ตรวจ|เฝ้า|ติดตาม|บันทึก|ปิดเคส|อนุมัติ|แจ้ง|ตัดสิน|ทดสอบ)"


def step_names(md: str) -> list[str]:
    rows = [l.strip() for l in md.splitlines() if l.strip().startswith("|")]
    names = [(r.split("|")[1] if r.count("|") > 1 else "").strip() for r in rows]
    names = [n for n in names if n and not re.match(r"^:?-{3,}", n)]
    return names[1:]  # drop header row


def check(out_dir: str) -> dict:
    found = {a: {"do": [], "verify": []} for a in ACTIONS}
    for ph in PHASES:
        f = os.path.join(out_dir, f"{ph}.reactive.output.md")
        if not os.path.exists(f):
            continue
        for name in step_names(open(f, encoding="utf-8").read()):
            for action, (_, rx) in ACTIONS.items():
                if re.search(rx, name, re.I):
                    kind = "verify" if re.search(VERIFY, name) else "do"
                    found[action][kind].append(SHORT[ph])
    return found


for out_dir in sys.argv[1:]:
    print(f"== {os.path.basename(out_dir.rstrip('/'))}")
    for action, r in check(out_dir).items():
        owner = SHORT[ACTIONS[action][0]]
        do = sorted(set(r["do"]))
        ok = "✅" if do in ([owner], []) else "❌"
        print(f"  {ok} {action:24s} ทำที่ {','.join(do) or '-':12s} (ควร {owner})  ยืนยันที่ {','.join(sorted(set(r['verify']))) or '-'}")
