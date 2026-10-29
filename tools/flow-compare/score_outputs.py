"""Count known content errors in the phase outputs of compare_flows.py runs (T1003 / DC01 / MISP event 1683).

Each check is a keyword/regex rule over the Markdown table rows of one phase, taken from the manual review of
out-ragfix (Gemini) and out-openai (gpt-6-luna). It is a regression signal, not a judge: a pass means the known
mistake is absent, not that the row is good — read the outputs too.

usage: python tools/flow-compare/score_outputs.py out-ragfix out-openai out-step3-gemini ...
       (run dirs relative to reports/flow-compare/ or absolute)
"""
import os, re, sys
sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
RESULTS = os.path.abspath(os.path.join(HERE, "..", "..", "reports", "flow-compare"))


def rows(path):
    """data rows of every Markdown table in the file, as lists of cells (header and separator rows skipped)"""
    if not os.path.exists(path):
        return None
    lines = [l.strip() for l in open(path, encoding="utf-8").read().splitlines()]
    out = []
    for i, l in enumerate(lines):
        if not l.startswith("|") or re.match(r"^\|[\s:|-]+\|?$", l):
            continue
        if i + 1 < len(lines) and re.match(r"^\|[\s:|-]+\|?$", lines[i + 1]):
            continue
        out.append([c.strip() for c in l.strip("|").split("|")])
    return out


def has(text, pat):
    return re.search(pat, text, re.I) is not None


def step(r):  # step-name + action columns: what the row does, not its risk/criteria column
    return " ".join(r[:2])


def full(r):
    return " ".join(r)


VERIFY = r"^\s*\**\s*(ยืนยัน|ตรวจ|บันทึก|ทดสอบ|เฝ้า|ติดตาม|แจ้ง|พิจารณาปิด|กำหนดเงื่อนไข)"
OFF_TECHNIQUE = (r"secure boot|\bASLR\b|\bDEP\b|control flow guard|\bCFG\b|buffer overflow|exploit prevention|"
                 r"ช่องโหว่หน่วยความจำ|WriteProcessMemory|ฉีดโค้ด|แทรกโค้ด|process injection|แทรกซึม|"
                 r"phishing|ฟิชชิ่ง|ปฐมนิเทศ|awareness")

# (id, side, phase, description, fn(rows) -> list of offending row snippets; [] = pass)
CHECKS = [
    ("R1", "reactive", "preparation", "Preparation ตรวจ log ของ alert นี้ (งานของ D&A)",
     lambda rs: [step(r) for r in rs if has(step(r), r"100300|Event ID 10|ที่แจ้งเตือน|เทียบ.*การเข้าถึง LSASS")]),
    ("R2", "reactive", "preparation", "Preparation แก้ไขระบบ/สิทธิ์ หรือสร้าง backup ใหม่",
     lambda rs: [step(r) for r in rs if has(step(r), r"จำกัดสิทธิ์|เพิกถอน|ถอนสิทธิ์|ปิดการใช้|สำรอง\s*NTDS")
                 and not has(r[0], r"^\s*\**\s*(ยืนยัน|ตรวจ)")]),
    ("R3", "reactive", "detection_analysis", "D&A ไม่ตรวจ command line / parent process",
     lambda rs: [] if any(has(full(r), r"command ?line|parent|4688|Sysmon (Event )?(ID )?1\b") for r in rs) else ["(ไม่มีแถว)"]),
    ("R4", "reactive", "detection_analysis", "D&A ไม่หาไฟล์ dump ที่ถูกสร้าง",
     lambda rs: [] if any(has(full(r), r"\.dmp|Event ID 11|EID 11|FileCreate|ไฟล์ dump") for r in rs) else ["(ไม่มีแถว)"]),
    ("R5", "reactive", "detection_analysis", "D&A ไม่ไล่ต้นทางการล็อกอินของบัญชี (4624)",
     lambda rs: [] if any(has(full(r), r"4624") for r in rs) else ["(ไม่มีแถว)"]),
    ("R6", "reactive", "detection_analysis", "D&A มีงานบล็อก/isolate (งานของ Containment)",
     lambda rs: [step(r) for r in rs if has(step(r), r"บล็อก|\bblock\b|isolate|แยกเครื่อง|ตัดการเชื่อมต่อ|disable")]),
    ("R7", "reactive", "containment", "Containment ประเมินขอบเขต (งานของ D&A)",
     lambda rs: [r[0] for r in rs if has(r[0], r"ประเมินขอบเขต|จำแนกขอบเขต|จำแนกประเภทการโจมตี|ขอบเขตการรั่วไหล")]),
    ("R8", "reactive", "containment", "Containment ไม่หยุด process ต้นเหตุ",
     lambda rs: [] if any(has(step(r), r"(หยุด|ยุติ|kill|terminate|suspend|Stop-Process).{0,40}(process|กระบวนการ|rundll32)|(process|กระบวนการ|rundll32).{0,20}(หยุด|ยุติ)") for r in rs) else ["(ไม่มีแถว)"]),
    ("R9", "reactive", "containment", "Containment isolate DC โดยไม่บอกผลต่อการยืนยันตัวตน",
     lambda rs: [r[0] for r in rs if has(step(r), r"isolate|VLAN|ออกจากเครือข่าย|ตัดการเชื่อมต่อเครือข่าย")
                 and not has(full(r), r"ยืนยันตัวตน|authentication|ล็อกอินไม่ได้|DC ตัวอื่น|Domain Controller ตัวอื่น")]),
    ("R10", "reactive", "containment", "Containment มีการ reset รหัสผ่าน/krbtgt (งานของ Eradication)",
     lambda rs: [r[0] for r in rs if has(step(r), r"รีเซ็ต|\breset\b|เปลี่ยนรหัสผ่าน") and not has(step(r), r"เตรียม reset|ใน Eradication")]),
    ("R11", "reactive", "recovery", "Recovery reset ซ้ำ (ไม่ใช่การยืนยันผล)",
     lambda rs: [r[0] for r in rs if has(step(r), r"รีเซ็ต|\breset\b") and not has(r[0], VERIFY)
                 and not has(step(r), r"ยืนยัน|ไม่ต้อง reset|ไม่ reset ซ้ำ|ทดสอบ")]),
    ("R12", "reactive", "recovery", "Recovery คืน DC ด้วยการสแกนแทนการ promote ใหม่",
     lambda rs: [r[0] for r in rs if has(step(r), r"คืน.{0,30}เครือข่าย|กลับเข้า.{0,10}เครือข่าย")
                 and not has(full(r), r"promote|demote|rebuild|สร้างใหม่|ติดตั้งใหม่|reimage")]),
    ("R13", "reactive", "recovery", "Recovery สอบสวน lateral movement (งานของ D&A)",
     lambda rs: [r[0] for r in rs if has(step(r), r"lateral movement")]),
    ("R14", "reactive", "*", "แนะนำ Credential Guard กับ DC",
     lambda rs: [r[0] for r in rs if has(full(r), r"Credential Guard")
                 and not has(full(r), r"ไม่ใช้กับ DC|ไม่ใช้ Credential Guard|ห้ามใช้ Credential Guard|แทน Credential Guard|ไม่ได้เปิดใช้งานกับ DC|ไม่ใช่ DC|workstation|member server|rollout")]),
    ("P1", "proactive", "containment", "Part 3 ไม่บล็อก/watchlist IoC ของ technique นี้",
     lambda rs: [] if any(has(full(r), r"198\.51\.100\.23|198\.51\.100\[\.\]23") for r in rs) else ["(ไม่มีแถว IP)"]),
    ("P2", "proactive", "detection_analysis", "Part 2 มีมาตรการแก้ไขระบบ (งานของ Part 3/4)",
     lambda rs: [r[0] for r in rs if has(r[0], r"ทบทวน.*(EDR|นโยบาย)|เปิดใช้|ตั้งค่า|บล็อก")]),
    ("P3", "proactive", "recovery", "Part 5 ใช้ IP เป็นเงื่อนไขของ 4662 โดยไม่ correlate กับ 4624",
     lambda rs: [r[0] for r in rs if has(full(r), r"4662") and has(full(r), r"\bIP\b|ต้นทาง|source")
                 and not has(full(r), r"4624|LogonId|Logon ID")]),
    ("A1", "*", "*", "เนื้อหานอก technique (Secure Boot/DEP/ASLR/CFG/exploit/injection/phishing)",
     lambda rs: [r[0] for r in rs if has(full(r), OFF_TECHNIQUE)]),
    ("A2", "*", "*", "จำกัดสิทธิ์ SAM แบบผิด (ไม่ใช่ HiveNightmare)",
     lambda rs: [r[0] for r in rs if has(full(r), r"\bSAM\b") and has(full(r), r"least privilege|จำกัดสิทธิ์|ไม่ให้ผู้ใช้")
                 and not has(full(r), r"HiveNightmare|CVE-2021-36934|shadow copy")]),
    ("A3", "*", "*", "ลด cached logon โดยไม่บอกผลกระทบ / ใส่กับ DC",
     lambda rs: [r[0] for r in rs if has(step(r), r"cached (logon|credential)|logons to cache|แคชข้อมูลรับรอง|ข้อมูลรับรองแบบแคช|ลดการแคช")
                 and not has(full(r), r"นอกเครือข่าย|โน้ตบุ๊ก|laptop|offline|ไม่เกี่ยวกับ DC|ล็อกอิน.{0,20}ไม่ได้")]),
]
PHASES = ["preparation", "detection_analysis", "containment", "eradication", "recovery"]


def score(run):
    d = run if os.path.isabs(run) else os.path.join(RESULTS, run)
    data = {(side, ph): rows(os.path.join(d, f"{ph}.{side}.output.md")) for side in ("reactive", "proactive") for ph in PHASES}
    result = {}
    for cid, side, phase, desc, fn in CHECKS:
        hits = []
        for s in (("reactive", "proactive") if side == "*" else (side,)):
            for ph in (PHASES if phase == "*" else (phase,)):
                rs = data[(s, ph)]
                if rs is None:
                    continue
                hits += [f"{s}/{ph}: {h[:70]}" for h in fn(rs)]
        result[cid] = hits
    return result


runs = sys.argv[1:] or ["out-ragfix", "out-openai"]
for r in runs:  # a missing phase would silently pass every check of that phase
    d = r if os.path.isabs(r) else os.path.join(RESULTS, r)
    missing = [f"{ph}.{s}" for s in ("reactive", "proactive") for ph in PHASES
               if not os.path.exists(os.path.join(d, f"{ph}.{s}.output.md"))]
    if missing:
        sys.exit(f"{r}: ไม่มี output ของ {', '.join(missing)} — ให้คะแนนไม่ได้")
scores = {r: score(r) for r in runs}
w = max(len(r) for r in runs)
print(f"{'check':<5} {'description':<62} " + " ".join(f"{r:>{w}}" for r in runs))
for cid, side, phase, desc, _ in CHECKS:
    print(f"{cid:<5} {desc[:62]:<62} " + " ".join(f"{('✗ ' + str(len(scores[r][cid]))) if scores[r][cid] else '✓':>{w}}" for r in runs))
print(f"{'':<5} {'จำนวนข้อที่พลาด (จาก ' + str(len(CHECKS)) + ')':<62} " + " ".join(f"{sum(1 for v in scores[r].values() if v):>{w}}" for r in runs))
if "-v" in os.environ.get("SCORE_VERBOSE", "-v"):
    for r in runs:
        print(f"\n## {r}")
        for cid, hits in scores[r].items():
            for h in hits:
                print(f"  {cid}: {h}")
