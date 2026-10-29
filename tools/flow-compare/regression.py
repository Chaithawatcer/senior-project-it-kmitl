"""Regression set for the reactive playbook (KB_LONGTERM_PLAN.md W5): one alert per playbook, generated with the same
prompts/retrieval as n8n (compare_flows.py), then checked against rules every playbook must meet.

  run    — generate each case (compare_flows.py SIDES=reactive + assemble_playbooks.py) into reports/flow-compare/regression-out/<case>/
  score  — check the outputs: generic phase rules (G*) for every case + content each case must contain (C*)

usage:
  python tools/flow-compare/regression.py run [case ...] [--jobs 3]     (needs OPENAI_API_KEY — read from .env)
  python tools/flow-compare/regression.py score [case ...] [--out DIR]
Run the whole set after every KB / prompt / retrieval change, not only the technique being fixed.

A pass means the known requirement is met by some row, not that the playbook is good — read the outputs too.
"""
import json, os, re, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
RESULTS = os.path.join(ROOT, "reports", "flow-compare")  # outputs stay gitignored
PHASES = ["preparation", "detection_analysis", "containment", "eradication", "recovery"]
# proactive side is not generated (SIDES=reactive); compare_flows still needs an intel input to build its prompts —
# a fixed copy of one earlier run (INTEL_SOURCE=summary reads summary.json + its proactive prompt/playbook next to it)
INTEL_FILE = os.path.join(HERE, "regression-fixture", "summary.json")

# case -> technique sent as TECH, alert key in compare_flows.REACTIVE_ALERTS (CASE), playbook it should draw on,
# and regexes that some row of that phase must match (content the KB has for this scenario)
CASES = {
    "T1003.001": {"tech": "T1003.001", "playbook": "02_credential_dumping", "require": {
        "detection_analysis": [("process ต้นเหตุ", r"rundll32|comsvcs|procdump|command ?line|parent"),
                               ("ไฟล์ dump", r"\.dmp|Event (ID )?11|ไฟล์ dump")]}},
    "T1110.003": {"tech": "T1110.003", "playbook": "01_brute_force", "require": {
        "detection_analysis": [("failed logon 4625", r"4625")],
        "containment": [("บล็อกต้นทาง", r"บล็อก|block"), ("เพิกถอน session", r"revoke|เพิกถอน|session")],
        "eradication": [("MFA", r"MFA")]}},
    "T1110.001-rdp": {"tech": "T1110.001", "playbook": "03_rdp_bruteforce", "require": {
        "detection_analysis": [("RDP logon type 10", r"type 10|Logon ?Type 10|RDP")],
        "containment": [("ปิด/จำกัด RDP", r"3389|RDP")],
        "eradication": [("NLA/Gateway/MFA", r"NLA|RD Gateway|VPN|MFA")]}},
    "T1558.003": {"tech": "T1558.003", "playbook": "04_kerberoasting", "require": {
        "detection_analysis": [("4769 RC4", r"4769"), ("encryption type", r"0x17|RC4")],
        "eradication": [("เครื่องมือ roast", r"Rubeus|impacket|GetUserSPNs|kerberoast|เครื่องมือ"),
                        ("gMSA/AES", r"gMSA|AES")]}},
    "T1558.001": {"tech": "T1558.001", "playbook": "05_golden_silver_ticket", "require": {
        "detection_analysis": [("ไม่มี 4768", r"4768")],
        "eradication": [("krbtgt", r"krbtgt"), ("สองรอบ", r"(2|สอง)\s*(รอบ|ครั้ง)|double|twice")]}},
    "T1557.001": {"tech": "T1557.001", "playbook": "07_llmnr_nbtns_poisoning", "require": {
        "detection_analysis": [("หลักฐาน poisoning", r"Responder|NTLMSSP|pcap|5355|LLMNR|NBT-NS")],
        "containment": [("ตัดเครื่อง poisoner", r"port|VLAN|isolate|แยก|ตัด")],
        "eradication": [("ปิด LLMNR", r"LLMNR"), ("signing", r"signing")]}},
    "T1552.006": {"tech": "T1552.006", "playbook": "08_gpp_cpassword", "require": {
        "detection_analysis": [("Groups.xml/cpassword", r"Groups\.xml|cpassword|SYSVOL")],
        "eradication": [("ลบ GPP", r"Groups\.xml|cpassword|GPP"), ("LAPS/MS14-025", r"LAPS|MS14-025|KB2962486")]}},
    "T1649": {"tech": "T1649", "playbook": "09_adcs_certificate_abuse", "require": {
        "detection_analysis": [("เครื่องมือ/ไฟล์ cert", r"Certipy|Certify|certreq|\.pfx")],
        "containment": [("revoke cert", r"revoke|เพิกถอน")],
        "eradication": [("แก้ template", r"ENROLLEE_SUPPLIES_SUBJECT|template"),
                        ("ลบ Certipy/.pfx", r"Certipy|Certify|\.pfx"), ("strong mapping", r"KB5014754|strong (certificate )?mapping")]}},
    "T1187": {"tech": "T1187", "playbook": "10_forced_authentication_coercion", "require": {
        "detection_analysis": [("efsrpc/coercion", r"efsrpc|PetitPotam|5145")],
        "containment": [("revoke cert ของ DC", r"revoke|เพิกถอน")],
        "eradication": [("relay protection", r"EPA|signing|NTLM")]}},
    "T1550.002": {"tech": "T1550.002", "playbook": "11_pass_the_hash", "require": {
        "detection_analysis": [("ลายเซ็น PtH", r"seclogo|type 9|Logon ?Type 9|NTLM")],
        "containment": [("ระงับบัญชี/ตัด local admin", r"disable|ระงับ|S-1-5-114|deny|ปิดการใช้")],
        "eradication": [("LAPS", r"LAPS"), ("ลบเครื่องมือ/PSEXESVC", r"PSEXESVC|mimikatz|impacket|เครื่องมือ")]}},
    "T1078": {"tech": "T1078", "playbook": "12_compromised_account", "require": {
        "detection_analysis": [("ยืนยันกับเจ้าของ/ตำแหน่ง", r"เจ้าของ|ผู้ใช้|owner|impossible travel|ตำแหน่ง|ประเทศ")],
        "containment": [("เพิกถอน session", r"revoke|เพิกถอน|session")],
        "eradication": [("MFA", r"MFA")]}},
    "T1021.002": {"tech": "T1021.002", "playbook": "13_remote_service_lateral_movement", "require": {
        "detection_analysis": [("service/admin share", r"7045|PSEXESVC|ADMIN\$|5145")],
        "containment": [("contain เครื่อง", r"isolate|contain|แยก")],
        "eradication": [("ลบ service ที่ถูกติดตั้ง", r"service|xQzb"), ("จำกัด remote admin", r"jump host|firewall|LocalAccountTokenFilterPolicy|445|PAW")]}},
    "T1098.007": {"tech": "T1098.007", "playbook": "15_privileged_group_addition", "require": {
        "detection_analysis": [("event เพิ่มสมาชิกกลุ่ม", r"4728|4732|4756"), ("command ต้นเหตุ", r"net(\.exe)? group|Add-ADGroupMember|command ?line|4688|Sysmon")],
        "containment": [("ถอดออกจากกลุ่ม", r"ถอด|ออกจากกลุ่ม|ถอนสิทธิ์|Remove-ADGroupMember|remove"), ("disable บัญชี", r"disable|ระงับ|ปิดการใช้")],
        "eradication": [("ย้อนการเปลี่ยนแปลงอื่น", r"baseline|ACL|AdminSDHolder|4720|GPO"), ("จำกัดผู้แก้กลุ่ม/PAM", r"PAM|JIT|WriteMember|GenericAll|Account Operators|ผู้มีสิทธิ์")]}},
    "T1621": {"tech": "T1621", "playbook": "14_mfa_fatigue", "require": {
        "detection_analysis": [("push ที่ถูกปฏิเสธ", r"push|MFA")],
        "containment": [("เพิกถอน session", r"revoke|เพิกถอน|session")],
        "eradication": [("MFA ที่ทนการ fatigue", r"number matching|FIDO|phishing-resistant|ตัวเลข")]}},
}

# content every playbook needs (W3 standard)
REQUIRED_ALL = {
    "detection_analysis": [("ขอบเขต/timeline", r"ขอบเขต|scope|lateral|timeline|ลำดับเวลา")],
    "eradication": [("reset credential", r"reset|รีเซ็ต|เปลี่ยนรหัส|หมุน"),
                    ("ลบของที่ผู้โจมตีทิ้งไว้", r"ลบ|ถอน|remove|uninstall|reimage"),
                    ("hardening", r"hardening|บังคับ|ปิด|เปิดใช้|policy|นโยบาย|จำกัด")],
    "recovery": [("เฝ้าระวัง", r"เฝ้า|monitor|alert")],
}

RESET = r"รีเซ็ต|\breset\b|เปลี่ยนรหัส|หมุน(รหัส|\s*key|คีย์)|rotate"
# row mentions reset only to say it is not done here / is deferred ("โดยไม่ reset", "บัญชีอื่นทำใน Eradication")
NOT_RESET = r"ไม่\s*(reset|รีเซ็ต|เปลี่ยนรหัส)|ใน Eradication|ใน Phase 4|เตรียม"
STEP_NO = r"^[\W\d]*"  # leading "4. " / "**" before the verb of the step name


def reset_row(r):
    """the row orders a reset: in the step name, or in the action column without saying it is deferred/not done"""
    return (has(r[0], RESET) and not has(r[0], NOT_RESET)) or \
           (len(r) > 1 and has(r[1], RESET) and not has(r[1], NOT_RESET) and not has(r[0], NOT_RESET))


def rows(path):
    """data rows of every Markdown table in the file (header/separator rows skipped)"""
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


def step(r):  # step name + action columns: what the row does
    return " ".join(r[:2])


def full(r):
    return " ".join(r)


def score_case(name, d):
    data = {ph: rows(os.path.join(d, f"{ph}.reactive.output.md")) for ph in PHASES}
    summary = json.load(open(os.path.join(d, "summary.json"), encoding="utf-8"))
    tech = CASES[name]["tech"]
    early_chunks = [c for c in summary["phases"]["containment"]["reactive"]["chunks"] if c.get("early_action")]
    early = bool(early_chunks)
    # an {early} chunk written for this technique must turn into a row; one inherited from the parent technique is
    # conditional guidance (e.g. "accounts that cannot be disabled") and may rightly not apply to this alert
    early_specific = any(any(t == tech or t.startswith(tech + ".") for t in c.get("technique_ids", [])) for c in early_chunks)
    fails = []

    def check(cid, desc, bad):
        if bad:
            fails.append((cid, desc, bad))

    for ph in PHASES:
        check("G0", f"{ph}: ไม่มีตาราง", [] if data[ph] else ["(ไม่มีแถว)"])
    rs = lambda ph: data[ph] or []
    check("G1", "Preparation แก้ไขระบบ", [r[0] for r in rs("preparation")
          if has(step(r), r"ปิดการใช้|เปิดใช้|ตั้งค่า|\bdisable\b|" + RESET + r"|บล็อก|isolate|แยกเครื่อง|ถอด")
          and not has(r[0], STEP_NO + r"(ยืนยัน|ตรวจ|เตรียม|ระบุ|รวบรวม|มี)")])
    check("G2", "D&A มีงาน Containment (block/isolate/disable/reset)", [r[0] for r in rs("detection_analysis")
          if has(r[0], r"บล็อก|\bblock\b|isolate|แยกเครื่อง|\bdisable\b|ระงับบัญชี|" + RESET) and not has(r[0], NOT_RESET)])
    resets = [r[0] for r in rs("containment") if reset_row(r)]
    if early_specific:  # KB has an {early} chunk for this technique — the urgent reset must show up
        check("G3", "Containment ไม่มีแถว reset ด่วนจาก chunk {early}", [] if resets else ["(ไม่มีแถว)"])
    elif not early:
        check("G3", "Containment มี reset (ไม่มี chunk {early} รองรับ)", resets)
    check("G4", "Recovery สั่ง reset ซ้ำ", [r[0] for r in rs("recovery") if reset_row(r)
          and not has(step(r), r"ยืนยัน|ตรวจ|ทดสอบ|ไม่ต้อง|แล้ว|บันทึก") and not has(r[0], r"เฝ้า|monitor")])
    for ph, reqs in list(REQUIRED_ALL.items()) + list(CASES[name]["require"].items()):
        for desc, pat in reqs:
            check("C", f"{ph}: ไม่มี {desc}", [] if any(has(full(r), pat) for r in rs(ph)) else [f"/{pat}/"])
    return {"early_chunk": early, "fails": fails}


def load_env():
    env = dict(os.environ)
    path = os.path.join(ROOT, ".env")
    if os.path.exists(path):
        for line in open(path, encoding="utf-8"):
            m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$", line)
            if m and not line.lstrip().startswith("#"):
                env.setdefault(m.group(1), m.group(2).strip("'\""))
    return env


def run_case(name, out, env):
    d = os.path.join(out, name)
    os.makedirs(d, exist_ok=True)
    e = {**env, "LLM": env.get("LLM", "openai"), "OPENAI_MODEL": env.get("OPENAI_MODEL", "gpt-6-luna"),
         "SIDES": "reactive", "INTEL_SOURCE": "summary", "INTEL_FILE": INTEL_FILE,
         "TECH": CASES[name]["tech"], "CASE": name, "PYTHONIOENCODING": "utf-8"}
    with open(d + ".log", "w", encoding="utf-8") as log:
        for script in ("compare_flows.py", "assemble_playbooks.py"):
            p = subprocess.run([sys.executable, os.path.join(HERE, script), d], env=e, stdout=log, stderr=subprocess.STDOUT)
            if p.returncode:
                return name, f"{script} exit {p.returncode} (ดู {d}.log)"
    return name, "ok"


def main():
    args = sys.argv[1:]
    if not args or args[0] not in ("run", "score"):
        sys.exit(__doc__)
    cmd, args = args[0], args[1:]
    out = os.path.join(RESULTS, "regression-out")
    jobs = 3
    if "--out" in args:
        i = args.index("--out"); out = os.path.abspath(args[i + 1]); del args[i:i + 2]
    if "--jobs" in args:
        i = args.index("--jobs"); jobs = int(args[i + 1]); del args[i:i + 2]
    names = args or list(CASES)
    unknown = [n for n in names if n not in CASES]
    if unknown:
        sys.exit(f"ไม่รู้จัก case {unknown} — มี {list(CASES)}")
    if cmd == "run":
        env = load_env()
        if not env.get("OPENAI_API_KEY"):
            sys.exit("ต้องมี OPENAI_API_KEY (ใน env หรือ .env)")
        with ThreadPoolExecutor(jobs) as pool:
            for name, status in pool.map(lambda n: run_case(n, out, env), names):
                print(f"{name:15} {status}", flush=True)
    results = {}
    for n in names:
        d = os.path.join(out, n)
        if not os.path.exists(os.path.join(d, "summary.json")):
            print(f"{n:15} ยังไม่มีผล (รัน: regression.py run {n})")
            continue
        results[n] = score_case(n, d)
    print()
    for n, r in results.items():
        mark = "✓" if not r["fails"] else f"✗ {len(r['fails'])}"
        print(f"{n:15} {mark:5} {CASES[n]['playbook']}" + ("  (มี chunk {early})" if r["early_chunk"] else ""))
        for cid, desc, bad in r["fails"]:
            print(f"    {cid} {desc}: {'; '.join(b[:60] for b in bad[:3])}")
    os.makedirs(out, exist_ok=True)
    json.dump(results, open(os.path.join(out, "results.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
    passed = sum(1 for r in results.values() if not r["fails"])
    print(f"\nผ่าน {passed}/{len(results)} case")
    sys.exit(0 if passed == len(results) == len(names) else 1)


if __name__ == "__main__":
    main()
