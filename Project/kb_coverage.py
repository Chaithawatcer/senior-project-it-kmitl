"""
kb_coverage.py — รายงานว่าแต่ละ technique มี chunk ให้ /retrieve ดึงได้กี่ชิ้นในแต่ละ phase ของแต่ละ pipeline
01_ingest.py เรียกหลัง ingest ทุกครั้ง (KB_LONGTERM_PLAN.md W2) · รันเดี่ยวกับ ChromaDB ปัจจุบัน: python kb_coverage.py [--all]
รายงานตามหมวดภัยคุกคาม AD (kb_taxonomy.json) · รันเดี่ยว: python kb_coverage.py --by-category

นับด้วยตัวกรองเดียวกับ workflow จริง:
  reactive  = stance reactive/both ทุก doc_type (n8n-workflow.json → Retrieve Chunks)
  proactive = stance proactive/both เฉพาะ defense/mitre (n8n-workflow-proactive.json → Retrieve Chunks)
และจับคู่ technique ด้วย technique_match() ตัวเดียวกับ /retrieve
  specific = chunk exact/child (เนื้อหาเจาะจง technique นี้)   parent = มีแค่เนื้อหาภาพรวมของ technique แม่
ช่องที่ specific = 0 คือช่องที่ playbook จะได้แค่ภาพรวมหรือไม่มีเนื้อหาเลย (ธง ⚠️ partial/missing)
"""

import sys
from collections import Counter, defaultdict

import kb_taxonomy
from kb_lint import PHASES
from technique_family import technique_match

PIPELINES = {
    "reactive": lambda m: m.get("stance") in ("reactive", "both"),
    "proactive": lambda m: m.get("stance") in ("proactive", "both") and m.get("doc_type") in ("defense", "mitre"),
}


def chunk_techs(meta: dict) -> list[str]:
    return [t.strip() for t in meta.get("technique_ids", "").split(",") if t.strip()]


def coverage(metas: list[dict]) -> dict:
    """{pipeline: {technique: {phase: (specific, parent)}}} สำหรับทุก technique ที่ KB ประกาศไว้ (นับ chunk ตรรกะ ไม่นับชิ้นที่ถูกผ่า)"""
    metas = [m for m in metas if m.get("part", 1) == 1]
    techs = sorted({t for m in metas for t in chunk_techs(m)})
    result = {}
    for pipeline, allowed in PIPELINES.items():
        pool = [m for m in metas if allowed(m)]
        table = {}
        for tech in techs:
            row = {}
            for phase in PHASES:
                kinds = [technique_match(tech, chunk_techs(m)) for m in pool if m["phase"] == phase]
                row[phase] = (sum(k in ("exact", "child") for k in kinds), sum(k == "parent" for k in kinds))
            table[tech] = row
        result[pipeline] = table
    return result


def gaps(cov: dict) -> dict:
    """{pipeline: {technique: [phase ที่ specific = 0]}} — ข้าม technique ที่ pipeline นั้นไม่มีเนื้อหาเลยทั้ง 5 phase"""
    out = defaultdict(dict)
    for pipeline, table in cov.items():
        for tech, row in table.items():
            if not any(s or p for s, p in row.values()):
                continue
            empty = [ph for ph, (s, _) in row.items() if s == 0]
            if empty:
                out[pipeline][tech] = empty
    return out


def format_report(cov: dict, show_all: bool = False) -> str:
    short = {"preparation": "prep", "detection_analysis": "d&a", "containment": "cont",
             "eradication": "erad", "recovery": "reco"}
    lines = []
    found_gaps = gaps(cov)
    for pipeline, table in cov.items():
        lines.append(f"[{pipeline}] chunk ต่อ phase (เจาะจง+ภาพรวม)")
        lines.append(f"  {'technique':11}" + "".join(f"{short[p]:>9}" for p in PHASES))
        for tech, row in table.items():
            if not show_all and tech not in found_gaps[pipeline]:
                continue
            cells = "".join(f"{(f'{s}+{p}' if p else str(s)) + ('!' if s == 0 else ''):>9}" for s, p in row.values())
            lines.append(f"  {tech:11}{cells}")
        none = [t for t, row in table.items() if not any(s or p for s, p in row.values())]
        lines.append(f"  technique ที่มีช่องว่าง: {len(found_gaps[pipeline])} · ไม่มีเนื้อหาเลยใน pipeline นี้: {len(none)}")
        lines.append("")
    lines.append("! = ไม่มี chunk เจาะจง technique นี้ในเฟสนั้น (python kb_coverage.py --all ดูทุกแถว)")
    return "\n".join(lines)


def category_coverage(metas: list[dict], tax: dict | None = None) -> dict:
    """
    {หมวด: {"d2": {"specific": [...], "parent": [...], "none": [...]}, "chunks": Counter(doc_type)}} ครบทุกหมวดใน kb_taxonomy.json
      chunks = chunk ตรรกะ (ไม่นับชิ้นที่ถูกผ่า) นับเข้าหมวดหลักของ chunk (kb_taxonomy.chunk_categories) ทุก doc_type และ stance
      d2     = technique ในขอบเขต D2 (d2: true) จัดตามหมวดหลักของ technique: เจาะจง/ภาพรวมอย่างเดียว/ไม่มีเลย
               นับด้วย technique_match() ตัวเดียวกับ /retrieve บนทุก chunk
    technique ที่ KB ไม่มีไฟล์เลยก็อยู่ในผล (รายงานรายเฟสด้านบนเห็นเฉพาะ technique ที่ KB ติดแท็กไว้แล้ว)
    """
    tax = tax if tax is not None else kb_taxonomy.load()
    chunks = [(chunk_techs(m), m.get("doc_type", "playbook")) for m in metas if m.get("part", 1) == 1]
    result = {code: {"d2": {"specific": [], "parent": [], "none": []}, "chunks": Counter()} for code in tax["categories"]}
    for techs, doc_type in chunks:
        cats = kb_taxonomy.chunk_categories(techs, tax)
        if cats:
            result[cats[0]]["chunks"][doc_type] += 1
    for tech, info in sorted(tax["techniques"].items()):
        if not info.get("d2"):
            continue
        kinds = [technique_match(tech, techs) for techs, _ in chunks]
        kind = "specific" if any(k in ("exact", "child") for k in kinds) else "parent" if "parent" in kinds else "none"
        result[info["primary"]]["d2"][kind].append(tech)
    return result


def format_category_report(cat_cov: dict, tax: dict | None = None) -> str:
    tax = tax if tax is not None else kb_taxonomy.load()
    lines = ["[หมวดภัยคุกคาม AD] technique ในขอบเขต D2: เจาะจง / ภาพรวม / ไม่มี",
             "  chunk = defense+mitre+playbook (ทุก stance, นับเข้าหมวดหลักของ chunk)"]
    for code, c in cat_cov.items():
        d2, ch = c["d2"], c["chunks"]
        n = sum(len(v) for v in d2.values())
        counts = f"{len(d2['specific'])} / {len(d2['parent'])} / {len(d2['none'])}" if n else "- / - / -"
        slug = tax["categories"][code]["slug"]
        lines.append(f"  {code} {slug:<29}D2 {n:>2}  {counts:<11}chunk {sum(ch.values()):>4} ({ch['defense']}+{ch['mitre']}+{ch['playbook']})")
    for label, key in (("ไม่มีเนื้อหาเลยใน D2", "none"), ("มีแต่เนื้อหาภาพรวมใน D2", "parent")):
        rows = [(code, c["d2"][key]) for code, c in cat_cov.items() if c["d2"][key]]
        lines.append(f"{label} ({sum(len(ts) for _, ts in rows)}):")
        lines += [f"  {code}  {' '.join(ts)}" for code, ts in rows]
    lines.append("D2 0 = หมวดที่ไม่มี technique ในขอบเขต D2 (ไม่ใช่ช่องว่าง)")
    return "\n".join(lines)


if __name__ == "__main__":
    import chromadb
    sys.stdout.reconfigure(encoding="utf-8")
    from pathlib import Path
    client = chromadb.PersistentClient(path=str(Path(__file__).parent / "chroma_db"))
    metas = client.get_collection("omnissiah_procedures").get(include=["metadatas"])["metadatas"]
    if "--by-category" in sys.argv:
        print(format_category_report(category_coverage(metas)))
    else:
        print(format_report(coverage(metas), show_all="--all" in sys.argv))
