"""
kb_coverage.py — รายงานว่าแต่ละ technique มี chunk ให้ /retrieve ดึงได้กี่ชิ้นในแต่ละ phase ของแต่ละ pipeline
01_ingest.py เรียกหลัง ingest ทุกครั้ง (KB_LONGTERM_PLAN.md W2) · รันเดี่ยวกับ ChromaDB ปัจจุบัน: python kb_coverage.py [--all]

นับด้วยตัวกรองเดียวกับ workflow จริง:
  reactive  = stance reactive/both ทุก doc_type (n8n-workflow.json → Retrieve Chunks)
  proactive = stance proactive/both เฉพาะ defense/mitre (n8n-workflow-proactive.json → Retrieve Chunks)
และจับคู่ technique ด้วย technique_match() ตัวเดียวกับ /retrieve
  specific = chunk exact/child (เนื้อหาเจาะจง technique นี้)   parent = มีแค่เนื้อหาภาพรวมของ technique แม่
ช่องที่ specific = 0 คือช่องที่ playbook จะได้แค่ภาพรวมหรือไม่มีเนื้อหาเลย (ธง ⚠️ partial/missing)
"""

import sys
from collections import defaultdict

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


if __name__ == "__main__":
    import chromadb
    sys.stdout.reconfigure(encoding="utf-8")
    from pathlib import Path
    client = chromadb.PersistentClient(path=str(Path(__file__).parent / "chroma_db"))
    metas = client.get_collection("omnissiah_procedures").get(include=["metadatas"])["metadatas"]
    print(format_report(coverage(metas), show_all="--all" in sys.argv))
