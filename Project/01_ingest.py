"""
01_ingest.py — Omnissiah RAG Ingestion Pipeline
อ่าน playbook .md ทุกไฟล์ใน playbooks/ → chunk ตาม Phase + Sub
→ embed → บันทึกลง ChromaDB พร้อม metadata
"""

import os
import re
import sys
import chromadb
from pathlib import Path
from rich.console import Console
from rich.table import Table
from rich.progress import track

from embedding import MAX_TOKENS, MODEL_NAME, QueryEmbeddingFunction, embed_passages, passage_token_count
# กฎโครงสร้าง KB, regex ของหัวข้อ Sub และ parser frontmatter อยู่ที่ kb_lint.py ที่เดียว
import kb_taxonomy
from kb_coverage import category_coverage, coverage, format_category_report
from kb_coverage import format_report as format_coverage
from kb_lint import (
    DEFAULT_STANCE, MITRE_TECH_RE, PLAYBOOKS_DIR, SUB_EARLY_RE, SUB_STANCE_RE, SUB_TECH_TAG_RE, TACTIC_DIR_RE,
    format_report, lint_kb, parse_frontmatter, phase_key,
)

console = Console()

# --- Config ---
CHROMA_DIR = str(Path(__file__).parent / "chroma_db")
COLLECTION_NAME = "omnissiah_procedures"

# โมเดล embedding อยู่ที่ embedding.py (multilingual-e5-small, รัน local ไม่ต้องใช้ API key) — ใช้ร่วมกับ api.py
# collection ผูก QueryEmbeddingFunction (ฝั่ง query) ส่วนเอกสาร embed เองด้วย embed_passages() ตอน add
EMBEDDING_FN = QueryEmbeddingFunction()


def tactic_of(filepath: Path) -> tuple[str, str]:
    """คืน (tactic_id, tactic_name) จากโฟลเดอร์ที่ไฟล์อยู่ — ไม่อยู่ในโฟลเดอร์ tactic คืน ("", "")"""
    for part in filepath.relative_to(PLAYBOOKS_DIR).parts[:-1]:
        m = TACTIC_DIR_RE.match(part)
        if m:
            return m.group(1), m.group(2)
    return "", ""


def chunk_playbook(filepath: Path) -> list[dict]:
    """
    ตัด playbook เป็น chunks โดย:
    - แยก frontmatter → technique_ids, threat_name, severity, source_doc
    - split ตาม ## Phase: และ ### Sub:
    - แต่ละ Sub = 1 chunk
    """
    text = filepath.read_text(encoding="utf-8")
    meta, body = parse_frontmatter(text)

    if not meta:
        console.print(f"[yellow]⚠ ข้าม {filepath.name}: ไม่มี frontmatter[/yellow]")
        return []

    threat_name = meta.get("threat_name", "Unknown")
    technique_ids = meta.get("technique_ids", [])
    severity = meta.get("severity", "Medium")
    source_doc = meta.get("source_doc", filepath.stem)
    # doc_type: playbook (default, threat playbook ที่ทีมเขียน) | defense (เอกสารรายเทคนิค) | mitre (MITRE Mitigations ทางการ)
    # ตาม KB 3 ส่วนใน ARCHITECTURE.md §4.1 / proposal ขอบเขต §3.2
    doc_type = meta.get("doc_type", "playbook")
    tactic_id, tactic_name = tactic_of(filepath)

    # Normalize technique_ids เป็น list เสมอ
    if isinstance(technique_ids, str):
        technique_ids = [tid.strip() for tid in technique_ids.split(",")]

    chunks = []
    current_phase = None
    current_sub = None
    current_sub_techs = None  # แท็กเทคนิคระดับ Sub (None = ใช้ของทั้งเล่มแทน)
    current_stance = None  # ป้าย stance ระดับ Sub (None = DEFAULT_STANCE ตาม doc_type)
    current_early = False  # ป้าย {early} = ข้อยกเว้นเฟสที่อนุมัติ (kb_lint.py SUB_EARLY_RE)
    buffer = []

    def flush_chunk():
        """บันทึก chunk ปัจจุบันลงใน chunks list"""
        if current_phase and current_sub and buffer:
            content = "\n".join(buffer).strip()
            if content:
                chunk_id = f"{filepath.stem}_{current_phase}_{current_sub}"
                chunk_id = re.sub(r"[^a-zA-Z0-9_-]", "_", chunk_id)
                # ระดับความละเอียด: ถ้า Sub มีแท็กเทคนิคของตัวเอง ใช้ตัวนั้น
                # ถ้าไม่มี fallback ไปใช้ technique_ids ของทั้งเล่ม (backward-compatible)
                chunk_techs = current_sub_techs if current_sub_techs else technique_ids
                # หมวดภัยคุกคาม AD จาก technique ของ chunk (kb_taxonomy.json): kb_lint.py บังคับว่าทุก technique มีหมวดก่อนถึงตรงนี้
                ad_primary, ad_secondary = kb_taxonomy.chunk_categories(chunk_techs) or ("", [])
                chunks.append({
                    "id": chunk_id,
                    "content": content,
                    "metadata": {
                        "phase": current_phase,
                        "sub_process": current_sub,
                        "threat_name": threat_name,
                        "technique_ids": ",".join(chunk_techs),  # ChromaDB ต้องเป็น string
                        # เก็บไว้เผื่ออยากรู้ว่า chunk นี้มาจากไฟล์ที่ประกาศเทคนิคอะไรบ้าง
                        "playbook_technique_ids": ",".join(technique_ids),
                        "technique_source": "sub" if current_sub_techs else "playbook",
                        "severity": severity,
                        "source_doc": source_doc,
                        "doc_type": doc_type,
                        "tactic_id": tactic_id,
                        "tactic_name": tactic_name,
                        "stance": current_stance or DEFAULT_STANCE.get(doc_type, "both"),
                        "early_action": current_early,
                        # ใช้รายงาน/ตรวจดูเท่านั้น /retrieve ไม่กรองด้วยหมวด · หมวดรองเก็บเป็น string คั่นจุลภาคเหมือน technique_ids
                        "ad_category": ad_primary,
                        "ad_secondary": ",".join(ad_secondary),
                        "chunk_type": f"{current_phase}_{current_sub}",
                    }
                })

    for line in body.splitlines():
        # ตรวจหัวข้อ Phase
        phase_match = re.match(r"^## Phase:\s*(.+)", line.strip())
        if phase_match:
            flush_chunk()
            current_phase = phase_key(phase_match.group(1))
            current_sub = None
            current_sub_techs = None
            current_stance = None
            buffer = []
            continue

        # ตรวจหัวข้อ Sub-process (รองรับแท็กเทคนิคท้ายหัวข้อ เช่น "### Sub: dns_analysis [T1071.004]")
        sub_match = re.match(r"^### Sub:\s*(.+)", line.strip())
        if sub_match:
            flush_chunk()
            raw_sub = sub_match.group(1).strip()
            current_early = bool(SUB_EARLY_RE.search(raw_sub))
            raw_sub = SUB_EARLY_RE.sub("", raw_sub).strip()  # ป้าย {early} อยู่ท้ายสุด ตัดก่อนป้าย stance
            stance_tag = SUB_STANCE_RE.search(raw_sub)
            current_stance = stance_tag.group(1) if stance_tag else None
            raw_sub = SUB_STANCE_RE.sub("", raw_sub).strip()  # ตัดป้าย stance ก่อน แท็กเทคนิคจะได้อยู่ท้ายหัวข้อ
            tag = SUB_TECH_TAG_RE.search(raw_sub)
            if tag:
                sub_techs = MITRE_TECH_RE.findall(tag.group(1))
                current_sub_techs = sub_techs if sub_techs else None
                raw_sub = SUB_TECH_TAG_RE.sub("", raw_sub).strip()  # ตัดแท็กออกจากชื่อ Sub
            else:
                current_sub_techs = None
            current_sub = raw_sub.lower().replace(" ", "_")
            buffer = []
            continue

        # เก็บเนื้อหาใส่ buffer
        if current_phase and current_sub:
            buffer.append(line)

    # flush chunk สุดท้าย
    flush_chunk()
    return chunks


def _split_units(text: str, sep: str, max_tokens: int) -> list[tuple[str, str]]:
    """แตกข้อความเป็นหน่วยที่แต่ละหน่วยไม่เกิน max_tokens: ย่อหน้า → บรรทัด → ตัดตามตัวอักษร (คืน (ตัวคั่นข้างหน้า, ข้อความ))"""
    if passage_token_count(text) <= max_tokens:
        return [(sep, text)]
    if "\n" in text:
        units = []
        for i, line in enumerate(text.split("\n")):
            units += _split_units(line, sep if i == 0 else "\n", max_tokens)
        return units
    # บรรทัดเดียวยาวเกิน (ไม่มีใน KB ปัจจุบัน) — ผ่าครึ่งไปเรื่อยๆ
    mid = len(text) // 2
    return _split_units(text[:mid], sep, max_tokens) + _split_units(text[mid:], "", max_tokens)


def split_long_chunk(chunk: dict, max_tokens: int = MAX_TOKENS) -> list[dict]:
    """
    แบ่ง chunk ที่ยาวเกินขีดจำกัดของ embedding model เป็นหลายชิ้น
    เดิมส่วนที่เกิน 512 token ถูกตัดทิ้งตอน embed เงียบๆ เนื้อหาท้าย chunk จึงค้นไม่เจอ
    (39 chunk MITRE เช่น M1036 Account Use Policies ยาว 827 token — HANDOFF.md §0.7(จ))
    ตัดตามย่อหน้า (บรรทัดว่าง) ก่อน ย่อหน้าที่ยาวเกินค่อยตัดตามบรรทัด
    ชิ้นที่ 2 เป็นต้นไปขึ้นต้นด้วยหัวเรื่องของ chunk เดิม (เช่น **M1036 — Account Use Policies**) ให้ embedding รู้บริบท
    ชิ้นแรกใช้ id เดิม ชิ้นถัดไปเติม _p2, _p3 · metadata เหมือนเดิม + part / parts / part_of
    """
    content = chunk["content"]
    if passage_token_count(content) <= max_tokens:
        return [chunk]

    first_line = content.split("\n", 1)[0].strip()
    title = first_line if first_line.startswith("**") and first_line.endswith("**") else None
    header = f"{title} (ต่อ)\n\n" if title else ""

    units = []
    for i, block in enumerate(content.split("\n\n")):
        units += _split_units(block, "" if i == 0 else "\n\n", max_tokens - (passage_token_count(header) if header else 0))

    pieces, cur = [], ""
    for sep, text in units:
        candidate = cur + sep + text if cur else text
        if cur and passage_token_count((header if pieces else "") + candidate) > max_tokens:
            pieces.append(cur)
            cur = text
        else:
            cur = candidate
    pieces.append(cur)

    out = []
    for n, text in enumerate(pieces, start=1):
        body = text.strip()
        out.append({
            "id": chunk["id"] if n == 1 else f"{chunk['id']}_p{n}",
            "content": body if n == 1 else header + body,
            "metadata": {**chunk["metadata"], "part": n, "parts": len(pieces), "part_of": chunk["id"]},
        })
    return out


def main():
    console.print("\n[bold cyan]🚀 Omnissiah RAG Ingestion Pipeline[/bold cyan]")
    console.print(f"📁 Playbooks directory: {PLAYBOOKS_DIR}")
    console.print(f"🗄️  ChromaDB path: {CHROMA_DIR}")
    console.print(f"🧠 Embedding model: {MODEL_NAME}\n")

    # ตรวจกฎ KB ก่อนแตะ ChromaDB — ผิดกฎแล้วหยุด collection เดิมยังใช้ได้ (KB_LONGTERM_PLAN.md W1)
    lint_errors = lint_kb(PLAYBOOKS_DIR)
    if lint_errors:
        console.print(format_report(lint_errors), markup=False, highlight=False)
        console.print(f"\n[red]❌ KB ผิดกฎ {sum(map(len, lint_errors.values()))} จุดใน {len(lint_errors)} ไฟล์ — ยกเลิก ingest (แก้แล้วรันใหม่ หรือรัน python kb_lint.py)[/red]")
        sys.exit(1)
    console.print("[green]✅ KB ผ่านกฎโครงสร้าง (kb_lint.py)[/green]\n")

    # เชื่อมต่อ ChromaDB
    client = chromadb.PersistentClient(path=CHROMA_DIR)

    # ลบ collection เก่าแล้วสร้างใหม่ (fresh start)
    try:
        client.delete_collection(COLLECTION_NAME)
        console.print(f"[yellow]🗑️  ลบ collection เก่า '{COLLECTION_NAME}' แล้ว[/yellow]")
    except Exception:
        pass

    collection = client.create_collection(
        name=COLLECTION_NAME,
        embedding_function=EMBEDDING_FN,
        metadata={"hnsw:space": "cosine"}
    )
    console.print(f"[green]✅ สร้าง collection '{COLLECTION_NAME}' ใหม่[/green]\n")

    # อ่านและ chunk ทุก playbook — rglob เพื่อให้เก็บ subfolder ด้วย
    # (playbooks/<doc_type>/<tactic>/<technique>/*.md — KB 3 ส่วน playbook/defense/mitre แยกโฟลเดอร์บนสุด)
    all_playbook_files = sorted(f for f in PLAYBOOKS_DIR.rglob("*.md") if f.name.lower() != "readme.md")
    if not all_playbook_files:
        console.print("[red]❌ ไม่พบไฟล์ .md ใน playbooks/[/red]")
        return

    all_chunks = []
    for filepath in all_playbook_files:
        chunks = chunk_playbook(filepath)
        all_chunks.extend(chunks)
        console.print(f"[green]✓[/green] {filepath.name}: {len(chunks)} chunks")

    console.print(f"\n[bold]📦 รวม: {len(all_chunks)} chunks จาก {len(all_playbook_files)} playbooks[/bold]")

    # แบ่ง chunk ที่ยาวเกิน MAX_TOKENS ของ embedding model (เดิมส่วนเกินถูกตัดทิ้งตอน embed)
    split_chunks = [piece for chunk in all_chunks for piece in split_long_chunk(chunk)]
    n_long = sum(1 for c in split_chunks if c["metadata"].get("part") == 1)
    if n_long:
        console.print(f"[yellow]✂️  แบ่ง {n_long} chunk ที่ยาวเกิน {MAX_TOKENS} token → รวมเป็น {len(split_chunks)} chunks[/yellow]")
    all_chunks = split_chunks
    console.print()

    # ตรวจ duplicate IDs แก้ไขให้ unique
    id_counts = {}
    for chunk in all_chunks:
        base_id = chunk["id"]
        if base_id in id_counts:
            id_counts[base_id] += 1
            chunk["id"] = f"{base_id}_{id_counts[base_id]}"
        else:
            id_counts[base_id] = 0

    # บันทึกลง ChromaDB ทีละ batch
    BATCH_SIZE = 50
    for i in track(range(0, len(all_chunks), BATCH_SIZE), description="Embedding & storing..."):
        batch = all_chunks[i:i + BATCH_SIZE]
        collection.add(
            ids=[c["id"] for c in batch],
            documents=[c["content"] for c in batch],
            metadatas=[c["metadata"] for c in batch],
            # ต้องส่ง embeddings เอง: e5 ใช้ prefix "passage: " กับเอกสาร ต่างจาก "query: " ของ EMBEDDING_FN
            embeddings=embed_passages([c["content"] for c in batch]),
        )

    console.print(f"\n[bold green]✅ Ingestion สำเร็จ! {len(all_chunks)} chunks พร้อมใช้งานใน ChromaDB[/bold green]")

    # แสดงสรุปตาราง
    table = Table(title="📊 Chunk Summary by Phase", show_header=True)
    table.add_column("Phase", style="cyan")
    table.add_column("Count", justify="right", style="green")

    phase_counts = {}
    for chunk in all_chunks:
        phase = chunk["metadata"]["phase"]
        phase_counts[phase] = phase_counts.get(phase, 0) + 1

    for phase, count in sorted(phase_counts.items()):
        table.add_row(phase, str(count))

    console.print(table)

    # ช่องที่ technique ไม่มี chunk เจาะจงในเฟสใด — เห็นทันทีว่าการแก้ KB รอบนี้ทำให้ช่องไหนหาย/เพิ่ม (KB_LONGTERM_PLAN.md W2)
    console.print("\n[bold]📋 KB coverage (python kb_coverage.py --all ดูทุกแถว)[/bold]")
    console.print(format_coverage(coverage([c["metadata"] for c in all_chunks])), markup=False, highlight=False)

    # ภาพรวมตามหมวดภัยคุกคาม AD: เห็นหมวดที่ยังไม่มีเนื้อหาและ technique ในขอบเขต D2 ที่ KB ยังไม่มีไฟล์เลย (KB_LONGTERM_PLAN.md W10)
    console.print("\n[bold]🗂️ KB ตามหมวดภัยคุกคาม AD (python kb_coverage.py --by-category)[/bold]")
    console.print(format_category_report(category_coverage([c["metadata"] for c in all_chunks])), markup=False, highlight=False)


if __name__ == "__main__":
    main()