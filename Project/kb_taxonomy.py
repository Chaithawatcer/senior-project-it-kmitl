"""
kb_taxonomy.py: หมวดภัยคุกคาม AD ของ technique ใน KB (KB_LONGTERM_PLAN.md W10)
ข้อมูลอยู่ที่ kb_taxonomy.json ที่เดียว: technique ทุกตัวใน KB ต้องมีหมวด (kb_lint.py บังคับ) และ technique ใน
ขอบเขต D2 ของทีมติด "d2": true (kb_lint.py ตรวจว่าตรงกับ docs/reference/ad-server-techniques-v19.md)

หมวดเป็นแกนแยกจาก tactic ที่ถูกอ่านจากชื่อโฟลเดอร์: ไม่ได้ใช้ตัดสิน retrieval (/retrieve จับคู่ด้วย
technique, phase, doc_type, stance เท่านั้น) ใช้ติด metadata ของ chunk (ad_category, ad_secondary) และรายงาน coverage

โมดูลเบาเหมือน technique_family.py (import แค่ json/pathlib) ให้ kb_lint.py, 01_ingest.py และ kb_coverage.py
ใช้ร่วมกันได้โดยไม่ต้องโหลด chromadb หรือโมเดล embedding
"""

import json
from pathlib import Path

TAXONOMY_PATH = Path(__file__).parent / "kb_taxonomy.json"
REPO_ROOT = Path(__file__).parent.parent  # d2_reference ใน kb_taxonomy.json อ้างจากรากของ repo

_cache: dict | None = None


def load(path: Path = TAXONOMY_PATH) -> dict:
    """อ่าน kb_taxonomy.json (ไฟล์ค่าเริ่มต้น cache ไว้ตลอดอายุ process) ไฟล์เสียแล้ว raise OSError/ValueError"""
    global _cache
    if path == TAXONOMY_PATH and _cache is not None:
        return _cache
    data = json.loads(path.read_text(encoding="utf-8"))
    if path == TAXONOMY_PATH:
        _cache = data
    return data


def resolve(tid: str, tax: dict | None = None) -> tuple[str, list[str]] | None:
    """(หมวดหลัก, [หมวดรอง]) ของ technique: ID ตรงตัวก่อน ไม่เจอก็ถอยไปหา parent (T1003.005 → T1003) ไม่มีเลยคืน None"""
    techniques = (tax if tax is not None else load()).get("techniques", {})
    info = techniques.get(tid) or techniques.get(tid.split(".")[0])
    if not isinstance(info, dict) or not info.get("primary"):
        return None
    return info["primary"], list(info.get("secondary", []))


def chunk_categories(technique_ids: list[str], tax: dict | None = None) -> tuple[str, list[str]] | None:
    """
    (หมวดหลัก, [หมวดรอง]) ของ chunk จากรายการ technique ของมัน (แท็ก [...] ของ Sub หรือ technique_ids ของไฟล์)
      หมวดหลัก = หมวดหลักของ technique ตัวแรกที่มีหมวด
      หมวดรอง  = หมวดรองของตัวแรก + หมวดหลัก/รองของตัวอื่น ลบหมวดหลัก (เรียงตามรหัส)
    ไม่มี technique ใดมีหมวดเลยคืน None
    """
    resolved = [r for t in technique_ids if (r := resolve(t, tax)) is not None]
    if not resolved:
        return None
    primary, secondary = resolved[0][0], set(resolved[0][1])
    for other_primary, other_secondary in resolved[1:]:
        secondary.add(other_primary)
        secondary.update(other_secondary)
    secondary.discard(primary)
    return primary, sorted(secondary)
