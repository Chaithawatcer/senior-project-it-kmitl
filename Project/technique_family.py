"""
technique_family.py — กฎจับคู่ technique แบบตระกูลที่ /retrieve (api.py) และรายงาน coverage (kb_coverage.py) ใช้ร่วมกัน
แยกออกมาเป็นโมดูลเบา (ไม่โหลด FastAPI/embedding) เพื่อให้รายงาน coverage นับ chunk ด้วยกฎเดียวกับ retrieval จริงเสมอ
"""


def technique_match(req_tech: str, chunk_techs: list[str], req_subs: list[str] = ()) -> str | None:
    """
    จับคู่ technique แบบตระกูล (ใช้ตรรกะเดียวกับ family() ใน node Split by Technique / Build Prompt เชิงรุก)
      exact  = chunk ติดแท็ก technique นี้ตรงตัว
      child  = chunk ติดแท็ก sub-technique ของ technique ที่ขอ (ขอ T1003 → chunk T1003.006) — เจาะจงกว่า ใช้ได้เต็มที่
      parent = chunk ติดแท็ก parent ของ technique ที่ขอ (ขอ T1003.006 → chunk T1003) — เนื้อหาภาพรวม ใช้เสริม
      None   = ไม่เกี่ยว (รวม sibling เช่น T1003.001 กับ T1003.006 — คนละ technique กัน)
    เทียบเป็นรายการ ไม่ใช่ substring ของ string เดิม (เดิม "T1003.006" in "T1003" = False จึงไม่ได้ chunk ตัวแม่)

    req_subs = sub-technique ของ req_tech ที่ alert ระบุมาด้วย (alert ติดทั้ง T1558 และ T1558.003) — chunk ของ sub อื่น
    นับเป็น parent (ภาพรวม) ไม่ใช่ child: เดิม Golden Ticket (T1558.001) และ ccache (T1558.005) นับเป็น child ของ T1558
    จึงแย่งที่ chunk Kerberoasting จน Containment ไม่มีขั้นตอนจัดการบัญชี SPN ที่ถูก roast (out-T1558-003-gpt)
    """
    if req_tech in chunk_techs:
        return "exact"
    if any(t.startswith(req_tech + ".") for t in chunk_techs):
        if req_subs and not any(technique_match(s, chunk_techs) in ("exact", "child") for s in req_subs):
            return "parent"
        return "child"
    if any(req_tech.startswith(t + ".") for t in chunk_techs):
        return "parent"
    return None
