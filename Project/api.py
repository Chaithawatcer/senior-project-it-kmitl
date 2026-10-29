"""
api.py — Omnissiah FastAPI wrapper (v2)
ยก retrieval logic จาก poc/02_generate.py มาทำเป็น HTTP endpoint ให้ n8n เรียก

รัน:  uvicorn api:app --host 0.0.0.0 --port 8000
"""

import ipaddress
import json
import os
import re
import sqlite3
import threading
import time
import unicodedata
import urllib.error
import urllib.request
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path

import chromadb
from fastapi import Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel

from embedding import QueryEmbeddingFunction
from technique_family import technique_match
from central_schema import (
    AlertIngestRequest,
    IntelIngestRequest,
    build_case_record,
    build_intel_record,
    defang,
)

# --- Config ---
CHROMA_DIR = str(Path(__file__).parent / "chroma_db")
COLLECTION_NAME = "omnissiah_procedures"
API_KEY = os.getenv("OMNISSIAH_API_KEY", "REPLACE_WITH_SHARED_SECRET")
# ⚠️ ห้าม hardcode ค่าจริงตรงนี้หรือที่ไหนในโค้ดเด็ดขาด — ตั้งเป็น env var ก่อนรัน uvicorn เท่านั้น
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
# store ถาวรว่า MISP event (uuid) ไหนเจน playbook ไปแล้ว — ค้างข้าม restart (ต่าง _INTEL ที่เป็น in-memory)
PROCESSED_DB_PATH = os.getenv("OMNISSIAH_STATE_DB", str(Path(__file__).parent / "state.db"))

# ⚠️ ต้องเป็นโมเดลเดียวกับตอน ingest เป๊ะๆ — ทั้งสองฝั่งใช้ embedding.py (multilingual-e5-small)
#    ถ้าเปลี่ยน model retrieval จะพังเงียบๆ — คืน chunk มั่วโดยไม่ error
EMBEDDING_FN = QueryEmbeddingFunction()

state: dict = {}


@asynccontextmanager
async def lifespan(app: FastAPI):
    # สร้าง client ครั้งเดียวตอน startup — ไม่ใช่ต่อ request (ช้า + เสี่ยง lock)
    client = chromadb.PersistentClient(path=CHROMA_DIR)
    state["collection"] = client.get_collection(
        name=COLLECTION_NAME, embedding_function=EMBEDDING_FN
    )
    _init_processed_db()
    yield
    state.clear()


app = FastAPI(title="Omnissiah RAG API", lifespan=lifespan)


def verify_key(x_api_key: str = Header(default="")):
    if x_api_key != API_KEY:
        raise HTTPException(status_code=401, detail="invalid api key")


# ---------------------------------------------------------------- alerts (Pipeline 1 เชิงรับ ขั้น 1-3)

# ⚠️ ครอบคลุมเฉพาะ ARCHITECTURE.md §2 ขั้นที่ 1-3: รับ alert (webhook) → normalize เป็น
# Central Schema + dedup + t0/t1 → สกัด observables — ขั้นที่ 4 เป็นต้นไป (CTI enrichment,
# NCSC/Escalation, RAG playbook, Notification/Review Gate) ยังไม่เชื่อมกับ endpoint นี้
# ในรอบนี้โดยตั้งใจ (ทำทีละท่อ ไม่ทำรวดเดียวทั้งเส้น)

_CASES: dict[str, dict] = {}  # dedup_key -> CaseRecord (dict) — ในหน่วยความจำ เหมือน _STORE ของ playbooks


@app.post("/alerts/ingest", dependencies=[Depends(verify_key)])
def ingest_alert(req: AlertIngestRequest):
    """
    [1] รับ mock SIEM alert ผ่าน webhook — endpoint นี้เอง (n8n Webhook node เรียกมาตรง ๆ)
    [2] Normalize → Central Schema, ประทับ t0-t1, ตรวจ dedup
    [3] สกัด observables (IP, hash, account, host)

    ถ้าเคยเห็น case ที่ dedup_key เดียวกันมาแล้ว คืนของเดิมทันที ไม่สร้าง case ใหม่
    (เหตุผลเดียวกับ dedup ของ playbook — SIEM ยิง alert ซ้ำสำหรับเหตุการณ์ต่อเนื่องเดียวกันได้)
    """
    raw = req.model_dump()
    case = build_case_record(raw)

    existing = _CASES.get(case.dedup_key)
    if existing:
        return {"status": "dedup_hit", "case": existing}

    case_dict = case.model_dump()
    _CASES[case.dedup_key] = case_dict
    return {"status": "created", "case": case_dict}


@app.get("/alerts/{case_id}", dependencies=[Depends(verify_key)])
def get_case(case_id: str):
    for case in _CASES.values():
        if case["case_id"] == case_id:
            return case
    raise HTTPException(status_code=404, detail="case not found")


# ---------------------------------------------------------------- intel (Pipeline 2 เชิงรุก ขั้น 1-3)

# ⚠️ ครอบคลุม ARCHITECTURE.md §3 ขั้นที่ 1-3: รับข่าวจาก feed (mock ก่อน) → normalize เป็น
# IntelRecord + dedup ข้ามแหล่งข่าว + t0/t1 → สกัด facts (verbatim) + IoCs + technique
# ขั้นที่ 4 (LLM map พฤติกรรม→technique) และขั้นที่ 5 (coverage tier เต็มรูปแบบ) ยังไม่ทำ —
# mock phase ใช้ T-code ที่ปรากฏในข่าวตรง ๆ และใช้ missing_techniques เดิมเป็น coverage flag

_INTEL: dict[str, dict] = {}  # dedup_key -> IntelRecord (dict) — in-memory เหมือน _CASES
_UUID2KEY: dict[str, str] = {}  # misp_uuid -> dedup_key — ให้ mark-processed กลับมาปั๊ก playbook_generated ได้ตอนจบ
_RESERVED: dict[str, float] = {}  # dedup_key -> reserved_at(epoch) — lease กัน 2 execution ซ้อนหยิบ event เดียวกัน
_RESERVE_LOCK = threading.Lock()  # ทำ check-and-reserve ให้ atomic (FastAPI เรียกจาก threadpool)
_RESERVE_TTL = 900  # วินาที: ปลด lease อัตโนมัติถ้ารอบที่จอง fail/ค้าง เพื่อให้ event กลับมา retry ได้ (ต้อง > เวลาที่ 1 รอบใช้จน mark-processed)


@app.post("/intel/ingest", dependencies=[Depends(verify_key)])
def ingest_intel(req: IntelIngestRequest):
    """
    [1] รับข่าว/advisory 1 ชิ้นจาก CTI feed (n8n Schedule+RSS ของจริง / Mock CTI Feed ตอนนี้)
    [2] Normalize → IntelRecord, ประทับ t0-t1, dedup ข้ามแหล่งข่าว (เรื่องเดียวกันคนละสำนัก → hit)
    [3] สกัด facts แบบ verbatim + IoCs (IP/hash/domain/CVE) + MITRE technique

    เจอ dedup_key ซ้ำ = ข่าวเรื่องเดียวกันที่เคยประมวลผลแล้ว คืนของเดิม ไม่สร้าง playbook ซ้ำ
    """
    raw = req.model_dump()
    intel = build_intel_record(raw)
    # echo uuid ของ MISP event กลับ (มากับ extra="allow") ให้ n8n พกไปถึง Mark Processed ตอนจบ
    # already_processed: เคยเจน playbook ให้ event นี้แล้วยัง (ค้างข้าม restart) — n8n Filter ใช้ skip
    misp_uuid = raw.get("misp_uuid") or ""
    already_processed = _is_processed(misp_uuid)

    # จำ mapping uuid -> dedup_key ไว้ ให้ /intel/mark-processed กลับมาปั๊ก playbook_generated ตอนจบ
    if misp_uuid:
        _UUID2KEY[misp_uuid] = intel.dedup_key

    key = intel.dedup_key
    # check-and-reserve แบบ atomic — กัน 2 execution ที่ยิงซ้อนกันหยิบ event เดียวกันไปเจนพร้อมกัน
    with _RESERVE_LOCK:
        existing = _INTEL.get(key)
        # dedup_hit (drop) เฉพาะเมื่อ "เจน playbook สำเร็จแล้วจริง" — เช็ก 2 สัญญาณ:
        #   already_processed              = event นี้ (uuid) ทำเสร็จแล้ว (persistent, ทนต่อ restart)
        #   existing.playbook_generated    = ข่าวเรื่องนี้ (dedup_key) มี playbook แล้ว (กันซ้ำข้ามแหล่งข่าว)
        # ⚠️ ห้าม dedup_hit เพียงเพราะ "เคย ingest" — รอบก่อนอาจ fail กลางคัน (ยังไม่ถึง mark-processed)
        #     ถ้า drop ตรงนี้ event จะหลุดถาวรทั้งที่ playbook ไม่เคยออก (บั๊กเดิม)
        if already_processed or (existing and existing.get("playbook_generated")):
            return {"status": "dedup_hit", "intel": existing or intel.model_dump(),
                    "misp_uuid": misp_uuid, "already_processed": already_processed}

        # กัน run ซ้อน: ถ้ามีรอบอื่นจอง key นี้อยู่ และ lease ยังไม่หมดอายุ → รอบนี้ถอย (in_progress)
        # Filter รับเฉพาะ status=="created" → in_progress จึงถูก drop เงียบ ๆ (รอบซ้อนกลายเป็น no-op)
        now = datetime.now(timezone.utc).timestamp()
        reserved_at = _RESERVED.get(key)
        if reserved_at is not None and (now - reserved_at) < _RESERVE_TTL:
            return {"status": "in_progress", "intel": existing or intel.model_dump(),
                    "misp_uuid": misp_uuid, "already_processed": already_processed}

        # ยังไม่สำเร็จ + ไม่มีใครจองอยู่ (หรือ lease หมดอายุ = รอบก่อน fail) → จองแล้วปล่อยผ่านให้ (ลอง) เจน
        # คืน record เดิมถ้ามี เพื่อคง intel_id เสถียรระหว่าง retry
        _RESERVED[key] = now
        intel_dict = existing or intel.model_dump()
        _INTEL[key] = intel_dict

    return {"status": "created", "intel": intel_dict,
            "misp_uuid": misp_uuid, "already_processed": already_processed}


@app.get("/intel/{intel_id}", dependencies=[Depends(verify_key)])
def get_intel(intel_id: str):
    for intel in _INTEL.values():
        if intel["intel_id"] == intel_id:
            return intel
    raise HTTPException(status_code=404, detail="intel not found")


@app.post("/intel/reset", dependencies=[Depends(verify_key)])
def reset_intel():
    """
    DEV/DEMO เท่านั้น — ล้าง in-memory intel store เพื่อให้รัน workflow (proactive) ซ้ำได้
    โดยไม่ต้องรีสตาร์ท process ข่าวชุดเดิมจะกลับไปได้ status=created อีกครั้ง
    ไม่แตะ _CASES/playbook — จงใจให้ scope แคบ เฉพาะสายข่าวกรองเชิงรุก
    ⚠️ อย่าเปิดใช้บน production: endpoint นี้ทำให้ dedup ข้ามแหล่งข่าวใช้ไม่ได้ถ้าถูกเรียกพร่ำเพรื่อ
    """
    cleared = len(_INTEL)
    _INTEL.clear()
    _UUID2KEY.clear()
    with _RESERVE_LOCK:
        _RESERVED.clear()
    with _DB_LOCK, _db_conn() as conn:
        cleared_db = conn.execute("DELETE FROM processed_events").rowcount
    return {"status": "reset", "cleared": cleared, "cleared_processed_events": cleared_db}


# ---------------------------------------------------------------- persistent processed-events store (SQLite)
# ตอบคำถาม "MISP event (uuid) นี้เจน playbook ไปแล้วยัง" แบบค้างข้าม restart — ฝั่ง n8n loop เช็คทีละ event
# ใช้ event_uuid (unique ทั่วโลก ถาวร) เป็น key ไม่ใช่ numeric id ที่ผูกกับ instance

_DB_LOCK = threading.Lock()  # sqlite3 ถูกเรียกจาก FastAPI threadpool — กัน write ชนกัน


def _db_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(PROCESSED_DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def _init_processed_db() -> None:
    with _DB_LOCK, _db_conn() as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS processed_events ("
            "event_uuid TEXT PRIMARY KEY, "
            "playbook_id TEXT, "
            "threat_name TEXT, "
            "generated_at TEXT NOT NULL)"
        )


def _is_processed(event_uuid: str) -> bool:
    if not event_uuid:
        return False
    with _db_conn() as conn:
        row = conn.execute(
            "SELECT 1 FROM processed_events WHERE event_uuid = ?", (event_uuid,)
        ).fetchone()
    return row is not None


def _mark_processed(event_uuid: str, playbook_id: str, threat_name: str) -> bool:
    """คืน True ถ้าเพิ่งบันทึกใหม่, False ถ้ามีอยู่แล้ว (INSERT OR IGNORE กันเจนซ้ำแม้ race)"""
    if not event_uuid:
        return False
    with _DB_LOCK, _db_conn() as conn:
        cur = conn.execute(
            "INSERT OR IGNORE INTO processed_events "
            "(event_uuid, playbook_id, threat_name, generated_at) VALUES (?, ?, ?, ?)",
            (event_uuid, playbook_id, threat_name, datetime.now(timezone.utc).isoformat()),
        )
        return cur.rowcount > 0


class IsProcessedRequest(BaseModel):
    event_uuid: str = ""


@app.post("/intel/is-processed", dependencies=[Depends(verify_key)])
def intel_is_processed(req: IsProcessedRequest):
    """เช็คว่า MISP event นี้เจน playbook แล้วหรือยัง — n8n กรองก่อนเข้า loop เจน (skip ตัวที่ทำวันนี้แล้ว)"""
    return {"event_uuid": req.event_uuid, "processed": _is_processed(req.event_uuid.strip())}


class MarkProcessedRequest(BaseModel):
    event_uuid: str = ""
    playbook_id: str = ""
    threat_name: str = ""


@app.post("/intel/mark-processed", dependencies=[Depends(verify_key)])
def intel_mark_processed(req: MarkProcessedRequest):
    """บันทึกว่า event นี้เจน playbook แล้ว (เรียกหลัง Save Draft) — event ไม่มี uuid (mock) จะ no-op"""
    event_uuid = req.event_uuid.strip()
    inserted = _mark_processed(event_uuid, req.playbook_id, req.threat_name)
    # ปั๊ก "ข่าวเรื่องนี้เจน playbook แล้ว" ที่ระดับ dedup_key ด้วย — กัน ingest รอบหน้าเจนซ้ำข้ามแหล่งข่าว
    # (คู่กับ already_processed ที่กันซ้ำระดับ uuid) — ตรงนี้คือสัญญาณ "เสร็จจริง" ที่แทนที่ dedup แบบ "เคย ingest"
    key = _UUID2KEY.get(event_uuid)
    if key and key in _INTEL:
        _INTEL[key]["playbook_generated"] = True
    with _RESERVE_LOCK:
        _RESERVED.pop(key, None)  # เสร็จแล้วปลด lease (ถึงไม่ปลด playbook_generated ก็กันซ้ำอยู่ดี)
    return {"event_uuid": req.event_uuid, "marked": inserted}


# ---------------------------------------------------------------- CTI enrichment (ARCHITECTURE.md ขั้นที่ 4)

# เกณฑ์แปลงผลเป็น cti_verdict ตาม study/05-cti-enrichment-apis.md ของทีม


def _is_private_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_private
    except ValueError:
        return False


def _check_virustotal(ip: str) -> dict | None:
    if not VIRUSTOTAL_API_KEY:
        return None
    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": VIRUSTOTAL_API_KEY},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "reputation": attrs.get("reputation"),
        }
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as e:
        return {"error": str(e)}


def _check_abuseipdb(ip: str) -> dict | None:
    if not ABUSEIPDB_API_KEY:
        return None
    req = urllib.request.Request(
        f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90",
        headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        d = data.get("data", {})
        return {
            "score": d.get("abuseConfidenceScore", 0),
            "is_tor": d.get("isTor", False),
            "total_reports": d.get("totalReports", 0),
        }
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, ValueError) as e:
        return {"error": str(e)}


class CtiEnrichRequest(BaseModel):
    ip: str = ""


@app.post("/cti/enrich", dependencies=[Depends(verify_key)])
def cti_enrich(req: CtiEnrichRequest):
    """
    เช็ค IP กับ VirusTotal + AbuseIPDB แปลงเป็น cti_verdict ให้ /assess/severity ใช้ต่อ
    เกณฑ์: malicious = VT malicious>=5 หรือ AbuseIPDB score>=75
           suspicious = VT malicious 1-4 หรือ score 25-74 หรือ isTor
           clean      = นอกเหนือจากนั้น (ต้องเช็คได้จริงอย่างน้อย 1 แหล่ง)
           unknown    = ไม่มี IP ให้เช็ค หรือไม่ได้ตั้ง API key ไว้เลยสักตัว
    """
    ip = (req.ip or "").strip()
    if not ip:
        return {"ip": ip, "cti_verdict": "unknown", "virustotal": None, "abuseipdb": None,
                "reason": "ไม่มี IP ให้ตรวจสอบ"}

    if _is_private_ip(ip):
        return {"ip": ip, "cti_verdict": "clean", "virustotal": None, "abuseipdb": None,
                "reason": "internal/private IP — ข้าม enrichment"}

    vt = _check_virustotal(ip)
    abuse = _check_abuseipdb(ip)

    if vt is None and abuse is None:
        return {"ip": ip, "cti_verdict": "unknown", "virustotal": None, "abuseipdb": None,
                "reason": "ไม่ได้ตั้ง VIRUSTOTAL_API_KEY / ABUSEIPDB_API_KEY ไว้เลย"}

    vt_malicious = vt.get("malicious", 0) if vt and "error" not in vt else 0
    abuse_score = abuse.get("score", 0) if abuse and "error" not in abuse else 0
    is_tor = abuse.get("is_tor", False) if abuse and "error" not in abuse else False

    if vt_malicious >= 5 or abuse_score >= 75:
        verdict = "malicious"
    elif vt_malicious >= 1 or 25 <= abuse_score < 75 or is_tor:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return {
        "ip": ip,
        "cti_verdict": verdict,
        "virustotal": vt,
        "abuseipdb": abuse,
        "reason": f"vt_malicious={vt_malicious}, abuseipdb_score={abuse_score}, is_tor={is_tor}",
    }


# ---------------------------------------------------------------- VT hash → ATT&CK technique enrichment
# กู้ MITRE technique จาก sample เมื่อ MISP event ไม่มี Galaxy/T-code (เช่น NCSA feed ที่มีแต่ IoC)
# ดึงจาก VT behaviour_summary (field .attack_techniques — key เป็น T-code อยู่แล้ว)
# ผลลัพธ์เอาไปเติม intel.mitre_techniques ให้ node Retrieve Chunks มี technique ป้อน RAG

_TCODE_RE = re.compile(r"T\d{4}(?:\.\d{3})?")  # ตรงกับ _TECHNIQUE_RE ใน central_schema
_VT_HASH_CACHE: dict[str, list[str]] = {}  # hash(lower) -> technique_ids ที่เคยดึง (in-memory ตลอดอายุ process)

# global rate limiter — คุม VT ≤ 4 call/นาที "ทั้ง process" (ไม่ใช่แค่ต่อ event) เพราะ n8n loop
# หลาย event เรียง /cti/enrich-hash ต่อกัน cap-4-ต่อ-event อย่างเดียวยังรวมกันทะลุ 4/นาทีได้
_VT_MAX_PER_MIN = int(os.getenv("VT_MAX_PER_MIN", "4"))
_VT_CALL_TIMES: list[float] = []
_VT_RATE_LOCK = threading.Lock()


def _vt_rate_limit_wait() -> None:
    """sleep เท่าที่จำเป็นให้ VT live call อยู่ใต้ _VT_MAX_PER_MIN ต่อหน้าต่าง 60 วิ (นับเฉพาะ call จริง)"""
    with _VT_RATE_LOCK:
        now = time.monotonic()
        while _VT_CALL_TIMES and _VT_CALL_TIMES[0] <= now - 60:
            _VT_CALL_TIMES.pop(0)
        if len(_VT_CALL_TIMES) >= _VT_MAX_PER_MIN:
            sleep_for = 60 - (now - _VT_CALL_TIMES[0]) + 0.05
            if sleep_for > 0:
                time.sleep(sleep_for)
            now = time.monotonic()
            while _VT_CALL_TIMES and _VT_CALL_TIMES[0] <= now - 60:
                _VT_CALL_TIMES.pop(0)
        _VT_CALL_TIMES.append(time.monotonic())


def _vt_hash_techniques(file_hash: str) -> dict:
    """
    ยิง VT /files/{hash}/behaviour_summary แล้วสกัด key ของ attack_techniques (= T-code)
    คืน {"techniques": [...], "status": ok|not_found|rate_limited|no_key|error|http_xxx}
    ⚠️ นับเป็น 1 request/hash ต่อ quota VT (free = 4/นาที, 500/วัน) — มี global throttle คุมให้แล้ว
    """
    if not VIRUSTOTAL_API_KEY:
        return {"techniques": [], "status": "no_key"}
    _vt_rate_limit_wait()  # กัน 4/นาที ทั้ง process ก่อนยิงจริง
    req = urllib.request.Request(
        f"https://www.virustotal.com/api/v3/files/{file_hash}/behaviour_summary",
        headers={"x-apikey": VIRUSTOTAL_API_KEY},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"techniques": [], "status": "not_found"}  # VT ไม่รู้จัก hash นี้ (ยังกิน quota)
        if e.code == 429:
            return {"techniques": [], "status": "rate_limited"}  # ชน 4/นาที → ให้ caller หยุดยิงต่อ
        return {"techniques": [], "status": f"http_{e.code}"}
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        return {"techniques": [], "status": "error", "error": str(e)}

    attack = (data.get("data") or {}).get("attack_techniques") or {}
    techniques = sorted({t for t in attack.keys() if _TCODE_RE.fullmatch(t)})
    return {"techniques": techniques, "status": "ok"}


class CtiHashEnrichRequest(BaseModel):
    hashes: list[str] = []
    existing_techniques: list[str] = []
    max_hashes: int = 4  # cap VT call สด/รอบ — 4 พอดีเพดาน free tier (4/นาที) ไม่ต้อง sleep


@app.post("/cti/enrich-hash", dependencies=[Depends(verify_key)])
def cti_enrich_hash(req: CtiHashEnrichRequest):
    """
    กู้ MITRE technique จาก hash ด้วย VT behaviour_summary — ใช้ตอน MISP event ไม่มี Galaxy/T-code
    กัน rate limit 3 ชั้น:
      [cap]   ยิงสดไม่เกิน max_hashes ตัว/รอบ (default 4 = เพดาน free tier ต่อ 1 นาที)
      [cache] hash ที่เคยดึงแล้วใช้ผลเดิม ไม่กิน quota + ไม่นับ cap (in-memory ตลอดอายุ process)
      [stop]  เจอ 429 เมื่อไหร่ หยุดยิงที่เหลือทันที คืนเท่าที่ได้
    คืน technique_ids = existing ∪ ที่ดึงได้ใหม่ (ให้ n8n เอาไปทับ intel.mitre_techniques)
    """
    existing = {t for t in req.existing_techniques if _TCODE_RE.fullmatch(t)}

    # dedupe hash (lower, คงลำดับ) — event เดียวมัก sample ตระกูลเดียวกันซ้ำ ๆ ไม่ต้องยิงซ้ำ
    seen: set[str] = set()
    uniq_hashes: list[str] = []
    for h in req.hashes:
        hl = (h or "").strip().lower()
        if hl and hl not in seen:
            seen.add(hl)
            uniq_hashes.append(hl)

    added: set[str] = set()
    per_hash: list[dict] = []
    live_calls = 0
    rate_limited = False
    cap = max(0, req.max_hashes)

    for hl in uniq_hashes:
        if hl in _VT_HASH_CACHE:
            techs = _VT_HASH_CACHE[hl]
            added.update(techs)
            per_hash.append({"hash": hl, "techniques": techs, "status": "cache"})
            continue
        if rate_limited or live_calls >= cap:
            per_hash.append({"hash": hl, "techniques": [], "status": "skipped_cap"})
            continue

        res = _vt_hash_techniques(hl)
        live_calls += 1
        if res["status"] == "rate_limited":
            rate_limited = True
            per_hash.append({"hash": hl, "techniques": [], "status": "rate_limited"})
            continue
        if res["status"] == "ok":
            _VT_HASH_CACHE[hl] = res["techniques"]  # cache เฉพาะที่ยิงสำเร็จ
        added.update(res["techniques"])
        per_hash.append({"hash": hl, "techniques": res["techniques"], "status": res["status"]})

    merged = sorted(existing | added)
    return {
        "technique_ids": merged,
        "added_techniques": sorted(added - existing),
        "existing_techniques": sorted(existing),
        "total_hashes": len(uniq_hashes),
        "live_calls": live_calls,
        "rate_limited": rate_limited,
        "per_hash": per_hash,
    }


# ---------------------------------------------------------------- template

# 📋 5 phase มาตรฐาน NIST IR Lifecycle (NIST SP 800-61):
#    Preparation → Detection & Analysis → Containment → Eradication → Recovery
#    (ขยายจาก 3 phase เดิมตามที่ได้รับอนุมัติเปลี่ยนขอบเขต — เดิมมีแค่ Containment/Eradication/Recovery)
#
# ⚠️ KB CAVEAT: field `phase` เป็น metadata key ที่ KB ใน ChromaDB ผูกไว้ (ดู /retrieve บรรทัด where_clause)
#    ไฟล์ playbook และ defense มีครบ 5 phase แล้ว — ฝั่งเชิงรับดึงเฉพาะ chunk stance reactive/both จึงได้ playbook + defense
#    ไม่ได้ mitre (stance ค่าเริ่มต้น proactive — ทีมตัดสินใจให้ MITRE Mitigations ใช้เฉพาะฝั่งเชิงรุก)
#    (technique ที่ไม่มีใน playbook/defense → chunks ว่าง → ขึ้นธง ⚠️ missing_techniques ไม่ fabricate)
# ป้ายที่ node Build Prompt ติดหน้า chunk ที่ early_action = true (ป้าย {early} ใน KB) — ต้องตรงกับข้อความใน n8n-workflow.json
EARLY_LABEL = "[ข้อยกเว้นเฟสที่อนุมัติ]"

SECTIONS = [
    {
        "phase": "preparation",
        "heading": "Phase 1: Preparation",
        # เดิมสั่งระดมทีม/เปิด case log ซึ่ง KB ไม่มีเนื้อหารองรับ LLM จึงแต่งเอง 3 ใน 4 แถว และคัดลอกวลีในคำสั่งไปเป็น
        # ชื่อขั้นตอนทุกแถว (เล่ม 1 ปัญหาข้อ 4) — ปรับให้ขอสิ่งที่ chunk phase preparation มีจริง (log/telemetry,
        # สถานะมาตรการป้องกัน, สิทธิ์/บัญชี) ในมุมของการเตรียมสอบสวนเหตุนี้ ถ้าต้องการขั้นตอนเตรียมทีม IR ต้องเพิ่มใน KB ก่อน
        # แต่ละ phase มีบรรทัด "ห้ามมีในเฟสนี้" ชี้ว่างานนั้นอยู่เฟสไหน — เดิม LLM เขียนงานสืบสวนลง Preparation,
        # ประเมินขอบเขตลง Containment และ reset รหัสผ่านซ้ำทั้ง Containment/Eradication/Recovery เพราะแต่ละเฟส
        # generate แยกกันและไม่รู้ขอบเขตงานของเฟสอื่น (ทั้ง Gemini และ gpt-6-luna, reports/flow-compare/out-ragfix, out-openai)
        "fill_instruction": (
            "สร้างตาราง Markdown คอลัมน์: | ขั้นตอน | การกระทำ | ผู้รับผิดชอบ |\n"
            "เนื้อหา: สิ่งที่ต้อง**ยืนยันว่าพร้อม**ก่อนลงมือตอบสนองเหตุนี้ ดึงจาก KNOWLEDGE BASE เท่านั้น — การเข้าถึง "
            "log/telemetry ที่ต้องใช้สอบสวน, เครื่องมือเก็บหลักฐาน, ผู้มีสิทธิ์ที่ต้องใช้ดำเนินการ, ระบบที่รับงานแทนได้ถ้าต้องแยกเครื่อง "
            "และช่องทางสื่อสารระหว่างเหตุ — ผูกแต่ละแถวกับ host/บัญชีใน ALERT CONTEXT หัวข้อที่ KB ไม่มีให้ข้ามไป ห้ามแต่งขั้นตอนขึ้นเอง\n"
            "ห้ามมีในเฟสนี้: การตรวจหรือวิเคราะห์ log ของ alert นี้ (อยู่ใน Detection & Analysis), การแก้ไขระบบ/สิทธิ์/บัญชี "
            "และการสร้าง backup ใหม่จากเครื่องที่ถูกเจาะ (ให้ยืนยันว่ามี backup ที่ทำไว้ก่อนเหตุแทน)"
        ),
    },
    {
        "phase": "detection_analysis",
        "heading": "Phase 2: Detection & Analysis",
        "fill_instruction": (
            "สร้างตาราง Markdown คอลัมน์: | สิ่งที่ต้องตรวจสอบ | แหล่งข้อมูล/log | สิ่งที่บ่งชี้ |\n"
            "เนื้อหา: ยืนยันและวิเคราะห์เหตุจาก ALERT CONTEXT — ต้องมีแถวต่อไปนี้ถ้า KB รองรับ: "
            "(1) process ต้นเหตุ: command line และ parent process "
            "(2) สิ่งที่ผู้โจมตีได้ไปหรือทิ้งไว้ เช่น ไฟล์ที่ถูกสร้าง "
            "(3) ต้นทางของบัญชีที่ใช้ก่อเหตุ: ล็อกอินมาจากเครื่อง/IP ไหน "
            "(4) ขอบเขต: เกิดที่ host เดียวหรือลามทั้งโดเมน และ lateral movement ด้วย credential ที่อาจหลุด "
            "(5) timeline และข้อสรุปขอบเขตที่ส่งต่อให้ Containment — ระบุ Event ID/แหล่ง log ที่ใช้ตรวจ\n"
            "ห้ามมีในเฟสนี้: การบล็อก, แยกเครื่อง, disable บัญชี หรือแก้ไขระบบใดๆ (อยู่ใน Containment)"
        ),
    },
    {
        "phase": "containment",
        "heading": "Phase 3: Containment",
        "fill_instruction": (
            "สร้างตาราง Markdown คอลัมน์: | ขั้นตอน | คำสั่ง/การกระทำ | ความเสี่ยง |\n"
            "เนื้อหา: หยุดผู้โจมตีตามขอบเขตที่ได้จาก Detection & Analysis เรียงแถวตามลำดับที่ต้องทำ: "
            "เก็บหลักฐานก่อนแก้ไขระบบ → หยุด process ต้นเหตุ → แยกเครื่องออกจากเครือข่าย → disable บัญชีที่หลุด/บังคับ logoff/"
            "เพิกถอน session และ ticket → ปิดช่องทางที่ผู้โจมตีใช้ต่อ แล้วตามด้วยมาตรการ long-term ที่กันไม่ให้กลับมาซ้ำระหว่างสอบสวน "
            "(long-term ในเฟสนี้คือมาตรการ**ชั่วคราว**ระหว่างสอบสวน เช่น เฝ้าระวังเพิ่ม, จำกัดการล็อกอินชั่วคราว — "
            "hardening/เปลี่ยนค่าระบบถาวรอยู่ใน Eradication และการสร้างเครื่องใหม่อยู่ใน Recovery) "
            "(เขียนคำว่า short-term หรือ long-term ไว้ในชื่อขั้นตอน ไม่ต้องทำแถวหัวข้อแยก) "
            "คอลัมน์ความเสี่ยงต้องบอกผลกระทบต่อการใช้งานจริงของขั้นตอนนั้น\n"
            "ห้ามมีในเฟสนี้: การประเมินขอบเขตใหม่ (อยู่ใน Detection & Analysis) และการ reset/เปลี่ยนรหัสผ่านหรือ krbtgt "
            f"(อยู่ใน Eradication) ยกเว้นที่มาจาก chunk ที่มีป้าย {EARLY_LABEL}"
        ),
    },
    {
        "phase": "eradication",
        "heading": "Phase 4: Eradication",
        "fill_instruction": (
            "สร้างตาราง Markdown คอลัมน์: | ขั้นตอน | รายละเอียด | เกณฑ์ยืนยันว่าสำเร็จ |\n"
            "เนื้อหา: กำจัดต้นตอและปิดช่องทางถาวร — reset credential ตามขอบเขตที่ตัดสินไว้ (ทำที่เฟสนี้เฟสเดียว "
            "รวม krbtgt ถ้าเป็นทั้งโดเมน), ลบเครื่องมือ/ไฟล์/persistence ที่ผู้โจมตีทิ้งไว้ และ hardening ที่ปิดวิธีที่ใช้โจมตีครั้งนี้ "
            "— เขียนเฉพาะมาตรการที่เกี่ยวกับ technique ใน ALERT CONTEXT"
        ),
    },
    {
        "phase": "recovery",
        "heading": "Phase 5: Recovery",
        "fill_instruction": (
            "สร้างตาราง Markdown คอลัมน์: | ขั้นตอน | รายละเอียด | ผู้ตรวจสอบ/อนุมัติ |\n"
            "เนื้อหา: คืนระบบและบัญชีอย่างปลอดภัย, ตรวจยืนยันว่าสิ่งที่ทำใน Eradication สำเร็จจริง (เช่น credential ที่ reset "
            "แล้วใช้ไม่ได้, replicate ครบ), การเฝ้าระวังหลังเหตุ และเงื่อนไขปิดเคส\n"
            "ห้ามมีในเฟสนี้: การ reset/เปลี่ยนรหัสผ่านซ้ำ (ทำแล้วใน Eradication — ให้เขียนเป็นการยืนยันผลแทน) "
            "และการสอบสวนหาขอบเขต/lateral movement (อยู่ใน Detection & Analysis)"
        ),
    },
]


# 📌 กฎกลาง: งานแต่ละ "ประเภท" เขียนได้ที่เฟสเดียว (ใช้กับทุก technique — เนื้อหาราย technique อยู่ใน KB ไม่ใช่ที่นี่)
#    เดิมมีแค่ข้อห้ามรายเฟสเรื่อง reset รหัสผ่าน ซึ่งได้ผล (reset อยู่ Eradication เฟสเดียวทุกเล่ม) แต่งานอื่น
#    เช่น แยก DC01 / promote DC ใหม่ ยังซ้ำ 3 เฟสใน T1003.001/.003 (reports/flow-compare/out-T1003-00x-gpt-v2)
#    แยกประเภทด้วย "จุดประสงค์" ไม่ใช่คำกริยา: ถอนสิทธิ์จากบัญชีที่จับได้ (หยุดตอนนี้) = Containment แต่ audit สิทธิ์
#    ทั้งโดเมนหา backdoor (ปิดถาวร) = Eradication — ทั้งสองแถวถูกต้อง
ACTION_PHASE_RULES = [
    ("ยืนยันความพร้อมก่อนลงมือ (log, เครื่องมือ, ผู้มีสิทธิ์, ระบบสำรอง, backup ที่มีอยู่, ช่องทางสื่อสาร)", "preparation"),
    ("ตรวจ/วิเคราะห์ log, หาต้นทางและที่มาของสิทธิ์, ประเมินขอบเขตและ lateral movement", "detection_analysis"),
    ("เก็บหลักฐาน (memory, log, ไฟล์) ก่อนแก้ไขระบบ", "containment"),
    ("หยุด process, แยกเครื่อง/isolate, บล็อก IP หรือช่องทางที่ผู้โจมตีใช้อยู่", "containment"),
    ("disable บัญชี, บังคับ logoff, revoke session/ticket, ถอนสิทธิ์ที่ผู้โจมตีกำลังใช้", "containment"),
    ("ลบไฟล์/เครื่องมือ/persistence/backdoor ที่ผู้โจมตีทิ้งไว้", "eradication"),
    ("reset รหัสผ่าน/credential/krbtgt", "eradication"),
    ("hardening/patch/เปลี่ยนค่าระบบถาวร และ audit สิทธิ์ทั้งระบบ", "eradication"),
    ("สร้างเครื่องใหม่/reimage/promote DC ใหม่/restore จาก backup และคืนเครื่องเข้าเครือข่าย", "recovery"),
    ("ยืนยันผลของสิ่งที่ทำไปแล้ว, เฝ้าระวังหลังเหตุ, เงื่อนไขปิดเคส", "recovery"),
]
PHASE_NAMES = {s["phase"]: s["heading"] for s in SECTIONS}


def phase_rules_text(phase: str) -> str:
    """บล็อกกฎกลางที่ node Build Prompt แปะต่อท้าย fill_instruction ของเฟสนั้น"""
    table = "\n".join(f"- {action} → {PHASE_NAMES[ph]}" for action, ph in ACTION_PHASE_RULES)
    own = "; ".join(a for a, ph in ACTION_PHASE_RULES if ph == phase)
    others = "; ".join(f"{a} ({PHASE_NAMES[ph]})" for a, ph in ACTION_PHASE_RULES if ph != phase)
    return (
        "--- กฎกลาง: งานแต่ละประเภทเขียนได้ที่เฟสเดียว ---\n"
        f"{table}\n"
        "แยกเฟสด้วยจุดประสงค์ ไม่ใช่คำกริยา: หยุดผู้โจมตีตอนนี้ (ชั่วคราว, เฉพาะจุดที่พบ) = Containment · "
        "ลบต้นตอหรือปิดช่องทางถาวร (ครอบคลุมทั้งระบบ) = Eradication · คืนระบบหรือยืนยันผล = Recovery\n"
        "งานของเฟสอื่นเขียนได้เฉพาะในรูป \"ยืนยันผล\" ห้ามสั่งทำซ้ำ\n"
        f"ข้อยกเว้นเดียว: chunk ใน KNOWLEDGE BASE ที่มีป้าย {EARLY_LABEL} คืองานที่ทีมอนุมัติให้ทำในเฟสนี้แม้ปกติอยู่เฟสอื่น "
        "ต้องเขียนเป็นขั้นตอนของเฟสนี้ตามเนื้อหา chunk นั้น (รวมเงื่อนไขว่าทำกับบัญชี/ระบบใด) และใส่เหตุผลสั้นๆ ไว้ในชื่อขั้นตอน\n"
        f"เฟสนี้ ({PHASE_NAMES[phase]}) เขียนได้: {own}\n"
        f"เฟสนี้ห้ามสั่งทำ: {others}"
    )


for _sec in SECTIONS:
    _sec["phase_rules"] = phase_rules_text(_sec["phase"])


# Sections ของ proactive playbook — 5 phase NIST IR Lifecycle ในมุมมอง "เชิงป้องกันล่วงหน้า"
# (องค์กรยังไม่ถูกโจมตี — เตรียมรับภัยคุกคามจากข่าวกรอง ไม่ใช่ตอบสนองเหตุที่เกิดแล้ว)
#
# ⚠️ field `phase` ใช้ค่าเดียวกับฝั่งเชิงรับ (preparation/detection_analysis/containment/eradication/recovery)
# เพราะเป็น metadata ที่ KB ใน ChromaDB ผูกไว้ — เปลี่ยนค่าแล้ว retrieval จะกรองไม่เจอเงียบ ๆ (HANDOFF.md §4.2)
# ดูสถานะ KB ของ 2 phase ใหม่ (preparation, detection_analysis) ในหมายเหตุ SECTIONS
# สิ่งที่ต่างจากฝั่งเชิงรับคือ heading + fill_instruction เท่านั้น (มุมมองเชิงป้องกัน ไม่ใช่ตอบสนองเหตุ)
PROACTIVE_SECTIONS = [
    {
        "phase": "preparation",
        "heading": "Part 1: Readiness & Asset Preparation",
        "fill_instruction": (
            # ไม่ให้ LLM เขียนคอลัมน์ผู้รับผิดชอบ — /playbooks/assemble เติมให้ท้ายตารางด้วย add_owner_column
            "สร้างตาราง Markdown คอลัมน์: | ขั้นตอน | การเตรียมการ | ผลลัพธ์ที่ต้องได้ |\n"
            "เนื้อหา: องค์กร**ยังไม่ถูกโจมตี** — การเตรียมความพร้อมเชิงรุกรับภัยคุกคามในข่าว: "
            "จัดทำ/ทบทวน asset inventory และ baseline ของระบบที่ภัยนี้มักเล็ง, ยืนยันว่ามี log/telemetry "
            "ที่จำเป็นต่อการตรวจจับ, เตรียมช่องทางสื่อสารและ escalation ก่อนภัยมาถึง"
        ),
    },
    {
        "phase": "detection_analysis",
        "heading": "Part 2: Risk Assessment & Threat Hunting",
        "fill_instruction": (
            "สร้างตาราง Markdown คอลัมน์: | สิ่งที่ต้องตรวจสอบ | วิธีตรวจสอบ/แหล่งข้อมูล | สิ่งที่บ่งชี้ว่ามีความเสี่ยง/ร่องรอย |\n"
            "เนื้อหา: ประเมินพื้นผิวโจมตี (attack surface) ขององค์กรเทียบกับภัยคุกคามในข่าว และ "
            "threat hunting เชิงรุกด้วย IoC ที่ให้มา (ip/domain/hash/CVE) เพื่อหาว่ามีร่องรอยหรือจุดเสี่ยงอยู่แล้วหรือไม่ "
            "— ยังไม่ยืนยันว่าถูกโจมตี เป็นการค้นหาเชิงป้องกัน · IoC ทุกตัวในส่วน IoCs ต้องมีแถวของตัวเอง 1 แถวต่อ 1 IoC "
            "(เขียนแถว IoC ก่อน แล้วตามด้วยแถวประเมินพื้นผิวโจมตีจาก KB) ถ้าไม่มี IoC ให้เขียนเฉพาะแถวจาก KB\n"
            "ห้ามมีใน Part นี้: มาตรการแก้ไขหรือปรับค่าระบบ (อยู่ใน Part 3/4) — แถวที่ไม่ใช่ IoC ต้องเป็นการตรวจหาร่องรอยหรือจุดเสี่ยง"
        ),
    },
    {
        "phase": "containment",
        "heading": "Part 3: Immediate Hardening",
        "fill_instruction": (
            # เดิมได้แต่ EDR/DLP ทั่วไปจาก M1040 ไม่มีงานที่ทำได้ทันทีจริง และไม่ใช้ IoC เลย (ทั้ง Gemini และ gpt-6-luna)
            "สร้างตาราง Markdown คอลัมน์: | ขั้นตอน | การกระทำ | ความเสี่ยง/ผลกระทบต่อการใช้งาน |\n"
            "เนื้อหา: มาตรการที่ทำได้ทันทีภายใน 24 ชั่วโมงโดยไม่ต้องรอโครงการใหญ่ — บล็อกหรือใส่ watchlist IoC ในส่วน IoCs "
            "(IP ที่ firewall, domain/hostname ที่ DNS/proxy) ทุกตัว ตัวละ 1 แถว, ตรวจและถอนสิทธิ์ที่เสี่ยงทันที, "
            "เปิด audit/telemetry ที่ยังขาด และเปิดกฎป้องกันในโหมด audit ก่อน — เชิงป้องกันล่วงหน้า ไม่ใช่การกักกันผู้โจมตี\n"
            "ห้ามมีใน Part นี้: โครงการ hardening ระยะยาวที่ต้องวางแผน/ทดสอบนาน (อยู่ใน Part 4)"
        ),
    },
    {
        "phase": "eradication",
        "heading": "Part 4: Vulnerability Remediation & Hardening",
        "fill_instruction": (
            "สร้างตาราง Markdown คอลัมน์: | ขั้นตอน | รายละเอียด | เกณฑ์ยืนยันว่าสำเร็จ |\n"
            "เนื้อหา: ขั้นตอนปิดช่องโหว่/จุดอ่อนที่ภัยคุกคามในข่าวใช้ (patch, นโยบายรหัสผ่าน, ปิด service, "
            "จำกัดสิทธิ์) เชิงป้องกันล่วงหน้า — ไม่ใช่การกำจัดผู้โจมตีที่เข้ามาแล้ว ถ้ามาตรการมีผลกระทบต่อผู้ใช้ให้ระบุไว้ในรายละเอียด\n"
            "ห้ามมีใน Part นี้: การบล็อก IoC (อยู่ใน Part 3)"
        ),
    },
    {
        "phase": "recovery",
        "heading": "Part 5: Detection Rules & Monitoring",
        "fill_instruction": (
            "สร้างตาราง Markdown คอลัมน์: | สิ่งที่ต้องเฝ้าระวัง | แหล่ง log/เครื่องมือ | เงื่อนไขการแจ้งเตือน |\n"
            "เนื้อหา: ข้อเสนอกฎตรวจจับ (detection rules) และการเฝ้าระวังต่อเนื่อง เพื่อให้ตรวจพบได้เร็ว"
            "หากภัยคุกคามตามข่าวมาถึงองค์กรจริง — เงื่อนไขการแจ้งเตือนต้องใช้เฉพาะ field ที่ log นั้นมีจริง "
            "ถ้าต้องใช้ข้อมูลที่ event นั้นไม่มี (เช่น IP ต้นทาง) ให้ระบุว่าต้องเชื่อมกับ event ตัวไหนตาม KB; "
            "IoC ใช้เป็นเงื่อนไขเสริม ไม่ใช่เงื่อนไขเดียว"
        ),
    },
]


@app.get("/template/sections", dependencies=[Depends(verify_key)])
def get_sections(pipeline: str = "reactive"):
    # ห่อด้วย key "sections" เพื่อให้ n8n Split Out node มี field ให้แตก
    # ?pipeline=proactive → sections ฝั่งเชิงรุก (default เดิม = reactive, ไม่กระทบ workflow เก่า)
    return {"sections": PROACTIVE_SECTIONS if pipeline == "proactive" else SECTIONS}


# ---------------------------------------------------------------- retrieve

class RetrieveRequest(BaseModel):
    phase: str
    technique_ids: list[str]
    query: str
    top_k: int = 5
    doc_types: list[str] | None = None  # None = ทุก doc_type; ใช้กรอง playbook/defense/mitre
    # None = ทุก stance; เชิงรุกส่ง ["proactive", "both"] เพื่อตัด chunk ที่ต้องมีเหตุเกิดก่อน (01_ingest.py SUB_STANCE_RE)
    stances: list[str] | None = None


@app.post("/retrieve", dependencies=[Depends(verify_key)])
def retrieve(req: RetrieveRequest):
    """
    Hybrid retrieval — ยกมาจาก query_rag() ใน 02_generate.py
      ชั้น 1: metadata pre-filter ด้วย phase (+ doc_type, stance ถ้าระบุ) (Chroma ทำ)
      ชั้น 2: technique post-filter แบบตระกูล (Python ทำ — เพราะ Chroma ใช้ $contains กับ array ไม่ได้)
      ไม่มี silent fallback: ถ้าไม่ match technique เลย คืน chunks ว่าง แล้วให้ธง ⚠️ ขึ้น

    จัดอันดับทั้ง pool ของ phase (ไม่ตัดที่ 30 อันดับก่อนกรอง technique เหมือนเดิม — เดิม chunk ที่ตรง technique
    แต่ความคล้ายอยู่อันดับ 31+ หลุดทั้งที่ KB มี จน playbook ขึ้น ⚠️ ผิด เช่น T1556 eradication, เล่ม 1 ปัญหาข้อ 1)
    แล้วเลือก top_k ตามลำดับ:
      1. ให้ทุก technique ที่ขอมี chunk อย่างน้อย 1 ชิ้น (alert ที่มีหลาย technique จะไม่ถูก technique เดียวกินทุกช่อง)
      2. เติมที่เหลือด้วย chunk exact/child ตามความคล้าย
      3. ถ้ายังไม่ครบ เติมด้วย chunk parent (ภาพรวมของ technique แม่) ตามความคล้าย
    missing_techniques = technique ที่ทั้ง pool ไม่มี chunk ในตระกูลเลย (KB ไม่มีจริง ไม่ใช่แค่ไม่ติด top_k)
    partial_techniques = technique ที่มีแค่ chunk ระดับ parent รองรับ (ไม่มีเนื้อหาเจาะจง)

    tier ตาม doc_type: ในแต่ละขั้นข้างบน chunk ของ playbook มาก่อน defense/mitre (KB_LONGTERM_PLAN.md W8)
    (ยังไม่ได้ติดธง grounding tier บน output — doc_type ใช้แค่จัดลำดับ)
    """
    collection = state["collection"]

    conditions: list[dict] = [{"phase": {"$eq": req.phase}}]
    if req.doc_types:
        conditions.append({"doc_type": {"$in": req.doc_types}})
    if req.stances:
        conditions.append({"stance": {"$in": req.stances}})
    where_clause: dict = conditions[0] if len(conditions) == 1 else {"$and": conditions}

    # ขนาด pool หลังกรอง metadata (หลักสิบ chunk ต่อ phase) — ดึงอันดับครบทั้ง pool ก่อนกรอง technique
    pool_size = len(collection.get(where=where_clause, include=[])["ids"])
    docs, metas = [], []
    if pool_size:
        results = collection.query(
            query_texts=[req.query],
            n_results=pool_size,
            where=where_clause,
            include=["documents", "metadatas"],
        )
        docs = results["documents"][0] if results["documents"] else []
        metas = results["metadatas"][0] if results["metadatas"] else []

    # candidate ทุกชิ้นในตระกูลของ technique ที่ขอ เรียงตามความคล้าย (ลำดับที่ Chroma คืนมา)
    candidates = []
    by_text: dict[str, dict] = {}
    req_subs = {t: [s for s in req.technique_ids if s.startswith(t + ".")] for t in req.technique_ids}
    for doc, meta in zip(docs, metas):
        chunk_techs = [t.strip() for t in meta.get("technique_ids", "").split(",") if t.strip()]
        kinds = {t: k for t in req.technique_ids if (k := technique_match(t, chunk_techs, req_subs[t]))}
        # ATT&CK ใช้ข้อความเดียวกันกับ technique แม่และ sub (เช่น M1040 ของ T1003 กับ T1003.001) — เก็บชิ้นแรก
        # (คล้ายสุด) ชิ้นเดียว แล้วรวมผลจับคู่ technique เข้าไป แทนที่จะให้ข้อความซ้ำกินที่ใน top_k
        if kinds and doc in by_text:
            prev = by_text[doc]
            for t, k in kinds.items():
                if prev["_kinds"].get(t) in (None, "parent"):
                    prev["_kinds"][t] = k
            if any(k != "parent" for k in prev["_kinds"].values()):
                prev["match"] = "specific"
            continue
        if kinds:
            candidates.append({
                "text": doc,
                "source_doc": meta.get("source_doc", "unknown"),
                "threat_name": meta.get("threat_name", ""),
                "doc_type": meta.get("doc_type", "playbook"),
                "technique_ids": chunk_techs,
                # ป้าย {early} ใน KB — Build Prompt ติดป้ายข้อยกเว้นเฟสให้ chunk นี้ (phase_rules_text อธิบายความหมาย)
                "early_action": bool(meta.get("early_action", False)),
                # chunk ที่ตรง technique ใดตัวหนึ่งแบบ exact/child ถือว่าเจาะจง แม้จะเป็น parent ของอีกตัว
                "match": "specific" if any(k != "parent" for k in kinds.values()) else "parent",
                "_kinds": kinds,
            })
            by_text[doc] = candidates[-1]

    # ลำดับพิจารณา: ชิ้นเจาะจงก่อนชิ้นภาพรวม และภายในแต่ละกลุ่ม playbook ก่อนเอกสารอื่น (ภายใน tier เรียงตามความคล้าย)
    # playbook เขียนจาก scenario จริงเป็นแหล่งหลักของเชิงรับ ส่วน defense เป็นแนวทางระดับ technique ที่เติมที่เหลือ
    # เดิมเรียงปนกันด้วยความคล้ายอย่างเดียว พอ playbook มี Sub ครบตามมาตรฐาน Sub ของ playbook เองถูก defense ที่เขียนกลางๆ
    # แย่งที่ (T1649: hardening ของ 09 ที่มี KB5014754 หลุด top 5 — KB_LONGTERM_PLAN.md W8)
    # เชิงรุกไม่มี playbook ใน pool (doc_types defense/mitre) ลำดับจึงเหมือนเดิม
    order = [i for match in ("specific", "parent") for tier in (True, False)
             for i, c in enumerate(candidates) if c["match"] == match and (c["doc_type"] == "playbook") == tier]

    chosen: list[int] = []
    for tech in req.technique_ids:  # 1. ทุก technique ได้อย่างน้อย 1 ชิ้น
        if len(chosen) >= req.top_k or any(tech in candidates[i]["_kinds"] for i in chosen):
            continue
        first = next((i for i in order if tech in candidates[i]["_kinds"]), None)
        if first is not None:
            chosen.append(first)
    for i in order:  # 2-3. เติมที่เหลือ
        if len(chosen) >= req.top_k:
            break
        if i not in chosen:
            chosen.append(i)
    # ส่งเข้า prompt ชิ้นเจาะจงก่อน แล้วเรียงตามความคล้ายเหมือนเดิม
    chosen.sort(key=order.index)

    covered = {t for c in candidates for t in c["_kinds"]}
    specific_covered = {t for c in candidates for t, k in c["_kinds"].items() if k != "parent"}
    chunks = [{k: v for k, v in candidates[i].items() if k != "_kinds"} for i in chosen]

    return {
        "phase": req.phase,
        "chunks": chunks,
        "matched_techniques": sorted(covered),
        "missing_techniques": [t for t in req.technique_ids if t not in covered],
        "partial_techniques": [t for t in req.technique_ids if t in covered and t not in specific_covered],
        "pool_size": pool_size,
        "fallback_used": False,
    }


# ---------------------------------------------------------------- severity (NCSC + Escalation Matrix)

# Rubric adapted จาก NCSC "Categorising UK cyber incidents" ลงมาระดับองค์กร
# (ต้นฉบับ NCSC มองระดับประเทศ C1-C2 — องค์กรเดี่ยวไม่มีทางถึงระดับนั้นจริง)
# อ้างอิงเกณฑ์เต็มใน study/03-ncsc-categorisation.md ของทีม
#
# ทำไมเป็น deterministic Python แทน "LLM node" ตามที่ ARCHITECTURE.md §2 ขั้นที่ 5 เขียนไว้:
# การตัดสิน category/escalation กระทบว่าใครถูกปลุกกลางดึกและ SLA เท่าไหร่ — ให้ LLM ตัดสินเอง
# มีความเสี่ยง hallucination ในจุดที่ผลกระทบสูงสุดของระบบ จึงย้าย logic นี้มาเป็นโค้ดที่ unit
# test ได้ ตรงกับหลักการที่ HANDOFF.md §4 ยึดอยู่แล้ว (logic ความปลอดภัยต้องอยู่ FastAPI ไม่ใช่
# ให้ LLM ตัดสินเอง) — ควรคุยกับทีม/อาจารย์ว่ายอมรับการเบี่ยงจากถ้อยคำเดิมใน ARCHITECTURE.md นี้ไหม

NCSC_LABELS = {
    "C2": "Highly Significant",
    "C3": "Significant",
    "C4": "Substantial",
    "C5": "Moderate",
    "C6": "Localised",
}

# จาก study/04-escalation-matrix-nist.md — ตัวเลข SLA เป็นค่าตั้งต้น ต้องยืนยันกับทีม/อาจารย์
ESCALATION_TABLE = {
    "C2": {"owner": "Incident Commander", "tier": 3, "sla_minutes": 15},
    "C3": {"owner": "Tier 2 (Incident Responder)", "tier": 2, "sla_minutes": 30},
    "C4": {"owner": "Tier 2 (Incident Responder)", "tier": 2, "sla_minutes": 60},
    "C5": {"owner": "Tier 1 (Triage Analyst)", "tier": 1, "sla_minutes": 240},
    "C6": {"owner": "Tier 1 (Triage Analyst)", "tier": 1, "sla_minutes": 1440},
}


class SeverityAssessRequest(BaseModel):
    account_privilege: str  # "domain_admin" | "privileged" | "standard" | "unknown"
    attack_success: bool = False  # มี event ล็อกอินสำเร็จ (เช่น 4624) จาก IP/บัญชีเดียวกันหรือไม่
    distinct_accounts: int = 1  # >1 = เข้าข่าย spraying/ขอบเขตกว้าง
    # ค่าจริงมาจาก POST /cti/enrich (n8n node "CTI Enrichment" เรียกก่อนแล้วส่งต่อมา)
    # "unknown" เกิดได้เมื่อ private IP / ไม่มี IP / ไม่ได้ตั้ง VT+AbuseIPDB key
    cti_verdict: str = "unknown"  # "malicious" | "suspicious" | "clean" | "unknown"


@app.post("/assess/severity", dependencies=[Depends(verify_key)])
def assess_severity(req: SeverityAssessRequest):
    """
    ตัดสิน NCSC category + Escalation Matrix แบบ rubric ตายตัว (ดู study/03, study/04)
    กติกา fail-safe: ข้อมูลไม่พอ/ไม่ชัดเจน -> เลือก category ที่สูงกว่าไว้ก่อนเสมอ
    """
    priv = req.account_privilege.lower()
    is_domain_admin = priv == "domain_admin"
    is_privileged = priv in ("domain_admin", "privileged")
    multi_account = req.distinct_accounts > 1

    # "unknown" (CTI ยังไม่ต่อจริง) ถือเป็นระดับกลาง ไม่ใช่ "clean" — กันประเมินต่ำเกินจริง
    verdict = req.cti_verdict.lower()
    is_bad = verdict in ("malicious", "suspicious", "unknown")
    is_malicious = verdict in ("malicious", "unknown")

    reasons = [
        f"account_privilege={req.account_privilege}",
        f"cti_verdict={req.cti_verdict}",
        f"attack_success={req.attack_success}",
        f"distinct_accounts={req.distinct_accounts}",
    ]
    if verdict == "unknown":
        reasons.append("⚠️ CTI enrichment ยังไม่ต่อจริง — ตีความ unknown เป็นระดับกลางเพื่อความปลอดภัย")

    if req.attack_success and is_privileged:
        category = "C2"
    elif is_domain_admin and is_malicious:
        category = "C3"
    elif req.attack_success and not is_privileged:
        category = "C3"
    elif is_privileged and is_bad:
        category = "C4"
    elif multi_account and is_bad:
        category = "C4"
    elif is_bad:
        category = "C5"
    else:
        category = "C6"

    esc = ESCALATION_TABLE[category]
    return {
        "ncsc_category": category,
        "category_name": NCSC_LABELS[category],
        "rationale": "; ".join(reasons),
        "escalation_owner": esc["owner"],
        "escalation_tier": esc["tier"],
        "sla_minutes": esc["sla_minutes"],
    }


# ---------------------------------------------------------------- assemble

class Section(BaseModel):
    phase: str
    heading: str
    content: str


class NcscAssessment(BaseModel):
    ncsc_category: str
    category_name: str
    rationale: str
    escalation_owner: str
    escalation_tier: int
    sla_minutes: int


class CtiResult(BaseModel):
    ip: str
    cti_verdict: str
    reason: str
    virustotal: dict | None = None
    abuseipdb: dict | None = None


class AssembleRequest(BaseModel):
    threat_name: str
    technique_ids: list[str]
    severity: str = "medium"
    alert: dict = {}
    sections: list[Section]
    missing_techniques: list[str] = []
    # technique ที่ KB มีแค่เนื้อหาระดับ technique แม่ (เช่นขอ T1078.002 ได้แค่ chunk T1078) — จาก /retrieve
    partial_techniques: list[str] = []
    # ผล /retrieve ราย phase [{phase, missing_techniques, partial_techniques}] จาก node Aggregate Sections
    # มีแล้วธง coverage จะบอกได้ว่าขาดที่ phase ไหน (ไม่มี = workflow เก่า แสดงแบบรวมทั้งใบเหมือนเดิม)
    coverage: list[dict] = []
    fallback_used: bool = False
    job_id: str | None = None
    ncsc: NcscAssessment | None = None  # ผลจาก POST /assess/severity — None ถ้ายังไม่เรียก
    cti: CtiResult | None = None  # ผลจาก POST /cti/enrich — None ถ้ายังไม่เรียก
    # ⭐ ฝั่งเชิงรุก (Pipeline 2) — reactive เดิมไม่ต้องส่ง 3 field นี้ พฤติกรรมเดิมไม่เปลี่ยน
    playbook_type: str = "reactive"  # "reactive" | "proactive" — เปลี่ยนหัวเอกสาร
    intel_source: dict | None = None  # {feed, title, link, published} จาก IntelRecord
    iocs: dict | None = None  # {ips, hashes, domains, cves} — แสดงเป็นตาราง IoC (defang ก่อนเสมอ)


# ---------------------------------------------------------------- step owner (Escalation Matrix รายขั้นตอน)

# ตาราง "ขั้นตอนประเภทนี้ ใครลงมือ (R) / ใครอนุมัติ (A) / ติดขัดแล้ว escalate ไปหาใคร" — ต่อยอดจาก ESCALATION_TABLE
# (ตัวนั้นบอกระดับทั้งเคสว่าใครถูกปลุก ตัวนี้บอกระดับขั้นตอน เช่น isolate network → Infrastructure / Network Team)
#
# ทำไม deterministic แทนให้ LLM เติมคอลัมน์ผู้รับผิดชอบเอง: เหตุผลเดียวกับ HANDOFF.md §4.6 — ระบุทีมผิด
# = งาน containment ตกหล่นระหว่างทีมจริง จึงจับคู่ด้วย keyword ที่ตรวจสอบ/test ได้ และถ้าจับไม่ได้ให้ขึ้น
# ⚠️ ยังไม่ระบุ ไม่เดาทีมให้ (หลักเดียวกับ no silent fallback §4.3)
#
# ⚠️ ชื่อทีมเป็นค่าตั้งต้น — ต้องปรับให้ตรงโครงสร้างองค์กรจริง/ยืนยันกับทีม-อาจารย์ (เหมือน SLA ใน ESCALATION_TABLE)
# ลำดับใน list = ลำดับความสำคัญ: แถวที่ match หลายหมวด ใช้หมวดแรกเป็นผู้รับผิดชอบหลัก ที่เหลือเป็นผู้ร่วมดำเนินการ
STEP_OWNER_MATRIX = [
    {
        "key": "network_isolation",
        "label": "แยกเครื่อง/กักกันออกจากเครือข่าย (isolate, VLAN กักกัน)",
        "keywords": ["isolate", "isolated", "isolation", "vlan", "quarantine", "network adapter",
                     "กักกัน", "แยกเครื่อง", "ตัดเครือข่าย", "ตัดการเชื่อมต่อ", "ออกจากเครือข่าย"],
        "responsible": "Infrastructure / Network Team",
        "approver": "Incident Commander",
        "escalate_to": "Infrastructure Manager",
    },
    {
        "key": "perimeter_block",
        "label": "บล็อก IP/พอร์ต/ช่องทางเข้าที่ firewall, WAF, VPN",
        "keywords": ["firewall", "block ip", "block source", "waf", "geo-block", "geo-blocking", "reverse proxy",
                     "port", "3389", "smb", "vpn", "rdp gateway", "jump host", "บล็อก", "ไฟร์วอลล์", "พอร์ต"],
        "responsible": "Infrastructure / Network Team",
        "approver": "Tier 2 (Incident Responder)",
        "escalate_to": "Incident Commander",
    },
    {
        "key": "communication",
        "label": "สื่อสารผู้บริหาร/ฝ่ายกฎหมาย/หน่วยงานภายนอก",
        "keywords": ["ciso", "executive", "legal", "pdpa", "breach notification", "isp",
                     "ผู้บริหาร", "กฎหมาย", "สื่อสาร", "หน่วยงานกำกับ"],
        "responsible": "Incident Commander",
        "approver": "CISO",
        "escalate_to": "ผู้บริหารระดับสูง / Legal",
    },
    {
        "key": "evidence",
        "label": "เก็บรักษาหลักฐาน (log, memory dump, chain of custody)",
        "keywords": ["evidence", "forensic", "memory dump", "chain of custody", "export", "wevtutil", "winpmem",
                     "screenshot", "หลักฐาน"],
        "responsible": "Forensic Analyst",
        "approver": "Incident Commander",
        "escalate_to": "Legal / Compliance",
    },
    {
        "key": "endpoint",
        "label": "กำจัดมัลแวร์/process/persistence บนเครื่อง",
        "keywords": ["process", "malware", "edr", "antivirus", "defender", "scan", "scheduled task", "registry",
                     "run key", "persistence", "backdoor", "startup", "local user", "authorized_keys", "sudoers",
                     "payload", "rootkit", "มัลแวร์", "สแกน"],
        "responsible": "Endpoint / System Admin",
        "approver": "Tier 2 (Incident Responder)",
        "escalate_to": "Incident Commander",
    },
    {
        "key": "identity",
        "label": "จัดการบัญชี/รหัสผ่าน/สิทธิ์/session (AD, IAM)",
        "keywords": ["account", "password", "credential", "lockout", "unlock", "disable-adaccount", "mfa", "krbtgt",
                     "kerberos", "session", "token", "active directory", "protected users", "laps", "privileged",
                     "ntlm", "บัญชี", "รหัสผ่าน", "สิทธิ์"],
        "responsible": "IAM / Active Directory Admin",
        "approver": "Incident Commander",
        "escalate_to": "IT Security Manager",
    },
    {
        "key": "patching",
        "label": "แพตช์/ปรับคอนฟิก/hardening ระบบ",
        "keywords": ["patch", "update", "upgrade", "kb", "cve", "group policy", "gpo", "credential guard", "wdigest",
                     "nla", "configuration", "config", "hardening", "install", "deploy",
                     "อัปเดต", "แพตช์", "ติดตั้ง", "ช่องโหว่", "ปรับค่า"],
        "responsible": "System Admin / Infrastructure Team",
        "approver": "Change Advisory Board (CAB)",
        "escalate_to": "IT Manager",
    },
    {
        "key": "service_restoration",
        "label": "คืนระบบ/แจ้งผู้ใช้และเจ้าของระบบ",
        "keywords": ["application owner", "help desk", "helpdesk", "restore", "restoration", "business",
                     "คืนระบบ", "กลับมาใช้งาน", "เจ้าของระบบ", "ผู้ใช้งาน"],
        "responsible": "Application Owner + Help Desk",
        "approver": "Incident Commander",
        "escalate_to": "IT Manager",
    },
    {
        "key": "detection",
        "label": "เฝ้าระวัง/ตรวจ log/threat hunting/กฎตรวจจับ",
        "keywords": ["siem", "monitor", "monitoring", "alert", "rule", "hunt", "hunting", "log", "ioc", "dashboard",
                     "baseline", "event", "sysmon", "wazuh", "telemetry", "เฝ้าระวัง", "ตรวจจับ", "แจ้งเตือน"],
        "responsible": "Tier 1 (Triage Analyst)",
        "approver": "Tier 2 (Incident Responder)",
        "escalate_to": "Incident Commander",
    },
]


def _keyword_pattern(kw: str) -> re.Pattern:
    # keyword อังกฤษต้องตรงทั้งคำ (กัน "port" ไป match "report", "log" ไป match "login")
    # ส่วนภาษาไทยไม่มีช่องว่างคั่นคำ จึงใช้ substring ธรรมดา
    if re.fullmatch(r"[a-z0-9 ._/-]+", kw):
        return re.compile(rf"(?<![a-z0-9]){re.escape(kw)}(?:s|es)?(?![a-z0-9])")
    return re.compile(re.escape(kw))


_STEP_OWNER_PATTERNS = {e["key"]: [_keyword_pattern(k) for k in e["keywords"]] for e in STEP_OWNER_MATRIX}
_TABLE_SEP_RE = re.compile(r"^\|?\s*:?-{2,}:?\s*(\|\s*:?-{2,}:?\s*)*\|?$")


def match_step_owner(text: str) -> list[dict]:
    """คืนหมวดใน STEP_OWNER_MATRIX ที่ข้อความขั้นตอน match (เรียงตามลำดับความสำคัญ) — ว่าง = ไม่รู้ว่าใครทำ"""
    t = text.lower()
    return [e for e in STEP_OWNER_MATRIX if any(p.search(t) for p in _STEP_OWNER_PATTERNS[e["key"]])]


def _table_rows(content: str) -> list[list[str]]:
    """ดึงแถวข้อมูลจากตาราง Markdown ที่ LLM เขียน (ข้ามหัวตาราง + เส้นคั่น + คอลัมน์เลขลำดับ)"""
    lines = [line.strip() for line in content.splitlines()]
    rows = []
    for i, line in enumerate(lines):
        if not line.startswith("|") or _TABLE_SEP_RE.match(line):
            continue
        if i + 1 < len(lines) and _TABLE_SEP_RE.match(lines[i + 1]):
            continue  # แถวหัวตาราง
        cells = [c.strip() for c in line.strip("|").split("|")]
        cells = [c for c in cells if c and not re.fullmatch(r"\d+\.?", c)]
        if cells:
            rows.append(cells)
    return rows


def _short_cell(text: str, limit: int = 80) -> str:
    s = re.sub(r"\s+", " ", text.replace("**", "")).strip()
    return s if len(s) <= limit else s[: limit - 1] + "…"


def _row_owners(cells: list[str]) -> tuple[dict | None, list[str]]:
    """คืน (หมวดผู้รับผิดชอบหลัก, ทีมร่วมดำเนินการ) ของแถวตาราง — (None, []) = จับคู่ไม่ได้"""
    # จับคู่เฉพาะ 2 คอลัมน์แรก (ขั้นตอน + การกระทำ) — คอลัมน์หลังเป็นความเสี่ยง/เกณฑ์ยืนยัน
    # มักมีคำอย่าง "ผู้ใช้งาน"/"log" ที่จะดึงทีมผิดเข้ามา
    matches = match_step_owner(" ".join(cells[:2]))
    if not matches:
        return None, []
    primary = matches[0]
    co = list(dict.fromkeys(m["responsible"] for m in matches[1:] if m["responsible"] != primary["responsible"]))
    return primary, co


def _team_scope_table() -> list[str]:
    return [
        "| ประเภทขั้นตอน | ผู้รับผิดชอบ (R) | ผู้อนุมัติ (A) | Escalate ไปที่ |",
        "|---|---|---|---|",
        *(f"| {e['label']} | {e['responsible']} | {e['approver']} | {e['escalate_to']} |" for e in STEP_OWNER_MATRIX),
        "",
    ]


def add_owner_column(content: str) -> str:
    """เติมคอลัมน์ "ผู้รับผิดชอบ" ท้ายทุกตารางใน section (ใช้ฝั่งเชิงรุก) — จับคู่ด้วยกฎเดียวกับ Escalation Matrix เชิงรับ"""
    lines = content.splitlines()
    out = []
    in_table = False
    for i, line in enumerate(lines):
        s = line.strip()
        if not s.startswith("|"):
            in_table = False
            out.append(line)
            continue
        body = s[:-1].rstrip() if s.endswith("|") else s
        if _TABLE_SEP_RE.match(s):
            out.append(f"{body}|---|")
        elif i + 1 < len(lines) and _TABLE_SEP_RE.match(lines[i + 1].strip()):
            in_table = True  # แถวหัวตาราง
            out.append(f"{body} | ผู้รับผิดชอบ |")
        elif in_table:
            cells = [c.strip() for c in s.strip("|").split("|")]
            cells = [c for c in cells if c and not re.fullmatch(r"\d+\.?", c)]
            primary, co = _row_owners(cells)
            owner = " + ".join([primary["responsible"], *co]) if primary else "⚠️ ยังไม่ระบุ — ต้องมอบหมาย"
            out.append(f"{body} | {owner} |")
        else:
            out.append(line)
    return "\n".join(out)


def build_step_escalation_matrix(sections: list[Section], ncsc: NcscAssessment | None) -> list[str]:
    """ประกอบหัวข้อ Escalation Matrix รายขั้นตอน (markdown lines) จากแถวตารางใน section ที่ LLM เขียน"""
    rows = []
    for sec in sections:
        for cells in _table_rows(sec.content):
            primary, co = _row_owners(cells)
            step = _short_cell(cells[0])
            if not primary:
                rows.append(f"| {sec.heading} | {step} | ⚠️ ยังไม่ระบุ — Incident Commander มอบหมาย | - | Incident Commander | - |")
                continue
            rows.append(
                f"| {sec.heading} | {step} | {primary['responsible']} | {', '.join(co) or '-'} | "
                f"{primary['approver']} | {primary['escalate_to']} |"
            )

    if not rows:
        return []

    lines = [
        "## Escalation Matrix รายขั้นตอน (ผู้รับผิดชอบแต่ละขั้นตอน)",
        "",
        "> จับคู่ขั้นตอนกับทีมด้วยกฎตายตัว (ไม่ใช่ LLM) — แถวที่ขึ้น ⚠️ ต้องให้ Incident Commander มอบหมายก่อนเริ่มงาน",
        "",
    ]
    if ncsc:
        lines += [
            f"> ถ้าทีมผู้รับผิดชอบดำเนินการไม่ได้ภายใน SLA {ncsc.sla_minutes} นาที ({ncsc.ncsc_category}) "
            f"ให้ escalate ไปที่ผู้ในคอลัมน์ Escalate และแจ้ง {ncsc.escalation_owner}",
            "",
        ]
    lines += [
        "| Phase | ขั้นตอน | ผู้รับผิดชอบหลัก (R) | ร่วมดำเนินการ | ผู้อนุมัติ (A) | Escalate ไปที่ |",
        "|---|---|---|---|---|---|",
        *rows,
        "",
        "### ขอบเขตความรับผิดชอบของแต่ละทีม",
        "",
        *_team_scope_table(),
    ]
    return lines


# ตัวอักษรที่เนื้อหา playbook ควรมี: ไทย + ละติน (ตัวเลข สัญลักษณ์ และ emoji ไม่ใช่ตัวอักษร จึงผ่านอยู่แล้ว)
# Gemini พิมพ์คำเพี้ยนที่มีอักษรระบบอื่นปนแทบทุกรอบ เช่น "นظอเรนซิก" (อาหรับ), "เอ็นㄷพ้อยท์" (เกาหลี)
# (เล่ม 1 ปัญหาข้อ 9, HANDOFF §0.6(ข) ข้อ 3) — ตรวจแล้วขึ้นธงให้ reviewer เท่านั้น ไม่แก้ข้อความเอง
_ALLOWED_LETTER_NAMES = ("LATIN", "THAI", "COMBINING", "VARIATION SELECTOR", "MICRO SIGN")


def find_foreign_script(text: str, context: int = 12) -> list[str]:
    """คืนข้อความรอบตัวอักษรที่ไม่ใช่ไทย/ละติน (ไม่ซ้ำ) เพื่อแสดงให้ reviewer เห็นว่าผิดตรงไหน"""
    spans: list[list[int]] = []
    for i, ch in enumerate(text):
        if unicodedata.category(ch)[0] in "LM" and not unicodedata.name(ch, "").startswith(_ALLOWED_LETTER_NAMES):
            if spans and i - spans[-1][1] <= 1:
                spans[-1][1] = i
            else:
                spans.append([i, i])
    found: list[str] = []
    for start, end in spans:
        snippet = text[max(0, start - context): end + 1 + context]
        snippet = re.sub(r"\s+", " ", snippet.replace("|", " ").replace("`", "'")).strip()
        if snippet not in found:
            found.append(snippet)
    return found


@app.post("/playbooks/assemble", dependencies=[Depends(verify_key)])
def assemble(req: AssembleRequest):
    if req.playbook_type == "proactive":
        parts = [f"# 📡 Proactive Defense Playbook: {req.threat_name}", ""]
    else:
        parts = [f"# 🛡️ Incident Response Playbook: {req.threat_name}", ""]

    if req.coverage:
        # ระบุราย phase — เดิมรวมทั้งใบ technique ที่ขาดแค่ phase เดียวก็ขึ้นเหมือนไม่มีข้อมูลทั้ง playbook
        heading_of = {s.phase: s.heading for s in req.sections}

        def by_tech(key: str) -> dict[str, list[str]]:
            found: dict[str, list[str]] = {}
            for cov in req.coverage:
                for t in cov.get(key) or []:
                    found.setdefault(t, []).append(heading_of.get(cov.get("phase"), cov.get("phase", "?")))
            return found

        missing_at, partial_at = by_tech("missing_techniques"), by_tech("partial_techniques")
    else:
        missing_at = {t: [] for t in req.missing_techniques}
        partial_at = {t: [] for t in req.partial_techniques if t not in req.missing_techniques}

    def where(phases: list[str]) -> str:
        return f" — ใน {', '.join(phases)}" if phases else ""

    if missing_at:
        parts += [
            "> [!WARNING]",
            "> **⚠️ Knowledge Coverage Warning**",
            *[f"> ไม่พบขั้นตอนรองรับ technique: {t}{where(p)}" for t, p in missing_at.items()],
            "> เนื้อหาส่วนที่เกี่ยวข้องอาจไม่มีข้อมูลจริงรองรับ — ต้องผ่านการตรวจสอบโดย analyst",
            "",
        ]
    if partial_at:
        parts += [
            "> [!WARNING]",
            "> **⚠️ Knowledge Coverage: ครอบคลุมบางส่วน**",
            *[f"> KB ไม่มีเนื้อหาเจาะจงของ technique: {t} ใช้แนวทางของ technique แม่แทน{where(p)}" for t, p in partial_at.items()],
            "> ต้องตรวจว่ามาตรการใช้กับ sub-technique นี้ได้จริงก่อนอนุมัติ",
            "",
        ]

    script_warnings = [
        {"section": sec.heading, "text": snippet}
        for sec in req.sections
        for snippet in find_foreign_script(sec.content)
    ]
    if script_warnings:
        parts += [
            "> [!WARNING]",
            "> **⚠️ พบตัวอักษรภาษาอื่นปนในเนื้อหาที่ LLM เขียน** — ระบบไม่แก้ให้ ต้องตรวจและแก้ก่อนอนุมัติ",
            *[f"> - {w['section']}: `{w['text']}`" for w in script_warnings],
            "",
        ]

    parts += [
        "> [!CAUTION]",
        "> **สถานะ: DRAFT** — ยังไม่ผ่าน human review ห้ามนำไปใช้จริงก่อนได้รับการอนุมัติ",
        "",
        # ฝั่งเชิงรุกไม่มี alert — หัวข้อ "Alert Context" จะทำให้เข้าใจผิดว่าเกิดเหตุแล้ว
        "## Threat Summary" if req.playbook_type == "proactive" else "## Alert Context",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Threat | {req.threat_name} |",
        f"| Severity | {req.severity} |",
        f"| Techniques | {', '.join(req.technique_ids)} |",
    ]
    for k, v in req.alert.items():
        parts.append(f"| {k} | {v} |")
    parts.append("")

    if req.intel_source:
        s = req.intel_source
        parts += [
            "## Threat Intelligence Source",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| Feed | {s.get('feed', '-')} |",
            f"| Title | {s.get('title', '-')} |",
            f"| Link | {s.get('link', '-')} |",
            f"| Published | {s.get('published', '-')} |",
            "",
        ]

    if req.iocs:
        # แสดง IoC แบบ defang เสมอ — เอกสารนี้ถูกส่งต่อหลายมือ กันคนเผลอคลิก/เครื่องมือ auto-link
        parts += [
            "## IoC Table (Indicators of Compromise)",
            "",
            "| Type | Indicator (defanged) |",
            "|---|---|",
        ]
        for ip in req.iocs.get("ips", []):
            parts.append(f"| IP | {defang(ip)} |")
        for domain in req.iocs.get("domains", []):
            parts.append(f"| Domain | {defang(domain)} |")
        for h in req.iocs.get("hashes", []):
            parts.append(f"| Hash | {h} |")
        for cve in req.iocs.get("cves", []):
            parts.append(f"| CVE | {cve} |")
        parts.append("")

    if req.cti:
        c = req.cti
        vt_mal = (c.virustotal or {}).get("malicious", "-") if c.virustotal else "-"
        abuse_score = (c.abuseipdb or {}).get("score", "-") if c.abuseipdb else "-"
        parts += [
            "## CTI Enrichment (Threat Intelligence)",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| Source IP | {c.ip} |",
            f"| Verdict | {c.cti_verdict} |",
            f"| VirusTotal malicious | {vt_mal} |",
            f"| AbuseIPDB score | {abuse_score} |",
            f"| หมายเหตุ | {c.reason} |",
            "",
        ]

    if req.ncsc:
        n = req.ncsc
        parts += [
            "## NCSC Categorisation & Escalation Matrix",
            "",
            "| Field | Value |",
            "|---|---|",
            f"| NCSC Category | {n.ncsc_category} — {n.category_name} |",
            f"| Rationale | {n.rationale} |",
            f"| Escalation Owner | {n.escalation_owner} |",
            f"| Escalation Tier | {n.escalation_tier} |",
            f"| SLA | {n.sla_minutes} นาที |",
            "",
        ]

    if req.playbook_type == "proactive":
        # เชิงรุก: ผู้รับผิดชอบเป็นคอลัมน์สุดท้ายของตารางแต่ละ phase แทนตาราง matrix แยก
        # ส่วนผู้อนุมัติ/escalate อยู่ในตารางขอบเขตทีมท้ายเอกสาร (ไม่มี NCSC/SLA เพราะยังไม่เกิดเหตุ)
        for sec in req.sections:
            parts += [f"## {sec.heading}", "", add_owner_column(sec.content), ""]
        parts += [
            "## Escalation Matrix (ขอบเขตความรับผิดชอบของแต่ละทีม)",
            "",
            "> คอลัมน์ผู้รับผิดชอบในแต่ละ phase จับคู่ด้วยกฎตายตัว (ไม่ใช่ LLM) — แถวที่ขึ้น ⚠️ ต้องมอบหมายทีมก่อนเริ่มงาน; "
            "ติดขัดให้ escalate ตามตารางนี้",
            "",
            *_team_scope_table(),
        ]
    else:
        for sec in req.sections:
            parts += [f"## {sec.heading}", "", sec.content, ""]
        parts += build_step_escalation_matrix(req.sections, req.ncsc)

    return {"markdown": "\n".join(parts), "script_warnings": script_warnings}


# ---------------------------------------------------------------- store

_STORE: dict = {}


def dedup_key(technique_ids: list[str], threat_name: str) -> str:
    norm = re.sub(r"\W+", "_", threat_name.lower())
    return f"{'_'.join(sorted(technique_ids))}::{norm}"


class SavePlaybook(BaseModel):
    threat_name: str
    technique_ids: list[str]
    severity: str = "medium"
    status: str = "draft"
    markdown: str
    missing_techniques: list[str] = []
    job_id: str | None = None
    ncsc_category: str | None = None
    escalation_tier: int | None = None
    case_id: str | None = None  # เชื่อมกลับไป CaseRecord จาก /alerts/ingest (ถ้ามี)


@app.get("/playbooks/lookup", dependencies=[Depends(verify_key)])
def lookup(technique_ids: str, threat_name: str):
    key = dedup_key(technique_ids.split(","), threat_name)
    pb = _STORE.get(key)
    return {"status": pb["status"] if pb else "none", "playbook": pb}


@app.post("/playbooks", dependencies=[Depends(verify_key)])
def save_playbook(req: SavePlaybook):
    key = dedup_key(req.technique_ids, req.threat_name)
    _STORE[key] = req.model_dump()
    return {"playbook_id": key, "status": req.status}


# ---------------------------------------------------------------- notification messages (ARCHITECTURE.md §5 Output & Notification)

# สร้าง "ข้อความแจ้งเตือน" 2 ฉบับจากผลลัพธ์ปลายเส้น — ผู้บริหาร (ไม่มีศัพท์เทคนิค) กับฝ่ายไอที/SOC
# (เทคนิคเต็ม + IoC defanged) — เป็น deterministic template ใน FastAPI ไม่ใช่ LLM ด้วยเหตุผลเดียวกับ
# NCSC (§4.6 ใน HANDOFF.md): ข้อความแจ้งเตือนคือสิ่งที่คนอ่านแล้วตัดสินใจ ห้ามมีโอกาส hallucinate
#
# ⚠️ ยังไม่ส่งเข้า Teams/LINE จริง (ช่องทางยังไม่ตัดสินใจ — LINE Notify ปิดบริการแล้ว) — endpoint นี้
# คืน "ตัวข้อความพร้อมส่ง" ให้ n8n เอาไปต่อกับ channel node ทีหลังได้เลยโดยไม่ต้องแก้ logic


class NotifyRequest(BaseModel):
    pipeline: str = "reactive"  # "reactive" | "proactive"
    threat_name: str
    technique_ids: list[str] = []
    playbook_id: str | None = None
    ref_id: str | None = None  # case_id (เชิงรับ) หรือ intel_id (เชิงรุก)
    severity: str | None = None
    ncsc: NcscAssessment | None = None  # เชิงรับ — มีผล NCSC/Escalation
    missing_techniques: list[str] = []
    iocs: dict | None = None  # เชิงรุก — {ips, hashes, domains, cves}
    source: dict | None = None  # เชิงรุก — {feed, title, link}


@app.post("/notify/messages", dependencies=[Depends(verify_key)])
def notify_messages(req: NotifyRequest):
    proactive = req.pipeline == "proactive"

    # ---------- ข้อความผู้บริหาร: สั้น ไม่มีศัพท์เทคนิค/IoC บอกผลกระทบ+สถานะ+สิ่งที่ต้องการ ----------
    exec_lines = ["📢 สรุปสถานการณ์ความมั่นคงปลอดภัยไซเบอร์ (สำหรับผู้บริหาร)", ""]
    exec_lines.append(f"เรื่อง: {req.threat_name}")

    if proactive:
        feed = (req.source or {}).get("feed", "แหล่งข่าวกรองภัยคุกคาม")
        exec_lines += [
            "ประเภท: การแจ้งเตือนเชิงรุกจากข่าวกรองภัยคุกคาม (ยังไม่พบการโจมตีในระบบขององค์กร)",
            f"ที่มา: รายงานสาธารณะจาก {feed}",
            "",
            "สถานการณ์: มีรายงานภัยคุกคามใหม่ที่อาจส่งผลกระทบต่อระบบขององค์กร "
            "ทีมความปลอดภัยได้จัดทำแผนป้องกันล่วงหน้า (ฉบับร่าง) เรียบร้อยแล้ว "
            "ขณะนี้อยู่ระหว่างการตรวจสอบยืนยันโดยนักวิเคราะห์ก่อนดำเนินการจริง",
            "",
            "สิ่งที่ต้องการจากท่าน: รับทราบสถานการณ์ — หากการปิดช่องโหว่ต้องหยุดระบบชั่วคราว "
            "ทีมจะเสนอขออนุมัติเป็นลำดับถัดไป",
        ]
    else:
        level_text = (
            f"{req.ncsc.ncsc_category} ({req.ncsc.category_name}) — ผู้รับผิดชอบ: {req.ncsc.escalation_owner}, "
            f"กรอบเวลาตอบสนอง {req.ncsc.sla_minutes} นาที"
            if req.ncsc
            else (req.severity or "อยู่ระหว่างประเมิน")
        )
        exec_lines += [
            "ประเภท: การแจ้งเตือนจากระบบเฝ้าระวัง (ตรวจพบความพยายามโจมตีจริง)",
            f"ระดับความรุนแรง: {level_text}",
            "",
            "สถานการณ์: ระบบเฝ้าระวังตรวจพบความพยายามโจมตีต่อระบบขององค์กร "
            "ทีมความปลอดภัยได้รับแจ้งตามลำดับขั้นแล้ว และมีแผนรับมือ (ฉบับร่าง) พร้อมใช้งาน "
            "อยู่ระหว่างการตรวจสอบยืนยันโดยนักวิเคราะห์",
            "",
            "สิ่งที่ต้องการจากท่าน: รับทราบสถานการณ์ — หากยืนยันว่าเป็นเหตุการณ์จริงและลุกลาม "
            "ทีมจะรายงานเพิ่มเติมพร้อมคำขออนุมัติมาตรการที่กระทบผู้ใช้งาน",
        ]

    exec_lines += ["", "— ข้อความนี้สร้างโดยระบบ Omnissiah (อัตโนมัติ) ยืนยันข้อมูลกับทีม SOC ก่อนตัดสินใจสำคัญ"]

    # ---------- ข้อความฝ่ายไอที/SOC: เทคนิคเต็ม + IoC defanged + ขั้นตอนถัดไปชัดเจน ----------
    it_lines = ["🔧 แจ้งฝ่ายไอที / SOC — มีงานต้องดำเนินการ", ""]
    it_lines.append(f"Threat: {req.threat_name}")
    it_lines.append(f"Pipeline: {'เชิงรุก (proactive — จากข่าวกรอง ยังไม่เกิดเหตุ)' if proactive else 'เชิงรับ (reactive — ตรวจพบจาก SIEM)'}")
    if req.technique_ids:
        it_lines.append(f"MITRE Techniques: {', '.join(req.technique_ids)}")
    if req.ref_id:
        it_lines.append(f"Reference: {req.ref_id}")
    if req.playbook_id:
        it_lines.append(f"Playbook (DRAFT): {req.playbook_id}")
    if req.ncsc:
        it_lines.append(
            f"NCSC: {req.ncsc.ncsc_category} ({req.ncsc.category_name}) | "
            f"Tier {req.ncsc.escalation_tier} — {req.ncsc.escalation_owner} | SLA {req.ncsc.sla_minutes} นาที"
        )
    if req.source and req.source.get("link"):
        it_lines.append(f"Source: {req.source.get('feed', '-')} — {req.source['link']}")

    if req.iocs:
        ioc_items = (
            [f"IP: {defang(ip)}" for ip in req.iocs.get("ips", [])]
            + [f"Domain: {defang(d)}" for d in req.iocs.get("domains", [])]
            + [f"Hash: {h}" for h in req.iocs.get("hashes", [])]
            + [f"CVE: {c}" for c in req.iocs.get("cves", [])]
        )
        if ioc_items:
            it_lines += ["", "IoCs สำหรับ block/hunt (defanged — ห้ามเปิดตรง ๆ):"]
            it_lines += [f"  • {item}" for item in ioc_items]

    it_lines += ["", "ขั้นตอนถัดไป:"]
    if proactive:
        # ชื่อ Part อ่านจาก PROACTIVE_SECTIONS — เดิม hardcode "Part 2" ค้างจากตอนมี 3 Part (Part 2 ตอนนี้คือ Threat Hunting)
        hardening_parts = " และ ".join(
            s["heading"] for s in PROACTIVE_SECTIONS if s["phase"] in ("containment", "eradication"))
        it_lines += [
            "  1. Review playbook draft แล้วกดอนุมัติ/แก้ไขก่อนใช้จริง (Human Review Gate)",
            "  2. Hunt IoC ข้างต้นใน log ย้อนหลัง — ยืนยันว่าองค์กรยังไม่ถูกโจมตี",
            f"  3. วางแผน patch/hardening ตาม {hardening_parts} ของ playbook",
        ]
    else:
        it_lines += [
            "  1. Review playbook draft แล้วกดอนุมัติ/แก้ไขก่อนใช้จริง (Human Review Gate)",
            "  2. ดำเนินการ containment ตาม playbook ภายใน SLA ที่กำหนด",
            "  3. รายงานผลกลับตามลำดับ escalation",
        ]

    if req.missing_techniques:
        it_lines += [
            "",
            f"⚠️ Knowledge Coverage Warning: ไม่มีข้อมูลใน KB รองรับ technique {', '.join(req.missing_techniques)} — "
            "ส่วนที่เกี่ยวข้องใน playbook ต้องตรวจเข้มเป็นพิเศษ",
        ]

    it_lines += ["", "— สร้างโดยระบบ Omnissiah | สถานะ playbook: DRAFT (No Auto-Remediation — ระบบไม่สั่งอุปกรณ์ใด ๆ เอง)"]

    return {
        "executive_message": "\n".join(exec_lines),
        "it_message": "\n".join(it_lines),
    }