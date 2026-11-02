"""
technique_frequency.py — นับว่า technique ไหนถูกพูดถึงบ่อยใน MISP แล้วเทียบกับขอบเขต AD และ KB เพื่อร่างลำดับของ D2 (KB_LONGTERM_PLAN.md หัวข้อ 5)

อ่านอย่างเดียว: เรียกแค่ POST {MISP_URL}/events/restSearch ไม่เขียนกลับ MISP
ไม่เก็บ event ดิบ, IoC หรือชื่อ event — รายงานมีแค่ตัวเลขรวมต่อ technique (event อาจมีข้อจำกัด TLP)

นับ 1 ครั้งต่อ event ต่อ technique จาก tag และ galaxy ของ ATT&CK ทั้งระดับ event และ attribute
  ID เดิมก่อน ATT&CK v19 ถูกแปลงเป็น ID ใหม่ตาม docs/reference/ad-attack-surface-attack-v19.md
  ระดับ AD (★★★/★★/★) ใช้รายการ STAR ใน node Normalize MISP Events ตัวเดียวกับท่อเชิงรุก
  สถานะ KB จับคู่ด้วย technique_match() ตัวเดียวกับ /retrieve
event ที่ไม่มี tag จะไม่ถูกนับ และความถี่ในรายงานไม่เท่ากับความถี่ที่เกิดจริง — ใช้จัดลำดับร่วมกับความเสียหายและ rule ของ Wazuh

ตั้ง MISP_URL และ MISP_API_KEY ใน .env (ใช้ key แบบ read-only) — ค่าใน .env ทับ environment
MISP_VERIFY=0 ปิดการตรวจ TLS (localhost ปิดให้เองเพราะเป็น self-signed)

usage:
  python tools/misp-stats/technique_frequency.py [--months 12] [--out reports/misp-stats] [--env-file .env]
  python tools/misp-stats/technique_frequency.py --input reports/misp-stats/raw   (นับจาก response ที่บันทึกไว้ ไม่เรียก API)
"""
import argparse, csv, glob, json, os, re, ssl, sys, time, urllib.error, urllib.request
from collections import Counter, defaultdict
from datetime import date, timedelta
from urllib.parse import urlparse

sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "Project"))

from kb_lint import PLAYBOOKS_DIR, parse_frontmatter
from technique_family import technique_match

AD_DOC = os.path.join(ROOT, "docs", "reference", "ad-attack-surface-attack-v19.md")
WORKFLOW = os.path.join(ROOT, "n8n-workflow-proactive.json")
PAGE_SIZE = 50
LOCAL_HOSTS = ("localhost", "127.0.0.1", "::1", "host.docker.internal")

# T1xxx = Enterprise/Mobile (ICS เป็น T0xxx อยู่นอกขอบเขต)
TECH_RE = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b", re.I)
ATTACK_TAG_RE = re.compile(r"attack|mitre", re.I)
# ส่วนที่ไม่ใช่ข้อมูลของ event นี้เอง
SKIP_KEYS = {"RelatedEvent", "Org", "Orgc", "ShadowAttribute", "Sighting", "EventReport"}


def load_env(path: str):
    """อ่านไฟล์ env โดยไม่พิมพ์ค่าออกมา · ค่าในไฟล์ทับ environment เพื่อให้ URL กับ key มาจากแหล่งเดียวกันเสมอ
    (ไม่งั้น MISP_URL ที่ค้างใน environment จะจับคู่กับ key ในไฟล์ แล้วส่ง key ไปผิดเครื่อง)"""
    if not os.path.exists(path):
        return
    with open(path, encoding="utf-8") as f:
        for line in f:
            key, sep, val = line.strip().partition("=")
            if sep and not key.startswith("#"):
                os.environ[key.strip()] = val.strip().strip("\"'")


def load_id_map(doc_text: str) -> dict[str, str]:
    """ตาราง 'ID ที่เปลี่ยน' ในเอกสาร AD → {ID เดิม: ID v19}"""
    section = doc_text.split("### ID ที่เปลี่ยน", 1)[1].split("\n#", 1)[0]
    id_map = {}
    for row in section.splitlines():
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        new = TECH_RE.search(cells[1])
        if new:
            for old in TECH_RE.findall(cells[0]):
                id_map[old] = new.group()
    return id_map


def load_names(doc_text: str) -> dict[str, str]:
    return dict(re.findall(r"^\| `(T\d{4}(?:\.\d{3})?)` \| ([^|]+?) \|", doc_text, re.M))


def load_tiers(workflow_path: str) -> dict[str, int]:
    """{technique: 3|2|1} จากรายการ STAR ใน node Normalize MISP Events"""
    with open(workflow_path, encoding="utf-8") as f:
        nodes = json.load(f)["nodes"]
    code = next(n for n in nodes if n["name"] == "Normalize MISP Events")["parameters"]["jsCode"]
    tiers = {}
    for level in (1, 2, 3):
        listing = re.search(rf"const STAR{level} = \[(.*?)\];", code, re.S).group(1)
        tiers.update(dict.fromkeys(TECH_RE.findall(listing), level))
    return tiers


def load_kb(root=PLAYBOOKS_DIR) -> dict[str, list[list[str]]]:
    """{doc_type: [technique_ids ของแต่ละไฟล์]} เฉพาะ playbook/defense"""
    kb = {"playbook": [], "defense": []}
    for doc_type, files in kb.items():
        for path in (root / doc_type).rglob("*.md"):
            ids = parse_frontmatter(path.read_text(encoding="utf-8"))[0].get("technique_ids", [])
            files.append([ids] if isinstance(ids, str) else ids)
    return kb


def kb_status(tech: str, files: list[list[str]]) -> str:
    """เจาะจง = ไฟล์ตรง technique หรือ sub · ภาพรวม = มีแค่ไฟล์ของ technique แม่ · - = ไม่มี"""
    matches = {technique_match(tech, ids) for ids in files}
    if matches & {"exact", "child"}:
        return "เจาะจง"
    return "ภาพรวม" if "parent" in matches else "-"


def event_techniques(event: dict, id_map: dict[str, str]) -> set[str]:
    """T-code ไม่ซ้ำของ event หนึ่งตัว จาก Tag.name และ GalaxyCluster ของ ATT&CK ทุกระดับ"""
    found = set()
    stack = [event]
    while stack:
        node = stack.pop()
        if isinstance(node, list):
            stack.extend(node)
        elif isinstance(node, dict):
            for key, val in node.items():
                if key in SKIP_KEYS:
                    continue
                if key == "Tag" and isinstance(val, list):
                    for tag in val:
                        name = tag.get("name", "")
                        if ATTACK_TAG_RE.search(name) or TECH_RE.fullmatch(name.strip()):
                            found.update(TECH_RE.findall(name))
                elif key == "GalaxyCluster" and isinstance(val, list):
                    for cluster in val:
                        if "attack-pattern" in cluster.get("type", ""):
                            ids = (cluster.get("meta") or {}).get("external_id", [])
                            found.update(t for t in ([ids] if isinstance(ids, str) else ids) if TECH_RE.fullmatch(t))
                stack.append(val)
    return {id_map.get(t.upper(), t.upper()) for t in found}


def cert_covers_host(host: str, cert_names: list[str]) -> bool:
    """ชื่อตรงตัว หรือ wildcard ซ้ายสุดที่แทนได้ 1 label เท่านั้น"""
    host = host.lower()
    for name in (n.lower() for n in cert_names):
        if name == host or (name.startswith("*.") and host.split(".", 1)[-1] == name[2:] and "." in host):
            return True
    return False


class UnderscoreHostSocket(ssl.SSLSocket):
    """OpenSSL ไม่จับ wildcard กับ label ที่มี _ (misp_opendata.ncsa.or.th กับ *.ncsa.or.th) จึงตรวจชื่อเองหลัง handshake · chain ยังตรวจตามปกติ"""

    def do_handshake(self, *args, **kwargs):
        super().do_handshake(*args, **kwargs)
        names = [v for k, v in self.getpeercert().get("subjectAltName", []) if k == "DNS"]
        if not cert_covers_host(self.server_hostname, names):
            raise ssl.SSLCertVerificationError(f"certificate is not valid for {self.server_hostname}")


def tls_context(host: str):
    context = ssl.create_default_context()
    if host in LOCAL_HOSTS or os.environ.get("MISP_VERIFY") == "0":
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    elif "_" in host:
        context.check_hostname = False
        context.sslsocket_class = UnderscoreHostSocket
    return context


def post_json(url: str, key: str, body: dict, context) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers={
        "Authorization": key, "Accept": "application/json", "Content-Type": "application/json"})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=180, context=context) as r:
                return json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            if e.code == 403 and "browser_signature_banned" in e.read(2000).decode("utf-8", "replace"):
                sys.exit("Cloudflare หน้า MISP บล็อก client นี้ (error 1010) — request ยังไม่ถึง MISP และยังไม่ได้ตรวจ key · ต้องให้เจ้าของระบบอนุญาต client นี้ ห้ามปลอม User-Agent เพื่อเลี่ยง")
            if e.code in (401, 403, 404) or attempt == 3:
                sys.exit(f"MISP HTTP {e.code} ที่ {urlparse(url).path} — ตรวจ MISP_URL และสิทธิ์ของ key")
            error = f"HTTP {e.code}"
        except (TimeoutError, urllib.error.URLError) as e:
            if isinstance(getattr(e, "reason", None), ssl.SSLCertVerificationError):
                sys.exit(f"ใบรับรองของ MISP ไม่ผ่าน: {e.reason}")  # retry ไม่ช่วย และห้ามส่ง key ซ้ำไปเครื่องที่ยืนยันตัวไม่ได้
            if attempt == 3:
                sys.exit(f"เชื่อมต่อ MISP ไม่ได้: {getattr(e, 'reason', e)}")
            error = f"{type(e).__name__}: {getattr(e, 'reason', e)}"
        print(f"  MISP {error}, retry in {30 * (attempt + 1)} s")
        time.sleep(30 * (attempt + 1))


def fetch_events(base_url: str, key: str, date_from: str, context):
    """ไล่ทีละหน้า · published อย่างเดียวเหมือน node Fetch MISP Events · from กรองตามวันที่ของ event"""
    page = 1
    while True:
        body = {"returnFormat": "json", "published": True, "from": date_from, "limit": PAGE_SIZE, "page": page}
        data = post_json(f"{base_url}/events/restSearch", key, body, context)
        events = data.get("response", []) if isinstance(data, dict) else data
        for wrap in events:
            yield wrap.get("Event", wrap)
        print(f"  หน้า {page}: {len(events)} event")
        if len(events) < PAGE_SIZE:
            return
        page += 1


def read_events(paths: list[str], date_from: str):
    """อ่าน response ของ restSearch ที่บันทึกเป็นไฟล์ (รับทั้งไฟล์และโฟลเดอร์ของ *.json) · ใช้ช่วงเวลาเดียวกับ --months"""
    files = []
    for path in paths:
        files.extend(sorted(glob.glob(os.path.join(path, "*.json"))) if os.path.isdir(path) else [path])
    if not files:
        sys.exit(f"ไม่พบไฟล์ JSON ใน {paths}")
    for file in files:
        try:
            with open(file, encoding="utf-8-sig") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            sys.exit(f"อ่าน {file} ไม่ได้: {type(e).__name__} — ตรวจว่าเป็นผลของ restSearch ไม่ใช่หน้า error")
        if isinstance(data, dict) and "response" not in data:
            sys.exit(f"{file} ไม่มี field response — ตรวจว่าเป็นผลของ restSearch ไม่ใช่ข้อความ error")
        for wrap in data["response"] if isinstance(data, dict) else data:
            event = wrap.get("Event", wrap)
            if str(event.get("date", "")) >= date_from:
                yield event


def collect(events, id_map: dict[str, str], tiers: dict[str, int]) -> dict:
    stats = {"total": 0, "tagged": 0, "ad": 0, "events": Counter(), "months": defaultdict(Counter)}
    seen = set()
    for event in events:
        uid = event.get("uuid") or event.get("id")
        if uid in seen:
            continue
        seen.add(uid)
        stats["total"] += 1
        techs = event_techniques(event, id_map)
        if techs:
            stats["tagged"] += 1
        if any(t in tiers for t in techs):
            stats["ad"] += 1
        month = str(event.get("date", ""))[:7] or "ไม่ระบุ"
        for t in techs:
            stats["events"][t] += 1
            stats["months"][t][month] += 1
    return stats


def percent(part: int, whole: int) -> str:
    return f"{part * 100 / whole:.0f}%" if whole else "-"


def build_rows(stats: dict, tiers: dict[str, int], names: dict[str, str], kb: dict) -> list[dict]:
    rows = []
    for tech, count in stats["events"].items():
        months = stats["months"][tech]
        rows.append({
            "technique": tech,
            "name": names.get(tech, ""),
            "events": count,
            "months_seen": len(months),
            "last_seen": max(months),
            "ad_tier": tiers.get(tech, 0),
            "playbook": kb_status(tech, kb["playbook"]),
            "defense": kb_status(tech, kb["defense"]),
        })
    return sorted(rows, key=lambda r: (-r["events"], -r["ad_tier"], r["technique"]))


def table(rows: list[dict]) -> list[str]:
    lines = ["| Technique | ชื่อ | Event | เดือนที่พบ | ล่าสุด | ระดับ AD | Playbook | Defense |", "|---|---|---:|---:|---|---|---|---|"]
    for r in rows:
        tier = "★" * r["ad_tier"] or "-"
        lines.append(f"| {r['technique']} | {r['name']} | {r['events']} | {r['months_seen']} | {r['last_seen']} | {tier} | {r['playbook']} | {r['defense']} |")
    return lines


def report(stats: dict, rows: list[dict], host: str, date_from: str) -> str:
    ad_rows = [r for r in rows if r["ad_tier"]]
    gaps = [r for r in ad_rows if r["playbook"] != "เจาะจง"]
    other = [r for r in rows if not r["ad_tier"]]
    lines = [
        "# ความถี่ technique จาก MISP", "",
        f"- แหล่งข้อมูล: `{host}` · event ตั้งแต่ {date_from} · สร้างเมื่อ {date.today()}",
        f"- event ทั้งหมด {stats['total']} · มี ATT&CK tag {stats['tagged']} ({percent(stats['tagged'], stats['total'])}) · เกี่ยวกับ AD {stats['ad']} ({percent(stats['ad'], stats['total'])})",
        "- นับ 1 ครั้งต่อ event ต่อ technique · event ที่ไม่มี tag ไม่ถูกนับ · ความถี่นี้คือที่ถูกรายงาน ไม่ใช่ที่เกิดจริง",
        "- เดือนที่พบน้อยแต่ event สูงอาจเป็นแคมเปญเดียว · ยังไม่ได้เทียบกับ rule ของ Wazuh", "",
        "## อยู่ในขอบเขต AD และยังไม่มี playbook เจาะจง", "", *table(gaps), "",
        "## อยู่ในขอบเขต AD ทั้งหมด", "", *table(ad_rows), "",
        "## นอกขอบเขต AD (10 อันดับแรก)", "", *table(other[:10]), "",
    ]
    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--months", type=int, default=12)
    parser.add_argument("--out", default=os.path.join(ROOT, "reports", "misp-stats"))
    parser.add_argument("--env-file", default=os.path.join(ROOT, ".env"))
    parser.add_argument("--input", nargs="+", help="ไฟล์หรือโฟลเดอร์ของ response ที่บันทึกไว้ (ไม่เรียก API)")
    args = parser.parse_args()
    date_from = (date.today() - timedelta(days=30 * args.months)).isoformat()

    if args.input:
        host = "ไฟล์ที่ดึงจาก MISP ไว้เอง"
        events = read_events(args.input, date_from)
    else:
        load_env(args.env_file)
        base_url = os.environ.get("MISP_URL", "").rstrip("/")
        key = os.environ.get("MISP_API_KEY", "")
        if not base_url or not key:
            sys.exit("ต้องตั้ง MISP_URL และ MISP_API_KEY ใน .env หรือ environment")
        host = urlparse(base_url).hostname or base_url
        print(f"MISP host: {host}")
        if host in LOCAL_HOSTS:
            print("⚠️ host นี้เป็น MISP บนเครื่องตัวเอง ผลจึงไม่แทนข้อมูลของ สกมช.")
        events = fetch_events(base_url, key, date_from, tls_context(host))

    with open(AD_DOC, encoding="utf-8") as f:
        doc_text = f.read()
    id_map, names = load_id_map(doc_text), load_names(doc_text)
    tiers = load_tiers(WORKFLOW)
    kb = load_kb()

    stats = collect(events, id_map, tiers)
    rows = build_rows(stats, tiers, names, kb)

    os.makedirs(args.out, exist_ok=True)
    md_path = os.path.join(args.out, "technique_frequency.md")
    with open(md_path, "w", encoding="utf-8") as f:
        f.write(report(stats, rows, host, date_from))
    csv_path = os.path.join(args.out, "technique_frequency.csv")
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=["technique", "name", "events", "months_seen", "last_seen", "ad_tier", "playbook", "defense"])
        writer.writeheader()
        writer.writerows(rows)

    print(f"event {stats['total']} · มี ATT&CK tag {stats['tagged']} ({percent(stats['tagged'], stats['total'])}) · เกี่ยวกับ AD {stats['ad']}")
    print(f"รายงาน: {md_path}")
    print(f"CSV: {csv_path}")


if __name__ == "__main__":
    main()
