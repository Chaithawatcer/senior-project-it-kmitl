"""Does /retrieve return every technique-matching chunk it should? 14 techniques x 5 phases x 2 flows.

For each case, rank the whole metadata pool (phase [+ doc_type, stance]) with the same query the workflow sends,
count the chunks whose technique tags match (family match: exact, sub-technique or parent),
and compare with what /retrieve actually returned:
  expected = min(top_k, matching chunks in the pool)
  lost     = expected - returned
  false ⚠️ = /retrieve reported the technique missing while the pool holds matching chunks
The query uses each technique's ATT&CK name as the threat name (what Wazuh / MISP tags would give).

usage: python tools/flow-compare/cutoff_check.py [out.json]
"""
import json, os, sys
sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.abspath(os.path.join(HERE, "..", "..", "Project"))
OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(HERE, "..", "..", "reports", "flow-compare", "cutoff.json")
os.chdir(PROJECT)
sys.path.insert(0, PROJECT)

import chromadb
import api

col = chromadb.PersistentClient(path=api.CHROMA_DIR).get_collection(name=api.COLLECTION_NAME, embedding_function=api.EMBEDDING_FN)
api.state["collection"] = col
NAMES = {"T1003": "OS Credential Dumping", "T1003.001": "OS Credential Dumping: LSASS Memory", "T1003.006": "OS Credential Dumping: DCSync",
         "T1110.001": "Brute Force: Password Guessing", "T1110.003": "Brute Force: Password Spraying",
         "T1558.003": "Steal or Forge Kerberos Tickets: Kerberoasting", "T1558.001": "Steal or Forge Kerberos Tickets: Golden Ticket",
         "T1078": "Valid Accounts", "T1021.001": "Remote Services: Remote Desktop Protocol", "T1550.002": "Use Alternate Authentication Material: Pass the Hash",
         "T1556": "Modify Authentication Process", "T1557.001": "Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay",
         "T1606.002": "Forge Web Credentials: SAML Tokens", "T1649": "Steal or Forge Authentication Certificates"}
FLOWS = [("reactive", "incident response procedure", None, None),
         ("proactive", "defense hardening detection", ["defense", "mitre"], ["proactive", "both"])]

rows = []
for tech, name in NAMES.items():
    for ph in ["preparation", "detection_analysis", "containment", "eradication", "recovery"]:
        for flow, view, doc_types, stances in FLOWS:
            req = api.RetrieveRequest(query=f"{name} {ph} {view} {tech}", phase=ph, technique_ids=[tech], top_k=5,
                                      doc_types=doc_types, stances=stances)
            got = api.retrieve(req)
            cond = [{"phase": {"$eq": ph}}]
            if doc_types:
                cond.append({"doc_type": {"$in": doc_types}})
            if stances:
                cond.append({"stance": {"$in": stances}})
            where = cond[0] if len(cond) == 1 else {"$and": cond}
            pool = col.get(where=where, include=["metadatas"])["metadatas"]
            matching = sum(1 for m in pool if api.technique_match(tech, [t.strip() for t in m.get("technique_ids", "").split(",") if t.strip()]))
            expected = min(req.top_k, matching)
            rows.append({"tech": tech, "phase": ph, "flow": flow, "pool": len(pool), "matching": matching,
                         "returned": len(got["chunks"]), "lost": expected - len(got["chunks"]),
                         "false_missing": tech in got["missing_techniques"] and matching > 0,
                         "missing": tech in got["missing_techniques"], "partial": tech in got.get("partial_techniques", [])})

json.dump(rows, open(OUT, "w", encoding="utf-8"), ensure_ascii=False, indent=1)
lost = [r for r in rows if r["lost"] > 0]
print(f"cases {len(rows)} | cases losing chunks {len(lost)} | chunks lost {sum(r['lost'] for r in lost)}"
      f" | false ⚠️ {sum(r['false_missing'] for r in rows)} | true ⚠️ (KB has none) {sum(r['missing'] and not r['false_missing'] for r in rows)}"
      f" | partial {sum(r['partial'] for r in rows)}")
for r in lost:
    print("  lost:", r)
for r in rows:
    if r["missing"]:
        print("  ⚠️ missing:", r["tech"], r["phase"], r["flow"], "matching in pool:", r["matching"])
