"""Assemble the Gemini outputs of one compare_flows.py run into the final Markdown playbooks.

Same path as the workflows after `Gemini Generate`: node `Aggregate Sections` → POST /playbooks/assemble.
Reactive also runs /cti/enrich and /assess/severity with the bodies of those nodes (local logic only;
the alert's IP is private or empty, so no VirusTotal/AbuseIPDB call is made).
Inputs (case, intel, missing_techniques) are rebuilt by importing compare_flows.py with GEMINI_API_KEY unset,
which writes prompts into a temp dir and leaves the run folder untouched.

usage: MISP_FILE=... python tools/flow-compare/assemble_playbooks.py reports/flow-compare/out-latest
output: <run>/playbook.reactive.md, <run>/playbook.proactive.md
"""
import os, sys, tempfile

RUN = os.path.abspath(sys.argv[1])
os.environ.pop("GEMINI_API_KEY", None)
os.environ.pop("OPENAI_API_KEY", None)
sys.argv = [sys.argv[0], tempfile.mkdtemp(prefix="assemble-")]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import compare_flows as cf  # noqa: E402  (runs retrieval once, no Gemini)

api, case, intel = cf.api, cf.case, cf.intel


def sections(side, defs):
    out = []
    for sec in defs:
        path = os.path.join(RUN, f"{sec['phase']}.{side}.output.md")
        if os.path.exists(path):
            out.append(api.Section(phase=sec["phase"], heading=sec["heading"],
                                   content=open(path, encoding="utf-8").read().strip()))
    return out


def coverage(side, defs):
    """missing / partial / per-phase coverage, as node Aggregate Sections builds them from Retrieve Chunks"""
    rags = [(cf.reactive_prompt if side == "reactive" else cf.proactive_prompt)(sec)[1] for sec in defs]
    missing = list(dict.fromkeys(t for r in rags for t in r.get("missing_techniques") or []))
    partial = [t for t in dict.fromkeys(t for r in rags for t in r.get("partial_techniques") or []) if t not in missing]
    cov = [{"phase": r["phase"], "missing_techniques": r.get("missing_techniques") or [],
            "partial_techniques": r.get("partial_techniques") or []} for r in rags]
    return {"missing_techniques": missing, "partial_techniques": partial, "coverage": cov}


# reactive: Aggregate Sections in n8n-workflow.json
cti = api.cti_enrich(api.CtiEnrichRequest(ip=(case["entities"]["ips"] or [""])[0]))
ncsc = api.assess_severity(api.SeverityAssessRequest(
    account_privilege=case["account_privilege"], attack_success=case["attack_success"],
    distinct_accounts=case["distinct_accounts"], cti_verdict=cti["cti_verdict"]))
reactive = api.assemble(api.AssembleRequest(
    threat_name=case["threat_name"], technique_ids=case["mitre_techniques"], severity=case["severity"],
    alert=case["alert"], sections=sections("reactive", api.SECTIONS),
    **coverage("reactive", api.SECTIONS),
    cti=api.CtiResult(**{k: cti.get(k) for k in ("ip", "cti_verdict", "reason", "virustotal", "abuseipdb")}),
    ncsc=api.NcscAssessment(**ncsc)))

# proactive: Aggregate Sections in n8n-workflow-proactive.json
proactive = api.assemble(api.AssembleRequest(
    threat_name=intel["threat_name"], technique_ids=intel["mitre_techniques"], severity="advisory (proactive)",
    alert={}, sections=sections("proactive", api.PROACTIVE_SECTIONS),
    **coverage("proactive", api.PROACTIVE_SECTIONS), playbook_type="proactive",
    intel_source={"feed": intel.get("feed_name"), "title": intel.get("title"), "link": intel.get("link"),
                  "published": intel.get("published")},
    iocs=intel.get("iocs")))

for side, res in (("reactive", reactive), ("proactive", proactive)):
    path = os.path.join(RUN, f"playbook.{side}.md")
    open(path, "w", encoding="utf-8").write(res["markdown"])
    print("wrote", path)
