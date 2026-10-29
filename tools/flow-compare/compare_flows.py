"""Rebuild the exact prompts both workflows send to Gemini for one technique, phase by phase.

Runs the n8n `Build Prompt` Code nodes (reactive: n8n-workflow.json, proactive: n8n-workflow-proactive.json)
with Node.js (run_build_prompt.js), fed by the same /retrieve logic and section definitions from api.py.
If GEMINI_API_KEY is set, also runs each prompt through the same model/config as the `Gemini Generate` node.
With LLM=openai (needs OPENAI_API_KEY, model from OPENAI_MODEL) the same prompts go to OpenAI Chat Completions
instead, to compare generators on identical retrieval.

Proactive input (env INTEL_SOURCE):
  misp (default) — POST {MISP_URL}/events/restSearch with the body of node `Fetch MISP Events` (minus `timestamp`)
                   or, with MISP_FILE, a saved response of that request,
                   run node `Normalize MISP Events` with Node.js, pick MISP_EVENT (default 1683)
  mock           — first story of node `Mock CTI Feed`
Technique (env TECH, default T1003): node `Split by Technique` (run with Node.js) cuts the intel to this technique.
Reactive input: node `Mock Wazuh Alert` when it carries TECH, otherwise the alert in REACTIVE_ALERTS below
(env CASE picks another key of REACTIVE_ALERTS, e.g. CASE=T1110.001-rdp).

usage:
  MISP_URL=https://localhost MISP_API_KEY=... GEMINI_API_KEY=... python tools/flow-compare/compare_flows.py [out_dir]
  LLM=openai OPENAI_API_KEY=... OPENAI_MODEL=gpt-4o-mini MISP_URL=... MISP_API_KEY=... python tools/flow-compare/compare_flows.py [out_dir]
  (default out_dir: reports/flow-compare/out; MISP TLS is not verified — local self-signed cert)
"""
import copy, json, os, re, ssl, subprocess, sys, tempfile, time, urllib.request
sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
PROJECT = os.path.abspath(os.path.join(HERE, "..", "..", "Project"))
ROOT = os.path.dirname(PROJECT)
# run outputs stay in reports/ (gitignored); the tools themselves are tracked here
RESULTS = os.path.join(ROOT, "reports", "flow-compare")
# resolve out_dir against the caller's cwd before switching to Project/
OUT = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(RESULTS, "out")
if os.environ.get("INTEL_FILE"):
    os.environ["INTEL_FILE"] = os.path.abspath(os.environ["INTEL_FILE"])
os.chdir(PROJECT)
sys.path.insert(0, PROJECT)

import chromadb
import api
import central_schema as cs

os.makedirs(OUT, exist_ok=True)
api.state["collection"] = chromadb.PersistentClient(path=api.CHROMA_DIR).get_collection(
    name=api.COLLECTION_NAME, embedding_function=api.EMBEDDING_FN)
if os.environ.get("EXP_CHROMA"):
    # retrieve from a collection built by embed_experiment.py instead of the live KB:
    # EXP_CHROMA = its chroma folder, EMBED_MODEL = the model it was built with (default multilingual-e5-small)
    from chromadb import EmbeddingFunction
    from sentence_transformers import SentenceTransformer
    _model_name = os.environ.get("EMBED_MODEL", "intfloat/multilingual-e5-small")
    _model = SentenceTransformer(_model_name)

    class _QueryEF(EmbeddingFunction):
        def __call__(self, input):
            texts = [("query: " + t) if "e5" in _model_name.lower() else t for t in input]
            return _model.encode(texts, normalize_embeddings=True).tolist()

    api.state["collection"] = chromadb.PersistentClient(path=os.environ["EXP_CHROMA"]).get_collection(
        "exp", embedding_function=_QueryEF())
    print("retrieval collection:", os.environ["EXP_CHROMA"], "|", _model_name)

TECH = os.environ.get("TECH", "T1003")
INTEL_SOURCE = os.environ.get("INTEL_SOURCE", "misp")


def workflow(name):
    return json.load(open(os.path.join(ROOT, name), encoding="utf-8"))


def node_param(wf, node, key):
    return next(n for n in wf["nodes"] if n["name"] == node)["parameters"][key]


def run_code_node(node, items):
    """Run an n8n Code node of the proactive workflow with Node.js; items = list of item.json"""
    with tempfile.TemporaryDirectory() as tmp:
        src, dst = os.path.join(tmp, "in.json"), os.path.join(tmp, "out.json")
        json.dump(items, open(src, "w", encoding="utf-8"), ensure_ascii=False)
        subprocess.run(["node", os.path.join(HERE, "run_code_node.js"), os.path.join(ROOT, "n8n-workflow-proactive.json"),
                        node, src, dst], check=True, stdout=subprocess.DEVNULL)
        return json.load(open(dst, encoding="utf-8"))


# ---- reactive input
# The workflow's mock alert is T1110.001 only. For other techniques this is a constructed alert in the same
# Wazuh shape (not taken from a real SIEM) so both flows generate the playbook of the same technique.
REACTIVE_ALERTS = {
    "T1003": {
        "rule": {"level": 12, "id": "100300",
                 "description": "LSASS process memory accessed by a non-system process on a Domain Controller (possible credential dumping).",
                 "mitre": {"id": ["T1003"], "tactic": ["Credential Access"], "technique": ["OS Credential Dumping"]}},
        "agent": {"id": "010", "name": "DC01", "ip": "10.0.0.10"},
        "data": {"win": {"system": {"eventID": "10", "channel": "Microsoft-Windows-Sysmon/Operational"},
                         "eventdata": {"targetUserName": "svc_backup", "targetDomainName": "CORP"}},
                 "additional_context": {"windows_event_ids": [10, 4662], "distinct_accounts": 1}},
        "full_log": "Sysmon Event ID 10: rundll32.exe (user CORP\\svc_backup) opened lsass.exe with access 0x1010 on DC01.",
        "location": "WinEvtLog",
    },
    "T1003.001": {
        "rule": {"level": 12, "id": "100301",
                 "description": "LSASS process memory accessed by a non-system process on a Domain Controller (possible LSASS dump).",
                 "mitre": {"id": ["T1003.001"], "tactic": ["Credential Access"],
                           "technique": ["OS Credential Dumping: LSASS Memory"]}},
        "agent": {"id": "010", "name": "DC01", "ip": "10.0.0.10"},
        "data": {"win": {"system": {"eventID": "10", "channel": "Microsoft-Windows-Sysmon/Operational"},
                         "eventdata": {"targetUserName": "svc_backup", "targetDomainName": "CORP"}},
                 "additional_context": {"windows_event_ids": [10, 11], "distinct_accounts": 1}},
        "full_log": "Sysmon Event ID 10: rundll32.exe (user CORP\\svc_backup) opened lsass.exe with access 0x1010 on DC01; Sysmon Event ID 11: C:\\Windows\\Temp\\lsass.dmp created.",
        "location": "WinEvtLog",
    },
    "T1003.003": {
        "rule": {"level": 12, "id": "100303",
                 "description": "ntdsutil IFM / volume shadow copy of NTDS.dit created on a Domain Controller (possible NTDS extraction).",
                 "mitre": {"id": ["T1003.003"], "tactic": ["Credential Access"],
                           "technique": ["OS Credential Dumping: NTDS"]}},
        "agent": {"id": "010", "name": "DC01", "ip": "10.0.0.10"},
        "data": {"win": {"system": {"eventID": "4688", "channel": "Security"},
                         "eventdata": {"targetUserName": "adm_wirat", "targetDomainName": "CORP"}},
                 "additional_context": {"windows_event_ids": [4688, 8222], "distinct_accounts": 1}},
        "full_log": "Event 4688: ntdsutil.exe \"ac i ntds\" \"ifm\" \"create full C:\\Windows\\Temp\\ifm\" q q run by CORP\\adm_wirat on DC01; Event 8222: shadow copy created.",
        "location": "WinEvtLog",
    },
    "T1003.006": {
        "rule": {"level": 13, "id": "100306",
                 "description": "Directory replication (DS-Replication-Get-Changes-All) requested by a non-DC account (possible DCSync).",
                 "mitre": {"id": ["T1003.006"], "tactic": ["Credential Access"],
                           "technique": ["OS Credential Dumping: DCSync"]}},
        "agent": {"id": "010", "name": "DC01", "ip": "10.0.0.10"},
        "data": {"win": {"system": {"eventID": "4662", "channel": "Security"},
                         "eventdata": {"targetUserName": "j.somsak", "targetDomainName": "CORP",
                                       "ipAddress": "10.0.20.57", "workstationName": "WS-ACC-07"}},
                 "additional_context": {"windows_event_ids": [4662, 4624], "distinct_accounts": 1}},
        "full_log": "Event 4662 on DC01: CORP\\j.somsak (not a domain controller account) used DS-Replication-Get-Changes-All {1131f6ad-9c07-11d1-f79f-00c04fc2dcd2} on DC=corp,DC=local; matching 4624 logon from 10.0.20.57 (WS-ACC-07).",
        "location": "WinEvtLog",
    },
    "T1558.003": {
        "rule": {"level": 12, "id": "100558",
                 "description": "Burst of Kerberos service ticket requests with RC4 encryption from a single account (possible Kerberoasting).",
                 "mitre": {"id": ["T1558", "T1558.003"], "tactic": ["Credential Access"],
                           "technique": ["Steal or Forge Kerberos Tickets"]}},
        "agent": {"id": "010", "name": "DC01", "ip": "10.0.0.10"},
        "data": {"win": {"system": {"eventID": "4769", "channel": "Security"},
                         "eventdata": {"targetUserName": "j.wirat", "targetDomainName": "CORP",
                                       "ipAddress": "10.0.20.57"}},
                 "additional_context": {"windows_event_ids": [4769], "distinct_accounts": 1}},
        "full_log": "Event 4769: CORP\\j.wirat requested 48 TGS tickets for 31 distinct SPNs with TicketEncryptionType 0x17 (RC4) within 2 minutes from 10.0.20.57.",
        "location": "WinEvtLog",
    },
    "T1649": {
        "rule": {"level": 13, "id": "100649",
                 "description": "Certificate issued with a Subject Alternative Name that does not match the requester, followed by PKINIT logon as that identity (possible AD CS ESC1 abuse).",
                 "mitre": {"id": ["T1649"], "tactic": ["Credential Access"],
                           "technique": ["Steal or Forge Authentication Certificates"]}},
        "agent": {"id": "020", "name": "CA01", "ip": "10.0.0.20"},
        "data": {"win": {"system": {"eventID": "4887", "channel": "Security"},
                         "eventdata": {"targetUserName": "n.kittipong", "targetDomainName": "CORP",
                                       "ipAddress": "10.0.30.44", "workstationName": "WS-HR-12"}},
                 "additional_context": {"windows_event_ids": [4887, 4768], "distinct_accounts": 2}},
        "full_log": "Event 4887 on CA01: CORP\\n.kittipong requested certificate (template 'CorpUserAuth', ENROLLEE_SUPPLIES_SUBJECT, Client Authentication EKU) with SAN UPN administrator@corp.local; issued serial 61000000a3. Event 4768 on DC01 5 minutes later: TGT for administrator via PKINIT (certificate serial 61000000a3) from 10.0.30.44 (WS-HR-12).",
        "location": "WinEvtLog",
    },
    # ---- regression set (KB_LONGTERM_PLAN.md W5): one alert per playbook — regression/run_regression.py
    "T1110.003": {
        "rule": {"level": 12, "id": "100110",
                 "description": "Password spraying: one source failed logon against many accounts, followed by a successful logon.",
                 "mitre": {"id": ["T1110.003"], "tactic": ["Credential Access"], "technique": ["Brute Force: Password Spraying"]}},
        "agent": {"id": "030", "name": "VPN-GW01", "ip": "10.0.1.5"},
        "data": {"win": {"system": {"eventID": "4625", "channel": "Security"},
                         "eventdata": {"targetUserName": "p.naree", "targetDomainName": "CORP", "ipAddress": "203.0.113.77"}},
                 "additional_context": {"windows_event_ids": [4625, 4624], "distinct_accounts": 142}},
        "full_log": "142 accounts failed logon (Event 4625, status 0xC000006A) from 203.0.113.77 via VPN-GW01 within 20 minutes with the same password attempt; Event 4624 success for CORP\\p.naree from 203.0.113.77.",
        "location": "WinEvtLog",
    },
    "T1110.001-rdp": {
        "rule": {"level": 12, "id": "100111",
                 "description": "RDP brute force against an internet-facing server followed by a successful RDP logon.",
                 "mitre": {"id": ["T1110.001"], "tactic": ["Credential Access"], "technique": ["Brute Force: Password Guessing"]}},
        "agent": {"id": "031", "name": "APP-SRV03", "ip": "10.0.5.13"},
        "data": {"win": {"system": {"eventID": "4624", "channel": "Security"},
                         "eventdata": {"targetUserName": "Administrator", "targetDomainName": "APP-SRV03",
                                       "ipAddress": "198.51.100.40", "logonType": "10"}},
                 "additional_context": {"windows_event_ids": [4625, 4624], "distinct_accounts": 1}},
        "full_log": "1,860 failed RDP logons (Event 4625, logon type 10) for local Administrator from 198.51.100.40 on APP-SRV03 (3389 exposed to the internet), then Event 4624 logon type 10 success for APP-SRV03\\Administrator.",
        "location": "WinEvtLog",
    },
    "T1558.001": {
        "rule": {"level": 14, "id": "100581",
                 "description": "Kerberos service ticket requested with a TGT that the KDC never issued (possible Golden Ticket).",
                 "mitre": {"id": ["T1558.001"], "tactic": ["Credential Access"], "technique": ["Steal or Forge Kerberos Tickets: Golden Ticket"]}},
        "agent": {"id": "010", "name": "DC01", "ip": "10.0.0.10"},
        "data": {"win": {"system": {"eventID": "4769", "channel": "Security"},
                         "eventdata": {"targetUserName": "fake_admin", "targetDomainName": "CORP", "ipAddress": "10.0.20.88",
                                       "workstationName": "WS-FIN-03"}},
                 "additional_context": {"windows_event_ids": [4769, 4624], "distinct_accounts": 1}},
        "full_log": "Event 4769 on DC01: TGS for cifs/FS01 requested by CORP\\fake_admin (account does not exist in AD) from 10.0.20.88 (WS-FIN-03); no Event 4768 for this account on any DC; ticket lifetime 10 years.",
        "location": "WinEvtLog",
    },
    "T1557.001": {
        "rule": {"level": 12, "id": "100557",
                 "description": "Host answering LLMNR/NBT-NS queries for many names (possible Responder poisoning).",
                 "mitre": {"id": ["T1557.001"], "tactic": ["Credential Access"], "technique": ["Adversary-in-the-Middle: LLMNR/NBT-NS Poisoning and SMB Relay"]}},
        "agent": {"id": "040", "name": "NDR-SENSOR01", "ip": "10.0.0.40"},
        "data": {"srcip": "10.0.30.66",
                 "additional_context": {"windows_event_ids": [4624], "distinct_accounts": 3}},
        "full_log": "NDR: 10.0.30.66 (WS-HR-21, MAC 00:1a:2b:3c:4d:5e) answered 57 LLMNR (UDP 5355) and NBT-NS (UDP 137) queries for 19 different names in 30 minutes; NTLMSSP AUTHENTICATE from 3 clients (users k.preecha, svc_scan, m.anong) sent to 10.0.30.66; Event 4624 logon type 3 NTLM for svc_scan on FS02 from 10.0.30.66.",
        "location": "ndr",
    },
    "T1552.006": {
        "rule": {"level": 11, "id": "100552",
                 "description": "Groups.xml with cpassword read from SYSVOL by a workstation account (possible GPP password harvesting).",
                 "mitre": {"id": ["T1552.006"], "tactic": ["Credential Access"], "technique": ["Unsecured Credentials: Group Policy Preferences"]}},
        "agent": {"id": "010", "name": "DC01", "ip": "10.0.0.10"},
        "data": {"win": {"system": {"eventID": "5145", "channel": "Security"},
                         "eventdata": {"targetUserName": "t.chai", "targetDomainName": "CORP", "ipAddress": "10.0.20.31",
                                       "workstationName": "WS-IT-02"}},
                 "additional_context": {"windows_event_ids": [5145, 4624], "distinct_accounts": 2}},
        "full_log": "Event 5145 on DC01: CORP\\t.chai from 10.0.20.31 read \\\\corp.local\\SYSVOL\\corp.local\\Policies\\{31B2F340-016D-11D2-945F-00C04FB984F9}\\Machine\\Preferences\\Groups\\Groups.xml (contains cpassword for local account 'LocalAdm'); 15 minutes later Event 4624 logon type 3 as LocalAdm on SRV-DB01 from 10.0.20.31.",
        "location": "WinEvtLog",
    },
    "T1187": {
        "rule": {"level": 13, "id": "100187",
                 "description": "Domain controller machine account authenticated with NTLM to a workstation after an EFSRPC call (possible PetitPotam coercion).",
                 "mitre": {"id": ["T1187"], "tactic": ["Credential Access"], "technique": ["Forced Authentication"]}},
        "agent": {"id": "010", "name": "DC01", "ip": "10.0.0.10"},
        "data": {"win": {"system": {"eventID": "5145", "channel": "Security"},
                         "eventdata": {"targetUserName": "DC01$", "targetDomainName": "CORP", "ipAddress": "10.0.30.90"}},
                 "additional_context": {"windows_event_ids": [5145, 4624, 4887], "distinct_accounts": 1}},
        "full_log": "Event 5145 on DC01: \\pipe\\efsrpc opened from 10.0.30.90; outbound NTLM authentication of DC01$ to 10.0.30.90; Event 4887 on CA01: certificate issued to DC01$ via /certsrv web enrollment from 10.0.30.90.",
        "location": "WinEvtLog",
    },
    "T1550.002": {
        "rule": {"level": 12, "id": "100550",
                 "description": "Local administrator NTLM logons to many hosts from one workstation (possible Pass-the-Hash).",
                 "mitre": {"id": ["T1550.002"], "tactic": ["Lateral Movement"], "technique": ["Use Alternate Authentication Material: Pass the Hash"]}},
        "agent": {"id": "050", "name": "SRV-FILE02", "ip": "10.0.5.22"},
        "data": {"win": {"system": {"eventID": "4624", "channel": "Security"},
                         "eventdata": {"targetUserName": "Administrator", "targetDomainName": "SRV-FILE02", "ipAddress": "10.0.20.45",
                                       "workstationName": "WS-ENG-09", "logonType": "3"}},
                 "additional_context": {"windows_event_ids": [4624, 4672, 7045], "distinct_accounts": 1}},
        "full_log": "Event 4624 logon type 3, AuthenticationPackage NTLM, local Administrator from 10.0.20.45 (WS-ENG-09) on SRV-FILE02 and 11 other servers within 6 minutes; Event 4672 special privileges; Event 7045 service PSEXESVC installed on SRV-FILE02. On WS-ENG-09: Event 4624 logon type 9 (LogonProcess seclogo) 1 minute earlier.",
        "location": "WinEvtLog",
    },
    "T1078": {
        "rule": {"level": 12, "id": "100078",
                 "description": "Successful VPN logon from an unusual country followed by access to finance servers outside working hours (possible compromised account).",
                 "mitre": {"id": ["T1078"], "tactic": ["Initial Access"], "technique": ["Valid Accounts"]}},
        "agent": {"id": "030", "name": "VPN-GW01", "ip": "10.0.1.5"},
        "data": {"win": {"system": {"eventID": "4624", "channel": "Security"},
                         "eventdata": {"targetUserName": "s.malee", "targetDomainName": "CORP", "ipAddress": "185.220.101.14"}},
                 "additional_context": {"windows_event_ids": [4624, 4648], "distinct_accounts": 1}},
        "full_log": "VPN logon success for CORP\\s.malee from 185.220.101.14 (geo: NL, never seen for this user) at 02:47; user's normal location TH; 3 hours earlier the same user signed in from Bangkok. Event 4624 logon type 3 on FIN-SRV01 and FIN-SRV02 from the VPN pool address 10.8.0.23.",
        "location": "WinEvtLog",
    },
    "T1021.002": {
        "rule": {"level": 12, "id": "100021",
                 "description": "Service installed through the ADMIN$ share from a workstation (possible PsExec lateral movement).",
                 "mitre": {"id": ["T1021.002"], "tactic": ["Lateral Movement"], "technique": ["Remote Services: SMB/Windows Admin Shares"]}},
        "agent": {"id": "051", "name": "SRV-HR01", "ip": "10.0.5.31"},
        "data": {"win": {"system": {"eventID": "7045", "channel": "System"},
                         "eventdata": {"targetUserName": "adm_kittisak", "targetDomainName": "CORP", "ipAddress": "10.0.20.77",
                                       "workstationName": "WS-HR-05"}},
                 "additional_context": {"windows_event_ids": [5145, 7045, 4624], "distinct_accounts": 1}},
        "full_log": "Event 5145 on SRV-HR01: CORP\\adm_kittisak from 10.0.20.77 (WS-HR-05) wrote \\\\SRV-HR01\\ADMIN$\\xQzb.exe; Event 7045: service 'xQzb' (ImagePath %SystemRoot%\\xQzb.exe) installed; Event 4624 logon type 3 for adm_kittisak from 10.0.20.77. WS-HR-05 is a standard HR workstation, not an admin host.",
        "location": "WinEvtLog",
    },
    "T1098.007": {
        "rule": {"level": 14, "id": "100098",
                 "description": "Account added to Domain Admins outside any change window by an account that does not manage groups.",
                 "mitre": {"id": ["T1098.007"], "tactic": ["Persistence", "Privilege Escalation"],
                           "technique": ["Account Manipulation: Additional Local or Domain Groups"]}},
        "agent": {"id": "010", "name": "DC01", "ip": "10.0.0.10"},
        "data": {"win": {"system": {"eventID": "4728", "channel": "Security"},
                         "eventdata": {"targetUserName": "svc_sqlrpt", "targetDomainName": "CORP",
                                       "subjectUserName": "p.anan", "ipAddress": "10.0.20.65", "workstationName": "WS-IT-07"}},
                 "additional_context": {"windows_event_ids": [4728, 4672, 4624], "distinct_accounts": 2}},
        "full_log": "Event 4728 on DC01 at 02:13: CORP\\p.anan (helpdesk, not a group administrator) added CORP\\svc_sqlrpt to 'Domain Admins'; no change request. Session of p.anan from 10.0.20.65 (WS-IT-07); Sysmon 1 on WS-IT-07: net.exe group \"Domain Admins\" svc_sqlrpt /add /domain. 6 minutes later Event 4672 and 4624 logon type 3 for svc_sqlrpt on DC02 from 10.0.20.65.",
        "location": "WinEvtLog",
    },
    "T1621": {
        "rule": {"level": 12, "id": "100621",
                 "description": "Many MFA push requests denied for one user followed by an approval (possible MFA fatigue).",
                 "mitre": {"id": ["T1621"], "tactic": ["Credential Access"], "technique": ["Multi-Factor Authentication Request Generation"]}},
        "agent": {"id": "060", "name": "ENTRA-ID", "ip": "0.0.0.0"},
        "data": {"srcip": "45.155.205.11",
                 "additional_context": {"windows_event_ids": [], "distinct_accounts": 1}},
        "full_log": "Entra ID sign-in logs: user w.somchai@corp.com — 23 MFA push notifications denied between 00:12 and 00:41 from 45.155.205.11 (ASN hosting provider, country RO); push approved at 00:43; sign-in success to Exchange Online and SharePoint from 45.155.205.11.",
        "location": "entra",
    },
}
wf_reactive = workflow("n8n-workflow.json")
mock_code = node_param(wf_reactive, "Mock Wazuh Alert", "jsCode")
raw_alert, _ = json.JSONDecoder().raw_decode(mock_code[mock_code.index("json:") + 5:].lstrip())
# CASE = key in REACTIVE_ALERTS (default TECH) — several playbooks share a technique (01 brute force / 03 RDP)
CASE = os.environ.get("CASE", TECH)
if CASE != TECH or TECH not in raw_alert["rule"]["mitre"]["id"]:
    raw_alert = copy.deepcopy(REACTIVE_ALERTS[CASE])
case = cs.build_case_record(raw_alert).model_dump()
if os.environ.get("REACTIVE_THREAT_NAME"):  # experiment: reactive threat name as the proactive query_name
    case["threat_name"] = os.environ["REACTIVE_THREAT_NAME"]

# ---- proactive input
wf_proactive = workflow("n8n-workflow-proactive.json")
if INTEL_SOURCE == "summary":
    # reuse the intel of an earlier run (its summary.json + proactive prompt/playbook) — no MISP or key needed,
    # and the proactive input stays identical to that run so only the prompt/KB/model changes are compared
    run_dir = os.path.dirname(os.path.abspath(os.environ["INTEL_FILE"]))
    prev = json.load(open(os.environ["INTEL_FILE"], encoding="utf-8"))
    src = re.search(r"^Source: (.+) \((\S+)\)$",
                    open(os.path.join(run_dir, "detection_analysis.proactive.prompt.txt"), encoding="utf-8").read(), re.M)
    published = re.search(r"^\| Published \| (.+) \|$",
                          open(os.path.join(run_dir, "playbook.proactive.md"), encoding="utf-8").read(), re.M)
    intel = {"intel_id": f"intel_summary_{prev.get('misp_event_id')}", "feed_name": src.group(1), "link": src.group(2),
             "title": prev["intel_threat_name"], "threat_name": prev["intel_threat_name"],
             "query_name": prev.get("intel_query_name"), "published": published.group(1) if published else None,
             "mitre_techniques": [prev["technique"]], "facts": prev["intel_facts"], "iocs": prev["intel_iocs"]}
    story = {"misp_event_id": prev.get("misp_event_id")}
elif INTEL_SOURCE == "misp":
    body = node_param(wf_proactive, "Fetch MISP Events", "jsonBody")
    body = json.loads(re.search(r"JSON.stringify\((\{.*\})\)", body).group(1))
    body.pop("timestamp", None)  # the workflow only looks back 24h; the comparison wants the stored test events
    req = None if os.environ.get("MISP_FILE") else urllib.request.Request(
        os.environ["MISP_URL"].rstrip("/") + "/events/restSearch", data=json.dumps(body).encode(),
        headers={"Authorization": os.environ["MISP_API_KEY"], "Accept": "application/json",
                 "Content-Type": "application/json"})
    if os.environ.get("MISP_FILE"):  # a saved restSearch response (same body) — no MISP or key needed
        misp = json.load(open(os.environ["MISP_FILE"], encoding="utf-8"))
    else:
        with urllib.request.urlopen(req, timeout=120, context=ssl._create_unverified_context()) as r:
            misp = json.load(r)
    stories = run_code_node("Normalize MISP Events", [misp])
    want = os.environ.get("MISP_EVENT", "1683")
    story = next(s for s in stories if str(s.get("misp_event_id")) == want)
else:
    mock = node_param(wf_proactive, "Mock CTI Feed", "jsCode")
    story = {
        "source": "The Hacker News",
        "title": re.search(r"title: '([^']+)'", mock).group(1),
        "link": re.search(r"link: '([^']+)'", mock).group(1),
        "published": "2026-08-21T02:10:00Z",
        "content": re.search(r'content: "([^"]+)"', mock).group(1),
    }
if INTEL_SOURCE != "summary":  # summary intel is already cut to one technique by the earlier run
    intel = cs.build_intel_record(story).model_dump()
    # node Split by Technique: 1 technique = 1 playbook (also sets intel.query_name used by Retrieve Chunks)
    per_tech = run_code_node("Split by Technique", [{"status": "created", "intel": intel}])
    item = next((i for i in per_tech if i["technique_id"] == TECH), None)
    if item is None:
        sys.exit(f"{TECH} not in intel techniques {intel['mitre_techniques']}")
    intel = item["intel"]

def build_prompt(workflow_file, refs, rag, runs=None, run_index=0):
    """Run the workflow's own `Build Prompt` Code node (JS) with Node.js — no Python port to drift out of sync."""
    with tempfile.TemporaryDirectory() as tmp:
        src, dst = os.path.join(tmp, "ctx.json"), os.path.join(tmp, "out.json")
        json.dump({"json": rag, "refs": refs, "runs": runs or {}, "runIndex": run_index},
                  open(src, "w", encoding="utf-8"), ensure_ascii=False)
        subprocess.run(["node", os.path.join(HERE, "run_build_prompt.js"), os.path.join(ROOT, workflow_file),
                        "Build Prompt", src, dst], check=True)
        return json.load(open(dst, encoding="utf-8"))["prompt"]


# node Loop Over Phases ใน n8n-workflow.json รันทีละเฟส และ Build Prompt ส่งชื่อขั้นตอนของเฟสก่อนหน้าเข้า prompt
# จำลองด้วยการส่ง output ของเฟสก่อนหน้า (อ่านจากไฟล์ใน OUT) เป็นรอบก่อนหน้าของ node Extract Section
# PREV_STEPS=0 ปิดส่วนนี้ — ใช้วัดผลของกฎกลางอย่างเดียวเทียบกับกฎกลาง + ขั้นตอนของเฟสก่อน
PREV_STEPS = os.environ.get("PREV_STEPS", "1") != "0"


def previous_sections(sec):
    if not PREV_STEPS:
        return []
    done = []
    for s in api.SECTIONS:
        if s["phase"] == sec["phase"]:
            break
        f = os.path.join(OUT, f"{s['phase']}.reactive.output.md")
        if os.path.exists(f):
            done.append({"phase": s["phase"], "heading": s["heading"], "content": open(f, encoding="utf-8").read()})
    return done


def reactive_prompt(sec):
    # query = jsonBody of node Retrieve Chunks in n8n-workflow.json
    rag = api.retrieve(api.RetrieveRequest(
        phase=sec["phase"], technique_ids=case["mitre_techniques"], top_k=5, stances=["reactive", "both"],
        query=f"{case['threat_name']} {sec['phase']} incident response procedure {' '.join(case['mitre_techniques'])}"))
    prev = previous_sections(sec)
    return build_prompt("n8n-workflow.json", {"Ingest Alert": {"case": case}, "Split Out Sections": sec}, rag,
                        runs={"Extract Section": [[p] for p in prev]}, run_index=len(prev)), rag


def proactive_prompt(sec):
    # query/filters = jsonBody of node Retrieve Chunks in n8n-workflow-proactive.json
    rag = api.retrieve(api.RetrieveRequest(
        phase=sec["phase"], technique_ids=intel["mitre_techniques"], top_k=5, doc_types=["defense", "mitre"], stances=["proactive", "both"],
        query=f"{intel.get('query_name') or intel['threat_name']} {sec['phase']} defense hardening detection {' '.join(intel['mitre_techniques'])}"))
    return build_prompt("n8n-workflow-proactive.json", {"Loop Over Items": {"intel": intel}, "Split Out Sections": sec}, rag), rag


# same model as node `Gemini Generate`; GEMINI_MODEL=gemini-flash-lite-latest reproduces the earlier runs
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.8-flash")


def gemini(prompt, key):
    body = json.dumps({"contents": [{"parts": [{"text": prompt}]}],
                       "generationConfig": {"temperature": 0.2, "maxOutputTokens": 16000}}).encode()
    req = urllib.request.Request(
        f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent",
        data=body, headers={"Content-Type": "application/json", "x-goog-api-key": key})
    for attempt in range(4):  # free tier: 429 (rate limit) / 503 (overloaded) are temporary
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                parts = json.load(r)["candidates"][0]["content"].get("parts", [])
                return "".join(p.get("text", "") for p in parts if not p.get("thought"))
        except urllib.error.HTTPError as e:
            if e.code not in (429, 500, 503) or attempt == 3:
                sys.exit(f"Gemini HTTP {e.code}: {e.read().decode(errors='replace')[:500]}")
            print(f"  Gemini HTTP {e.code}, retry in {30 * (attempt + 1)} s")
            time.sleep(30 * (attempt + 1))


def openai_chat(prompt, key):
    model = os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
    payload = {"model": model, "messages": [{"role": "user", "content": prompt}]}
    if model.startswith("gpt-4"):
        payload.update(temperature=0.2, max_completion_tokens=4096)  # same as the Gemini Generate node
    else:
        # reasoning models (o*, gpt-5+): no custom temperature, and hidden reasoning counts against the
        # token limit — 4096 can leave the visible answer empty
        payload["max_completion_tokens"] = 16000
        if os.environ.get("OPENAI_REASONING_EFFORT"):
            payload["reasoning_effort"] = os.environ["OPENAI_REASONING_EFFORT"]
    req = urllib.request.Request(
        "https://api.openai.com/v1/chat/completions", data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {key}"})
    with urllib.request.urlopen(req, timeout=180) as r:
        return json.load(r)["choices"][0]["message"]["content"]


LLM = os.environ.get("LLM", "gemini")
if LLM == "openai":
    key, generate, model_name = os.environ.get("OPENAI_API_KEY"), openai_chat, os.environ.get("OPENAI_MODEL", "gpt-4o-mini")
else:
    key, generate, model_name = os.environ.get("GEMINI_API_KEY"), gemini, GEMINI_MODEL
summary = {"llm": LLM, "model": model_name, "technique": TECH, "intel_source": INTEL_SOURCE, "misp_event_id": story.get("misp_event_id"),
           "case_threat_name": case["threat_name"], "intel_threat_name": intel["threat_name"], "intel_query_name": intel.get("query_name"),
           "intel_facts": intel.get("facts"), "intel_iocs": intel.get("iocs"), "phases": {}}
PHASES = os.environ.get("PHASES", "").split(",") if os.environ.get("PHASES") else None  # e.g. PHASES=recovery
SIDES = os.environ.get("SIDES", "reactive,proactive").split(",")  # flows to send to Gemini
for rsec, psec in zip(api.SECTIONS, api.PROACTIVE_SECTIONS):
    ph = rsec["phase"]
    if PHASES and ph not in PHASES:
        continue
    rp, rr = reactive_prompt(rsec)
    pp, pr = proactive_prompt(psec)
    meta = lambda r: {k: r.get(k) for k in ("missing_techniques", "partial_techniques", "pool_size")}
    entry = {"reactive": {"heading": rsec["heading"], "prompt_chars": len(rp), "chunks": rr["chunks"], **meta(rr)},
             "proactive": {"heading": psec["heading"], "prompt_chars": len(pp), "chunks": pr["chunks"], **meta(pr)}}
    open(os.path.join(OUT, f"{ph}.reactive.prompt.txt"), "w", encoding="utf-8").write(rp)
    open(os.path.join(OUT, f"{ph}.proactive.prompt.txt"), "w", encoding="utf-8").write(pp)
    if key:
        for side, p in (("reactive", rp), ("proactive", pp)):
            if side not in SIDES:
                continue
            text = generate(p, key)
            open(os.path.join(OUT, f"{ph}.{side}.output.md"), "w", encoding="utf-8").write(text)
            entry[side]["output"] = text
            time.sleep(5)  # same spacing as the proactive Gemini batching
    summary["phases"][ph] = entry
    print(ph, "reactive", len(rr["chunks"]), "chunks", len(rp), "chars | proactive", len(pr["chunks"]), "chunks", len(pp), "chars")

json.dump(summary, open(os.path.join(OUT, "summary.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
print("generated outputs:", bool(key))
