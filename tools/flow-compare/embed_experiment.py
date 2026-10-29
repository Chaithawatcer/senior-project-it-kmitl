"""Compare the current embedding model (all-MiniLM-L6-v2, ONNX via Chroma) with a candidate model on the same KB.

Builds a throwaway Chroma collection with the candidate model from the chunks of the live collection
(the live chroma_db is only read), then runs:
  1. known-item test — query = a defense chunk's Sub name ("dcsync_lockdown" -> "dcsync lockdown T1003.006"),
     ranked within that chunk's phase; reports hit@1, hit@5, MRR per model
  2. the T1003 retrieval of both workflows (same requests as tools/flow-compare/compare_flows.py)

usage: python tools/flow-compare/embed_experiment.py <scratch_dir> [model]   (default model intfloat/multilingual-e5-small)
"""
import json, os, sys
sys.stdout.reconfigure(encoding="utf-8")
HERE = os.path.dirname(os.path.abspath(__file__))
SCRATCH = os.path.abspath(sys.argv[1])
MODEL = sys.argv[2] if len(sys.argv) > 2 else "intfloat/multilingual-e5-small"
PROJECT = os.path.abspath(os.path.join(HERE, "..", "..", "Project"))
os.chdir(PROJECT)
sys.path.insert(0, PROJECT)

import chromadb
from chromadb import Documents, EmbeddingFunction, Embeddings
from sentence_transformers import SentenceTransformer
import api

E5 = "e5" in MODEL.lower()


class QueryEF(EmbeddingFunction):
    """Chroma calls this for query_texts. e5 models expect "query: " on queries and "passage: " on documents."""
    def __init__(self, model):
        self.model = model

    def __call__(self, input: Documents) -> Embeddings:
        texts = [("query: " + t) if E5 else t for t in input]
        return self.model.encode(texts, normalize_embeddings=True).tolist()


live = chromadb.PersistentClient(path=api.CHROMA_DIR).get_collection(name=api.COLLECTION_NAME, embedding_function=api.EMBEDDING_FN)
data = live.get(include=["documents", "metadatas"])

model = SentenceTransformer(MODEL)
print("model:", MODEL, "| max_seq_length:", model.max_seq_length, "| device:", model.device)
cand_client = chromadb.PersistentClient(path=os.path.join(SCRATCH, "chroma_" + MODEL.replace("/", "_")))
try:
    cand_client.delete_collection("exp")
except Exception:
    pass
cand = cand_client.create_collection("exp", embedding_function=QueryEF(model), metadata={"hnsw:space": "cosine"})
passages = [("passage: " + d) if E5 else d for d in data["documents"]]
cand.add(ids=data["ids"], documents=data["documents"], metadatas=data["metadatas"],
         embeddings=model.encode(passages, normalize_embeddings=True, batch_size=32).tolist())
long_chunks = sum(len(model.tokenizer(p)["input_ids"]) > model.max_seq_length for p in passages)
print(f"chunks {len(passages)}, longer than max_seq_length: {long_chunks}")

collections = {"all-MiniLM-L6-v2": live, MODEL: cand}

# ---- 1. known-item tests on defense chunks, ranked within the chunk's phase
#   sub_name: query = the Sub name in English words (shares English tokens with the chunk — favours lexical overlap)
#   thai_only: query = the chunk's first 120 Thai characters with every Latin letter/digit removed
#              (only meaning carried by Thai text can find the chunk)
import re
QUERIES = {
    "sub_name": lambda meta, doc: f"{meta['sub_process'].replace('_', ' ')} {meta['technique_ids'].replace(',', ' ')}",
    "thai_only": lambda meta, doc: re.sub(r"\s+", " ", re.sub(r"[^฀-๿\s]", " ", doc)).strip()[:120],
}
report = {}
for test, make_q in QUERIES.items():
    for name, col in collections.items():
        ranks = []
        for cid, meta, doc in zip(data["ids"], data["metadatas"], data["documents"]):
            if meta["doc_type"] != "defense":
                continue
            q = make_q(meta, doc)
            if not q:
                continue
            pool = col.get(where={"phase": {"$eq": meta["phase"]}})["ids"]
            res = col.query(query_texts=[q], n_results=len(pool), where={"phase": {"$eq": meta["phase"]}})
            ranks.append(res["ids"][0].index(cid) + 1)
        n = len(ranks)
        report.setdefault(test, {})[name] = {"n": n, "hit@1": sum(r == 1 for r in ranks) / n, "hit@5": sum(r <= 5 for r in ranks) / n,
                                             "MRR": sum(1 / r for r in ranks) / n, "median_rank": sorted(ranks)[n // 2]}
for test, by_model in report.items():
    print(f"\n== known-item: {test} (ranked within its phase, pool 20–59 chunks)")
    for name, r in by_model.items():
        print(f"  {name:32} hit@1 {r['hit@1']:.0%}  hit@5 {r['hit@5']:.0%}  MRR {r['MRR']:.2f}  median rank {r['median_rank']}  (n={r['n']})")

# ---- 2. T1003 retrieval of both workflows
PH = ["preparation", "detection_analysis", "containment", "eradication", "recovery"]
flows = {
    "reactive": dict(query="OS Credential Dumping {ph} incident response procedure T1003"),
    "proactive": dict(query="OS Credential Dumping: DCSync {ph} defense hardening detection T1003",
                      doc_types=["defense", "mitre"], stances=["proactive", "both"]),
}
side_by_side = {}
for flow, spec in flows.items():
    for ph in PH:
        for name, col in collections.items():
            api.state["collection"] = col
            r = api.retrieve(api.RetrieveRequest(phase=ph, technique_ids=["T1003"], top_k=5,
                                                 query=spec["query"].format(ph=ph),
                                                 doc_types=spec.get("doc_types"), stances=spec.get("stances")))
            side_by_side.setdefault(flow, {}).setdefault(ph, {})[name] = [
                f"{c['doc_type'][:4]}:{c['text'].strip()[:40]}".replace("\n", " ") for c in r["chunks"]]
print("\n== T1003 retrieval")
for flow in side_by_side:
    for ph in PH:
        a, b = side_by_side[flow][ph].values()
        print(f"-- {flow} {ph}: same set {set(a) == set(b)}, overlap {len(set(a) & set(b))}/{max(len(a), len(b))}")
        for name, lst in side_by_side[flow][ph].items():
            print(f"   {name[:20]:20} " + " | ".join(lst))

json.dump({"model": MODEL, "known_item": report, "t1003": side_by_side},
          open(os.path.join(SCRATCH, "embed_experiment.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=1)
