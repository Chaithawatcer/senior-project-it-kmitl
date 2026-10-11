"""
embedding.py — โมเดล embedding ตัวเดียวที่ 01_ingest.py และ api.py ต้องใช้ร่วมกัน (HANDOFF.md §4.1)

ใช้ intfloat/multilingual-e5-small แทน all-MiniLM-L6-v2 เดิม เพราะ KB ส่วน defense/playbook เป็นภาษาไทยราวครึ่งหนึ่ง
แต่ tokenizer ของ all-MiniLM-L6-v2 อ่านข้อความไทยทุกช่วงเป็น [UNK] (ความหมายไทยหายทั้งหมด) และตัดที่ 256 token
e5 อ่านไทยได้และรับได้ 512 token (ผลทดลองเปรียบเทียบ: HANDOFF.md §0.7)

e5 ต้องเติม prefix ต่างกันระหว่างเอกสารกับคำค้น ไม่งั้นคุณภาพการค้นหาตก:
  - ตอน ingest: "passage: " + chunk   → embed_passages() แล้วส่ง embeddings= เข้า collection.add เอง
  - ตอน query:  "query: " + คำค้น      → QueryEmbeddingFunction ที่ผูกกับ collection (Chroma เรียกเองตอน query_texts)
collection จึงผูก QueryEmbeddingFunction ทั้งตอนสร้างและตอนเปิด และห้าม collection.add(documents=...) โดยไม่ส่ง embeddings
(ถ้าลืม Chroma จะ embed เอกสารด้วย prefix "query: " แบบเงียบๆ)

เปลี่ยนโมเดลเมื่อไหร่ต้องรัน 01_ingest.py ใหม่ทุกครั้ง — vector คนละ space จะคืน chunk มั่วโดยไม่ error
โหลดโมเดลครั้งแรกจะดาวน์โหลดจาก Hugging Face (~470MB) แล้ว cache ไว้; ใช้ GPU อัตโนมัติถ้ามี
"""

from chromadb import Documents, EmbeddingFunction, Embeddings

MODEL_NAME = "intfloat/multilingual-e5-small"
# ขีดจำกัดของโมเดล — ข้อความที่ยาวกว่านี้ถูกตัดทิ้งตอน embed เงียบๆ 01_ingest.py จึงแบ่ง chunk ยาวก่อน (split_long_chunk)
MAX_TOKENS = 512

_model = None


def _get_model():
    # โหลดตอนใช้ครั้งแรก — import api.py เฉยๆ (เช่นตอนรันเทส) จะได้ไม่ต้องโหลดโมเดล
    global _model
    if _model is None:
        from sentence_transformers import SentenceTransformer
        _model = SentenceTransformer(MODEL_NAME)
    return _model


def passage_token_count(text: str) -> int:
    """จำนวน token ของ chunk ตามที่ถูก embed จริง (รวม prefix "passage: " และ special token)"""
    return len(_get_model().tokenizer("passage: " + text, verbose=False)["input_ids"])


def embed_passages(texts: list[str]) -> list[list[float]]:
    """embed chunk ของ KB (ฝั่ง ingest)"""
    return _get_model().encode(["passage: " + t for t in texts], normalize_embeddings=True, batch_size=32).tolist()


class QueryEmbeddingFunction(EmbeddingFunction):
    """embedding function ที่ผูกกับ collection — Chroma เรียกกับ query_texts ตอน /retrieve"""

    def __init__(self) -> None:
        pass

    def __call__(self, input: Documents) -> Embeddings:
        return _get_model().encode(["query: " + t for t in input], normalize_embeddings=True).tolist()
