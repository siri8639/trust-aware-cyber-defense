"""ChromaDB collections (design: "ChromaDB collections"): kb_documents and incident_memory.

ChromaDB is a derived store. Knowledge-base chunks come from source files listed in the
manifest (data/kb/manifest.json), and incident memory from Postgres; both can be rebuilt.
When ChromaDB is unreachable every call raises KnowledgeUnavailable: callers report
degraded mode and fall back to template explanations, never to invented passages.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

import numpy as np
from chromadb.api.types import Documents, EmbeddingFunction, Embeddings

from app.config import Settings

KB_COLLECTION = "kb_documents"
MEMORY_COLLECTION = "incident_memory"


class KnowledgeUnavailable(Exception):
    """ChromaDB cannot be used right now; the message says why."""


class HashingEmbedding(EmbeddingFunction[Documents]):
    """Offline lexical embeddings: character 3-5-grams hashed into 768 dimensions, L2-normalised.

    Matches word forms (scan / scanning) without any download. Weaker on meaning than MiniLM.
    """

    def __init__(self) -> None:
        from sklearn.feature_extraction.text import HashingVectorizer
        self.vectorizer = HashingVectorizer(n_features=768, analyzer="char_wb", ngram_range=(3, 5),
                                            alternate_sign=False, norm="l2", lowercase=True)

    def __call__(self, input: Documents) -> Embeddings:  # noqa: A002 - chromadb's parameter name
        return [row.astype(np.float32) for row in self.vectorizer.transform(list(input)).toarray()]

    @staticmethod
    def name() -> str:
        return "tacd-hashing-char-768"

    def get_config(self) -> dict[str, Any]:
        return {}

    @staticmethod
    def build_from_config(config: dict[str, Any]) -> HashingEmbedding:
        return HashingEmbedding()


def embedding_function(settings: Settings) -> EmbeddingFunction[Documents]:
    if settings.embedding_model == "hashing":
        return HashingEmbedding()
    from chromadb.utils.embedding_functions import DefaultEmbeddingFunction
    return DefaultEmbeddingFunction()  # Chroma's local MiniLM (all-MiniLM-L6-v2, ONNX)


@dataclass(frozen=True)
class Passage:
    id: str
    text: str
    document: str
    version: str
    section: str
    licence: str
    distance: float


def chunk_id(document: str, version: str, section: str, text: str) -> str:
    return hashlib.sha256(f"{document}|{version}|{section}|{text}".encode()).hexdigest()[:40]


class KnowledgeStore:
    def __init__(self, settings: Settings, client: Any | None = None) -> None:
        self.settings = settings
        self._client = client

    def client(self) -> Any:
        if self._client is None:
            try:
                import chromadb
                from chromadb.config import Settings as ChromaSettings
                chroma_settings = ChromaSettings(anonymized_telemetry=False)
                if self.settings.chroma_mode == "embedded":
                    self.settings.chroma_path.mkdir(parents=True, exist_ok=True)
                    self._client = chromadb.PersistentClient(path=str(self.settings.chroma_path),
                                                             settings=chroma_settings)
                else:
                    self._client = chromadb.HttpClient(host=self.settings.chroma_host, port=self.settings.chroma_port,
                                                       settings=chroma_settings)
                    self._client.heartbeat()
            except Exception as error:  # noqa: BLE001 - any client failure means degraded mode
                self._client = None
                raise KnowledgeUnavailable(f"ChromaDB unreachable ({type(error).__name__})") from None
        return self._client

    def collection(self, name: str) -> Any:
        model = self.settings.embedding_model
        try:
            collection = self.client().get_or_create_collection(
                name, embedding_function=embedding_function(self.settings),
                metadata={"hnsw:space": "cosine", "embedding_model": model})
        except KnowledgeUnavailable:
            raise
        except Exception as error:  # noqa: BLE001
            raise KnowledgeUnavailable(f"ChromaDB collection {name} unavailable ({type(error).__name__}: "
                                       f"{str(error)[:120]})") from None
        stored = (collection.metadata or {}).get("embedding_model")
        if stored and stored != model:
            raise KnowledgeUnavailable(f"collection {name} was built with embedding model {stored}, but "
                                       f"EMBEDDING_MODEL={model}; run `python -m app.cli kb-rebuild`")
        return collection

    def add_chunks(self, document: str, version: str, licence: str, sections: list[tuple[str, str]],
                   extra: list[dict[str, Any]] | None = None) -> int:
        if not sections:
            return 0
        collection = self.collection(KB_COLLECTION)
        ids = [chunk_id(document, version, section, text) for section, text in sections]
        metadatas = [{"document": document, "version": version, "section": section, "licence": licence,
                      **(extra[i] if extra else {})} for i, (section, _) in enumerate(sections)]
        for start in range(0, len(ids), 500):
            batch = sections[start:start + 500]
            collection.upsert(ids=ids[start:start + 500], documents=[text for _, text in batch],
                              metadatas=metadatas[start:start + 500])
        return len(ids)

    def technique(self, technique_id: str) -> Passage | None:
        """Exact lookup of one ATT&CK technique passage by id (no similarity ranking)."""
        found = self.collection(KB_COLLECTION).get(where={"technique_id": technique_id}, limit=1)
        if not found["ids"]:
            return None
        m = found["metadatas"][0]
        return Passage(id=found["ids"][0], text=found["documents"][0], document=m["document"], version=m["version"],
                       section=m["section"], licence=m.get("licence", ""), distance=0.0)

    def search(self, query: str, n: int = 5, document: str | None = None) -> list[Passage]:
        collection = self.collection(KB_COLLECTION)
        if collection.count() == 0:
            return []
        where = None
        if document and document.startswith("!"):
            where = {"document": {"$ne": document[1:]}}
        elif document:
            where = {"document": document}
        result = collection.query(query_texts=[query], n_results=min(n, collection.count()), where=where)
        return [Passage(id=i, text=t, document=m["document"], version=m["version"], section=m["section"],
                        licence=m.get("licence", ""), distance=round(float(d), 4))
                for i, t, m, d in zip(result["ids"][0], result["documents"][0], result["metadatas"][0],
                                      result["distances"][0], strict=True)]

    def remember_incident(self, incident_id: int, summary: str, metadata: dict[str, Any]) -> None:
        self.collection(MEMORY_COLLECTION).upsert(ids=[f"incident-{incident_id}"], documents=[summary],
                                                  metadatas=[{**metadata, "incident_id": incident_id}])

    def similar_incidents(self, summary: str, exclude: int | None = None, n: int = 5) -> list[dict[str, Any]]:
        collection = self.collection(MEMORY_COLLECTION)
        count = collection.count()
        if count == 0:
            return []
        result = collection.query(query_texts=[summary], n_results=min(n + 1, count))
        found = [{"incident_id": m["incident_id"], "summary": t, "distance": round(float(d), 4),
                  **{k: v for k, v in m.items() if k != "incident_id"}}
                 for t, m, d in zip(result["documents"][0], result["metadatas"][0], result["distances"][0], strict=True)]
        return [f for f in found if f["incident_id"] != exclude][:n]

    def status(self) -> dict[str, Any]:
        try:
            return {"available": True, "mode": self.settings.chroma_mode, "embedding_model": self.settings.embedding_model,
                    "kb_chunks": self.collection(KB_COLLECTION).count(),
                    "incident_memory": self.collection(MEMORY_COLLECTION).count()}
        except KnowledgeUnavailable as error:
            return {"available": False, "mode": self.settings.chroma_mode, "reason": str(error)}
