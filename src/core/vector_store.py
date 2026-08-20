"""Qdrant vector store wrapper for unstructured SOPs, specifications, and hybrid retrieval."""

import math
import re
from typing import List, Dict, Any, Optional
from qdrant_client import QdrantClient
from qdrant_client.http import models as qmodels
from qdrant_client.http.models import Distance, VectorParams, PointStruct

from src.config import config
from src.core.models import SOPDocument


class LocalEmbeddingProvider:
    """Provides vector embeddings using sentence-transformers or a fast deterministic fallback."""

    def __init__(self, model_name: str = "all-MiniLM-L6-v2", dim: int = 384):
        self.dim = dim
        self.model_name = model_name
        self.model = None
        self._init_model()

    def _init_model(self):
        try:
            from sentence_transformers import SentenceTransformer
            self.model = SentenceTransformer(self.model_name)
        except Exception:
            self.model = None

    def embed_text(self, text: str) -> List[float]:
        """Generate a normalized dense embedding vector."""
        if self.model is not None:
            try:
                emb = self.model.encode(text, convert_to_numpy=True)
                return emb.tolist()
            except Exception:
                pass
        return self._deterministic_hash_embedding(text)

    def embed_batch(self, texts: List[str]) -> List[List[float]]:
        """Batch embedding generation."""
        if self.model is not None:
            try:
                embs = self.model.encode(texts, convert_to_numpy=True)
                return [e.tolist() for e in embs]
            except Exception:
                pass
        return [self._deterministic_hash_embedding(t) for t in texts]

    def _deterministic_hash_embedding(self, text: str) -> List[float]:
        """Deterministic, zero-dependency pseudo-dense vector for offline/test environments."""
        tokens = re.findall(r"\w+", text.lower())
        vec = [0.0] * self.dim
        if not tokens:
            return vec

        for token in tokens:
            h = hash(token)
            idx = abs(h) % self.dim
            sign = 1.0 if (h % 2 == 0) else -1.0
            vec[idx] += sign

        # L2 Normalize
        norm = math.sqrt(sum(x * x for x in vec))
        if norm > 0:
            vec = [x / norm for x in vec]
        return vec


class QdrantVectorStore:
    """Vector store for GxP SOPs, specifications, and regulatory policy retrieval."""

    def __init__(
        self,
        location: Optional[str] = None,
        collection_name: Optional[str] = None,
        embedding_dim: Optional[int] = None,
    ):
        self.location = location or config.QDRANT_LOCATION
        self.collection_name = collection_name or config.QDRANT_COLLECTION
        self.dim = embedding_dim or config.EMBEDDING_DIM
        self.client = QdrantClient(location=self.location)
        self.embedder = LocalEmbeddingProvider(dim=self.dim)
        self._init_collection()

    def _init_collection(self):
        """Create Qdrant collection if not already present."""
        collections = self.client.get_collections().collections
        exists = any(c.name == self.collection_name for c in collections)
        if not exists:
            self.client.create_collection(
                collection_name=self.collection_name,
                vectors_config=VectorParams(size=self.dim, distance=Distance.COSINE),
            )

    def add_sop(self, sop: SOPDocument):
        """Index a single SOP document into Qdrant."""
        self.add_sops([sop])

    def add_sops(self, sops: List[SOPDocument]):
        """Batch index SOP documents."""
        if not sops:
            return

        texts = [f"Title: {s.title}\nCategory: {s.category}\nContent: {s.content}" for s in sops]
        vectors = self.embedder.embed_batch(texts)

        points = []
        for i, (sop, vec) in enumerate(zip(sops, vectors)):
            # Use deterministic integer id from hash of sop.id
            point_id = abs(hash(sop.id)) % (2**63 - 1)
            points.append(
                PointStruct(
                    id=point_id,
                    vector=vec,
                    payload={
                        "sop_id": sop.id,
                        "title": sop.title,
                        "category": sop.category,
                        "version": sop.version,
                        "effective_date": sop.effective_date,
                        "applicable_systems": sop.applicable_systems,
                        "content": sop.content,
                    },
                )
            )

        self.client.upsert(
            collection_name=self.collection_name,
            points=points,
        )

    def search_sops(
        self,
        query: str,
        limit: int = 3,
        category: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        """Perform semantic search for governing SOPs with optional metadata filtering."""
        query_vector = self.embedder.embed_text(query)

        query_filter = None
        if category:
            query_filter = qmodels.Filter(
                must=[
                    qmodels.FieldCondition(
                        key="category",
                        match=qmodels.MatchValue(value=category),
                    )
                ]
            )

        # In qdrant-client >= 1.10, search or query_points is used
        try:
            results = self.client.search(
                collection_name=self.collection_name,
                query_vector=query_vector,
                query_filter=query_filter,
                limit=limit,
            )
            return [
                {
                    "score": r.score,
                    "sop_id": r.payload.get("sop_id"),
                    "title": r.payload.get("title"),
                    "category": r.payload.get("category"),
                    "content": r.payload.get("content"),
                    "version": r.payload.get("version"),
                }
                for r in results
            ]
        except Exception:
            # Fallback to query_points if search API variant
            results = self.client.query_points(
                collection_name=self.collection_name,
                query=query_vector,
                query_filter=query_filter,
                limit=limit,
            )
            return [
                {
                    "score": getattr(p, "score", 1.0),
                    "sop_id": p.payload.get("sop_id"),
                    "title": p.payload.get("title"),
                    "category": p.payload.get("category"),
                    "content": p.payload.get("content"),
                    "version": p.payload.get("version"),
                }
                for p in results.points
            ]

    def get_relevant_sop_context(self, query: str, limit: int = 2) -> str:
        """Format matching SOPs as a markdown string for agent prompt context."""
        matches = self.search_sops(query, limit=limit)
        if not matches:
            return "No governing SOPs found."

        context_blocks = []
        for m in matches:
            block = (
                f"### [{m['sop_id']}] {m['title']} (v{m['version']})\n"
                f"**Category:** {m['category']} | **Relevance Score:** {m['score']:.3f}\n"
                f"**Requirements/Procedures:**\n{m['content']}\n"
            )
            context_blocks.append(block)

        return "\n\n".join(context_blocks)
