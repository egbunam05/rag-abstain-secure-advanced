"""Retrieval and abstention core.

Pure stdlib. No network, no file I/O, no code execution. Every document is
owned by exactly one tenant and every lookup is keyed by tenant, so there is
no code path that can see another tenant's data (the BOLA / cross-tenant
retrieval defence is structural, not a filter applied afterwards).

The abstention rule: a question is answered only if a single passage covers
enough of the question's (IDF-weighted) terms. Terms that appear nowhere in
the tenant's corpus count as uncovered, so out-of-corpus questions abstain.
"""

from __future__ import annotations

import hashlib
import math
import re
import threading
import time
import unicodedata
import uuid
from dataclasses import dataclass

ABSTAIN_MESSAGE = "I can't find this in the available documents."

# Function words plus generic question fillers ("how many", "how long").
_STOPWORDS = frozenset(
    """a an the and or but if of to in on at by for from with about as is are was were be
    been being do does did what which who whom whose when where why how this that these
    those it its i you he she we they them his her their our your my me can could should
    would will shall may might must not no yes than then so such there here into over
    under again also just only very many much long have has had get got any some please
    tell know""".split()
)

_TOKEN_RE = re.compile(r"[a-z0-9]+")
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n{2,}")


def _stem(token: str) -> str:
    if len(token) > 4 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 3 and token.endswith("s") and not token.endswith("ss"):
        return token[:-1]
    return token


def analyze(text: str) -> list[str]:
    """Lowercase, NFKC-normalise, tokenise, drop stopwords, light stemming."""
    text = unicodedata.normalize("NFKC", text).lower()
    return [
        _stem(t)
        for t in _TOKEN_RE.findall(text)
        if len(t) > 1 and t not in _STOPWORDS
    ]


def split_passages(text: str, max_chars: int = 400) -> list[str]:
    sentences = [s.strip() for s in _SENT_SPLIT.split(text) if s and s.strip()]
    passages: list[str] = []
    current = ""
    for sentence in sentences:
        if len(sentence) > max_chars:
            if current:
                passages.append(current)
                current = ""
            for i in range(0, len(sentence), max_chars):
                passages.append(sentence[i : i + max_chars])
            continue
        if current and len(current) + 1 + len(sentence) > max_chars:
            passages.append(current)
            current = sentence
        else:
            current = f"{current} {sentence}".strip()
    if current:
        passages.append(current)
    return passages


class QuotaExceeded(Exception):
    def __init__(self, which: str):
        super().__init__(which)
        self.which = which


class DuplicateDocument(Exception):
    pass


@dataclass(frozen=True)
class Passage:
    doc_id: str
    index: int
    text: str
    terms: frozenset


@dataclass(frozen=True)
class Document:
    id: str
    tenant: str  # internal only: never serialised into API responses
    title: str
    text: str
    source: str
    sha256: str
    created_at: float
    created_by: str  # internal only: never serialised into API responses


def _result(answered, answer=None, score=None, citations=None, reason=None):
    return {
        "answered": answered,
        "answer": answer,
        "message": None if answered else ABSTAIN_MESSAGE,
        "support_score": score,
        "citations": citations or [],
        "abstain_reason": reason,
    }


@dataclass(frozen=True)
class Hit:
    doc_id: str
    index: int
    title: str
    text: str


@dataclass(frozen=True)
class Retrieval:
    supported: bool
    reason: str | None
    score: float | None
    hits: tuple  # best-first; only passages that cleared the abstention threshold


def build_result(r: Retrieval) -> dict:
    """The extractive (no-model) answer for a retrieval."""
    if not r.supported:
        return _result(False, score=r.score, reason=r.reason)
    citations = [
        {"document_id": h.doc_id, "title": h.title, "passage_index": h.index, "snippet": h.text[:200]}
        for h in r.hits
    ]
    return _result(True, answer=r.hits[0].text, score=r.score, citations=citations)


class DocumentStore:
    """In-memory, tenant-partitioned store with quotas."""

    def __init__(
        self,
        max_docs_per_tenant: int = 200,
        max_chars_per_tenant: int = 2_000_000,
        support_threshold: float = 0.6,
    ):
        self._lock = threading.RLock()
        self._docs: dict[str, dict[str, Document]] = {}
        self._passages: dict[str, list[Passage]] = {}
        self.max_docs = max_docs_per_tenant
        self.max_chars = max_chars_per_tenant
        self.threshold = support_threshold

    # -- writes ---------------------------------------------------------
    def add(self, tenant: str, title: str, text: str, source: str, created_by: str) -> Document:
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        with self._lock:
            docs = self._docs.setdefault(tenant, {})
            if any(d.sha256 == digest for d in docs.values()):
                raise DuplicateDocument()
            if len(docs) >= self.max_docs:
                raise QuotaExceeded("max_documents")
            if sum(len(d.text) for d in docs.values()) + len(text) > self.max_chars:
                raise QuotaExceeded("max_characters")
            doc = Document(
                id=uuid.uuid4().hex,
                tenant=tenant,
                title=title,
                text=text,
                source=source,
                sha256=digest,
                created_at=time.time(),
                created_by=created_by,
            )
            docs[doc.id] = doc
            self._passages.setdefault(tenant, []).extend(self._index(doc))  # incremental: O(new doc)
            return doc

    def delete(self, tenant: str, doc_id: str) -> bool:
        with self._lock:
            docs = self._docs.get(tenant, {})
            if doc_id not in docs:
                return False
            del docs[doc_id]
            self._passages[tenant] = [p for p in self._passages.get(tenant, []) if p.doc_id != doc_id]
            return True

    # -- reads (always tenant-scoped) ------------------------------------
    def get(self, tenant: str, doc_id: str) -> Document | None:
        with self._lock:
            return self._docs.get(tenant, {}).get(doc_id)

    def list(self, tenant: str) -> list[Document]:
        with self._lock:
            return sorted(self._docs.get(tenant, {}).values(), key=lambda d: d.created_at)

    @staticmethod
    def _index(doc: Document) -> list[Passage]:
        return [Passage(doc.id, i, chunk, frozenset(analyze(chunk))) for i, chunk in enumerate(split_passages(doc.text))]

    # -- retrieval + abstention ------------------------------------------
    def retrieve(self, tenant: str, question: str, top_k: int = 3) -> "Retrieval":
        """Tenant-scoped retrieval plus the abstention decision. Deterministic, no model involved."""
        q_terms = list(dict.fromkeys(analyze(question)))
        if not q_terms:
            return Retrieval(False, "no_searchable_terms", None, ())
        with self._lock:
            passages = list(self._passages.get(tenant, []))
            titles = {d.id: d.title for d in self._docs.get(tenant, {}).values()}
        if not passages:
            return Retrieval(False, "no_documents", None, ())

        n = len(passages)
        df = {t: sum(1 for p in passages if t in p.terms) for t in q_terms}
        # Smoothed IDF: never near zero, so a term found in every passage still counts.
        idf = {t: math.log(1 + (n + 1) / (df[t] + 0.5)) for t in q_terms}
        total = sum(idf.values())

        scored = []
        for p in passages:
            matched = [t for t in q_terms if t in p.terms]
            coverage = sum(idf[t] for t in matched) / total
            scored.append((coverage, len(matched), p))
        # Stable sort on score only: ties keep ingestion order (earliest document, then passage order).
        # (Tie-breaking on the random document id made results differ from run to run.)
        scored.sort(key=lambda s: (-s[0], -s[1]))

        best_cov, best_matched, _ = scored[0]
        min_matched = 2 if len(q_terms) >= 2 else 1
        if best_cov < self.threshold or best_matched < min_matched:
            return Retrieval(False, "insufficient_support", round(best_cov, 3), ())

        hits = []
        for cov, matched, p in scored:
            if len(hits) >= top_k:
                break
            if cov >= self.threshold and matched >= min_matched:
                hits.append(Hit(p.doc_id, p.index, titles.get(p.doc_id, ""), p.text))
        return Retrieval(True, None, round(best_cov, 3), tuple(hits))

    def query(self, tenant: str, question: str, top_k: int = 3) -> dict:
        return build_result(self.retrieve(tenant, question, top_k))
