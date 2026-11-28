"""Test helpers: spins up the real HTTP server on an ephemeral port."""

from __future__ import annotations

import http.client
import json
import threading

from rag_abstain.core import DocumentStore
from rag_abstain.security import FailureTracker, KeyStore, RateLimiter, generate_key, hash_key
from rag_abstain.server import App, create_server

CORPUS_A = {
    "title": "Refund policy",
    "text": "Customers may request a refund within 30 days of purchase. Refunds are issued to the original payment method within 5 business days.",
    "source": "handbook.md",
}
CORPUS_B = {
    "title": "Tenant B secret roadmap",
    "text": "Project Zephyr launches in March and the codename for the unreleased product is Basilisk.",
    "source": "internal",
}


class Env:
    def __init__(self, *, limiter=None, ip_limiter=None, failures=None, max_concurrent=32, llm=None):
        self.keys = {}
        entries = []
        for kid, tenant, scopes in [
            ("a_admin", "tenant-a", ["admin", "query"]),
            ("a_query", "tenant-a", ["query"]),
            ("b_admin", "tenant-b", ["admin", "query"]),
            ("a_gen", "tenant-a", ["query", "generate"]),
            ("b_gen", "tenant-b", ["query", "generate"]),
        ]:
            key = generate_key()
            self.keys[kid] = key
            entries.append({"id": kid, "tenant": tenant, "scopes": scopes, "sha256": hash_key(key)})
        self.store = DocumentStore()
        self.app = App(
            KeyStore(entries),
            self.store,
            limiter=limiter or RateLimiter(capacity=1000, refill_per_sec=1000),
            ip_limiter=ip_limiter or RateLimiter(capacity=1000, refill_per_sec=1000),
            failures=failures or FailureTracker(max_failures=1000, window=60),
            max_concurrent=max_concurrent,
            llm=llm,
        )
        self.server = create_server("127.0.0.1", 0, self.app)
        self.port = self.server.server_address[1]
        self._t = threading.Thread(target=self.server.serve_forever, daemon=True)
        self._t.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def request(self, method, path, *, key=None, body=None, headers=None, raw_body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        h = dict(headers or {})
        if key:
            h.setdefault("Authorization", f"Bearer {self.keys.get(key, key)}")
        payload = raw_body
        if body is not None:
            payload = json.dumps(body).encode()
            h.setdefault("Content-Type", "application/json")
        elif raw_body is not None:
            h.setdefault("Content-Type", "application/json")
        conn.request(method, path, body=payload, headers=h)
        resp = conn.getresponse()
        data = resp.read()
        try:
            obj = json.loads(data) if data else None
        except ValueError:
            obj = None
        out = (resp.status, obj, {k.lower(): v for k, v in resp.getheaders()}, data)
        conn.close()
        return out

    def add_doc(self, key, doc):
        status, obj, _, _ = self.request("POST", "/v1/documents", key=key, body=doc)
        assert status == 201, (status, obj)
        return obj


# ---------------------------------------------------------------------------
# Static-analysis helpers (used by the supply-chain / excessive-agency tests)
# ---------------------------------------------------------------------------
import ast
import pathlib
import sys

PKG_DIR = pathlib.Path(__file__).resolve().parent.parent / "rag_abstain"


def package_sources():
    return {p.name: ast.parse(p.read_text(encoding="utf-8")) for p in sorted(PKG_DIR.glob("*.py"))}


def imported_modules(tree):
    """Absolute imports only (relative imports are our own package)."""
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods.update(a.name for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods.add(node.module)
            mods.update(f"{node.module}.{a.name}" for a in node.names)
    return mods


def stdlib_top_levels():
    return set(sys.stdlib_module_names)
