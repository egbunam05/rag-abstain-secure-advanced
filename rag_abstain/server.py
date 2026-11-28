"""HTTP API (stdlib http.server). TLS is expected to be terminated by a reverse
proxy; bind to 127.0.0.1 unless you know what you are doing."""

from __future__ import annotations

import json
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from .core import DocumentStore, DuplicateDocument, QuotaExceeded, Retrieval, build_result
from .security import (
    DOC_ID_RE,
    FailureTracker,
    KeyStore,
    RateLimiter,
    ValidationError,
    audit,
    find_secrets,
    fingerprint,
    parse_bearer,
    sanitize_output,
    screen_injection,
    validate_document,
    validate_query,
)

MAX_BODY_BYTES = 131_072
SECURITY_HEADERS = {
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cross-Origin-Resource-Policy": "same-origin",
}
_DOC_PATH = re.compile(r"/v1/documents/([^/]+)")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, headers: dict | None = None):
        super().__init__(message)
        self.status, self.code, self.message, self.headers = status, code, message, headers or {}


def _public_doc(doc, include_text: bool = False) -> dict:
    out = {
        "id": doc.id,
        "title": sanitize_output(doc.title, 200),
        "source": sanitize_output(doc.source, 300),
        "chars": len(doc.text),
        "created_at": int(doc.created_at),
    }
    if include_text:
        out["text"] = sanitize_output(doc.text, 20_000)
    return out  # tenant, created_by and sha256 are deliberately not exposed


class App:
    def __init__(
        self,
        keystore: KeyStore,
        store: DocumentStore,
        limiter: RateLimiter | None = None,
        ip_limiter: RateLimiter | None = None,
        failures: FailureTracker | None = None,
        max_concurrent: int = 32,
        llm=None,
    ):
        self.llm = llm  # optional LLMService; None = extractive only, no outbound traffic
        self.keys = keystore
        self.store = store
        self.limiter = limiter or RateLimiter(capacity=30, refill_per_sec=1.0)
        self.ip_limiter = ip_limiter or RateLimiter(capacity=60, refill_per_sec=2.0)
        self.failures = failures or FailureTracker(max_failures=5, window=300.0)
        self._slots = threading.BoundedSemaphore(max_concurrent)

    # ------------------------------------------------------------------
    def handle(self, method: str, target: str, headers: dict, read_body, client_ip: str):
        """Returns (status, extra_headers, json_object)."""
        rid = uuid.uuid4().hex[:16]
        t0 = time.monotonic()
        ctx = {"request_id": rid, "ip": client_ip, "method": method, "route": "?", "key_id": None, "tenant": None}
        if not self._slots.acquire(blocking=False):
            status, extra, obj = self._error(ApiError(503, "busy", "Server is busy."), rid)
            ctx["route"] = "-"
        else:
            try:
                status, extra, obj = self._dispatch(method, target, headers, read_body, client_ip, ctx)
            except ApiError as e:
                status, extra, obj = self._error(e, rid)
            except ValidationError as e:
                status, extra, obj = self._error(ApiError(400, e.code, e.message), rid)
            except Exception:  # never leak internals
                audit(event="internal_error", **ctx)
                status, extra, obj = self._error(ApiError(500, "internal_error", "Internal server error."), rid)
            finally:
                self._slots.release()
        extra = {"X-Request-ID": rid, **extra}
        audit(event="request", status=status, ms=int((time.monotonic() - t0) * 1000), **ctx)
        return status, extra, obj

    @staticmethod
    def _error(e: ApiError, rid: str):
        body = {"error": {"code": e.code, "message": e.message, "request_id": rid}}
        return e.status, e.headers, body

    # ------------------------------------------------------------------
    def _dispatch(self, method, target, headers, read_body, client_ip, ctx):
        parts = urlsplit(target)
        path = parts.path
        if parts.query or parts.fragment:
            raise ApiError(400, "invalid_request", "Query strings are not supported.")

        route, doc_id = None, None
        if path == "/healthz":
            route = "/healthz"
        elif path == "/v1/query":
            route = "/v1/query"
        elif path == "/v1/documents":
            route = "/v1/documents"
        else:
            m = _DOC_PATH.fullmatch(path)
            if m:
                route, doc_id = "/v1/documents/{id}", m.group(1)
        ctx["route"] = route or "unknown"
        if route is None:
            raise ApiError(404, "not_found", "Not found.")

        table = {
            ("/healthz", "GET"): None,
            ("/v1/query", "POST"): "query",
            ("/v1/documents", "POST"): "admin",
            ("/v1/documents", "GET"): "admin",
            ("/v1/documents/{id}", "GET"): "admin",
            ("/v1/documents/{id}", "DELETE"): "admin",
        }
        if (route, method) not in table:
            allowed = ", ".join(sorted(m for (r, m) in table if r == route))
            raise ApiError(405, "method_not_allowed", "Method not allowed.", {"Allow": allowed})

        if route == "/healthz":
            return 200, {}, {"status": "ok"}

        # --- layer 1: pre-auth throttling ---------------------------------
        blocked, retry = self.failures.blocked(client_ip)
        if blocked:
            raise ApiError(429, "too_many_failures", "Too many failed attempts.", {"Retry-After": str(int(retry) + 1)})
        ok, retry = self.ip_limiter.allow(client_ip)
        if not ok:
            raise ApiError(429, "rate_limited", "Rate limit exceeded.", {"Retry-After": str(int(retry) + 1)})

        # --- layer 2: authentication ----------------------------------------
        token = parse_bearer(headers.get("authorization"))
        principal = self.keys.authenticate(token)
        if principal is None:
            self.failures.record(client_ip)
            raise ApiError(401, "unauthorized", "Missing or invalid credentials.", {"WWW-Authenticate": "Bearer"})
        ctx["key_id"], ctx["tenant"] = principal.key_id, principal.tenant

        # --- layer 3: authorisation (function level) --------------------------
        needed = table[(route, method)]
        if needed not in principal.scopes:
            audit(event="forbidden", needed=needed, **ctx)
            raise ApiError(403, "forbidden", "Insufficient scope.")

        # --- layer 4: per-key rate limit ---------------------------------------
        cost = 5.0 if method == "POST" and route == "/v1/documents" else 1.0
        ok, retry = self.limiter.allow(principal.key_id, cost)
        if not ok:
            raise ApiError(429, "rate_limited", "Rate limit exceeded.", {"Retry-After": str(int(retry) + 1)})

        tenant = principal.tenant

        # --- handlers ---------------------------------------------------------------
        if route == "/v1/query":
            data = self._json_body(headers, read_body)
            v = validate_query(data)
            if v["generate"]:
                if "generate" not in principal.scopes:  # data-egress consent is a separate scope
                    audit(event="forbidden", needed="generate", **ctx)
                    raise ApiError(403, "forbidden", "Insufficient scope.")
                if self.llm is None:
                    raise ApiError(501, "generation_unavailable", "Generation is not configured on this server.")
            self._policy_check(v["question"], ctx, "query")
            retrieval = self.store.retrieve(tenant, v["question"], v["top_k"])
            result = build_result(retrieval)
            result["generation"] = "extractive"
            if v["generate"] and retrieval.supported:  # only after the gate passed, and it sees only the single best passage
                out, _status = self.llm.answer(principal.key_id, v["question"], retrieval.hits[:1])
                if out is None:
                    result["generation"] = "extractive_fallback"  # reason is audit-only: no oracle for attackers
                elif out.get("declined"):
                    result = build_result(Retrieval(False, "model_declined", retrieval.score, ()))
                    result["generation"] = "llm"
                else:
                    result = {
                        "answered": True, "answer": out["answer"], "message": None, "support_score": retrieval.score,
                        "citations": [{"document_id": h.doc_id, "title": h.title, "passage_index": h.index, "snippet": q[:200]}
                                      for q, h in out["sources"]],
                        "abstain_reason": None, "generation": "llm",
                    }
            result["answer"] = sanitize_output(result["answer"]) if result["answer"] else None
            for c in result["citations"]:
                c["title"] = sanitize_output(c["title"], 200)
                c["snippet"] = sanitize_output(c["snippet"], 200)
            audit(event="query", q=fingerprint(v["question"]), q_len=len(v["question"]), answered=result["answered"],
                  reason=result["abstain_reason"], generation=result["generation"], **ctx)
            return 200, {}, result

        if route == "/v1/documents" and method == "POST":
            data = self._json_body(headers, read_body)
            v = validate_document(data)
            blob = f"{v['title']}\n{v['source']}\n{v['text']}"
            flags = screen_injection(blob)
            secrets = find_secrets(blob)
            if flags or secrets:
                audit(event="document_rejected", injection=flags, secrets=secrets, **ctx)
                raise ApiError(422, "unsafe_content", "Document rejected by content policy.")
            try:
                doc = self.store.add(tenant, v["title"], v["text"], v["source"], principal.key_id)
            except DuplicateDocument:
                raise ApiError(409, "duplicate_document", "An identical document already exists.")
            except QuotaExceeded as q:
                raise ApiError(413, "quota_exceeded", f"Tenant quota exceeded ({q.which}).")
            audit(event="document_created", doc=doc.id, **ctx)
            return 201, {"Location": f"/v1/documents/{doc.id}"}, _public_doc(doc)

        if route == "/v1/documents" and method == "GET":
            return 200, {}, {"documents": [_public_doc(d) for d in self.store.list(tenant)]}

        # /v1/documents/{id}
        if not DOC_ID_RE.fullmatch(doc_id or ""):
            raise ApiError(404, "not_found", "Not found.")
        if method == "GET":
            doc = self.store.get(tenant, doc_id)
            if doc is None:  # same answer for "missing" and "belongs to someone else"
                raise ApiError(404, "not_found", "Not found.")
            return 200, {}, _public_doc(doc, include_text=True)
        if not self.store.delete(tenant, doc_id):
            raise ApiError(404, "not_found", "Not found.")
        audit(event="document_deleted", doc=doc_id, **ctx)
        return 200, {}, {"deleted": True}

    # ------------------------------------------------------------------
    def _policy_check(self, text: str, ctx: dict, kind: str) -> None:
        flags, secrets = screen_injection(text), find_secrets(text)
        if flags or secrets:
            audit(event="input_rejected", kind=kind, injection=flags, secrets=secrets, **ctx)
            raise ApiError(400, "policy_violation", "Request rejected by content policy.")

    @staticmethod
    def _json_body(headers: dict, read_body) -> object:
        if "transfer-encoding" in headers:
            raise ApiError(411, "length_required", "Chunked bodies are not supported; send Content-Length.")
        ctype = headers.get("content-type", "").split(";")[0].strip().lower()
        if ctype != "application/json":
            raise ApiError(415, "unsupported_media_type", "Content-Type must be application/json.")
        raw_len = headers.get("content-length", "")
        if not raw_len.isascii() or not raw_len.isdigit():
            raise ApiError(411, "length_required", "A valid Content-Length is required.")
        length = int(raw_len)
        if length == 0:
            raise ApiError(400, "invalid_body", "Request body is empty.")
        if length > MAX_BODY_BYTES:
            raise ApiError(413, "payload_too_large", "Request body too large.")
        raw = read_body(length)
        if len(raw) != length:
            raise ApiError(400, "invalid_body", "Incomplete request body.")

        def _no_constants(_name):
            raise ValueError("non-finite number")

        try:
            return json.loads(raw.decode("utf-8"), parse_constant=_no_constants)
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise ApiError(400, "invalid_json", "Body is not valid JSON.") from None


# ----------------------------------------------------------------------
def make_handler(app: App):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        timeout = 10  # slow-client (slowloris) protection

        def version_string(self) -> str:
            return "rag-abstain"

        def log_message(self, *args):  # request logging goes through audit()
            pass

        def _run(self):
            headers = {k.lower(): v for k, v in self.headers.items()}
            status, extra, obj = app.handle(
                self.command, self.path, headers, lambda n: self.rfile.read(n), self.client_address[0]
            )
            payload = json.dumps(obj, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(payload)))
            for k, v in {**SECURITY_HEADERS, **extra}.items():
                self.send_header(k, v)
            if status >= 400:
                self.send_header("Connection", "close")  # unread body must not poison the next request
                self.close_connection = True
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(payload)

        do_GET = do_POST = do_DELETE = do_PUT = do_PATCH = do_OPTIONS = do_HEAD = _run

    return Handler


class ApiServer(ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64


def create_server(host: str, port: int, app: App) -> ApiServer:
    return ApiServer((host, port), make_handler(app))
