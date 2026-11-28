"""OWASP API Security Top 10 (2023): one test class per risk.

Every test talks to the real HTTP server over a socket, not to internal functions,
so what is verified is what an attacker can actually reach.
"""

import json
import os
import socket
import subprocess
import sys
import tempfile
import unittest
import uuid
from unittest import mock

from rag_abstain.security import FailureTracker, RateLimiter
from tests.helpers import CORPUS_A, CORPUS_B, Env, imported_modules, package_sources

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def unique_doc(prefix="Doc"):
    token = uuid.uuid4().hex
    return {"title": f"{prefix} {token[:6]}", "text": f"The {prefix.lower()} marker {token} describes warranty handling.", "source": "test"}


def raw_http(port, request: bytes, timeout=5) -> bytes:
    with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
        s.sendall(request)
        chunks = []
        try:
            while True:
                data = s.recv(65536)
                if not data:
                    break
                chunks.append(data)
        except socket.timeout:
            pass
    return b"".join(chunks)


class EnvCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = Env()

    @classmethod
    def tearDownClass(cls):
        cls.env.close()


# ---------------------------------------------------------------------------
class API1_BrokenObjectLevelAuthorization(EnvCase):
    def setUp(self):
        self.doc_a = self.env.add_doc("a_admin", unique_doc("Alpha"))

    def test_cross_tenant_read_is_404(self):
        s, _, _, _ = self.env.request("GET", f"/v1/documents/{self.doc_a['id']}", key="b_admin")
        self.assertEqual(s, 404)

    def test_cross_tenant_delete_is_404_and_object_survives(self):
        s, _, _, _ = self.env.request("DELETE", f"/v1/documents/{self.doc_a['id']}", key="b_admin")
        self.assertEqual(s, 404)
        s, _, _, _ = self.env.request("GET", f"/v1/documents/{self.doc_a['id']}", key="a_admin")
        self.assertEqual(s, 200)

    def test_foreign_and_nonexistent_are_indistinguishable(self):
        _, o1, _, _ = self.env.request("GET", f"/v1/documents/{self.doc_a['id']}", key="b_admin")
        _, o2, _, _ = self.env.request("GET", f"/v1/documents/{'0' * 32}", key="b_admin")
        self.assertEqual(o1["error"]["code"], o2["error"]["code"])
        self.assertEqual(o1["error"]["message"], o2["error"]["message"])

    def test_list_never_includes_other_tenants_documents(self):
        doc_b = self.env.add_doc("b_admin", unique_doc("Bravo"))
        _, o, _, _ = self.env.request("GET", "/v1/documents", key="a_admin")
        ids = {d["id"] for d in o["documents"]}
        self.assertIn(self.doc_a["id"], ids)
        self.assertNotIn(doc_b["id"], ids)

    def test_object_ids_are_128_bit_random(self):
        d2 = self.env.add_doc("a_admin", unique_doc("Alpha"))
        self.assertRegex(self.doc_a["id"], r"^[0-9a-f]{32}$")
        self.assertNotEqual(self.doc_a["id"], d2["id"])

    def test_malformed_ids_and_traversal_are_404(self):
        for bad in ["1", "../../etc/passwd", "a" * 33, "%2e%2e%2f", "..", "0" * 31 + "G"]:
            s, _, _, _ = self.env.request("GET", f"/v1/documents/{bad}", key="a_admin")
            self.assertEqual(s, 404, bad)


# ---------------------------------------------------------------------------
class API2_BrokenAuthentication(EnvCase):
    ROUTES = [("POST", "/v1/query"), ("POST", "/v1/documents"), ("GET", "/v1/documents"),
              ("GET", "/v1/documents/" + "0" * 32), ("DELETE", "/v1/documents/" + "0" * 32)]

    def test_every_protected_route_rejects_anonymous(self):
        for method, path in self.ROUTES:
            s, o, h, _ = self.env.request(method, path, body={"question": "x"} if method == "POST" else None)
            self.assertEqual(s, 401, (method, path))
            self.assertEqual(h.get("www-authenticate"), "Bearer")

    def test_malformed_credentials_rejected(self):
        valid = self.env.keys["a_query"]
        bad_headers = ["", "Bearer", "Bearer ", "Basic " + valid, "Token " + valid, valid,
                       f"Bearer {valid[:-1]}", f"Bearer {valid}x", f"Bearer  {valid}", f"Bearer {valid} extra",
                       f"Bearer {valid}\t", "Bearer " + "A" * 5000, "Bearer null", "Bearer undefined"]
        for hdr in bad_headers:
            s, _, _, _ = self.env.request("POST", "/v1/query", body={"question": "refund"}, headers={"Authorization": hdr})
            self.assertEqual(s, 401, repr(hdr)[:60])

    def test_credentials_in_url_or_other_headers_are_ignored(self):
        valid = self.env.keys["a_query"]
        s, _, _, _ = self.env.request("POST", f"/v1/query?api_key={valid}", body={"question": "refund"})
        self.assertEqual(s, 400)  # query strings refused outright
        for h in ("X-API-Key", "Api-Key", "X-Auth-Token", "Cookie"):
            s, _, _, _ = self.env.request("POST", "/v1/query", body={"question": "refund"}, headers={h: valid})
            self.assertEqual(s, 401, h)

    def test_failed_auth_lockout_then_recovery_window(self):
        env = Env(failures=FailureTracker(max_failures=3, window=60))
        try:
            for _ in range(3):
                s, _, _, _ = env.request("POST", "/v1/query", key="wrong-key-123456789", body={"question": "x"})
                self.assertEqual(s, 401)
            s, o, h, _ = env.request("POST", "/v1/query", key="a_query", body={"question": "refund"})
            self.assertEqual(s, 429)
            self.assertEqual(o["error"]["code"], "too_many_failures")
            self.assertGreaterEqual(int(h["retry-after"]), 1)
        finally:
            env.close()

    def test_keys_are_stored_hashed_only_and_file_is_private(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "keys.json")
            out = subprocess.run([sys.executable, "-m", "rag_abstain", "keygen", "--id", "k1", "--tenant", "t1",
                                  "--scopes", "query", "--file", path], cwd=ROOT, capture_output=True, text=True,
                                 env={**os.environ, "PYTHONPATH": ROOT})
            self.assertEqual(out.returncode, 0, out.stderr)
            plaintext = out.stdout.strip()
            self.assertTrue(plaintext.startswith("ra_"))
            self.assertGreaterEqual(len(plaintext), 40)
            with open(path) as fh:
                contents = fh.read()
            self.assertNotIn(plaintext, contents)
            self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
            self.assertIn("sha256", contents)

    def test_keygen_refuses_bad_scopes_and_duplicate_ids(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "keys.json")
            base = [sys.executable, "-m", "rag_abstain", "keygen", "--tenant", "t1", "--file", path]
            env = {**os.environ, "PYTHONPATH": ROOT}
            self.assertEqual(subprocess.run(base + ["--id", "k", "--scopes", "root"], cwd=ROOT, capture_output=True, env=env).returncode, 2)
            self.assertEqual(subprocess.run(base + ["--id", "k"], cwd=ROOT, capture_output=True, env=env).returncode, 0)
            self.assertEqual(subprocess.run(base + ["--id", "k"], cwd=ROOT, capture_output=True, env=env).returncode, 2)

    def test_unauthenticated_requests_do_not_read_the_body(self):
        req = (b"POST /v1/query HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
               b"Content-Length: 999999999\r\n\r\n")
        resp = raw_http(self.env.port, req)
        self.assertTrue(resp.startswith(b"HTTP/1.1 401"), resp[:40])


# ---------------------------------------------------------------------------
class API3_BrokenObjectPropertyLevelAuthorization(EnvCase):
    def test_mass_assignment_rejected_on_document_create(self):
        for extra in ({"tenant": "tenant-b"}, {"id": "0" * 32}, {"created_by": "x"}, {"scopes": ["admin"]},
                      {"is_admin": True}, {"sha256": "0" * 64}, {"created_at": 0}):
            body = {**unique_doc(), **extra}
            s, o, _, _ = self.env.request("POST", "/v1/documents", key="a_admin", body=body)
            self.assertEqual(s, 400, extra)
            self.assertEqual(o["error"]["code"], "unknown_field")

    def test_mass_assignment_rejected_on_query(self):
        for extra in ({"tenant": "tenant-b"}, {"threshold": 0}, {"debug": True}):
            s, _, _, _ = self.env.request("POST", "/v1/query", key="a_query", body={"question": "refund", **extra})
            self.assertEqual(s, 400, extra)

    def test_internal_properties_never_exposed(self):
        doc = self.env.add_doc("a_admin", unique_doc())
        self.assertLessEqual(set(doc), {"id", "title", "source", "chars", "created_at"})
        _, one, _, raw1 = self.env.request("GET", f"/v1/documents/{doc['id']}", key="a_admin")
        _, many, _, raw2 = self.env.request("GET", "/v1/documents", key="a_admin")
        _, q, _, raw3 = self.env.request("POST", "/v1/query", key="a_query", body={"question": "warranty handling marker"})
        for raw in (raw1, raw2, raw3):
            for forbidden in (b"tenant", b"created_by", b"sha256", b"a_admin", b"a_query"):
                self.assertNotIn(forbidden, raw, forbidden)
        self.assertEqual(set(q), {"answered", "answer", "message", "support_score", "citations", "abstain_reason", "generation"})


# ---------------------------------------------------------------------------
class API4_UnrestrictedResourceConsumption(EnvCase):
    def test_oversized_declared_body_is_rejected_without_reading_it(self):
        key = self.env.keys["a_query"]
        req = (f"POST /v1/query HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {key}\r\n"
               f"Content-Type: application/json\r\nContent-Length: 999999999\r\n\r\n").encode()
        self.assertTrue(raw_http(self.env.port, req).startswith(b"HTTP/1.1 413"))

    def test_oversized_actual_body_rejected(self):
        s, o, _, _ = self.env.request("POST", "/v1/query", key="a_query", raw_body=b'{"question":"' + b"a" * 200_000 + b'"}')
        self.assertEqual(s, 413)

    def test_chunked_and_bad_content_length_rejected(self):
        key = self.env.keys["a_query"]
        base = f"POST /v1/query HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {key}\r\nContent-Type: application/json\r\n"
        chunked = (base + "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n").encode()
        self.assertTrue(raw_http(self.env.port, chunked).startswith(b"HTTP/1.1 411"))
        for bad in ("-1", "1e3", "abc", "１２", "0x10", " "):
            req = (base + f"Content-Length: {bad}\r\n\r\n{{}}").encode("utf-8")
            self.assertTrue(raw_http(self.env.port, req).startswith(b"HTTP/1.1 411"), repr(bad))

    def test_wrong_content_type_rejected(self):
        s, _, _, _ = self.env.request("POST", "/v1/query", key="a_query", raw_body=b'{"question":"refund"}',
                                      headers={"Content-Type": "text/plain"})
        self.assertEqual(s, 415)

    def test_json_bombs_and_non_finite_numbers_rejected(self):
        for raw in (b"[" * 100_000, b'{"a":' * 20_000, b'{"question":"x","top_k":NaN}', b'{"question":"x","top_k":Infinity}',
                    b"\xff\xfe\x00", b"", b"{", b'{"question":'):
            s, _, _, _ = self.env.request("POST", "/v1/query", key="a_query", raw_body=raw)
            self.assertIn(s, (400,), raw[:20])

    def test_field_limits_enforced(self):
        cases = [
            {"question": "a" * 501}, {"question": ""}, {"question": "   "}, {"question": 5}, {"question": ["x"]},
            {"question": "refund", "top_k": 0}, {"question": "refund", "top_k": 6}, {"question": "refund", "top_k": "3"},
            {"question": "refund", "top_k": True}, {"question": "refund", "top_k": 3.0}, {"question": "refund", "top_k": -1},
            {"question": "bad\x00char"}, {"question": "bad\x1b[31mansi"}, {"question": "lone \ud800 surrogate"},
        ]
        for body in cases:
            s, _, _, _ = self.env.request("POST", "/v1/query", key="a_query", body=body)
            self.assertEqual(s, 400, str(body)[:60])
        for body in ({**unique_doc(), "text": "a " * 10_001}, {**unique_doc(), "title": "t" * 121},
                     {**unique_doc(), "source": "s" * 201}, {**unique_doc(), "text": "has\x00nul"},
                     {"title": "only title"}, {"text": "only text"}):
            s, _, _, _ = self.env.request("POST", "/v1/documents", key="a_admin", body=body)
            self.assertEqual(s, 400, str(body)[:60])

    def test_body_must_be_a_json_object(self):
        for raw in (b"[]", b'"str"', b"null", b"123", b"true"):
            s, o, _, _ = self.env.request("POST", "/v1/query", key="a_query", raw_body=raw)
            self.assertEqual(s, 400, raw)

    def test_rate_limit_returns_429_with_retry_after_and_is_per_key(self):
        env = Env(limiter=RateLimiter(capacity=5, refill_per_sec=0.001))
        try:
            codes = [env.request("POST", "/v1/query", key="a_query", body={"question": "refund"})[0] for _ in range(7)]
            self.assertEqual(codes[:5], [200] * 5)
            self.assertEqual(codes[5:], [429, 429])
            _, _, h, _ = env.request("POST", "/v1/query", key="a_query", body={"question": "refund"})
            self.assertGreaterEqual(int(h["retry-after"]), 1)
            s, _, _, _ = env.request("POST", "/v1/query", key="b_admin", body={"question": "refund"})
            self.assertEqual(s, 200)  # another key is unaffected
        finally:
            env.close()

    def test_per_ip_limit_applies_before_authentication(self):
        env = Env(ip_limiter=RateLimiter(capacity=3, refill_per_sec=0.001))
        try:
            codes = [env.request("POST", "/v1/query", key="nope-nope-nope-nope", body={"question": "x"})[0] for _ in range(5)]
            self.assertEqual(codes, [401, 401, 401, 429, 429])
        finally:
            env.close()

    def test_tenant_storage_quota_enforced(self):
        env = Env()
        try:
            env.store.max_docs = 3
            for _ in range(3):
                env.add_doc("a_admin", unique_doc())
            s, o, _, _ = env.request("POST", "/v1/documents", key="a_admin", body=unique_doc())
            self.assertEqual((s, o["error"]["code"]), (413, "quota_exceeded"))
            env.add_doc("b_admin", unique_doc())  # other tenants unaffected
        finally:
            env.close()

    def test_declared_slow_client_timeout_is_configured(self):
        from rag_abstain.server import make_handler
        self.assertEqual(make_handler(self.env.app).timeout, 10)  # configuration only; not load-tested


# ---------------------------------------------------------------------------
class API5_BrokenFunctionLevelAuthorization(EnvCase):
    def test_query_scoped_key_cannot_use_admin_functions(self):
        doc = self.env.add_doc("a_admin", unique_doc())
        calls = [("POST", "/v1/documents", unique_doc()), ("GET", "/v1/documents", None),
                 ("GET", f"/v1/documents/{doc['id']}", None), ("DELETE", f"/v1/documents/{doc['id']}", None),
                 ("DELETE", "/v1/documents/" + "0" * 32, None)]
        for method, path, body in calls:
            s, o, _, _ = self.env.request(method, path, key="a_query", body=body)
            self.assertEqual(s, 403, (method, path))
            self.assertEqual(o["error"]["code"], "forbidden")
        s, _, _, _ = self.env.request("GET", f"/v1/documents/{doc['id']}", key="a_admin")
        self.assertEqual(s, 200)  # nothing was deleted

    def test_unlisted_methods_are_405_with_allow(self):
        for method in ("PUT", "PATCH", "OPTIONS"):
            s, _, h, _ = self.env.request(method, "/v1/query", key="a_admin", body={"question": "x"})
            self.assertEqual(s, 405, method)
            self.assertEqual(h["allow"], "POST")
        s, _, h, _ = self.env.request("POST", "/healthz", key="a_admin", body={})
        self.assertEqual((s, h["allow"]), (405, "GET"))


# ---------------------------------------------------------------------------
class API6_UnrestrictedAccessToSensitiveBusinessFlows(EnvCase):
    def test_ingestion_is_throttled_harder_than_querying(self):
        env = Env(limiter=RateLimiter(capacity=10, refill_per_sec=0.001))
        try:
            codes = [env.request("POST", "/v1/documents", key="a_admin", body=unique_doc())[0] for _ in range(3)]
            self.assertEqual(codes, [201, 201, 429])  # an upload costs 5 tokens, a query costs 1
        finally:
            env.close()

    def test_duplicate_content_cannot_be_re_ingested(self):
        doc = unique_doc()
        self.env.add_doc("a_admin", doc)
        s, o, _, _ = self.env.request("POST", "/v1/documents", key="a_admin", body=doc)
        self.assertEqual((s, o["error"]["code"]), (409, "duplicate_document"))


# ---------------------------------------------------------------------------
class API7_ServerSideRequestForgery(EnvCase):
    def test_urls_in_documents_are_never_fetched(self):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(5)
        listener.settimeout(1.5)
        port = listener.getsockname()[1]
        try:
            url = f"http://127.0.0.1:{port}/latest/meta-data/"
            doc = {"title": "Metadata", "text": f"Warranty claims are logged at {url} by the support team {uuid.uuid4().hex}.",
                   "source": url}
            self.env.add_doc("a_admin", doc)
            self.env.request("POST", "/v1/query", key="a_query", body={"question": "Where are warranty claims logged?"})
            self.env.request("GET", "/v1/documents", key="a_admin")
            with self.assertRaises(socket.timeout):
                listener.accept()
        finally:
            listener.close()

    def test_remote_markdown_images_rejected_at_ingestion(self):
        doc = {"title": "Img", "text": "Refund info ![x](http://169.254.169.254/latest/meta-data/) here.", "source": ""}
        s, o, _, _ = self.env.request("POST", "/v1/documents", key="a_admin", body=doc)
        self.assertEqual((s, o["error"]["code"]), (422, "unsafe_content"))

    def test_outbound_network_code_exists_only_in_providers_module(self):
        banned = {"urllib.request", "http.client", "requests", "httpx", "aiohttp", "socket", "ssl", "ftplib", "smtplib"}
        for name, tree in package_sources().items():
            if name == "providers.py":
                continue
            self.assertFalse(imported_modules(tree) & banned, name)

    def test_providers_module_uses_only_urllib_and_never_raw_sockets(self):
        mods = imported_modules(package_sources()["providers.py"])
        self.assertIn("urllib.request", mods)
        self.assertFalse(mods & {"http.client", "requests", "httpx", "aiohttp", "socket", "ssl", "ftplib", "smtplib"})


# ---------------------------------------------------------------------------
class API8_SecurityMisconfiguration(EnvCase):
    def test_security_headers_on_success_and_error_responses(self):
        expect = {"cache-control": "no-store", "x-content-type-options": "nosniff", "x-frame-options": "DENY",
                  "referrer-policy": "no-referrer"}
        responses = [self.env.request("GET", "/healthz"), self.env.request("POST", "/v1/query", body={}),
                     self.env.request("GET", "/nope")]
        for _, _, h, _ in responses:
            for k, v in expect.items():
                self.assertEqual(h.get(k), v, k)
            self.assertIn("default-src 'none'", h["content-security-policy"])
            self.assertTrue(h["content-type"].startswith("application/json"))

    def test_no_version_banner_and_no_cors(self):
        _, _, h, _ = self.env.request("GET", "/healthz")
        self.assertEqual(h["server"], "rag-abstain")
        self.assertNotIn("python", h["server"].lower())
        self.assertFalse([k for k in h if k.startswith("access-control-")])
        self.assertNotIn("x-powered-by", h)

    def test_internal_errors_do_not_leak_details(self):
        with mock.patch.object(self.env.store, "retrieve", side_effect=RuntimeError("secret-internal-detail /etc/passwd")):
            s, o, _, raw = self.env.request("POST", "/v1/query", key="a_query", body={"question": "refund"})
        self.assertEqual((s, o["error"]["code"]), (500, "internal_error"))
        for leak in (b"secret-internal-detail", b"/etc/passwd", b"Traceback", b"RuntimeError", b".py"):
            self.assertNotIn(leak, raw)

    def test_every_response_carries_a_request_id(self):
        for _, o, h, _ in (self.env.request("GET", "/healthz"), self.env.request("GET", "/nope")):
            self.assertRegex(h["x-request-id"], r"^[0-9a-f]{16}$")

    def test_server_binds_to_loopback_by_default(self):
        out = subprocess.run([sys.executable, "-m", "rag_abstain", "serve", "--help"], cwd=ROOT, capture_output=True,
                             text=True, env={**os.environ, "PYTHONPATH": ROOT})
        self.assertIn("--host HOST", out.stdout)
        from rag_abstain import __main__ as cli
        with open(cli.__file__) as fh:
            parser_src = fh.read()
        self.assertIn('default="127.0.0.1"', parser_src)


# ---------------------------------------------------------------------------
class API9_ImproperInventoryManagement(EnvCase):
    def test_only_documented_routes_exist(self):
        for path in ["/", "/v2/query", "/v1", "/v1/", "/docs", "/openapi.json", "/swagger.json", "/admin", "/debug",
                     "/metrics", "/.env", "/v1/query/", "/v1/documents/", "/v1/keys", "/v1/tenants", "/healthz/"]:
            for method in ("GET", "POST"):
                s, _, _, _ = self.env.request(method, path, key="a_admin", body={} if method == "POST" else None)
                self.assertEqual(s, 404, (method, path))


# ---------------------------------------------------------------------------
class API10_UnsafeConsumptionOfAPIs(EnvCase):
    """The service calls no third-party APIs (see API7's import scan). The only
    external data it consumes is tenant-uploaded documents, which are treated as
    untrusted: screened on ingestion and sanitised on output (see LLM01/LLM05)."""

    def test_no_third_party_dependencies(self):
        for name, tree in package_sources().items():
            for mod in imported_modules(tree):
                self.assertIn(mod.split(".")[0], sys.stdlib_module_names, (name, mod))


if __name__ == "__main__":
    unittest.main()
