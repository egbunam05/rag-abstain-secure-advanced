"""Unit tests for the retrieval core and security primitives."""

import unittest

from rag_abstain.core import DocumentStore, DuplicateDocument, QuotaExceeded, analyze, split_passages
from rag_abstain.security import (FailureTracker, KeyStore, RateLimiter, ValidationError, generate_key, hash_key,
                                  parse_bearer, sanitize_output, validate_document, validate_query)


class Clock:
    def __init__(self):
        self.t = 0.0

    def __call__(self):
        return self.t


class CoreTests(unittest.TestCase):
    def setUp(self):
        self.s = DocumentStore()
        self.s.add("t1", "Refunds", "Refunds are issued within 5 business days. Customers have 30 days to request one.", "", "k")

    def test_answers_when_supported_and_abstains_when_not(self):
        self.assertTrue(self.s.query("t1", "How many days to request a refund?")["answered"])
        r = self.s.query("t1", "Who is the CEO?")
        self.assertFalse(r["answered"])
        self.assertEqual(r["abstain_reason"], "insufficient_support")

    def test_tenant_isolation_is_structural(self):
        self.assertEqual(self.s.query("t2", "refund")["abstain_reason"], "no_documents")
        self.assertIsNone(self.s.get("t2", self.s.list("t1")[0].id))
        self.assertFalse(self.s.delete("t2", self.s.list("t1")[0].id))

    def test_threshold_is_respected(self):
        strict = DocumentStore(support_threshold=0.99)
        strict.add("t", "A", "Refunds take five days.", "", "k")
        self.assertFalse(strict.query("t", "refund days weekend")["answered"])

    def test_single_term_questions_need_exact_support(self):
        self.assertTrue(self.s.query("t1", "refund")["answered"])
        self.assertFalse(self.s.query("t1", "cryptocurrency")["answered"])

    def test_duplicates_and_quotas(self):
        with self.assertRaises(DuplicateDocument):
            self.s.add("t1", "Again", "Refunds are issued within 5 business days. Customers have 30 days to request one.", "", "k")
        small = DocumentStore(max_docs_per_tenant=1, max_chars_per_tenant=50)
        small.add("t", "a", "short", "", "k")
        with self.assertRaises(QuotaExceeded):
            small.add("t", "b", "another", "", "k")
        tiny = DocumentStore(max_chars_per_tenant=10)
        with self.assertRaises(QuotaExceeded):
            tiny.add("t", "a", "this text is longer than ten characters", "", "k")

    def test_ranking_ties_are_deterministic_earliest_document_wins(self):
        for _ in range(40):  # random document ids would flip this roughly half the time
            s = DocumentStore()
            first = s.add("t", "First", "Warranty claims are processed within five days.", "", "k")
            s.add("t", "Second", "Warranty claims are handled within seven days.", "", "k")
            hits = s.retrieve("t", "How are warranty claims processed?").hits
            self.assertEqual(hits[0].doc_id, first.id)

    def test_delete_removes_from_index(self):
        d = self.s.list("t1")[0]
        self.assertTrue(self.s.delete("t1", d.id))
        self.assertFalse(self.s.query("t1", "refund")["answered"])

    def test_analyzer_normalises_unicode_case_and_plurals(self):
        self.assertEqual(analyze("REFUNDS"), analyze("refund"))
        self.assertEqual(analyze("ＲＥＦＵＮＤ"), ["refund"])
        self.assertEqual(analyze("the a of how"), [])

    def test_passage_splitting_bounds(self):
        long = "x" * 1000
        for p in split_passages(long, 400):
            self.assertLessEqual(len(p), 400)
        self.assertEqual(split_passages(""), [])


class SecurityPrimitiveTests(unittest.TestCase):
    def test_token_bucket_with_fake_clock(self):
        c = Clock()
        rl = RateLimiter(capacity=2, refill_per_sec=1, clock=c)
        self.assertTrue(rl.allow("k")[0]); self.assertTrue(rl.allow("k")[0])
        ok, retry = rl.allow("k")
        self.assertFalse(ok); self.assertAlmostEqual(retry, 1.0)
        c.t += 1.0
        self.assertTrue(rl.allow("k")[0])
        self.assertTrue(rl.allow("other")[0])  # separate buckets

    def test_rate_limiter_memory_is_bounded(self):
        rl = RateLimiter(capacity=1, refill_per_sec=1, max_keys=100)
        for i in range(1000):
            rl.allow(f"k{i}")
        self.assertLessEqual(len(rl._buckets), 100)

    def test_failure_tracker_window(self):
        c = Clock()
        ft = FailureTracker(max_failures=2, window=10, clock=c)
        ft.record("ip"); self.assertFalse(ft.blocked("ip")[0])
        ft.record("ip"); self.assertTrue(ft.blocked("ip")[0])
        c.t += 11
        self.assertFalse(ft.blocked("ip")[0])

    def test_parse_bearer(self):
        k = generate_key()
        self.assertEqual(parse_bearer(f"Bearer {k}"), k)
        self.assertEqual(parse_bearer(f"bearer {k}"), k)
        for bad in (None, "", "Bearer", f"Basic {k}", f"Bearer {k} x", "Bearer a b", "Bearer short"):
            self.assertIsNone(parse_bearer(bad), bad)

    def test_keystore_validation_and_auth(self):
        k = generate_key()
        ks = KeyStore([{"id": "a", "tenant": "t", "scopes": ["query"], "sha256": hash_key(k)}])
        p = ks.authenticate(k)
        self.assertEqual((p.key_id, p.tenant, set(p.scopes)), ("a", "t", {"query"}))
        self.assertIsNone(ks.authenticate(k + "x"))
        self.assertIsNone(ks.authenticate(None))
        for bad in ({"id": "a b", "tenant": "t", "scopes": ["query"], "sha256": "0" * 64},
                    {"id": "a", "tenant": "T!", "scopes": ["query"], "sha256": "0" * 64},
                    {"id": "a", "tenant": "t", "scopes": ["root"], "sha256": "0" * 64},
                    {"id": "a", "tenant": "t", "scopes": [], "sha256": "0" * 64},
                    {"id": "a", "tenant": "t", "scopes": ["query"], "sha256": "short"}):
            with self.assertRaises(ValueError):
                KeyStore([bad])

    def test_generated_keys_have_high_entropy_and_are_unique(self):
        keys = {generate_key() for _ in range(200)}
        self.assertEqual(len(keys), 200)
        self.assertTrue(all(len(k) >= 40 for k in keys))

    def test_validators(self):
        self.assertEqual(validate_query({"question": "hi there"}), {"question": "hi there", "top_k": 3, "generate": False})
        with self.assertRaises(ValidationError):
            validate_query({"question": "x", "extra": 1})
        self.assertEqual(validate_document({"title": "t", "text": "a\nb"})["source"], "")
        with self.assertRaises(ValidationError):
            validate_document({"title": "t\nnewline", "text": "x"})

    def test_sanitizer_truncates(self):
        self.assertTrue(sanitize_output("x" * 5000, 100).endswith("…"))
        self.assertEqual(sanitize_output(None), "")


if __name__ == "__main__":
    unittest.main()
