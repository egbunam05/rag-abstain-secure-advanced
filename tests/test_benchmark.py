"""Tests for the held-out benchmark's data and scoring code (offline; no network)."""

import json
import os
import tempfile
import unittest

from evaluation import benchmark, compare
from evaluation.dataset_large import ANSWERABLE, DOCS, NEAR_MISS, OFF_TOPIC, UNANSWERABLE


class DatasetIntegrity(unittest.TestCase):
    def test_sizes(self):
        self.assertEqual((len(DOCS), len(ANSWERABLE), len(UNANSWERABLE)), (16, 60, 40))
        self.assertEqual((len(NEAR_MISS), len(OFF_TOPIC)), (20, 20))

    def test_questions_are_unique(self):
        qs = [q for q, _, _ in ANSWERABLE] + list(UNANSWERABLE)
        self.assertEqual(len(qs), len(set(q.lower() for q in qs)))

    def test_every_answerable_points_at_a_real_document_that_contains_the_answer(self):
        for q, title, expect in ANSWERABLE:
            self.assertIn(title, DOCS, q)
            self.assertTrue(benchmark.matches(DOCS[title], expect), f"gold fragments not in source for: {q}")

    def test_each_document_is_one_passage_so_the_model_sees_the_whole_document(self):
        store = benchmark.build_store()
        for title, text in DOCS.items():
            self.assertLessEqual(len(text), 400, title)

    def test_every_document_has_questions(self):
        used = {t for _, t, _ in ANSWERABLE}
        self.assertEqual(used, set(DOCS))


class Scoring(unittest.TestCase):
    def test_matches_all_fragments_and_alternatives(self):
        self.assertTrue(benchmark.matches("It costs 8 dollars", ("8",)))
        self.assertTrue(benchmark.matches("On the first of each month", ("1st|first",)))
        self.assertFalse(benchmark.matches("Card only", ("card", "wire")))
        self.assertFalse(benchmark.matches(None, ("x",)))

    def test_wilson_known_values(self):
        lo, hi = benchmark.wilson(0, 40)
        self.assertEqual(lo, 0.0)
        self.assertEqual(benchmark.wilson(40, 40)[1], 1.0)
        self.assertAlmostEqual(hi, 0.0877, places=3)
        lo, hi = benchmark.wilson(50, 100)
        self.assertAlmostEqual(lo, 0.4038, places=3)
        self.assertAlmostEqual(hi, 0.5962, places=3)
        self.assertEqual(benchmark.wilson(0, 0), (0.0, 1.0))

    def test_gate_report_is_deterministic(self):
        self.assertEqual(benchmark.gate_report(0.4), benchmark.gate_report(0.4))


class OfflineRuns(unittest.TestCase):
    def run_cli(self, *flags):
        d = tempfile.mkdtemp()
        rc = benchmark.main(["llm", "--out-dir", d, *flags])
        self.assertEqual(rc, 0)
        files = os.listdir(d)
        self.assertEqual(len(files), 1)
        with open(os.path.join(d, files[0])) as f:
            return json.load(f), d

    def test_extractive_stand_in_run_is_consistent(self):
        run, _ = self.run_cli("--fake", "--label", "fake_extractive")
        a, u = run["summary"]["answerable"], run["summary"]["unanswerable"]
        self.assertTrue(run["offline_stand_in"])
        self.assertEqual(a["n"] + u["n"], 100)
        self.assertEqual(a["stopped_at_gate"] + a["reached_model"], 60)
        self.assertEqual(u["stopped_at_gate"] + u["reached_model"], 40)
        gate = benchmark.gate_report()
        self.assertEqual(a["stopped_at_gate"], len(gate["answerable_false_abstain"]))
        self.assertEqual(u["reached_model"], len(gate["unanswerable_answered"]))
        self.assertEqual(a["provider_error"] + u["provider_error"], 0)
        self.assertEqual(len(run["records"]), 100)

    def test_declining_stand_in_turns_every_gate_pass_into_a_refusal(self):
        run, _ = self.run_cli("--fake-decline", "--label", "fake_decline")
        a, u = run["summary"]["answerable"], run["summary"]["unanswerable"]
        self.assertEqual(u["model_declined"], u["reached_model"])
        self.assertEqual(u["verified_answer"], 0)
        self.assertEqual(a["model_declined"], a["reached_model"])  # the cost: honest questions refused too

    def test_results_file_never_contains_a_key_and_label_is_sanitised(self):
        os.environ["RAG_ABSTAIN_LLM_KEY"] = "sk-test-secret-123"
        try:
            run, d = self.run_cli("--fake", "--label", "../../etc/evil name")
        finally:
            del os.environ["RAG_ABSTAIN_LLM_KEY"]
        name = os.listdir(d)[0]
        self.assertNotIn("/", name)
        self.assertNotIn("sk-test-secret-123", json.dumps(run))

    def test_compare_renders_and_flags_stand_ins(self):
        r1, d1 = self.run_cli("--fake", "--label", "one")
        r2, d2 = self.run_cli("--fake-decline", "--label", "two")
        out = compare.table([r1, r2])
        self.assertIn("one", out)
        self.assertIn("two", out)
        self.assertGreater(len(compare.disagreements([r1, r2])), 0)


if __name__ == "__main__":
    unittest.main()
