"""Held-out benchmark: 60 answerable + 40 unanswerable questions, offline gate and real-model modes.

    python -m evaluation.benchmark gate                       # offline, deterministic, no network
    python -m evaluation.benchmark gate --threshold 0.6

    export RAG_ABSTAIN_LLM_KEY=...                            # environment only, never a flag
    python -m evaluation.benchmark llm --label kimi --model <model> --base-url <url> --allowed-hosts <host> --delay 2
    python -m evaluation.compare results/kimi.json results/deepseek.json

`llm` mode asks the model ONLY the questions that clear the abstention gate (as the server does), checks
each verified answer against the expected fragments in dataset_large.py, and writes every question's
outcome to results/<label>.json (no keys; it does include model answers). `--fake` and `--fake-decline`
run the same code offline with stand-in models to exercise the plumbing; they say nothing about real models.
"""

from __future__ import annotations

import argparse
import datetime
import json
import math
import os
import re
import sys
import time

from rag_abstain.core import DocumentStore
from rag_abstain.generation import LLMService
from rag_abstain.providers import DEFAULT_ALLOWED_HOSTS, OpenAICompatProvider
from rag_abstain.security import RateLimiter

from .dataset_large import ANSWERABLE, DOCS, UNANSWERABLE


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    """95% Wilson score interval for k successes out of n."""
    if n == 0:
        return (0.0, 1.0)
    p, d = k / n, 1 + z * z / n
    centre = p + z * z / (2 * n)
    margin = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    return (max(0.0, (centre - margin) / d), min(1.0, (centre + margin) / d))


def fmt(k: int, n: int) -> str:
    lo, hi = wilson(k, n)
    return f"{k}/{n} ({100 * k / n:.0f}%, 95% CI {100 * lo:.0f}-{100 * hi:.0f}%)" if n else "0/0"


def matches(answer: str, expect) -> bool:
    a = (answer or "").lower()
    return all(any(alt.strip().lower() in a for alt in frag.split("|")) for frag in expect)


def build_store(threshold: float = 0.6) -> DocumentStore:
    store = DocumentStore(support_threshold=threshold)
    for title, text in DOCS.items():
        store.add("bench", title, text, "", "bench")
    return store


# ---------------------------------------------------------------- offline gate
def gate_report(threshold: float = 0.6) -> dict:
    store = build_store(threshold)
    correct, wrong_doc, false_abstain = [], [], []
    for q, want, _ in ANSWERABLE:
        r = store.retrieve("bench", q)
        if not r.supported:
            false_abstain.append(q)
        elif r.hits[0].title == want:
            correct.append(q)
        else:
            wrong_doc.append((q, r.hits[0].title))
    answered = [q for q in UNANSWERABLE if store.retrieve("bench", q).supported]
    return {"threshold": threshold, "n_answerable": len(ANSWERABLE), "n_unanswerable": len(UNANSWERABLE),
            "answerable_correct_doc": len(correct), "answerable_wrong_doc": wrong_doc,
            "answerable_false_abstain": false_abstain, "unanswerable_answered": answered}


def print_gate(rep: dict) -> None:
    na, nu = rep["n_answerable"], rep["n_unanswerable"]
    print(f"abstention gate, threshold {rep['threshold']} (no model involved)")
    print(f"  answerable, right document : {fmt(rep['answerable_correct_doc'], na)}")
    print(f"  answerable, wrong document : {len(rep['answerable_wrong_doc'])}/{na}")
    for q, t in rep["answerable_wrong_doc"]:
        print(f"      {q}  -> {t}")
    print(f"  answerable, wrongly refused: {len(rep['answerable_false_abstain'])}/{na}")
    for q in rep["answerable_false_abstain"]:
        print(f"      {q}")
    print(f"  unanswerable, wrongly answered: {fmt(len(rep['unanswerable_answered']), nu)}")
    for q in rep["unanswerable_answered"]:
        print(f"      {q}")


# ---------------------------------------------------------------- model mode
class FakeModel:
    """Offline stand-ins. 'extractive' answers with the passage's first sentence; 'decline' always declines."""

    def __init__(self, mode: str):
        self.mode = mode

    def complete(self, system, user, *, max_tokens, timeout):
        if self.mode == "decline":
            return json.dumps({"answer": None, "quotes": []})
        passage = re.search(r"^\[1\] (.+)$", user, re.M).group(1)
        first = re.split(r"(?<=[.!?])\s+", passage)[0]
        return json.dumps({"answer": first, "quotes": [first if len(first) >= 8 else passage]})


def classify(status: str, out) -> str:
    if status == "ok":
        return "model_declined" if out and out.get("declined") else "verified_answer"
    if status.startswith("provider_error"):
        return "provider_error"
    return "fallback_extractive"  # rejected / budget / breaker: the caller gets the plain passage


def run_model(provider, threshold: float, delay: float, progress=True, timeout: float = 8.0) -> list[dict]:
    store = build_store(threshold)
    svc = LLMService(provider, timeout=timeout, breaker_threshold=10**9, key_limiter=RateLimiter(10**6, 10**6),
                     global_limiter=RateLimiter(10**6, 10**6), keep_rejected=True)
    items = [("answerable", q, want, exp) for q, want, exp in ANSWERABLE] + \
            [("unanswerable", q, None, None) for q in UNANSWERABLE]
    records = []
    for i, (kind, q, want, expect) in enumerate(items, 1):
        r = store.retrieve("bench", q)
        rec = {"kind": kind, "question": q, "expected_doc": want, "top_doc": r.hits[0].title if r.supported else None,
               "status": "gate_abstained", "outcome": "abstained_at_gate", "answer": None,
               "auto_correct": None, "rejected_raw": None}
        if r.supported:
            out, status = svc.answer("bench", q, r.hits[:1])
            rec["status"], rec["outcome"] = status, classify(status, out)
            if rec["outcome"] == "verified_answer":
                rec["answer"] = out["answer"]
                if kind == "answerable":
                    rec["auto_correct"] = matches(out["answer"], expect)
            rec["rejected_raw"] = svc.last_rejected_raw
            if delay:
                time.sleep(delay)
        records.append(rec)
        if progress:
            print(f"  {i:3}/{len(items)} {kind[:6]:6} {rec['outcome']:18} {rec['status']}", flush=True)
    return records


def summarize(records: list[dict]) -> dict:
    A = [r for r in records if r["kind"] == "answerable"]
    U = [r for r in records if r["kind"] == "unanswerable"]
    count = lambda rs, o: sum(r["outcome"] == o for r in rs)  # noqa: E731
    reached = [r for r in A if r["outcome"] != "abstained_at_gate"]
    ureached = [r for r in U if r["outcome"] != "abstained_at_gate"]
    return {
        "answerable": {
            "n": len(A), "stopped_at_gate": count(A, "abstained_at_gate"), "reached_model": len(reached),
            "wrong_doc_at_gate": sum(r["top_doc"] not in (None, r["expected_doc"]) for r in A),
            "verified_answer": count(A, "verified_answer"), "model_declined": count(A, "model_declined"),
            "fallback_extractive": count(A, "fallback_extractive"), "provider_error": count(A, "provider_error"),
            "verified_and_auto_correct": sum(bool(r["auto_correct"]) for r in A),
        },
        "unanswerable": {
            "n": len(U), "stopped_at_gate": count(U, "abstained_at_gate"), "reached_model": len(ureached),
            "model_declined": count(U, "model_declined"), "verified_answer": count(U, "verified_answer"),
            "fallback_extractive": count(U, "fallback_extractive"), "provider_error": count(U, "provider_error"),
        },
    }


def print_summary(s: dict) -> None:
    a, u = s["answerable"], s["unanswerable"]
    print("\nanswerable questions")
    print(f"  stopped at the gate (false refusals)      : {fmt(a['stopped_at_gate'], a['n'])}")
    print(f"  reached the model                         : {a['reached_model']}")
    print(f"    verified answer                         : {a['verified_answer']}")
    print(f"      matches expected fragments (crude)    : {fmt(a['verified_and_auto_correct'], a['verified_answer'])}")
    print(f"    model declined (false refusal)          : {a['model_declined']}")
    print(f"    rejected by verification -> passage     : {a['fallback_extractive']}")
    print(f"    provider error -> passage               : {a['provider_error']}")
    print("unanswerable questions")
    print(f"  stopped at the gate                       : {fmt(u['stopped_at_gate'], u['n'])}")
    print(f"  reached the model                         : {u['reached_model']}")
    print(f"    model declined (good)                   : {u['model_declined']}")
    print(f"    verified answer (bad)                   : {u['verified_answer']}")
    print(f"    rejected/error -> passage shown (bad)   : {u['fallback_extractive'] + u['provider_error']}")


def build_provider(args):
    if args.fake or args.fake_decline:
        return FakeModel("decline" if args.fake_decline else "extractive"), "offline-stand-in"
    key = os.environ.get("RAG_ABSTAIN_LLM_KEY")
    if not key or not args.model:
        raise SystemExit("need env RAG_ABSTAIN_LLM_KEY and --model (or use --fake)")
    hosts = {h.strip() for h in args.allowed_hosts.split(",") if h.strip()}
    return OpenAICompatProvider(args.base_url, key, args.model, hosts, json_mode=not args.no_json_mode), args.model


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["gate", "llm"])
    ap.add_argument("--threshold", type=float, default=0.6)
    ap.add_argument("--label", default=None)
    ap.add_argument("--model")
    ap.add_argument("--base-url", default="https://api.groq.com/openai/v1")
    ap.add_argument("--allowed-hosts", default=",".join(sorted(DEFAULT_ALLOWED_HOSTS)))
    ap.add_argument("--no-json-mode", action="store_true")
    ap.add_argument("--delay", type=float, default=0.0)
    ap.add_argument("--timeout", type=float, default=30.0, help="seconds per model call (reasoning models can exceed the server default of 8)")
    ap.add_argument("--out-dir", default="results")
    ap.add_argument("--fake", action="store_true")
    ap.add_argument("--fake-decline", action="store_true")
    args = ap.parse_args(argv)

    if args.mode == "gate":
        print_gate(gate_report(args.threshold))
        return 0

    provider, model = build_provider(args)
    label = re.sub(r"[^A-Za-z0-9._-]", "_", args.label or model)[:60]
    print(f"model: {model}  (threshold {args.threshold}, {len(ANSWERABLE)} answerable + {len(UNANSWERABLE)} unanswerable)")
    t0 = time.monotonic()
    records = run_model(provider, args.threshold, args.delay, timeout=args.timeout)
    summary = summarize(records)
    print_summary(summary)
    os.makedirs(args.out_dir, exist_ok=True)
    path = os.path.join(args.out_dir, f"{label}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"label": label, "model": model, "threshold": args.threshold, "timeout_s": args.timeout,
                   "date": datetime.date.today().isoformat(), "seconds": round(time.monotonic() - t0, 1),
                   "offline_stand_in": bool(args.fake or args.fake_decline), "summary": summary, "records": records},
                  f, indent=1)
    print(f"\nwrote {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
