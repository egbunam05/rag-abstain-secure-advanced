"""Abstention evaluation on a small, hand-written FAQ corpus.

Run:  python -m evaluation.run_eval
Honest scope: 8 documents, 20 answerable + 20 unanswerable questions, all written
by the author in one sitting and never tuned against. It measures the lexical
abstention gate, not general RAG quality.
"""

from __future__ import annotations

import json
import sys

from rag_abstain.core import DocumentStore, analyze, split_passages

DOCS = {
    "Refunds": "Customers may request a refund within 30 days of purchase. Refunds are issued to the original payment method within 5 business days. Digital goods are non-refundable once downloaded.",
    "Shipping": "Standard shipping takes 3 to 5 business days within Nigeria. Express shipping arrives in 1 business day. International shipping is available to Ghana, Kenya and South Africa and takes 7 to 14 days.",
    "Support": "Support is available Monday to Friday from 9am to 5pm Lagos time. Weekend support is not offered. Emergency issues can be reported by email to the on-call team.",
    "Accounts": "To reset your password, click Forgot Password on the login page and follow the emailed link. Links expire after 15 minutes. Accounts are locked after 5 failed login attempts.",
    "Security": "All data is encrypted in transit with TLS 1.3 and at rest with AES-256. API keys can be rotated at any time from the dashboard. Two-factor authentication is supported using authenticator apps.",
    "Billing": "Invoices are issued on the first day of each month. Payment is accepted by card and bank transfer. Late payments incur a 2 percent monthly fee.",
    "Retention": "Uploaded documents are retained for 90 days after account closure. Audit logs are retained for 12 months. Customers can request deletion of their data at any time.",
    "Limits": "The free plan allows 100 queries per day. The pro plan allows 10000 queries per day. Documents are limited to 20000 characters each.",
}

ANSWERABLE = [
    ("How many days do I have to request a refund?", "Refunds"),
    ("Which payment method receives the refund?", "Refunds"),
    ("Are digital goods refundable?", "Refunds"),
    ("How long does standard shipping take in Nigeria?", "Shipping"),
    ("How fast is express shipping?", "Shipping"),
    ("Which countries get international shipping?", "Shipping"),
    ("When is support available?", "Support"),
    ("Is weekend support offered?", "Support"),
    ("How do I report an emergency issue?", "Support"),
    ("How do I reset my password?", "Accounts"),
    ("How long do password reset links last?", "Accounts"),
    ("How many failed login attempts lock an account?", "Accounts"),
    ("What encryption is used at rest?", "Security"),
    ("Can I rotate my API keys?", "Security"),
    ("Is two-factor authentication supported?", "Security"),
    ("When are invoices issued?", "Billing"),
    ("What payment methods are accepted?", "Billing"),
    ("What is the late payment fee?", "Billing"),
    ("How long are audit logs kept?", "Retention"),
    ("How many queries does the free plan allow per day?", "Limits"),
]

UNANSWERABLE = [
    "Who is the CEO of the company?", "What is the capital of France?", "Do you ship to Mars?",
    "Is there a student discount?", "What programming language is the platform written in?",
    "When was the company founded?", "How many employees work here?", "Can I pay with cryptocurrency?",
    "What is the refund policy for cryptocurrency purchases?", "Does the pro plan include phone support?",
    "What is the price of the pro plan?", "Which cloud provider hosts the data?", "How do I delete my account?",
    "Is the service HIPAA compliant?", "What is the maximum file upload size in megabytes?",
    "Do you offer discounts for annual billing?", "How many users can share one account?",
    "What is the uptime guarantee?", "Where are your offices located?", "Can I change my username?",
]


def build(threshold: float):
    store = DocumentStore(support_threshold=threshold)
    titles = {}
    for title, text in DOCS.items():
        d = store.add("eval", title, text, "", "eval")
        titles[d.id] = title
    return store, titles


def run_gate(threshold: float):
    store, titles = build(threshold)
    correct = wrong_doc = false_abstain = 0
    for q, want in ANSWERABLE:
        r = store.query("eval", q)
        if not r["answered"]:
            false_abstain += 1
        elif titles[r["citations"][0]["document_id"]] == want:
            correct += 1
        else:
            wrong_doc += 1
    hallucinated = sum(store.query("eval", q)["answered"] for q, in [(u,) for u in UNANSWERABLE])
    return {"threshold": threshold, "answerable_correct": correct, "answerable_wrong_doc": wrong_doc,
            "answerable_false_abstain": false_abstain, "unanswerable_answered": hallucinated,
            "unanswerable_abstained": len(UNANSWERABLE) - hallucinated}


def run_baseline():
    """No abstention: always return the best-overlapping passage unless nothing overlaps."""
    passages = [(t, p, set(analyze(p))) for t, text in DOCS.items() for p in split_passages(text)]

    def best(q):
        terms = set(analyze(q))
        score, title = max(((len(terms & ts), t) for t, _, ts in passages), key=lambda x: x[0])
        return (title if score > 0 else None)

    got = [best(q) for q, _ in ANSWERABLE]
    correct = sum(g == want for g, (_, want) in zip(got, ANSWERABLE))
    refused = sum(g is None for g in got)
    hallucinated = sum(best(q) is not None for q in UNANSWERABLE)
    return {"answerable_correct": correct, "answerable_wrong_doc": len(ANSWERABLE) - correct - refused,
            "answerable_false_abstain": refused, "unanswerable_answered": hallucinated}


def main() -> int:
    base = run_baseline()
    sweep = [run_gate(t) for t in (0.0001, 0.4, 0.5, 0.6, 0.7, 0.8)]
    out = {"n_answerable": len(ANSWERABLE), "n_unanswerable": len(UNANSWERABLE), "baseline_no_abstention": base,
           "gate_default_threshold_0.4": next(r for r in sweep if r["threshold"] == 0.4), "threshold_sweep": sweep}
    print(json.dumps(out, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
