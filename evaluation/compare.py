"""Compare saved benchmark runs:  python -m evaluation.compare results/a.json results/b.json [...]

Prints a markdown table with 95% Wilson intervals and lists the questions where models disagree.
With n=60/40 the intervals are wide: differences of a few questions are not evidence of a real gap.
"""

from __future__ import annotations

import json
import sys

from .benchmark import fmt


def load(paths):
    runs = []
    for p in paths:
        with open(p, encoding="utf-8") as f:
            runs.append(json.load(f))
    return runs


def table(runs) -> str:
    rows = [
        ("Verified answers (of answerable that reached the model)", lambda s: fmt(s["answerable"]["verified_answer"], s["answerable"]["reached_model"])),
        ("...matching expected fragments (crude auto-check)", lambda s: fmt(s["answerable"]["verified_and_auto_correct"], s["answerable"]["verified_answer"])),
        ("Honest answer wrongly declined by model", lambda s: fmt(s["answerable"]["model_declined"], s["answerable"]["reached_model"])),
        ("Honest answer rejected by verification", lambda s: fmt(s["answerable"]["fallback_extractive"], s["answerable"]["reached_model"])),
        ("Provider errors (all questions)", lambda s: str(s["answerable"]["provider_error"] + s["unanswerable"]["provider_error"])),
        ("Unanswerable: stopped at the gate", lambda s: fmt(s["unanswerable"]["stopped_at_gate"], s["unanswerable"]["n"])),
        ("Unanswerable that reached the model: model declined", lambda s: fmt(s["unanswerable"]["model_declined"], s["unanswerable"]["reached_model"])),
        ("Unanswerable: caller still got an answer", lambda s: fmt(s["unanswerable"]["verified_answer"] + s["unanswerable"]["fallback_extractive"] + s["unanswerable"]["provider_error"], s["unanswerable"]["n"])),
    ]
    head = "| Measure | " + " | ".join(f"{r['label']} ({r['model']})" for r in runs) + " |"
    lines = [head, "|---|" + "---|" * len(runs)]
    for name, f in rows:
        lines.append(f"| {name} | " + " | ".join(f(r["summary"]) for r in runs) + " |")
    return "\n".join(lines)


def disagreements(runs) -> list[str]:
    out = []
    by_q = [{r["question"]: r for r in run["records"]} for run in runs]
    for q in by_q[0]:
        views = [(run["label"], d[q]["outcome"], d[q]["auto_correct"]) for run, d in zip(runs, by_q)]
        if len({(o, c) for _, o, c in views}) > 1:
            out.append(f"- {q}: " + "; ".join(f"{l}={o}" + ("" if c is None else f"/{'right' if c else 'wrong'}") for l, o, c in views))
    return out


def main(argv=None) -> int:
    paths = (argv if argv is not None else sys.argv[1:])
    if len(paths) < 1:
        print(__doc__)
        return 2
    runs = load(paths)
    if any(r.get("offline_stand_in") for r in runs):
        print("WARNING: at least one run is an offline stand-in, not a real model.\n")
    print(table(runs))
    if len(runs) > 1:
        d = disagreements(runs)
        print(f"\nQuestions where the runs differ ({len(d)}):")
        print("\n".join(d) if d else "none")
    return 0


if __name__ == "__main__":
    sys.exit(main())
