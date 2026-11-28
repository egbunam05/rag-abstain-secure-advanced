# rag-abstain-secure-advanced

The advanced edition of [rag-abstain-secure](https://github.com/egbunam05/rag-abstain-secure): the same hardened
abstention API, plus a **held-out benchmark of 100 questions (60 answerable, 40 unanswerable)** and a runner that
compares two real models (Kimi-K3.1-Pro on Nebius Token Factory, and DeepSeek). It is a separate project; nothing
here changes the original repo.

**What is new in this edition:** a 16-document, 100-question benchmark written after the threshold was chosen
(so not tuned on), automatic answer scoring, 95% confidence intervals, and a comparison tool. See
[Benchmark](#benchmark-100-questions-two-models) below and section 6b of [SECURITY.md](SECURITY.md).


A security-hardened RAG **abstention API**: it answers a question only when the caller's own documents
support it, and otherwise says *"I can't find this in the available documents."*

Pure Python standard library: **zero dependencies**, runs on a phone (Termux) or a server. Two modes:
**extractive** (default: no model, no outbound traffic) and an opt-in **LLM generation** mode that treats the
model as untrusted and verifies everything it says.

```
client ──Bearer key──▶ [auth] ▶ [scope] ▶ [rate limit] ▶ [validate] ▶ [injection/secret screen]
                                                                         │
                                     tenant-partitioned index ◀──────────┘
                                                │
                          supported?  ── yes ──▶ verbatim cited passage (sanitised)
                                      │            │  opt-in "generate": true (needs `generate` scope)
                                      │            ▼
                                      │      best passage only ─▶ LLM ─▶ verify (JSON, verbatim quotes,
                                      │      numbers, negation, no URLs/markup/secrets/canary)
                                      │            │ pass: short grounded answer   │ any failure: extractive answer
                                      └─ no ───▶ fixed refusal message (the model is never called)
```

* **Authenticated**: per-key scopes (`query`, `admin`, and `generate` for sending data to an LLM), hashed key storage, failed-attempt lockout.
* **Multi-tenant by construction**: a key belongs to one tenant; nothing it can send reaches another tenant's data.
* **Validated**: strict allow-lists, size limits, control-character and encoding checks.
* **Tested against OWASP**: 156 tests, one class per risk in the [API Top 10 (2023)] and [LLM Top 10 (2025)],
  plus 43 tests of the LLM layer against simulated hostile models (18 broken defences, 18 caught).
  Read **[SECURITY.md](SECURITY.md)** for the write-up, the measured abstention rates and the known gaps,
  including that LLM mode has so far only been checked by hand against three real models (gpt-oss-120b, Kimi-K3.1-Pro, deepseek-chat; about 20 questions each).

[API Top 10 (2023)]: https://owasp.org/API-Security/editions/2023/en/0x11-t10/
[LLM Top 10 (2025)]: https://genai.owasp.org/llm-top-10/

## Quick start

Requires Python 3.10+ (developed and tested on 3.13; the CI matrix covers 3.10-3.13 once pushed). No installs.

```bash
# 1. create keys (plaintext is printed once; only the SHA-256 hash is stored, file is chmod 600)
python -m rag_abstain keygen --id admin1 --tenant acme --scopes admin,query --file keys.json
python -m rag_abstain keygen --id app1   --tenant acme --scopes query       --file keys.json

# 2. run (binds to 127.0.0.1 by default)
python -m rag_abstain serve --keys keys.json --port 8080
```

```bash
ADMIN=ra_...   # printed by the first keygen
QUERY=ra_...   # printed by the second

# add a document (admin scope)
curl -s -X POST localhost:8080/v1/documents -H "Authorization: Bearer $ADMIN" \
  -H 'Content-Type: application/json' \
  -d '{"title":"Refunds","text":"Customers may request a refund within 30 days of purchase.","source":"faq"}'

# ask something supported
curl -s -X POST localhost:8080/v1/query -H "Authorization: Bearer $QUERY" \
  -H 'Content-Type: application/json' -d '{"question":"How many days to request a refund?"}'
# → {"answered":true,"answer":"Customers may request a refund within 30 days of purchase.", "citations":[...], ...}

# ask something that is NOT in the documents
curl -s -X POST localhost:8080/v1/query -H "Authorization: Bearer $QUERY" \
  -H 'Content-Type: application/json' -d '{"question":"Who is the CEO?"}'
# → {"answered":false,"answer":null,"message":"I can't find this in the available documents.", ...}
```

### Optional: LLM generation

```bash
# a key that is allowed to send passages to the LLM provider
python -m rag_abstain keygen --id gen1 --tenant acme --scopes query,generate --file keys.json

export RAG_ABSTAIN_LLM_KEY=...        # provider API key: environment only, never a CLI flag
python -m rag_abstain serve --keys keys.json --llm-model <model-name>      # Groq by default
# DeepSeek: add  --llm-base-url https://api.deepseek.com
# a provider that rejects response_format: add  --llm-no-json-mode

curl -s -X POST localhost:8080/v1/query -H "Authorization: Bearer $GEN" \
  -H 'Content-Type: application/json' -d '{"question":"How many days to request a refund?","generate":true}'
# → "generation":"llm" (verified) or "generation":"extractive_fallback" (the model's output failed verification)
```

Only the question and the single best passage are sent to the provider, only to an allow-listed https host,
and only for keys holding the `generate` scope. Then check it against your real provider:
`python -m evaluation.live_smoke --model <model-name> --delay 4 --show-answers --debug-errors`
(about 25 calls; `--delay` avoids provider rate limits, `--show-answers` lets you judge answer quality, and
`--debug-errors` prints a short key-redacted provider error body; it is off by default and never used by the server).

## API

| Method & path | Scope | Purpose |
|---|---|---|
| `GET /healthz` | none | liveness |
| `POST /v1/query` | `query` (+ `generate` if `"generate": true`) | `{"question": str ≤500, "top_k": 1-5, "generate"?: bool}` → answer or abstention; response includes `generation`: `extractive`, `llm` or `extractive_fallback` |
| `POST /v1/documents` | `admin` | `{"title", "text" ≤20 000, "source"?}` → 201, or 409 duplicate / 413 quota / 422 unsafe content |
| `GET /v1/documents` | `admin` | list this tenant's documents |
| `GET /v1/documents/{id}` | `admin` | fetch one |
| `DELETE /v1/documents/{id}` | `admin` | delete (also removes it from the index) |

Errors are `{"error": {"code", "message", "request_id"}}`. Every response carries `X-Request-ID`.

## Tests and evaluation

```bash
python -m unittest discover -s tests -t .      # 156 tests, ~40 s
python -m evaluation.run_eval                  # abstention rates on a small FAQ set
```

| Suite | File | Tests |
|---|---|---:|
| OWASP API Top 10 (2023) | `tests/test_owasp_api.py` | 42 |
| OWASP LLM Top 10 (2025) | `tests/test_owasp_llm.py` | 42 |
| Core + primitives | `tests/test_core_units.py` | 17 |
| LLM generation defences (simulated hostile models, provider client) | `tests/test_llm_defences.py` | 43 |

Abstention on the bundled evaluation (8 docs, 20 answerable / 20 unanswerable questions, hand-written):

| | Unanswerable questions wrongly answered | Answerable questions correct |
|---|---:|---:|
| No abstention baseline | 6 / 20 | 19 / 20 |
| threshold 0.4 (the original edition's default) | 1 / 20 | 18 / 20 |
| **threshold 0.6 (this edition's default)** | **0 / 20** | **13 / 20** |

**This edition defaults to 0.6**, a stricter setting: it wrongly answers fewer unanswerable questions and refuses
more answerable ones. On the 100-question held-out benchmark below the trade is 4/40 wrongly answered and 47/60
answerable questions answered correctly at 0.6, against 10/40 and 55/60 at 0.4. The choice was made after seeing
that benchmark's sweep, so that benchmark is no longer held-out for the threshold. Change it with
`serve --threshold`; the full trade-off table is in [SECURITY.md](SECURITY.md#6-measured-abstention-behaviour-llm09).
Both sets are small and synthetic: treat the numbers as a sanity check, not a benchmark.

### Which threshold should I use: 0.6 or 0.4?

Neither is better in general; it depends on which mistake costs you more. This edition defaults to 0.6.

| Held-out benchmark, abstention gate alone | 0.4 | 0.6 |
|---|---|---|
| Unanswerable questions wrongly answered | 10/40 | 4/40 |
| Honest questions refused | 5/60 | 13/60 |

* **Without a model (extractive mode)** the gate is the only protection, so a stricter threshold is the safer
  default for a project whose purpose is not answering what the documents do not support.
* **With an LLM** there is a second check, and on this benchmark it worked: Kimi-K3.1-Pro and DeepSeek declined
  every unanswerable question that reached them (10/10 at 0.4, 4/4 at 0.6), so the caller got 0 wrong answers out
  of 40 at both thresholds, while 0.4 answered more honest questions (55/60 against 47/60). In LLM mode 0.4 was
  the better setting here. Details and limits (small, easy, the two models were indistinguishable) are in
  [SECURITY.md](SECURITY.md#6b-held-out-benchmark-100-questions).
* **Also 0.4:** when refusing an honest question is expensive (for example a support bot that must answer from a
  large FAQ), or when a person reviews the answers anyway.

**How firm this is:** the gaps are 6 and 8 questions out of 40 and 60, and the 95% confidence intervals overlap.
It is evidence that a trade-off exists, not proof that either value is optimal. The default was also chosen after
looking at this benchmark's sweep, so the benchmark is no longer held-out for the threshold.
Change it with `serve --threshold`.

## Benchmark (100 questions, two models)

```bash
python -m evaluation.benchmark gate            # offline, deterministic: the abstention gate alone (default 0.6)

# real models; keys are typed hidden into shell variables, never passed as arguments
read -rs -p "Nebius key: " NEBIUS_KEY; echo
read -rs -p "DeepSeek key: " DEEPSEEK_KEY; echo
bash evaluation/run_both.sh                    # about 100 calls per model; writes results/*.json, prints a comparison
python -m evaluation.compare results/kimi.json results/deepseek.json
```

Only questions that clear the abstention gate are sent to a model, as in the server. Each verified answer is checked
against expected fragments (a crude automatic check), and every question's outcome is saved in `results/`.
With 60 and 40 questions the confidence intervals are wide: treat a gap of a few questions as noise.

## Layout

```
rag_abstain/
  core.py        tenant-partitioned store, retrieval, abstention rule
  security.py    keys, rate limiting, validation, injection/secret screening, sanitising, audit
  generation.py  LLM prompt construction, output verification, budgets, circuit breaker (no network)
  providers.py   the ONLY network module: allow-listed https client for OpenAI-compatible APIs
  server.py      HTTP routing, layered request pipeline, security headers
  __main__.py    `keygen` and `serve`
tests/           OWASP API + LLM suites (real HTTP), LLM-defence suite, unit tests
evaluation/      run_eval (small set), benchmark.py + dataset_large.py (100 questions), compare.py, run_both.sh, live_smoke.py
results/         saved benchmark runs (one JSON per model)
SECURITY.md     hardening write-up, results, known gaps
```

## Deploying for real

This is a portfolio-grade reference implementation. Before exposing it: put it behind a TLS-terminating
reverse proxy, keep it bound to loopback, add proxy-level rate limiting, run `evaluation.live_smoke` before
turning on LLM mode, and read the **Known gaps** in
[SECURITY.md](SECURITY.md#7-known-gaps-please-read).

## License

MIT
