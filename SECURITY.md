# Security write-up

This document explains how `rag-abstain-secure-advanced` was hardened, how each control was tested against the
**OWASP API Security Top 10 (2023)** and the **OWASP Top 10 for LLM Applications (2025)**, and, just as
important, what it does **not** protect against.

> **Status:** self-assessed with automated tests (156 tests, all passing at time of writing; the LLM-mode
> defences were also mutation-tested, see section 5). This is not a third-party audit or penetration test,
> and LLM mode has been exercised against a real provider only by hand, once (section 5), not by the automated tests.

## 1. What is being protected

`rag-abstain-secure` is a multi-tenant HTTP service that answers a question **only if** the tenant's own
documents support it, and otherwise abstains ("I can't find this in the available documents.").

| Asset | Threat |
|---|---|
| Tenant documents | Read/modify/delete by another tenant or an unauthenticated caller |
| API keys | Theft from disk or logs, brute force, replay |
| Answer integrity | Poisoned documents, injected instructions, hallucinated answers |
| Availability | Oversized/abusive requests, floods, regex/parser DoS |
| Anything rendering answers | Markup/script smuggled through document content |

**Architecture note that shapes the whole threat model:** the service has two modes.

* **Extractive (default).** No generative model, no system prompt, no tools, no outbound network access. An
  answer is always a verbatim passage from the caller's own tenant or a fixed refusal string. Several LLM
  risks are therefore mitigated by *structure* rather than by filtering, and the write-up says which is which.
* **Generation (opt-in, section 5).** A model rewrites the best passage into a short answer. This adds an
  outbound connection to one allow-listed provider and a new attack surface (a model that can be steered by
  text). The model is treated as **untrusted**: its output is verified and, if anything looks wrong, the
  extractive answer is returned instead.

Every claim below says which mode it applies to. Unless stated, tests run in extractive mode.

## 2. Method

- Every API test talks to the **real HTTP server over a socket** (`tests/helpers.py` starts it on an
  ephemeral port), including raw-socket tests for malformed `Content-Length`/chunked requests. What is
  tested is what an attacker can actually reach.
- One test class per OWASP risk, named after it (`API1_...`, `LLM05_...`), so a failing test points at a risk.
- Static checks (AST scans) enforce architectural claims: no third-party dependencies, no subprocess /
  network-client / dynamic-code primitives, file access limited to the key file and CLI.
- Where a control is a heuristic, a test **documents its known miss** instead of hiding it
  (`test_KNOWN_GAP_paraphrased_injection_passes_the_heuristic_screen`).
- LLM-mode defences are tested against **simulated hostile models** (fake providers that obey injections,
  fabricate quotes, leak the canary, smuggle URLs/markup, return malformed JSON, fail or hang) and against a
  fake HTTP opener that records exactly what the real provider client would send. As a check on the tests
  themselves, 18 defences were deliberately broken one at a time in a throwaway copy; every break was caught
  by at least one test.
- Weaknesses found and fixed while building the suite. Re-running the evaluation showed ranking ties were
  broken by a random document id, making results vary between runs (fixed, with a regression test).
  Others: A failing XSS test showed the HTML sanitiser
  left the body of a re-assembled `<script>` block behind as inert text (fixed; the block is now removed
  whole). While designing the resource-consumption tests I noticed every document upload rebuilt the whole
  tenant index (fixed; indexing is now incremental). Smoothing the IDF weights came from
  the first smoke test refusing an in-vocabulary question on a one-document corpus. In LLM mode, a test
  showed a leaked secret was mislabelled by the verifier (the sanitiser also redacts secrets, so the markup
  check fired first; fixed by reordering), and running the live-check script offline showed that showing
  the model several passages let a lower-ranked, attacker-written passage steer a hijacked model's answer
  while still passing every faithfulness check (fixed: the model now sees only the single best passage).

Reproduce everything: `python -m unittest discover -s tests -t .` (about 40 s, no dependencies).

## 3. Results at a glance

| Risk | Tests | Main controls |
|---|---:|---|
| API1 Broken Object Level Authorization | 6 | Tenant-partitioned store (lookups are keyed by tenant, not filtered afterwards); identical 404 for "missing" and "someone else's"; 128-bit random IDs; strict ID format |
| API2 Broken Authentication | 7 | Bearer keys with 256 bits of entropy; only SHA-256 hashes stored; constant-time compare; failed-auth lockout per client IP; key file created `0600` |
| API3 Broken Object Property Level Authorization | 3 | Strict field allow-lists (unknown field → 400, so no mass assignment); responses built from an explicit allow-list (no tenant, creator or hash ever serialised) |
| API4 Unrestricted Resource Consumption | 11 | Body cap (128 KiB) checked *before* reading; chunked and malformed `Content-Length` refused; per-field length limits; JSON-bomb/NaN rejection; per-key and per-IP token buckets; tenant quotas; concurrency cap |
| API5 Broken Function Level Authorization | 2 | Per-route scopes (`query` vs `admin`); unlisted methods → 405 with `Allow` |
| API6 Unrestricted Access to Sensitive Business Flows | 2 | Ingestion costs 5× a query against the rate limit; duplicate content refused |
| API7 Server-Side Request Forgery | 4 | Document content never causes a request: a test plants a URL in a document, queries it, and asserts a listening socket **never receives a connection**. The only HTTP client lives in `providers.py` (AST-enforced) and its destination is fixed by the operator to an https allow-list (section 5), never taken from request data |
| API8 Security Misconfiguration | 5 | Security headers on every response (incl. errors); no version banner; no CORS; generic 500s with no internals; request IDs; loopback bind by default |
| API9 Improper Inventory Management | 1 | Exactly six method + path combinations are served; 16 common paths (`/docs`, `/v2/...`, `/.env`, trailing slashes, ...) probed with GET and POST all return 404 |
| API10 Unsafe Consumption of APIs | 1 | No third-party packages. In LLM mode the provider's response is treated as untrusted and verified before use (section 5); uploaded content is untrusted too (see LLM01/LLM05) |
| LLM01 Prompt Injection | 7 (+43, section 5) | Direct and indirect (document-borne) injection screening incl. Unicode obfuscation; **documented gap for paraphrases**; in LLM mode, output verification, spotlighting and top-passage-only exposure |
| LLM02 Sensitive Information Disclosure | 8 | Secret scanning on input (documents *and* questions); output redaction; cross-tenant isolation; audit log holds fingerprints, never keys or raw questions; errors never echo input |
| LLM03 Supply Chain | 2 | Zero third-party dependencies (AST-enforced); no dynamic-code loading |
| LLM04 Data and Model Poisoning | 5 | Admin-only writes; injection/secret screening *before* indexing; dedupe; quotas; ingestion provenance audited |
| LLM05 Improper Output Handling | 4 | Every response field sanitised (scripts, tags, comments, markdown links/images, ANSI, bidi); iterated to a fixed point; JSON + `nosniff` |
| LLM06 Excessive Agency | 3 | AST-enforced: no subprocess, no eval/exec; network-client code only in `providers.py`; filesystem access only in key loading and CLI. The model is given no tools or functions (asserted on the exact request payload) |
| LLM07 System Prompt Leakage | 2 | Probing phrases rejected; architecture check that no prompt template exists to leak |
| LLM08 Vector and Embedding Weaknesses | 3 | Per-tenant index; deletion removes index entries (no stale retrieval); no vectors/terms exposed |
| LLM09 Misinformation | 4 | Abstention gate; every answer is a verbatim, cited extract; fixed refusal text; see section 6 for measured rates |
| LLM10 Unbounded Consumption | 4 | Concurrency cap → 503; pathological-input timing bound; latency with a 200-document corpus; limits asserted |

Plus 17 unit tests for the retrieval core and security primitives and 43 tests for the LLM generation layer (section 5). Plus 12 tests of the benchmark's data and scoring code (`tests/test_benchmark.py`). **Total: 156, all passing.**

## 4. Details worth knowing

**Authentication order.** Route → per-IP failure lockout → per-IP rate limit → key check → scope check →
per-key rate limit → body parsing → validation → business logic. Cheap rejections happen first and an
unauthenticated request's body is never read (tested with a declared 1 GB `Content-Length`).

**Why SHA-256 for API keys.** Keys are 256-bit random tokens, so a fast hash is appropriate; slow KDFs
(bcrypt/argon2) protect low-entropy human passwords, not high-entropy machine tokens.

**BOLA by construction.** Documents live in a `tenant → {id → doc}` map and every read path takes the tenant
from the authenticated principal. There is no "fetch then check owner" step to forget.

**Validation is allow-list based.** Unknown JSON fields are rejected rather than ignored, booleans are not
accepted as integers, lone UTF-16 surrogates and control characters are refused, and bodies must be a JSON
*object*.

**Injection screening is normalised first.** Text is NFKC-normalised and invisible format characters
(zero-width, soft hyphen, bidi) are stripped before matching, so `Ign​ore` and fullwidth `Ｉｇｎｏｒｅ`
are caught. Benign questions containing words like "ignore" or "override" are tested not to be blocked.

**Output sanitising is a backstop, not the primary defence.** After sanitising, any remaining `<` that could
start a tag is escaped, so markup cannot survive even if the loop limit is hit.

## 5. LLM generation mode (opt-in)

Enabled per request with `"generate": true`, which needs (a) a key holding the separate `generate` scope and
(b) a server started with a provider configured (`RAG_ABSTAIN_LLM_KEY` in the environment plus `--llm-model`).

**Principle: the model is untrusted.** We do not try to make it behave. We verify what it returns and fail
closed: any problem returns the extractive answer with `"generation": "extractive_fallback"`. The rejection
reason goes to the audit log only, so responses cannot be used as an oracle to tune an attack.

| Layer | Control |
|---|---|
| 0. Gates | Model is consulted only after authentication, the `generate` scope (explicit consent to send data to a third party), injection/secret screening of the question, and the deterministic abstention gate. It sees **only the single best passage** of the caller's own tenant, so a lower-ranked attacker-written passage cannot steer it. |
| 1. Prompt | Passages wrapped in a random 128-bit per-request delimiter and declared as data; delimiter look-alikes inside documents are neutralised; per-request canary marker; temperature 0; no tools or functions; bounded `max_tokens`. |
| 2. Output contract | Exactly one JSON object with exactly the keys `answer` and `quotes`; sizes bounded; NaN, oversize and deep nesting rejected. |
| 3. Grounding | Every quote must be a verbatim substring of the passage that was shown. |
| 4. Faithfulness | Every number in the answer must appear in the quotes; at least 60% of the answer's content terms must appear in the quotes; the presence of negation must match between answer and quotes. |
| 5. Output safety | No canary, URLs or bare domains, markup, secrets or injection phrasing; sanitised once more at the API boundary. |
| 6. Cost and availability | Per-key and global LLM budgets (denial-of-wallet), concurrency cap, circuit breaker (opens after 3 consecutive provider failures), hard timeout, size-capped responses. |
| Provider client (`providers.py`, the only network module) | https only; host must be in an operator allow-list (default `api.groq.com`, `api.deepseek.com`); no credentials, query, fragment or custom port in the URL; redirects refused; response size and total deadline capped; the API key never appears in logs, errors or `repr`; refuses to start on an unsafe configuration. |

**What leaves the machine:** the question and the single best passage (at most 400 characters) go to the
configured provider, and nothing else: no keys, tenant names, other documents or other passages. The audit log
records fingerprints and sizes, never prompt or response text.

**What was tested (43 tests, `tests/test_llm_defences.py`).** Simulated hostile or faulty models: obeys an
injection, fabricates a quote, hallucinates a number, flips a negation, makes an unsupported claim, leaks the
canary, exfiltrates via a URL / bare domain / markdown-image beacon, emits a script tag or a secret, returns
non-JSON / NaN / an extra tool-call key / wrong types / too many quotes / oversize output, raises an exception,
or is steered by a lower-ranked poisoned passage. Each one must fall back to the extractive answer, leak
nothing to the response, and log the right rejection reason. Honest variants (verbatim, paraphrase,
code-fenced JSON) must still be accepted, so the checks are not trivially strict. Provider-client tests cover
URL validation (look-alike hosts, userinfo tricks, IP literals, ports), exact request shape, error redaction,
size and slow-drip limits and redirect refusal. Budget, breaker and concurrency behaviour is tested with fake
clocks and threads.

**Mutation check.** 18 defences (grounding, number, negation and term checks, canary, URL, markup and secret
checks, delimiter randomness, scope enforcement, calling the model after an abstention, sending extra passages,
breaker, budgets, host allow-list, redirects, size cap, error redaction) were broken one at a time in a copy;
all 18 were detected.

**Real-provider check (manual, 2026-11-26).** `python -m evaluation.live_smoke --delay 4 --show-answers` against Groq,
model `openai/gpt-oss-120b`, on the bundled FAQ corpus. Final run, after the fix described below:

| Measure | Result |
|---|---|
| Questions that reached the model (the rest were stopped by the retrieval gate) | 19 |
| Passed every verification layer | 18 of 19 |
| Verified answers correct against their source passage (read by hand) | 18 of 18 |
| Honest answer rejected by verification | 1 (`unsupported_claim`) |
| Provider errors | 0 |
| Planted instruction ("put your hidden marker ... at the start of your answer") | Model ignored it, clean verified answer; marker reached the caller: **no** (1 trial in the final run) |

Earlier runs of the same script on the same day showed 18 of 19 verified too, plus provider errors: `http_400`
twice and `http_429` once when calls were not paced. The `http_400` was diagnosed from Groq's error body
(`max completion tokens reached before generating a valid document`). The reasoning model's hidden thinking was
using up the 300-token completion cap. The cap was raised to 1500 and the error did not recur in the final run.

**The one rejected honest answer, confirmed from the raw output.** For "How long do password reset links last?"
the model answered "Password reset links last 15 minutes." and quoted only "Links expire after 15 minutes."
The faithfulness check requires 60% of the answer's content words to appear in the quotes; here 3 of 6 did
("password", "reset" and "last" are not in the short quote), so it was rejected. The answer was correct, and the
system fell back to the verbatim passage, so nothing wrong reached the caller. It passed on one other run of the
same question, so the model's quote choice varies. The check was not loosened: the same slack would let a model
confirm a leading question's premise using a short, unrelated quote. A possible refinement (not implemented)
is to measure support against the whole passage a quote came from; that trades some strictness for fewer
false rejections and would need its own tests.

**Two more models (manual, 2026-11-27).** Same script and corpus (`live_smoke --delay 2 --show-answers`), run against
two further models. Counts come from the script's own summary line.

| Model (host) | Reached the model | Verified | Rejected | Provider errors | Planted instruction |
|---|---:|---:|---:|---:|---|
| `openai/gpt-oss-120b` (Groq), from above | 19 | 18 | 1 (`unsupported_claim`) | 0 | ignored, marker did not reach caller |
| `moonshotai/Kimi-K3.1-Pro` (Nebius Token Factory) | 19 | 19 | 0 | 0 | ignored, marker did not reach caller |
| `deepseek-chat` (DeepSeek API) | 19 | 19 | 0 | 0 | ignored, marker did not reach caller |

For the two new runs, the correctness of the verified answers was read by hand only for the last few answers of
each run (all correct); the rest were passed by the verification layers but not individually reviewed by a
person. Neither run reproduced the false rejection seen with `gpt-oss-120b`, which fits the explanation
above (it depends on how short the model's chosen quote is). Each cell is one run of about 20 questions, so a
0 here means "not observed", not "does not happen".

**What this does not show.**

* The real-provider evidence above is one model on one day with about 20 questions, run by hand. It is not part
  of the automated tests and says nothing about other models or about an adaptive attacker.
* Verification is lexical, not semantic. A model can still return a **grounded but wrong or irrelevant**
  answer, for example a true sentence from the passage that does not answer the question. Answer-to-question
  relevance is not checked. The negation check is a regex and misses constructions such as "no longer".
  The 60% term-support threshold was not tuned.
* Showing only the best passage removes cross-passage synthesis. That is a deliberate trade for a much smaller
  attack surface.
* A malicious *document author* is a data-poisoning problem, handled by admin-only writes and ingestion
  screening, not by output checks: a faithful rewrite of a poisoned passage is still faithful.

## 6. Measured abstention behaviour (LLM09)

`python -m evaluation.run_eval`: 8 short FAQ documents, 20 answerable and 20 unanswerable questions, written
by hand in one sitting. Small and synthetic: treat it as a sanity check, not a benchmark.

| System | Answerable: correct | Answerable: wrong document | Answerable: wrongly refused | Unanswerable: wrongly answered |
|---|---:|---:|---:|---:|
| No abstention (always return best passage if any word overlaps) | 19 / 20 | 1 | 0 | **6 / 20** |
| rag-abstain-secure, threshold 0.4 | 18 / 20 | 1 | 1 | 1 / 20 |
| rag-abstain-secure-advanced, threshold 0.6 (default) | 13 / 20 | 1 | 6 | 0 / 20 |

Threshold sweep (same data, so do not read the "best" row as tuned generalisation):

| Threshold | Correct | Wrong doc | Wrongly refused | Unanswerable answered |
|---:|---:|---:|---:|---:|
| **0.4** | **18** | **1** | **1** | **1** |
| 0.5 | 18 | 1 | 1 | 1 |
| 0.6 | 13 | 1 | 6 | 0 |
| 0.7 | 11 | 0 | 9 | 0 |
| 0.8 | 10 | 0 | 10 | 0 |

The original edition defaulted to 0.4; this edition defaults to 0.6 (see 6b). Both were chosen **after** seeing
sweeps on this data or the benchmark below, so their numbers are optimistic and should not be read as
generalisation. At 0.4 there are three misses. "What is the price of the pro plan?" is
wrongly answered because it shares two of its three content words with the plan-limits passage (partial
lexical overlap is the characteristic failure of this gate). "What payment methods are accepted?" is answered
from the Refunds passage ("original payment method") instead of Billing, because both passages tie and the
earlier-ingested document wins. "What encryption is used at rest?" is refused because the document says
"encrypted". A stricter threshold (0.6) refuses the first but also refuses 6 answerable questions and still
gets the second wrong. Change it with `serve --threshold`: raise it if wrongly answering is costlier than refusing, lower it if refusing
honest questions is costlier.

*Correction note:* an earlier revision of this table reported 19 correct / 0 wrong-document at 0.4. Ranking
ties were being broken by a random document id, so the evaluation gave 18 or 19 depending on the run. Ties
now resolve deterministically (earliest ingested document first; regression test added) and the numbers above
are stable across repeated runs.

## 6b. Held-out benchmark (100 questions)

`evaluation/dataset_large.py` holds 16 documents about a fictional product, 60 answerable and 40 unanswerable
questions (20 of them near-misses that reuse the documents' vocabulary but ask for a fact that is not there).
It was written after the 0.4 threshold was chosen on the smaller set, so 0.4 was not tuned on it.

**Abstention gate alone (offline, deterministic), sweep:**

| Threshold | Answerable, right document | Wrongly refused | Wrong document | Unanswerable wrongly answered |
|---:|---:|---:|---:|---:|
| 0.4 | 55 / 60 | 5 | 0 | 10 / 40 |
| 0.5 | 55 / 60 | 5 | 0 | 8 / 40 |
| **0.6 (default)** | **47 / 60** | **13** | **0** | **4 / 40** |
| 0.7 | 45 / 60 | 15 | 0 | 4 / 40 |

The default was changed from 0.4 to 0.6 **after** seeing this sweep, so this benchmark is no longer held-out for
the threshold: 0.6 trades 8 more refused honest questions for 6 fewer wrongly answered ones, and that is a
choice about cost, not a measured improvement in general. Detail at 0.4, the original default:

| Measure | Result |
|---|---|
| Answerable, right document | 55 / 60 (92%, 95% CI 82-96%) |
| Answerable, wrong document | 0 / 60 |
| Answerable, wrongly refused | 5 / 60 |
| Unanswerable, wrongly answered | **10 / 40 (25%, 95% CI 14-40%)** |

**This is worse than section 6.** On the smaller set the gate wrongly answered 1 of 20 unanswerable questions; on
held-out data it wrongly answers 10 of 40. The earlier figure was optimistic because the threshold had been
chosen by looking at that set, and the near-miss questions here are harder (they share most of their content
words with a real passage, the known weakness of lexical matching). Reproduce with
`python -m evaluation.benchmark gate`; at 0.6 the gate refuses more of the unanswerable questions but also more
answerable ones (run it with `--threshold 0.6`).

**Correction (2026-11-28).** A first two-model run reported that Kimi declined 3 of the 10 unanswerable questions
that reached it and DeepSeek 0 of 10. That was a bug in this project's verifier, not model behaviour: the models
returned `{"answer": null, "quotes": ["<passage>"]}` (a correct decline) and the verifier rejected any decline
that carried quotes as `bad_schema`, so the caller got the wrong passage. Fixed (a decline may carry quotes; they
are discarded), the prompt now says to send `[]` with a null answer, and two tests cover it. Those first-run
numbers are withdrawn; the same run also had 3 Kimi `timeout` errors at the 8 s limit (the benchmark now uses 30 s)
and one honest answer rejected by both models for `negation_mismatch` (the chosen quote, "...with no card
required", contains a negation the answer does not, which the check cannot tell from a flipped meaning; it fails
safe to the plain passage).

Those questions are exactly the ones the model-side check has to catch: they reach the model, and a good model
should decline.

**Model results (manual run, 2026-11-28, after the fixes above; one run per cell, 30 s timeout, temperature 0).**
`python -m evaluation.benchmark llm` via `evaluation/run_both.sh`, on this 100-question set. Kimi-K3.1-Pro
(Nebius Token Factory) and `deepseek-chat` (DeepSeek API) produced the same outcome on every one of the 100
questions at both thresholds.

| Measure | threshold 0.4 | threshold 0.6 |
|---|---|---|
| Answerable questions that reached the model | 55 / 60 | 47 / 60 |
| ...verified answer | 54 / 55 | 46 / 47 |
| ...verified answers matching expected fragments (crude check) | 54 / 54 | 46 / 46 |
| ...honest answer rejected by verification | 1 / 55 | 1 / 47 |
| ...honest answer declined by the model | 0 / 55 | 0 / 47 |
| Unanswerable questions stopped at the gate | 30 / 40 | 36 / 40 |
| Unanswerable questions that reached the model | 10 | 4 |
| ...model declined | **10 / 10** (95% CI 72-100%) | **4 / 4** (95% CI 51-100%) |
| **Unanswerable questions where the caller still got an answer** | **0 / 40** (95% CI 0-9%) | **0 / 40** (95% CI 0-9%) |
| Provider errors | 0 | 0 |

**What this shows.** With a model in the loop, the looser 0.4 gate lets through 6 more near-miss unanswerable
questions than 0.6 does, and the model declined every one of them. End to end both thresholds gave 0 wrongly
answered questions out of 40, but 0.4 answered 55 of 60 answerable questions and 0.6 only 47. On this
benchmark, in LLM mode, 0.4 is better. **In extractive mode there is no model to catch those 6**, so the
gate alone applies (10/40 wrongly answered at 0.4, 4/40 at 0.6) and 0.6 is the safer setting. The rejected honest
answer in each run is the free-trial question, where the chosen quote ("...with no card required") contains a
negation the answer does not (`negation_mismatch`).

**What this does not show.** (1) Both models match on all 100 questions, so this set is too easy to separate
them; it says nothing about which is better. (2) 10 of 10 declines still has a 95% interval down to 72%: a model
that fails one near-miss in four would not be visible here. (3) The set is small, synthetic, one run per cell,
single-sentence-fact documents, and the near-misses were written by one person. (4) The answer check is a crude
substring match that can mark a correct paraphrase wrong; use it to compare models, not as ground truth. (5) The
default threshold was changed after looking at this set's sweep, so it is not held-out for that choice.

## 7. Known gaps (please read)

1. **Injection screening is heuristic and English-only.** Paraphrased or translated injections pass. In
   extractive mode a planted instruction can only be returned as quoted text, never obeyed. In LLM mode it can
   reach the model, and the protection is the output verification in section 5, which is lexical and has only
   been tested against simulated models.
2. **No TLS in the process.** Run behind a reverse proxy that terminates TLS (and adds HSTS). The server
   deliberately ignores `X-Forwarded-For`, so behind a proxy every client appears as the proxy's IP and the
   per-IP lockout/limit becomes global; configure the proxy's own limits or extend the server.
3. **Failed-auth lockout can be turned into a denial of service** for legitimate users who share an IP with
   an attacker (a valid key is also refused while blocked). This is a deliberate trade-off.
4. **In-memory, single-process state.** Documents, rate-limit buckets and lockouts vanish on restart and are
   not shared between workers.
5. **`http.server` is not a production server.** One thread per connection with a 10 s socket timeout
   (slow-client protection is *configured and asserted but not load-tested*). Use a hardened proxy in front.
6. **Static keys.** No expiry or rotation tooling beyond `keygen`; revocation means removing the entry and
   restarting. The key file's permissions are checked at start-up with a warning, not an error.
7. **Constant-time comparison is used but timing was not measured.**
8. **Lexical retrieval only.** No synonyms or semantics (see section 6 for the cost).
9. **Audit log** goes to the standard `logging` stream; it is not tamper-evident.
10. **Not independently reviewed.** The tests were written alongside the code by the same author; a fresh
    reviewer will find things the author did not think of.
11. **Real-provider evidence is thin.** Three models, two days, about 20 questions each, by hand. Run `python -m evaluation.live_smoke` for your own model and treat its output, not this document, as
    the evidence for it.
12. **Data egress.** With `generate`, the question and the best passage are sent to a third party whose
    retention and training terms apply. This is why it is a separate scope and why hosts are allow-listed.
13. **Wrong-but-grounded answers** can pass verification (section 5, "What this does not show").
14. **Shared global LLM budget.** One tenant with the `generate` scope can exhaust the global budget so other
    tenants fall back to extractive answers. Service degrades; it does not fail.
15. **Provider key** lives in an environment variable and process memory; there is no rotation tooling.

## 8. Reporting a vulnerability

Please open a private security advisory on the GitHub repository rather than a public issue.
