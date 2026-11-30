# Experiments

## Framework

`experiments/evaluation.py` (CLI) and `POST /api/experiments/run` (UI: **Experiments** page) both call
`app/services/benchmark.py`. Every configuration runs as a **real assessment** against the same target, with
the same budget and the same seed list. Results go to `experiments/results/benchmark_<UTC>_<label>.json`
and `.csv`.

| Config | Description |
|---|---|
| `rule_based_baseline` | Fixed-order BFS pipeline, no adaptation, no verification revisits |
| `mdp_adaptive` | Weighted-utility ε-greedy MDP policy (ε = 0.1) |
| `llm_assisted` | LLM chooses from the MDP top-8 shortlist; labelled `fallback` when no API key is set |
| `ablation_no_novelty` | Novelty reward and utility bonus disabled |
| `ablation_no_adaptive` | Online Q updates and UCB bonus disabled (static priors) |
| `ablation_no_verification` | No revisits and no probe repetition (R stays at 0.5) |
| `ablation_no_deviation` | SQL-error detection without baseline deviation scoring |

### Metrics

Endpoint discovery, page/form/analysis coverage, unique states, findings (total and verified), true and false
positives against the ground truth (`lab/vulnerable_demo_app/ground_truth.json`, 26 expected items plus
tolerated informational items), false-positive rate, recall, duration, average action latency, LLM tokens
and cost, and exploration efficiency (unique states ÷ actions).

## Recorded results (2026-11-30)

Measured in this environment: Windows 11, Python 3.12, Chromium 131 (Playwright 1.49.1), headless.
Target `http://127.0.0.1:8090/` (training lab). Budget: 60 actions, depth 3, 300 s, `standard` profile,
seeds 1, 2, 3, request delay 0 ms. **No OpenAI key was configured**, so `llm_assisted` ran entirely in its
labelled MDP fallback. Its numbers therefore match `mdp_adaptive` (same seed, same decisions) and **say
nothing about LLM performance**.

Source: `experiments/results/benchmark_20261130T014242Z_lab_budget60.json` (+ `.csv`). Mean ± population std
over 3 seeds:

| Config | Recall | FP rate | Verified | Coverage | Page cov. | Form cov. | Unique states | Duration (s) | Action latency (ms) | Efficiency |
|---|---|---|---|---|---|---|---|---|---|---|
| rule_based_baseline | 0.885 ± 0 | 0.0 | 9.0 ± 0 | 0.803 | 0.44 | 1.00 | 7 | 12.9 ± 3.2 | 106 ± 18 | 0.117 |
| mdp_adaptive | **0.962** ± 0 | 0.0 | 11.0 ± 1.4 | 0.672 | **1.00** | 0.70 | **15** | 16.4 ± 0.6 | 202 ± 6 | **0.250** |
| llm_assisted (fallback) | 0.962 ± 0 | 0.0 | 11.0 ± 1.4 | 0.672 | 1.00 | 0.70 | 15 | 15.5 ± 0.7 | 195 ± 3 | 0.250 |
| ablation_no_novelty | 0.949 ± 0.018 | 0.0 | 12.0 ± 0 | 0.657 | 0.88 | 0.70 | 14 | 14.9 ± 0.5 | 168 ± 3 | 0.233 |
| ablation_no_adaptive | 0.962 ± 0 | 0.0 | 10.0 ± 0 | 0.750 | 1.00 | 1.00 | 15 | 14.6 ± 0.1 | 191 ± 1 | 0.250 |
| ablation_no_verification | 0.962 ± 0 | 0.0 | **3.7** ± 2.4 | 0.692 | 1.00 | 0.75 | 15 | 14.2 ± 0.0 | 186 ± 0 | 0.250 |
| ablation_no_deviation | 0.962 ± 0 | 0.0 | 11.0 ± 1.4 | 0.672 | 1.00 | 0.70 | 15 | 15.0 ± 0.3 | 192 ± 3 | 0.250 |

Ground-truth items missed (identical across seeds unless noted):

* **rule_based_baseline**: `/debug` stack trace, `/files/` directory listing, unauthenticated `/admin`.
  The fixed pipeline spends its budget on exhaustive per-page analysis and probes, and never reaches the
  robots.txt-disclosed routes.
* **mdp_adaptive / llm_assisted (fallback) / no_verification / no_deviation**: SQL error disclosure on
  `/products` (the `category` probe was not reached within 60 actions).
* **no_novelty**: the same item; for seed 3, also the `/search` reflection.
* **no_adaptive**: password form over HTTP on `/login`.

### Interpretation (what these numbers support)

* Under a tight budget, the MDP policy explored the whole lab (page coverage 1.0, 15 unique states vs 7).
  It found one more planted weakness class family than the baseline (recall 0.96 vs 0.88). The baseline
  achieved higher *form* coverage, because it probes every field of the pages it reaches.
* **Verification matters for evidence quality, not detection**: disabling it left recall unchanged but cut
  verified findings from about 11 to about 3.7.
* With the default weights, disabling adaptivity did *not* hurt on this small lab. It traded the `/login`
  transport finding for full form coverage. Disabling the deviation analysis changed nothing measurable,
  because the lab's SQL error is unambiguous.
* Zero false positives here mostly reflects a small, author-built lab with a hand-written ground truth.
  It is not evidence of low false-positive rates on real applications.
* With larger budgets (e.g. 100 actions, see the integration tests), both strategies detect nearly every
  planted item. The differences above are about efficiency under a constrained budget.

> The ground truth is scheme-aware: HTTP-only items (plain HTTP, password over HTTP) apply to the HTTP lab,
> and HTTPS-only items (missing HSTS, mixed content, untrusted certificate) apply when the target is
> `https://` (lab with `--tls`). The recorded table above is for the HTTP lab.
>
> The ground truth now also contains a role-based item (`/manage/reports`) marked `requires_test_accounts`.
> It is scored only for runs that were given the lab test accounts, so the table above (recorded without
> accounts) remains comparable. The benchmark runner does not yet pass test accounts.

## Threats to validity

* **Single, small, synthetic target** designed by the same authors as the agent. Results do not generalize.
* **Ground-truth bias**: the expected list was written alongside the checks.
* **Seeds** only affect ε-exploration and probe markers. The lab is deterministic, so variance is low and
  three seeds is a small sample.
* **LLM not evaluated**: no API key was available. To evaluate it, set `OPENAI_API_KEY` and rerun the same
  command; token and cost columns will then be populated from real usage.
* Timing depends on the host machine. Request delay was 0 ms to shorten runs.

## Reproduce

```powershell
backend\.venv\Scripts\python.exe lab\vulnerable_demo_app\app.py
```

```powershell
$env:DATA_DIR="experiments/.benchdata"; backend\.venv\Scripts\python.exe experiments\evaluation.py --target http://127.0.0.1:8090/ --configs rule_based_baseline mdp_adaptive llm_assisted ablation_no_novelty ablation_no_adaptive ablation_no_verification ablation_no_deviation --seeds 1 2 3 --max-actions 60 --label lab_budget60
```
