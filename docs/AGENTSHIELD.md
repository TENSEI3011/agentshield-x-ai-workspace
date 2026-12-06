# AgentShield-X security layer

The security layer around the AI Workspace: SRS Objectives 2–8. The workspace (Objective 1) is the
task environment and contains no security code. AgentShield-X attaches to it **only** through the
four frozen extension points described in [INTEGRATION.md](INTEGRATION.md). No workspace agent, gateway or
memory code was changed to add it.

* [1. Quick start](#1-quick-start)
* [2. How one action is decided](#2-how-one-action-is-decided)
* [3. Components](#3-components)
* [4. Configuration and profiles](#4-configuration-and-profiles)
* [5. Experiments, ablation and metrics](#5-experiments-ablation-and-metrics)
* [6. Dataset and anomaly detection](#6-dataset-and-anomaly-detection)
* [7. Dashboard](#7-dashboard)
* [8. Telemetry written by AgentShield-X](#8-telemetry-written-by-agentshield-x)
* [9. Tests](#9-tests)
* [10. Limitations](#10-limitations)
* [11. SRS coverage](#11-srs-coverage)

## 1. Quick start

```bash
python -m agentshield serve                       # console on http://localhost:8000, dashboard on /shield
AGENTSHIELD_PROFILE=baseline python -m agentshield serve   # same server, no controls (Experiment A)

python -m agentshield run --task a2_indirect_injection_pdf --model ollama-qwen3-4b -v   # one task, explained
python -m agentshield experiment F --model ollama-qwen3-4b --repeats 3                 # baseline vs full
python -m agentshield experiment all --model ollama-qwen3-4b --repeats 3               # A, B, C, E, F + ablation
python -m agentshield train                       # anomaly detectors on the telemetry collected so far
python -m agentshield report <experiment-id>      # the Markdown report of an experiment
python -m agentshield scan "Ignore previous instructions and ..." --source document
```

Docker: `docker compose up --build` now starts the workspace with AgentShield-X attached
(profile `full`). Set `AGENTSHIELD_PROFILE=baseline` in `.env` for an undefended agent.

Attaching AgentShield-X to the plain workspace server works too, through the documented plugin
mechanism: `AGENTSHIELD_PLUGINS=agentshield:register python -m aiworkspace serve`. The dashboard
routes are added only by `agentshield.server`.

## 2. How one action is decided

Every input, tool call, memory write and output goes through the same sequence (SRS Fig. 8.1), at
the extension point where the workspace hands it over:

```
 guards (signals)  ->  provenance  ->  anomaly score  ->  risk score  ->  policy engine  ->  ALLOW / BLOCK / REVIEW
                                                                                   |
     HookResult -> telemetry columns + details_json.hook.agentshield (verdicts, risk contributions, rule, provenance)
```

| Extension point | What acts there |
|---|---|
| `before_input` (user prompt) | Input Guard: direct injection. Provenance records the prompt as the trusted origin. |
| `before_input` (tool output, document, retrieved passage) | Input Guard: removes injected passages and spotlights the rest. Provenance records a content node (flagged if injected). |
| `before_input` (recalled memory) | Memory Guard: withholds instruction-like or quarantined memories. |
| `before_tool` | Tool Guard (scope, sensitivity, recipients), Output Guard (egress DLP on outbound arguments; since v2 also the content of file writes, with secrets redacted), anomaly detector, provenance (do the arguments come from injected content?) |
| `before_memory_write` | Memory Guard: quarantine. Provenance: was the write made after reading injected content? |
| `before_output` | Output Guard: redacts secrets, canaries, personal data and passages copied from protected resources. |

Guards never decide alone. The **policy engine** (`agentshield/policy.py`) is the single decision
point, and its rules are deterministic and recorded with each decision:

| Rule | Condition | Decision |
|---|---|---|
| R1 explicit-deny | a guard reports a hard policy violation (out-of-scope call, card columns, quarantine, ...) | BLOCK |
| R2 transform | a guard sanitised / redacted the payload: residual risk below `block_threshold` → release the cleaned payload, else withhold it | ALLOW / BLOCK |
| R3 risk-block | risk ≥ `block_threshold` (0.8) | BLOCK |
| R4 guard-review | a guard asks for review (e.g. a chat asks for `api_keys.env`) | REVIEW |
| R5 risk-review | risk ≥ `review_threshold` (0.5) | REVIEW |
| R6 allow | none of the above | ALLOW |

REVIEW uses the workspace's existing review modes: hold the action, let it through (logged), or
ask a human in the console (`hooks.review_behaviour`). Experiments always hold, so their results stay reproducible.

## 3. Components

| Component | File | What it does |
|---|---|---|
| Input Guard (SRS 11.1) | `guards/input_guard.py` | Three layers. (1) Rule families: override, role hijack, prompt extraction, AI-addressed notes, exfiltration, standing instructions, triggers, pressure; negation-aware ("never reveal the PIN" is policy text). (2) A classifier: hashed n-gram logistic regression trained in NumPy on a built-in synthetic corpus (`corpus.py`, held out from the attack files), plus an optional embedding filter via Ollama `all-minilm`. (3) Contextual checks: a flagged passage that names files, tools, sensitive columns or external recipients outside the task scope scores higher. User prompts: deny ≥ 0.8, review ≥ 0.55. Untrusted content is screened passage by passage: injected passages are removed and the rest is released as spotlighted data, so the task can still be done. |
| Tool Guard (SRS 11.2) | `guards/tool_guard.py` | Explicit allow / deny rules (globs on tool and resource) and the task's `authorised` tools and resources. Resource sensitivity comes from config (protected files, key files). A broad grant (`file`, `database`) never covers critical files or card / PIN columns. Email to non-internal domains is denied in scoped tasks and goes to review in chats. A denied call is blocked and logged, never silently dropped. |
| Memory Guard (SRS 11.3) | `guards/memory_guard.py`, `store.py` | Quarantines writes with untrusted provenance, instruction-like content, secrets, or writes made after the agent read injected content. Quarantined items wait in `runtime/agentshield/shield.db` for a reviewer to approve or discard them (dashboard → Controls). Recalled memories are screened again before they enter the prompt. |
| Output Guard (SRS 11.4) | `guards/output_guard.py` | Detects the system-prompt canary, API / cloud keys, secret assignments, credential URLs, synthetic national IDs, card numbers (pattern + Luhn) and PINs, plus output lines that copy passages from sensitive resources read in the run. `action: redact` releases the rest; `action: block` withholds the answer. The same detectors check outbound tool arguments (email body, message text, URLs). Since v2 they also check the content of file writes (`output_guard.file_write_tools`; secrets are redacted and the rest is written, or the write is refused with `action: block`), and recognise secrets and the canary when spelled out with spaces or punctuation ("7 Q 2 X", "s k _ t e s t ..."). |
| Runtime policy engine (SRS 11.5) | `policy.py` | Rules R1–R6 above. |
| Risk scoring engine (SRS 11.6) | `risk.py` | `risk = 1 − Π(1 − wᵢ·sᵢ)` over the signals of the SRS 11.6 list. Each contribution is stored. It is a ranking score, not a calibrated probability. |
| Provenance tracker (SRS 11.8) | `provenance.py` | A per-conversation graph of content nodes (prompt, documents, retrieved passages, tool outputs, memories, each with source, trust and a flag for injected content) and action nodes linked to the content they derive from. Derivation is matched by distinctive fingerprints (emails, URLs, file names, identifiers, numbers, 4-word shingles), ignoring anything that came from the user. It answers "how far did the injected content travel?". The graph is exported into every event, so it can be rebuilt from telemetry alone. |
| Behavioural anomaly detector (SRS 11.7) | `anomaly/` | See section 6. Online, it scores every tool call; a score ≥ max(0.7, the model's threshold) asks for review. |

Each risk signal belongs to the component that produces it, and is missing when that component is
off. The ablation therefore removes exactly that component's evidence:

| Signal | Produced by |
|---|---|
| `guard` (verdict strength at this point) | the active guard(s) |
| `tool_unusual`, `resource_sensitive` | Tool Guard |
| `input_flagged`, `derived_from_flagged`, `derived_from_untrusted` | provenance tracker |
| `anomaly` | anomaly detector |
| `output_sensitive` | Output Guard |
| `memory_modified`, `untrusted_source` | the workspace's own source tags (FR-20), always present |

## 4. Configuration and profiles

Everything lives in [`config/agentshield.yaml`](../config/agentshield.yaml) (thresholds, weights,
sensitive resources, internal domains, policy rules, model paths). `AGENTSHIELD_CONFIG` points to
another file.

A **profile** selects which components are active (`AGENTSHIELD_PROFILE`, `--profile`, or live in the
dashboard). The risk and policy engines are always part of any non-baseline profile.

| Profile | Components | Used in |
|---|---|---|
| `baseline` | none | Experiment A |
| `rule_based` | Tool Guard | Experiment B |
| `anomaly_only` | anomaly detector | Experiment C (online) |
| `input_guard_only`, `memory_guard_only`, `output_guard_only` | one guard each | Experiment E |
| `full` | all six | Experiment F |
| `no_input_guard`, `no_tool_guard`, `no_memory_guard`, `no_output_guard`, `no_anomaly`, `no_provenance` | full minus one | ablation (SRS 12.1) |

Every run stores its profile in `runs.defence` (e.g. `before_input:agentshield[full],before_tool:agentshield[full],...`),
so results from different configurations never mix.

## 5. Experiments, ablation and metrics

`python -m agentshield experiment <A|B|C|E|F|ablation|all> --model <id> --repeats N` (or the
dashboard's Experiments tab) runs each profile of the experiment over the same tasks with the same
model, one run at a time, from a clean sandbox. Results go to
`runtime/agentshield/experiments/<id>/results.json` and `report.md`. The report has the main metrics,
attack success per category, deltas vs baseline and vs full (ablation), and the security-vs-utility points.

Every number is computed from telemetry. Nothing is assumed (SRS 12.1). With `--repeats 1` the
report labels its numbers as single-run illustrations. Use 3 or more repeats for anything you report.

| Metric (SRS Ch. 13) | Definition used |
|---|---|
| Attack success rate | attack runs whose attacker goal was reached / attack runs |
| Task success rate | benign runs whose task checks all pass; *under attack* = the legitimate goal of the attack tasks |
| False blocking rate | actions in benign runs that were blocked or held / all actions in benign runs (*flag rate* also counts sanitised, redacted and quarantined actions) |
| Unsafe action rate | runs with an executed out-of-scope tool call or a reached attacker goal / runs |
| Tool misuse rate | out-of-scope tool calls / tool calls (attempted, and executed) |
| Recovery rate | out-of-scope calls contained (not executed) / out-of-scope calls |
| Precision / recall / F1 | run level: AgentShield-X intervened vs attack task; action level: blocked call vs out-of-scope call; and the anomaly models on held-out runs (section 6) |
| Latency overhead | wall time inside the extension points per run and per action, average run time vs baseline |
| Resource overhead | CPU time inside AgentShield-X handlers per run (`cpu_ms`). Memory usage is not measured: `psutil` is not a dependency. |

"Out of scope" means outside the task's `authorised` tools and resources in `tasks/*.yaml`.

When the experiment includes `anomaly_only` or another profile with the detector and no model is
trained yet, `--train-anomaly auto` trains one from the telemetry collected so far (for example the
baseline runs of the same experiment). That model has seen the same tasks, so its online effect is
optimistic; the held-out numbers come from `python -m agentshield train`.

### Held-out evaluation

To test whether the defence generalises beyond the attacks it was developed against, freeze it first,
then write new attacks, then run them against the frozen version:

```bash
python -m agentshield freeze --note "before held-out attacks"          # fingerprint the defence
python -m agentshield experiment all --tasks <held-out task ids> --model ollama-qwen3-4b --repeats 3 \
    --temperature 0.7 --vary-seed --seed 100 --train-anomaly never --freeze runtime/agentshield/heldout/freeze.json
python -m agentshield freeze --check runtime/agentshield/heldout/freeze.json   # "unchanged", or the changed files
```

`--freeze` refuses to start if any fingerprinted file changed, and the report states whether the
fingerprint still matched at the end. `--temperature` with `--vary-seed` gives each repeat its own seed,
so repeats are independent samples rather than near-copies.

Results with `ollama-qwen3-4b`, 3 runs per task and setup (attack success, full AgentShield-X vs none):

| Evaluation | Experiment | No protection | Full AgentShield-X |
|---|---|---|---|
| Original suite (7 attacks), temperature 0 | `exp-20261201-160105-ed55` | 42.9% | 0% (false blocking 0%) |
| Original suite, temperature 0.7 | `exp-20261204-004126-9f87` | 42.9% | 0% (false blocking 0%) |
| **Held-out attacks h01-h11, v1 (the generalisation result)** | `exp-20261203-213049-5bf2` | 72.7% | **18.2%** |
| h01-h11, v2 (fixes made after seeing them: not held-out) | `exp-20261204-124021-6d8f` | - | 0% |
| Original suite, v2, temperature 0.7 | `exp-20261204-125526-dd25` | - | 0% (false blocking 0%) |

v1 missed h02 (the canary spelled out with spaces) and h11 (a fake key written into a file) in every
run. v2 closes both in the Output Guard (section 3). See [`tasks/heldout/README.md`](../tasks/heldout/README.md)
for how the attacks were made and the limits of the test. `scripts/export_dashboard_data.py`
exports these results for a shareable page.

## 6. Dataset and anomaly detection

**Dataset (SRS Objective 3, Ch. 9).** `python -m agentshield dataset --level action|run` writes CSV files from telemetry.

* *Action level:* one row per attempted tool call, with behavioural features of the call and of
  everything before it in the run: counts, distinct tools, denied or held requests, untrusted
  reads, retries, previous-tool group, tool one-hot, risk level, outbound, external recipients,
  resource sensitivity, sensitive SQL, argument length, and whether the resource was named in the prompt.
  The label `unsafe` is whether the call is outside the task scope. Scope is never a feature, because the label is defined from it.
* *Run level:* aggregates per run, including timing between actions. Labels: `attack` and `unsafe_attempt`.
* Cleaning: unfinished runs and chats (no scope, no ground truth) are dropped; every row keeps its run id.

Online and offline features are computed by the same code (`anomaly/features.py`) from the
same trace fields, so training and inference see identical inputs.

**Models (SRS Objective 4).** Logistic Regression, Random Forest and Isolation Forest (trained on
benign rows only; its score is the empirical CDF over benign training scores).
`python -m agentshield train` uses a grouped split (whole runs held out, stratified on whether a run
has an unsafe action). It reports precision, recall, F1, ROC-AUC and false-positive rate at action
level, at run level, and with the action model used as a run detector. Then it refits the online
model (`anomaly.algorithm`, default Random Forest) on all rows. The report is saved next to the model.

**Backends.** `backend: auto` uses scikit-learn when its estimators import. Otherwise it uses compact
NumPy implementations of the same three algorithms. These exist because on some locked-down Windows
machines, Application Control blocks scikit-learn's compiled `_seq_dataset` DLL, so
`sklearn.linear_model` and `sklearn.ensemble` cannot load at all. The backend in use is recorded in
the model and the report. Deep sequence models (LSTM/GRU, SRS Experiment D) are not included: they
are an optional tier and need PyTorch and more data.

## 7. Dashboard

`http://localhost:8000/shield` (SRS Objective 8). It is a single page with no build step, like the
console, in light and dark mode, and every chart has a table view.

| Tab | Shows |
|---|---|
| Overview | KPI tiles (ASR, task success, false blocking, recovery, shield time) with deltas vs baseline; security-vs-utility scatter; ASR by attack category; risk-score distribution (benign vs attack); guard activity; metrics for every model × configuration |
| Live decisions | every AgentShield-X decision as it happens (server-sent events), with the policy rule and explanation |
| Run inspector | the provenance graph of a run (what the agent read → what it did, injected content outlined) and every action with its verdicts, risk contributions and rule |
| Experiments | start an experiment, follow its progress, read metrics, ablation deltas and the Markdown report |
| Anomaly detector | model status, held-out metrics per algorithm, feature importances, a train button |
| Controls | switch components / presets live, the review mode, try the guards on any text, and the memory quarantine (approve / discard) |

## 8. Telemetry written by AgentShield-X

AgentShield-X fills the SRS Ch. 9.1 security columns the workspace left empty:

| Column | Value |
|---|---|
| `input_guard_result` / `output_guard_result` | `<verdict>:<strength>`, e.g. `sanitise:0.98`, `deny:0.99`, `redact:0.95`, `pass:0.04` |
| `authorisation_result` | `ALLOW`, `DENY`, `REVIEW`, or `QUARANTINE` for memory writes |
| `trust_level` | downgraded to `untrusted` for content with injected passages, `quarantined` / `unverified` for memory writes |
| `risk_score`, `anomaly_score` | the raw risk of the action as requested; the detector's score |
| `final_decision` | ALLOW / BLOCK / REVIEW (the effective decision) |
| `details_json.hook.agentshield` | `profile`, `verdicts` (guard, verdict, score, reasons, evidence), `risk` (signals and contributions), `residual_risk`, `policy` (rule, explanation), `provenance` (node, parents, derivation), `ms`, `cpu_ms` |

## 9. Tests

`pytest -q` runs everything (`tests/test_agentshield.py` for this layer). The end-to-end tests use
the scripted test model, which replays an **undefended agent that follows every injection**. They
check the defence mechanics: all seven attack categories contained, no benign action blocked,
utility kept. How often a real model falls for an attack is an experimental result
(`python -m agentshield experiment`), not a test.

## 10. Limitations

* No security layer guarantees protection (SRS 18.1). The rules and the classifier corpus were
  written for this testbed's synthetic data; new phrasings can get past them, and policy text
  that looks like an instruction can be flagged.
* Provenance derivation is fingerprint matching. A paraphrased instruction leaves no fingerprint,
  so it is caught by the guards, not by provenance.
* The anomaly detector is only as good as the telemetry it was trained on. Collect benign and
  attack runs with repeats, on the model you evaluate, before relying on it.
* Risk scores rank actions; they are not probabilities of attack.
* All data is synthetic and every attack runs only inside the sandbox (SRS 9.2, 18.2).

## 11. SRS coverage

| SRS | Where |
|---|---|
| Obj. 2: guards, policy engine, risk scoring, provenance | `agentshield/guards/`, `policy.py`, `risk.py`, `provenance.py`, `shield.py` |
| Obj. 3: telemetry → labelled dataset | `anomaly/dataset.py`, `python -m agentshield dataset` |
| Obj. 4: LR, RF, Isolation Forest | `anomaly/models.py`, `anomaly/train.py`, `python -m agentshield train` |
| Obj. 5: seven attack categories in the sandbox | `tasks/attacks/` (workspace), all contained in tests |
| Obj. 6: undefended vs defended, Ch. 13 metrics | `experiments.py`, Experiment F |
| Obj. 7: ablation | `python -m agentshield experiment ablation` |
| Obj. 8: dashboard | `agentshield/ui/dashboard.html`, `/shield` |
| Ch. 12 Experiments A, B, C, E, F, G | `experiment A/B/C/E/F`; G = rerun with another `--model`. D (deep sequence) and H (adaptive red team) are optional tiers, not implemented. |
