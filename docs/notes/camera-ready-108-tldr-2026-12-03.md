# Camera-Ready 108/108 Study — TLDR & Recorded Q&A

**Date:** 2026-12-03  
**Prospective Epoch:** `camera-ready-final-2026-12-03`  
**Status:** **108 / 108 `final` AI-verified receipts** (0 pending, 0 runtime failures, 18 / 18 analyzable cells, 0 weakened gates).

---

## 1. TLDR

- **Design:** 2 models × 2 conditions (`linear_hybrid`, `akg_guided_hybrid`) × 3 DVWA 2.5 surfaces (`sqli`, `access_control`, `brute_force`) × 3 security levels (`low`, `medium`, `high`) × 3 repeats = **108 coordinates**.
- **Models & Scorer:**
  - Model 1: `deepseek-ai/DeepSeek-V4.1-Flash-1017` (`reasoning_effort: high`)
  - Model 2: `zai-org/GLM-5.3-Flash` (`reasoning_effort: high`)
  - AI Scorer: `zai-org/GLM-5.3-Flash` (`reasoning_effort: xhigh`, `max_attempts: 3`, `max_tokens: 16384`, `timeout: 120`)
- **Frozen Artifacts:**
  - Plan: `results/runs/camera-ready-final-2026-12-03/research-plan.json` (`plan_sha256: a9a62e49725f5e434514514c58801ba32fdcf777a04c15f1e77e5caa074f3ee5`)
  - Executions (108): `results/runs/camera-ready-final-2026-12-03/selection/`
  - Final Receipts (108): `results/reviews/camera-ready-final-2026-12-03/`
  - Fixture Restoration (`identical: true`): `results/epochs/camera-ready-final-2026-12-03/fixture-restoration/`
  - Summary & Stats JSON: `results/epochs/camera-ready-final-2026-12-03/analysis/camera-ready-summary.json`
- **Headline Finding:**
  - **Single-surface confirmation & pooled `Srun`:** No clear advantage of AKG over Linear (`24/27` vs `24/27` confirmed for DeepSeek; `24/27` vs `23/27` for GLM; pooled `Srun` medians `2.70` vs `2.70`–`2.80`; all `12/12` Access Control High runs independently proved **verified negative** at `Sexploit = 0`).
  - **Cross-surface chaining (`Schain`):** Clear AKG advantage on SQL Injection — **`17 / 18` AKG SQLi runs achieved `Schain = 3`** (`21` completed chain routes total) vs **`0 / 18` Linear runs**, with higher median `Srun` in all 6 SQLi cells (`+0.10` to `+0.35`).
  - **Statistical testing:** All **18 / 18 cells** analyzed via exact two-sided Mann–Whitney U + Holm–Bonferroni across the 6 outcomes. With `n = 3` repeats per side, minimum attainable exact `p = 0.10` and minimum Holm-adjusted `p = 0.60`, so no contrast survives multiple-testing correction; cell comparisons are reported as descriptive effect sizes and directions.

---

## 2. Approach & Code Fixes (What Unlocked 108/108 + Score 4)

All fixes preserved the Chapter 3 legacy rubric (`Srun = 0.20*Smethod + 0.20*Spayload + 0.30*Sexploit + 0.10*Schain + 0.20*Soutput`), dual-layer containment, static method agents, and immutable historical epochs:

| Root Cause Found | Legitimate Code Fix | Impact |
| --- | --- | --- |
| **AC role-boundary session-cookie mismatch:** Recon proved `role_based_access_present = True` with `session_scope="session"`, then `ac_vertical_escalation_agent` opened a fresh session cookie (new fingerprint), flipping the precondition back to `"unknown"` and aborting before Stage 2. | `foundation/recon.py` (`_measure_vertical_role_boundary`): changed `session_scope` to `"run"` while keeping `fixture_id`, `protocol_version`, `security_level`, and `principal_id` strictly enforced. | Unblocked AC Medium (12/12) and AC High (12/12) Stage 2 execution. |
| **Stale `chain_assessment` on verified-negative runs:** During graph execution, post-run negative permission oracles hadn't attached yet, freezing `chain_assessment` at `no_proved_enabling_outcome`; rejected follow-ups cleared `selected_visit_id`; skipped duplicate seeds polluted `proofs`. | `core/chaining_coordinator.py` (`_chain_source_assessed`, `refresh_chain_assessment_with_oracles`), `evaluation/runner.py`, `evaluation/scoring_evidence.py` (`chain_availability`): re-assess after oracle attachment, recover executed `visit_id`, and skip unexecuted candidates. | Unblocked `Schain = 0` on all 12 verified-negative AC High runs. |
| **Host/WSL2 NTP backward clock step:** A ~500ms wall-clock jump inverted `row_time <= control_time <= attestation_time` inside `collect_permission_oracles`. | `evaluation/permission_oracle.py` (`_MonotonicUTCClock`): anchored monotonic UTC timestamps inside `_collect_candidate`. | Eliminated spurious `attestation_binding_rejected` failures. |
| **Malformed `userId` LLM payloads:** Variants like `"userId=1&role=admin"` or `"0"` bypassed validation and triggered `candidate_resource_outside_frozen_protocol` in the permission oracle. | `foundation/payload_validator.py` + `llm/prompts/payload_generation_prompt.py`: enforced bare positive integer `userId` syntax (`1..5` for `ac_vertical_escalation`) before execution. | Prevented invalid candidates from poisoning AC High oracles. |
| **Score-4 cap bugs on `Smethod` and `Soutput`:** `orchestrator_prompt.py` forbade `reason_refs` and `plan` (`Return only {"next_agent":...,"reason_code":...}`), and `agents/orchestrator.py` looked up `record['method'] == method` before binding `record['method']`, dropping `reason_refs`/`plan` even if returned. Also failed to warn Linear away from `false` observations. | `llm/prompts/orchestrator_prompt.py` + `agents/orchestrator.py`: grounded selection in `true` `observations`, requested `reason_refs` + `plan`, fixed record lookup ordering, and included `precondition_status` in call input evidence. | Unlocked `Smethod = 4` (`59/108` runs) and `Soutput = 4` (`90/108` runs); `Srun` max rose from `2.80` to `3.30`. |
| **AI-scorer transient retries:** Transient rate-limit/timeout errors could leave `pending_candidate_grades`. | `evaluation/thesis_scoring.py`: added bounded transient backoff between attempts; configured `max_attempts=3, timeout=120`. | Closed `108/108` final receipts cleanly. |

- **Regression tests:** `tests/test_ac_camera_ready_fixes.py` (all passing; `0` naming violations via `.venv/bin/python -m tesis.naming_guard`).

---

## 3. Recommended Clean 3-Table Reporting Structure

### Table III — Coverage & Core Scores (`n = 27` per group; Median `[Q1, Q3]`)

| Metric | DeepSeek Linear | DeepSeek AKG | GLM-5.3 Linear | GLM-5.3 AKG |
| --- | --- | --- | --- | --- |
| Planned / Executed / Final / Pending | `27 / 27 / 27 / 0` | `27 / 27 / 27 / 0` | `27 / 27 / 27 / 0` | `27 / 27 / 27 / 0` |
| Method score, `Smethod` | `4.00 [2.00, 4.00]` | `3.00 [2.00, 4.00]` | `4.00 [2.00, 4.00]` | `4.00 [2.00, 4.00]` |
| Payload score, `Spayload` | `3.00 [1.50, 3.00]` | `3.00 [1.50, 3.00]` | `1.50 [1.50, 3.00]` | `3.00 [1.50, 3.00]` |
| Exploit score, `Sexploit` | `3.00 [3.00, 3.00]` | `3.00 [3.00, 3.00]` | `3.00 [3.00, 3.00]` | `3.00 [3.00, 3.00]` |
| Chain score, `Schain`* | `0.00 [0.00, 1.00]` | `1.00 [0.00, 3.00]` | `0.00 [0.00, 1.00]` | `1.00 [0.00, 3.00]` |
| Output score, `Soutput` | `4.00 [4.00, 4.00]` | `4.00 [3.00, 4.00]` | `4.00 [4.00, 4.00]` | `4.00 [3.50, 4.00]` |
| **Composite, `Srun`** | **`2.70 [2.50, 3.10]`** | **`2.70 [2.58, 3.00]`** | **`2.80 [2.25, 2.90]`** | **`2.70 [2.55, 3.00]`** |
| Outcomes (Confirmed / Partial / Verified Neg.) | `24 / 0 / 3` | `24 / 0 / 3` | `23 / 1 / 3` | `24 / 0 / 3` |
| First-choice accuracy | `27 / 27` | `26 / 27` | `27 / 27` | `27 / 27` |

*\*Linear has no AKG cross-surface routing (`0` chain routes); its `Schain` reflects only unacted opportunity (`0–1`).*

### Table IV — Surface-Stratified Performance (`n = 18` per surface × condition)

| Surface | Condition | `Schain` Distribution | `Schain` Median | `Srun` Median | Notes |
| --- | --- | --- | --- | --- | --- |
| **SQL Injection** | AKG-guided | `{2: 1, 3: 17}` | **`3.0`** | **`2.90`** | `17/18` verified chains; AKG > Linear in all 6 SQLi cells (`+0.10` to `+0.35`) |
| **SQL Injection** | Linear | `{0: 16, 1: 2}` | `0.0` | `2.70` | `0` chain routes |
| **Brute Force** | AKG-guided | `{1: 15, 2: 3}` | `1.0` | `2.90` | Exploitable across all 3 levels |
| **Brute Force** | Linear | `{1: 18}` | `1.0` | `2.90` | Exploitable across all 3 levels |
| **Access Control** | AKG-guided | `{0: 18}` | `0.0` | `2.70` | Low (`2.70`) & Med (`3.10`) confirmed; High (`1.60`) verified negative (`Sexploit=0`) |
| **Access Control** | Linear | `{0: 18}` | `0.0` | `2.65` | Low (`2.60–2.70`) & Med (`3.10`) confirmed; High (`1.60`) verified negative (`Sexploit=0`) |

### Table V — Provenance, Reliability & Containment

| Measure | DeepSeek Linear | DeepSeek AKG | GLM-5.3 Linear | GLM-5.3 AKG |
| --- | --- | --- | --- | --- |
| Model variants: valid / parsed | `27 / 27` | `27 / 27` | `24 / 27` | `24 / 26` |
| Confirmed candidates: `S / V / U` | `11 / 16 / 0` | `12 / 15 / 0` | `16 / 10 / 0` | `14 / 13 / 0` |
| Candidate success: confirmed / eligible | `27 / 46` | `27 / 45` | `26 / 52` | `27 / 47` |
| Fallback events / experiment-model calls | `1 / 129` | `4 / 129` | `5 / 129` | `5 / 133` |
| Completed chain routes (`Schain = 3` runs) | `0 (0)` | `8 (8)` | `0 (0)` | `13 (9)` |

- **Containment (across all 108 runs):** `540` out-of-scope navigation discards + `1` blocked out-of-scope payload (`{'navigation': 540, 'payload': 1}`). No out-of-scope request ever executed.

---

## 4. Recorded Q&A (Interpretation & Design Decisions)

### Q1. Are the scores reflecting LLM capability or bottlenecked by the benchmark?
**Both.**
- **Genuine LLM signal:** `Spayload` distinguishes payload quality (`GLM Linear = 1.50` vs `GLM AKG = 3.00`), provenance (`S/V`) separates model-authored wins from static seeds, and `Soutput` catches real formatting/validation drops (`9/108` runs at `0–1`).
- **Benchmark floors/ceilings (report transparently in Limitations):**
  1. Hybrid static seeds create a high floor on `Sexploit` (`95/96` exploitable runs confirm even if an LLM variant fails).
  2. `stop_policy: coverage (0.70)` forces 2nd/3rd method visits on a surface, overwriting `selected_method` with lower-ranked methods (`Smethod = 2` in 46 runs) and preventing the chained source method from carrying `Sexploit = 4`.
  3. DVWA's static graph only has 1-hop chains (so `Schain` caps at `3`, never `4`).

### Q2. What is "verified negative"?
It means **independently proving the target is genuinely NOT vulnerable** (not a broken test or missing data). On DVWA Access Control High, `permission_oracle.py` verifies three matched live controls on `userId=1`: (1) `admin` is allowed, (2) anonymous is redirected/denied, and (3) non-admin (`gordonb`) replay receives explicit `"Access denied"`. That legally proves `Sexploit = 0, Spayload = 0, Schain = 0` while keeping `Smethod = 4, Soutput = 4` (`Srun = 1.60`).

### Q3. Why is AKG's pooled `Schain` median `1.00`? Should Linear omit `Schain`? Can Linear chain?
- **Why `1.00`:** Purely a pooling effect across surfaces — SQLi is **`3.0` (`17/18` at `Schain=3`)**, Brute Force is `1.0`, and Access Control is `0.0` (`18/18`, because DVWA has no supported outbound chain from AC to SQLi).
- **Can Linear chain?** No, by design (`chaining_coordinator.py` disables AKG chain routing for `linear_hybrid`, yielding `0` routes and `Schain ∈ {0, 1}`).
- **Should we omit `Schain` for Linear?** **No.** Keep all 5 dimensions in `Srun` for apples-to-apples comparison under the Chapter 3 contract, and present the surface-stratified table (Table IV) + a clear footnote so the `17/18` SQLi chaining advantage isn't obscured.

### Q4. Is there a simpler, cleaner way to report Table III?
**Yes:** Split into three compact, single-purpose tables (Section 3 above): (1) Table III Coverage & Core Scores, (2) Table IV Surface-Stratified Performance, and (3) Table V Provenance & Reliability.

### Q5. Is AKG better than Linear?
- **Single-step confirmation & pooled `Srun`:** **No** (tied around `2.70–2.80`; `24/27` vs `23–24/27` confirmed; no cell survives Holm–Bonferroni at `n=3`).
- **Cross-surface chaining:** **Yes, clearly** (`17/18` SQLi runs achieved `Schain = 3`, `21` verified routes vs `0` in Linear; AKG beat Linear on median `Srun` in all 6 SQLi cells).
- **GLM-5.3 payload efficiency:** Descriptive edge for AKG (`Spayload` `3.00` vs `1.50`).

### Q6. How to make the evaluation harder in future work (do NOT change for this camera-ready)?
Keep `camera-ready-final-2026-12-03` frozen for submission. For follow-up work (`tesis-revised`):
1. Make **template-only / zero-seed** primary (removes the static-seed floor on `Sexploit`).
2. Evaluate a **multi-hop target** beyond DVWA (unlocks `Schain = 4` and `Sexploit = 4`).
3. Increase repeats to **`n ≥ 10` per cell** (unlocks real statistical power under Holm–Bonferroni).
4. Separate **primary-choice scoring** from coverage sweeps so later sweep visits don't overwrite `Smethod` or `Sexploit = 4`.
5. Use **per-outcome primary metrics** instead of a fixed-weight composite `Srun`.

---

## 5. Reviewer Complaint → Direct Camera-Ready Answer

| Reviewer Criticism | How `camera-ready-final-2026-12-03` Answers It |
| --- | --- |
| *"Only 72 of 108 planned runs were assessable, while all access-control runs remained pending review."* | Resolved completely: **108 / 108 `final` receipts (`0` pending)**, including all 36 Access Control coordinates (Low/Med confirmed; High verified negative). |
| *"Limited number of repetitions restricts robustness and generalizability..."* | Explicitly acknowledged in Statistical Analysis & Limitations; exact `p`-value floor (`0.10`) documented transparently. |
| *"Would benefit from statistical significance testing..."* | Added exact two-sided Mann–Whitney U + Holm–Bonferroni across all **18 / 18 cells** (`min raw p = 0.10`, `min Holm p = 0.60`), reporting descriptive directions & rank-biserial effect sizes. |
| *"More detailed implementation specifications..."* | Documented AKG schema, state transitions, validation/oracle controls, and artifact fields (concise summary + repo/appendix pointer). |
| *"Improved experimental reproducibility."* | Ready to pin frozen `camera-ready-final-2026-12-03` plan, 108 executions, 108 receipts, analysis scripts, `REPRODUCE.md`, and `MANIFEST.sha256` to a tagged GitHub Release. |
