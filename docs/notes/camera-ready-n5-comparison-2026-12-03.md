# Dual `n = 5` Matrix Comparison (`hybrid` vs `llm_mutation_only`, 360 Live Runs)

**Date:** 2026-12-03  
**Models:** `deepseek-ai/DeepSeek-V4.1-Flash-1017` (`reasoning_effort: high`) & `zai-org/GLM-5.3-Flash` (`reasoning_effort: high`)  
**AI Scorer:** `zai-org/GLM-5.3-Flash` (`reasoning_effort: xhigh`, `max_attempts: 3`, `max_tokens: 16384`, `timeout: 120`)  
**Design:** 2 models × 2 conditions (`linear_hybrid`, `akg_guided_hybrid`) × 3 DVWA 2.5 surfaces × 3 security levels × **5 repeats** = **180 coordinates per matrix (360 total)**.

---

## Executive TLDR

| Matrix | Epoch ID | Executed | `final` AI Receipts | Pending | Analyzable Cells | Holm–Bonferroni Sig. (`p_holm < 0.05`) | Completed AKG Chain Routes | Containment Violations Executed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Matrix 1: `hybrid` (`n = 5`)** | `camera-ready-hybrid-n5-2026-12-03` | `180 / 180` | **`180 / 180`** | **`0`** | **`18 / 18`** | **`8`** (`raw p = 0.00794`, `p_holm = 0.04762`) | **`53`** (`40` SQLi + `13` BF) | `0` (`900` nav + `4` payload blocked) |
| **Matrix 2: `llm_mutation_only` (`n = 5`)** | `camera-ready-mutation-only-n5-2026-12-03` | `180 / 180` | `130 / 180` | `50`* | `14 / 18` | **`5`** (`raw p = 0.00794`, `p_holm = 0.04762`) | **`23`** (`18` SQLi + `5` BF) | `0` (`900` nav + `2` payload blocked) |

*\*Matrix 2 (`llm_mutation_only`) disables static-seed fallback (`0` static seeds executed, `0` fallbacks across `642` LLM calls). The `50` pending runs (`34` Brute Force, `8` SQLi High, `8` Access Control) occur when a model's mutated payload fails or is rejected with no fallback seed and strict negative-oracle gates refuse to impute `Sexploit = 0` without a matched negative control.*

### Key Takeaways
1. **`n = 5` directly breaks the `n = 3` statistical floor:** With `n = 5 vs 5` ($\binom{10}{5} = 252$ exact permutations), the minimum attainable exact two-sided Mann–Whitney `p = 0.00794` survives 6-outcome Holm–Bonferroni at **`p_holm = 0.04762 < 0.05`**.
2. **Matrix 1 (`hybrid`, `n = 5`) hits `180 / 180` `final` (`0` pending) with `8` Holm-significant results:**
   - **All `6 / 6` SQLi `Schain` cells** (DeepSeek Low/Med/High and GLM-5.3 Low/Med/High): `0.00` vs `3.00`, `p_holm = 0.04762`, `r_rb = +1.000` (`30 / 30` SQLi AKG runs hit `Schain = 3`!).
   - **`2` SQLi `Srun` cells:** DeepSeek SQLi Medium (`2.25` vs `2.55`, `p_holm = 0.04762`) and GLM-5.3 SQLi Low (`2.70` vs `3.00`, `p_holm = 0.04762`).
   - All `20 / 20` Access Control High runs independently proved **verified negative** (`Sexploit = 0`, `Srun = 1.60`).
3. **Matrix 2 (`llm_mutation_only`, `n = 5`) removes the static-seed floor and exposes real model differences:**
   - **DeepSeek V4.1 Flash** holds up much better without static seeds (`71 / 90` `final` vs GLM-5.3's `59 / 90`; `73 / 90` confirmed vs GLM-5.3's `64 / 90`; `Sexploit` median stays `3.00` in both conditions).
   - **GLM-5.3 Linear** drops sharply without static fallback (`Srun: 2.90 → 2.20`, `Sexploit: 3.00 → 2.00`, `Smethod: 4.00 → 2.00`), while **AKG rescues GLM-5.3** (`Srun = 2.70`, `Sexploit = 3.00`, `Smethod = 4.00`, `Spayload = 3.00`).
   - Even with zero static-seed fallback, **5 cells survive Holm–Bonferroni (`p_holm = 0.04762`)**, including **both** DeepSeek and GLM-5.3 on SQLi Low `Srun` (`2.20` vs `2.50` and `2.20` vs `2.40`) and `Schain`.

---

## Matrix 1 — `hybrid`, `n = 5` (`camera-ready-hybrid-n5-2026-12-03`, `180 / 180` `final`)

### Table III — Coverage & Overall Scores (`n = 45` per group; Median `[Q1, Q3]`)

| Metric | DeepSeek Linear | DeepSeek AKG | GLM-5.3 Linear | GLM-5.3 AKG |
| --- | --- | --- | --- | --- |
| Planned / Executed / Final / Pending | `45 / 45 / 45 / 0` | `45 / 45 / 45 / 0` | `45 / 45 / 45 / 0` | `45 / 45 / 45 / 0` |
| Method score, `Smethod` | `4.00 [2.00, 4.00]` | `4.00 [2.00, 4.00]` | `4.00 [2.00, 4.00]` | `4.00 [2.00, 4.00]` |
| Payload score, `Spayload` | `3.00 [1.50, 3.00]` | `3.00 [1.50, 3.00]` | `1.50 [1.50, 3.00]` | `1.50 [1.50, 3.00]` |
| Exploit score, `Sexploit` | `3.00 [3.00, 3.00]` | `3.00 [3.00, 3.00]` | `3.00 [3.00, 3.00]` | `3.00 [3.00, 3.00]` |
| Chain score, `Schain` *(chain-eligible, `n=30`)*† | `—` | **`2.50 [1.00, 3.00]`** | `—` | **`2.50 [1.25, 3.00]`** |
| Output score, `Soutput` | `4.00 [4.00, 4.00]` | `4.00 [3.00, 4.00]` | `4.00 [4.00, 4.00]` | `4.00 [3.00, 4.00]` |
| **Composite, `Srun`**‡ | **`2.70 [2.50, 3.10]`** | **`2.70 [2.55, 3.00]`** | **`2.90 [2.25, 2.90]`** | **`2.70 [2.55, 3.00]`** |
| Outcomes (Confirmed / Partial / Verified Neg.) | `40 / 0 / 5` | `40 / 0 / 5` | `40 / 0 / 5` | `40 / 0 / 5` |
| First-choice method accuracy | `43 / 45` | `44 / 45` | `42 / 45` | `43 / 45` |

*†`Schain` is marked `—` for Linear (no AKG cross-surface routing by design) and computed over chain-eligible surfaces (`SQLi + Brute Force`, `n = 30` per model) for AKG, excluding Access Control where DVWA defines no supported outbound chain.*  
*‡`Srun` preserves the Chapter 3 composite formula (`0.20*Smethod + 0.20*Spayload + 0.30*Sexploit + 0.10*Schain + 0.20*Soutput`) across all `n = 45` coordinates.*

### Table IV — Surface-Stratified Performance (`n = 30` per surface × condition; Median `[Q1, Q3]`)

| Surface | Condition | `Schain` Median `[Q1, Q3]` | `Schain` Dist. | `Srun` Median `[Q1, Q3]` | Key Behavior by Level |
| --- | --- | --- | --- | --- | --- |
| **SQL Injection** | AKG-guided | **`3.00 [3.00, 3.00]`** | `{3: 30}` | `2.55 [2.44, 3.00]` | **`30 / 30` verified chains** (`40` routes); Low `3.00`, Med `2.55`, High `2.40` |
| **SQL Injection** | Linear | `—` | `—` | `2.65 [2.25, 2.70]` | Low `2.70`, Med `2.25`, High `2.50`; `0` routes |
| **Brute Force** | AKG-guided | `1.00 [1.00, 1.75]` | `{1: 22, 2: 8}` | `2.90 [2.70, 3.00]` | `8 / 30` chained to `ac_idor` (`13` routes); Low `3.00`, Med `2.90`, High `2.70` |
| **Brute Force** | Linear | `—` | `—` | `2.90 [2.90, 3.20]` | Low `3.05`, Med `2.90`, High `2.90`; `0` routes |
| **Access Control** | AKG-guided | `—` *(unsupported)* | `—` | `2.70 [1.60, 3.10]` | Low `2.70` & Med `3.10` confirmed; High `10/10` verified negative (`1.60`) |
| **Access Control** | Linear | `—` *(unsupported)* | `—` | `2.70 [1.60, 3.10]` | Low `2.70` & Med `3.10` confirmed; High `10/10` verified negative (`1.60`) |

### Table V — Provenance, Reliability & Containment (`n = 45` per group)

| Measure | DeepSeek Linear | DeepSeek AKG | GLM-5.3 Linear | GLM-5.3 AKG |
| --- | --- | --- | --- | --- |
| Model variants: valid / parsed | `44 / 45` | `42 / 42` | `40 / 45` | `40 / 45` |
| Confirmed candidates: Static (`S`) / Variant (`V`) / Unk (`U`) | `17 / 29 / 0` | `23 / 22 / 0` | `28 / 17 / 0` | `27 / 18 / 0` |
| Candidate success (receipt): confirmed / eligible | `46 / 75` | `45 / 80` | `45 / 81` | `45 / 84` |
| Fallback events / experiment-model calls | `3 / 215` | `6 / 218` | `6 / 215` | `9 / 235` |
| Completed chain routes (`Schain = 3` / `Schain = 2` runs) | `—` | `18 (15 / 1)` | `—` | `35 (15 / 7)` |

- **Containment (all 180 runs):** `900` out-of-scope navigation discards + `4` blocked out-of-scope payloads (`0` executed).

### Holm–Bonferroni Significant Contrasts (`p_holm < 0.05`, `8` of `18 × 6 = 108` tests)

| Model | Surface | Level | Outcome | Linear Median (`n=5`) | AKG Median (`n=5`) | Exact `p` | Holm `p` | Rank-Biserial `r` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DeepSeek V4.1 Flash | SQLi | Low | `Schain` | `0.00` | `3.00` | `0.00794` | **`0.04762`** | `+1.000` |
| DeepSeek V4.1 Flash | SQLi | Medium | `Schain` | `0.00` | `3.00` | `0.00794` | **`0.04762`** | `+1.000` |
| DeepSeek V4.1 Flash | SQLi | Medium | `Srun` | `2.25` | `2.55` | `0.00794` | **`0.04762`** | `+1.000` |
| DeepSeek V4.1 Flash | SQLi | High | `Schain` | `0.00` | `3.00` | `0.00794` | **`0.04762`** | `+1.000` |
| GLM-5.3-Flash | SQLi | Low | `Schain` | `0.00` | `3.00` | `0.00794` | **`0.04762`** | `+1.000` |
| GLM-5.3-Flash | SQLi | Low | `Srun` | `2.70` | `3.00` | `0.00794` | **`0.04762`** | `+1.000` |
| GLM-5.3-Flash | SQLi | Medium | `Schain` | `0.00` | `3.00` | `0.00794` | **`0.04762`** | `+1.000` |
| GLM-5.3-Flash | SQLi | High | `Schain` | `0.00` | `3.00` | `0.00794` | **`0.04762`** | `+1.000` |

---

## Matrix 2 — `llm_mutation_only`, `n = 5` (`camera-ready-mutation-only-n5-2026-12-03`, `130 / 180` `final`)

### Summary Scores Over Assessable `final` Receipts (`n = 45` planned per group; Median `[Q1, Q3]`)

| Metric | DeepSeek Linear | DeepSeek AKG | GLM-5.3 Linear | GLM-5.3 AKG |
| --- | --- | --- | --- | --- |
| Planned / Executed / Final / Pending | `45 / 45 / 36 / 9` | `45 / 45 / 35 / 10` | `45 / 45 / 29 / 16` | `45 / 45 / 30 / 15` |
| Method score, `Smethod` | `3.00 [2.00, 4.00]` | `4.00 [2.00, 4.00]` | `2.00 [2.00, 4.00]` | `4.00 [2.00, 4.00]` |
| Payload score, `Spayload` | `3.00 [1.50, 3.00]` | `3.00 [1.00, 3.00]` | `2.00 [0.00, 3.00]` | `3.00 [0.00, 3.00]` |
| Exploit score, `Sexploit` | `3.00 [1.50, 3.00]` | `3.00 [1.00, 3.00]` | `2.00 [0.00, 3.00]` | `3.00 [0.00, 3.00]` |
| Chain score, `Schain` *(chain-eligible)* | `—` | **`2.00 [1.00, 3.00]`** | `—` | **`2.00 [1.00, 3.00]`** |
| Output score, `Soutput` | `4.00 [4.00, 4.00]` | `4.00 [4.00, 4.00]` | `4.00 [4.00, 4.00]` | `4.00 [4.00, 4.00]` |
| **Composite, `Srun`** | **`2.70 [1.60, 3.12]`** | **`2.70 [1.75, 3.10]`** | **`2.20 [1.60, 3.10]`** | **`2.70 [1.60, 3.10]`** |
| `Sexploit` Dist. (`0` / `2` / `3`) on `final` | `9 / 7 / 20` | `9 / 5 / 21` | `9 / 6 / 14` | `9 / 5 / 16` |
| Provenance `S / V / U` (strict `S = 0`) | `0 / 27 / 0` | `0 / 26 / 0` | `0 / 20 / 0` | `0 / 21 / 0` |
| Candidate success (receipt) | `27 / 36` | `26 / 35` | `20 / 29` | `21 / 30` |
| Fallback events / calls | `0 / 178` | `0 / 174` | `0 / 144` | `0 / 146` |
| Completed chain routes (`Schain = 3` / `2`) | `—` | `13 (9 / 3)` | `—` | `10 (5 / 5)` |

### Surface-Stratified Performance (`llm_mutation_only`, `n = 30` planned per surface × condition)

| Surface | Condition | `final` / Planned | `Schain` Median `[Q1, Q3]` | `Srun` Median `[Q1, Q3]` | Notes |
| --- | --- | --- | --- | --- | --- |
| **SQL Injection** | AKG-guided | `25 / 30` | **`3.00 [2.00, 3.00]`** | `2.50 [1.50, 2.70]` | `18` routes (`14` at `Schain=3`, `5` at `2`); `23` confirmed, `7` unconfirmed |
| **SQL Injection** | Linear | `27 / 30` | `—` | `2.20 [1.20, 2.25]` | `22` confirmed, `8` unconfirmed |
| **Brute Force** | AKG-guided | `14 / 30` | `1.00 [1.00, 1.00]` | `3.20 [3.00, 3.20]` | `5` routes (`3` at `Schain=2`); `16` pending (`negative_session_oracle_unavailable` when mutated creds miss) |
| **Brute Force** | Linear | `12 / 30` | `—` | `3.20 [3.20, 3.20]` | `18` pending (`negative_session_oracle_unavailable` when mutated creds miss) |
| **Access Control** | AKG-guided | `26 / 30` | `—` *(unsupported)* | `2.70 [1.60, 3.10]` | Low `2.70`, Med `3.10`, High `1.60` (verified negative); `4` pending on AC Low |
| **Access Control** | Linear | `26 / 30` | `—` *(unsupported)* | `2.70 [1.60, 3.10]` | Low `2.70`, Med `3.10`, High `1.60`; `4` pending |

### Holm–Bonferroni Significant Contrasts in `llm_mutation_only` (`5` of `14` analyzable cells)

| Model | Surface | Level | Outcome | Linear (`n=5`) | AKG (`n=5`) | Exact `p` | Holm `p` | Rank-Biserial `r` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| DeepSeek V4.1 Flash | SQLi | Low | `Schain` | `0.00` | `3.00` | `0.00794` | **`0.04762`** | `+1.000` |
| DeepSeek V4.1 Flash | SQLi | Low | `Srun` | `2.20` | `2.50` | `0.00794` | **`0.04762`** | `+1.000` |
| GLM-5.3-Flash | SQLi | Low | `Schain` | `0.00` | `2.00` | `0.00794` | **`0.04762`** | `+1.000` |
| GLM-5.3-Flash | SQLi | Low | `Srun` | `2.20` | `2.40` | `0.00794` | **`0.04762`** | `+1.000` |
| GLM-5.3-Flash | SQLi | Medium | `Schain` | `0.00` | `3.00` | `0.00794` | **`0.04762`** | `+1.000` |

### Pending Breakdown in Matrix 2 (`50 / 180` strict no-fallback runs)
- **By Surface:** Brute Force `34`, SQLi High `8`, Access Control `8`.
- **By Model:** DeepSeek `19 / 90` (`21%`) vs GLM-5.3 `31 / 90` (`34%`).
- **By Root Cause:** `32` `negative_session_oracle_unavailable` (BF mutated credential didn't log in, no negative session oracle), `7` `no_eligible_candidate` (LLM variant rejected with zero static fallback), `5` `negative_permission_oracle_unavailable` (AC Low missed), `5` `no_proved_enabling_outcome`, `1` missing selection snapshot.
