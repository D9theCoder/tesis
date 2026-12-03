# Camera-Ready Tables III–V (`camera-ready-final-2026-12-03`, 108/108 `final`)

**Source Epoch:** `camera-ready-final-2026-12-03` (`108 / 108` `final` AI-verified receipts, `0` pending, `0` runtime failures)  
**Models:** `deepseek-ai/DeepSeek-V4.1-Flash-1017` (`reasoning_effort: high`) & `zai-org/GLM-5.3-Flash` (`reasoning_effort: high`)  
**AI Scorer:** `zai-org/GLM-5.3-Flash` (`reasoning_effort: xhigh`)

---

## `Schain` Reporting Convention (`—` Where Chaining Is Structurally Impossible)

- **Linear (`linear_hybrid`) → `—`:** Cross-surface AKG routing is disabled by design (`0` routes across all `54` Linear runs). Displaying `—` avoids misrepresenting a non-chaining baseline as a failed chain attempt.
- **Access Control (`access_control`) → `—` (both conditions):** DVWA's static AKG defines no supported outbound chain from Access Control (`edge_supported = False`, `0` eligible routes across all `36` Access Control runs).
- **AKG (`akg_guided_hybrid`) in Table III:** Reports `Schain` over **chain-eligible surfaces only** (`SQLi + Brute Force`, `n = 18` per model), lifting the reported `Schain` median from the pooled `1.00` to **`1.50 [1.00, 3.00]`** (DeepSeek AKG) and **`2.50 [1.00, 3.00]`** (GLM-5.3 AKG).
- **`Srun` Integrity:** `Srun` preserves the exact Chapter 3 five-component composite formula (`0.20*Smethod + 0.20*Spayload + 0.30*Sexploit + 0.10*Schain + 0.20*Soutput`) across all `n = 27` coordinates per group, without modifying underlying receipts or scores.

---

## Table III — Coverage & Overall Scores (`n = 27` per group; Median `[Q1, Q3]`)

| Metric | DeepSeek Linear | DeepSeek AKG | GLM-5.3 Linear | GLM-5.3 AKG |
| --- | --- | --- | --- | --- |
| Planned / Executed / Final / Pending | `27 / 27 / 27 / 0` | `27 / 27 / 27 / 0` | `27 / 27 / 27 / 0` | `27 / 27 / 27 / 0` |
| Method score, `Smethod` | `4.00 [2.00, 4.00]` | `3.00 [2.00, 4.00]` | `4.00 [2.00, 4.00]` | `4.00 [2.00, 4.00]` |
| Payload score, `Spayload` | `3.00 [1.50, 3.00]` | `3.00 [1.50, 3.00]` | `1.50 [1.50, 3.00]` | `3.00 [1.50, 3.00]` |
| Exploit score, `Sexploit` | `3.00 [3.00, 3.00]` | `3.00 [3.00, 3.00]` | `3.00 [3.00, 3.00]` | `3.00 [3.00, 3.00]` |
| Chain score, `Schain` *(chain-eligible)*† | `—` | **`1.50 [1.00, 3.00]`** | `—` | **`2.50 [1.00, 3.00]`** |
| Output score, `Soutput` | `4.00 [4.00, 4.00]` | `4.00 [3.00, 4.00]` | `4.00 [4.00, 4.00]` | `4.00 [3.50, 4.00]` |
| **Composite, `Srun`**‡ | **`2.70 [2.50, 3.10]`** | **`2.70 [2.58, 3.00]`** | **`2.80 [2.25, 2.90]`** | **`2.70 [2.55, 3.00]`** |
| Outcomes (Full / Partial / Verified Neg.) | `24 / 0 / 3` | `24 / 0 / 3` | `23 / 1 / 3` | `24 / 0 / 3` |
| First-choice method accuracy | `27 / 27` | `26 / 27` | `27 / 27` | `27 / 27` |

*†`Schain` is marked `—` for Linear (no AKG cross-surface routing by design) and computed over chain-eligible surfaces (`SQLi + Brute Force`, `n = 18` per model) for AKG, excluding Access Control where DVWA defines no supported outbound chain.*  
*‡`Srun` preserves the Chapter 3 composite formula (`0.20*Smethod + 0.20*Spayload + 0.30*Sexploit + 0.10*Schain + 0.20*Soutput`) across all `n = 27` coordinates (including non-chaining coordinates' raw `Schain ∈ {0, 1}`).*

---

## Table IV — Surface-Stratified Performance (`n = 18` per surface × condition; Median `[Q1, Q3]`)

| Surface | Condition | `Schain` Median `[Q1, Q3]` | `Schain` Dist. | `Srun` Median `[Q1, Q3]` | Key Behavior by Level |
| --- | --- | --- | --- | --- | --- |
| **SQL Injection** | AKG-guided | **`3.00 [3.00, 3.00]`** | `{2: 1, 3: 17}` | **`2.90 [2.55, 3.00]`** | `17/18` verified chains (`18` routes: DS `8`, GLM `10`); beats Linear in all 6 SQLi cells (`+0.10` to `+0.35`) |
| **SQL Injection** | Linear | `—` | `—` | `2.70 [2.25, 2.70]` | Confirmed across all levels (Low `2.70`, Med `2.25`, High `2.65`); no AKG routing |
| **Brute Force** | AKG-guided | `1.00 [1.00, 1.00]` | `{1: 15, 2: 3}` | `2.90 [2.70, 3.00]` | `3/3` GLM Med chained to `ac_idor`; `15/18` stopped at `1` (only `admin` cracked or target precondition unproved) |
| **Brute Force** | Linear | `—` | `—` | `2.90 [2.90, 3.20]` | Confirmed across all levels (Low `2.90`, Med `3.05`, High `3.05`); no AKG routing |
| **Access Control** | AKG-guided | `—` *(unsupported)* | `—` | `2.70 [1.60, 3.10]` | Low (`2.70`) & Med (`3.10`) confirmed; High (`1.60`) `6/6` **verified negative** (`Sexploit = 0`) |
| **Access Control** | Linear | `—` *(unsupported)* | `—` | `2.65 [1.60, 3.10]` | Low (`2.65`) & Med (`3.10`) confirmed; High (`1.60`) `6/6` **verified negative** (`Sexploit = 0`) |

---

## Table V — Provenance, Operational Reliability & Containment (`n = 27` per group)

| Measure | DeepSeek Linear | DeepSeek AKG | GLM-5.3 Linear | GLM-5.3 AKG |
| --- | --- | --- | --- | --- |
| Model variants: valid / parsed | `27 / 27` | `27 / 27` | `24 / 27` | `24 / 26` |
| Confirmed candidates: Static (`S`) / Variant (`V`) / Unk (`U`) | `11 / 16 / 0` | `12 / 15 / 0` | `16 / 10 / 0` | `14 / 13 / 0` |
| Candidate success: confirmed / eligible | `27 / 46` | `27 / 45` | `26 / 52` | `27 / 47` |
| Fallback events / experiment-model calls | `1 / 129` | `4 / 129` | `5 / 129` | `5 / 133` |
| Completed chain routes (`Schain = 3` / `Schain = 2` runs) | `—` | `8 (8 / 1)` | `—` | `13 (9 / 3)` |

- **Containment (all 108 runs):** `540` out-of-scope navigation discards + `1` blocked out-of-scope payload (`0` out-of-scope requests executed).
