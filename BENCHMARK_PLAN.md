# Comparative evaluation protocol and completed baseline

This plan applies to `ppdf_eval`. The supplied `benchmarks/ppdf_benchmark.py` and `outputs/ppdf_results.csv` form a separate, completed 180-trial exploratory dataset with their own corpus and metric definitions. The table below reports the package baseline independently of that supplied dataset.

## Protocol specified for the research paper

**Benchmark plan: Plaintext vs. full-corpus encryption vs. staged PPDF • 1k / 5k / 10k records • 20 runs per setting.**

**Metrics: execution time, peak RAM, ciphertext ratio, precision/recall, unrelated sensitive records exposed. The package baseline completed 180 measured trials on 3 December 2026.**

Three implementations: `plaintext`, `full_encryption`, `staged_ppdf`. Three input sizes: 1,000, 5,000 and 10,000 deterministic synthetic evidence records. Run 20 measured repetitions **per system per size**, giving **180 measured trials** overall. Use identical data labels, OR/AND keywords, system hardware, Python interpreter and crypto settings. Run at least one warm-up per setting. Store the raw files, execution environment, exact software versions, seed and code revision alongside results.

Run from project root:

```bash
python -m pip install -r requirements.txt
python -m pytest -q
python -m ppdf_eval --sizes 1000 5000 10000 --repeats 20 --warmups 1 --seed 2026 --out outputs/study/new_baseline
python -m ppdf_eval.verify --run-dir outputs/study/new_baseline
python -m ppdf_eval.plot_results --input outputs/study/new_baseline/summary.csv --output outputs/study/new_baseline/comparison.png
```

**Status: COMPLETED.** `outputs/verified_study_20261203/` contains the version 0.2.0 baseline: 180 measured trials, one warm-up per system/size, seed 2026, deterministic shuffled order and a fresh worker per trial. Exact result IDs, dataset fingerprints, metric arithmetic and artifact hashes verify successfully. The run used Windows 11 build 26300, Python 3.14.2, cryptography 50.0.1 and psutil 7.2.2 on an Intel64 Family 6 Model 186 machine. Source revision, dirty-state details and exact module hashes are retained in its manifest. Trials used a shared machine with no exclusive CPU allocation. Optional encrypted analysis and signed release were disabled for this baseline; their validation is a separate configuration.

Earlier `outputs/pilot/` and `outputs/smoke_updated/` retain their historical measurements. The supplied standalone CSV remains a separate experiment. New runs must use a fresh output directory. This table reports the named processing-stage total, with Python allocation tracking enabled; do not compare its timings directly with the supplied standalone script's timing boundaries.

Recorded output folders are local research artifacts excluded from Git. Regenerate package results with the commands above, and retain the exact datasets supporting publications in a research archive with their manifests and source revision.

## Metrics and operational definitions

| Requested metric | Field(s) in `raw_runs.csv` | Reporting rule / limitation |
|---|---|---|
| Execution time | `total_ms`, `keygen_ms`, `build_index_ms`, `first_or_filter_ms`, `encrypt_ms`, `second_and_query_ms`, `authorize_decrypt_ms` | Use median total time and IQR per condition; stage times are individually measured. |
| Peak RAM | `process_peak_rss_mb`, `sampled_peak_rss_mb`, `sampled_rss_increase_mb`, `peak_python_allocations_mb` | OS high-water RSS uses fresh workers by default and includes initialization/preloaded data. Stage samples and tracked Python allocations are separate measurements. |
| Ciphertext ratio | `ciphertext_to_original_ratio`, `encrypted_storage_to_original_ratio` | First = ciphertext + nonce bytes divided by original input bytes. Second adds approximate protected-index storage. Plaintext system has zero ciphertext. |
| Precision | `precision` | True positives divided by all returned hits, zero when no hits. |
| Recall | `recall` | True positives divided by all labeled relevant records, zero when no relevant records. |
| Unrelated sensitive records exposed | `unrelated_sensitive_visible_to_investigator`, `unrelated_sensitive_disclosed_as_query_hits` | Explicit access-based privacy **proxy**, not a formal leakage guarantee. For plaintext baseline, investigator is assumed to see all records; for encrypted systems, approved hits only. |

For fair comparisons, verify the exact retrieved record IDs match across systems with the same OR and AND queries, not just precision/recall. The 3 methods are expected to have identical retrieval quality under this matched setup; the study examines overhead and modeled exposure, not an improvement in retrieval algorithms.

## Recorded baseline results

| Record count | System | Measured runs | Median time (ms) | Median process high-water RSS (MiB) | Ciphertext ratio | Precision | Recall | Unrelated sensitive records exposed |
|---:|---|---:|---|---|---|---|---|---|
| 1,000 | Plaintext | 20 | 6.831 | 29.26 | 0.000 | 0.567 | 0.695 | 551 |
| 1,000 | Full-corpus encryption | 20 | 60.430 | 31.87 | 1.153 | 0.567 | 0.695 | 117 |
| 1,000 | Staged PPDF | 20 | 36.450 | 30.88 | 0.527 | 0.567 | 0.695 | 117 |
| 5,000 | Plaintext | 20 | 32.663 | 34.21 | 0.000 | 0.558 | 0.741 | 2786 |
| 5,000 | Full-corpus encryption | 20 | 288.838 | 42.90 | 1.153 | 0.558 | 0.741 | 652 |
| 5,000 | Staged PPDF | 20 | 179.346 | 38.23 | 0.559 | 0.558 | 0.741 | 652 |
| 10,000 | Plaintext | 20 | 68.031 | 40.75 | 0.000 | 0.550 | 0.729 | 5552 |
| 10,000 | Full-corpus encryption | 20 | 588.322 | 57.50 | 1.153 | 0.550 | 0.729 | 1324 |
| 10,000 | Staged PPDF | 20 | 360.724 | 46.99 | 0.553 | 0.550 | 0.729 | 1324 |

`summary.csv` also contains IQRs and 95% percentile-bootstrap intervals for the timing median conditional on each fixed corpus. `across_seeds.csv` separates independent corpus medians; this single-seed baseline leaves its across-corpus confidence interval blank. The exposure column follows the documented full-plaintext-versus-approved-hits visibility assumption.

## Interpretation safeguards

- This is a prototype comparison of AES-GCM and a keyed HMAC inverted index, not a validated fully homomorphic encrypted-search implementation or the original authors' encrypted K-means scheme.
- Results for encryption overhead do **not** establish that the staged design is cryptographically superior.
- Record both elapsed time and the cost of creating each dataset outside the timed processing stages.
- Preserve raw output and explain the RSS measurement method and privacy visibility model in the paper.
