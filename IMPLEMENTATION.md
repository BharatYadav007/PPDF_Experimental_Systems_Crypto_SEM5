# Implemented research workflow

The project now supports acquisition of labeled JSONL records, selective encrypted retrieval, optional encrypted analysis, signed case-bound release, and verification of saved results. The supplied standalone script, its CSV, the manuscript and the reference publication retain their existing experiment definitions.

## Capabilities and commands

Run commands from the repository root. In PowerShell, activate the existing environment with `.\.venv\Scripts\Activate.ps1`, then install all benchmark, encrypted-analysis, plotting and test dependencies with `python -m pip install -r requirements.txt`. The project uses standard Python/pip commands and a single dependency file. Every experiment needs a new or empty output directory; omitting `--out` creates a timestamped directory. Existing measurements are preserved.

| Capability | Implementation |
|---|---|
| Labeled input datasets | `--input-jsonl` validates record fields, labels, duplicate IDs and empty inputs, then benchmarks the full file |
| Controlled workloads | `--profile-json configs/controlled_profile.json` varies relevance, sensitivity, token prevalence, keyword count and payload length |
| Multiple independent corpora | `--seeds 2026 2027 2028`; each seed retains its own repetitions, fingerprint and summary |
| Trial ordering | Deterministically shuffled system order within each repetition |
| Isolated memory measurements | A fresh interpreter for each warm-up and trial; OS process high-water RSS plus stage-sampled RSS and Python allocation tracking |
| Exact retrieval verification | Sorted record IDs are compared across every system and repetition, then saved in `retrievals.jsonl` with a SHA-256 fingerprint |
| Encrypted amount aggregation | `--homomorphic-sum` uses Paillier ciphertext addition for encrypted modes and the same plaintext sum as a control |
| Encrypted clustering | `--he-clusters 2` adds trusted-assisted Paillier K-means over selected record amount/token-count features |
| Signed release | `--signed-release` verifies supervisor grants, investigator signatures, case/dataset scope, allowed records and expiry |
| Custody receipts | Signed acquisition fingerprints, signed grants and requests, hash-linked release events, and a signed final checkpoint |
| Reproducibility | Exact package versions, platform/CPU, Git revision/status, module hashes, input hash, run parameters and output hashes |
| Confidence intervals | Deterministic 2,000-resample percentile bootstrap; within-corpus timing intervals and separate across-corpus intervals |
| Saved-result verification | `python -m ppdf_eval.verify --run-dir PATH` checks file hashes, the full trial grid, exact IDs, metric arithmetic and signed custody receipts |

### Baseline study

```bash
python -m pip install -r requirements.txt
python -m pytest -q
python -m ppdf_eval --sizes 1000 5000 10000 --repeats 20 --warmups 1 --seed 2026 --out outputs/study/new_baseline
python -m ppdf_eval.verify --run-dir outputs/study/new_baseline
```

Dataset creation/import time is exported as `dataset_prepare_ms` outside the processing stages. `total_ms` remains the sum of named processing stages. `processing_records_per_second` uses that stage total. `process_peak_rss_mb` includes interpreter/module initialization and preloaded records; fresh workers make its scope comparable across trials. `--in-process` is available for quick functional checks, and its memory high-water mark can include preceding trials. Neither mode claims isolated CPU hardware or an exclusive machine.

### Multiple seeds, keyword counts and selectivity

```bash
python -m ppdf_eval --sizes 100 500 --seeds 2026 2027 2028 --repeats 5 --profile-json configs/controlled_profile.json --out outputs/custom/controlled
```

The sample profile uses three query terms. Its parameters set independent labels first, then generate per-token presence conditional on relevance. Relevant records can miss query terms, enabling measured recall below 1. Change `keyword_count`, `irrelevant_keyword_rate`, `relevant_keyword_rate` and `payload_words` to explore workload effects. Actual broad-filter selectivity is recorded as `first_stage_match_fraction`. Without a profile, the original six-category corpus and default query terms are retained. Explicit `--or-keywords` and `--and-keywords` override profile/default queries.

### Imported datasets

```bash
python -m ppdf_eval --input-jsonl examples/sample_synthetic_50.jsonl --repeats 3 --signed-release --out outputs/custom/imported
```

Each JSONL object contains `record_id` and `text` strings, nonnegative integer `amount_cents`, boolean `label_relevant` and `sensitive`, and a nonempty `category` string. Evaluation labels are required because precision and recall need ground truth. Import uses the entire file and one ordering seed; synthetic size/profile/export options are mutually exclusive with import. Inputs and source modules are checked against the setup fingerprints before and after each trial, so changes during execution stop the experiment and mark it incomplete.

### Encrypted sum and clustering

```bash
python -m pip install -r requirements.txt
python -m ppdf_eval --sizes 20 --repeats 1 --warmups 0 --homomorphic-sum --he-clusters 2 --signed-release --out outputs/custom/encrypted_analysis
python -m ppdf_eval.verify --run-dir outputs/custom/encrypted_analysis
python -m ppdf_eval.analytics --size 12 --clusters 2 --features invoice,transfer,refund
```

Paillier defaults to 3,072-bit keys; 2,048-bit keys are supported for bounded validation experiments. Encrypted analysis has its own `encrypted_analysis_ms` stage and JSONL detail, and its costs are included when enabled. Keep these results separate from the AES/HMAC-only baseline. If clustering is requested, sum aggregation is included as well. An empty result set records `empty_selection`; a nonempty selection must contain at least the requested number of clusters.

The sum adds encrypted integer amounts and decrypts only the aggregate for comparison with a plaintext control. K-means encrypts integer feature vectors and their squared norms at ingestion. The public evaluator computes scaled squared distances and cluster sums using Paillier addition and multiplication by public integers. A trusted authority decrypts distances to choose the nearest center and decrypts cluster sums for centroid updates. Rational centroids and distances avoid floating-point assignment drift. Ties choose the lowest cluster index; empty clusters keep their previous center; iteration count is bounded. Each encrypted result is checked against an exact plaintext K-means run with identical initialization and stopping rules. Final assignments are evaluated against the final centroids even at the iteration limit.

The authority sees distances and aggregate sums; the evaluator sees centroids and membership. This is a **trusted-assisted protocol**, with distinct public-evaluator/private-authority interfaces in the same local experiment. It does not reproduce the source publication's custom lattice scheme or claim fully homomorphic comparisons. The library's supported arithmetic is documented by [CSIRO Data61 python-paillier](https://python-paillier.readthedocs.io/en/stable/). Fully homomorphic comparisons, hidden cluster membership and deployment across authenticated remote services remain separate research extensions.

### Signed release and independent investigators

`ppdf_eval.custody.issue_grant` creates supervisor-signed grants bound to a case, dataset fingerprint, investigator public key, approved record IDs and expiration. Each investigator signs the specific grant/record release request with their own key. `EvidenceVault` verifies both signatures and the acquisition fingerprint before release. Different investigators can hold independent grants without sharing private credentials. Tests cover incorrect investigators, altered grants, cross-case/dataset use, expiry, out-of-scope records and changed evidence.

The vault issues signed receipts containing acquisition fingerprints, the supervisor grants and investigator requests, hash-linked audit events, and a signed final checkpoint. `verify_receipt(receipt, expected_public_key=...)` requires an externally pinned custodian key. This detects altered/reordered events and truncation relative to the signed checkpoint. Keep a trusted external copy of the checkpoint/public key: replacing an entire receipt with a new identity or rolling back to an older valid checkpoint requires an external trust anchor to detect. The experiment verifier validates internal signatures and the saved manifest's file hashes; it does not establish real-world signer identity from a self-supplied key.

Credentials and records are local research objects, not authenticated network services or a deployed key-management system. AES-GCM and signed grants complement the HMAC index; stable query/access patterns remain visible to an index observer. Clustering and aggregation do not change keyword precision, recall or the chosen query-hit release policy.

## Experiment outputs

### Recorded validation on 3 December 2026

- `outputs/verified_study_20261203/`: 180 baseline trials (1k/5k/10k records, 20 repetitions, one warm-up, seed 2026), verified raw/summary/ID/provenance artifacts and a comparison plot.
- `outputs/controlled_validation_20261203/`: 90 measured trials across three seeds, two sizes and a three-keyword controlled profile, including separate per-corpus and across-corpus confidence intervals and a comparison plot.
- `outputs/encrypted_validation_20261203/`: three pipeline trials using 3,072-bit Paillier keys, amount aggregation, two-cluster analysis and signed release. Both encrypted modes agree with plaintext results; two custody receipts verify.
- Automated suite: **24 passed**, including exact arithmetic, clustering ties/empty clusters/iteration limits, input validation, multi-seed summaries, output preservation, incomplete runs, investigator identity/scope checks and audit tampering.

These are distinct experiment configurations. The supplied manuscript and its standalone CSV retain their original results. The recorded baseline's module hashes identify the implementation used for that run; all supplied research files and measurements passed preservation checks. Generated result folders remain local and are excluded from version control; see `OUTPUTS.md` for research archive guidance.

### Output files

- `raw_runs.csv`: named stage times, memory measurements, retrieval/storage metrics, actual selectivity, processing throughput, corpus seed/hash and trial order.
- `summary.csv`: medians/IQR and a percentile bootstrap interval per system/size/corpus. This timing interval conditions on one corpus and is not a significance test.
- `across_seeds.csv`: one median per independent corpus, with a separate bootstrap interval over corpus medians. One corpus leaves its interval blank; multiple corpora support exploration, not universal performance claims.
- `retrievals.jsonl`: exact matched IDs and dataset/ID fingerprints for every measured trial.
- `analyses.jsonl`: optional sum/clustering results and verification controls.
- `custody_receipts.jsonl`: optional signed acquisition/release evidence.
- `manifest.json`: setup, environment, source and artifact fingerprints, completion state and measured trial count. A failed run is marked `incomplete` with available measured trials retained.

Plotting dependencies are included in `requirements.txt`. Run the existing `ppdf_eval.plot_results` command against this package's summary CSV. Multiple seeds are plotted as separate series. Plot output uses exclusive creation to preserve existing figures. Analysis and plot artifacts are separate files; if adding figures after a run, keep the original manifest and measurements intact.
