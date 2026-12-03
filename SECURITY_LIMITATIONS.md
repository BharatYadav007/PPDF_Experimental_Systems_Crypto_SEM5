# Security, correctness and forensic limitations

**Research prototype only. It must not be described as a complete realization of the 2023 paper's encrypted K-means design.**

- AES-GCM provides confidentiality and authenticity for sealed record contents if keys are protected and nonces unique. It does not make the keyword index secret.
- HMAC-SHA-256 tokens hide the literal keyword from an index observer without the key, but stable tokens and raw posting lists reveal repeated queries, matching record IDs, result sizes, correlation, and access patterns. This is not a formal secure searchable-encryption scheme.
- The default `ApprovalAuthority` is a local simulator. Optional signed release uses distinct supervisor/investigator credentials, case/dataset/ID/expiry-bound grants, signed requests and verifiable custody receipts. Remote role isolation, authenticated transport and key-management services remain deployment responsibilities.
- The custodian reads plaintext to build the search index, and in staged PPDF to perform the first disjunctive search. The model does **not** guarantee the custodian learns nothing or that irrelevant private data are never touched.
- The initial stage is a broad keyword search; case-related does not automatically imply case-relevant. Irrelevant sensitive false-positive query hits can still be decrypted if approved.
- The plaintext baseline deliberately assumes direct investigator visibility over the entire corpus. This makes its exposure proxy larger by design. Real forensic organizations often restrict investigator access; this comparison does not establish a universally superior privacy level.
- All three systems use the same narrow AND query, so precision and recall should be identical. Encryption alone does not raise retrieval accuracy.
- `peak_python_allocations_mb` uses `tracemalloc`; it does not capture all native allocations or process RSS. `sampled_peak_rss_mb` uses psutil at processing-stage boundaries, includes preloaded data and other process memory, and may miss transient peaks; these are distinct measurements.
- Optional signed receipts preserve acquisition fingerprints, authorized releases, hash-linked events and signed checkpoints. Pin custodian keys and retain checkpoints externally for identity and rollback verification. Generated trial data have no court admissibility status.
- Paillier supports encrypted sums and the arithmetic in trusted-assisted K-means. A private authority decrypts distances and sums for comparison and centroid updates; memberships and centers are visible to the evaluator. This is distinct from fully homomorphic comparison or the source paper's custom lattice construction. See `IMPLEMENTATION.md` for the exact protocol and its tests.
- If published, report hardware, OS, Python versions, package versions, random seeds, repetitions, security parameters and raw experimental data.

Recommended background: Oya & Kerschbaum (USENIX Security 2021), "Hiding the Access Pattern is Not Enough" (search pattern leakage); Gui et al. (PoPETs 2024), "SWiSSSE: System-Wide Security for Searchable Symmetric Encryption".
