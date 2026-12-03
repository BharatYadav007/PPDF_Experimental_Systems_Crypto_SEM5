"""Comparable experiment runners for three baseline forensic workflows."""
from __future__ import annotations
import time
import tracemalloc
import hashlib
import json
import sys

import psutil
from typing import Sequence

from .dataset import Record, tokenize, dataset_digest, DEFAULT_OR, DEFAULT_AND
from .security import Keys, PlainIndex, ProtectedIndex, ApprovalAuthority, seal, search_token

SYSTEMS = ('plaintext', 'full_encryption', 'staged_ppdf')


def _bytes(records: Sequence[Record]) -> int:
    return sum(len(x.canonical_bytes()) for x in records)


def _evaluate(records: Sequence[Record], matched: set[str], visible_ids: set[str],
              *, mode: str, n_encrypted: int, encrypted_bytes: int,
              candidate_count: int,
              protected_index_bytes: int, timings: dict[str, float],
              python_peak_bytes: int, sampled_peak_rss_bytes: int, rss_start_bytes: int) -> dict:
    lookup = {r.record_id: r for r in records}
    truth = {r.record_id for r in records if r.label_relevant}
    retrieved = matched & set(lookup)
    true_positive = len(truth & retrieved)
    unrelated_sensitive = {r.record_id for r in records if r.sensitive and not r.label_relevant}
    disclosed_false_positives = len(retrieved & unrelated_sensitive)
    visible_unrelated_sensitive = len(visible_ids & unrelated_sensitive)
    baseline_bytes = _bytes(records)
    results = {
        'system': mode, 'dataset_size': len(records),
        'dataset_sha256': dataset_digest(records),
        'matched_record_ids': sorted(retrieved),
        'matched_ids_sha256': hashlib.sha256(json.dumps(sorted(retrieved),
            separators=(',', ':')).encode()).hexdigest(),
        'encrypted_record_count': n_encrypted,
        'first_stage_candidate_count': candidate_count,
        'first_stage_match_fraction': candidate_count / len(records) if records else 0,
        'matched_record_count': len(retrieved),
        'true_positive': true_positive,
        'false_positive': len(retrieved - truth),
        'false_negative': len(truth - retrieved),
        'precision': true_positive / len(retrieved) if retrieved else 0.0,
        'recall': true_positive / len(truth) if truth else 0.0,
        'unrelated_sensitive_disclosed_as_query_hits': disclosed_false_positives,
        'unrelated_sensitive_visible_to_investigator': visible_unrelated_sensitive,
        'visibility_model': ('entire plaintext corpus accessible to investigator'
                             if mode == 'plaintext' else 'authorized query hits only'),
        'plaintext_dataset_bytes': baseline_bytes,
        'ciphertext_bytes': encrypted_bytes,
        'protected_index_bytes': protected_index_bytes,
        'total_protected_storage_bytes': encrypted_bytes + protected_index_bytes,
        'encrypted_storage_to_original_ratio':
            (encrypted_bytes + protected_index_bytes) / baseline_bytes if baseline_bytes else 0,
        # This ratio is ciphertext bytes only; no index bytes included.
        'ciphertext_to_original_ratio':
            encrypted_bytes / baseline_bytes if baseline_bytes else 0,
        'peak_python_allocations_mb': python_peak_bytes / (1024**2),
        # Process resident set size (RSS), sampled at stage boundaries, including
        # the pre-loaded corpus. Transient peaks between samples may be missed.
        'sampled_peak_rss_mb': sampled_peak_rss_bytes / (1024**2),
        'initial_rss_mb': rss_start_bytes / (1024**2),
        'sampled_rss_increase_mb': max(0, sampled_peak_rss_bytes - rss_start_bytes) / (1024**2),
    }
    for name in ('keygen', 'build_index', 'first_or_filter', 'encrypt', 'second_and_query',
                 'authorize_decrypt', 'encrypted_analysis'):
        results[f'{name}_ms'] = 1000 * timings.get(name, 0.0)
    results['total_ms'] = 1000 * sum(timings.values())
    results['processing_records_per_second'] = (len(records) * 1000 / results['total_ms']
                                                if results['total_ms'] else 0)
    return results


def run_system(mode: str, records: Sequence[Record],
               first_keywords: Sequence[str] = DEFAULT_OR,
               second_keywords: Sequence[str] = DEFAULT_AND, *,
               homomorphic_sum: bool = False, he_key_bits: int = 3072,
               signed_release: bool = False, he_clusters: int = 0,
               he_max_iterations: int = 20, analysis_seed: int = 2026) -> dict:
    if mode not in SYSTEMS:
        raise ValueError(f'unknown mode: {mode!r}')
    if not first_keywords or not second_keywords:
        raise ValueError('two nonempty keyword sets required')
    if len({r.record_id for r in records}) != len(records):
        raise ValueError('duplicate evidence record identifiers')
    def normalize(terms):
        normalized = []
        for term in terms:
            tokens = tokenize(term)
            if len(tokens) != 1 or next(iter(tokens)) != term.strip().lower():
                raise ValueError('each query term must be a single alphanumeric token')
            normalized.append(term.strip().lower())
        return tuple(dict.fromkeys(normalized))
    first_keywords, second_keywords = normalize(first_keywords), normalize(second_keywords)

    checkpoints: dict[str, float] = {}
    process = psutil.Process()
    rss_start_bytes = process.memory_info().rss
    sampled_peak_rss_bytes = rss_start_bytes

    def measure(label, fn):
        nonlocal sampled_peak_rss_bytes
        start = time.perf_counter_ns()
        result = fn()
        checkpoints[label] = (time.perf_counter_ns() - start) / 1e9
        sampled_peak_rss_bytes = max(sampled_peak_rss_bytes, process.memory_info().rss)
        return result

    def analyze(matched, universe):
        if not homomorphic_sum and not he_clusters:
            return None
        amounts = [universe[i].amount_cents for i in sorted(matched)]
        def compute():
            if mode == 'plaintext':
                result = {'operation': 'plaintext_sum', 'count': len(amounts),
                          'sum_cents': sum(amounts), 'verified': True}
            else:
                from .analytics import encrypted_sum
                result = encrypted_sum(amounts, he_key_bits)
            if he_clusters:
                # Numerical features exclude evaluation labels and sensitivity.
                points = [(universe[i].amount_cents // 100,
                           len(tokenize(universe[i].text))) for i in sorted(matched)]
                if not points:
                    result['clustering'] = {'status': 'empty_selection', 'labels': []}
                elif mode == 'plaintext':
                    from .analytics import plaintext_kmeans
                    cluster = plaintext_kmeans(points, he_clusters, seed=analysis_seed,
                                                max_iterations=he_max_iterations)
                    cluster['centers'] = [[str(c) for c in center] for center in cluster['centers']]
                    result['clustering'] = dict(cluster, operation='plaintext_kmeans', verified=True)
                else:
                    from .analytics import encrypted_kmeans
                    result['clustering'] = encrypted_kmeans(points, he_clusters,
                        seed=analysis_seed,max_iterations=he_max_iterations,key_bits=he_key_bits)
                result['clustering']['features'] = ['amount_whole_units', 'unique_token_count']
            return result
        return measure('encrypted_analysis', compute)

    owns_tracing = not tracemalloc.is_tracing()
    if owns_tracing:
        tracemalloc.start()
    try:
        universe = {r.record_id: r for r in records}
        all_ids = set(universe)
        if mode == 'plaintext':
            idx = measure('build_index', lambda: PlainIndex(records))
            broad = measure('first_or_filter', lambda: idx.match(first_keywords, 'or'))
            matched = measure('second_and_query', lambda: idx.match(second_keywords, 'and') & broad)
            analysis = analyze(matched, universe)
            # Investigator has direct access to full plaintext corpus in this baseline.
            visible = all_ids
            encrypted_bytes = 0
            index_bytes = 0
            encrypted_count = 0
            checkpoints['authorize_decrypt'] = 0.0
        else:
            keys = measure('keygen', Keys.new)
            if mode == 'staged_ppdf':
                # PPDF first pass happens on plaintext in a restricted custodian environment.
                # This is NOT ciphertext keyword search. Do not represent it as such.
                broad = measure('first_or_filter', lambda: {
                    r.record_id for r in records if tokenize(r.text).intersection(first_keywords)
                })
                selected = [r for r in records if r.record_id in broad]
            else:
                broad = all_ids
                selected = list(records)
                # Full-corpus OR search is applied to a keyed index below.
            idx = measure('build_index', lambda: ProtectedIndex(selected, keys.index_key))
            sealed = measure('encrypt', lambda: {
                r.record_id: seal(r, keys.encryption_key) for r in selected
            })
            if mode == 'full_encryption':
                first_tokens = [search_token(w, keys.index_key) for w in first_keywords]
                broad = measure('first_or_filter',
                                lambda: idx.match_tokens(first_tokens, 'or'))
            # Query token generation by investigator; server sees stable tokens.
            search_terms = [search_token(w, keys.index_key) for w in second_keywords]
            matched = measure('second_and_query',
                              lambda: idx.match_tokens(search_terms, 'and') & broad)
            analysis = analyze(matched, universe)
            def approved_release():
                if signed_release:
                    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
                    from .custody import EvidenceVault, issue_grant, sign_request, verify_receipt
                    supervisor, investigator = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
                    vault = EvidenceVault(records, sealed, keys.encryption_key,
                                          supervisor.public_key(), case_id='synthetic_case_001')
                    grant = issue_grant(supervisor, case_id='synthetic_case_001',
                        investigator=investigator.public_key(), dataset_sha256=dataset_digest(records),
                        record_ids=matched, expires_at=time.time() + 3600)
                    released = {vault.release(grant, i, sign_request(investigator, grant, i)).record_id
                                for i in sorted(matched)}
                    receipt = vault.receipt()
                    verify_receipt(receipt, expected_public_key=receipt['public_key'])
                    custody_receipts.append(receipt)
                    return released
                authority = ApprovalAuthority()
                authority.approve('synthetic_case_001', matched)
                retrieved = [authority.decrypt_authorized('synthetic_case_001', sealed[i], keys.encryption_key)
                             for i in sorted(matched)]
                return {r.record_id for r in retrieved}
            custody_receipts = []
            visible = measure('authorize_decrypt', approved_release)
            if visible != matched:
                raise RuntimeError('released record IDs disagree with the query result')
            encrypted_bytes = sum(item.storage_bytes for item in sealed.values())
            index_bytes = idx.size_bytes()
            encrypted_count = len(sealed)
        _, peak = tracemalloc.get_traced_memory()
        if owns_tracing:
            tracemalloc.stop()  # Metadata calculations are excluded.
        result = _evaluate(records, matched, visible, mode=mode,
                         candidate_count=len(broad),
                         n_encrypted=encrypted_count, encrypted_bytes=encrypted_bytes,
                         protected_index_bytes=index_bytes, timings=checkpoints,
                         python_peak_bytes=peak,
                         sampled_peak_rss_bytes=sampled_peak_rss_bytes,
                         rss_start_bytes=rss_start_bytes)
        memory = process.memory_info()
        if hasattr(memory, 'peak_wset'):
            result['process_peak_rss_mb'] = memory.peak_wset / 1024**2
            result['process_peak_rss_method'] = 'Windows peak working set'
        elif sys.platform != 'win32':
            import resource
            value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            result['process_peak_rss_mb'] = value / (1024**2 if sys.platform == 'darwin' else 1024)
            result['process_peak_rss_method'] = 'OS process high-water RSS'
        else:
            result['process_peak_rss_mb'] = sampled_peak_rss_bytes / 1024**2
            result['process_peak_rss_method'] = 'stage samples (OS high-water unavailable)'
        result['release_policy'] = ('plaintext_workspace' if mode == 'plaintext' else
                                   'signed_case_bound_grants' if signed_release else 'local_approval_simulator')
        result['analysis'] = analysis
        result['custody_receipts'] = custody_receipts if mode != 'plaintext' else []
        return result
    finally:
        if owns_tracing and tracemalloc.is_tracing():
            tracemalloc.stop()
