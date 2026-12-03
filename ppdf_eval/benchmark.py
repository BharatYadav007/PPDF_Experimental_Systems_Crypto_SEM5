"""Matched experiments with isolated trials, exact ID checks and provenance."""
from __future__ import annotations
import argparse
from dataclasses import asdict
import csv
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import statistics
import subprocess
import sys
import time

from .dataset import (generate_records, import_jsonl, export_jsonl, DEFAULT_AND,
                      DEFAULT_OR, SyntheticProfile, dataset_digest)
from .provenance import environment, sha256_file
from .systems import run_system, SYSTEMS


def _positive_int(arg):
    value = int(arg)
    if value < 1:
        raise argparse.ArgumentTypeError('value must be > 0')
    return value


def _keywords(arg):
    vals = tuple(dict.fromkeys(x.strip().lower() for x in arg.split(',') if x.strip()))
    if not vals:
        raise argparse.ArgumentTypeError('at least one keyword required')
    return vals


def _save_csv(path, rows):
    if not rows:
        return
    fields = list(dict.fromkeys(k for row in rows for k in row))
    with open(path, 'x', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def execute_job(job):
    def check_source():
        root = Path(__file__).resolve().parents[1]
        if any(sha256_file(root / path) != digest for path,digest in job['source_sha256'].items()):
            raise RuntimeError('experiment source changed after run setup; use a fresh output directory')
    check_source()
    start = time.perf_counter()
    if job['input_jsonl']:
        if sha256_file(job['input_jsonl']) != job['input_sha256']:
            raise ValueError('imported dataset changed after experiment setup')
        records = import_jsonl(job['input_jsonl'])
        if sha256_file(job['input_jsonl']) != job['input_sha256']:
            raise ValueError('imported dataset changed while reading')
    else:
        profile = SyntheticProfile(**job['profile']) if job['profile'] is not None else None
        records = generate_records(job['size'], job['seed'], profile=profile)
    dataset_ms = 1000 * (time.perf_counter() - start)
    result = run_system(job['mode'], records, job['first_keywords'], job['second_keywords'],
                        homomorphic_sum=job['homomorphic_sum'], he_key_bits=job['he_key_bits'],
                        signed_release=job['signed_release'], he_clusters=job['he_clusters'],
                        he_max_iterations=job['he_max_iterations'], analysis_seed=job['seed'])
    result['dataset_prepare_ms'] = dataset_ms
    check_source()
    return result


def _trial(job, isolated):
    if not isolated:
        return execute_job(job)
    # A new interpreter for EVERY measured trial and warm-up. No reused pool.
    process = subprocess.run([sys.executable, '-m', 'ppdf_eval.worker'],
        input=json.dumps(job), capture_output=True, text=True,
        cwd=Path(__file__).resolve().parents[1], timeout=600)
    if process.returncode:
        raise RuntimeError(f"{job['mode']} worker failed: {process.stderr.strip()}")
    return json.loads(process.stdout)


def bootstrap_median_ci(values, *, seed, resamples=2000):
    """Percentile interval for repeated timings, conditional on ONE corpus."""
    if len(values) < 2:
        return '', ''
    rng = random.Random(seed)
    samples = sorted(statistics.median(rng.choices(values,k=len(values))) for _ in range(resamples))
    def quantile(p):
        location = (len(samples)-1)*p
        lower = int(location)
        fraction = location-lower
        return samples[lower] * (1-fraction) + samples[min(lower+1,len(samples)-1)] * fraction
    return quantile(.025),quantile(.975)


def summarize(raws):
    groups = {}
    for row in raws:
        # Seeds are separate experimental corpora; do not pool their repetitions.
        groups.setdefault((row['dataset_size'], row['system'], row['seed'],
                           row['dataset_sha256']), []).append(row)
    result = []
    for (size, system, seed, digest), group in groups.items():
        times = [r['total_ms'] for r in group]
        item = {'dataset_size': size, 'system': system, 'seed': seed,
                'dataset_sha256': digest, 'runs': len(group),
                'median_total_ms': statistics.median(times),
                'min_total_ms': min(times), 'max_total_ms': max(times),
                'median_tracked_python_mb': statistics.median(r['peak_python_allocations_mb'] for r in group),
                'median_sampled_peak_rss_mb': statistics.median(r['sampled_peak_rss_mb'] for r in group),
                'median_sampled_rss_increase_mb': statistics.median(r['sampled_rss_increase_mb'] for r in group),
                'median_process_peak_rss_mb': statistics.median(r['process_peak_rss_mb'] for r in group)}
        for field in ('precision', 'recall', 'ciphertext_bytes', 'protected_index_bytes',
                      'first_stage_candidate_count', 'first_stage_match_fraction',
                      'processing_records_per_second',
                      'encrypted_record_count', 'unrelated_sensitive_visible_to_investigator',
                      'unrelated_sensitive_disclosed_as_query_hits',
                      'encrypted_storage_to_original_ratio', 'ciphertext_to_original_ratio'):
            item[field] = statistics.median(r[field] for r in group)
        if len(times) >= 4:
            q = statistics.quantiles(times, n=4, method='inclusive')
            item['iqr_total_ms'] = q[2] - q[0]
        else:
            item['iqr_total_ms'] = ''
        item['median_total_ci95_low_ms'], item['median_total_ci95_high_ms'] = bootstrap_median_ci(
            times,seed=f'{size}:{system}:{seed}')
        result.append(item)
    return result


def summarize_seeds(summary):
    groups = {}
    for row in summary:
        groups.setdefault((row['dataset_size'],row['system']),[]).append(row)
    result = []
    for (size,system),group in groups.items():
        medians = [row['median_total_ms'] for row in group]
        low,high = bootstrap_median_ci(medians,seed=f'across:{size}:{system}')
        result.append({'dataset_size':size,'system':system,'independent_corpora':len(group),
            'median_of_corpus_medians_ms':statistics.median(medians),
            'corpus_median_ci95_low_ms':low,'corpus_median_ci95_high_ms':high})
    return result


def run_benchmarks(sizes, repeats, warmups, seed, outdir,
                   first_keywords=DEFAULT_OR, second_keywords=DEFAULT_AND, *,
                   seeds=None, input_jsonl=None, profile=None, isolated=True,
                   homomorphic_sum=False, he_key_bits=3072, signed_release=False,
                   he_clusters=0, he_max_iterations=20):
    sizes = list(sizes)
    seeds = list(seeds) if seeds is not None else [seed]
    if not sizes or any(type(x) is not int or x < 1 for x in sizes) or len(set(sizes)) != len(sizes):
        raise ValueError('provide distinct positive sizes')
    if not seeds or any(type(x) is not int for x in seeds) or len(set(seeds)) != len(seeds):
        raise ValueError('provide distinct integer seeds')
    if type(repeats) is not int or repeats < 1 or type(warmups) is not int or warmups < 0:
        raise ValueError('repeats must be positive and warmups nonnegative')
    if not first_keywords or not second_keywords:
        raise ValueError('two nonempty keyword sets required')
    if type(he_clusters) is not int or he_clusters < 0 or type(he_max_iterations) is not int or he_max_iterations < 1:
        raise ValueError('HE clusters must be nonnegative and iterations positive')
    if homomorphic_sum or he_clusters:
        if he_key_bits < 2048:
            raise ValueError('Paillier keys must have at least 2048 bits')
        try:
            import phe
        except ImportError as exc:
            raise ValueError('install project dependencies with: pip install -r requirements.txt') from exc
    input_jsonl = str(Path(input_jsonl).resolve()) if input_jsonl else None
    if input_jsonl:
        if len(seeds) != 1 or profile is not None:
            raise ValueError('imported datasets use one ordering seed and no synthetic profile')
        sizes = [len(import_jsonl(input_jsonl))]
    outdir = Path(outdir)
    if outdir.exists() and (not outdir.is_dir() or any(outdir.iterdir())):
        raise FileExistsError('choose a new or empty output directory to preserve existing results')
    outdir.mkdir(parents=True, exist_ok=True)
    raws, retrievals, analyses, receipts = [], [], [], []
    manifest = {
        'schema_version': 2,
        'created_utc': datetime.now(timezone.utc).isoformat(), **environment(),
        'status': 'running', 'sizes': sizes, 'repeats': repeats, 'warmups': warmups,
        'systems': list(SYSTEMS), 'seed': seed, 'seeds': seeds,
        'dataset': 'imported JSONL' if input_jsonl else 'entirely synthetic, seeded generator',
        'input_jsonl': input_jsonl,
        'input_sha256': sha256_file(input_jsonl) if input_jsonl else None,
        'synthetic_profile': asdict(profile) if profile is not None else None,
        'first_or_keywords': list(first_keywords), 'second_and_keywords': list(second_keywords),
        'isolated_trials': isolated, 'mode_order': 'deterministic shuffle within each repetition',
        'confidence_intervals': '2000-resample percentile bootstrap; timing CI conditional on corpus; across_seeds.csv uses one median per independent corpus',
        'homomorphic_sum': homomorphic_sum or bool(he_clusters),
        'he_key_bits': he_key_bits if homomorphic_sum or he_clusters else None,
        'he_clusters': he_clusters, 'he_max_iterations': he_max_iterations,
        'signed_release': signed_release, 'measured_trials': 0,
        'requested_metrics': ['total_ms', 'process_peak_rss_mb', 'sampled_peak_rss_mb',
            'ciphertext_to_original_ratio', 'precision', 'recall',
            'unrelated_sensitive_visible_to_investigator'],
        'security_notes': ['local research roles; external service isolation is not provided',
            'HMAC index reveals search/access patterns', 'process high-water RSS includes worker imports and input',
            'Paillier sum is optional; core AES/HMAC timings are a distinct configuration'],
    }
    manifest_path = outdir / 'manifest.json'
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    try:
        for dataset_seed in seeds:
            for size in sizes:
                job = dict(size=size, seed=dataset_seed, input_jsonl=input_jsonl,
                    input_sha256=manifest['input_sha256'],
                    source_sha256=manifest['source_sha256'],
                    profile=asdict(profile) if profile is not None else None,
                    first_keywords=list(first_keywords), second_keywords=list(second_keywords),
                    homomorphic_sum=homomorphic_sum, he_key_bits=he_key_bits,
                    signed_release=signed_release, he_clusters=he_clusters,
                    he_max_iterations=he_max_iterations)
                for mode in SYSTEMS:
                    for _ in range(warmups):
                        _trial(dict(job, mode=mode), isolated)
                expected_ids = expected_digest = expected_sum = expected_clusters = None
                for repetition in range(1, repeats + 1):
                    order = random.Random(f'{dataset_seed}:{size}:{repetition}').sample(list(SYSTEMS), len(SYSTEMS))
                    for order_index, mode in enumerate(order, 1):
                        row = _trial(dict(job, mode=mode), isolated)
                        ids = row.pop('matched_record_ids')
                        analysis, audits = row.pop('analysis'), row.pop('custody_receipts')
                        if expected_ids is None:
                            expected_ids, expected_digest = ids, row['dataset_sha256']
                        if ids != expected_ids or row['dataset_sha256'] != expected_digest:
                            raise RuntimeError('exact retrieval IDs or dataset digest differ across trials')
                        if analysis is not None:
                            if expected_sum is None:
                                expected_sum = analysis['sum_cents']
                            if analysis['sum_cents'] != expected_sum:
                                raise RuntimeError('analysis differs across systems')
                            if he_clusters:
                                clustering = analysis['clustering']
                                identity_check = (clustering['labels'], clustering.get('centers'))
                                if expected_clusters is None:
                                    expected_clusters = identity_check
                                if identity_check != expected_clusters:
                                    raise RuntimeError('clustering differs across systems')
                        identity = {'system': mode, 'dataset_size': size, 'seed': dataset_seed,
                                    'repetition': repetition, 'order_in_repetition': order_index}
                        row.update(identity)
                        row['first_or_keywords'] = ','.join(first_keywords)
                        row['second_and_keywords'] = ','.join(second_keywords)
                        row['isolated_trial'] = isolated
                        raws.append(row)
                        retrievals.append(dict(identity, dataset_sha256=expected_digest,
                            matched_ids_sha256=row['matched_ids_sha256'], matched_record_ids=ids))
                        if analysis is not None:
                            analyses.append(dict(identity, result=analysis))
                        for audit in audits:
                            receipts.append(dict(identity, receipt=audit))
                        print(f'{mode:17s} n={size:>6,d} seed={dataset_seed} repetition={repetition:>2} '
                              f'total={row["total_ms"]:>9.2f} ms', flush=True)
        manifest['status'] = 'completed'
        manifest['benchmark_status'] = (
            'full_planned_configuration_completed'
            if sorted(sizes) == [1000, 5000, 10000] and repeats == 20 and warmups >= 1
            and seeds == [2026] and not input_jsonl and profile is None
            and tuple(first_keywords) == DEFAULT_OR and tuple(second_keywords) == DEFAULT_AND
            and not homomorphic_sum and not signed_release and not he_clusters and isolated
            else 'pilot_or_custom_configuration')
    except BaseException:
        manifest['status'] = 'incomplete'
        raise
    finally:
        _save_csv(outdir / 'raw_runs.csv', raws)
        summary = summarize(raws)
        _save_csv(outdir / 'summary.csv', summary)
        _save_csv(outdir / 'across_seeds.csv', summarize_seeds(summary))
        for name, values in [('retrievals.jsonl', retrievals), ('analyses.jsonl', analyses),
                             ('custody_receipts.jsonl', receipts)]:
            if values:
                with (outdir / name).open('x', encoding='utf-8') as f:
                    for value in values:
                        f.write(json.dumps(value, sort_keys=True) + '\n')
        manifest['measured_trials'] = len(raws)
        manifest['exact_retrieval_ids_verified'] = manifest['status'] == 'completed'
        manifest['files_sha256'] = {p.name: sha256_file(p) for p in outdir.iterdir()
                                    if p.is_file() and p != manifest_path}
        manifest_path.write_text(json.dumps(manifest, indent=2), encoding='utf-8')
    print(f'Saved {len(raws)} measured trials to {outdir}')
    return raws, summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sizes', type=_positive_int, nargs='+', default=None)
    parser.add_argument('--repeats', type=_positive_int, default=20)
    parser.add_argument('--warmups', type=int, default=1)
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--seeds', type=int, nargs='+')
    parser.add_argument('--or-keywords', type=_keywords, default=None)
    parser.add_argument('--and-keywords', type=_keywords, default=None)
    parser.add_argument('--out', default=None)
    parser.add_argument('--input-jsonl', help='benchmark an entire labeled JSONL dataset')
    parser.add_argument('--profile-json', help='JSON SyntheticProfile parameters')
    parser.add_argument('--generate-jsonl', help='export first generated dataset without overwriting')
    parser.add_argument('--in-process', action='store_true', help='reuse this process; RSS includes earlier trials')
    parser.add_argument('--homomorphic-sum', action='store_true')
    parser.add_argument('--he-key-bits', type=_positive_int, default=3072)
    parser.add_argument('--signed-release', action='store_true')
    parser.add_argument('--he-clusters', type=int, default=0,
                        help='cluster selected amount/token-count features; 0 disables clustering')
    parser.add_argument('--he-max-iterations', type=_positive_int, default=20)
    args = parser.parse_args()
    try:
        if args.input_jsonl and (args.sizes or args.generate_jsonl or args.profile_json):
            raise ValueError('--input-jsonl cannot be combined with synthetic size/profile/export options')
        profile = SyntheticProfile(**json.loads(Path(args.profile_json).read_text(encoding='utf-8'))) if args.profile_json else None
        sizes = args.sizes or [1000, 5000, 10000]
        first = args.or_keywords or (profile.keywords if profile else DEFAULT_OR)
        second = args.and_keywords or (profile.keywords if profile else DEFAULT_AND)
        if args.generate_jsonl:
            export_jsonl(generate_records(sizes[0], (args.seeds or [args.seed])[0], profile=profile), args.generate_jsonl)
        out = args.out or f'outputs/run_{datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")}'
        run_benchmarks(sizes, args.repeats, args.warmups, args.seed, out, first, second,
            seeds=args.seeds, input_jsonl=args.input_jsonl, profile=profile,
            isolated=not args.in_process, homomorphic_sum=args.homomorphic_sum,
            he_key_bits=args.he_key_bits, signed_release=args.signed_release,
            he_clusters=args.he_clusters, he_max_iterations=args.he_max_iterations)
    except (ValueError, TypeError, OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
