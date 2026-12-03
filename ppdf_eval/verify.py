"""Verify saved experiment artifacts without rerunning timed measurements."""
from __future__ import annotations
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path

from .custody import verify_receipt
from .provenance import sha256_file
from .systems import SYSTEMS


def verify_run(directory):
    directory = Path(directory)
    manifest = json.loads((directory / 'manifest.json').read_text(encoding='utf-8'))
    if manifest['status'] != 'completed':
        raise ValueError('experiment is not marked completed')
    required = {'raw_runs.csv', 'summary.csv', 'retrievals.jsonl'}
    if not required <= manifest['files_sha256'].keys():
        raise ValueError('manifest is missing required artifact hashes')
    for name, digest in manifest['files_sha256'].items():
        if Path(name).name != name or sha256_file(directory / name) != digest:
            raise ValueError(f'artifact hash mismatch: {name}')
    with (directory / 'raw_runs.csv').open(encoding='utf-8',newline='') as f:
        rows = list(csv.DictReader(f))
    def key(row):
        return int(row['dataset_size']), int(row['seed']), row['system'], int(row['repetition'])
    expected = {(size,seed,mode,repeat) for size in manifest['sizes']
                for seed in manifest['seeds'] for mode in SYSTEMS
                for repeat in range(1, manifest['repeats']+1)}
    keys = [key(row) for row in rows]
    if len(keys) != len(set(keys)) or set(keys) != expected or len(rows) != manifest['measured_trials']:
        raise ValueError('measured trial grid is incomplete or duplicated')
    lookup = {key(row):row for row in rows}
    controls = {}
    retrievals = [json.loads(line) for line in (directory / 'retrievals.jsonl').read_text(encoding='utf-8').splitlines()]
    retrieval_keys = [key(row) for row in retrievals]
    if len(retrieval_keys) != len(set(retrieval_keys)) or set(retrieval_keys) != expected:
        raise ValueError('retrieval audit grid differs from raw trials')
    for audit in retrievals:
        row = lookup[key(audit)]
        ids = audit['matched_record_ids']
        digest = hashlib.sha256(json.dumps(ids,separators=(',', ':')).encode()).hexdigest()
        if ids != sorted(set(ids)) or len(ids) != int(row['matched_record_count']):
            raise ValueError('retrieval count or ID ordering differs')
        if digest != row['matched_ids_sha256'] or digest != audit['matched_ids_sha256']:
            raise ValueError('retrieval ID fingerprint differs')
        if audit['dataset_sha256'] != row['dataset_sha256']:
            raise ValueError('dataset fingerprint differs')
        group = int(row['dataset_size']), int(row['seed'])
        control = (ids, row['dataset_sha256'])
        if group in controls and controls[group] != control:
            raise ValueError('exact record IDs differ across trials')
        controls[group] = control
    for row in rows:
        values = [float(v) for k,v in row.items() if k.endswith('_ms') or k.endswith('_mb')]
        if not all(math.isfinite(v) and v >= 0 for v in values):
            raise ValueError('non-finite or negative measurement')
        stages = ('keygen_ms','build_index_ms','first_or_filter_ms','encrypt_ms',
                  'second_and_query_ms','authorize_decrypt_ms','encrypted_analysis_ms')
        if not math.isclose(sum(float(row[k]) for k in stages),float(row['total_ms']),abs_tol=1e-6):
            raise ValueError('stage times differ from total')
        hits, tp = int(row['matched_record_count']), int(row['true_positive'])
        fp, fn = int(row['false_positive']), int(row['false_negative'])
        if min(hits,tp,fp,fn) < 0 or tp + fp != hits:
            raise ValueError('inconsistent retrieval counts')
        for name, expected_value in [('precision',tp/hits if hits else 0),
                                     ('recall',tp/(tp+fn) if tp+fn else 0)]:
            if not math.isclose(float(row[name]),expected_value,abs_tol=1e-12):
                raise ValueError(f'inconsistent {name}')
    custody = directory / 'custody_receipts.jsonl'
    receipts = []
    receipt_keys = []
    if custody.exists():
        receipts = [json.loads(line) for line in custody.read_text(encoding='utf-8').splitlines()]
        for value in receipts:
            receipt_keys.append(key(value))
            receipt = value['receipt']
            verify_receipt(receipt, expected_public_key=receipt['public_key'])
            raw = lookup[key(value)]
            acquisition = receipt['events'][0]['body']
            if (acquisition['action'] != 'acquire'
                    or acquisition['detail']['dataset_sha256'] != raw['dataset_sha256']):
                raise ValueError('custody acquisition differs from measured dataset')
            released = sorted(e['body']['detail']['record_id'] for e in receipt['events']
                              if e['body']['action'] == 'release')
            if hashlib.sha256(json.dumps(released,separators=(',', ':')).encode()).hexdigest() != raw['matched_ids_sha256']:
                raise ValueError('custody release IDs differ from measured retrieval')
    expected_receipts = {k for k in expected if k[2] != 'plaintext'} if manifest['signed_release'] else set()
    if len(receipt_keys) != len(set(receipt_keys)) or set(receipt_keys) != expected_receipts:
        raise ValueError('custody receipt grid differs from measured trials')
    return {'status': 'verified', 'measured_trials':len(rows), 'dataset_conditions':len(controls),
            'exact_retrieval_ids_verified':True, 'custody_receipts_verified':len(receipts),
            'identity_note':'Signer identity requires an externally pinned public key; file hashes require a trusted manifest.'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run-dir',required=True)
    args = parser.parse_args()
    try:
        print(json.dumps(verify_run(args.run_dir),indent=2))
    except (ValueError,KeyError,TypeError,OSError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
