"""Exact Paillier sums and trusted-assisted encrypted K-means for research.

Public processor: encrypted feature vectors, encrypted squared norms, and
plaintext centroids/memberships. Trusted authority: private key, distance
comparison, and aggregate decryption. This is not fully homomorphic K-means.
"""
from __future__ import annotations
import argparse
from fractions import Fraction
import json
import math
import random
import time


def keypair(key_bits=3072):
    if type(key_bits) is not int or key_bits < 2048:
        raise ValueError('Paillier keys must have at least 2048 bits')
    try:
        from phe import paillier
    except ImportError as exc:
        raise RuntimeError('Install project dependencies with: pip install -r requirements.txt') from exc
    return paillier.generate_paillier_keypair(n_length=key_bits)


def _transfer(encrypted):
    # Obfuscate derived ciphertexts before crossing the modeled role boundary.
    from phe.paillier import EncryptedNumber
    return EncryptedNumber(encrypted.public_key, encrypted.ciphertext(), encrypted.exponent)


def encrypted_sum(values, key_bits=3072):
    values = list(values)
    if any(type(v) is not int for v in values):
        raise ValueError('encrypted sum requires integer features')
    start = time.perf_counter()
    public, private = keypair(key_bits)
    prepared = time.perf_counter()
    encrypted = [public.encrypt(v) for v in values]
    sealed = time.perf_counter()
    aggregate = sum(encrypted) if encrypted else public.encrypt(0)
    aggregate = _transfer(aggregate)
    computed = time.perf_counter()
    result = private.decrypt(aggregate)
    end = time.perf_counter()
    if result != sum(values):
        raise RuntimeError('encrypted aggregate disagrees with plaintext control')
    return {'operation': 'paillier_sum', 'count': len(values), 'sum_cents': result,
            'verified': True, 'key_bits': key_bits,
            'keygen_ms': 1000 * (prepared-start),
            'encrypt_ms': 1000 * (sealed-prepared),
            'compute_ms': 1000 * (computed-sealed),
            'decrypt_ms': 1000 * (end-computed)}


def _validate_points(points, clusters, max_iterations):
    if not points or not points[0]:
        raise ValueError('at least one nonempty feature vector is required')
    dimension = len(points[0])
    if any(len(p) != dimension or any(type(v) is not int or abs(v) > 2**31 for v in p)
           for p in points):
        raise ValueError('feature vectors must have equal dimensions and bounded integer values')
    if type(clusters) is not int or not 1 <= clusters <= len(points):
        raise ValueError('cluster count must be between 1 and the record count')
    if type(max_iterations) is not int or max_iterations < 1:
        raise ValueError('max_iterations must be positive')


def _centers(points, labels, previous, clusters):
    result = []
    for cluster in range(clusters):
        members = [p for p, label in zip(points, labels) if label == cluster]
        result.append(tuple(Fraction(sum(p[j] for p in members), len(members))
                            for j in range(len(points[0]))) if members else previous[cluster])
    return result


def plaintext_kmeans(points, clusters=2, *, seed=2026, max_iterations=20):
    points = [tuple(p) for p in points]
    _validate_points(points, clusters, max_iterations)
    centers = [tuple(map(Fraction, p)) for p in random.Random(seed).sample(points, clusters)]
    previous = None
    for iteration in range(1, max_iterations + 1):
        labels = [min(range(clusters), key=lambda k: sum((Fraction(x)-c)**2
                    for x,c in zip(point, centers[k]))) for point in points]
        updated = _centers(points, labels, centers, clusters)
        converged = labels == previous or updated == centers
        centers = updated
        if converged:
            break
        previous = labels
    labels = [min(range(clusters), key=lambda k: sum((Fraction(x)-c)**2
                for x,c in zip(point, centers[k]))) for point in points]
    return {'labels': labels, 'centers': centers, 'iterations': iteration, 'converged': converged}


class ComparisonAuthority:
    """Trusted comparator; the evaluator never receives this private key."""
    def __init__(self, private_key):
        self._private = private_key

    def nearest(self, encrypted_distances, scales):
        distances = [Fraction(self._private.decrypt(_transfer(value)), scale)
                     for value, scale in zip(encrypted_distances, scales)]
        return min(range(len(distances)), key=distances.__getitem__)

    def centroid(self, encrypted_sums, count):
        return tuple(Fraction(self._private.decrypt(_transfer(value)), count)
                     for value in encrypted_sums)


def encrypted_kmeans(points, clusters=2, *, seed=2026, max_iterations=20, key_bits=3072):
    points = [tuple(p) for p in points]
    _validate_points(points, clusters, max_iterations)
    start = time.perf_counter()
    public, private = keypair(key_bits)
    authority = ComparisonAuthority(private)
    prepared = time.perf_counter()
    encrypted = [tuple(public.encrypt(x) for x in p) for p in points]
    norms = [public.encrypt(sum(x*x for x in p)) for p in points]
    # Initial centers are intentionally disclosed by trusted ingestion.
    centers = [tuple(map(Fraction, p)) for p in random.Random(seed).sample(points, clusters)]
    sealed = time.perf_counter()

    def assign(current):
        result = []
        for vector, norm in zip(encrypted, norms):
            distances, scales = [], []
            for center in current:
                scale = math.lcm(*(c.denominator for c in center)) ** 2
                value = norm * scale
                for x,c in zip(vector, center):
                    value += x * (-2 * c.numerator * (scale // c.denominator))
                    value += c.numerator**2 * (scale // c.denominator**2)
                distances.append(value)
                scales.append(scale)
            result.append(authority.nearest(distances, scales))
        return result

    previous = None
    for iteration in range(1, max_iterations + 1):
        labels = assign(centers)
        updated = []
        for cluster in range(clusters):
            members = [p for p,label in zip(encrypted, labels) if label == cluster]
            if members:
                sums = [sum(p[j] for p in members) for j in range(len(points[0]))]
                updated.append(authority.centroid(sums, len(members)))
            else:
                updated.append(centers[cluster])
        converged = labels == previous or updated == centers
        centers = updated
        if converged:
            break
        previous = labels
    labels = assign(centers)
    end = time.perf_counter()
    control = plaintext_kmeans(points, clusters, seed=seed, max_iterations=max_iterations)
    verified = labels == control['labels'] and centers == control['centers']
    if not verified:
        raise RuntimeError('encrypted clustering disagrees with exact plaintext control')
    return {'operation': 'trusted_assisted_paillier_kmeans', 'record_count': len(points),
            'dimension': len(points[0]), 'clusters': clusters, 'labels': labels,
            'centers': [[str(c) for c in p] for p in centers],
            'iterations': iteration, 'converged': converged, 'verified': verified,
            'key_bits': key_bits, 'keygen_ms': 1000*(prepared-start),
            'encrypt_ms': 1000*(sealed-prepared),
            'compute_and_authority_ms': 1000*(end-sealed),
            'trust_model': 'authority decrypts distances and sums; evaluator sees centers and memberships'}


def main():
    from .dataset import generate_records, import_jsonl, tokenize
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input-jsonl')
    parser.add_argument('--size', type=int, default=20)
    parser.add_argument('--seed', type=int, default=2026)
    parser.add_argument('--clusters', type=int, default=2)
    parser.add_argument('--max-iterations', type=int, default=20)
    parser.add_argument('--key-bits', type=int, default=3072)
    parser.add_argument('--features', default='invoice,transfer,refund')
    args = parser.parse_args()
    try:
        records = import_jsonl(args.input_jsonl) if args.input_jsonl else generate_records(args.size,args.seed)
        terms = tuple(t.strip().lower() for t in args.features.split(',') if t.strip())
        if not terms:
            raise ValueError('provide at least one feature keyword')
        points = [tuple(int(t in tokenize(r.text)) for t in terms) for r in records]
        result = encrypted_kmeans(points,args.clusters,seed=args.seed,
            max_iterations=args.max_iterations,key_bits=args.key_bits)
        result['features'] = terms
        print(json.dumps(result,indent=2))
    except (ValueError, RuntimeError, OSError) as exc:
        parser.error(str(exc))


if __name__ == '__main__':
    main()
