"""Optional REAL additive homomorphic computation with python-paillier (phe).

Paillier supports encrypted sums, NOT encrypted comparisons, general keyword
search, arbitrary encrypted analytics, or K-means without further protocols.
Install project dependencies: pip install -r requirements.txt
"""
from __future__ import annotations
import argparse
import json


def demonstrate(values: list[int], key_bits: int = 3072) -> dict:
    from .analytics import encrypted_sum
    result = encrypted_sum(values,key_bits)
    return {'n_values': len(values), 'key_bits': key_bits,
            'expected_sum': sum(values), 'decrypted_sum': result['sum_cents'],
            'keygen_ms': result['keygen_ms'], 'encrypt_ms': result['encrypt_ms'],
            'ciphertext_sum_ms': result['compute_ms'], 'decrypt_ms': result['decrypt_ms'],
            'claim': 'only additive homomorphic aggregation demonstrated'}


def main():
    parser = argparse.ArgumentParser(description='Optional Paillier encrypted-sum experiment')
    parser.add_argument('--values', nargs='+', type=int, default=[100, 200, 300, 400])
    parser.add_argument('--key-bits', type=int, default=3072)
    args = parser.parse_args()
    print(json.dumps(demonstrate(args.values, args.key_bits), indent=2))


if __name__ == '__main__':
    main()
