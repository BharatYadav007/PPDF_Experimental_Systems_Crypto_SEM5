"""Signed, case-bound release grants and verifiable local custody receipts.

Role credentials are distinct, but this research implementation runs locally.
Deploying isolated key services and authenticating transport are separate tasks.
"""
from __future__ import annotations
from datetime import datetime, timezone
import hashlib
import time
import uuid
import copy
import math

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .provenance import canonical, acquisition_manifest
from .security import unseal


def public_hex(key):
    return key.public_bytes(Encoding.Raw, PublicFormat.Raw).hex()


def issue_grant(supervisor, *, case_id, investigator, dataset_sha256,
                record_ids, expires_at):
    if (not isinstance(case_id, str) or not case_id.strip()
            or type(expires_at) not in (int, float)
            or not math.isfinite(expires_at) or expires_at <= time.time()):
        raise ValueError('a case and future expiry are required')
    body = {'case_id': case_id, 'investigator': public_hex(investigator),
            'dataset_sha256': dataset_sha256, 'record_ids': sorted(set(record_ids)),
            'expires_at': expires_at, 'grant_id': uuid.uuid4().hex}
    return {'body': body, 'signature': supervisor.sign(canonical(body)).hex()}


def sign_request(investigator, grant, record_id):
    return investigator.sign(canonical({
        'grant_sha256': hashlib.sha256(canonical(grant)).hexdigest(),
        'record_id': record_id})).hex()


class EvidenceVault:
    def __init__(self, records, sealed, encryption_key, supervisor_public, *, case_id):
        self._sealed = sealed
        self._key = encryption_key
        self._supervisor = supervisor_public
        self._case_id = case_id
        self._signer = Ed25519PrivateKey.generate()
        self.manifest = acquisition_manifest(records)
        self._record_hashes = {r['record_id']: r['sha256'] for r in self.manifest['records']}
        self._events = []
        self._grants = set()
        self._append('acquire', self.manifest)

    def _append(self, action, detail):
        body = {'sequence': len(self._events), 'action': action, 'detail': detail,
                'created_utc': datetime.now(timezone.utc).isoformat(),
                'previous_sha256': (hashlib.sha256(canonical(self._events[-1])).hexdigest()
                                    if self._events else '0' * 64)}
        self._events.append({'body': body,
                             'signature': self._signer.sign(canonical(body)).hex()})

    def release(self, grant, record_id, request_signature, *, now=None):
        try:
            body = grant['body']
            self._supervisor.verify(bytes.fromhex(grant['signature']), canonical(body))
            if body['case_id'] != self._case_id:
                raise PermissionError('grant belongs to another case')
            if body['dataset_sha256'] != self.manifest['dataset_sha256']:
                raise PermissionError('grant belongs to another dataset')
            if (time.time() if now is None else now) >= body['expires_at']:
                raise PermissionError('grant has expired')
            if record_id not in body['record_ids']:
                raise PermissionError('record is outside the approved scope')
            public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(body['investigator']))
            public.verify(bytes.fromhex(request_signature), canonical({
                'grant_sha256': hashlib.sha256(canonical(grant)).hexdigest(),
                'record_id': record_id}))
            record = unseal(self._sealed[record_id], self._key)
            if hashlib.sha256(record.canonical_bytes()).hexdigest() != self._record_hashes[record_id]:
                raise PermissionError('evidence fingerprint differs from acquisition')
        except (InvalidSignature, ValueError, TypeError, KeyError, PermissionError) as exc:
            self._append('deny', {'record_id': record_id})
            raise PermissionError('release authorization failed') from exc
        if body['grant_id'] not in self._grants:
            self._append('authorize', {'grant': copy.deepcopy(grant),
                                      'supervisor_public_key': public_hex(self._supervisor)})
            self._grants.add(body['grant_id'])
        self._append('release', {'case_id': body['case_id'], 'record_id': record_id,
                                'investigator': body['investigator'],
                                'grant_id': body['grant_id'], 'request_signature': request_signature})
        return record

    def receipt(self):
        checkpoint = {'event_count': len(self._events),
                      'last_sha256': hashlib.sha256(canonical(self._events[-1])).hexdigest()}
        return {'public_key': public_hex(self._signer.public_key()),
                'events': copy.deepcopy(self._events), 'checkpoint': checkpoint,
                'checkpoint_signature': self._signer.sign(canonical(checkpoint)).hex()}


def verify_receipt(receipt, *, expected_public_key):
    """Pin the signer externally; a self-supplied key is not an identity proof."""
    try:
        if receipt['public_key'] != expected_public_key:
            raise ValueError('unexpected custodian')
        public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(expected_public_key))
        previous = '0' * 64
        grants = {}
        for index, event in enumerate(receipt['events']):
            body = event['body']
            if body['sequence'] != index or body['previous_sha256'] != previous:
                raise ValueError('broken audit sequence')
            public.verify(bytes.fromhex(event['signature']), canonical(body))
            if body['action'] == 'authorize':
                detail = body['detail']
                grant = detail['grant']
                supervisor = Ed25519PublicKey.from_public_bytes(bytes.fromhex(detail['supervisor_public_key']))
                supervisor.verify(bytes.fromhex(grant['signature']), canonical(grant['body']))
                grants[grant['body']['grant_id']] = grant
            elif body['action'] == 'release':
                detail = body['detail']
                grant = grants[detail['grant_id']]
                approved = grant['body']
                if (detail['record_id'] not in approved['record_ids']
                        or detail['case_id'] != approved['case_id']
                        or detail['investigator'] != approved['investigator']
                        or datetime.fromisoformat(body['created_utc']).timestamp() >= approved['expires_at']):
                    raise ValueError('release differs from approval')
                investigator = Ed25519PublicKey.from_public_bytes(bytes.fromhex(approved['investigator']))
                investigator.verify(bytes.fromhex(detail['request_signature']), canonical({
                    'grant_sha256': hashlib.sha256(canonical(grant)).hexdigest(),
                    'record_id': detail['record_id']}))
            previous = hashlib.sha256(canonical(event)).hexdigest()
        expected = {'event_count': len(receipt['events']), 'last_sha256': previous}
        if not receipt['events'] or receipt['checkpoint'] != expected:
            raise ValueError('audit checkpoint mismatch')
        public.verify(bytes.fromhex(receipt['checkpoint_signature']), canonical(expected))
    except (InvalidSignature, ValueError, TypeError, KeyError) as exc:
        raise ValueError('invalid custody receipt') from exc
    return True
