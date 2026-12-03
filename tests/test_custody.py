import copy
from dataclasses import replace
import time

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ppdf_eval.custody import EvidenceVault, issue_grant, sign_request, verify_receipt
from ppdf_eval.dataset import generate_records, dataset_digest
from ppdf_eval.security import Keys, seal


def test_signed_release_checks_identity_scope_case_expiry_and_fingerprints():
    records = generate_records(3)
    keys = Keys.new()
    sealed = {r.record_id:seal(r,keys.encryption_key) for r in records}
    supervisor, investigator, other = [Ed25519PrivateKey.generate() for _ in range(3)]
    vault = EvidenceVault(records,sealed,keys.encryption_key,supervisor.public_key(),case_id='case')
    grant = issue_grant(supervisor,case_id='case',investigator=investigator.public_key(),
        dataset_sha256=dataset_digest(records),record_ids=[records[0].record_id],expires_at=time.time()+100)
    identifier = records[0].record_id
    request = sign_request(investigator,grant,identifier)
    assert vault.release(grant,identifier,request) == records[0]
    with pytest.raises(PermissionError):
        vault.release(grant,identifier,sign_request(other,grant,identifier))
    with pytest.raises(PermissionError):
        vault.release(grant,records[1].record_id,sign_request(investigator,grant,records[1].record_id))
    with pytest.raises(PermissionError):
        vault.release(grant,identifier,request,now=grant['body']['expires_at'])
    for field,value in [('case_id','other'),('dataset_sha256','0'*64)]:
        altered = copy.deepcopy(grant)
        altered['body'][field] = value
        with pytest.raises(PermissionError):
            vault.release(altered,identifier,sign_request(investigator,altered,identifier))
        # Even a correctly signed grant cannot cross case/dataset boundaries.
        from ppdf_eval.provenance import canonical
        altered['signature'] = supervisor.sign(canonical(altered['body'])).hex()
        with pytest.raises(PermissionError):
            vault.release(altered,identifier,sign_request(investigator,altered,identifier))
    sealed[identifier] = seal(replace(records[0],amount_cents=999999),keys.encryption_key)
    with pytest.raises(PermissionError):
        vault.release(grant,identifier,request)
    receipt = vault.receipt()
    public = receipt['public_key']
    assert verify_receipt(receipt,expected_public_key=public)
    for mutation in ('edit','truncate','reorder','signer'):
        altered = copy.deepcopy(receipt)
        if mutation == 'edit':
            altered['events'][0]['body']['detail']['record_count'] = 99
        elif mutation == 'truncate':
            altered['events'].pop()
        elif mutation == 'reorder':
            altered['events'].reverse()
        else:
            altered['public_key'] = '00'*32
        with pytest.raises(ValueError):
            verify_receipt(altered,expected_public_key=public)


def test_grants_for_multiple_investigators_are_independent():
    records = generate_records(1)
    keys = Keys.new()
    supervisor = Ed25519PrivateKey.generate()
    vault = EvidenceVault(records,{records[0].record_id:seal(records[0],keys.encryption_key)},
        keys.encryption_key,supervisor.public_key(),case_id='case')
    for _ in range(2):
        investigator = Ed25519PrivateKey.generate()
        grant = issue_grant(supervisor,case_id='case',investigator=investigator.public_key(),
            dataset_sha256=dataset_digest(records),record_ids=[records[0].record_id],expires_at=time.time()+100)
        assert vault.release(grant,records[0].record_id,
            sign_request(investigator,grant,records[0].record_id)) == records[0]
