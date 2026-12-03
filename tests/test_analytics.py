import pytest

from ppdf_eval import analytics


@pytest.fixture(scope='module')
def pair():
    pytest.importorskip('phe')
    return analytics.keypair(2048)


def test_key_size_validation():
    with pytest.raises(ValueError):
        analytics.keypair(512)


def test_real_encrypted_sum_including_empty_and_signed_values(pair,monkeypatch):
    monkeypatch.setattr(analytics,'keypair',lambda bits:pair)
    for values in ([100,-25,7],[],[0,0]):
        result = analytics.encrypted_sum(values,2048)
        assert result['sum_cents'] == sum(values) and result['verified']


@pytest.mark.parametrize('points,clusters,iterations',[
    ([(0,0),(0,1),(8,8),(9,8)],2,10),
    ([(-2,1),(0,0),(2,-1),(5,3),(7,4)],2,1),
    ([(1,1),(1,1),(1,1)],3,5),
])
def test_real_encrypted_kmeans_exact_control_and_empty_clusters(pair,monkeypatch,points,clusters,iterations):
    monkeypatch.setattr(analytics,'keypair',lambda bits:pair)
    result = analytics.encrypted_kmeans(points,clusters,seed=7,max_iterations=iterations,key_bits=2048)
    control = analytics.plaintext_kmeans(points,clusters,seed=7,max_iterations=iterations)
    assert result['verified'] and result['labels'] == control['labels']
    assert result['centers'] == [[str(c) for c in center] for center in control['centers']]


def test_invalid_clustering_inputs():
    for points,k in [([],1),([(1,)],2),([(1,),(1,2)],1),([(1.5,)],1)]:
        with pytest.raises(ValueError):
            analytics.plaintext_kmeans(points,k)


def test_encrypted_analysis_in_full_query_release_pipeline(pair,monkeypatch):
    from ppdf_eval.dataset import Record
    from ppdf_eval.systems import run_system, SYSTEMS
    monkeypatch.setattr(analytics,'keypair',lambda bits:pair)
    records = [Record('a','invoice transfer',100,True,False,'test'),
               Record('b','invoice transfer',900,False,True,'test')]
    results = [run_system(mode,records,homomorphic_sum=True,he_key_bits=2048,
        he_clusters=2,he_max_iterations=2,signed_release=True) for mode in SYSTEMS]
    assert all(r['analysis']['sum_cents'] == 1000 for r in results)
    assert all(r['analysis']['clustering']['verified'] for r in results)
    assert len({tuple(r['analysis']['clustering']['labels']) for r in results}) == 1
