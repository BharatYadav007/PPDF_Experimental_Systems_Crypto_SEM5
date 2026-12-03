import json
from pathlib import Path

import pytest

from ppdf_eval.benchmark import run_benchmarks
from ppdf_eval.dataset import Record, SyntheticProfile, generate_records, import_jsonl, export_jsonl
from ppdf_eval.systems import run_system, SYSTEMS
from ppdf_eval.verify import verify_run


def test_controlled_profiles_and_jsonl_validation(tmp_path):
    profile = SyntheticProfile(relevance_rate=1, sensitivity_rate=0,
        relevant_keyword_rate=0, keyword_count=4, payload_words=3)
    records = generate_records(10,seed=5,profile=profile)
    assert all(r.label_relevant and not r.sensitive for r in records)
    assert all(not set(profile.keywords).intersection(r.text.split()) for r in records)
    assert records == generate_records(10,seed=5,profile=profile)
    path = tmp_path / 'data.jsonl'
    export_jsonl(records,path)
    assert import_jsonl(path) == records
    with pytest.raises(FileExistsError):
        export_jsonl(records,path)
    path.write_text(records[0].canonical_bytes().decode()+'\n'+records[0].canonical_bytes().decode())
    with pytest.raises(ValueError,match='duplicate'):
        import_jsonl(path)
    path.write_text('{"record_id":true}\n')
    with pytest.raises(ValueError,match='line 1'):
        import_jsonl(path)
    path.write_text('')
    with pytest.raises(ValueError,match='at least one'):
        import_jsonl(path)
    with pytest.raises(ValueError):
        SyntheticProfile(relevance_rate=float('nan'))
    with pytest.raises(ValueError):
        Record('a','text',1,'false',False,'test')


def test_exact_hits_for_custom_keywords_and_case_normalization():
    records = [Record('one','Refund TRANSFER',1,True,False,'test'),
               Record('two','refund invoice',2,False,True,'test'),
               Record('three','transfer',3,True,False,'test')]
    results = [run_system(mode,records,('REFUND',),('TRANSFER',)) for mode in SYSTEMS]
    assert all(r['matched_record_ids'] == ['one'] for r in results)
    assert len({r['matched_ids_sha256'] for r in results}) == 1
    with pytest.raises(ValueError,match='single'):
        run_system('staged_ppdf',records,('refund invoice',),('refund',))


def test_multiseed_experiment_verification_and_no_overwrite(tmp_path):
    rows,summary = run_benchmarks([20],2,0,2026,tmp_path,seeds=[1,2],isolated=False)
    assert len(rows) == 12 and len(summary) == 6
    assert {r['seed'] for r in summary} == {1,2}
    report = verify_run(tmp_path)
    assert report['measured_trials'] == 12
    manifest = json.loads((tmp_path/'manifest.json').read_text())
    assert manifest['package_versions']['cryptography']
    assert manifest['source_sha256']['ppdf_eval/systems.py']
    original = (tmp_path/'raw_runs.csv').read_bytes()
    with pytest.raises(FileExistsError):
        run_benchmarks([20],1,0,2026,tmp_path)
    assert (tmp_path/'raw_runs.csv').read_bytes() == original
    with (tmp_path/'raw_runs.csv').open('a') as f:
        f.write('tampered')
    with pytest.raises(ValueError,match='hash mismatch'):
        verify_run(tmp_path)


def test_imported_dataset_is_used_by_isolated_workers(tmp_path):
    source = tmp_path/'records.jsonl'
    export_jsonl([Record('exact','invoice transfer',123,True,True,'test'),
                  Record('private','medical',456,False,True,'test')],source)
    run = tmp_path/'run'
    rows, summary = run_benchmarks([999],1,0,3,run,input_jsonl=source,signed_release=True)
    assert {r['dataset_size'] for r in rows} == {2}
    assert all(r['isolated_trial'] and r['process_peak_rss_mb'] > 0 for r in rows)
    assert verify_run(run)['custody_receipts_verified'] == 2
    audits = [json.loads(x) for x in (run/'retrievals.jsonl').read_text().splitlines()]
    assert all(a['matched_record_ids'] == ['exact'] for a in audits)


def test_invalid_settings_do_not_create_outputs(tmp_path):
    output = tmp_path/'invalid'
    with pytest.raises(ValueError):
        run_benchmarks([10],1,-1,1,output)
    assert not output.exists()


def test_bootstrap_intervals_and_independent_corpus_summaries():
    from ppdf_eval.benchmark import bootstrap_median_ci, summarize_seeds
    assert bootstrap_median_ci([4],seed=1) == ('','')
    assert bootstrap_median_ci([4,4,4],seed=1) == (4,4)
    interval = bootstrap_median_ci([1,3,7,9],seed=2)
    assert interval == bootstrap_median_ci([1,3,7,9],seed=2)
    result = summarize_seeds([{'dataset_size':10,'system':'plaintext','median_total_ms':2},
                             {'dataset_size':10,'system':'plaintext','median_total_ms':8}])
    assert result[0]['independent_corpora'] == 2
    assert result[0]['median_of_corpus_medians_ms'] == 5


def test_failed_run_is_marked_incomplete(tmp_path,monkeypatch):
    import ppdf_eval.benchmark as benchmark
    original = benchmark._trial
    calls = 0
    def fail_second(job,isolated):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise RuntimeError('deliberate failure')
        return original(job,False)
    monkeypatch.setattr(benchmark,'_trial',fail_second)
    with pytest.raises(RuntimeError,match='deliberate'):
        run_benchmarks([10],1,0,1,tmp_path,isolated=False)
    manifest = json.loads((tmp_path/'manifest.json').read_text())
    assert manifest['status'] == 'incomplete' and manifest['measured_trials'] == 1
    with pytest.raises(ValueError,match='not marked completed'):
        verify_run(tmp_path)
