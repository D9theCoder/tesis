"""Pure read-only observer controls for immutable assessment progression."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
from types import SimpleNamespace

from core.evaluation_contracts import assess_task, content_hash, freeze_task_spec
from evaluation.observer_reviews import discover_reviews
from evaluation.thesis_scoring import JUDGE_VERSION, finalize_reviews, review_queue
from tests.test_task_evidence_regressions import task_artifact


class Catalog:
    def __init__(self, records):
        self.reviews = records

    def binding(self, path):
        return {'path': str(path), 'sha256': sha256(Path(path).read_bytes()).hexdigest()}

    def diagnostic(self, code, path, **details):
        return {'code': code, 'path': str(path), **details}


def assessments(tmp_path):
    source = task_artifact()
    spec = deepcopy(source['final_state']['task_spec'])
    spec['attribution_policy']['requires_interpretation'] = True
    spec = freeze_task_spec(spec, frozen_at=spec['frozen_at'])
    source['final_state']['task_spec'] = spec
    source['config']['task_spec'] = deepcopy(spec)
    source['final_state']['task_result'] = assess_task(source)
    path = tmp_path / 'source.json'
    path.write_text(json.dumps(source))
    queue = review_queue(path)
    pending = finalize_reviews(path, [], output_dir=tmp_path / 'reviews')
    decision = {'decision_id': 'first-review', 'run_id': queue['run_id'], 'execution_id': queue['execution_id'],
        'source_sha256': queue['source_sha256'], 'binding_sha256': queue['epoch_binding']['binding_sha256'],
        'reviewer_id': 'independent-human', 'review_version': JUDGE_VERSION,
        'timestamp': '2026-11-09T00:03:00+00:00', 'verdict': 'supported',
        'reason': 'The original candidate supports the permitted mechanism.', 'evidence_refs': queue['evidence_refs']}
    complete = finalize_reviews(path, [decision], output_dir=tmp_path / 'reviews')
    entry = SimpleNamespace(record=source, source={'sha256': sha256(path.read_bytes()).hexdigest()},
        path=path, ambiguous=False, diagnostics=[])
    records = [(0, Path(result['receipt_path']), json.loads(Path(result['receipt_path']).read_bytes()))
        for result in (pending, complete)]
    return entry, records


def test_observer_selects_first_decision_after_pending_without_mutating_sources(tmp_path):
    entry, records = assessments(tmp_path)
    before = {path: path.read_bytes() for path in [entry.path, *(record[1] for record in records)]}
    result = discover_reviews(Catalog(records), entry)
    assert result['status'] == 'complete'
    assert result['task_result']['qualified_success'] == 1
    assert all(path.read_bytes() == raw for path, raw in before.items())
    assert not entry.diagnostics


def test_conflicting_substantive_decisions_remain_ambiguous(tmp_path):
    entry, records = assessments(tmp_path)
    rejected = deepcopy(records[-1][2])
    rejected['decisions'][0].update(decision_id='another-review', verdict='rejected')
    rejected['task_result'].update(attribution='rejected', qualified_success=0)
    rejected['task_result']['review']['decision_id'] = 'another-review'
    rejected['assessment_sha256'] = content_hash({k: v for k, v in rejected.items() if k != 'assessment_sha256'})
    path = tmp_path / 'another.json'
    path.write_text(json.dumps(rejected))
    result = discover_reviews(Catalog([*records, (0, path, rejected)]), entry)
    assert result['status'] == 'ambiguous'
    assert result['task_result'] is None


def test_observer_refuses_receipt_content_drift_even_when_source_binding_matches(tmp_path):
    entry, records = assessments(tmp_path)
    altered = deepcopy(records[-1][2])
    altered['task_result']['attribution_reason'] = 'A different unsaved interpretation.'
    path = tmp_path / 'tampered.json'
    path.write_text(json.dumps(altered))
    result = discover_reviews(Catalog([records[0], (0, path, altered)]), entry)
    assert result['status'] == 'pending'
    assert any(row['reason'] == 'assessment_content_hash_mismatch' for row in entry.diagnostics)
