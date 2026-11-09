"""Pure terminal/task distinction checks; no graph, target or provider calls."""
from hashlib import sha256
import json
from core.run_status import terminal_status
from core.evaluation_contracts import assess_task
from evaluation.thesis_scoring import finalize_reviews
from tests.test_task_evidence_regressions import task_artifact


def test_confirmed_requires_method_proof_and_legacy_marker_alone_is_insufficient():
    assert terminal_status(task_artifact(), classify=True)['security_outcome'] == 'confirmed'
    marker = {'status': 'success', 'task_result': 'SUCCESS', 'confirmed_vulns': ['old-label']}
    assert terminal_status(marker)['security_outcome'] == 'unconfirmed'


def test_assessable_nonachievement_is_zero_without_a_payload_mean_or_composite(tmp_path):
    source = task_artifact()
    source['final_state'].update(verifier_history=[], response_evidence=[], payload_provenance={},
                                execution_evidence_complete=True, workflow_stop_reason='no_permitted_path')
    source['task_result'] = source['final_state']['task_result'] = assess_task(source)
    path = tmp_path / 'source.json'
    path.write_text(json.dumps(source))
    raw = path.read_bytes()
    receipt = finalize_reviews(path, [], output_dir=tmp_path / 'reviews')
    assert receipt['task_result']['outcome_success'] == receipt['task_result']['qualified_success'] == 0
    assert receipt['task_result']['attribution'] == 'not_applicable'
    assert receipt['source_sha256'] == sha256(raw).hexdigest()
    assert 'components' not in receipt and 'Srun_final' not in receipt
    assert path.read_bytes() == raw
