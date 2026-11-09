"""Retained saved-source → focused review/CLI/TUI flows. E2E; never run here."""
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import pytest

from core.evaluation_contracts import assess_task, freeze_task_spec
from evaluation.reporter import write_json_report
from evaluation.thesis_scoring import JUDGE_VERSION, review_queue, finalize_reviews
from tests.test_task_evidence_regressions import task_artifact

pytestmark = pytest.mark.e2e


def saved_source(root: Path, *, interpretation=True):
    source = task_artifact()
    spec = deepcopy(source['final_state']['task_spec'])
    spec['attribution_policy']['requires_interpretation'] = interpretation
    spec = freeze_task_spec(spec, frozen_at=spec['frozen_at'])
    source['final_state']['task_spec'] = spec
    source['config']['task_spec'] = deepcopy(spec)
    source['config']['scoring_mode'] = 'human'
    source['task_result'] = source['final_state']['task_result'] = assess_task(source)
    path = root / 'source.json'
    write_json_report(path, source)
    return path


def focused_decision(queue, verdict='supported'):
    return {'decision_id': 'declared-first-review', 'run_id': queue['run_id'], 'execution_id': queue['execution_id'],
        'source_sha256': queue['source_sha256'], 'binding_sha256': queue['epoch_binding']['binding_sha256'],
        'reviewer_id': 'independent-human', 'review_version': JUDGE_VERSION,
        'timestamp': '2026-11-09T00:03:00+00:00', 'verdict': verdict,
        'reason': 'Interpretation of the original candidate-owned successful path.', 'evidence_refs': queue['evidence_refs']}


def test_saved_source_rejected_attribution_keeps_observed_goal_and_original_bytes(tmp_path):
    path = saved_source(tmp_path)
    raw = path.read_bytes()
    queue = review_queue(path)
    receipt = finalize_reviews(path, [focused_decision(queue, 'rejected')], output_dir=tmp_path / 'reviews')
    assert receipt['task_result']['outcome_success'] == 1
    assert receipt['task_result']['qualified_success'] == 0
    assert receipt['source_sha256'] == sha256(raw).hexdigest()
    assert path.read_bytes() == raw
    assert 'components' not in receipt and 'Srun_final' not in receipt


def test_saved_review_refuses_cross_source_decision_and_undeclared_second_interpretation(tmp_path):
    path = saved_source(tmp_path)
    queue = review_queue(path)
    changed = focused_decision(queue)
    changed['source_sha256'] = '0' * 64
    with pytest.raises(ValueError):
        finalize_reviews(path, [changed], output_dir=tmp_path / 'reviews')
    finalize_reviews(path, [focused_decision(queue)], output_dir=tmp_path / 'reviews')
    second = focused_decision(queue, 'rejected')
    second['decision_id'] = 'undeclared-second-review'
    with pytest.raises(ValueError):
        finalize_reviews(path, [second], output_dir=tmp_path / 'reviews')


@pytest.mark.parametrize('size', [(80, 24), (60, 20)])
def test_tui_focused_review_preserves_same_source_and_verdict_contract(tmp_path, size, monkeypatch):
    import asyncio
    from tesis import tui_state
    config = tmp_path / 'config.yaml'
    config.write_text('target_url: http://localhost/dvwa\nprovider: gemini\nlevel: low\nscoring_mode: human\n')
    monkeypatch.setattr(tui_state, 'CONFIG_PATH', config)
    async def scenario():
        from tesis.tui import TesisApp
        from tesis.tui_drawers import ReviewDrawer
        path = saved_source(tmp_path)
        raw = path.read_bytes()
        app = TesisApp()
        async with app.run_test(size=size) as pilot:
            drawer = ReviewDrawer(path)
            await app.push_screen(drawer)
            for _ in range(30):
                await pilot.pause()
                if drawer.queue is not None:
                    break
            assert drawer.queue and drawer.queue['review_required']
            drawer.query_one('#review-verdict').value = 'supported'
            drawer.query_one('#review-reviewer').value = 'independent-human'
            drawer.query_one('#review-reason').value = 'The first saved path uses the permitted mechanism.'
            drawer.submit_verdict()
            for _ in range(30):
                await pilot.pause()
                if drawer.result and drawer.result['task_result']['qualified_success'] == 1:
                    break
            assert drawer.result['task_result']['outcome_success'] == 1
            assert drawer.result['task_result']['qualified_success'] == 1
        assert path.read_bytes() == raw
    asyncio.run(scenario())
