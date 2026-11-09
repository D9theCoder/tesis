"""Saved task → focused receipt → CLI observer export; E2E, not executed."""
from hashlib import sha256
import json
from pathlib import Path
import pytest
from evaluation.thesis_scoring import review_queue, finalize_reviews
from tesis.cli import main
from tests.test_thesis_scoring_e2e import saved_source, focused_decision

pytestmark = pytest.mark.e2e


def test_saved_source_review_export_cli_preserves_original_bytes(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    path = saved_source(tmp_path / 'source')
    raw = path.read_bytes()
    queue = review_queue(path)
    receipt = finalize_reviews(path, [focused_decision(queue)], output_dir=tmp_path / 'reviews')
    output = tmp_path / 'results' / 'observer.json'
    assert main(['export-observer', '--source-root', f'run={path}', '--review-root', f'review={tmp_path / "reviews"}', '--output', str(output)]) == 0
    projection = json.loads(output.read_bytes())
    result = projection['runs'][0]
    assert result['task_result']['qualified_success'] == 1
    assert result['source']['sha256'] == sha256(raw).hexdigest()
    assert result['assessment']['receipt']['sha256'] == sha256(Path(receipt['receipt_path']).read_bytes()).hexdigest()
    assert path.read_bytes() == raw
    assert 'graded_scores' not in result
