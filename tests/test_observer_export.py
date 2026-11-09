"""Pure publication/catalog/review adapter checks; no graph or external I/O."""
from hashlib import sha256
import json


from core.run_status import reason
from evaluation.observer_export import build_projection
from evaluation.reporter import write_json_report
from tesis.artifact_catalog import ArtifactCatalog


def write(path, data):
    write_json_report(path, data)
    return path


def run_record(eid="older-test-id", **fields):
    return {"schema_version": 'execution', "execution_id": eid, "run_id": "repeated-run-id",
            "status": "success", "config": {"surface": "sqli", "security_level": "high"},
            "final_state": {}, **fields}


def test_historical_runtime_values_remain_read_only_without_current_outcomes(tmp_path):
    write(tmp_path / 'one.json', run_record('one', selected_method=None,
        final_state={'selected_method': 'sqli_union'}, composite_score=1.25,
        composite_components={'Smethod': 2, 'Spayload': None}))
    projection = build_projection(ArtifactCatalog({'flat': tmp_path}, {}))
    one = projection['runs'][0]
    assert one['identity']['selected_method'] == 'sqli_union'
    assert one['task_result'] is None
    assert one['historical']['recorded_components'] == {'Smethod': 2, 'Spayload': None}
    assert one['historical']['recorded_composite'] == 1.25


def test_config_secrets_in_status_details_are_redacted_without_changing_hash(tmp_path):
    record = run_record(execution_status="failed", security_outcome="unconfirmed",
        execution_reason=reason("RUNTIME_FAILURE", "service rejected secret-value"),
        config={"api_key": "secret-value"})
    path = write(tmp_path / "source.json", record)
    projection = build_projection(ArtifactCatalog({"source": tmp_path}, {}))
    assert "secret-value" not in json.dumps(projection)
    assert projection["runs"][0]["source"]["sha256"] == sha256(path.read_bytes()).hexdigest()
