"""Read-only observer export of saved task results and resource coverage."""
from __future__ import annotations
import argparse
from collections import Counter
from datetime import datetime, timezone
from hashlib import sha256
import json
from pathlib import Path
from core.evaluation_contracts import TASK_CONTRACT
from core.run_status import terminal_status, matrix_terminal_status
from evaluation.metrics import aggregate_runs, artifact_summary
from evaluation.observer_reviews import discover_reviews
from evaluation.reporter import write_json_report
from tesis.artifact_catalog import ArtifactCatalog
from tesis.artifact_repository import config_fingerprint
from tesis.runtime_events import redact_secrets, _is_secret_key
SCHEMA_VERSION = 'observer-projection'
IDENTITY_FIELDS = ('execution_id', 'run_id', 'experiment_condition', 'target_method', 'selected_method', 'payload_mode', 'repeat_index', 'provider', 'model', 'model_profile', 'surface', 'security_level', 'created_at', 'started_at', 'finished_at', 'generated_at', 'duration_seconds')
POLICY_FIELDS = ('payload_policy_version', 'control_policy_version', 'budget_policy_version', 'experiment_policy_version', 'scoring_policy_version')
def _identity(entry):
    record = entry.record
    state = record.get("final_state") or {}
    config = record.get("config") or {}
    identity = {key: next((owner[key] for owner in (record, state, config)
                          if owner.get(key) is not None), None) for key in IDENTITY_FIELDS}
    # Config and parent metadata never manufacture an execution identity.
    identity.update(execution_id=record.get("execution_id"), run_id=record.get("run_id"))
    timing = record.get("timing") or {}
    for key in ("started_at", "finished_at", "duration_seconds"):
        if identity[key] is None:
            identity[key] = timing.get(key)
    identity["model"] = identity["model"] or config.get("model_name")
    identity["timing"] = dict(timing)
    identity["policy_versions"] = {key: next((owner[key] for owner in (config, state, record)
                                              if owner.get(key) is not None), None)
                                   for key in POLICY_FIELDS}
    identity["scoring_policy"] = record.get("scoring_policy")
    identity["scoring_policy_origin"] = "recorded_artifact"
    identity.update(matrix_execution_id=entry.parent_id, coordinate_index=entry.coordinate_index,
                    coordinate_index_base=0,
                    config_fingerprint=record.get("config_fingerprint") or (config_fingerprint(config) if config else None))
    return identity


def _statuses(catalog, entry):
    try:
        return terminal_status(entry.record)
    except (ValueError, TypeError, AttributeError, KeyError, IndexError):
        entry.diagnostics.append(catalog.diagnostic("invalid_status_schema", entry.path))
        return {"execution_status": None, "execution_reason": None,
                "security_outcome": None, "security_outcome_reason": None}


def _details(entry):
    details = dict(entry.detail)
    for key in ("execution_log", "candidate_dispositions", "verifier_history", "response_evidence", "timing_evidence",
                "candidate_lifecycle", "chain_assessment", "probe_controls", "readiness",
                "model_call_requirements", "observation_facts"):
        prefix = "" if key in entry.record else "/final_state"
        value = entry.record.get(key, (entry.record.get("final_state") or {}).get(key))
        details[key] = {"available": value is not None and bool(value),
                        "source": entry.source, "pointer": entry.source["pointer"] + prefix + "/" + key}
    details["child_artifact"] = entry.source
    details["alternate_locations"] = entry.locations[1:]
    return details


def _historical_analysis(catalog, selectors):
    by_identity = {}
    for selector in selectors:
        root_id, separator, relative = selector.partition(":")
        if not separator or root_id not in catalog.source_roots or Path(relative).is_absolute():
            raise ValueError("Historical analysis needs SOURCE_ROOT:RELATIVE_PATH")
        root = catalog.source_roots[root_id]
        path = (root / relative).resolve()
        catalog.location(path, roots={root_id: root})
        audit = catalog.read(path)
        for row in audit.get("rows", []):
            if not all(row.get(key) for key in ("execution_id", "source_sha256", "source_path", "classification")):
                catalog.diagnostic("unbound_historical_analysis", path)
                continue
            # Historical paths can be repository-relative, unlike detail paths
            # which are always relative to their owning document.
            source = Path(row["source_path"])
            source = source.resolve() if source.exists() else catalog.resolve(source, owner=path)
            catalog.location(source, roots=catalog.source_roots)
            matches = [entry for entry in catalog.runs if entry.path == source
                       and entry.record.get("execution_id") == row["execution_id"]
                       and entry.source["sha256"] == row["source_sha256"]]
            if len(matches) != 1:
                catalog.diagnostic("stale_historical_analysis", path, execution_id=row["execution_id"])
                continue
            by_identity[(row["execution_id"], row["source_sha256"])] = {
                "classification": row["classification"], "source": catalog.binding(path),
                "artifact_type": audit.get("artifact_type"), "generated_at": audit.get("created_at_utc"),
                "source_epoch": root_id,
            }
    return by_identity


def _coverage(records, cancellation=None):
    totals = aggregate_runs(records)
    cancellation = cancellation or {}
    return {**totals, "represented_runs": len(records),
            "planned_runs": cancellation.get("total_runs"),
            "unstarted_runs": cancellation.get("not_started_runs"),
            "legacy_collected_runs": cancellation.get("completed_runs")}


def _root_arguments(values):
    roots = {}
    for value in values:
        identifier, separator, path = value.partition("=")
        if not separator or not path or identifier in roots:
            raise ValueError("Roots require unique ID=PATH arguments")
        roots[identifier] = Path(path)
    return roots


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", action="append", required=True, metavar="ID=PATH")
    parser.add_argument("--review-root", action="append", default=[], metavar="EPOCH=PATH")
    parser.add_argument("--historical-analysis", action="append", default=[], metavar="ROOT:PATH")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        output = args.output.resolve()
        if not output.is_relative_to((Path.cwd() / "results").resolve()) or output.exists():
            raise ValueError("Projection output must be a new file under results/")
        catalog = ArtifactCatalog(_root_arguments(args.source_root), _root_arguments(args.review_root))
        projection = build_projection(catalog, historical_analysis=args.historical_analysis)
        if output in catalog.inputs:
            raise ValueError("Cannot overwrite an export input")
        write_json_report(output, projection)
        print(json.dumps({"output": str(args.output), "schema_version": SCHEMA_VERSION,
                          "represented_runs": projection["coverage"]["represented_runs"],
                          "diagnostics": len(projection["diagnostics"])}))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        parser.exit(1, f"Observer export failed: {type(exc).__name__}: {exc}\n")



def build_projection(catalog: ArtifactCatalog, *, historical_analysis=()):
    catalog.scan()
    history = _historical_analysis(catalog, historical_analysis)
    runs, normalized = [], []
    for entry in catalog.runs:
        fields = _statuses(catalog, entry)
        state = entry.record.get('final_state') or {}
        recorded = entry.record.get('task_result') or state.get('task_result')
        current = isinstance(recorded, dict) and recorded.get('contract') == TASK_CONTRACT
        assessment = discover_reviews(catalog, entry)
        result = assessment.get('task_result') or recorded if current else None
        resources = entry.record.get('resources') if current else None
        if resources and assessment.get('assessment_resources'):
            resources = {**resources, 'assessment': assessment['assessment_resources']}
        legacy = None if current else {'status': 'historical_read_only',
            'recorded_task_result': recorded,
            'recorded_components': entry.record.get('composite_components'),
            'recorded_composite': entry.record.get('composite_score'),
            'recorded_score_epoch': entry.record.get('score_epoch')}
        runs.append({'identity': _identity(entry), 'source': entry.source,
            'execution': {'status': fields['execution_status'], 'reason': fields['execution_reason'],
                          'observer': entry.detail.get('observer')},
            'security': {'outcome': fields['security_outcome'], 'reason': fields['security_outcome_reason'],
                         'historical_analysis': history.get((entry.record.get('execution_id'), entry.source['sha256']))},
            'task_result': result, 'assessment': assessment, 'resources': resources,
            'research_metrics': entry.record.get('research_metrics') if current else None,
            'historical': legacy, 'workflow': entry.record.get('workflow'),
            'detail': _details(entry), 'diagnostics': entry.diagnostics, 'ambiguous': entry.ambiguous})
        if not entry.ambiguous:
            normalized.append((entry, {**entry.record, **fields, **({'task_result': result, 'resources': resources} if current else {})}))
    matrices = []
    for parent in catalog.matrices:
        members = [(entry, record) for entry, record in normalized if entry.parent_source == parent.source]
        children = [record for _, record in members]
        fields = _statuses(catalog, parent)
        if children:
            fields.update(matrix_terminal_status(children))
        matrices.append({'identity': _identity(parent), 'source': parent.source,
            'execution': {'status': fields['execution_status'], 'reason': fields['execution_reason']},
            'security': {'outcome': fields['security_outcome'], 'reason': fields['security_outcome_reason']},
            'ambiguous': parent.ambiguous, 'coverage': _coverage(children, parent.record.get('cancellation')),
            'task_summary': aggregate_runs(children), 'detail': parent.detail, 'diagnostics': parent.diagnostics,
            'recorded_historical_totals': parent.record.get('totals')})
    records = [record for _, record in normalized]
    root = Path(__file__).resolve().parents[1]
    code_paths = ('core/evaluation_contracts.py', 'evaluation/observer_export.py', 'evaluation/observer_reviews.py',
                  'evaluation/research_metrics.py', 'evaluation/research_diagnostics.py', 'tesis/artifact_catalog.py')
    projection = {'schema_version': SCHEMA_VERSION, 'artifact_type': 'observer_projection',
        'generated_at': datetime.now(timezone.utc).isoformat(),
        'code_epoch': {name: sha256((root / name).read_bytes()).hexdigest() for name in code_paths},
        'selection': {'source_roots': list(catalog.source_roots), 'review_roots': list(catalog.review_roots),
                      'review_epoch_policy': 'explicit_root_order; one_compatible_assessment_per_epoch',
                      'historical_analysis': list(historical_analysis)},
        'roots': [{'id': key, 'kind': 'source'} for key in catalog.source_roots] + [
            {'id': key, 'kind': 'review', 'epoch_order': order} for order, key in enumerate(catalog.review_roots)],
        'sources': [value[2] for _, value in sorted(catalog.inputs.items())],
        'runs': runs, 'matrices': matrices, 'coverage': _coverage(records),
        'task_summary': aggregate_runs(records), 'diagnostics': catalog.diagnostics}
    catalog.verify_unchanged()
    secrets = set()
    def collect(value):
        if isinstance(value, dict):
            for key, item in value.items():
                if _is_secret_key(key) and isinstance(item, str) and item != '[REDACTED]':
                    secrets.add(item)
                else:
                    collect(item)
        elif isinstance(value, list):
            for item in value:
                collect(item)
    for entry in [*catalog.runs, *catalog.matrices]:
        collect(entry.record.get('config', {}))
    return redact_secrets(projection, known_secrets=secrets)


if __name__ == '__main__':
    raise SystemExit(main())
