"""Collect independent execution proof through the existing oracle owners."""
from __future__ import annotations
from copy import deepcopy


def collect_execution_controls(artifact, raw_state):
    from evaluation.session_oracle import collect_session_oracles
    from evaluation.permission_oracle import collect_permission_oracles
    from evaluation.dependency_oracle import collect_dependency_oracles
    from evaluation.scoring_evidence import attach_oracle_evidence

    artifact = collect_session_oracles(deepcopy(artifact), raw_state)
    artifact = collect_permission_oracles(artifact, raw_state)
    attach_oracle_evidence(artifact)
    artifact = collect_dependency_oracles(artifact, raw_state)
    attach_oracle_evidence(artifact)
    return artifact
