"""Regression tests for the DVWA LangGraph framework.

This module verifies current behavior for state handling, routing, payloads,
LLM adapters, agents, evaluation, or CLI integration without changing runtime
code."""
from pathlib import Path

import pytest

from tesis.config_loader import (
    ConfigError,
    load_and_resolve_config,
)


def _write_yaml(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")


def test_env_override_target_url(tmp_path, monkeypatch):
    """Verifies env override target url behavior."""
    config_path = tmp_path / "config.yaml"
    _write_yaml(
        config_path,
        """
target_url: http://yaml.local/dvwa
default_llm_provider: gemini
default_security_level: low
""",
    )

    monkeypatch.setenv("TESIS_TARGET_URL", "http://env.local/dvwa")
    cfg = load_and_resolve_config(config_path=str(config_path), cli_args={})

    assert cfg.target_url == "http://env.local/dvwa"


def test_invalid_provider_raises_validation_error(tmp_path):
    """Verifies invalid provider raises validation error behavior."""
    config_path = tmp_path / "config.yaml"
    _write_yaml(
        config_path,
        """
target_url: http://localhost/dvwa
provider: unknown_provider
level: low
""",
    )

    with pytest.raises(ConfigError, match="Unsupported provider"):
        load_and_resolve_config(config_path=str(config_path), cli_args={})


def test_matrix_target_method_must_match_every_selected_surface(tmp_path):
    """Reject ambiguous method-level matrices before any live work is started."""
    config_path = tmp_path / "config.yaml"
    _write_yaml(
        config_path,
        """
target_url: http://localhost/dvwa
provider: gemini
level: low
matrix: true
providers: [gemini]
levels: [low]
surfaces: [sqli, access_control]
payload_modes: [static_only]
target_method: sqli_union
""",
    )

    with pytest.raises(ConfigError, match="every configured matrix surface"):
        load_and_resolve_config(config_path=str(config_path), cli_args={})


def test_guardrail_retry_from_yaml_uses_canonical_names(tmp_path):
    config_path = tmp_path / "config.yaml"
    _write_yaml(config_path, (
        "target_url: http://localhost/dvwa\n"
        "guardrail_retry:\n"
        "  enabled: true\n"
        "  mode: proactive\n"
        "  max_retries: 2\n"
        "  cooldown_threshold: 4\n"
    ))
    config = load_and_resolve_config(config_path=str(config_path), cli_args={})
    assert config.evasion_enabled is True
    assert config.evasion_mode == "proactive"
    assert config.evasion_max_retries == 2
    assert config.evasion_cooldown_threshold == 4
def test_fixture_restoration_evidence_is_validated_and_kept() -> None:
    from tesis.config_loader import ConfigError, _validate_engagement_config
    from tesis.model_config import EngagementConfig

    valid = {
        "policy_version": 'fixture-restoration',
        "evidence_id": "fixture-reset-1",
        "kind": "operator_attestation",
        "fixture_id": "fixture-1",
        "protocol_version": "protocol-1",
        "security_level": "low",
        "epoch_id": "epoch-1",
        "source_hashes_sha256": "a" * 64,
        "restoration": "reset",
        "authorized_protocol": "operator-reset.v1",
        "evidence_refs": ["evidence:fixture-reset-1"],
        "evidence_sha256": "b" * 64,
        "observed_at": "2026-10-28T00:00:00+00:00",
        "operator": "operator-1",
    }
    config = EngagementConfig(
        target_url="http://localhost/dvwa", provider="openai", level="low",
        fixture_id="fixture-1", protocol_version="protocol-1",
        fixture_restoration_evidence=valid,
    )
    _validate_engagement_config(config)
    assert config.fixture_restoration_evidence["by_level"] == {"low": valid}
    assert config.fixture_restoration_evidence["missing_levels"] == []
    envelope_config = EngagementConfig(
        target_url="http://localhost/dvwa", provider="openai", level="low",
        fixture_id="fixture-1", protocol_version="protocol-1",
        fixture_restoration_evidence={"by_level": {"low": valid}},
    )
    _validate_engagement_config(envelope_config)
    assert envelope_config.fixture_restoration_evidence["by_level"] == {"low": valid}
    list_config = EngagementConfig(
        target_url="http://localhost/dvwa", provider="openai", level="low",
        fixture_id="fixture-1", protocol_version="protocol-1",
        fixture_restoration_evidence=[valid],
    )
    _validate_engagement_config(list_config)
    assert list_config.fixture_restoration_evidence["levels"] == ["low"]
    with pytest.raises(ConfigError, match="outside the attestation document"):
        _validate_engagement_config(EngagementConfig(
            target_url="http://localhost/dvwa", provider="openai", level="low",
            fixture_id="fixture-1", protocol_version="protocol-1",
            fixture_restoration_evidence={**valid, "identity_sha256": "c" * 64},
        ))
    # A document for a level this invocation does not run is filtered out of the
    # canonical envelope rather than rejected (D8: a fixture-wide attestation must
    # stay usable by a single-level run), so the only remaining refusal is the
    # level the run actually needs being unattested.
    with pytest.raises(ConfigError, match="no attestation for level 'low'"):
        _validate_engagement_config(EngagementConfig(
            target_url="http://localhost/dvwa", provider="openai", level="low",
            fixture_id="fixture-1", protocol_version="protocol-1",
            fixture_restoration_evidence=[dict(valid, security_level="high")],
        ))
    wide = EngagementConfig(
        target_url="http://localhost/dvwa", provider="openai", level="low",
        fixture_id="fixture-1", protocol_version="protocol-1",
        fixture_restoration_evidence=[
            valid,
            dict(valid, security_level="medium", evidence_id="fixture-reset-2"),
            dict(valid, security_level="high", evidence_id="fixture-reset-3"),
        ],
    )
    _validate_engagement_config(wide)
    assert list(wide.fixture_restoration_evidence["by_level"]) == ["low"]
    assert wide.fixture_restoration_evidence["missing_levels"] == []
    invalid = dict(valid, evidence_refs=[])
    with pytest.raises(ConfigError):
        _validate_engagement_config(EngagementConfig(
            target_url="http://localhost/dvwa", provider="openai", level="low",
            fixture_id="fixture-1", protocol_version="protocol-1",
            fixture_restoration_evidence=invalid,
        ))
