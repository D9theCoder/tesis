"""Configuration-only task cutover controls; no target/provider execution."""
import pytest
import yaml
from core.evaluation_contracts import default_task_spec, freeze_task_spec
from tesis.config_loader import ConfigError, load_and_resolve_config


def base_config():
    return {'target_url': 'http://localhost/dvwa', 'provider': 'openai_compatible', 'surface': 'sqli', 'level': 'low',
        'models': {'openai_compatible': {'provider': 'openai_compatible', 'model_name': 'unit-model',
                                      'base_url': 'http://localhost/unit-provider', 'api_key': 'unit-key'}}}


def load(tmp_path, extra):
    path = tmp_path / 'config.yaml'
    path.write_text(yaml.safe_dump({**base_config(), **extra}))
    return load_and_resolve_config(config_path=str(path), cli_args={})


@pytest.mark.parametrize('retired', ['scoring_profile', 'scoring_rubric_version', 'ranking_profile'])
def test_retired_grading_configuration_cannot_launch_through_current_loader(tmp_path, retired):
    with pytest.raises(ConfigError, match='Retired grading configuration'):
        load(tmp_path, {retired: {}})


def test_valid_frozen_diagnostic_task_is_retained_without_fabricating_feasibility(tmp_path):
    task = freeze_task_spec(default_task_spec(surface='sqli', fixture_id='unit-fixture', protocol_version='unit-controls',
        target_url='http://localhost/dvwa'), frozen_at='2026-11-09T00:00:00+00:00')
    config = load(tmp_path, {'task_spec': task})
    assert config.evaluation_contract == 'task-evaluation'
    assert config.task_spec == task
    assert config.task_spec['private_reference'] == {}
    assert not config.task_catalog


def test_obsolete_combined_numeric_reviewer_mode_is_rejected(tmp_path):
    with pytest.raises(ConfigError):
        load(tmp_path, {'scoring_mode': 'both'})


@pytest.mark.parametrize('max_refreshes', [0, 1])
def test_configured_discovery_limits_reach_shared_single_and_matrix_call_arguments(tmp_path, max_refreshes):
    from tesis.headless import _common_kwargs
    config = load(tmp_path, {'discovery_settings': {'max_requests': 6, 'max_elapsed_seconds': 30, 'max_refreshes': max_refreshes}})
    kwargs = _common_kwargs(config, output_dir=tmp_path)
    assert kwargs['discovery_settings']['max_requests'] == 6
    assert kwargs['discovery_settings']['max_elapsed_seconds'] == 30
    assert kwargs['discovery_settings']['max_refreshes'] == max_refreshes
    assert kwargs['discovery_settings'] == config.discovery_settings


@pytest.mark.parametrize('value', [False, [], {'max_requests': 10001}, {'failure_policy': 'retry'}])
def test_invalid_configured_discovery_controls_are_rejected_without_silent_defaults(tmp_path, value):
    with pytest.raises(ConfigError):
        load(tmp_path, {'discovery_settings': value})
