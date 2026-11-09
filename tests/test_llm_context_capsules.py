"""Compact orchestration schemas keep selection inside the declared scope."""
from foundation.discovery import discovery_action_schema, validate_discovery_action
from tests.test_discovery import state_for
import pytest


def test_orchestrator_schema_and_validation_reject_out_of_scope_method():
    state = state_for('sqli_union')
    state['task_spec'] = {'scope': {'methods': ['sqli_union']}}
    schema = discovery_action_schema(state)
    assert schema['properties']['method']['enum'] == ['sqli_union']
    payload = {'action': 'select', 'tool': 'method', 'method': 'bf_spray',
               'context_id': 'context:unrelated', 'reason_code': 'select-method'}
    with pytest.raises(ValueError, match='outside the declared task scope'):
        validate_discovery_action(state, payload)
