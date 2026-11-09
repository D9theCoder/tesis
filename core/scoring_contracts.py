"""Current evaluation identities; historical labels are decoded only by readers."""
from core.evaluation_contracts import TASK_CONTRACT

ARTIFACT_JUDGE = 'attribution-review'
SCORING_POLICY = TASK_CONTRACT
RESEARCH_METRICS = 'research-metrics'
EVENT_RATES = 'event-rates'
WORKFLOW_LABELS = {
    'human': 'Human focused attribution review when code is unresolved',
    'ai': 'AI focused attribution review when code is unresolved',
}
