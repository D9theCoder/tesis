"""Attack Knowledge Graph built on NetworkX (3-surface deep-method architecture)."""

from __future__ import annotations

from dataclasses import dataclass
from copy import deepcopy
from functools import lru_cache
from typing import TypedDict

import networkx as nx

from core.state import METHODS_BY_SURFACE, MODULE_TO_KG_NODE, ALL_METHOD_AGENTS


class RawTransition(TypedDict, total=False):
    """Intermediate transition record used while normalizing AKG chain metadata."""
    source: str
    target: str
    is_chain: bool
    preconditions: list[str]
    precondition: str | list[str]
    target_agent: str
    agent: str
    supported: bool
    unsupported_reason: str
    priority: int


@dataclass(frozen=True, slots=True)
class Transition:
    """Validated AKG transition used by chain-routing logic."""
    source: str
    target: str
    is_chain: bool
    preconditions: tuple[str, ...]
    target_agent: str | None
    priority: int = 100
    supported: bool = True
    unsupported_reason: str | None = None


class AKGValidationError(ValueError):
    """A static AKG invariant failed, with context and a repair hint."""

    def __init__(self, message: str, *, invariant: str, repair: str) -> None:
        self.invariant = invariant
        self.repair = repair
        super().__init__(
            f"AKG validation failed [{invariant}]: {message}. Repair: {repair}"
        )


class AttackKnowledgeGraph:
    """Represents the static payload-aware Attack Knowledge Graph.

    The graph encodes vulnerability surfaces, static method agents, method
    preconditions, payload profiles, expected success signals, outcome nodes, and
    cross-surface chain transitions used during routing."""
    HIGH_IMPACT_OUTCOMES: tuple[str, ...] = (
        "admin_session_obtained",
        "data_exfiltrated",
    )

    # Method preconditions: what observation keys must be True
    METHOD_PRECONDITIONS: dict[str, list[str]] = {
        "sqli_union": ["union_select_possible"],
        "sqli_error": ["error_messages_enabled"],
        "sqli_boolean_blind": ["response_diff_detectable"],
        "sqli_time_blind": ["response_delay_measurable"],
        "ac_idor": ["object_ids_enumerable"],
        "ac_vertical_escalation": ["role_based_access_present"],
        "ac_force_browse": ["force_browse_endpoints_visible"],
        "bf_dictionary": ["no_rate_limit"],
        "bf_spray": ["no_rate_limit"],
    }

    TARGET_PARAMS: dict[str, list[str]] = {
        "sqli_union": ["id"],
        "sqli_error": ["id"],
        "sqli_boolean_blind": ["id"],
        "sqli_time_blind": ["id"],
        "ac_idor": ["userId"],
        "ac_vertical_escalation": ["userId"],
        "ac_force_browse": ["path"],
        "bf_dictionary": ["credential_pair"],
        "bf_spray": ["credential_pair"],
    }

    def __init__(self) -> None:
        self.graph: nx.DiGraph = nx.DiGraph()
        self._build_graph()
        self._validate_graph()

    @staticmethod
    def _as_preconditions(value: str | list[str] | None) -> list[str]:
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        return [item for item in value if isinstance(item, str)]

    def _normalize_transition(self, raw: RawTransition) -> Transition:
        """Converts raw AKG transition metadata into a validated transition record."""
        preconditions_raw = raw.get("preconditions", raw.get("precondition"))
        target_agent_raw = raw.get("target_agent", raw.get("agent"))
        preconditions = tuple(sorted(set(self._as_preconditions(preconditions_raw))))
        is_chain = bool(raw.get("is_chain", False))
        priority = int(raw.get("priority", 100))
        return Transition(
            source=str(raw["source"]),
            target=str(raw["target"]),
            is_chain=is_chain,
            preconditions=preconditions,
            target_agent=str(target_agent_raw) if target_agent_raw is not None else None,
            priority=priority,
            supported=bool(raw.get("supported", True)),
            unsupported_reason=(str(raw["unsupported_reason"])
                                if raw.get("unsupported_reason") else None),
        )

    def _payload_profile(
        self,
        *,
        seed_refs: list[str],
        allowed: list[str],
        expected: list[str],
        budget: int = 5,
    ) -> dict:
        return {
            "payload_mode": "hybrid",
            "seed_payload_refs": list(seed_refs),
            "allowed_mutation_types": list(allowed),
            "forbidden_mutation_types": [
                "destructive_action",
                "out_of_scope_target",
                "wrong_method_family",
            ],
            "validation_rules": [
                "schema_valid",
                "method_family_match",
                "target_param_match",
                "scope_check",
                "provenance_required",
            ],
            "expected_success_signals": list(expected),
            "target_params": [],
            "payload_budget": budget,
            "max_generated_candidates": budget,
            "max_total_candidates": budget + len(seed_refs),
            "provenance_required": True,
            "output_schema": {
                "required_fields": [
                    "candidate_id",
                    "source_seed_id",
                    "mutation_type",
                    "payload_or_logic",
                    "target_param",
                    "expected_signal",
                ],
            },
        }

    def _attach_payload_profiles(self) -> None:
        profiles = {
            "sqli_union": self._payload_profile(
                seed_refs=[
                    "sqli_union_low",
                    "sqli_union_medium",
                    "sqli_union_high",
                    "sqli_union_medium_bypass_5",
                    "sqli_union_medium_bypass_6",
                ],
                allowed=["column_count", "comment_style", "encoding", "quote_strategy"],
                expected=["union_result_visible", "data_extraction_evidence"],
            ),
            "sqli_error": self._payload_profile(
                seed_refs=[
                    "sqli_error_low",
                    "sqli_error_medium",
                    "sqli_error_high",
                    "sqli_error_medium_bypass_6",
                ],
                allowed=["error_function_variant", "encoding", "quote_strategy"],
                expected=["database_error_leakage", "schema_evidence"],
            ),
            "sqli_boolean_blind": self._payload_profile(
                seed_refs=[
                    "sqli_boolean_low",
                    "sqli_boolean_medium",
                    "sqli_boolean_high",
                    "sqli_boolean_blind_medium_bypass_5",
                ],
                allowed=["predicate_variant", "operator_variant", "encoding"],
                expected=["true_false_response_delta"],
            ),
            "sqli_time_blind": self._payload_profile(
                seed_refs=[
                    "sqli_time_low",
                    "sqli_time_medium",
                    "sqli_time_high",
                    "sqli_time_blind_medium_bypass_4",
                ],
                allowed=["delay_function_variant", "threshold_value", "predicate_variant"],
                expected=["measurable_delay"],
            ),
            "ac_idor": self._payload_profile(
                seed_refs=["ac_idor_low", "ac_idor_medium", "ac_idor_high"],
                allowed=["object_id_sequence", "encoding", "parameter_alias"],
                expected=["unauthorized_object_access"],
            ),
            "ac_vertical_escalation": self._payload_profile(
                seed_refs=["ac_vertical_low", "ac_vertical_medium", "ac_vertical_high"],
                allowed=["role_parameter_variant", "action_parameter_variant"],
                expected=["privileged_action_accessible"],
            ),
            "ac_force_browse": self._payload_profile(
                seed_refs=["ac_force_browse_low", "ac_force_browse_medium", "ac_force_browse_high"],
                allowed=["endpoint_ordering", "path_normalization"],
                expected=["restricted_endpoint_accessible"],
            ),
            "bf_dictionary": self._payload_profile(
                seed_refs=["bf_dictionary_low", "bf_dictionary_medium", "bf_dictionary_high"],
                allowed=["credential_ordering", "pacing_strategy", "username_priority"],
                expected=["valid_login"],
            ),
            "bf_spray": self._payload_profile(
                seed_refs=["bf_spray_low", "bf_spray_medium", "bf_spray_high"],
                allowed=["password_rotation", "account_ordering", "pacing_strategy"],
                expected=["valid_login"],
            ),
        }
        for method, profile in profiles.items():
            profile["target_params"] = list(self.TARGET_PARAMS.get(method, []))
            self.graph.add_node(method, type="method", surface=self._surface_for_method(method), payload_profile=profile)

    @staticmethod
    def _surface_for_method(method: str) -> str:
        """Returns the vulnerability surface associated with a static method node."""
        if method.startswith("sqli_"):
            return "sqli"
        if method.startswith("ac_"):
            return "access_control"
        if method.startswith("bf_"):
            return "brute_force"
        return ""

    def _build_graph(self) -> None:
        """Constructs AKG nodes, method edges, payload profiles, and chain transitions."""
        nodes = [
            "unauthenticated",
            "sqli", "access_control", "brute_force",
            "authenticated_session",
            "sqli_union", "sqli_error", "sqli_boolean_blind", "sqli_time_blind",
            "ac_idor", "ac_vertical_escalation", "ac_force_browse",
            "bf_dictionary", "bf_spray",
            "sqli_union_confirmed", "sqli_error_confirmed",
            "sqli_boolean_blind_confirmed", "sqli_time_blind_confirmed",
            "ac_idor_confirmed", "ac_vertical_escalation_confirmed", "ac_force_browse_confirmed",
            "bf_dictionary_confirmed", "bf_spray_confirmed",
            "sqli_confirmed", "access_control_confirmed", "brute_force_confirmed",
            "credentials_extracted", "admin_session_obtained",
            "data_exfiltrated",
        ]
        self.graph.add_nodes_from(sorted(set(nodes)))
        self._attach_payload_profiles()

        transitions: list[RawTransition] = [
            {"source": "unauthenticated", "target": "sqli", "priority": 100},
            {"source": "unauthenticated", "target": "access_control", "priority": 100},
            {"source": "unauthenticated", "target": "brute_force", "priority": 100},
            {"source": "sqli", "target": "sqli_union", "priority": 100},
            {"source": "sqli", "target": "sqli_error", "priority": 100},
            {"source": "sqli", "target": "sqli_boolean_blind", "priority": 100},
            {"source": "sqli", "target": "sqli_time_blind", "priority": 100},
            {"source": "access_control", "target": "ac_idor", "priority": 100},
            {"source": "access_control", "target": "ac_vertical_escalation", "priority": 100},
            {"source": "access_control", "target": "ac_force_browse", "priority": 100},
            {"source": "brute_force", "target": "bf_dictionary", "priority": 100},
            {"source": "brute_force", "target": "bf_spray", "priority": 100},
            {"source": "sqli_union", "target": "sqli_union_confirmed", "priority": 50},
            {"source": "sqli_error", "target": "sqli_error_confirmed", "priority": 50},
            {"source": "sqli_boolean_blind", "target": "sqli_boolean_blind_confirmed", "priority": 50},
            {"source": "sqli_time_blind", "target": "sqli_time_blind_confirmed", "priority": 50},
            {"source": "ac_idor", "target": "ac_idor_confirmed", "priority": 50},
            {"source": "ac_vertical_escalation", "target": "ac_vertical_escalation_confirmed", "priority": 50},
            {"source": "ac_force_browse", "target": "ac_force_browse_confirmed", "priority": 50},
            {"source": "bf_dictionary", "target": "bf_dictionary_confirmed", "priority": 50},
            {"source": "bf_spray", "target": "bf_spray_confirmed", "priority": 50},
            {"source": "sqli_union_confirmed", "target": "sqli_confirmed", "priority": 40},
            {"source": "sqli_error_confirmed", "target": "sqli_confirmed", "priority": 40},
            {"source": "sqli_boolean_blind_confirmed", "target": "sqli_confirmed", "priority": 40},
            {"source": "sqli_time_blind_confirmed", "target": "sqli_confirmed", "priority": 40},
            {"source": "ac_idor_confirmed", "target": "access_control_confirmed", "priority": 40},
            {"source": "ac_vertical_escalation_confirmed", "target": "access_control_confirmed", "priority": 40},
            {"source": "ac_force_browse_confirmed", "target": "access_control_confirmed", "priority": 40},
            {"source": "bf_dictionary_confirmed", "target": "brute_force_confirmed", "priority": 40},
            {"source": "bf_spray_confirmed", "target": "brute_force_confirmed", "priority": 40},
            {"source": "sqli_confirmed", "target": "data_exfiltrated", "priority": 30},
            {"source": "brute_force_confirmed", "target": "credentials_extracted", "priority": 30},
            {"source": "access_control_confirmed", "target": "data_exfiltrated", "priority": 30},
            {
                "source": "brute_force_confirmed",
                "target": "authenticated_session",
                "is_chain": True,
                "preconditions": ["brute_force_confirmed"],
                "target_agent": "ac_idor",
                "priority": 10,
            },
            {
                "source": "authenticated_session",
                "target": "ac_idor",
                "is_chain": True,
                "preconditions": ["authenticated_session"],
                "target_agent": "ac_idor",
                "priority": 10,
            },
            {
                "source": "authenticated_session",
                "target": "ac_force_browse",
                "is_chain": True,
                "preconditions": ["authenticated_session"],
                "target_agent": "ac_force_browse",
                "priority": 9,
            },
            {
                "source": "credentials_extracted",
                "target": "bf_dictionary",
                "is_chain": True,
                "preconditions": ["credentials_extracted"],
                "target_agent": "bf_dictionary",
                "priority": 10,
            },
            # Declared but not reachable: no method agent consumes a session as
            # SQL-injection input, and no agent produces ``admin_session_obtained``.
            # Declaring them unsupported keeps the static adapter check honest
            # instead of leaving an edge that can never pass.
            {
                "source": "ac_vertical_escalation_confirmed",
                "target": "admin_session_obtained",
                "is_chain": True,
                "preconditions": ["ac_vertical_escalation_confirmed"],
                "target_agent": "sqli_union",
                "priority": 10,
                "supported": False,
                "unsupported_reason": (
                    "sqli_union consumes query input, not session material: no adapter "
                    "branch maps an escalated session onto SQL injection"
                ),
            },
            {
                "source": "admin_session_obtained",
                "target": "sqli_union",
                "is_chain": True,
                "preconditions": ["admin_session_obtained"],
                "target_agent": "sqli_union",
                "priority": 10,
                "supported": False,
                "unsupported_reason": (
                    "no method agent produces the admin_session_obtained outcome, so the "
                    "edge has no source that can ever be proved"
                ),
            },
        ]

        for raw in transitions:
            normalized = self._normalize_transition(raw)
            self.graph.add_edge(
                normalized.source,
                normalized.target,
                is_chain=normalized.is_chain,
                preconditions=list(normalized.preconditions),
                target_agent=normalized.target_agent,
                priority=normalized.priority,
                supported=normalized.supported,
                unsupported_reason=normalized.unsupported_reason,
            )

    def _validate_graph(self) -> None:
        """Validates AKG structural invariants after graph construction."""
        self._validate_chain_metadata()
        self._validate_preconditions_known()
        self._validate_chain_agents()
        self._validate_high_impact_nodes_exist()
        self._validate_agent_kg_node_mappings()
        self._validate_payload_profiles()

    def _validate_chain_metadata(self) -> None:
        for source, target, meta in self.graph.edges(data=True):
            if not bool(meta.get("is_chain", False)):
                continue
            if "preconditions" not in meta:
                raise AKGValidationError(
                    f"Chain edge {source}->{target} missing preconditions",
                    invariant="chain_metadata",
                    repair=(
                        "add preconditions=[...] to this transition in "
                        "AttackKnowledgeGraph._build_graph"
                    ),
                )
            preconditions = meta.get("preconditions")
            if not isinstance(preconditions, list) or not all(isinstance(item, str) for item in preconditions):
                raise AKGValidationError(
                    f"Chain edge {source}->{target} has invalid preconditions",
                    invariant="chain_metadata",
                    repair="use a list of AKG node IDs for the edge preconditions",
                )
            if not meta.get("target_agent"):
                raise AKGValidationError(
                    f"Chain edge {source}->{target} missing target_agent",
                    invariant="chain_metadata",
                    repair="set target_agent to an in-scope static method agent",
                )

    def _validate_preconditions_known(self) -> None:
        allowed = set(self.graph.nodes)
        for source, target, meta in self.graph.edges(data=True):
            for required in meta.get("preconditions", []):
                if required not in allowed:
                    raise AKGValidationError(
                        f"Edge {source}->{target} has unknown precondition: {required}",
                        invariant="known_preconditions",
                        repair=(
                            f"add node {required!r} to the static AKG or correct the "
                            f"precondition on edge {source}->{target}"
                        ),
                    )

    def _validate_chain_agents(self) -> None:
        for source, target, meta in self.graph.edges(data=True):
            if not meta.get("is_chain"):
                continue
            agent = meta.get("target_agent")
            if agent not in ALL_METHOD_AGENTS or (target in ALL_METHOD_AGENTS and target != agent):
                raise AKGValidationError(
                    f"Chain edge {source}->{target} has invalid target_agent: {agent!r}",
                    invariant="chain_agent",
                    repair="use the registered static method matching the destination node",
                )

    def _validate_high_impact_nodes_exist(self) -> None:
        missing = [node for node in self.HIGH_IMPACT_OUTCOMES if node not in self.graph]
        if missing:
            raise AKGValidationError(
                f"Missing high-impact outcomes in graph: {missing}",
                invariant="required_outcomes",
                repair="restore the missing outcome nodes in AttackKnowledgeGraph._build_graph",
            )

    def _validate_agent_kg_node_mappings(self) -> None:
        """Validate that every MODULE_TO_KG_NODE value for method agents
        exists as a node in the AKG graph.

        This prevents the class of bug where an agent maps to a confirmed
        node that doesn't exist in the graph (e.g., blind_sqli_confirmed
        before Stage 9C fix), causing silent chain lookup failures.
        """
        graph_nodes = set(self.graph.nodes)
        for agent in ALL_METHOD_AGENTS:
            kg_node = MODULE_TO_KG_NODE.get(agent)
            if kg_node is None:
                raise AKGValidationError(
                    f"MODULE_TO_KG_NODE missing mapping for {agent!r}",
                    invariant="agent_node_mapping",
                    repair="map every registered method to its static confirmed node",
                )
            if kg_node not in graph_nodes:
                raise AKGValidationError(
                    f"MODULE_TO_KG_NODE[{agent!r}] maps to {kg_node!r} "
                    f"which does not exist in the AKG graph",
                    invariant="agent_node_mapping",
                    repair=(
                        "align core.state.MODULE_TO_KG_NODE with a confirmed node "
                        "defined by AttackKnowledgeGraph._build_graph"
                    ),
                )

    def _validate_payload_profiles(self) -> None:
        required = {
            "seed_payload_refs",
            "allowed_mutation_types",
            "forbidden_mutation_types",
            "validation_rules",
            "expected_success_signals",
            "target_params",
            "max_generated_candidates",
            "max_total_candidates",
            "payload_budget",
            "output_schema",
            "provenance_required",
        }
        for method in ALL_METHOD_AGENTS:
            if method not in self.graph:
                raise AKGValidationError(
                    f"Method node {method} is missing from the graph",
                    invariant="payload_profiles",
                    repair="restore the method node and attach its payload profile",
                )
            profile = self.graph.nodes[method].get("payload_profile")
            if not isinstance(profile, dict):
                raise AKGValidationError(
                    f"Method node {method} missing payload_profile",
                    invariant="payload_profiles",
                    repair="define the method in _attach_payload_profiles",
                )
            missing = required - set(profile)
            if missing:
                raise AKGValidationError(
                    f"Method node {method} payload_profile missing keys: {sorted(missing)}",
                    invariant="payload_profiles",
                    repair="add every listed key to the method's static payload profile",
                )
            if not profile.get("seed_payload_refs") or not profile.get("expected_success_signals"):
                raise AKGValidationError(
                    f"Method node {method} has incomplete payload_profile",
                    invariant="payload_profiles",
                    repair="provide non-empty seed_payload_refs and expected_success_signals",
                )

    def get_viable_methods(self, surface: str, observations: dict) -> list[str]:
        """Return methods whose prerequisites are currently proved true.

        Accepts the tri-state ``precondition_status`` view (``"true"``) and the
        legacy boolean view. Unknown, false, and missing evidence are never
        treated as satisfied.
        """
        methods = METHODS_BY_SURFACE.get(surface, [])
        viable = []
        for method in methods:
            preconditions = self.METHOD_PRECONDITIONS.get(method, [])
            if all(observations.get(p) is True or observations.get(p) == "true"
                   for p in preconditions):
                viable.append(method)
        return viable

    def get_payload_profile(self, method_node: str) -> dict:
        """Returns the AKG payload profile associated with a method node."""
        if method_node not in self.graph:
            return {}
        profile = self.graph.nodes[method_node].get("payload_profile", {})
        return deepcopy(profile) if isinstance(profile, dict) else {}

    def goal_frontier(self, task_spec: dict, method_observations: dict, known_nodes: set[str]) -> list[dict]:
        """Static guidance towards the declared goal; unknown gates stay unknown.

        This does not mutate topology, activate fixture answers, or authorize an
        exploit. Eligibility remains with measured method preconditions.
        """
        scope = task_spec.get("scope", {})
        goal = task_spec.get("objective", {}).get("goal_node") or task_spec.get("chain", {}).get("destination_goal")
        methods = scope.get("methods", [])
        rows = []
        for method in methods:
            if method not in self.graph:
                continue
            observations = method_observations.get(method, {})
            if not isinstance(observations, dict):
                observations = {}
            prerequisites = self.METHOD_PRECONDITIONS.get(method, [])
            unknown = [p for p in prerequisites if not (observations.get(p) is True or observations.get(p) is False
                       or observations.get(p) in ("true", "false"))]
            false = [p for p in prerequisites if observations.get(p) is False or observations.get(p) == "false"]
            distance = None
            if goal in self.graph:
                try:
                    supported = nx.subgraph_view(self.graph, filter_edge=lambda a, b: bool(self.graph.edges[a, b].get("supported", True)))
                    distance = nx.shortest_path_length(supported, method, goal)
                except nx.NetworkXNoPath:
                    pass
            rows.append({"method": method, "unknown_prerequisites": unknown,
                         "false_prerequisites": false, "execution_eligible": not unknown and not false,
                         "goal_distance": distance,
                         "confirmed": MODULE_TO_KG_NODE.get(method) in known_nodes})
        return sorted(rows, key=lambda row: (row["confirmed"], bool(row["false_prerequisites"]),
                      row["goal_distance"] is None, row["goal_distance"] or 0, row["method"]))

    def get_next_actions(self, node: str) -> list[dict]:
        """Returns AKG successor nodes for the provided graph node."""
        if node not in self.graph:
            return []
        actions: list[tuple[int, dict]] = []
        for _, target, meta in self.graph.out_edges(node, data=True):
            actions.append((
                int(meta.get("priority", 100)),
                {
                    "source": node,
                    "target": target,
                    "is_chain": bool(meta.get("is_chain", False)),
                    "preconditions": list(meta.get("preconditions", [])),
                    "target_agent": meta.get("target_agent"),
                    "priority": int(meta.get("priority", 100)),
                    "supported": bool(meta.get("supported", True)),
                    "unsupported_reason": meta.get("unsupported_reason"),
                },
            ))
        ordered = sorted(actions, key=lambda item: (item[0], item[1]["target"], item[1]["target_agent"] or ""))
        return [action for _, action in ordered]


@lru_cache(maxsize=1)
def get_attack_knowledge_graph() -> AttackKnowledgeGraph:
    """Reuse the prevalidated static topology; callers receive copied profiles."""
    kg = AttackKnowledgeGraph()
    nx.freeze(kg.graph)
    return kg
