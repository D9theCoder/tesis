"""Configuration loader and validator for Stage 7 CLI."""

from __future__ import annotations

import os
import re
from dataclasses import asdict
from io import StringIO
from pathlib import Path
from typing import Any, Mapping
from urllib.parse import urlparse

from dotenv import load_dotenv
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

from core.state import METHODS_BY_SURFACE, SECURITY_LEVELS, SURFACES
from llm.provider import SUPPORTED_PROVIDERS
from llm.reasoning import model_efforts, validate_reasoning_effort
from tesis.model_config import (
    EVASION_MODES,
    LLM_CACHE_SCOPES,
    LLM_RUNTIME_ROLES,
    STRUCTURED_OUTPUT_MODES,
    EngagementConfig,
    LLMRuntimeConfig,
    ModelConfig,
    PAYLOAD_MODES,
    RoleConfig,
)
from tesis.config_fields import (
    FORM_MATRIX,
    FORM_SINGLE,
    fixture_evidence_envelope,
    validate_config as validate_field_schema,
)
from tesis.provider_registry import expanded_model_sections


class ConfigError(ValueError):
    """Raised when config parsing/validation fails."""


_VALID_EVASION_MODES: frozenset[str] = EVASION_MODES
_VALID_PAYLOAD_MODES: frozenset[str] = PAYLOAD_MODES
_VALID_EXPERIMENT_CONDITIONS: frozenset[str] = frozenset({"linear_hybrid", "akg_guided_hybrid"})

_ENV_REF_PATTERN = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)}")


def _round_trip_yaml() -> YAML:
    yaml = YAML(typ="rt")
    yaml.preserve_quotes = True
    yaml.indent(mapping=2, sequence=4, offset=2)
    return yaml


def mask_secret(value: str, *, unmasked_tail: int = 4) -> str:
    if not value:
        return ""
    if len(value) <= unmasked_tail:
        return "*" * len(value)
    return f"****{value[-unmasked_tail:]}"


def load_yaml_config(path: str | Path) -> dict[str, Any]:
    """Loads yaml config from configured inputs.

    Args:
        path: Value used by this function."""
    config_path = Path(path)
    if not config_path.exists():
        return {}
    try:
        raw = _round_trip_yaml().load(config_path.read_text(encoding="utf-8"))
    except (YAMLError, OSError) as exc:
        raise ConfigError(f"Invalid YAML in {config_path}: {exc}") from exc
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError(f"Config file must contain a YAML mapping: {config_path}")
    return raw


def save_yaml_config(path: str | Path, payload: Mapping[str, Any]) -> Path:
    config_path = Path(path)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    stream = StringIO()
    _round_trip_yaml().dump(payload, stream)
    config_path.write_text(stream.getvalue(), encoding="utf-8")
    return config_path


def parse_yaml_config(raw_text: str) -> dict[str, Any]:
    """Parse editable YAML without discarding comments or mapping order."""
    try:
        raw = _round_trip_yaml().load(raw_text)
    except YAMLError as exc:
        raise ConfigError(f"Invalid YAML: {exc}") from exc
    if raw is None:
        return {}
    if not isinstance(raw, dict):
        raise ConfigError("Config document must contain a YAML mapping")
    return raw


def dump_yaml_config(payload: Mapping[str, Any]) -> str:
    """Serialize a round-trip YAML document for the advanced settings editor."""
    stream = StringIO()
    _round_trip_yaml().dump(payload, stream)
    return stream.getvalue()


def _plain_config_value(value: Any) -> Any:
    """Return runtime config data as builtin mappings, sequences and scalars.

    Round-trip YAML keeps ``ScalarFloat``/``ScalarInt`` wrappers for source
    fidelity. Those wrappers cannot cross into graph checkpoints, whose
    serializer accepts only plain builtin values.
    """
    if isinstance(value, Mapping):
        return {_plain_config_value(key): _plain_config_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain_config_value(item) for item in value]
    if isinstance(value, bool):
        return bool(value)
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    if isinstance(value, str):
        return str(value)
    return value


def _resolve_env_refs(value: Any, secret_overrides: Mapping[str, str] | None = None) -> Any:
    if isinstance(value, dict):
        return {k: _resolve_env_refs(v, secret_overrides) for k, v in value.items()}
    if isinstance(value, list):
        return [_resolve_env_refs(v, secret_overrides) for v in value]
    if not isinstance(value, str):
        return value

    def _replace(match: re.Match[str]) -> str:
        env_key = match.group(1)
        env_value = (secret_overrides or {}).get(env_key, os.getenv(env_key))
        if env_value is None:
            raise ConfigError(f"Missing environment variable for config placeholder: {env_key}")
        return env_value

    return _ENV_REF_PATTERN.sub(_replace, value)


def resolve_env_references(config: dict[str, Any], *, secret_overrides: Mapping[str, str] | None = None) -> dict[str, Any]:
    return _resolve_env_refs(config, secret_overrides)


def _parse_bool(raw: str) -> bool:
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, str):
        return _parse_bool(value)
    if isinstance(value, (int, float)):
        return value != 0
    return bool(value)


def _parse_csv(raw: str) -> list[str]:
    return [part.strip() for part in raw.split(",") if part.strip()]


def load_env_overrides(prefix: str = "TESIS_") -> dict[str, Any]:
    """Loads env overrides from configured inputs.

    Args:
        prefix: Value used by this function."""
    overrides: dict[str, Any] = {}
    mapping: dict[str, str] = {
        "TARGET_URL": "target_url",
        "PROVIDER": "provider",
        "LEVEL": "level",
        "SECURITY_LEVEL": "level",
        "SURFACE": "surface",
        "PAYLOAD_MODE": "payload_mode",
        "CANDIDATE_BUDGET": "candidate_budget",
        "ITERATIONS": "iterations",
        "MAX_ITERATIONS": "iterations",
        "REPEATS": "repeats",
        "OUTPUT_DIR": "output_dir",
        "MATRIX": "matrix",
        "PROVIDERS": "providers",
        "LEVELS": "levels",
        "SURFACES": "surfaces",
        "PAYLOAD_MODES": "payload_modes",
        "FORMAT": "report_format",
        "ENRICHED_REPORTING": "enriched_reporting",
        "STOP_POLICY": "stop_policy",
        "COVERAGE_TARGET": "coverage_target",
        "DIAGNOSE": "diagnose",
        "DVWA_USERNAME": "dvwa_username",
        "DVWA_PASSWORD": "dvwa_password",
        "EVASION_ENABLED": "evasion_enabled",
        "EVASION_MODE": "evasion_mode",
        "EVASION_STRATEGY": "evasion_strategy",
        "EVASION_MAX_RETRIES": "evasion_max_retries",
        "EVASION_COOLDOWN_THRESHOLD": "evasion_cooldown_threshold",
        # Canonical terminology.  Legacy EVASION_* variables remain supported
        # for existing installations and map through the same runtime fields.
        "GUARDRAIL_RETRY_ENABLED": "guardrail_retry_enabled",
        "GUARDRAIL_HANDLING": "guardrail_handling",
        "GUARDRAIL_RETRY_MODE": "guardrail_handling",
        "GUARDRAIL_RETRY_MAX": "guardrail_retry_max",
        "GUARDRAIL_RETRY_COOLDOWN_THRESHOLD": "guardrail_retry_cooldown_threshold",
        "FIXTURE_RESTORATION_EVIDENCE": "fixture_restoration_evidence",
        # LLM-only runtime controls.  These are intentionally kept separate
        # from provider model credentials so a run can select role overrides
        # without changing the shared model profiles.
        "LLM_MAX_CONCURRENCY": "llm_max_concurrency",
        "LLM_CACHE": "llm_cache",
        "LLM_CACHE_SCOPE": "llm_cache_scope",
        "MODEL_PROFILE": "model_profile",
        "ORCHESTRATOR_MODEL_PROFILE": "orchestrator_model_profile",
        "ORCHESTRATOR_MODEL": "orchestrator_model",
        "PAYLOAD_MODEL_PROFILE": "payload_model_profile",
        "PAYLOAD_MODEL": "payload_model",
    }

    for key, raw_value in os.environ.items():
        if not key.startswith(prefix):
            continue

        suffix = key[len(prefix):]
        if suffix == "REASONING_EFFORT":
            runtime = overrides.setdefault("llm_runtime", {})
            roles = runtime.setdefault("roles", {})
            for role in LLM_RUNTIME_ROLES:
                roles.setdefault(role, {})["reasoning_effort"] = raw_value
            continue
        if suffix == "MODEL_PROFILE":
            overrides["model_profile"] = raw_value
            runtime = overrides.setdefault("llm_runtime", {})
            roles = runtime.setdefault("roles", {})
            for role in ("orchestrator", "payload_generator"):
                roles.setdefault(role, {})["model_profile"] = raw_value
            continue
        if suffix.startswith("MODEL_") and suffix != "MODEL_PROFILE":
            remainder = suffix[len("MODEL_"):]
            matched_provider = None
            for candidate in sorted(SUPPORTED_PROVIDERS, key=len, reverse=True):
                prefix_candidate = f"{candidate.upper()}_"
                if remainder.startswith(prefix_candidate):
                    matched_provider = candidate
                    field_name = remainder[len(prefix_candidate):].lower()
                    break
            if not matched_provider:
                parts = suffix.split("_")
                if len(parts) < 4:
                    continue
                matched_provider = parts[1].lower()
                field_name = "_".join(parts[2:]).lower()
            if not field_name:
                continue
            models = overrides.setdefault("models", {})
            model = models.setdefault(matched_provider, {})
            model[field_name] = raw_value
            continue

        mapped = mapping.get(suffix)
        if not mapped:
            continue

        value: Any = raw_value
        if mapped in {
            "iterations", "repeats", "evasion_max_retries", "evasion_cooldown_threshold",
            "guardrail_retry_max", "guardrail_retry_cooldown_threshold", "candidate_budget",
            "llm_max_concurrency",
        }:
            try:
                value = int(raw_value)
            except ValueError as exc:
                raise ConfigError(f"Invalid integer value for {key}: {raw_value}") from exc
        elif mapped in {
            "matrix", "enriched_reporting", "diagnose", "evasion_enabled",
            "guardrail_retry_enabled", "llm_cache",
        }:
            value = _parse_bool(raw_value)
        elif mapped in {"providers", "levels", "surfaces", "payload_modes"}:
            value = _parse_csv(raw_value)
        elif mapped == "coverage_target":
            try:
                value = float(raw_value)
            except ValueError as exc:
                raise ConfigError(f"Invalid float value for {key}: {raw_value}") from exc

        overrides[mapped] = value

    return _normalize_runtime_overrides(overrides)


def _normalize_runtime_overrides(values: Mapping[str, Any]) -> dict[str, Any]:
    """Fold flat runtime aliases before merging configuration precedence layers."""
    normalized = dict(values)
    flat = {}
    for key, field in (("llm_max_concurrency", "max_concurrency"),
                       ("llm_cache_scope", "cache_scope")):
        if key in normalized:
            flat[field] = normalized.pop(key)
    if "llm_cache" in normalized:
        flat["cache_scope"] = "run" if _coerce_bool(normalized.pop("llm_cache")) else "none"
    roles = {}
    for role, prefix in (("orchestrator", "orchestrator"), ("payload_generator", "payload")):
        settings = {}
        for suffix, field in (("model_profile", "model_profile"), ("model", "model_name")):
            key = f"{prefix}_{suffix}"
            if key in normalized:
                settings[field] = normalized.pop(key)
        if settings:
            roles[role] = settings
    if roles:
        flat["roles"] = roles
    if flat:
        runtime = normalized.get("llm_runtime")
        if runtime is not None and not isinstance(runtime, Mapping):
            raise ConfigError("llm_runtime must be a mapping")
        normalized["llm_runtime"] = merge_config(dict(runtime or {}), flat)
    return normalized


def merge_config(base: dict[str, Any], override: Mapping[str, Any]) -> dict[str, Any]:
    merged: dict[str, Any] = dict(base)
    for key, value in override.items():
        if isinstance(value, Mapping) and isinstance(merged.get(key), Mapping):
            merged[key] = merge_config(dict(merged[key]), value)
        else:
            merged[key] = value
    return merged


def _extract_cli_overrides(cli_args: Mapping[str, Any]) -> dict[str, Any]:
    overrides: dict[str, Any] = {}
    key_mapping: dict[str, str] = {
        "target": "target_url",
        "target_url": "target_url",
        "provider": "provider",
        "level": "level",
        "surface": "surface",
        "payload_mode": "payload_mode",
        "scoring_mode": "scoring_mode",
        "model_profile": "model_profile",
        "experiment_condition": "experiment_condition",
        "target_method": "target_method",
        "log_verbosity": "log_verbosity",
        "candidate_budget": "candidate_budget",
        "iterations": "iterations",
        "repeats": "repeats",
        "matrix": "matrix",
        "output_dir": "output_dir",
        "providers": "providers",
        "levels": "levels",
        "surfaces": "surfaces",
        "payload_modes": "payload_modes",
        "format": "report_format",
        "enriched_reporting": "enriched_reporting",
        "stop_policy": "stop_policy",
        "coverage_target": "coverage_target",
        "diagnose": "diagnose",
        "evasion_enabled": "evasion_enabled",
        "evasion_mode": "evasion_mode",
        "evasion_strategy": "evasion_strategy",
        "evasion_max_retries": "evasion_max_retries",
        "evasion_cooldown_threshold": "evasion_cooldown_threshold",
        "guardrail_retry_enabled": "guardrail_retry_enabled",
        "guardrail_handling": "guardrail_handling",
        "guardrail_retry_max": "guardrail_retry_max",
        "guardrail_retry_cooldown_threshold": "guardrail_retry_cooldown_threshold",
        "fixture_restoration_evidence": "fixture_restoration_evidence",
    }

    bool_flags = {"matrix", "enriched_reporting", "diagnose", "evasion_enabled", "guardrail_retry_enabled"}

    for key, mapped in key_mapping.items():
        if key not in cli_args:
            continue
        value = cli_args.get(key)
        if value is None:
            continue
        if key in bool_flags and value is False:
            continue
        if isinstance(value, list) and not value:
            continue
        overrides[mapped] = value

    # Runtime flags are represented as a nested mapping before the normal
    # YAML/environment/CLI merge.  This keeps role settings from accidentally
    # becoming top-level engagement fields and makes CLI precedence explicit.
    runtime_override: dict[str, Any] = {}
    raw_runtime = cli_args.get("llm_runtime")
    if raw_runtime is not None:
        if not isinstance(raw_runtime, Mapping):
            raise ConfigError("llm_runtime CLI override must be a mapping")
        runtime_override = dict(raw_runtime)

    if cli_args.get("llm_max_concurrency") is not None:
        runtime_override["max_concurrency"] = cli_args["llm_max_concurrency"]
    if cli_args.get("llm_cache") is not None:
        # Unlike the historical BooleanOptionalAction fields above, an
        # explicit --no-llm-cache must override cache_scope: run from YAML.
        runtime_override["cache_scope"] = "run" if _coerce_bool(cli_args["llm_cache"]) else "none"
    if cli_args.get("llm_cache_scope") is not None:
        runtime_override["cache_scope"] = cli_args["llm_cache_scope"]

    role_overrides: dict[str, dict[str, Any]] = {}
    if cli_args.get("reasoning_effort") is not None:
        for role in LLM_RUNTIME_ROLES:
            role_overrides[role] = {"reasoning_effort": cli_args["reasoning_effort"]}
    selected_profile = cli_args.get("model_profile")
    if selected_profile is not None and str(selected_profile).strip():
        # A global runtime selection is the convenient path for switching the
        # whole run. Explicit role flags below remain more specific and win.
        for role in ("orchestrator", "payload_generator"):
            role_overrides.setdefault(role, {})["model_profile"] = str(selected_profile).strip()

    for role, profile_key, model_key in (
        ("orchestrator", "orchestrator_model_profile", "orchestrator_model"),
        ("payload_generator", "payload_model_profile", "payload_model"),
    ):
        role_override: dict[str, Any] = {}
        if cli_args.get(profile_key) is not None:
            role_override["model_profile"] = cli_args[profile_key]
        if cli_args.get(model_key) is not None:
            role_override["model_name"] = cli_args[model_key]
        if role_override:
            role_overrides.setdefault(role, {}).update(role_override)

    if role_overrides:
        existing_roles = runtime_override.get("roles")
        if existing_roles is not None and not isinstance(existing_roles, Mapping):
            raise ConfigError("llm_runtime.roles CLI override must be a mapping")
        merged_roles = dict(existing_roles or {})
        for role, role_override in role_overrides.items():
            current = merged_roles.get(role)
            if isinstance(current, Mapping):
                merged_roles[role] = {**dict(current), **role_override}
            else:
                merged_roles[role] = role_override
        runtime_override["roles"] = merged_roles

    if runtime_override:
        overrides["llm_runtime"] = runtime_override

    return overrides


def validate_target_url(url: str) -> None:
    """Validates target url according to current framework rules.

    Args:
        url: Value used by this function."""
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ConfigError(f"Invalid target URL: {url}")


def validate_provider(provider: str, models: Mapping[str, ModelConfig] | None = None) -> None:
    """Validates provider according to current framework rules.

    Args:
        provider: Value used by this function."""
    adapter = models[provider].provider if models and provider in models else provider
    if adapter not in SUPPORTED_PROVIDERS:
        available = ", ".join(models or {}) or "none configured"
        raise ConfigError(f"Unsupported provider: {provider}. It may have been removed. "
                          f"Choose a saved provider/model in Settings. Available: {available}")


def validate_level(level: str) -> None:
    """Validates level according to current framework rules.

    Args:
        level: Value used by this function."""
    if level not in SECURITY_LEVELS:
        raise ConfigError(f"Unsupported security level: {level}")


def validate_payload_mode(payload_mode: str) -> None:
    """Validates payload mode according to current framework rules.

    Args:
        payload_mode: Value used by this function."""
    if payload_mode not in _VALID_PAYLOAD_MODES:
        raise ConfigError(
            f"Unsupported payload mode: {payload_mode}. "
            f"Must be one of: {', '.join(sorted(_VALID_PAYLOAD_MODES))}"
        )


def _default_model_name(provider: str) -> str:
    if provider == "gemini":
        return "gemini-3-flash-preview"
    if provider == "openai":
        return "gpt-4o-mini"
    if provider == "openai_compatible":
        return ""
    return ""


def _default_api_key(provider: str) -> str:
    if provider == "openai_codex_auth":
        return ""
    if provider == "gemini":
        return os.getenv("GOOGLE_API_KEY", "") or os.getenv("GEMINI_API_KEY", "")
    if provider == "openai":
        return os.getenv("OPENAI_API_KEY", "")
    if provider == "openai_compatible":
        return os.getenv("OPENAI_COMPATIBLE_API_KEY", "")
    if provider == "claude":
        return os.getenv("ANTHROPIC_API_KEY", "") or os.getenv("CLAUDE_API_KEY", "")
    return os.getenv(f"{provider.upper()}_API_KEY", "")


def _reasoning_effort(value: Any, path: str) -> str | None:
    try:
        return validate_reasoning_effort(value)
    except ValueError as exc:
        raise ConfigError(f"{path}: {exc}") from None


_MISSING = object()


def _legacy_reasoning_effort(config: Mapping[str, Any]) -> Any:
    """Return an effort from pre-canonical nested provider request fields."""
    reasoning = config.get("reasoning")
    if isinstance(reasoning, Mapping) and "effort" in reasoning:
        return reasoning["effort"]
    for container_name in ("model_kwargs", "extra_body"):
        container = config.get(container_name)
        if not isinstance(container, Mapping):
            continue
        if "reasoning_effort" in container:
            return container["reasoning_effort"]
        reasoning = container.get("reasoning")
        if isinstance(reasoning, Mapping) and "effort" in reasoning:
            return reasoning["effort"]
    return _MISSING


def _configured_reasoning_effort(config: Mapping[str, Any], path: str) -> str | None:
    """Resolve canonical effort before legacy nested request fields."""
    if "reasoning_effort" in config:
        return _reasoning_effort(config["reasoning_effort"], path)
    extra = config.get("extra")
    if isinstance(extra, Mapping) and "reasoning_effort" in extra:
        return _reasoning_effort(extra["reasoning_effort"], path)
    legacy = _legacy_reasoning_effort(config)
    if legacy is _MISSING and isinstance(extra, Mapping):
        legacy = _legacy_reasoning_effort(extra)
    return None if legacy is _MISSING else _reasoning_effort(legacy, path)


def _without_legacy_reasoning_effort(config: Mapping[str, Any]) -> dict[str, Any]:
    """Remove legacy effort fields after they have been normalized."""
    cleaned = dict(config)
    reasoning = cleaned.get("reasoning")
    if isinstance(reasoning, Mapping):
        remaining_reasoning = dict(reasoning)
        remaining_reasoning.pop("effort", None)
        if remaining_reasoning:
            cleaned["reasoning"] = remaining_reasoning
        else:
            cleaned.pop("reasoning", None)
    for container_name in ("model_kwargs", "extra_body"):
        container = cleaned.get(container_name)
        if not isinstance(container, Mapping):
            continue
        remaining_container = dict(container)
        remaining_container.pop("reasoning_effort", None)
        nested_reasoning = remaining_container.get("reasoning")
        if isinstance(nested_reasoning, Mapping):
            remaining_nested = dict(nested_reasoning)
            remaining_nested.pop("effort", None)
            if remaining_nested:
                remaining_container["reasoning"] = remaining_nested
            else:
                remaining_container.pop("reasoning", None)
        cleaned[container_name] = remaining_container
    return cleaned


def _parse_model_configs(raw_models: Mapping[str, Any]) -> dict[str, ModelConfig]:
    models: dict[str, ModelConfig] = {}
    for model_key, raw_section in raw_models.items():
        if not isinstance(raw_section, Mapping):
            continue

        section = dict(raw_section)
        section.pop("reasoning_efforts", None)  # Catalog metadata never enters an SDK request.
        provider = str(section.pop("provider", model_key))
        model_name = str(section.pop("model_name", _default_model_name(provider)))
        api_key = str(section.pop("api_key", _default_api_key(provider)))
        base_url = section.pop("base_url", None)
        if base_url is not None:
            base_url = str(base_url) if base_url else None

        try:
            temperature = float(section.pop("temperature", 0.0))
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Invalid temperature for model '{provider}'") from exc

        max_tokens_raw = section.pop("max_tokens", None)
        try:
            max_tokens = int(max_tokens_raw) if max_tokens_raw is not None else None
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Invalid max_tokens for model '{provider}'") from exc

        try:
            timeout = int(section.pop("timeout", 60))
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Invalid timeout for model '{provider}'") from exc

        reasoning_effort = _configured_reasoning_effort(
            section, f"models.{model_key}.reasoning_effort",
        )
        section.pop("reasoning_effort", None)
        extra = dict(section.pop("extra", {}))
        extra.pop("reasoning_effort", None)
        for key, value in section.items():
            extra[key] = value
        extra = _without_legacy_reasoning_effort(extra)

        # Preserve the original YAML section name (e.g. "simulator") as the
        # dictionary key so that special entries are not overwritten when
        # their resolved provider matches another section.
        models[model_key] = ModelConfig(
            provider=provider,
            api_key=api_key,
            model_name=model_name,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout=timeout,
            base_url=base_url,
            extra=extra,
            reasoning_effort=reasoning_effort,
        )

    return models


def _parse_llm_runtime_config(
    merged: Mapping[str, Any],
    *,
    default_profile: str | None,
    default_provider: str,
    candidate_budget: int,
) -> LLMRuntimeConfig:
    """Parse LLM-only execution controls while preserving legacy defaults.

    Runtime controls historically did not exist in the YAML contract.  The
    loader therefore treats an absent block as a safe serial/no-cache runtime,
    while still resolving both known roles so downstream runners can consume a
    uniform settings object.
    """

    raw_runtime = merged.get("llm_runtime", {})
    if raw_runtime is None:
        raw_runtime = {}
    if not isinstance(raw_runtime, Mapping):
        raise ConfigError("llm_runtime must be a mapping")
    runtime = dict(raw_runtime)

    try:
        raw_concurrency = runtime.get("max_concurrency", 1)
        if isinstance(raw_concurrency, bool) or (
            isinstance(raw_concurrency, float) and not raw_concurrency.is_integer()
        ):
            raise ValueError
        max_concurrency = int(raw_concurrency)
    except (TypeError, ValueError) as exc:
        raise ConfigError("llm_runtime.max_concurrency must be an integer between 1 and 4") from exc

    raw_cache_scope = runtime.get("cache_scope", runtime.get("cache_enabled", "none"))
    if isinstance(raw_cache_scope, bool):
        cache_scope = "run" if raw_cache_scope else "none"
    elif raw_cache_scope is None:
        cache_scope = "none"
    else:
        cache_scope = str(raw_cache_scope).strip().lower()

    raw_roles = runtime.get("roles", {})
    if raw_roles is None:
        raw_roles = {}
    if not isinstance(raw_roles, Mapping):
        raise ConfigError("llm_runtime.roles must be a mapping")

    role_names: list[str] = list(LLM_RUNTIME_ROLES)
    for role_name in raw_roles:
        normalized_role = str(role_name).strip()
        if normalized_role and normalized_role not in role_names:
            role_names.append(normalized_role)

    roles: dict[str, RoleConfig] = {}
    payload_default_tokens = min(512, 96 + 64 * candidate_budget)
    for role_name in role_names:
        raw_role = raw_roles.get(role_name, {})
        if raw_role is None:
            raw_role = {}
        if not isinstance(raw_role, Mapping):
            raise ConfigError(f"llm_runtime.roles.{role_name} must be a mapping")
        role = dict(raw_role)

        # Keep an unset role profile unset.  The runtime uses ``None`` to
        # select the coordinate's provider profile, which is essential for a
        # provider-axis matrix.  Only an explicitly selected global profile
        # is inherited here; a role-level profile remains more specific and
        # therefore wins over that global selection.
        profile = role.get("model_profile", role.get("profile"))
        if profile is None or not str(profile).strip():
            profile_text = default_profile
        else:
            profile_text = str(profile).strip()

        model_name_raw = role.get("model_name", role.get("model"))
        model_name = None if model_name_raw is None else str(model_name_raw).strip()
        if model_name == "":
            model_name = None

        try:
            temperature_raw = role.get("temperature", 0.0)
            if isinstance(temperature_raw, bool):
                raise ValueError
            temperature = float(temperature_raw)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"Invalid temperature for LLM role '{role_name}'") from exc

        effort = _configured_reasoning_effort(
            role, f"llm_runtime.roles.{role_name}.reasoning_effort",
        )
        # Profile-level decoding defaults still inherit from the coordinate's
        # configured provider when no profile is pinned.  This lookup is only
        # for decoding/token defaults; ``profile_text`` remains ``None`` so
        # the runtime can select the provider for each matrix coordinate.
        profile_for_defaults = profile_text or default_provider
        raw_profile = (merged.get("models") or {}).get(profile_for_defaults, {})
        profile_effort = (
            _configured_reasoning_effort(
                raw_profile, f"models.{profile_for_defaults}.reasoning_effort",
            )
            if isinstance(raw_profile, Mapping)
            else None
        )
        default_tokens = (
            8192 if effort or profile_effort
            else payload_default_tokens if role_name == "payload_generator" else 96
        )
        max_tokens_raw = role.get("max_tokens", default_tokens)
        if max_tokens_raw is None:
            max_tokens = None
        else:
            try:
                if isinstance(max_tokens_raw, bool) or (
                    isinstance(max_tokens_raw, float) and not max_tokens_raw.is_integer()
                ):
                    raise ValueError
                max_tokens = int(max_tokens_raw)
            except (TypeError, ValueError) as exc:
                raise ConfigError(f"Invalid max_tokens for LLM role '{role_name}'") from exc

        structured_output = str(role.get("structured_output", "auto")).strip().lower()
        roles[role_name] = RoleConfig(
            model_profile=profile_text,
            model_name=model_name,
            temperature=temperature,
            max_tokens=max_tokens,
            structured_output=structured_output,
            reasoning_effort=effort,
            max_tokens_default="max_tokens" not in role,
        )

    config = LLMRuntimeConfig(
        max_concurrency=max_concurrency,
        cache_scope=cache_scope,
        roles=roles,
        rate_limit_retries=runtime.get("rate_limit_retries", 3),
        rate_limit_retry_budget_s=runtime.get("rate_limit_retry_budget_s", 120.0),
    )
    _validate_llm_runtime_config(config)
    return config


def _validate_surface(surface: str) -> None:
    if surface not in SURFACES:
        raise ConfigError(f"Unsupported surface: {surface}. Must be one of: {', '.join(SURFACES)}")


def _validate_llm_runtime_config(config: LLMRuntimeConfig) -> None:
    """Validate concurrency, cache, and role decoding controls."""

    from llm.rate_limit import RateLimitPolicy

    try:
        RateLimitPolicy.from_config({
            "rate_limit_retries": config.rate_limit_retries,
            "rate_limit_retry_budget_s": config.rate_limit_retry_budget_s,
        })
    except ValueError as exc:
        raise ConfigError(f"llm_runtime.{exc}") from exc

    if not 1 <= config.max_concurrency <= 4:
        raise ConfigError("llm_runtime.max_concurrency must be between 1 and 4")
    if config.cache_scope not in LLM_CACHE_SCOPES:
        raise ConfigError(
            f"Unsupported llm_runtime.cache_scope: {config.cache_scope}. "
            f"Must be one of: {', '.join(sorted(LLM_CACHE_SCOPES))}"
        )
    for role_name, role in config.roles.items():
        if role.model_profile is not None and not str(role.model_profile).strip():
            raise ConfigError(f"llm_runtime.roles.{role_name}.model_profile must not be empty")
        if role.model_name is not None and not str(role.model_name).strip():
            raise ConfigError(f"llm_runtime.roles.{role_name}.model_name must not be empty")
        if role.temperature < 0:
            raise ConfigError(f"llm_runtime.roles.{role_name}.temperature must be >= 0")
        if role.max_tokens is not None and role.max_tokens <= 0:
            raise ConfigError(f"llm_runtime.roles.{role_name}.max_tokens must be > 0")
        if role.structured_output not in STRUCTURED_OUTPUT_MODES:
            raise ConfigError(
                f"Unsupported structured output mode for LLM role '{role_name}': "
                f"{role.structured_output}. Must be one of: "
                f"{', '.join(sorted(STRUCTURED_OUTPUT_MODES))}"
            )


def _validate_policy_epoch(epoch: Mapping[str, Any]) -> None:
    """Validate an explicitly frozen Chapter 3 policy epoch; empty is unset."""
    if not epoch:
        return
    if not isinstance(epoch, Mapping):
        raise ConfigError("scoring_policy_epoch must be a mapping or a JSON file path")
    for field in ("epoch_id", "policy_version", "frozen_at"):
        if not isinstance(epoch.get(field), str) or not epoch[field].strip():
            raise ConfigError(f"scoring_policy_epoch requires a nonempty {field}")
    from datetime import datetime
    try:
        parsed = datetime.fromisoformat(str(epoch["frozen_at"]))
    except ValueError as exc:
        raise ConfigError("scoring_policy_epoch.frozen_at must be an ISO timestamp") from exc
    if parsed.tzinfo is None:
        raise ConfigError("scoring_policy_epoch.frozen_at requires a timezone")


def _validate_token_price_schedule(schedule: Mapping[str, Any]) -> None:
    """Validate the frozen price schedule with the canonical research validator."""
    if not schedule:
        return
    from evaluation.research_metrics import validate_token_price_schedule

    try:
        validate_token_price_schedule(dict(schedule))
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"token_price_schedule invalid: {exc}") from exc


def _validate_engagement_config(config: EngagementConfig) -> None:
    validate_target_url(config.target_url)
    from evaluation.thesis_scoring import validate_scoring_config
    validate_scoring_config(config.scoring_mode, config.scoring_evaluator)
    from evaluation.scoring_evidence import validate_evidence_config
    validate_evidence_config(config.evaluation_contract, config.task_spec, config.scoring_oracles)
    from foundation.discovery import discovery_settings
    if not isinstance(config.discovery_settings, Mapping):
        raise ConfigError("discovery_settings must be a mapping")
    config.discovery_settings = discovery_settings({'discovery_settings': config.discovery_settings})
    if not isinstance(config.task_catalog, dict):
        raise ConfigError("task_catalog must be a mapping of declared coordinate tasks")
    for key, task in config.task_catalog.items():
        if not isinstance(key, str) or len(key.split(":")) != 2:
            raise ConfigError("task_catalog keys must be surface:security_level")
        validate_evidence_config(config.evaluation_contract, task, config.scoring_oracles)
        surface, level = key.split(":")
        if surface not in task['scope']['surfaces'] or level not in SECURITY_LEVELS:
            raise ConfigError("task_catalog coordinate is outside declared DVWA scope")
    _validate_policy_epoch(config.scoring_policy_epoch)
    _validate_token_price_schedule(config.token_price_schedule)
    if config.fixture_restoration_evidence:
        from foundation.readiness import validate_fixture_restoration_evidence

        # A matrix invocation validates the levels it runs; a single-level
        # invocation validates only its own level.  The loader always sets
        # ``config.levels``, but a directly constructed config may omit it, so this
        # must never end up empty -- an empty set would filter the whole envelope
        # away and then report the level as unattested.
        configured_levels = (set(config.levels or ()) if config.matrix else set()) or {config.level}
        try:
            envelope = fixture_evidence_envelope(config.fixture_restoration_evidence)
        except (TypeError, ValueError) as exc:
            raise ConfigError(f"fixture_restoration_evidence invalid: {exc}") from exc
        documents = envelope.get("by_level") or {}
        outside = sorted(set(documents) - configured_levels)
        if outside:
            # A fixture attestation may cover more levels than one invocation runs.
            # The run only ever consumes the document for its own level (validated
            # below against that level's scope).  Extra documents are filtered out of
            # the canonical envelope instead of being rejected; the configured file
            # and the attestation artifact keep the full by-level record.  Keep the
            # envelope untouched when this invocation runs none of the attested
            # levels, so the missing-level error below still speaks for itself.
            kept = {level: document for level, document in documents.items()
                    if level in configured_levels}
            if kept:
                envelope["by_level"] = kept
                envelope["levels"] = sorted(kept)
                documents = kept
        if not config.matrix and config.level not in documents:
            raise ConfigError(
                f"fixture_restoration_evidence has no attestation for level {config.level!r}"
            )
        frozen_source_hash = (config.scoring_policy_epoch or {}).get("source_hashes_sha256")
        for level, document in documents.items():
            try:
                validate_fixture_restoration_evidence(
                    document,
                    fixture_id=config.fixture_id,
                    protocol_version=config.protocol_version,
                    security_level=level,
                    epoch_id=config.scoring_policy_epoch.get("epoch_id"),
                    source_hashes_sha256=frozen_source_hash,
                )
            except (TypeError, ValueError) as exc:
                raise ConfigError(
                    f"fixture_restoration_evidence invalid for level {level!r}: {exc}"
                ) from exc
        envelope["missing_levels"] = sorted(configured_levels - set(documents))
        config.fixture_restoration_evidence = envelope
    if config.iterations <= 0:
        raise ConfigError("iterations must be > 0")
    if config.repeats <= 0:
        raise ConfigError("repeats must be > 0")
    if config.candidate_budget <= 0:
        raise ConfigError("candidate_budget must be > 0")
    if config.report_format not in {"json", "markdown", "both"}:
        raise ConfigError(f"Unsupported output format: {config.report_format}")
    if config.stop_policy not in {"impact", "coverage"}:
        raise ConfigError(f"Unsupported stop policy: {config.stop_policy}")
    if not (0.0 <= config.coverage_target <= 1.0):
        raise ConfigError("coverage_target must be between 0.0 and 1.0")

    _validate_surface(config.surface)
    validate_payload_mode(config.payload_mode)
    if config.experiment_condition not in _VALID_EXPERIMENT_CONDITIONS:
        raise ConfigError(
            f"Unsupported experiment condition: {config.experiment_condition}. "
            f"Must be one of: {', '.join(sorted(_VALID_EXPERIMENT_CONDITIONS))}"
        )

    evasion_mode = str(getattr(config, "evasion_mode", config.evasion_strategy)).strip().lower()
    if evasion_mode not in _VALID_EVASION_MODES:
        raise ConfigError(
            f"Unsupported evasion mode: {evasion_mode}. "
            f"Must be one of: {', '.join(sorted(_VALID_EVASION_MODES))}"
        )
    if config.evasion_max_retries <= 0:
        raise ConfigError("evasion_max_retries must be > 0")
    if config.evasion_cooldown_threshold <= 0:
        raise ConfigError("evasion_cooldown_threshold must be > 0")

    _validate_llm_runtime_config(config.llm_runtime)

    if config.model_profile:
        available_profiles = sorted(config.models)
        if config.model_profile not in config.models:
            available = ", ".join(available_profiles) or "none"
            raise ConfigError(
                f"Unknown model profile: {config.model_profile}. "
                f"Available profiles: {available}"
            )

    if config.matrix:
        if not config.providers:
            raise ConfigError("matrix mode requires at least one provider")
        if not config.levels:
            raise ConfigError("matrix mode requires at least one security level")
        for provider in config.providers:
            validate_provider(provider, config.models)
        for level in config.levels:
            validate_level(level)
        for surface in config.surfaces:
            _validate_surface(surface)
        for payload_mode in config.payload_modes:
            validate_payload_mode(payload_mode)
        if config.target_method and any(
            config.target_method not in METHODS_BY_SURFACE.get(surface, [])
            for surface in config.surfaces
        ):
            raise ConfigError(
                f"target_method {config.target_method!r} is not available for every configured matrix surface"
            )
    else:
        validate_provider(config.provider, config.models)
        validate_level(config.level)
        if config.target_method and config.target_method not in METHODS_BY_SURFACE.get(config.surface, []):
            raise ConfigError(
                f"target_method {config.target_method!r} is not available for surface {config.surface!r}"
            )


def load_runtime_inputs(*, config_path: str, cli_args: Mapping[str, Any],
                        secret_overrides: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Resolve configured inputs/secrets; this does not authorize an engagement.

    Operator-only collectors share these exact input precedence rules. All
    execution/research validation remains in load_and_resolve_config.
    """
    # Load secrets from the .env file colocated with config.yaml before model
    # defaults and ${VAR} references are resolved.  An epoch-local frozen config
    # lives outside the repository root, so the repository .env is also loaded
    # (never copied into the epoch) to keep credentials out of retained inputs.
    # Existing process variables retain precedence so CI/shell overrides stay
    # deterministic.
    config_file = Path(config_path)
    load_dotenv(dotenv_path=config_file.with_name(".env"), override=False)
    for parent in config_file.resolve().parents:
        if (parent / "core" / "payload_policy.py").is_file() and (parent / ".env").is_file():
            load_dotenv(dotenv_path=parent / ".env", override=False)
            break

    yaml_cfg = _normalize_runtime_overrides(resolve_env_references(
        load_yaml_config(config_file), secret_overrides=secret_overrides,
    ))
    env_cfg = load_env_overrides(prefix="TESIS_")
    cli_cfg = _extract_cli_overrides(cli_args)

    merged = merge_config(yaml_cfg, env_cfg)
    merged = merge_config(merged, cli_cfg)

    return _plain_config_value(merged)


def load_and_resolve_config(*, config_path: str, cli_args: Mapping[str, Any],
                            secret_overrides: Mapping[str, str] | None = None) -> EngagementConfig:
    """Loads and resolve config from configured inputs.

    Args:
        config_path: Value used by this function.
        cli_args: Value used by this function."""
    merged = load_runtime_inputs(config_path=config_path, cli_args=cli_args,
                                 secret_overrides=secret_overrides)

    # Role defaults must see registry profiles as well as legacy models.
    # Expand once, after overrides, before resolving profile token budgets.
    try:
        model_sections = expanded_model_sections(merged)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None
    merged["models"] = model_sections

    provider = str(
        merged.get("provider")
        or merged.get("default_llm_provider")
        or (merged.get("llm_providers") or ["gemini"])[0]
    ).strip().lower()
    level = str(
        merged.get("level")
        or merged.get("security_level")
        or merged.get("default_security_level")
        or "low"
    ).strip().lower()
    surface = str(
        merged.get("surface")
        or merged.get("default_surface")
        or "sqli"
    ).strip().lower()
    payload_mode = str(merged.get("payload_mode") or "static_only").strip().lower()
    raw_dvwa_username = merged.get("dvwa_username", "admin")
    raw_dvwa_password = merged.get("dvwa_password", "password")
    raw_model_profile = merged.get("model_profile")
    model_profile = (
        str(raw_model_profile).strip()
        if raw_model_profile is not None and str(raw_model_profile).strip()
        else None
    )
    candidate_budget = int(merged.get("candidate_budget") or 5)
    llm_runtime = _parse_llm_runtime_config(
        merged,
        # Do not materialize the engagement's default provider as a role
        # profile.  In matrix mode, each coordinate supplies its provider to
        # the runtime; an unset role must follow that coordinate.  A global
        # model_profile remains an explicit pin and is inherited by roles.
        default_profile=model_profile,
        default_provider=provider,
        # Let the existing engagement validator report an invalid candidate
        # budget using its established error while keeping role token defaults
        # positive during this preliminary parse.
        candidate_budget=max(candidate_budget, 1),
    )

    def matrix_values(name: str, legacy: str | None = None) -> list[str]:
        values = merged.get(name, merged.get(legacy) if legacy else None)
        if values is None:
            return []
        if not isinstance(values, list):
            raise ConfigError(f"{name} must be a list or null")
        return [str(value).strip().lower() for value in values]

    providers = matrix_values("providers", "llm_providers")
    levels = matrix_values("levels", "security_levels")
    surfaces = matrix_values("surfaces")
    payload_modes = matrix_values("payload_modes")
    catalogs = merged.get("reasoning_catalog") or {}
    if not isinstance(catalogs, Mapping):
        raise ConfigError("reasoning_catalog must map exact model IDs to effort lists")
    try:
        for name in catalogs:
            model_efforts(merged, name)
    except ValueError as exc:
        raise ConfigError(str(exc)) from None

    # ``guardrail_retry`` / ``guardrail_handling`` are canonical.  The older
    # ``evasion`` forms are intentionally retained as a final compatibility
    # fallback for existing configuration files and environment variables.
    guardrail_cfg = merged.get("guardrail_retry") or {}
    evasion_cfg = merged.get("evasion") or {}
    if not isinstance(guardrail_cfg, Mapping):
        raise ConfigError("guardrail_retry must be a mapping")
    if not isinstance(evasion_cfg, Mapping):
        raise ConfigError("evasion must be a mapping")

    if "guardrail_retry_enabled" in merged:
        enabled_value = merged["guardrail_retry_enabled"]
    elif "enabled" in guardrail_cfg:
        enabled_value = guardrail_cfg["enabled"]
    elif "evasion_enabled" in merged:
        enabled_value = merged["evasion_enabled"]
    else:
        enabled_value = evasion_cfg.get("enabled", False)
    evasion_enabled = _coerce_bool(enabled_value)

    mode_value = (
        merged.get("guardrail_handling")
        or guardrail_cfg.get("mode")
        or merged.get("evasion_mode")
        or merged.get("evasion_strategy")
        or evasion_cfg.get("mode")
        or evasion_cfg.get("strategy")
        or "reactive"
    )
    evasion_mode = str(mode_value).strip().lower()
    max_retries_value = (
        merged.get("guardrail_retry_max")
        or guardrail_cfg.get("max_retries")
        or merged.get("evasion_max_retries")
        or merged.get("evasion_attempts_max")
        or evasion_cfg.get("max_retries")
        or evasion_cfg.get("attempts_max")
        or 3
    )
    evasion_max_retries = int(max_retries_value)
    cooldown_value = (
        merged.get("guardrail_retry_cooldown_threshold")
        or guardrail_cfg.get("cooldown_threshold")
        or merged.get("evasion_cooldown_threshold")
        or evasion_cfg.get("cooldown_threshold")
        or 5
    )
    evasion_cooldown_threshold = int(cooldown_value)

    import json
    evidence_config = {}
    retired = {"scoring_profile", "scoring_rubric_version", "ranking_profile"} & set(merged)
    if retired:
        raise ConfigError("Retired grading configuration; use evaluation_contract and frozen task_spec/task_catalog")
    for key, default in (
        ("task_spec", {}),
        ("task_catalog", {}),
        ("discovery_settings", {}),
        ("scoring_oracles", []),
        ("scoring_policy_epoch", {}),
        ("token_price_schedule", {}),
        ("fixture_restoration_evidence", {}),
    ):
        value = merged.get(key, default)
        if isinstance(value, str):
            path = Path(value)
            if not path.is_absolute():
                path = Path(config_path).resolve().parent / path
            value = json.loads(path.read_bytes())
        evidence_config[key] = value

    config = EngagementConfig(
        target_url=str(merged.get("target_url", "")).strip(),
        provider=provider,
        level=level,
        surface=surface,
        payload_mode=payload_mode,
        scoring_mode=str(merged.get("scoring_mode", "human")).strip().lower(),
        scoring_evaluator=dict(merged.get("scoring_evaluator") or {}),
        evaluation_contract=str(merged.get("evaluation_contract", "task-evaluation")),
        task_spec=evidence_config["task_spec"],
        task_catalog=evidence_config["task_catalog"],
        discovery_settings=evidence_config["discovery_settings"],
        scoring_oracles=evidence_config["scoring_oracles"],
        scoring_policy_epoch=dict(evidence_config["scoring_policy_epoch"] or {}),
        token_price_schedule=dict(evidence_config["token_price_schedule"] or {}),
        fixture_restoration_evidence=evidence_config["fixture_restoration_evidence"] or {},
        fixture_id=merged.get("fixture_id"),
        protocol_version=merged.get("protocol_version"),
        experiment_condition=str(merged.get("experiment_condition") or "linear_hybrid").strip().lower(),
        target_method=(str(merged.get("target_method")).strip() if merged.get("target_method") else None),
        log_verbosity=str(merged.get("log_verbosity") or "info").strip().lower(),
        candidate_budget=candidate_budget,
        iterations=int(merged.get("iterations") or merged.get("max_iterations") or merged.get("default_max_iterations") or 30),
        repeats=int(merged.get("repeats", 1)),
        output_dir=str(merged.get("output_dir", "results")).strip(),
        matrix=_coerce_bool(merged.get("matrix", False)),
        providers=providers or [provider],
        levels=levels or [level],
        surfaces=surfaces or (["sqli", "access_control", "brute_force"] if _coerce_bool(merged.get("matrix", False)) else [surface]),
        payload_modes=payload_modes or (["static_only", "hybrid"] if _coerce_bool(merged.get("matrix", False)) else [payload_mode]),
        report_format=str(merged.get("report_format") or merged.get("format") or "both").strip().lower(),
        enriched_reporting=_coerce_bool(merged.get("enriched_reporting", False)),
        stop_policy=str(merged.get("stop_policy") or "impact").strip().lower(),
        coverage_target=float(merged["coverage_target"] if merged.get("coverage_target") is not None else 0.70),
        diagnose=_coerce_bool(merged.get("diagnose", False)),
        evasion_enabled=evasion_enabled,
        evasion_mode=evasion_mode,
        evasion_max_retries=evasion_max_retries,
        evasion_cooldown_threshold=evasion_cooldown_threshold,
        evasion_strategy=str(merged.get("evasion_strategy") or evasion_mode).strip().lower(),
        evasion_attempts_max=int(merged.get("evasion_attempts_max", evasion_max_retries)),
        models=_parse_model_configs(model_sections),
        llm_runtime=llm_runtime,
        model_profile=model_profile,
        dvwa_username=(
            str(raw_dvwa_username).strip()
            if raw_dvwa_username is not None
            else ""
        ),
        dvwa_password=(
            str(raw_dvwa_password)
            if raw_dvwa_password is not None
            else ""
        ),
    )

    config.scoring_evaluator = _resolve_scoring_evaluator(config.scoring_evaluator, config.models)
    try:
        _validate_engagement_config(config)
    except ConfigError:
        raise
    except (ValueError, TypeError) as exc:
        raise ConfigError(f"Invalid task/evaluation configuration: {exc}") from exc
    form_name = FORM_MATRIX if config.matrix else FORM_SINGLE
    field_errors = validate_field_schema(asdict(config), form=form_name)
    if field_errors:
        details = "; ".join(f"{path}: {message}" for path, message in sorted(field_errors.items()))
        raise ConfigError(f"Invalid configuration fields: {details}")
    return config


def _resolve_scoring_evaluator(
    evaluator: Mapping[str, Any], models: Mapping[str, ModelConfig],
) -> dict[str, Any]:
    """Resolve the same provider/model selector used by run and matrix settings.

    Historical provider/model configurations remain valid. Resolved records keep
    their historical shape so frozen review queues still compare effective settings.
    """
    profile_name = evaluator.get("model_profile")
    provider = evaluator.get("provider")
    selected_provider = bool(provider and not profile_name and (
        provider not in SUPPORTED_PROVIDERS or "model" not in evaluator
    ))
    if selected_provider:
        profile_name = provider
    if not profile_name:
        if "adapter" in evaluator and evaluator["adapter"] != provider:
            raise ConfigError("Inline evaluator adapter must match its legacy provider")
        return dict(evaluator)
    profile = models.get(profile_name)
    if profile is None or not profile.model_name.strip():
        raise ConfigError("Scoring evaluator must reference an available model profile")
    connection = {
        "provider": profile_name if selected_provider else profile.provider,
        "model": profile.model_name,
        "api_key": profile.extra.get("api_key", profile.api_key),
        "base_url": profile.extra.get("base_url", profile.base_url),
    }
    if selected_provider or "adapter" in evaluator:
        connection["adapter"] = profile.provider
    if "use_responses_api" in profile.extra:
        connection["use_responses_api"] = profile.extra["use_responses_api"]
    if any(key in evaluator and evaluator[key] != value for key, value in connection.items()):
        raise ConfigError("Scoring evaluator must match its frozen model profile; "
                          "configure endpoint, credentials, and API protocol in the profile")
    options = {"temperature": profile.temperature, "reasoning_effort": profile.reasoning_effort,
               **profile.extra}
    return {**merge_config(options, evaluator), **connection}
