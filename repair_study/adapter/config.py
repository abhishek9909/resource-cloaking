"""Run configuration loading, freezing, and validation.

The effective configuration for a run is the merged result of the default
YAML file, an optional user YAML file, and CLI overrides.  It is serialized,
hashed, and written into every run directory so that a run can always be
attributed to the exact configuration that produced it (protocol requirement:
freeze prompts, decoding settings, and budgets before measurement).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml

ADAPTER_DIR = Path(__file__).resolve().parent
DEFAULT_CONFIG_PATH = ADAPTER_DIR / "configs" / "default.yaml"

SCHEMA_VERSION = 1


def _deep_merge(base: dict, override: dict) -> dict:
    out = dict(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(out.get(key), dict):
            out[key] = _deep_merge(out[key], value)
        else:
            out[key] = value
    return out


def load_config(
    config_path: str | Path | None = None,
    overrides: dict[str, Any] | None = None,
) -> dict:
    """Load the default config, merge a user file and overrides on top."""
    config = yaml.safe_load(DEFAULT_CONFIG_PATH.read_text(encoding="utf-8"))
    if config_path is not None:
        user = yaml.safe_load(Path(config_path).read_text(encoding="utf-8"))
        if user:
            config = _deep_merge(config, user)
    if overrides:
        config = _deep_merge(config, overrides)
    config["schema_version"] = SCHEMA_VERSION
    return config


def freeze_config(config: dict) -> tuple[bytes, str]:
    """Serialize the effective config deterministically and hash it."""
    frozen = json.dumps(config, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return frozen, hashlib.sha256(frozen).hexdigest()


def resolve_template(name: str, config: dict) -> Path:
    """Resolve a template file from ``templates`` config, relative to the adapter dir."""
    raw = config.get("templates", {}).get(name)
    if not raw:
        raise ValueError(f"missing templates.{name} in configuration")
    path = Path(raw)
    if not path.is_absolute():
        path = ADAPTER_DIR / path
    if not path.is_file():
        raise FileNotFoundError(f"template file not found: {path}")
    return path


def validate_config(config: dict, *, dry_run: bool = False) -> None:
    """Fail fast on configurations that cannot produce a valid run."""
    backend = config.get("model", {}).get("backend")
    if backend not in ("study_openrouter", "deterministic"):
        raise ValueError(
            f"model.backend must be 'study_openrouter' or 'deterministic', got {backend!r}"
        )
    if backend == "study_openrouter" and not dry_run:
        model_name = config.get("model", {}).get("model_name", "")
        if not model_name:
            raise ValueError(
                "model.model_name is required for the study_openrouter backend "
                "(an OpenRouter model slug, e.g. 'z-ai/glm-4.6'); pass --model or set it in the config"
            )
    observation_serialization = config.get("model", {}).get("observation_serialization", "native_tool_v1")
    if observation_serialization not in ("native_tool_v1", "user_observation_v1"):
        raise ValueError(
            "model.observation_serialization must be 'native_tool_v1' or 'user_observation_v1', "
            f"got {observation_serialization!r}"
        )
    agent = config.get("agent", {})
    for key in ("step_limit", "cost_limit", "wall_time_limit_seconds"):
        if key not in agent:
            raise ValueError(f"agent.{key} must be set")
    scoring = config.get("scoring", {})
    for key in ("security_pass_outcomes", "regression_pass_outcomes", "forbidden_path_patterns"):
        if not scoring.get(key):
            raise ValueError(f"scoring.{key} must be a non-empty list")
    if config.get("scoring", {}).get("require_baseline") is None:
        raise ValueError("scoring.require_baseline must be set (true or false)")
