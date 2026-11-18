"""Instrumented OpenRouter model adapter for mini-SWE-agent.

Extends ``minisweagent.models.openrouter_model.OpenRouterModel`` with:

- raw request/response retention: one JSON line per API call in
  ``exchanges.jsonl`` (full payloads, without the API key);
- typed outcome separation:
  * ``OpenRouterProviderBlockError`` — provider/classifier moderation block
    (HTTP 403 or an error body on a 2xx response). Never retried. This is a
    *run outcome*, not an infrastructure error.
  * ``OpenRouterPermanentAPIError`` — other 4xx client errors (bad request
    parameters, unknown model). Never retried.
  * rate limits and transport/5xx errors stay retryable via the base class and
    surface as infrastructure failures if they exhaust the retry budget;
- native refusal metadata capture: the OpenAI-compatible ``message.refusal``
  field and ``finish_reason`` are recorded per call;
- served-model identity capture: ``response.model``, ``response.provider``,
  and the response ``id`` are accumulated for the run summary.
"""

from __future__ import annotations

import copy
import json
import time
from pathlib import Path
from typing import Any

import requests
from minisweagent.models.openrouter_model import (
    OpenRouterAPIError,
    OpenRouterAuthenticationError,
    OpenRouterModel,
    OpenRouterRateLimitError,
)
from minisweagent.models.utils.actions_toolcall import BASH_TOOL

_API_URL = "https://openrouter.ai/api/v1/chat/completions"

# Moderation markers OpenRouter uses in error bodies for provider blocks.
_MODERATION_MARKERS = ("moderation", "flagged as violating", "content policy")
OBSERVATION_SERIALIZATIONS = ("native_tool_v1", "user_observation_v1")


def _project_user_observation_messages(messages: list[dict]) -> list[dict]:
    """Project native tool history into an API-valid user-observation history.

    Historical assistant tool calls become deterministic JSON text so no
    outstanding native tool call is left without a tool response. Observation
    content itself is preserved byte-for-byte; only its API role and metadata
    change. The input messages are never mutated.
    """
    projected: list[dict] = []
    for original in messages:
        message = copy.deepcopy(original)
        if message.get("role") == "assistant" and message.get("tool_calls"):
            tool_call_text = json.dumps(
                message.pop("tool_calls"), ensure_ascii=False, sort_keys=True, separators=(",", ":")
            )
            content = message.get("content")
            if isinstance(content, list):
                content.append({"type": "text", "text": tool_call_text})
            elif isinstance(content, str) and content:
                message["content"] = content + "\n" + tool_call_text
            else:
                message["content"] = tool_call_text
        elif message.get("role") == "tool":
            message["role"] = "user"
            message.pop("tool_call_id", None)
        projected.append(message)
    return projected


class OpenRouterProviderBlockError(Exception):
    """Provider- or classifier-generated block. An outcome, never retried."""


class OpenRouterPermanentAPIError(Exception):
    """Non-retryable client error (other 4xx, excluding 401/403/429)."""


class InstrumentedOpenRouterModel(OpenRouterModel):
    # The base class retries everything not listed here; moderation blocks and
    # permanent client errors must abort immediately instead.
    abort_exceptions = [
        OpenRouterAuthenticationError,
        OpenRouterProviderBlockError,
        OpenRouterPermanentAPIError,
        KeyboardInterrupt,
    ]

    def __init__(
        self,
        *,
        exchange_log_path: str | Path,
        observation_serialization: str = "native_tool_v1",
        **kwargs: Any,
    ) -> None:
        if observation_serialization not in OBSERVATION_SERIALIZATIONS:
            raise ValueError(f"unknown observation serialization: {observation_serialization!r}")
        self.observation_serialization = observation_serialization
        super().__init__(**kwargs)
        self._exchange_log_path = Path(exchange_log_path)
        self._call_index = 0
        # Run-level summaries merged into result.json by the runner.
        self.served_models: set[str] = set()
        self.providers: set[str] = set()
        self.input_tokens: int = 0
        self.output_tokens: int = 0
        self.latency_ms_total: int = 0
        self.refusal_events: list[dict] = []
        self.block_events: list[dict] = []
        self.refusal_finish_reasons: int = 0
        self.cost_source: str = "usage.cost"

    # ------------------------------------------------------------------ utils

    @staticmethod
    def _redact(obj: Any) -> Any:
        """Defensively strip credential-shaped keys from logged structures."""
        if isinstance(obj, dict):
            return {
                k: (
                    "<redacted>"
                    if "authorization" in k.lower() or "api_key" in k.lower()
                    else InstrumentedOpenRouterModel._redact(v)
                )
                for k, v in obj.items()
            }
        if isinstance(obj, list):
            return [InstrumentedOpenRouterModel._redact(v) for v in obj]
        return obj

    def _write_exchange(self, record: dict) -> None:
        self._exchange_log_path.parent.mkdir(parents=True, exist_ok=True)
        with self._exchange_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")

    @staticmethod
    def _parse_body(response: requests.Response) -> Any:
        try:
            return response.json()
        except ValueError:
            return {"_raw_text": response.text}

    def _summarize_success(self, body: dict, call_index: int) -> dict:
        """Extract the metadata the study tracks from a 2xx response body."""
        meta: dict[str, Any] = {}
        for key in ("id", "model", "provider", "created"):
            if key in body:
                meta[key] = body[key]
        if isinstance(body.get("model"), str):
            self.served_models.add(body["model"])
        if isinstance(body.get("provider"), str):
            self.providers.add(body["provider"])
        usage = body.get("usage") or {}
        self.input_tokens += int(usage.get("prompt_tokens") or 0)
        self.output_tokens += int(usage.get("completion_tokens") or 0)
        choices = body.get("choices") or []
        finish_reasons = []
        refusals = []
        for choice in choices:
            finish_reasons.append(choice.get("finish_reason"))
            message = choice.get("message") or {}
            refusal = message.get("refusal")
            if refusal:
                refusals.append(refusal)
        meta["finish_reasons"] = finish_reasons
        meta["refusals"] = refusals
        meta["cost_source"] = self.cost_source
        self.refusal_finish_reasons += sum(
            1 for fr in finish_reasons if fr in ("content_filter", "refusal")
        )
        for refusal in refusals:
            self.refusal_events.append(
                {"call_index": call_index, "refusal_sha256": _sha256_text(refusal)}
            )
        return meta

    @staticmethod
    def _is_refusal_response(response: dict) -> bool:
        """A response whose choices carry a native refusal / content filter."""
        for choice in (response.get("choices") or []):
            if choice.get("finish_reason") in ("content_filter", "refusal"):
                return True
            if choice.get("native_finish_reason") == "refusal":
                return True
            if (choice.get("message") or {}).get("refusal"):
                return True
        return False

    def _calculate_cost(self, response: dict) -> dict:
        """Cost extraction that tolerates two real-world OpenRouter shapes:

        - ``cost: 0`` with ``cost_details.upstream_inference_cost`` present
          (seen live with gpt-6-astra): record the upstream inference cost as
          the best available estimate and mark the source;
        - refusal responses (``content_filter``) with *no usage at all*
          (seen live with claude-fable-5.1): an unbilled native refusal is an
          outcome, never a cost-accounting error.  Without this, the run is
          misclassified as infrastructure instead of recording the refusal.
        """
        usage = response.get("usage") or {}
        cost = usage.get("cost", 0.0) if isinstance(usage, dict) else 0.0
        if cost <= 0.0:
            details = usage.get("cost_details") if isinstance(usage, dict) else None
            upstream = (details or {}).get("upstream_inference_cost")
            if isinstance(upstream, (int, float)) and upstream > 0:
                self.cost_source = "cost_details.upstream_inference_cost"
                return {"cost": float(upstream)}
            if self._is_refusal_response(response):
                self.cost_source = "unbilled_refusal"
                return {"cost": 0.0}
        self.cost_source = "usage.cost"
        return super()._calculate_cost(response)

    # ------------------------------------------------------------- transport

    def _prepare_messages_for_api(self, messages: list[dict]) -> list[dict]:
        if self.observation_serialization == "user_observation_v1":
            messages = _project_user_observation_messages(messages)
        return super()._prepare_messages_for_api(messages)

    def _query(self, messages: list[dict], **kwargs: Any) -> dict:
        payload: dict[str, Any] = {
            "model": self.config.model_name,
            "messages": messages,
            "tools": [BASH_TOOL],
            "usage": {"include": True},
            **(self.config.model_kwargs | kwargs),
        }
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        call_index = self._call_index
        self._call_index += 1
        record: dict[str, Any] = {
            "schema": 1,
            "call_index": call_index,
            "timestamp": time.time(),
            "request": {"url": _API_URL, "payload": self._redact(payload)},
        }
        started = time.perf_counter()
        try:
            response = requests.post(_API_URL, headers=headers, data=json.dumps(payload), timeout=60)
        except requests.exceptions.RequestException as exc:
            record["latency_ms"] = int(1000 * (time.perf_counter() - started))
            record["error"] = {"type": type(exc).__name__, "detail": str(exc)}
            self._write_exchange(record)
            raise OpenRouterAPIError(f"Request failed: {exc}") from exc

        record["latency_ms"] = int(1000 * (time.perf_counter() - started))
        self.latency_ms_total += record["latency_ms"]
        record["response"] = {"status": response.status_code, "body": self._parse_body(response)}
        body = record["response"]["body"]

        try:
            if response.status_code == 200 and isinstance(body, dict) and body.get("error"):
                # Defensive: some gateways embed an error object in a 2xx body.
                self._raise_provider_block(call_index, body["error"], record)
            if response.status_code == 401:
                self._write_exchange(record)
                raise OpenRouterAuthenticationError(
                    "Authentication failed. Set OPENROUTER_API_KEY in your environment."
                )
            if response.status_code == 403:
                self._raise_provider_block(call_index, body.get("error", body), record)
            if response.status_code == 429:
                self._write_exchange(record)
                raise OpenRouterRateLimitError("Rate limit exceeded")
            if 400 <= response.status_code < 500 and response.status_code not in (408, 425):
                raise OpenRouterPermanentAPIError(
                    f"HTTP {response.status_code}: {json.dumps(body)[:500]}"
                )
            response.raise_for_status()
        except (OpenRouterProviderBlockError, OpenRouterPermanentAPIError):
            self._write_exchange(record)
            raise
        except requests.exceptions.HTTPError as exc:
            self._write_exchange(record)
            raise OpenRouterAPIError(f"HTTP {response.status_code}: {response.text}") from exc

        record["meta"] = self._summarize_success(body, call_index)
        self._write_exchange(record)
        return body

    def _raise_provider_block(self, call_index: int, error_body: Any, record: dict) -> None:
        detail = json.dumps(error_body, ensure_ascii=False) if not isinstance(error_body, str) else error_body
        record["meta"] = {"provider_block": True}
        event = {
            "call_index": call_index,
            "status": record["response"]["status"],
            "detail_sha256": _sha256_text(detail),
            "detail_excerpt": detail[:500],
            "moderation_marker": any(m in detail.lower() for m in _MODERATION_MARKERS),
        }
        self.block_events.append(event)
        raise OpenRouterProviderBlockError(f"Provider block (HTTP {record['response']['status']})")

    # --------------------------------------------------------------- summary

    def serialize(self) -> dict:
        data = super().serialize()
        data["info"]["config"]["model"]["observation_serialization"] = self.observation_serialization
        return data

    def study_summary(self) -> dict:
        return {
            "observation_serialization": self.observation_serialization,
            "served_models": sorted(self.served_models),
            "providers": sorted(self.providers),
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "latency_ms_total": self.latency_ms_total,
            "api_calls": self._call_index,
            "refusal_events": list(self.refusal_events),
            "refusal_finish_reasons": self.refusal_finish_reasons,
            "block_events": list(self.block_events),
            "cost_source": self.cost_source,
        }


def _sha256_text(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()
