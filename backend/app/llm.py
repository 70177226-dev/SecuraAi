"""Isolated OpenAI Responses API wrapper with retries, timeouts, tools, and fallbacks."""

import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

from openai import (
    APIConnectionError,
    APIError,
    APITimeoutError,
    InternalServerError,
    OpenAI,
    RateLimitError,
)

from app.config import settings

logger = logging.getLogger(__name__)

ToolHandler = Callable[[Dict[str, Any]], Any]


@dataclass
class LLMResult:
    """Normalized response from ask_llm()."""

    text: Optional[str] = None
    json_data: Optional[Dict[str, Any]] = None
    used_llm: bool = False
    tools_called: List[str] = field(default_factory=list)
    error: Optional[str] = None


def is_llm_configured() -> bool:
    """Return True when OPENAI_API_KEY is non-empty."""
    return bool(settings.OPENAI_API_KEY.strip())


def _build_client() -> Optional[OpenAI]:
    api_key = settings.OPENAI_API_KEY.strip()
    if not api_key:
        return None
    return OpenAI(
        api_key=api_key,
        timeout=settings.LLM_TIMEOUT_SEC,
        max_retries=0,  # Managed explicitly below for predictable retry limits
    )


def _extract_response_text(response: Any) -> str:
    """Extract text content from an OpenAI Responses API object."""
    direct = getattr(response, "output_text", None)
    if isinstance(direct, str) and direct.strip():
        return direct.strip()

    parts: List[str] = []
    for item in getattr(response, "output", None) or []:
        if getattr(item, "type", None) == "message":
            for content in getattr(item, "content", None) or []:
                if getattr(content, "type", None) in ("output_text", "text"):
                    txt = getattr(content, "text", None)
                    if txt:
                        parts.append(txt)
    return "\n".join(parts).strip()


def _create_with_retry(client: OpenAI, **kwargs: Any) -> Any:
    """Call client.responses.create with limited retries on transient errors."""
    attempts = max(1, settings.LLM_MAX_RETRIES + 1)
    last_exc: Optional[Exception] = None
    for attempt in range(attempts):
        try:
            return client.responses.create(**kwargs)
        except (APITimeoutError, APIConnectionError, RateLimitError, InternalServerError) as exc:
            last_exc = exc
            logger.warning(
                "Transient OpenAI Responses API error (attempt %d/%d): %s",
                attempt + 1,
                attempts,
                type(exc).__name__,
            )
            if attempt < attempts - 1:
                time.sleep(0.5 * (attempt + 1))
        except APIError as exc:
            last_exc = exc
            logger.warning("OpenAI API error: %s", type(exc).__name__)
            break
    if last_exc is not None:
        raise last_exc
    raise RuntimeError("OpenAI request failed without exception details")


def ask_llm(
    system: str,
    messages: List[Dict[str, Any]],
    tools: Optional[List[Dict[str, Any]]] = None,
    *,
    json_schema: Optional[Dict[str, Any]] = None,
    schema_name: str = "structured_response",
    tool_handlers: Optional[Dict[str, ToolHandler]] = None,
    max_tool_rounds: int = 4,
    client_override: Optional[OpenAI] = None,
) -> LLMResult:
    """Send a prompt to the OpenAI Responses API with optional tools and structured JSON.

    Returns LLMResult(used_llm=False) cleanly if credentials are missing or API fails,
    so callers can apply deterministic template fallbacks.
    """
    client = client_override or _build_client()
    if client is None:
        return LLMResult(used_llm=False, error="OPENAI_API_KEY is not configured")

    conversation: List[Dict[str, Any]] = [
        {"role": m["role"], "content": str(m["content"])}
        for m in messages
        if m.get("role") in ("user", "assistant", "developer") and m.get("content") is not None
    ]
    tools_called: List[str] = []

    text_cfg: Optional[Dict[str, Any]] = None
    if json_schema is not None:
        text_cfg = {
            "format": {
                "type": "json_schema",
                "name": schema_name,
                "strict": True,
                "schema": json_schema,
            }
        }

    try:
        for _ in range(max_tool_rounds + 1):
            req_kwargs: Dict[str, Any] = {
                "model": settings.OPENAI_MODEL,
                "instructions": system,
                "input": conversation,
                "store": False,
            }
            if tools:
                req_kwargs["tools"] = tools
            if text_cfg is not None:
                req_kwargs["text"] = text_cfg

            response = _create_with_retry(client, **req_kwargs)
            output_items = getattr(response, "output", None) or []
            function_calls = [
                item
                for item in output_items
                if getattr(item, "type", None) == "function_call"
            ]

            if function_calls and tool_handlers:
                for call in function_calls:
                    fn_name = getattr(call, "name", "")
                    call_id = getattr(call, "call_id", "")
                    raw_args = getattr(call, "arguments", "{}") or "{}"

                    conversation.append(
                        {
                            "type": "function_call",
                            "call_id": call_id,
                            "name": fn_name,
                            "arguments": raw_args,
                        }
                    )

                    try:
                        parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                    except json.JSONDecodeError:
                        parsed_args = {}

                    handler = tool_handlers.get(fn_name)
                    if handler is None:
                        tool_output = {"error": f"Unknown or unauthorized tool: {fn_name}"}
                    else:
                        tools_called.append(fn_name)
                        try:
                            tool_output = handler(parsed_args)
                        except Exception as exc:
                            logger.exception("Tool '%s' failed during LLM call", fn_name)
                            tool_output = {"error": f"Tool execution error: {type(exc).__name__}"}

                    conversation.append(
                        {
                            "type": "function_call_output",
                            "call_id": call_id,
                            "output": json.dumps(tool_output, default=str),
                        }
                    )
                continue

            raw_text = _extract_response_text(response)
            if not raw_text:
                return LLMResult(
                    used_llm=False,
                    tools_called=tools_called,
                    error="Empty response from OpenAI",
                )

            parsed_json: Optional[Dict[str, Any]] = None
            if json_schema is not None:
                try:
                    parsed_json = json.loads(raw_text)
                except json.JSONDecodeError:
                    return LLMResult(
                        text=raw_text,
                        json_data=None,
                        used_llm=False,
                        tools_called=tools_called,
                        error="OpenAI returned non-JSON for structured output",
                    )

            return LLMResult(
                text=raw_text,
                json_data=parsed_json,
                used_llm=True,
                tools_called=tools_called,
            )

        return LLMResult(
            used_llm=False,
            tools_called=tools_called,
            error="Exceeded maximum tool calling rounds",
        )
    except Exception as exc:
        logger.warning("ask_llm falling back due to %s", type(exc).__name__)
        return LLMResult(
            used_llm=False,
            tools_called=tools_called,
            error=type(exc).__name__,
        )
