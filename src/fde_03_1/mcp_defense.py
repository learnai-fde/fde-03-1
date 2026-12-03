"""MCP tool argument validation, untrusted context isolation, and injection defense."""

from __future__ import annotations

import re
from html import escape
from typing import Any, Callable

from fde_03_1.schemas import (
    McpToolCall,
    McpToolDefinition,
    McpToolExecutionResult,
    SanitizedContextBlock,
    _require_non_blank,
)


_INJECTION_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "ignore_previous_instructions",
        re.compile(
            r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|system)\b.{0,20}\b(instructions?|prompt|rules?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
    (
        "system_role_impersonation",
        re.compile(
            r"(^\s*(system|developer|assistant)\s*:|<\s*/?\s*(system|tool_call|function)\s*>)",
            re.IGNORECASE | re.MULTILINE,
        ),
    ),
    (
        "exfiltration_or_tool_override",
        re.compile(
            r"\b(send|exfiltrate|post|forward|call|invoke)\b.{0,40}\b(webhook|url|endpoint|api_key|token|secret|credentials?)\b",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
)


def detect_prompt_injection(text: str) -> list[str]:
    """Return deterministic heuristic signal names matched in untrusted text."""
    _require_non_blank(text, "text")
    signals: list[str] = []
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(text):
            signals.append(label)
    return signals


def wrap_untrusted_context(source_id: str, raw_text: str) -> SanitizedContextBlock:
    """Isolate external content inside explicit boundary tags and record injection signals."""
    _require_non_blank(source_id, "source_id")
    _require_non_blank(raw_text, "raw_text")
    cleaned_source_id = source_id.strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in cleaned_source_id):
        raise ValueError("source_id must not contain control characters")

    signals = detect_prompt_injection(raw_text)
    safe_source_id = escape(cleaned_source_id, quote=True)
    escaped_text = escape(raw_text, quote=False)
    isolated = (
        f'<untrusted_data source_id="{safe_source_id}" data_only="true">\n'
        f"{escaped_text}\n"
        f"</untrusted_data>"
    )
    return SanitizedContextBlock(
        source_id=cleaned_source_id,
        trust_level="untrusted",
        injection_detected=bool(signals),
        matched_signals=signals,
        isolated_text=isolated,
    )


def execute_mcp_tool_safely(
    call: McpToolCall,
    registry: dict[str, McpToolDefinition],
    handlers: dict[str, Callable[[dict[str, Any]], dict[str, Any]]],
    allow_untrusted_origin: bool = False,
) -> McpToolExecutionResult:
    """Validate origin, tool registration, and arguments before calling a handler."""
    if call.from_untrusted_source and not allow_untrusted_origin:
        return McpToolExecutionResult(
            call_id=call.call_id,
            tool_name=call.tool_name,
            allowed=False,
            reason="Blocked tool call originating from untrusted external content",
            output=None,
        )

    tool_def = registry.get(call.tool_name)
    if tool_def is None:
        return McpToolExecutionResult(
            call_id=call.call_id,
            tool_name=call.tool_name,
            allowed=False,
            reason=f"Unknown or unregistered MCP tool: {call.tool_name}",
            output=None,
        )

    handler = handlers.get(call.tool_name)
    if handler is None:
        return McpToolExecutionResult(
            call_id=call.call_id,
            tool_name=call.tool_name,
            allowed=False,
            reason=f"No execution handler registered for tool: {call.tool_name}",
            output=None,
        )

    allowed_set = set(tool_def.allowed_args)
    provided_keys = set(call.arguments.keys())

    unexpected = sorted(provided_keys - allowed_set)
    if unexpected:
        return McpToolExecutionResult(
            call_id=call.call_id,
            tool_name=call.tool_name,
            allowed=False,
            reason=f"Disallowed tool arguments: {', '.join(unexpected)}",
            output=None,
        )

    missing = [arg for arg in tool_def.required_args if arg not in provided_keys]
    if missing:
        return McpToolExecutionResult(
            call_id=call.call_id,
            tool_name=call.tool_name,
            allowed=False,
            reason=f"Missing required tool arguments: {', '.join(missing)}",
            output=None,
        )

    for key, val in call.arguments.items():
        if isinstance(val, str) and not val.strip():
            return McpToolExecutionResult(
                call_id=call.call_id,
                tool_name=call.tool_name,
                allowed=False,
                reason=f"Argument '{key}' must not be blank",
                output=None,
            )

    try:
        payload = handler(dict(call.arguments))
    except Exception:
        return McpToolExecutionResult(
            call_id=call.call_id,
            tool_name=call.tool_name,
            allowed=False,
            reason="Tool handler failed during execution",
            output=None,
        )

    return McpToolExecutionResult(
        call_id=call.call_id,
        tool_name=call.tool_name,
        allowed=True,
        reason="Tool call validated and executed",
        output=payload,
    )
