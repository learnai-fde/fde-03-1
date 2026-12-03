"""Strict Pydantic v2 schemas for MCP tool definitions, calls, results, and untrusted context."""

from __future__ import annotations

import re
from typing import Any
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


_TOOL_NAME_PATTERN = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)*$")


def _require_non_blank(value: str, field_name: str) -> str:
    """Reject empty or whitespace-only strings."""
    if not value.strip():
        raise ValueError(f"{field_name} must not be blank")
    return value


class McpToolDefinition(BaseModel):
    """Schema contract for an application-level MCP-inspired tool."""

    model_config = ConfigDict(extra="forbid", strict=True)

    name: str = Field(min_length=1)
    description: str = Field(min_length=1)
    required_args: list[str] = Field(default_factory=list)
    allowed_args: list[str] = Field(min_length=1)
    read_only: bool = True

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        _require_non_blank(value, "name")
        cleaned = value.strip()
        if not _TOOL_NAME_PATTERN.match(cleaned):
            raise ValueError(
                "name must use lowercase letters, digits, underscores, or dot namespaces"
            )
        return cleaned

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str) -> str:
        return _require_non_blank(value, "description")

    @field_validator("required_args", "allowed_args")
    @classmethod
    def _validate_arg_lists(cls, values: list[str], info) -> list[str]:
        cleaned: list[str] = []
        for item in values:
            _require_non_blank(item, info.field_name)
            cleaned.append(item.strip())
        if len(cleaned) != len(set(cleaned)):
            raise ValueError(f"{info.field_name} must not contain duplicate argument names")
        return cleaned

    @model_validator(mode="after")
    def _validate_required_args_are_allowed(self) -> "McpToolDefinition":
        missing_from_allow_list = sorted(set(self.required_args) - set(self.allowed_args))
        if missing_from_allow_list:
            raise ValueError(
                "required_args must be a subset of allowed_args; "
                f"not allowed: {', '.join(missing_from_allow_list)}"
            )
        return self


class McpToolCall(BaseModel):
    """Proposed tool invocation requested by an assistant or client."""

    model_config = ConfigDict(extra="forbid", strict=True)

    call_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    arguments: dict[str, Any] = Field(default_factory=dict)
    from_untrusted_source: bool = False

    @field_validator("call_id", "tool_name")
    @classmethod
    def _validate_non_blank_str(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)


class SanitizedContextBlock(BaseModel):
    """Untrusted external text wrapped with explicit provenance and injection signals."""

    model_config = ConfigDict(extra="forbid", strict=True)

    source_id: str = Field(min_length=1)
    trust_level: str = Field(default="untrusted")
    injection_detected: bool
    matched_signals: list[str] = Field(default_factory=list)
    isolated_text: str = Field(min_length=1)

    @field_validator("source_id", "trust_level", "isolated_text")
    @classmethod
    def _validate_non_blank_fields(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)

    @field_validator("trust_level")
    @classmethod
    def _validate_trust_level(cls, value: str) -> str:
        if value != "untrusted":
            raise ValueError("trust_level for external blocks must be 'untrusted'")
        return value


class McpToolExecutionResult(BaseModel):
    """Structured outcome of validating and executing a tool call."""

    model_config = ConfigDict(extra="forbid", strict=True)

    call_id: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    allowed: bool
    reason: str = Field(min_length=1)
    output: dict[str, Any] | None = None

    @field_validator("call_id", "tool_name", "reason")
    @classmethod
    def _validate_non_blank_result(cls, value: str, info) -> str:
        return _require_non_blank(value, info.field_name)
