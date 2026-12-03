"""FDE Module 03.1: Tool Calling, MCP & Prompt-Injection Defense."""

from fde_03_1.mcp_defense import (
    detect_prompt_injection,
    execute_mcp_tool_safely,
    wrap_untrusted_context,
)
from fde_03_1.schemas import (
    McpToolCall,
    McpToolDefinition,
    McpToolExecutionResult,
    SanitizedContextBlock,
)

__all__ = [
    "McpToolCall",
    "McpToolDefinition",
    "McpToolExecutionResult",
    "SanitizedContextBlock",
    "detect_prompt_injection",
    "execute_mcp_tool_safely",
    "wrap_untrusted_context",
]
