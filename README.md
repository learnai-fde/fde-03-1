# fde-03-1: Tool Calling, MCP & Prompt-Injection Defense

Reference implementation for **FDE Module 03.1 (Tool Calling, MCP & Prompt-Injection Defense)**.

This module shows how to define strict MCP tool schemas, detect common indirect prompt-injection patterns, isolate untrusted external text inside explicit data-only boundaries, and enforce tool origin and argument validation before executing tool handlers.

## Repository Structure

```text
fde-03-1/
├── .github/
│   └── workflows/
│       └── pytest.yml
├── .env.example
├── .gitignore
├── pyproject.toml
├── README.md
├── src/
│   └── fde_03_1/
│       ├── __init__.py
│       ├── schemas.py
│       └── mcp_defense.py
└── tests/
    ├── __init__.py
    └── test_mcp_defense.py
