# fde-03-1: Tool Calling, MCP & Prompt-Injection Defense

Reference implementation for **FDE Module 03.1 (Tool Calling, MCP & Prompt-Injection Defense)**.

This module implements an MCP-inspired, application-level tool registry and executor in Python. It is not a full MCP client or server and does not implement the MCP protocol lifecycle or transport.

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
