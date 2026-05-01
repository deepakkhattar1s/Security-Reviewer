"""Configuration management for AI Security Reviewer."""

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SESSIONS_DIR = PROJECT_ROOT / "sessions"
BASELINES_DIR = PROJECT_ROOT / "mcp_server" / "baselines"
MCP_SERVER_SCRIPT = PROJECT_ROOT / "mcp_server" / "server.py"

SESSIONS_DIR.mkdir(parents=True, exist_ok=True)

AZURE_AI_PROJECT_ENDPOINT = os.environ.get("AZURE_AI_PROJECT_ENDPOINT", "")
AZURE_OPENAI_MODEL = os.environ.get("AZURE_OPENAI_RESPONSES_DEPLOYMENT_NAME", "gpt-4.1")
