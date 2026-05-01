"""Security Reviewer Agent definition."""

from __future__ import annotations

import sys

from azure.identity.aio import AzureCliCredential
from agent_framework import Agent, InMemoryHistoryProvider, MCPStdioTool
from agent_framework.foundry import FoundryChatClient

from . import config
from .prompts import SYSTEM_PROMPT
from .tools.iac_parser import scan_iac_folder, parse_terraform_files, parse_bicep_files, parse_avm_modules
from .tools.comparison import compare_resource_with_baseline
from .tools.file_upload import extract_zip_upload


def create_agent() -> Agent:
    """Create and return the Security Reviewer Agent with all tools."""
    credential = AzureCliCredential(additionally_allowed_tenants=["*"])

    client = FoundryChatClient(
        project_endpoint=config.AZURE_AI_PROJECT_ENDPOINT,
        model=config.AZURE_OPENAI_MODEL,
        credential=credential,
    )

    # MCP tool for Azure Security Baselines (stdio transport)
    mcp_tool = MCPStdioTool(
        name="AzureSecurityBaselines",
        command=sys.executable,
        args=[str(config.MCP_SERVER_SCRIPT)],
        approval_mode="never_require",
    )

    agent = Agent(
        client=client,
        name="SecurityReviewer",
        description="AI-powered IaC security reviewer that compares Terraform/Bicep configurations against Azure Security Baselines.",
        instructions=SYSTEM_PROMPT,
        tools=[
            scan_iac_folder,
            parse_terraform_files,
            parse_bicep_files,
            parse_avm_modules,
            compare_resource_with_baseline,
            extract_zip_upload,
            mcp_tool,
        ],
        context_providers=[
            InMemoryHistoryProvider(),
        ],
        default_options={"store": False},
    )

    return agent
