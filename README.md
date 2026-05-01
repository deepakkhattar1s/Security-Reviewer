# AI Security Reviewer

An AI-powered Infrastructure as Code (IaC) security reviewer built with [Microsoft Agent Framework](https://github.com/microsoft/agent-framework). Compares Terraform and Bicep configurations against Azure Security Baselines.

## Features

- **IaC Parsing**: Scans folders containing Terraform (`.tf`) and Bicep (`.bicep`) files
- **AVM Module Support**: Deep inspection of Azure Verified Modules from Terraform registry
- **Azure Security Baselines**: Custom MCP server with indexed baselines for 36 Azure resource types, 70+ controls
- **Security Comparison**: Automated checks with PASS / FAIL / UNKNOWN / N/A verdicts
- **Chat Interface**: Streamlit web chat with persistent sessions (SQLite-backed)
- **ZIP Upload**: Upload IaC folders as compressed archives
- **Remediation Guidance**: Suggests specific IaC fixes for failing controls

## Quick Start

### Prerequisites

- Python 3.11+
- Azure CLI (`az login` for authentication)
- Azure AI Foundry project endpoint
- (Optional) Bicep CLI for `.bicep` file support

### Setup

```bash
# Install dependencies
pip install -r requirements.txt

# Configure environment (edit .env with your values)
# AZURE_AI_PROJECT_ENDPOINT=https://your-project.services.ai.azure.com/api/projects/proj-default
# AZURE_OPENAI_RESPONSES_DEPLOYMENT_NAME=gpt-4.1

# Authenticate with Azure
az login

# (Optional) Refresh Azure Security Baselines data
python -m mcp_server.scraper

# Launch the app
streamlit run agent.py
```

The Streamlit UI opens at `http://localhost:8501`.

### Usage

**Upload a ZIP** (recommended):
1. Click **📁 Upload IaC Folder** in the sidebar
2. Upload a `.zip` of your Terraform/Bicep folder
3. Click **🔍 Start Security Review**
4. The agent scans, parses, and compares against Azure Security Baselines

**Paste a folder path** (if server has filesystem access):
```
Review the IaC security of C:\path\to\my\terraform\project
```

**Chat sessions**: Create, switch, and delete chats in the sidebar — each session maintains its own conversation history.

## Architecture

See [docs/HLD.md](docs/HLD.md) for the full High-Level Design document with data flow diagrams.

```
┌───────────────────────────────────┐
│  Streamlit UI (Chat on :8501)     │
│  Sidebar: sessions + ZIP upload   │
└───────────────┬───────────────────┘
                │
┌───────────────▼───────────────────┐
│     Security Reviewer Agent       │
│   (agent-framework + GPT-4.1)     │
│                                   │
│  Tools:                           │
│   • scan_iac_folder               │
│   • parse_terraform_files         │
│   • parse_bicep_files             │
│   • parse_avm_modules             │
│   • compare_resource_with_baseline│
│   • MCP: Azure Security Baselines │
└───────────────┬───────────────────┘
                │
    ┌───────────▼──────────┐
    │  Azure Baselines     │
    │  MCP Server (stdio)  │
    │  36 resource types   │
    │  70+ controls        │
    └──────────────────────┘
```

## Limitations

- **Static analysis only** — does not run `terraform plan` or connect to live Azure environments
- Variables, locals, and dynamic expressions are marked as UNKNOWN (not resolved)
- Baseline data is point-in-time; run `python -m mcp_server.scraper` to refresh
- Chat history is stored in SQLite (`sessions/chat_history.db`) — persists across restarts
