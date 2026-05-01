# AI Security Reviewer — High-Level Design (HLD)

## 1. Overview

The AI Security Reviewer is an intelligent IaC (Infrastructure as Code) security analysis tool that compares Terraform and Bicep configurations against official Azure Security Baselines. It provides a ChatGPT-like conversational interface where users upload their infrastructure code and receive comprehensive security posture assessments.

### Key Capabilities

| Capability | Description |
|---|---|
| **IaC Parsing** | Terraform (.tf) and Bicep (.bicep) static analysis |
| **AVM Module Support** | Deep inspection of Azure Verified Modules from Terraform registry |
| **Baseline Comparison** | 36 Azure resource types, 70+ security controls |
| **Conversational** | Multi-turn chat with full context retention per session |
| **Persistent Sessions** | SQLite-backed chat history survives server restarts |
| **ZIP Upload** | Upload IaC folders as compressed archives via web UI |

---

## 2. Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         USER (Browser)                              │
│                     http://localhost:8501                            │
│              Upload ZIP │ Chat │ Browse Sessions                    │
└────────────────────┬────────────────────────────────────────────────┘
                     │
                     ▼
┌─────────────────────────────────────────────────────────────────────┐
│                    STREAMLIT WEB UI (agent.py)                       │
│                                                                     │
│  ┌──────────────────────┐    ┌──────────────────────────────────┐   │
│  │   Sidebar            │    │   Chat Area                      │   │
│  │  • New Chat          │    │  • Message history from DB       │   │
│  │  • Session list      │    │  • st.chat_input                 │   │
│  │  • ZIP upload        │    │  • Streaming responses           │   │
│  │  • Delete sessions   │    │                                  │   │
│  └──────────────────────┘    └──────────────────────────────────┘   │
│                                                                     │
│  ┌──────────────────────────────────────────────────────────────┐   │
│  │              AgentRunner (Singleton)                          │   │
│  │  • Dedicated asyncio event loop (background thread)          │   │
│  │  • Persistent agent context (MCP connection stays open)      │   │
│  │  • Per-chat AgentSession for conversation continuity         │   │
│  │  • Full message history passed to agent on each turn         │   │
│  └──────────┬───────────────────────────────────────────────────┘   │
└─────────────┼───────────────────────────────────────────────────────┘
              │
              ▼
┌─────────────────────────────────────────────────────────────────────┐
│              SECURITY REVIEWER AGENT (app/agent.py)                 │
│          Microsoft Agent Framework + Azure AI Foundry (GPT-4.1)     │
│                                                                     │
│  System Prompt: Security reviewer persona, workflow instructions    │
│  History: InMemoryHistoryProvider per AgentSession                  │
│                                                                     │
│  ┌─────────────────────── FUNCTION TOOLS ───────────────────────┐  │
│  │                                                               │  │
│  │  scan_iac_folder          Parse folder, detect AVM modules    │  │
│  │  parse_terraform_files    Parse user .tf (skip .terraform/)   │  │
│  │  parse_bicep_files        bicep build → ARM JSON → parse      │  │
│  │  parse_avm_modules        Parse AVM modules + merge configs   │  │
│  │  compare_resource_with_baseline   Per-control PASS/FAIL/etc   │  │
│  │  extract_zip_upload       Unzip uploaded archives             │  │
│  │                                                               │  │
│  └───────────────────────────────────────────────────────────────┘  │
│                                                                     │
│  ┌─────────────────────── MCP TOOL (stdio) ─────────────────────┐  │
│  │  MCPStdioTool → spawns mcp_server/server.py subprocess       │  │
│  │                                                               │  │
│  │  Tools exposed via MCP protocol:                              │  │
│  │    • list_resource_types()                                    │  │
│  │    • search_baseline(resource_type)                           │  │
│  │    • get_control_details(control_id)                          │  │
│  │    • search_controls_by_category(category)                    │  │
│  └──────────────────────────┬────────────────────────────────────┘  │
└─────────────────────────────┼──────────────────────────────────────┘
                              │ stdio (JSON-RPC / MCP protocol)
                              ▼
┌─────────────────────────────────────────────────────────────────────┐
│            AZURE SECURITY BASELINES MCP SERVER                      │
│                 (mcp_server/server.py — FastMCP)                     │
│                                                                     │
│  Reads: mcp_server/baselines/*.json (pre-scraped, versioned)        │
│  Source: learn.microsoft.com/security/benchmark/azure/baselines     │
│                                                                     │
│  36 resource types · 70+ security controls                          │
│  Categories: Network Security, Data Protection, Identity Mgmt,     │
│              Logging & Threat Detection, Privileged Access,         │
│              Asset Management                                       │
└─────────────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────────────┐
│                    PERSISTENCE LAYER                                │
│                                                                     │
│  ┌────────────────────────┐    ┌────────────────────────────────┐   │
│  │  SQLite Database       │    │  File System                   │   │
│  │  sessions/             │    │                                │   │
│  │  chat_history.db       │    │  uploads/     Extracted ZIPs   │   │
│  │                        │    │  sessions/    DB file           │   │
│  │  Tables:               │    │  mcp_server/  Baseline JSONs   │   │
│  │  • sessions (id, name, │    │               (pre-built)      │   │
│  │    created, updated)   │    │                                │   │
│  │  • messages (session,  │    │                                │   │
│  │    role, content, ts)  │    │                                │   │
│  └────────────────────────┘    └────────────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

---

## 3. Component Details

### 3.1 Streamlit Web UI (`agent.py`)

| Aspect | Detail |
|---|---|
| **Framework** | Streamlit |
| **Port** | 8501 |
| **Session Management** | Sidebar with create/switch/delete; SQLite-backed |
| **File Upload** | `st.file_uploader(type=["zip"])` → extract → auto-trigger review |
| **Agent Runner** | Singleton `AgentRunner` class with dedicated asyncio thread |
| **Context Passing** | Full `Message` history from DB passed on every agent call |

### 3.2 Security Reviewer Agent (`app/agent.py`)

| Aspect | Detail |
|---|---|
| **Framework** | Microsoft Agent Framework (`agent-framework`) |
| **LLM** | Azure AI Foundry — GPT-4.1 |
| **Auth** | Azure CLI credential (`az login`) |
| **Tools** | 6 function tools + 1 MCP tool (4 sub-tools) |
| **Session** | `AgentSession` per chat for conversation continuity |
| **History** | `InMemoryHistoryProvider` (per agent session) |

### 3.3 IaC Parser Tools (`app/tools/iac_parser.py`)

| Tool | Purpose | Technology |
|---|---|---|
| `scan_iac_folder` | Inventory .tf/.bicep files, detect AVM modules | pathlib |
| `parse_terraform_files` | Extract resources from user .tf files | python-hcl2 |
| `parse_bicep_files` | Transpile .bicep → ARM JSON, extract resources | bicep CLI + json |
| `parse_avm_modules` | Parse AVM module resources + merge user variables | python-hcl2 + modules.json |

**Key behaviors:**
- Skips `.terraform/` vendor modules in user file parsing
- Filters HCL2 metadata (`__comments__`, `__is_block__`)
- Strips quoted keys from HCL2 parser output
- Maps 70+ Terraform resource types to Azure resource types
- Marks unresolved expressions as `<expression: ...>`

### 3.4 Comparison Engine (`app/tools/comparison.py`)

| Check Type | Logic |
|---|---|
| `equals` | Property value matches expected (case-insensitive) |
| `not_equals` | Property value differs from forbidden value |
| `exists` | Property is present (any value) |
| `minimum` | Numeric value ≥ threshold |

**Verdict states:**
| Status | Meaning |
|---|---|
| ✅ PASS | Configuration meets baseline recommendation |
| ❌ FAIL | Configuration does not meet baseline |
| ⚠️ UNKNOWN | Cannot determine statically (dynamic expression, unresolved variable) |
| ➖ N/A | No automated check available for this control |

### 3.5 Azure Baselines MCP Server (`mcp_server/server.py`)

| Aspect | Detail |
|---|---|
| **Protocol** | MCP (Model Context Protocol) via stdio transport |
| **Framework** | FastMCP |
| **Data** | Pre-scraped JSON files in `mcp_server/baselines/` |
| **Coverage** | 36 Azure resource types, 70+ controls |
| **Refresh** | `python -m mcp_server.scraper` (offline build step) |

### 3.6 Chat Persistence (`app/chat_store.py`)

| Aspect | Detail |
|---|---|
| **Database** | SQLite (`sessions/chat_history.db`) |
| **Tables** | `sessions` (id, name, timestamps), `messages` (role, content, timestamp) |
| **Durability** | WAL journal mode; survives server restarts |
| **Operations** | CRUD for sessions + messages; ordered by `updated_at` |

---

## 4. Data Flow

### 4.1 Complete Review Flow

```
User uploads .zip in sidebar
        │
        ▼
┌───────────────┐
│ 1. EXTRACT    │  Browser → Streamlit file_uploader
│               │  Extract ZIP to uploads/<id>/
│               │  Detect .tf and .bicep files
└───────┬───────┘
        │ User clicks "Start Security Review"
        ▼
┌───────────────┐
│ 2. SCAN       │  Agent calls: scan_iac_folder(path)
│               │  → Inventory of .tf/.bicep files
│               │  → Detect .terraform/modules/modules.json
│               │  → Flag has_avm_modules = true/false
└───────┬───────┘
        │
        ├──────────────────────┐
        ▼                      ▼
┌───────────────┐      ┌───────────────┐
│ 3a. PARSE     │      │ 3b. PARSE     │
│    USER CODE  │      │    AVM MODULES│
│               │      │               │
│ parse_terraform│     │ parse_avm_    │
│ _files()      │      │ modules()     │
│               │      │               │
│ • Skip        │      │ • Read        │
│   .terraform/ │      │   modules.json│
│ • HCL2 parse  │      │ • Parse each  │
│ • Map to Azure│      │   module's .tf│
│   types       │      │ • Extract vars│
│ • Flatten     │      │   + defaults  │
│   properties  │      │ • Merge user  │
│               │      │   overrides   │
│ → 50 resources│      │ → 232         │
│   42 types    │      │   resources   │
└───────┬───────┘      └───────┬───────┘
        │                      │
        └──────────┬───────────┘
                   │ Combined: 282 resources, 42+ Azure types
                   ▼
┌──────────────────────────────┐
│ 4. BASELINE LOOKUP           │
│                              │
│ For EACH Azure resource type:│
│   Agent calls MCP tool:      │
│   search_baseline(type)      │
│                              │
│   MCP Server reads from      │
│   baselines/*.json           │
│                              │
│   Returns controls with:     │
│   • ID (e.g., NS-2, DP-3)   │
│   • Category                 │
│   • Title                    │
│   • Severity                 │
│   • check_properties         │
│   • Recommendation           │
│                              │
│ → 70+ controls retrieved     │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ 5. COMPARE                   │
│                              │
│ For each resource + baseline:│
│   compare_resource_with_     │
│   baseline(resource, base)   │
│                              │
│   Per control:               │
│   ┌─────────────────────┐    │
│   │ Property present?   │    │
│   │  No → FAIL          │    │
│   │  Yes, dynamic → UNK │    │
│   │  Yes, matches → PASS│    │
│   │  Yes, mismatch→FAIL │    │
│   │  No check def → N/A │    │
│   └─────────────────────┘    │
│                              │
│ → Summary per resource:      │
│   pass/fail/unknown/n_a      │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ 6. REPORT                    │
│                              │
│ LLM synthesizes findings     │
│ into structured report:      │
│                              │
│ • Per resource type section  │
│ • Control-by-control table   │
│ • ✅/❌/⚠️/➖ verdicts       │
│ • Remediation suggestions    │
│ • Risk summary               │
│                              │
│ → 10,000-15,000 char report  │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ 7. PERSIST + DISPLAY         │
│                              │
│ • Response saved to SQLite   │
│ • Rendered in Streamlit chat │
│ • User can ask follow-ups    │
│   with full context retained │
└──────────────────────────────┘
```

### 4.2 Follow-up Question Flow

```
User: "What about the Key Vault security?"
        │
        ▼
┌──────────────────────────────┐
│ Load full chat history       │
│ from SQLite (all prior       │
│ messages in this session)    │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ Build Message[] array:       │
│   [user_msg1, asst_resp1,    │
│    user_msg2, asst_resp2,    │
│    ..., current_question]    │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ agent.run(messages, session) │
│                              │
│ Agent has full context:      │
│ • Knows which folder was     │
│   scanned                    │
│ • Remembers all resources    │
│   found                      │
│ • Can reference prior        │
│   findings                   │
│ • May call tools again for   │
│   deeper analysis            │
└──────────────┬───────────────┘
               │
               ▼
┌──────────────────────────────┐
│ Response with context-aware  │
│ answer about Key Vault       │
│ (references prior scan data) │
└──────────────────────────────┘
```

### 4.3 Session Persistence Flow

```
                    ┌──────────────┐
                    │  Browser     │
                    │  (Streamlit) │
                    └──────┬───────┘
                           │
            ┌──────────────┼──────────────┐
            ▼              ▼              ▼
     ┌────────────┐ ┌────────────┐ ┌────────────┐
     │ Session A  │ │ Session B  │ │ Session C  │
     │ "infra-    │ │ "prod-     │ │ "New Chat" │
     │  review"   │ │  audit"    │ │            │
     └──────┬─────┘ └──────┬─────┘ └──────┬─────┘
            │              │              │
            ▼              ▼              ▼
     ┌─────────────────────────────────────────┐
     │          SQLite (chat_history.db)        │
     │                                         │
     │  sessions:                              │
     │  ┌─────┬───────────┬────────────────┐   │
     │  │ id  │ name      │ updated_at     │   │
     │  ├─────┼───────────┼────────────────┤   │
     │  │ a1  │ infra-rev │ 2026-05-02T... │   │
     │  │ b2  │ prod-audit│ 2026-05-01T... │   │
     │  │ c3  │ New Chat  │ 2026-05-02T... │   │
     │  └─────┴───────────┴────────────────┘   │
     │                                         │
     │  messages:                              │
     │  ┌────┬─────┬──────┬────────────────┐   │
     │  │ id │ sid │ role │ content        │   │
     │  ├────┼─────┼──────┼────────────────┤   │
     │  │ 1  │ a1  │ user │ Scan uploads/..│   │
     │  │ 2  │ a1  │ asst │ Found 282 res..│   │
     │  │ 3  │ a1  │ user │ Key Vault?     │   │
     │  │ 4  │ a1  │ asst │ KV has 4 ctrl..│   │
     │  │ 5  │ b2  │ user │ Review prod/.. │   │
     │  │ ...│     │      │                │   │
     │  └────┴─────┴──────┴────────────────┘   │
     └─────────────────────────────────────────┘
            │
            │  On server restart:
            │  Sessions reload from DB
            │  Full history available
            ▼
     User can continue any prior conversation
```

---

## 5. Security Baseline Coverage

### 5.1 Resource Types with Baselines (36)

| Category | Resource Types | Controls |
|---|---|---|
| **Compute** | Virtual Machines | 4 |
| **Containers** | AKS, Container Registry | 4, 3 |
| **Data** | Storage Accounts (+containers), Cosmos DB, PostgreSQL, Redis | 6+1, 0, 0, 0 |
| **Database** | SQL Servers (+databases, +elastic pools, +firewall rules) | 4+3+1+1 |
| **Integration** | Data Factory (+runtimes, +linked services, +managed PEs), Logic Apps | 6+1+2+1, 3 |
| **Analytics** | Databricks (+access connectors), Log Analytics, EventHub (+eventhubs) | 6+1, 4, 5+2 |
| **Identity** | Role Assignments | 3 |
| **Key Management** | Key Vault (+keys, +secrets) | 4+1+1 |
| **Networking** | VNets, NSGs (+rules), Private Endpoints, Route Tables, Subnet Associations (NSG+RT) | 3, 3+1, 2, 2, 1+1 |
| **Governance** | Resource Groups, Diagnostic Settings | 2, 2 |
| **Web** | App Service / Function Apps | 4 |

### 5.2 Control Categories

| Category | Example Controls |
|---|---|
| **NS — Network Security** | Disable public access, use private endpoints, VNet integration, NSG rules |
| **DP — Data Protection** | TLS 1.2, encryption in transit, CMK, infrastructure encryption, soft delete |
| **IM — Identity Management** | Managed identity, Azure AD auth, RBAC, disable shared keys |
| **LT — Logging & Threat Detection** | Diagnostic settings, auditing, log retention |
| **PA — Privileged Access** | Least-privilege roles, disable local accounts, disable legacy features |
| **AM — Asset Management** | Resource locks, tagging governance |

---

## 6. Technology Stack

| Layer | Technology |
|---|---|
| **Frontend** | Streamlit |
| **Agent Framework** | Microsoft Agent Framework (`agent-framework`) |
| **LLM** | Azure AI Foundry — GPT-4.1 |
| **MCP Server** | FastMCP (stdio transport) |
| **IaC Parsing** | python-hcl2 (Terraform), Bicep CLI (Bicep) |
| **Persistence** | SQLite (chat history) |
| **Baseline Data** | Pre-scraped JSON from learn.microsoft.com |
| **Auth** | Azure CLI credential |
| **HTTP** | httpx + BeautifulSoup (baseline scraping) |

---

## 7. File Structure

```
AI_SECURITY_REVIEWER/
├── .env                              # Azure credentials
├── .gitignore                        # Git exclusions
├── agent.py                          # Streamlit UI entry point
├── requirements.txt                  # Python dependencies
├── README.md                         # Setup & usage docs
│
├── app/                              # Agent application
│   ├── __init__.py                   # Package init
│   ├── agent.py                      # Agent definition + tool wiring
│   ├── chat_store.py                 # SQLite session persistence
│   ├── config.py                     # Configuration management
│   ├── prompts.py                    # System prompts
│   └── tools/                        # Agent function tools
│       ├── __init__.py
│       ├── iac_parser.py             # TF/Bicep/AVM parsing (70+ type mappings)
│       ├── comparison.py             # Security comparison engine
│       └── file_upload.py            # ZIP extraction
│
├── mcp_server/                       # Azure Baselines MCP server
│   ├── __init__.py
│   ├── server.py                     # MCP server (FastMCP, stdio)
│   ├── scraper.py                    # Baseline scraper + control definitions
│   └── baselines/                    # Pre-built baseline JSON (36 files)
│       ├── index.json
│       ├── microsoft_storage_storageaccounts.json
│       ├── microsoft_keyvault_vaults.json
│       └── ... (36 baseline files)
│
├── sessions/                         # SQLite DB (gitignored)
│   └── chat_history.db
│
├── uploads/                          # Extracted ZIPs (gitignored)
│
├── docs/                             # Documentation
│   └── HLD.md                        # This document
│
└── tests/
    └── fixtures/
        ├── sample_terraform/
        │   └── main.tf
        └── sample_bicep/
            └── main.bicep
```

---

## 8. Limitations & Future Enhancements

### Current Limitations

| Limitation | Impact | Mitigation |
|---|---|---|
| Static analysis only | Cannot resolve variables, locals, `count`/`for_each` | Mark as UNKNOWN; document clearly |
| No `terraform plan` | Unresolved expressions in complex modules | AVM parser merges defaults as best-effort |
| Baseline data is point-in-time | May lag behind Azure updates | Run `python -m mcp_server.scraper` to refresh |
| Non-azurerm providers unmapped | `databricks_*`, `azapi_*` not mapped | Agent provides best-practice guidance instead |
| In-memory agent sessions | Agent session state lost on restart (chat history preserved in DB) | Full message history replayed from SQLite |

### Future Enhancements

| Enhancement | Value |
|---|---|
| `.tfvars` parsing | Resolve more variables for higher-fidelity analysis |
| Live Azure integration | Query Azure Policy / Defender for Cloud for real-time compliance |
| PDF/HTML report export | Generate downloadable compliance reports |
| CI/CD integration | Run as a pipeline step with exit codes for pass/fail |
| Multi-cloud support | Extend to AWS CloudFormation / GCP Deployment Manager |
| Custom baseline rules | Allow organizations to define custom security controls |
