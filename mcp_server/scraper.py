"""Azure Security Baselines scraper.

Fetches Azure Security Baseline documents from learn.microsoft.com
and converts them into structured JSON for the MCP server.

Usage:
    python -m mcp_server.scraper

This is an offline build step. Run it to refresh the baselines data.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import httpx
from bs4 import BeautifulSoup

BASELINES_DIR = Path(__file__).resolve().parent / "baselines"
BASELINES_DIR.mkdir(parents=True, exist_ok=True)

# Azure Security Baseline documentation URLs per resource type
BASELINE_URLS = {
    "Microsoft.Storage/storageAccounts": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/storage-security-baseline",
    "Microsoft.KeyVault/vaults": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/key-vault-security-baseline",
    "Microsoft.Network/virtualNetworks": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/virtual-network-security-baseline",
    "Microsoft.Network/networkSecurityGroups": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/network-security-groups-security-baseline",
    "Microsoft.Web/sites": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/app-service-security-baseline",
    "Microsoft.Sql/servers": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/azure-sql-security-baseline",
    "Microsoft.ContainerRegistry/registries": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/container-registry-security-baseline",
    "Microsoft.ContainerService/managedClusters": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/azure-kubernetes-service-aks-security-baseline",
    "Microsoft.Compute/virtualMachines": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/virtual-machines-linux-security-baseline",
    "Microsoft.DocumentDB/databaseAccounts": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/azure-cosmos-db-security-baseline",
    "Microsoft.DBforPostgreSQL/flexibleServers": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/postgresql-security-baseline",
    "Microsoft.Cache/redis": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/azure-cache-for-redis-security-baseline",
    "Microsoft.DataFactory/factories": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/data-factory-security-baseline",
    "Microsoft.Databricks/workspaces": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/azure-databricks-security-baseline",
    "Microsoft.EventHub/namespaces": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/event-hubs-security-baseline",
    "Microsoft.OperationalInsights/workspaces": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/azure-monitor-security-baseline",
    "Microsoft.Network/privateEndpoints": "",
    "Microsoft.Logic/workflows": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/logic-apps-security-baseline",
    "Microsoft.Authorization/roleAssignments": "",
    "Microsoft.Sql/servers/databases": "https://learn.microsoft.com/en-us/security/benchmark/azure/baselines/azure-sql-security-baseline",
    "Microsoft.DataFactory/factories/integrationRuntimes": "",
    "Microsoft.DataFactory/factories/linkedservices": "",
    "Microsoft.DataFactory/factories/managedVirtualNetworks/managedPrivateEndpoints": "",
    "Microsoft.Databricks/accessConnectors": "",
    "Microsoft.EventHub/namespaces/eventhubs": "",
    "Microsoft.Insights/diagnosticSettings": "",
    "Microsoft.Network/networkSecurityGroups/securityRules": "",
    "Microsoft.Network/routeTables": "",
    "Microsoft.Resources/resourceGroups": "",
    "Microsoft.Network/virtualNetworks/subnets/networkSecurityGroupAssociation": "",
    "Microsoft.Network/virtualNetworks/subnets/routeTableAssociation": "",
    "Microsoft.Sql/servers/firewallRules": "",
    "Microsoft.Sql/servers/elasticPools": "",
    "Microsoft.Storage/storageAccounts/blobServices/containers": "",
    "Microsoft.KeyVault/vaults/keys": "",
    "Microsoft.KeyVault/vaults/secrets": "",
}

# Well-known security-relevant IaC properties per resource type for automated checks
RESOURCE_CHECK_PROPERTIES = {
    "Microsoft.Storage/storageAccounts": [
        {"id": "NS-2", "category": "Network Security", "title": "Disable public network access", "severity": "High",
         "recommendation": "Set public_network_access_enabled = false or network_rules default_action = Deny",
         "check_properties": [
             {"property": "public_network_access_enabled", "expected": "false", "check_type": "equals"},
         ]},
        {"id": "DP-3", "category": "Data Protection", "title": "Enable encryption in transit (HTTPS only)", "severity": "High",
         "recommendation": "Set enable_https_traffic_only = true (or https_traffic_only_enabled)",
         "check_properties": [
             {"property": "enable_https_traffic_only", "expected": "true", "check_type": "equals"},
         ]},
        {"id": "DP-4", "category": "Data Protection", "title": "Use minimum TLS 1.2", "severity": "High",
         "recommendation": "Set min_tls_version = TLS1_2",
         "check_properties": [
             {"property": "min_tls_version", "expected": "TLS1_2", "check_type": "equals"},
         ]},
        {"id": "DP-5", "category": "Data Protection", "title": "Enable infrastructure encryption", "severity": "Medium",
         "recommendation": "Set infrastructure_encryption_enabled = true",
         "check_properties": [
             {"property": "infrastructure_encryption_enabled", "expected": "true", "check_type": "equals"},
         ]},
        {"id": "LT-4", "category": "Logging and Threat Detection", "title": "Enable diagnostic logging", "severity": "Medium",
         "recommendation": "Configure diagnostic settings for blob, queue, table, and file services",
         "check_properties": []},
        {"id": "IM-1", "category": "Identity Management", "title": "Use Azure AD authentication", "severity": "Medium",
         "recommendation": "Set shared_access_key_enabled = false to enforce AAD auth",
         "check_properties": [
             {"property": "shared_access_key_enabled", "expected": "false", "check_type": "equals"},
         ]},
    ],
    "Microsoft.KeyVault/vaults": [
        {"id": "NS-2", "category": "Network Security", "title": "Disable public network access", "severity": "High",
         "recommendation": "Set public_network_access_enabled = false",
         "check_properties": [
             {"property": "public_network_access_enabled", "expected": "false", "check_type": "equals"},
         ]},
        {"id": "DP-6", "category": "Data Protection", "title": "Enable soft delete", "severity": "High",
         "recommendation": "Set soft_delete_retention_days >= 7 (enabled by default)",
         "check_properties": [
             {"property": "soft_delete_retention_days", "expected": "7", "check_type": "minimum"},
         ]},
        {"id": "DP-7", "category": "Data Protection", "title": "Enable purge protection", "severity": "High",
         "recommendation": "Set purge_protection_enabled = true",
         "check_properties": [
             {"property": "purge_protection_enabled", "expected": "true", "check_type": "equals"},
         ]},
        {"id": "IM-1", "category": "Identity Management", "title": "Use RBAC authorization", "severity": "Medium",
         "recommendation": "Set enable_rbac_authorization = true",
         "check_properties": [
             {"property": "enable_rbac_authorization", "expected": "true", "check_type": "equals"},
         ]},
    ],
    "Microsoft.Network/networkSecurityGroups": [
        {"id": "NS-1", "category": "Network Security", "title": "Restrict inbound SSH access", "severity": "High",
         "recommendation": "Do not allow unrestricted SSH (port 22) from 0.0.0.0/0 or *",
         "check_properties": []},
        {"id": "NS-2", "category": "Network Security", "title": "Restrict inbound RDP access", "severity": "High",
         "recommendation": "Do not allow unrestricted RDP (port 3389) from 0.0.0.0/0 or *",
         "check_properties": []},
        {"id": "LT-4", "category": "Logging and Threat Detection", "title": "Enable NSG flow logs", "severity": "Medium",
         "recommendation": "Enable Network Watcher NSG flow logs",
         "check_properties": []},
    ],
    "Microsoft.Sql/servers": [
        {"id": "NS-2", "category": "Network Security", "title": "Disable public network access", "severity": "High",
         "recommendation": "Set public_network_access_enabled = false",
         "check_properties": [
             {"property": "public_network_access_enabled", "expected": "false", "check_type": "equals"},
         ]},
        {"id": "DP-3", "category": "Data Protection", "title": "Use minimum TLS 1.2", "severity": "High",
         "recommendation": "Set minimum_tls_version = 1.2",
         "check_properties": [
             {"property": "minimum_tls_version", "expected": "1.2", "check_type": "equals"},
         ]},
        {"id": "IM-1", "category": "Identity Management", "title": "Enable Azure AD admin", "severity": "High",
         "recommendation": "Configure azuread_administrator block",
         "check_properties": [
             {"property": "azuread_administrator", "expected": "true", "check_type": "exists"},
         ]},
        {"id": "LT-1", "category": "Logging and Threat Detection", "title": "Enable auditing", "severity": "High",
         "recommendation": "Enable extended_auditing_policy or Microsoft Defender for SQL",
         "check_properties": []},
    ],
    "Microsoft.ContainerRegistry/registries": [
        {"id": "NS-2", "category": "Network Security", "title": "Disable public network access", "severity": "High",
         "recommendation": "Set public_network_access_enabled = false",
         "check_properties": [
             {"property": "public_network_access_enabled", "expected": "false", "check_type": "equals"},
         ]},
        {"id": "DP-5", "category": "Data Protection", "title": "Enable content trust", "severity": "Medium",
         "recommendation": "Enable content trust for image signing verification",
         "check_properties": []},
        {"id": "IM-3", "category": "Identity Management", "title": "Disable admin user", "severity": "High",
         "recommendation": "Set admin_enabled = false",
         "check_properties": [
             {"property": "admin_enabled", "expected": "false", "check_type": "equals"},
         ]},
    ],
    "Microsoft.ContainerService/managedClusters": [
        {"id": "NS-2", "category": "Network Security", "title": "Use private cluster", "severity": "High",
         "recommendation": "Set private_cluster_enabled = true",
         "check_properties": [
             {"property": "private_cluster_enabled", "expected": "true", "check_type": "equals"},
         ]},
        {"id": "NS-3", "category": "Network Security", "title": "Use Azure network policy", "severity": "Medium",
         "recommendation": "Set network_profile.network_policy = azure or calico",
         "check_properties": [
             {"property": "network_profile.network_policy", "expected": "azure", "check_type": "exists"},
         ]},
        {"id": "IM-1", "category": "Identity Management", "title": "Enable Azure AD RBAC", "severity": "High",
         "recommendation": "Enable azure_active_directory_role_based_access_control",
         "check_properties": []},
        {"id": "PA-7", "category": "Privileged Access", "title": "Disable local accounts", "severity": "High",
         "recommendation": "Set local_account_disabled = true",
         "check_properties": [
             {"property": "local_account_disabled", "expected": "true", "check_type": "equals"},
         ]},
    ],
    "Microsoft.Compute/virtualMachines": [
        {"id": "DP-4", "category": "Data Protection", "title": "Enable disk encryption", "severity": "High",
         "recommendation": "Use Azure Disk Encryption or encryption at host",
         "check_properties": []},
        {"id": "ES-1", "category": "Endpoint Security", "title": "Use managed disks", "severity": "High",
         "recommendation": "Use managed disks instead of unmanaged disks",
         "check_properties": []},
        {"id": "NS-1", "category": "Network Security", "title": "Avoid public IP on VMs", "severity": "High",
         "recommendation": "Do not assign public IP directly to VMs",
         "check_properties": []},
        {"id": "IM-3", "category": "Identity Management", "title": "Disable password authentication (Linux)", "severity": "Medium",
         "recommendation": "Set disable_password_authentication = true for Linux VMs",
         "check_properties": [
             {"property": "disable_password_authentication", "expected": "true", "check_type": "equals"},
         ]},
    ],
    "Microsoft.Web/sites": [
        {"id": "NS-2", "category": "Network Security", "title": "Disable public network access", "severity": "Medium",
         "recommendation": "Set public_network_access_enabled = false for non-public apps",
         "check_properties": []},
        {"id": "DP-3", "category": "Data Protection", "title": "Enforce HTTPS only", "severity": "High",
         "recommendation": "Set https_only = true",
         "check_properties": [
             {"property": "https_only", "expected": "true", "check_type": "equals"},
         ]},
        {"id": "DP-4", "category": "Data Protection", "title": "Use minimum TLS 1.2", "severity": "High",
         "recommendation": "Set site_config.minimum_tls_version = 1.2",
         "check_properties": [
             {"property": "site_config.minimum_tls_version", "expected": "1.2", "check_type": "equals"},
         ]},
        {"id": "IM-4", "category": "Identity Management", "title": "Use managed identity", "severity": "Medium",
         "recommendation": "Enable system-assigned or user-assigned managed identity",
         "check_properties": []},
    ],
    "Microsoft.Network/virtualNetworks": [
        {"id": "NS-1", "category": "Network Security", "title": "Associate NSG with subnets", "severity": "High",
         "recommendation": "Ensure all subnets have an associated Network Security Group",
         "check_properties": []},
        {"id": "NS-4", "category": "Network Security", "title": "Enable DDoS protection", "severity": "Medium",
         "recommendation": "Enable Azure DDoS Protection Standard on the VNet",
         "check_properties": []},
        {"id": "LT-4", "category": "Logging and Threat Detection", "title": "Enable diagnostic logging", "severity": "Medium",
         "recommendation": "Enable diagnostic settings for the virtual network",
         "check_properties": []},
    ],
    "Microsoft.DataFactory/factories": [
        {"id": "NS-2", "category": "Network Security", "title": "Use managed virtual network", "severity": "High",
         "recommendation": "Set managed_virtual_network_enabled = true",
         "check_properties": [
             {"property": "managed_virtual_network_enabled", "expected": "true", "check_type": "equals"},
         ]},
        {"id": "NS-3", "category": "Network Security", "title": "Use private endpoints", "severity": "High",
         "recommendation": "Configure private endpoints for Data Factory",
         "check_properties": []},
        {"id": "IM-1", "category": "Identity Management", "title": "Use managed identity", "severity": "High",
         "recommendation": "Enable system-assigned managed identity (identity.type = SystemAssigned)",
         "check_properties": [
             {"property": "identity[0].type", "expected": "SystemAssigned", "check_type": "equals"},
         ]},
        {"id": "DP-3", "category": "Data Protection", "title": "Encrypt with customer-managed keys", "severity": "Medium",
         "recommendation": "Configure customer-managed key encryption if required",
         "check_properties": []},
        {"id": "LT-4", "category": "Logging and Threat Detection", "title": "Enable diagnostic logging", "severity": "Medium",
         "recommendation": "Enable diagnostic settings for monitoring pipeline runs",
         "check_properties": []},
        {"id": "NS-4", "category": "Network Security", "title": "Disable public network access", "severity": "High",
         "recommendation": "Set public_network_access_enabled = false",
         "check_properties": [
             {"property": "public_network_access_enabled", "expected": "false", "check_type": "equals"},
         ]},
    ],
    "Microsoft.Databricks/workspaces": [
        {"id": "NS-1", "category": "Network Security", "title": "Deploy in VNet (VNet injection)", "severity": "High",
         "recommendation": "Configure custom_parameters with virtual_network_id and private/public subnets",
         "check_properties": []},
        {"id": "NS-2", "category": "Network Security", "title": "Disable public network access", "severity": "High",
         "recommendation": "Set public_network_access_enabled = false (No Public IP workspace)",
         "check_properties": [
             {"property": "public_network_access_enabled", "expected": "false", "check_type": "equals"},
         ]},
        {"id": "DP-3", "category": "Data Protection", "title": "Enable DBFS encryption with CMK", "severity": "Medium",
         "recommendation": "Configure customer-managed keys for DBFS root encryption",
         "check_properties": []},
        {"id": "IM-1", "category": "Identity Management", "title": "Use managed identity for access connector", "severity": "High",
         "recommendation": "Use Databricks Access Connector with managed identity for Unity Catalog",
         "check_properties": []},
        {"id": "NS-3", "category": "Network Security", "title": "Use private endpoints", "severity": "High",
         "recommendation": "Configure private endpoints for browser auth and API",
         "check_properties": []},
        {"id": "PA-7", "category": "Privileged Access", "title": "Disable legacy DBFS", "severity": "Medium",
         "recommendation": "Disable legacy DBFS to prevent unmanaged storage access",
         "check_properties": []},
    ],
    "Microsoft.EventHub/namespaces": [
        {"id": "NS-2", "category": "Network Security", "title": "Disable public network access", "severity": "High",
         "recommendation": "Set public_network_access_enabled = false",
         "check_properties": [
             {"property": "public_network_access_enabled", "expected": "false", "check_type": "equals"},
         ]},
        {"id": "DP-4", "category": "Data Protection", "title": "Use minimum TLS 1.2", "severity": "High",
         "recommendation": "Set minimum_tls_version = 1.2",
         "check_properties": [
             {"property": "minimum_tls_version", "expected": "1.2", "check_type": "equals"},
         ]},
        {"id": "IM-1", "category": "Identity Management", "title": "Use managed identity", "severity": "Medium",
         "recommendation": "Enable system-assigned managed identity and use Azure RBAC",
         "check_properties": []},
        {"id": "LT-4", "category": "Logging and Threat Detection", "title": "Enable diagnostic logging", "severity": "Medium",
         "recommendation": "Enable diagnostic settings for the Event Hub namespace",
         "check_properties": []},
        {"id": "NS-3", "category": "Network Security", "title": "Use private endpoints", "severity": "High",
         "recommendation": "Configure private endpoints for the namespace",
         "check_properties": []},
    ],
    "Microsoft.OperationalInsights/workspaces": [
        {"id": "NS-2", "category": "Network Security", "title": "Disable public network access for ingestion", "severity": "Medium",
         "recommendation": "Set public_network_access_for_ingestion = Disabled",
         "check_properties": [
             {"property": "internet_ingestion_enabled", "expected": "false", "check_type": "equals"},
         ]},
        {"id": "NS-3", "category": "Network Security", "title": "Disable public network access for queries", "severity": "Medium",
         "recommendation": "Set public_network_access_for_query = Disabled",
         "check_properties": [
             {"property": "internet_query_enabled", "expected": "false", "check_type": "equals"},
         ]},
        {"id": "DP-5", "category": "Data Protection", "title": "Enable customer-managed key encryption", "severity": "Medium",
         "recommendation": "Configure CMK encryption for workspace data at rest",
         "check_properties": []},
        {"id": "LT-1", "category": "Logging and Threat Detection", "title": "Set adequate retention", "severity": "Medium",
         "recommendation": "Set retention_in_days >= 90 for compliance",
         "check_properties": [
             {"property": "retention_in_days", "expected": "90", "check_type": "minimum"},
         ]},
    ],
    "Microsoft.Network/privateEndpoints": [
        {"id": "NS-1", "category": "Network Security", "title": "Place in correct subnet", "severity": "High",
         "recommendation": "Deploy private endpoints in a dedicated subnet with NSG",
         "check_properties": []},
        {"id": "NS-2", "category": "Network Security", "title": "Configure private DNS zone", "severity": "High",
         "recommendation": "Integrate private endpoints with private DNS zones for name resolution",
         "check_properties": []},
    ],
    "Microsoft.Logic/workflows": [
        {"id": "NS-2", "category": "Network Security", "title": "Restrict access", "severity": "High",
         "recommendation": "Configure access_control to restrict trigger and content access by IP",
         "check_properties": []},
        {"id": "IM-1", "category": "Identity Management", "title": "Use managed identity", "severity": "Medium",
         "recommendation": "Enable managed identity for secure connections to other services",
         "check_properties": []},
        {"id": "LT-4", "category": "Logging and Threat Detection", "title": "Enable diagnostic logging", "severity": "Medium",
         "recommendation": "Enable diagnostic settings for workflow run tracking",
         "check_properties": []},
    ],
    "Microsoft.Authorization/roleAssignments": [
        {"id": "PA-1", "category": "Privileged Access", "title": "Use least-privilege roles", "severity": "High",
         "recommendation": "Assign the most restrictive built-in role needed. Avoid Owner and Contributor where possible.",
         "check_properties": []},
        {"id": "PA-2", "category": "Privileged Access", "title": "Avoid wildcard scope", "severity": "High",
         "recommendation": "Scope role assignments to specific resource groups or resources, not subscriptions.",
         "check_properties": []},
        {"id": "IM-2", "category": "Identity Management", "title": "Assign to groups not individuals", "severity": "Medium",
         "recommendation": "Use Azure AD groups for role assignments instead of individual service principals.",
         "check_properties": []},
    ],
    "Microsoft.Sql/servers/databases": [
        {"id": "DP-1", "category": "Data Protection", "title": "Enable TDE", "severity": "High",
         "recommendation": "Transparent Data Encryption should be enabled (enabled by default).",
         "check_properties": []},
        {"id": "DP-3", "category": "Data Protection", "title": "Use customer-managed keys for TDE", "severity": "Medium",
         "recommendation": "Configure CMK for TDE if regulatory requirements mandate it.",
         "check_properties": []},
        {"id": "LT-4", "category": "Logging and Threat Detection", "title": "Enable auditing", "severity": "High",
         "recommendation": "Enable database-level auditing and Advanced Threat Protection.",
         "check_properties": []},
    ],
    "Microsoft.DataFactory/factories/integrationRuntimes": [
        {"id": "NS-1", "category": "Network Security", "title": "Use VNet-integrated runtime", "severity": "High",
         "recommendation": "Set virtual_network_enabled = true for Azure-hosted integration runtimes.",
         "check_properties": [
             {"property": "virtual_network_enabled", "expected": "true", "check_type": "equals"},
         ]},
    ],
    "Microsoft.DataFactory/factories/linkedservices": [
        {"id": "IM-1", "category": "Identity Management", "title": "Use managed identity for auth", "severity": "High",
         "recommendation": "Use managed identity or Key Vault references instead of connection strings with embedded credentials.",
         "check_properties": []},
        {"id": "DP-2", "category": "Data Protection", "title": "Store secrets in Key Vault", "severity": "High",
         "recommendation": "Use Key Vault linked service for all credential references.",
         "check_properties": []},
    ],
    "Microsoft.Databricks/accessConnectors": [
        {"id": "IM-1", "category": "Identity Management", "title": "Use managed identity", "severity": "High",
         "recommendation": "Enable system-assigned managed identity (identity.type = SystemAssigned).",
         "check_properties": [
             {"property": "identity[0].type", "expected": "SystemAssigned", "check_type": "equals"},
         ]},
    ],
    "Microsoft.EventHub/namespaces/eventhubs": [
        {"id": "DP-4", "category": "Data Protection", "title": "Configure retention", "severity": "Medium",
         "recommendation": "Set message_retention >= 1 for data recovery.",
         "check_properties": [
             {"property": "message_retention", "expected": "1", "check_type": "minimum"},
         ]},
        {"id": "DP-5", "category": "Data Protection", "title": "Set partition count appropriately", "severity": "Low",
         "recommendation": "Set partition_count based on throughput needs; cannot be changed after creation.",
         "check_properties": []},
    ],
    "Microsoft.Insights/diagnosticSettings": [
        {"id": "LT-4", "category": "Logging and Threat Detection", "title": "Send to Log Analytics", "severity": "High",
         "recommendation": "Configure diagnostic settings to send logs to a Log Analytics workspace.",
         "check_properties": []},
        {"id": "LT-5", "category": "Logging and Threat Detection", "title": "Enable all log categories", "severity": "Medium",
         "recommendation": "Enable all relevant log categories (audit, operational, security).",
         "check_properties": []},
    ],
    "Microsoft.Network/networkSecurityGroups/securityRules": [
        {"id": "NS-1", "category": "Network Security", "title": "Avoid unrestricted inbound access", "severity": "High",
         "recommendation": "Do not use source_address_prefix = '*' or '0.0.0.0/0' for sensitive ports (22, 3389, 443).",
         "check_properties": [
             {"property": "source_address_prefix", "expected": "*", "check_type": "not_equals"},
         ]},
    ],
    "Microsoft.Network/routeTables": [
        {"id": "NS-1", "category": "Network Security", "title": "Force traffic through firewall", "severity": "Medium",
         "recommendation": "Configure UDRs to route traffic through Azure Firewall or NVA for inspection.",
         "check_properties": []},
        {"id": "NS-2", "category": "Network Security", "title": "Disable BGP route propagation when needed", "severity": "Medium",
         "recommendation": "Set disable_bgp_route_propagation = true to prevent unintended route leaks in hub-spoke topologies.",
         "check_properties": []},
    ],
    "Microsoft.Resources/resourceGroups": [
        {"id": "AM-2", "category": "Asset Management", "title": "Apply resource locks", "severity": "Medium",
         "recommendation": "Apply CanNotDelete locks on production resource groups.",
         "check_properties": []},
        {"id": "AM-3", "category": "Asset Management", "title": "Use consistent tagging", "severity": "Medium",
         "recommendation": "Apply mandatory tags (environment, owner, cost-center) for governance.",
         "check_properties": []},
    ],
    "Microsoft.DataFactory/factories/managedVirtualNetworks/managedPrivateEndpoints": [
        {"id": "NS-1", "category": "Network Security", "title": "Approve private endpoints", "severity": "High",
         "recommendation": "Ensure managed private endpoints are approved on the target resource side.",
         "check_properties": []},
    ],
    "Microsoft.Network/virtualNetworks/subnets/networkSecurityGroupAssociation": [
        {"id": "NS-1", "category": "Network Security", "title": "Ensure NSG is associated", "severity": "High",
         "recommendation": "Every subnet must have an NSG associated for traffic filtering.",
         "check_properties": []},
    ],
    "Microsoft.Network/virtualNetworks/subnets/routeTableAssociation": [
        {"id": "NS-1", "category": "Network Security", "title": "Ensure route table is associated", "severity": "Medium",
         "recommendation": "Associate route tables with subnets to control traffic flow through NVAs or firewalls.",
         "check_properties": []},
    ],
    "Microsoft.Sql/servers/firewallRules": [
        {"id": "NS-1", "category": "Network Security", "title": "Restrict IP ranges", "severity": "High",
         "recommendation": "Do not allow 0.0.0.0-255.255.255.255. Use specific IP ranges. start_ip_address = 0.0.0.0 with end_ip_address = 0.0.0.0 allows Azure services only.",
         "check_properties": [
             {"property": "start_ip_address", "expected": "0.0.0.0", "check_type": "not_equals"},
         ]},
    ],
    "Microsoft.Sql/servers/elasticPools": [
        {"id": "DP-1", "category": "Data Protection", "title": "Use zone-redundant configuration", "severity": "Medium",
         "recommendation": "Enable zone redundancy for high availability.",
         "check_properties": []},
    ],
    "Microsoft.Storage/storageAccounts/blobServices/containers": [
        {"id": "NS-2", "category": "Network Security", "title": "Disable anonymous blob access", "severity": "High",
         "recommendation": "Set container_access_type = private. Never use blob or container level public access.",
         "check_properties": []},
    ],
    "Microsoft.KeyVault/vaults/keys": [
        {"id": "DP-6", "category": "Data Protection", "title": "Set key expiration", "severity": "Medium",
         "recommendation": "Set expiration_date on keys to enforce rotation.",
         "check_properties": []},
    ],
    "Microsoft.KeyVault/vaults/secrets": [
        {"id": "DP-6", "category": "Data Protection", "title": "Set secret expiration", "severity": "Medium",
         "recommendation": "Set expiration_date on secrets to enforce rotation.",
         "check_properties": []},
    ],
}


def scrape_baseline_page(url: str) -> list[dict]:
    """Scrape an Azure Security Baseline page and extract control sections.

    Returns a list of control dicts with id, category, title, description.
    Note: This provides supplementary documentation text. The primary check
    definitions come from RESOURCE_CHECK_PROPERTIES.
    """
    try:
        resp = httpx.get(url, follow_redirects=True, timeout=30)
        resp.raise_for_status()
    except Exception as e:
        return [{"error": f"Failed to fetch {url}: {e}"}]

    soup = BeautifulSoup(resp.text, "html.parser")
    controls = []

    # Azure baseline pages use h2/h3 headings for control categories and controls
    for heading in soup.find_all(["h2", "h3"]):
        text = heading.get_text(strip=True)
        # Match patterns like "NS-1: ..." or "DP-3: ..."
        match = re.match(r"([A-Z]{2}-\d+):\s*(.+)", text)
        if match:
            control_id = match.group(1)
            title = match.group(2)

            # Get the description from the following paragraph(s)
            description_parts = []
            for sibling in heading.find_next_siblings():
                if sibling.name in ("h2", "h3"):
                    break
                if sibling.name == "p":
                    description_parts.append(sibling.get_text(strip=True))
                if len(description_parts) >= 3:
                    break

            controls.append({
                "id": control_id,
                "title": title,
                "description": " ".join(description_parts),
            })

    return controls


def build_baseline(resource_type: str, url: str) -> dict:
    """Build a complete baseline document for a resource type."""
    # Start with our curated check properties
    checks = RESOURCE_CHECK_PROPERTIES.get(resource_type, [])

    # Try to enrich with scraped documentation
    scraped = scrape_baseline_page(url)
    scraped_by_id = {c["id"]: c for c in scraped if "id" in c}

    enriched_controls = []
    for check in checks:
        control = dict(check)
        scraped_info = scraped_by_id.get(check["id"], {})
        if scraped_info.get("description") and not control.get("description"):
            control["description"] = scraped_info["description"]
        enriched_controls.append(control)

    return {
        "resource_type": resource_type,
        "source_url": url,
        "controls": enriched_controls,
    }


def scrape_all():
    """Scrape all baselines and save to JSON files."""
    for resource_type, url in BASELINE_URLS.items():
        print(f"Building baseline for {resource_type}...")
        baseline = build_baseline(resource_type, url)

        filename = resource_type.replace("/", "_").replace(".", "_").lower() + ".json"
        output_path = BASELINES_DIR / filename
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(baseline, f, indent=2)
        print(f"  Saved to {output_path} ({len(baseline['controls'])} controls)")

    # Build an index file
    index = {
        "resource_types": list(BASELINE_URLS.keys()),
        "baseline_files": {
            rt: rt.replace("/", "_").replace(".", "_").lower() + ".json"
            for rt in BASELINE_URLS.keys()
        },
    }
    with open(BASELINES_DIR / "index.json", "w", encoding="utf-8") as f:
        json.dump(index, f, indent=2)
    print(f"\nIndex saved. Total: {len(BASELINE_URLS)} resource types.")


if __name__ == "__main__":
    scrape_all()
