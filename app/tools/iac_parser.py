"""IaC parsing tools for Terraform (.tf) and Bicep (.bicep) files.

Provides agent-callable tools to scan folders, parse IaC files, and extract
resource configurations in a normalized format for security analysis.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Annotated

from agent_framework import tool
from pydantic import Field

# Mapping from Terraform provider resource types to Azure resource types
TF_TO_AZURE_RESOURCE_TYPE = {
    "azurerm_storage_account": "Microsoft.Storage/storageAccounts",
    "azurerm_key_vault": "Microsoft.KeyVault/vaults",
    "azurerm_virtual_network": "Microsoft.Network/virtualNetworks",
    "azurerm_subnet": "Microsoft.Network/virtualNetworks/subnets",
    "azurerm_network_security_group": "Microsoft.Network/networkSecurityGroups",
    "azurerm_network_security_rule": "Microsoft.Network/networkSecurityGroups/securityRules",
    "azurerm_app_service": "Microsoft.Web/sites",
    "azurerm_linux_web_app": "Microsoft.Web/sites",
    "azurerm_windows_web_app": "Microsoft.Web/sites",
    "azurerm_function_app": "Microsoft.Web/sites",
    "azurerm_linux_function_app": "Microsoft.Web/sites",
    "azurerm_sql_server": "Microsoft.Sql/servers",
    "azurerm_mssql_server": "Microsoft.Sql/servers",
    "azurerm_sql_database": "Microsoft.Sql/servers/databases",
    "azurerm_mssql_database": "Microsoft.Sql/servers/databases",
    "azurerm_container_registry": "Microsoft.ContainerRegistry/registries",
    "azurerm_kubernetes_cluster": "Microsoft.ContainerService/managedClusters",
    "azurerm_virtual_machine": "Microsoft.Compute/virtualMachines",
    "azurerm_linux_virtual_machine": "Microsoft.Compute/virtualMachines",
    "azurerm_windows_virtual_machine": "Microsoft.Compute/virtualMachines",
    "azurerm_cosmosdb_account": "Microsoft.DocumentDB/databaseAccounts",
    "azurerm_redis_cache": "Microsoft.Cache/redis",
    "azurerm_postgresql_server": "Microsoft.DBforPostgreSQL/servers",
    "azurerm_postgresql_flexible_server": "Microsoft.DBforPostgreSQL/flexibleServers",
    "azurerm_mysql_server": "Microsoft.DBforMySQL/servers",
    "azurerm_mysql_flexible_server": "Microsoft.DBforMySQL/flexibleServers",
    "azurerm_application_gateway": "Microsoft.Network/applicationGateways",
    "azurerm_public_ip": "Microsoft.Network/publicIPAddresses",
    "azurerm_lb": "Microsoft.Network/loadBalancers",
    "azurerm_firewall": "Microsoft.Network/azureFirewalls",
    "azurerm_log_analytics_workspace": "Microsoft.OperationalInsights/workspaces",
    "azurerm_monitor_diagnostic_setting": "Microsoft.Insights/diagnosticSettings",
    "azurerm_data_factory": "Microsoft.DataFactory/factories",
    "azurerm_data_factory_integration_runtime_azure": "Microsoft.DataFactory/factories/integrationRuntimes",
    "azurerm_data_factory_linked_service_azure_databricks": "Microsoft.DataFactory/factories/linkedservices",
    "azurerm_data_factory_linked_service_data_lake_storage_gen2": "Microsoft.DataFactory/factories/linkedservices",
    "azurerm_data_factory_linked_service_key_vault": "Microsoft.DataFactory/factories/linkedservices",
    "azurerm_data_factory_linked_service_sql_server": "Microsoft.DataFactory/factories/linkedservices",
    "azurerm_data_factory_managed_private_endpoint": "Microsoft.DataFactory/factories/managedVirtualNetworks/managedPrivateEndpoints",
    "azurerm_private_endpoint": "Microsoft.Network/privateEndpoints",
    "azurerm_databricks_workspace": "Microsoft.Databricks/workspaces",
    "azurerm_databricks_access_connector": "Microsoft.Databricks/accessConnectors",
    "azurerm_logic_app_workflow": "Microsoft.Logic/workflows",
    "azurerm_role_assignment": "Microsoft.Authorization/roleAssignments",
    "azurerm_route_table": "Microsoft.Network/routeTables",
    "azurerm_subnet_network_security_group_association": "Microsoft.Network/virtualNetworks/subnets/networkSecurityGroupAssociation",
    "azurerm_subnet_route_table_association": "Microsoft.Network/virtualNetworks/subnets/routeTableAssociation",
    "azurerm_resource_group": "Microsoft.Resources/resourceGroups",
    "azurerm_user_assigned_identity": "Microsoft.ManagedIdentity/userAssignedIdentities",
    "azurerm_eventhub_namespace": "Microsoft.EventHub/namespaces",
    "azurerm_eventhub": "Microsoft.EventHub/namespaces/eventhubs",
    "azurerm_servicebus_namespace": "Microsoft.ServiceBus/namespaces",
    "azurerm_cognitive_account": "Microsoft.CognitiveServices/accounts",
    "azurerm_search_service": "Microsoft.Search/searchServices",
    "azurerm_api_management": "Microsoft.ApiManagement/service",
    "azurerm_synapse_workspace": "Microsoft.Synapse/workspaces",
    "azurerm_key_vault_access_policy": "Microsoft.KeyVault/vaults/accessPolicies",
    "azurerm_key_vault_key": "Microsoft.KeyVault/vaults/keys",
    "azurerm_key_vault_secret": "Microsoft.KeyVault/vaults/secrets",
    "azurerm_key_vault_certificate_contacts": "Microsoft.KeyVault/vaults/certificateContacts",
    "azurerm_management_lock": "Microsoft.Authorization/locks",
    "azurerm_mssql_database": "Microsoft.Sql/servers/databases",
    "azurerm_mssql_elasticpool": "Microsoft.Sql/servers/elasticPools",
    "azurerm_mssql_firewall_rule": "Microsoft.Sql/servers/firewallRules",
    "azurerm_data_factory_integration_runtime_self_hosted": "Microsoft.DataFactory/factories/integrationRuntimes",
    "azurerm_data_factory_credential_service_principal": "Microsoft.DataFactory/factories/credentials",
    "azurerm_data_factory_credential_user_managed_identity": "Microsoft.DataFactory/factories/credentials",
    "azurerm_data_factory_linked_service_azure_blob_storage": "Microsoft.DataFactory/factories/linkedservices",
    "azurerm_data_factory_linked_service_azure_file_storage": "Microsoft.DataFactory/factories/linkedservices",
    "azurerm_data_factory_linked_service_azure_sql_database": "Microsoft.DataFactory/factories/linkedservices",
    "azurerm_databricks_virtual_network_peering": "Microsoft.Databricks/workspaces/virtualNetworkPeerings",
    "azurerm_databricks_workspace_root_dbfs_customer_managed_key": "Microsoft.Databricks/workspaces/dbfsCMK",
    "azurerm_databricks_workspace": "Microsoft.Databricks/workspaces",
    "azurerm_monitor_private_link_scoped_service": "Microsoft.Insights/privateLinkScopes/scopedResources",
    "azurerm_private_endpoint_application_security_group_association": "Microsoft.Network/privateEndpoints/asgAssociation",
    "azurerm_storage_account_customer_managed_key": "Microsoft.Storage/storageAccounts/customerManagedKey",
    "azurerm_storage_account_local_user": "Microsoft.Storage/storageAccounts/localUsers",
    "azurerm_storage_account_queue_properties": "Microsoft.Storage/storageAccounts/queueProperties",
    "azurerm_storage_account_static_website": "Microsoft.Storage/storageAccounts/staticWebsite",
    "azurerm_storage_data_lake_gen2_filesystem": "Microsoft.Storage/storageAccounts/blobServices/containers",
    "azurerm_storage_data_lake_gen2_path": "Microsoft.Storage/storageAccounts/blobServices/containers/paths",
    "azurerm_storage_management_policy": "Microsoft.Storage/storageAccounts/managementPolicies",
    "azurerm_storage_container": "Microsoft.Storage/storageAccounts/blobServices/containers",
    "azurerm_subnet_service_endpoint_storage_policy": "Microsoft.Network/serviceEndpointPolicies",
    "azurerm_network_interface": "Microsoft.Network/networkInterfaces",
    "azurerm_nat_gateway": "Microsoft.Network/natGateways",
    "azurerm_network_ddos_protection_plan": "Microsoft.Network/ddosProtectionPlans",
    "azurerm_route": "Microsoft.Network/routeTables/routes",
    "azurerm_private_dns_zone": "Microsoft.Network/privateDnsZones",
    "azurerm_private_dns_zone_virtual_network_link": "Microsoft.Network/privateDnsZones/virtualNetworkLinks",
    "azurerm_log_analytics_solution": "Microsoft.OperationsManagement/solutions",
    "azurerm_eventhub_authorization_rule": "Microsoft.EventHub/namespaces/eventhubs/authorizationRules",
}


def _resolve_hcl_value(val):
    """Best-effort resolution of HCL values; returns string or original."""
    if isinstance(val, str):
        if "${" in val:
            return f"<expression: {val}>"
        return val
    if isinstance(val, list) and len(val) == 1:
        return _resolve_hcl_value(val[0])
    return val


def _flatten_properties(props: dict, prefix: str = "") -> dict:
    """Flatten nested dicts for easier comparison, filtering HCL2 metadata."""
    flat = {}
    for k, v in props.items():
        # Skip HCL2 parser metadata
        if k.startswith("__") or k.startswith("//"):
            continue
        key = f"{prefix}{k}" if not prefix else f"{prefix}.{k}"
        if isinstance(v, dict):
            flat.update(_flatten_properties(v, key))
        elif isinstance(v, list) and v and isinstance(v[0], dict):
            for i, item in enumerate(v):
                flat.update(_flatten_properties(item, f"{key}[{i}]"))
        else:
            flat[key] = _resolve_hcl_value(v)
    return flat


@tool(approval_mode="never_require")
def scan_iac_folder(
    folder_path: Annotated[str, Field(description="Absolute path to the folder containing IaC files.")],
) -> str:
    """Scan a folder and return an inventory of all Terraform and Bicep IaC files found."""
    path = Path(folder_path)
    if not path.exists():
        return json.dumps({"error": f"Folder not found: {folder_path}"})
    if not path.is_dir():
        return json.dumps({"error": f"Path is not a directory: {folder_path}"})

    tf_files = sorted(str(f.relative_to(path)) for f in path.rglob("*.tf")
                      if ".terraform" not in f.relative_to(path).parts)
    bicep_files = sorted(str(f.relative_to(path)) for f in path.rglob("*.bicep")
                         if ".terraform" not in f.relative_to(path).parts)

    result = {
        "folder": str(path),
        "terraform_files": tf_files,
        "bicep_files": bicep_files,
        "total_files": len(tf_files) + len(bicep_files),
        "has_terraform": len(tf_files) > 0,
        "has_bicep": len(bicep_files) > 0,
    }

    # Detect AVM modules
    modules_json = path / ".terraform" / "modules" / "modules.json"
    if modules_json.exists():
        import json as _json
        mdata = _json.loads(modules_json.read_text(encoding="utf-8"))
        avm_modules = [
            {"key": m["Key"], "source": m["Source"], "dir": m["Dir"]}
            for m in mdata.get("Modules", [])
            if m.get("Source", "") and m.get("Key", "")
        ]
        result["avm_modules"] = avm_modules
        result["avm_module_count"] = len(avm_modules)
        result["has_avm_modules"] = len(avm_modules) > 0
    else:
        result["avm_modules"] = []
        result["avm_module_count"] = 0
        result["has_avm_modules"] = False

    return json.dumps(result, indent=2)


@tool(approval_mode="never_require")
def parse_terraform_files(
    folder_path: Annotated[str, Field(description="Absolute path to the folder containing .tf files.")],
) -> str:
    """Parse all Terraform (.tf) files in a folder and extract resource configurations.

    Returns a JSON array of normalized resource objects with their properties.
    Uses static parsing only — variables and expressions are marked as unresolved.
    """
    try:
        import hcl2  # type: ignore
    except ImportError:
        return json.dumps({"error": "python-hcl2 is not installed. Run: pip install python-hcl2"})

    path = Path(folder_path)
    if not path.exists():
        return json.dumps({"error": f"Folder not found: {folder_path}"})

    resources = []
    parse_errors = []

    for tf_file in sorted(path.rglob("*.tf")):
        # Skip vendored modules
        if ".terraform" in tf_file.relative_to(path).parts:
            continue
        try:
            with open(tf_file, "r", encoding="utf-8") as f:
                parsed = hcl2.load(f)

            for resource_block in parsed.get("resource", []):
                for resource_type, instances in resource_block.items():
                    resource_type = resource_type.strip('"')
                    for resource_name, config in instances.items():
                        resource_name = resource_name.strip('"')
                        azure_type = TF_TO_AZURE_RESOURCE_TYPE.get(resource_type, f"unknown:{resource_type}")
                        flat_props = _flatten_properties(config)

                        resources.append({
                            "source_file": str(tf_file.relative_to(path)),
                            "iac_type": "terraform",
                            "resource_type": resource_type,
                            "azure_resource_type": azure_type,
                            "resource_name": resource_name,
                            "properties": flat_props,
                        })
        except Exception as e:
            parse_errors.append({
                "file": str(tf_file.relative_to(path)),
                "error": str(e),
            })

    result = {
        "resources": resources,
        "resource_count": len(resources),
        "parse_errors": parse_errors,
        "azure_resource_types": sorted(set(r["azure_resource_type"] for r in resources)),
    }
    return json.dumps(result, indent=2)


@tool(approval_mode="never_require")
def parse_bicep_files(
    folder_path: Annotated[str, Field(description="Absolute path to the folder containing .bicep files.")],
) -> str:
    """Parse all Bicep (.bicep) files in a folder by transpiling to ARM JSON and extracting resources.

    Requires the Azure Bicep CLI to be installed. Uses static analysis only.
    """
    path = Path(folder_path)
    if not path.exists():
        return json.dumps({"error": f"Folder not found: {folder_path}"})

    resources = []
    parse_errors = []

    for bicep_file in sorted(path.rglob("*.bicep")):
        try:
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp:
                tmp_path = tmp.name

            result = subprocess.run(
                ["bicep", "build", str(bicep_file), "--outfile", tmp_path],
                capture_output=True,
                text=True,
                timeout=30,
            )

            if result.returncode != 0:
                parse_errors.append({
                    "file": str(bicep_file.relative_to(path)),
                    "error": f"bicep build failed: {result.stderr.strip()}",
                })
                continue

            with open(tmp_path, "r", encoding="utf-8") as f:
                arm_template = json.load(f)

            Path(tmp_path).unlink(missing_ok=True)

            for resource in arm_template.get("resources", []):
                resource_type = resource.get("type", "unknown")
                resource_name = resource.get("name", "unnamed")
                api_version = resource.get("apiVersion", "unknown")
                properties = resource.get("properties", {})

                # Mark ARM expression parameters as unresolved
                if isinstance(resource_name, str) and resource_name.startswith("["):
                    resource_name = f"<expression: {resource_name}>"

                flat_props = _flatten_properties(properties)

                resources.append({
                    "source_file": str(bicep_file.relative_to(path)),
                    "iac_type": "bicep",
                    "resource_type": resource_type,
                    "azure_resource_type": resource_type,
                    "resource_name": resource_name,
                    "api_version": api_version,
                    "properties": flat_props,
                })

        except subprocess.TimeoutExpired:
            parse_errors.append({
                "file": str(bicep_file.relative_to(path)),
                "error": "bicep build timed out after 30 seconds",
            })
        except FileNotFoundError:
            return json.dumps({
                "error": "Bicep CLI is not installed. Install it from: https://learn.microsoft.com/en-us/azure/azure-resource-manager/bicep/install"
            })
        except Exception as e:
            parse_errors.append({
                "file": str(bicep_file.relative_to(path)),
                "error": str(e),
            })

    result_bicep = {
        "resources": resources,
        "resource_count": len(resources),
        "parse_errors": parse_errors,
        "azure_resource_types": sorted(set(r["azure_resource_type"] for r in resources)),
    }
    return json.dumps(result_bicep, indent=2)


# ---------------------------------------------------------------------------
# AVM Module Support
# ---------------------------------------------------------------------------

def _parse_hcl2_file(filepath: Path) -> dict | None:
    """Safely parse a single HCL2 file, returning None on failure."""
    try:
        import hcl2
        with open(filepath, "r", encoding="utf-8") as f:
            return hcl2.load(f)
    except Exception:
        return None


def _extract_module_variables(parsed: dict) -> dict:
    """Extract variable definitions with defaults from a parsed HCL2 file."""
    variables = {}
    for var_block in parsed.get("variable", []):
        for var_name, var_config in var_block.items():
            var_name = var_name.strip('"')
            default = var_config.get("default")
            var_type = var_config.get("type")
            desc = var_config.get("description", [""])[0] if isinstance(
                var_config.get("description"), list) else var_config.get("description", "")
            variables[var_name] = {
                "default": _resolve_hcl_value(default) if default is not None else None,
                "type": str(var_type) if var_type else None,
                "description": desc,
            }
    return variables


@tool(approval_mode="never_require")
def parse_avm_modules(
    folder_path: Annotated[str, Field(description="Absolute path to the Terraform root folder containing .terraform/modules/.")],
) -> str:
    """Parse AVM (Azure Verified Modules) from .terraform/modules/ and the user's module calls.

    Combines AVM module resource definitions with the user-provided variable values
    to produce a complete picture of what Azure resources will be deployed and how
    they are configured. This is essential for projects that use AVM modules from
    the Terraform registry (registry.terraform.io/Azure/avm-res-*).
    """
    try:
        import hcl2  # type: ignore
    except ImportError:
        return json.dumps({"error": "python-hcl2 is not installed."})

    path = Path(folder_path)
    modules_json = path / ".terraform" / "modules" / "modules.json"
    if not modules_json.exists():
        return json.dumps({
            "error": "No .terraform/modules/modules.json found. Run 'terraform init' first.",
            "hint": "AVM modules are downloaded by terraform init into .terraform/modules/"
        })

    mdata = json.loads(modules_json.read_text(encoding="utf-8"))

    # Step 1: Parse user's module calls to get variable values passed in
    user_module_calls = {}
    for tf_file in sorted(path.rglob("*.tf")):
        if ".terraform" in tf_file.relative_to(path).parts:
            continue
        parsed = _parse_hcl2_file(tf_file)
        if not parsed:
            continue
        for mod_block in parsed.get("module", []):
            for mod_name, mod_config in mod_block.items():
                mod_name = mod_name.strip('"')
                flat = _flatten_properties(mod_config)
                user_module_calls[mod_name] = {
                    "source_file": str(tf_file.relative_to(path)),
                    "variables_passed": flat,
                }

    # Step 2: Parse each downloaded module for resources and variable defaults
    module_results = []

    for m in mdata.get("Modules", []):
        key = m.get("Key", "")
        source = m.get("Source", "")
        mod_dir = path / m.get("Dir", "")

        if not key or not source or not mod_dir.exists():
            continue

        resources = []
        variables = {}

        for tf_file in sorted(mod_dir.glob("*.tf")):
            parsed = _parse_hcl2_file(tf_file)
            if not parsed:
                continue

            for resource_block in parsed.get("resource", []):
                for resource_type, instances in resource_block.items():
                    resource_type = resource_type.strip('"')
                    if resource_type in ("modtm_telemetry", "random_uuid", "random_integer",
                                         "random_string", "random_password", "time_sleep"):
                        continue
                    for resource_name, config in instances.items():
                        resource_name = resource_name.strip('"')
                        azure_type = TF_TO_AZURE_RESOURCE_TYPE.get(
                            resource_type, f"unknown:{resource_type}")
                        flat_props = _flatten_properties(config)
                        resources.append({
                            "resource_type": resource_type,
                            "azure_resource_type": azure_type,
                            "resource_name": resource_name,
                            "properties": flat_props,
                        })

            variables.update(_extract_module_variables(parsed))

        if not resources:
            continue

        # Step 3: Merge user-provided values with module defaults
        user_call = None
        for call_key, call_data in user_module_calls.items():
            if call_key == key or key.startswith(call_key + "."):
                user_call = call_data
                break

        effective_config = {}
        for var_name, var_info in variables.items():
            if user_call and var_name in user_call.get("variables_passed", {}):
                effective_config[var_name] = {
                    "value": user_call["variables_passed"][var_name],
                    "source": "user",
                }
            elif var_info["default"] is not None:
                effective_config[var_name] = {
                    "value": var_info["default"],
                    "source": "default",
                }
            else:
                effective_config[var_name] = {
                    "value": "<required, not statically resolvable>",
                    "source": "unset",
                }

        resource_types = sorted(set(r["azure_resource_type"] for r in resources))

        module_results.append({
            "module_key": key,
            "source": source,
            "is_avm": "avm-res" in source or "avm-ptn" in source,
            "resource_count": len(resources),
            "azure_resource_types": resource_types,
            "resources": resources,
            "variable_count": len(variables),
            "effective_config": effective_config,
        })

    all_resource_types = sorted(set(
        rt for m in module_results for rt in m["azure_resource_types"]
    ))
    total_resources = sum(m["resource_count"] for m in module_results)

    return json.dumps({
        "total_modules": len(module_results),
        "total_resources": total_resources,
        "all_azure_resource_types": all_resource_types,
        "modules": module_results,
    }, indent=2)
