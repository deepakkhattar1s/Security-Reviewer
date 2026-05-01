# Sample Terraform configuration for testing the Security Reviewer

terraform {
  required_providers {
    azurerm = {
      source  = "hashicorp/azurerm"
      version = "~> 3.0"
    }
  }
}

provider "azurerm" {
  features {}
}

resource "azurerm_resource_group" "example" {
  name     = "rg-security-review-test"
  location = "East US"
}

# Storage account with some security issues
resource "azurerm_storage_account" "insecure" {
  name                     = "stinsecuretest001"
  resource_group_name      = azurerm_resource_group.example.name
  location                 = azurerm_resource_group.example.location
  account_tier             = "Standard"
  account_replication_type = "LRS"

  # Missing: min_tls_version (should be TLS1_2)
  # Missing: infrastructure_encryption_enabled
  # Bad: public access is not disabled
  public_network_access_enabled = true
  enable_https_traffic_only     = true
  shared_access_key_enabled     = true  # Should be false for AAD-only auth
}

# Key Vault with mixed security posture
resource "azurerm_key_vault" "example" {
  name                        = "kv-security-test-001"
  location                    = azurerm_resource_group.example.location
  resource_group_name         = azurerm_resource_group.example.name
  tenant_id                   = "00000000-0000-0000-0000-000000000000"
  sku_name                    = "standard"

  purge_protection_enabled    = true   # Good
  soft_delete_retention_days  = 90     # Good
  enable_rbac_authorization   = false  # Should be true
  public_network_access_enabled = true # Should be false
}

# NSG with overly permissive rules
resource "azurerm_network_security_group" "example" {
  name                = "nsg-test-001"
  location            = azurerm_resource_group.example.location
  resource_group_name = azurerm_resource_group.example.name

  security_rule {
    name                       = "AllowSSH"
    priority                   = 100
    direction                  = "Inbound"
    access                     = "Allow"
    protocol                   = "Tcp"
    source_port_range          = "*"
    destination_port_range     = "22"
    source_address_prefix      = "*"      # Overly permissive!
    destination_address_prefix = "*"
  }
}

# SQL Server
resource "azurerm_mssql_server" "example" {
  name                         = "sql-security-test-001"
  resource_group_name          = azurerm_resource_group.example.name
  location                     = azurerm_resource_group.example.location
  version                      = "12.0"
  administrator_login          = "sqladmin"
  administrator_login_password = "P@ssw0rd1234!"  # Hardcoded password!

  minimum_tls_version          = "1.2"  # Good
  public_network_access_enabled = true  # Should be false
}
