// Sample Bicep configuration for testing the Security Reviewer

param location string = resourceGroup().location
param storageAccountName string = 'stbiceptest001'

// Storage account with security gaps
resource storageAccount 'Microsoft.Storage/storageAccounts@2023-01-01' = {
  name: storageAccountName
  location: location
  kind: 'StorageV2'
  sku: {
    name: 'Standard_LRS'
  }
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_0'  // Should be TLS1_2
    publicNetworkAccess: 'Enabled'  // Should be Disabled
    allowSharedKeyAccess: true  // Should be false
  }
}

// Key Vault with good security posture
resource keyVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  name: 'kv-bicep-test-001'
  location: location
  properties: {
    tenantId: subscription().tenantId
    sku: {
      family: 'A'
      name: 'standard'
    }
    enableRbacAuthorization: true
    enableSoftDelete: true
    softDeleteRetentionInDays: 90
    enablePurgeProtection: true
    publicNetworkAccess: 'Disabled'
  }
}
