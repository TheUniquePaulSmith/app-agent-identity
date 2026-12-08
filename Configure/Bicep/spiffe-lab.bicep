// ============================================================================
// POC: SPIFFE/SPIRE + TPM "on-prem" lab (docs/spiffe-onprem.md).
// Everything goes into ONE resource group:
//
//   Storage account (Standard_LRS)   static website = the OIDC issuer Entra reads:
//                                    /.well-known/openid-configuration and /keys
//                                    (Microsoft DNS name and certificate; public keys only)
//   VM1 "spire"   Ubuntu 24.04       SPIRE server (private, own CA) and SSH jump host.
//                                    Managed identity ONLY to publish the JWKS to storage.
//                                    Public IP for SSH from one address; nothing else inbound.
//   VM "ca"       Ubuntu 24.04       Internal DevID CA, the lab's enrollment authority: issues
//                                    TPM-bound LDevID certificates after checking a host's TPM
//                                    AND its record in the source of record. No public IP; SSH
//                                    only from VM1. Managed identity ONLY to read those records.
//   Storage account "reg…"           The source of record for hosts outside Azure: table
//                                    "hostregistry" (EK, role, status), written with Entra RBAC.
//                                    Azure hosts' records are their "spiffeRole" tags in ARM.
//   VMs "onpremN" Ubuntu 24.04       The "on-prem" hosts (onpremCount of them): Trusted Launch
//                                    vTPM, NO managed identity, NO public IP. SPIRE agent +
//                                    agent workload, which calls the hosted Claims API.
//   NAT gateway                      The on-prem hosts' and the CA's only way out.
//
// Deploy with Configure/Deploy-SpiffeLab.ps1 (this template, then the VM setup scripts in
// spiffe/setup, then Configure-SpiffeEntra.ps1 for the blueprint and federated credential).
// ============================================================================

targetScope = 'resourceGroup'

@description('Azure region for every resource.')
param location string = resourceGroup().location

@description('Lowercase letters and digits, 3-11 chars. Prefix of every resource name.')
@minLength(3)
@maxLength(11)
param namePrefix string

@description('Admin user on both VMs (SSH key only, no password).')
param adminUsername string = 'pocadmin'

@description('SSH public key for the admin user.')
param adminSshPublicKey string

@description('The one address (CIDR) allowed to SSH to VM1, for example 203.0.113.7/32.')
param allowSshFrom string

@description('VM size; must support Generation 2 and Trusted Launch.')
param vmSize string = 'Standard_B2s'

@description('Number of on-prem hosts. They all get the same DevID role, so the same workload identity.')
@minValue(1)
@maxValue(8)
param onpremCount int = 2

@description('The spiffeRole tag on the on-prem VMs: their role in the source of record (the OU of their DevID certificate).')
param onpremRole string = 'claims-agent-hosts'

@description('Optional CIDR allowed to reach the SPIRE server (8081) over its public IP: hosts outside Azure, such as a Hyper-V VM. Empty: none.')
param allowAgentFrom string = ''

@description('Entra object id allowed to write the host registry table (the person or pipeline that approves hosts). Empty: none.')
param registryWriterPrincipalId string = ''

@description('Principal type of registryWriterPrincipalId.')
@allowed([
  'User'
  'Group'
  'ServicePrincipal'
])
param registryWriterPrincipalType string = 'User'

// ---------------------------------------------------------------------------
// Names and addresses
// ---------------------------------------------------------------------------
var storageName = '${namePrefix}oidc${take(uniqueString(resourceGroup().id), 6)}'
var registryName = '${namePrefix}reg${take(uniqueString(resourceGroup().id), 6)}'
var registryTable = 'hostregistry'
var spireVmName = '${namePrefix}-spire'
var caVmName = '${namePrefix}-ca'
var spireIp = '10.60.0.4'
var onpremSubnet = '10.60.0.32/27'
var onpremIps = [for i in range(0, onpremCount): '10.60.0.${36 + i}']
var caIp = '10.60.0.68'

// Built-in roles
var roleBlobDataContributor = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'
var roleTableDataReader = '76199698-9eea-4c19-bc75-cec21354c6b6'
var roleTableDataContributor = '0a9a7e1f-b9d0-4cc4-a60d-0319b160aaa3'
var roleReader = 'acdd72a7-3385-48ef-bd42-f606fba81ae7'

var tags = {
  purpose: 'poc-agent-identity-spiffe'
}

var image = {
  publisher: 'Canonical'
  offer: 'ubuntu-24_04-lts'
  sku: 'server'
  version: 'latest'
}

var linuxConfiguration = {
  disablePasswordAuthentication: true
  ssh: {
    publicKeys: [
      {
        path: '/home/${adminUsername}/.ssh/authorized_keys'
        keyData: adminSshPublicKey
      }
    ]
  }
}

// Trusted Launch: Secure Boot + a virtual TPM. The vTPM stands in for a hardware TPM.
var trustedLaunch = {
  securityType: 'TrustedLaunch'
  uefiSettings: {
    secureBootEnabled: true
    vTpmEnabled: true
  }
}

// ---------------------------------------------------------------------------
// Issuer: storage static website (enabled by the deploy script; it is a data-plane setting)
// ---------------------------------------------------------------------------
resource storage 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: storageName
  location: location
  tags: tags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false // the static website endpoint stays public regardless
  }
}

// ---------------------------------------------------------------------------
// Source of record for hosts outside Azure: one table, Entra RBAC only (no shared keys).
// Writers (Table Data Contributor) decide which EKs are ours and with what role; the CA only reads.
// ---------------------------------------------------------------------------
resource registry 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: registryName
  location: location
  tags: tags
  sku: {
    name: 'Standard_LRS'
  }
  kind: 'StorageV2'
  properties: {
    supportsHttpsTrafficOnly: true
    minimumTlsVersion: 'TLS1_2'
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
  }
}

resource registryTables 'Microsoft.Storage/storageAccounts/tableServices@2024-01-01' = {
  parent: registry
  name: 'default'
}

resource hostRegistry 'Microsoft.Storage/storageAccounts/tableServices/tables@2024-01-01' = {
  parent: registryTables
  name: registryTable
}

// ---------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------
resource spireNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${namePrefix}-spire-nsg'
  location: location
  tags: tags
  properties: {
    securityRules: concat([
      {
        name: 'ssh-from-admin'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: allowSshFrom
          sourcePortRange: '*'
          destinationAddressPrefix: spireIp
          destinationPortRange: '22'
        }
      }
      {
        name: 'spire-from-onprem'
        properties: {
          priority: 120
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: onpremSubnet
          sourcePortRange: '*'
          destinationAddressPrefix: spireIp
          destinationPortRange: '8081' // SPIRE server (node attestation, SVID signing)
        }
      }
    ], empty(allowAgentFrom) ? [] : [
      {
        // Hosts outside Azure (a Hyper-V VM) reach the SPIRE server through its public IP.
        // Agent-to-server traffic is mTLS; attestation still needs the TPM-bound DevID.
        name: 'spire-from-external'
        properties: {
          priority: 130
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: allowAgentFrom
          sourcePortRange: '*'
          destinationAddressPrefix: spireIp
          destinationPortRange: '8081'
        }
      }
    ], [
      {
        name: 'deny-all-other-inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ])
  }
}

resource onpremNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${namePrefix}-onprem-nsg'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'ssh-from-spire-jump-host'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: '${spireIp}/32'
          sourcePortRange: '*'
          destinationAddressPrefix: onpremSubnet
          destinationPortRange: '22'
        }
      }
      {
        name: 'deny-all-other-inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

// The CA accepts nothing but SSH from the jump host. Provisioning is relayed by the operator
// (Deploy-SpiffeLab.ps1), so the on-prem hosts never talk to the CA directly.
resource caNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${namePrefix}-ca-nsg'
  location: location
  tags: tags
  properties: {
    securityRules: [
      {
        name: 'ssh-from-spire-jump-host'
        properties: {
          priority: 100
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: '${spireIp}/32'
          sourcePortRange: '*'
          destinationAddressPrefix: caIp
          destinationPortRange: '22'
        }
      }
      {
        name: 'deny-all-other-inbound'
        properties: {
          priority: 4000
          direction: 'Inbound'
          access: 'Deny'
          protocol: '*'
          sourceAddressPrefix: '*'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
        }
      }
    ]
  }
}

resource natIp 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: '${namePrefix}-nat-ip'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
  }
}

resource nat 'Microsoft.Network/natGateways@2024-05-01' = {
  name: '${namePrefix}-nat'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIpAddresses: [
      {
        id: natIp.id
      }
    ]
  }
}

resource vnet 'Microsoft.Network/virtualNetworks@2024-05-01' = {
  name: '${namePrefix}-vnet'
  location: location
  tags: tags
  properties: {
    addressSpace: {
      addressPrefixes: [
        '10.60.0.0/24'
      ]
    }
    subnets: [
      {
        name: 'snet-spire'
        properties: {
          addressPrefix: '10.60.0.0/27'
          defaultOutboundAccess: false
          networkSecurityGroup: {
            id: spireNsg.id
          }
        }
      }
      {
        name: 'snet-onprem'
        properties: {
          addressPrefix: onpremSubnet
          defaultOutboundAccess: false
          networkSecurityGroup: {
            id: onpremNsg.id
          }
          natGateway: {
            id: nat.id
          }
        }
      }
      {
        name: 'snet-ca'
        properties: {
          addressPrefix: '10.60.0.64/27'
          defaultOutboundAccess: false
          networkSecurityGroup: {
            id: caNsg.id
          }
          natGateway: {
            id: nat.id // apt packages only
          }
        }
      }
    ]
  }
}

resource spirePublicIp 'Microsoft.Network/publicIPAddresses@2024-05-01' = {
  name: '${namePrefix}-spire-ip'
  location: location
  tags: tags
  sku: {
    name: 'Standard'
  }
  properties: {
    publicIPAllocationMethod: 'Static'
  }
}

resource spireNic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: '${namePrefix}-spire-nic'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          subnet: {
            id: vnet.properties.subnets[0].id
          }
          privateIPAllocationMethod: 'Static'
          privateIPAddress: spireIp
          publicIPAddress: {
            id: spirePublicIp.id
          }
        }
      }
    ]
  }
}

// No public IP: nothing on the internet can address the on-prem hosts.
resource onpremNics 'Microsoft.Network/networkInterfaces@2024-05-01' = [for i in range(0, onpremCount): {
  name: '${namePrefix}-onprem${i + 1}-nic'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          subnet: {
            id: vnet.properties.subnets[1].id
          }
          privateIPAllocationMethod: 'Static'
          privateIPAddress: onpremIps[i]
        }
      }
    ]
  }
}]

resource caNic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: '${namePrefix}-ca-nic'
  location: location
  tags: tags
  properties: {
    ipConfigurations: [
      {
        name: 'ipconfig1'
        properties: {
          subnet: {
            id: vnet.properties.subnets[2].id
          }
          privateIPAllocationMethod: 'Static'
          privateIPAddress: caIp
        }
      }
    ]
  }
}

// ---------------------------------------------------------------------------
// Virtual machines
// ---------------------------------------------------------------------------
resource spireVm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: spireVmName
  location: location
  tags: tags
  // Used for one thing: SPIRE's azure_blob BundlePublisher writes the public keys to storage.
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    securityProfile: trustedLaunch
    storageProfile: {
      imageReference: image
      osDisk: {
        createOption: 'FromImage'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
    }
    osProfile: {
      computerName: 'spire'
      adminUsername: adminUsername
      linuxConfiguration: linuxConfiguration
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: spireNic.id
        }
      ]
    }
  }
}

// Deliberately NO identity block: these hosts stand in for machines outside Azure, where a
// managed identity cannot exist. Their only identity is the TPM-bound DevID certificate the
// internal CA issues and SPIRE attests. The spiffeRole tag is their record in the source of
// record: the CA reads it from ARM; the host has no say in it.
resource onpremVms 'Microsoft.Compute/virtualMachines@2024-07-01' = [for i in range(0, onpremCount): {
  name: '${namePrefix}-onprem${i + 1}'
  location: location
  tags: union(tags, { spiffeRole: onpremRole })
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    securityProfile: trustedLaunch
    storageProfile: {
      imageReference: image
      osDisk: {
        createOption: 'FromImage'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
    }
    osProfile: {
      computerName: 'onprem${i + 1}'
      adminUsername: adminUsername
      linuxConfiguration: linuxConfiguration
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: onpremNics[i].id
        }
      ]
    }
  }
}]

// The internal DevID CA: the lab's enrollment authority. No public IP: its signing key is the root
// of host trust. Its managed identity only READS the source of record (the registry table, and the
// VMs' spiffeRole tags); it plays no part in attestation, which stays TPM-only.
resource caVm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: caVmName
  location: location
  tags: tags
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    hardwareProfile: {
      vmSize: vmSize
    }
    securityProfile: trustedLaunch
    storageProfile: {
      imageReference: image
      osDisk: {
        createOption: 'FromImage'
        managedDisk: {
          storageAccountType: 'StandardSSD_LRS'
        }
      }
    }
    osProfile: {
      computerName: 'devid-ca'
      adminUsername: adminUsername
      linuxConfiguration: linuxConfiguration
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: caNic.id
        }
      ]
    }
  }
}

// Write access to the key location is the root of trust for the federation: whoever can
// replace /keys can mint tokens Entra accepts. Only the SPIRE server's identity gets it.
resource spireBlobRole 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(storage.id, spireVm.id, roleBlobDataContributor)
  scope: storage
  properties: {
    principalId: spireVm.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleBlobDataContributor)
  }
}

// The enrollment authority reads both sources of record; it can change neither.
resource caRegistryReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(registry.id, caVm.id, roleTableDataReader)
  scope: registry
  properties: {
    principalId: caVm.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleTableDataReader)
  }
}

resource caArmReader 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, caVm.id, roleReader)
  properties: {
    principalId: caVm.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleReader)
  }
}

// Who may approve hosts outside Azure: write access to the registry table, by Entra identity.
resource registryWriter 'Microsoft.Authorization/roleAssignments@2022-04-01' = if (!empty(registryWriterPrincipalId)) {
  name: guid(registry.id, registryWriterPrincipalId, roleTableDataContributor)
  scope: registry
  properties: {
    principalId: registryWriterPrincipalId
    principalType: registryWriterPrincipalType
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', roleTableDataContributor)
  }
}

// ---------------------------------------------------------------------------
// Outputs (read by Deploy-SpiffeLab.ps1)
// ---------------------------------------------------------------------------
output storageAccountName string = storage.name
output issuerUrl string = take(storage.properties.primaryEndpoints.web, length(storage.properties.primaryEndpoints.web) - 1)
output spirePublicIp string = spirePublicIp.properties.ipAddress
output spirePrivateIp string = spireIp
output onpremPrivateIps array = onpremIps
output caPrivateIp string = caIp
output spireVmName string = spireVm.name
output onpremVmNames array = [for i in range(0, onpremCount): onpremVms[i].name]
output caVmName string = caVm.name
output adminUsername string = adminUsername
output registryAccountName string = registry.name
output registryTableName string = registryTable
output registryTableUrl string = '${registry.properties.primaryEndpoints.table}${registryTable}'
