// ============================================================================
// POC: SPIFFE/SPIRE + TPM "on-prem" lab (docs/spiffe-onprem.md).
// Everything goes into ONE resource group:
//
//   Storage account (Standard_LRS)   static website = the OIDC issuer Entra reads:
//                                    /.well-known/openid-configuration and /keys
//                                    (Microsoft DNS name and certificate; public keys only)
//   VM1 "spire"   Ubuntu 24.04       SPIRE server (private, own CA) + mock Claims API.
//                                    Managed identity ONLY to publish the JWKS to storage.
//                                    Public IP for SSH from one address; nothing else inbound.
//   VM2 "onprem"  Ubuntu 24.04       The "on-prem" host: Trusted Launch vTPM, NO managed
//                                    identity, NO public IP. SPIRE agent + agent workload.
//   NAT gateway                      VM2's only way out (an on-prem host behind NAT).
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

// ---------------------------------------------------------------------------
// Names and addresses
// ---------------------------------------------------------------------------
var storageName = '${namePrefix}oidc${take(uniqueString(resourceGroup().id), 6)}'
var spireVmName = '${namePrefix}-spire'
var onpremVmName = '${namePrefix}-onprem'
var spireIp = '10.60.0.4'
var onpremIp = '10.60.0.36'

// Built-in role: Storage Blob Data Contributor
var roleBlobDataContributor = 'ba92f5b4-2d11-453d-a403-e96b0029c9fe'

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
// Network
// ---------------------------------------------------------------------------
resource spireNsg 'Microsoft.Network/networkSecurityGroups@2024-05-01' = {
  name: '${namePrefix}-spire-nsg'
  location: location
  tags: tags
  properties: {
    securityRules: [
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
        name: 'spire-and-claims-api-from-onprem'
        properties: {
          priority: 120
          direction: 'Inbound'
          access: 'Allow'
          protocol: 'Tcp'
          sourceAddressPrefix: '${onpremIp}/32'
          sourcePortRange: '*'
          destinationAddressPrefix: spireIp
          destinationPortRanges: [
            '8081' // SPIRE server (node attestation, SVID signing)
            '5001' // mock Claims API
          ]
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
          destinationAddressPrefix: onpremIp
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
          addressPrefix: '10.60.0.32/27'
          defaultOutboundAccess: false
          networkSecurityGroup: {
            id: onpremNsg.id
          }
          natGateway: {
            id: nat.id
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

// No public IP: nothing on the internet can address the on-prem host.
resource onpremNic 'Microsoft.Network/networkInterfaces@2024-05-01' = {
  name: '${namePrefix}-onprem-nic'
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
          privateIPAddress: onpremIp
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

// Deliberately NO identity block: this host stands in for a machine outside Azure, where a
// managed identity cannot exist. Its only identity is what SPIRE attests through the TPM.
resource onpremVm 'Microsoft.Compute/virtualMachines@2024-07-01' = {
  name: onpremVmName
  location: location
  tags: tags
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
      computerName: 'onprem'
      adminUsername: adminUsername
      linuxConfiguration: linuxConfiguration
    }
    networkProfile: {
      networkInterfaces: [
        {
          id: onpremNic.id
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

// ---------------------------------------------------------------------------
// Outputs (read by Deploy-SpiffeLab.ps1)
// ---------------------------------------------------------------------------
output storageAccountName string = storage.name
output issuerUrl string = take(storage.properties.primaryEndpoints.web, length(storage.properties.primaryEndpoints.web) - 1)
output spirePublicIp string = spirePublicIp.properties.ipAddress
output spirePrivateIp string = spireIp
output onpremPrivateIp string = onpremIp
output spireVmName string = spireVm.name
output onpremVmName string = onpremVm.name
output adminUsername string = adminUsername
