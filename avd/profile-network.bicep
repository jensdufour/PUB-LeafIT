targetScope = 'resourceGroup'

type profileNetworkBinding = {
  location: 'swedencentral'
  @minLength(1)
  @maxLength(3)
  instance: string
  storageAccountId: string
  workloadNetworkId: string
  subnetName: string
  fileDnsZoneId: string
}

param binding profileNetworkBinding
param tags resourceInput<'Microsoft.Network/privateEndpoints@2024-05-01'>.tags

var storageParts = split(binding.storageAccountId, '/')
var networkParts = split(binding.workloadNetworkId, '/')
var zoneParts = split(binding.fileDnsZoneId, '/')

resource storage 'Microsoft.Storage/storageAccounts@2025-01-01' existing = {
  scope: resourceGroup(storageParts[2], storageParts[4])
  name: last(storageParts)
}

resource network 'Microsoft.Network/virtualNetworks@2024-05-01' existing = {
  scope: resourceGroup(networkParts[2], networkParts[4])
  name: last(networkParts)
}

resource subnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' existing = {
  parent: network
  name: binding.subnetName
}

resource fileDns 'Microsoft.Network/privateDnsZones@2024-06-01' existing = {
  scope: resourceGroup(zoneParts[2], zoneParts[4])
  name: last(zoneParts)
}

resource endpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: 'pep-avd-profiles-swc-${binding.instance}'
  location: binding.location
  tags: tags
  properties: {
    customNetworkInterfaceName: 'nic-avd-profiles-swc-${binding.instance}'
    subnet: {
      id: subnet.id
    }
    privateLinkServiceConnections: [
      {
        name: 'file'
        properties: {
          privateLinkServiceId: storage.id
          groupIds: [
            'file'
          ]
        }
      }
    ]
  }
}

resource zoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: endpoint
  name: 'file'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'file'
        properties: {
          privateDnsZoneId: fileDns.id
        }
      }
    ]
  }
}