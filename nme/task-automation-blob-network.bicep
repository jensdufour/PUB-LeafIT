targetScope = 'resourceGroup'

@sealed()
type taskAutomationBlobTarget = {
  location: 'swedencentral'
  @minLength(1)
  @maxLength(3)
  instance: string
  privateEndpointSubnetId: string
  storageAccountId: string
}

param target taskAutomationBlobTarget
param tags resourceInput<'Microsoft.Network/privateEndpoints@2024-05-01'>.tags

var subnetParts = split(target.privateEndpointSubnetId, '/')
var storageParts = split(target.storageAccountId, '/')

resource managementNetwork 'Microsoft.Network/virtualNetworks@2024-05-01' existing = {
  scope: resourceGroup(subnetParts[2], subnetParts[4])
  name: subnetParts[8]
}

resource endpointSubnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' existing = {
  parent: managementNetwork
  name: last(subnetParts)
}

resource taskStorage 'Microsoft.Storage/storageAccounts@2025-01-01' existing = {
  scope: resourceGroup(storageParts[2], storageParts[4])
  name: last(storageParts)
}

resource managementBlobDns 'Microsoft.Network/privateDnsZones@2024-06-01' existing = {
  name: 'privatelink.blob.${environment().suffixes.storage}'
}

resource taskBlobEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: 'pep-nme-tasks-blob-swc-${target.instance}'
  location: target.location
  tags: tags
  properties: {
    customNetworkInterfaceName: 'nic-nme-tasks-blob-swc-${target.instance}'
    subnet: {
      id: endpointSubnet.id
    }
    privateLinkServiceConnections: [
      {
        name: 'blob'
        properties: {
          privateLinkServiceId: taskStorage.id
          groupIds: [
            'blob'
          ]
        }
      }
    ]
  }
}

resource taskBlobZoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: taskBlobEndpoint
  name: 'blob'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'blob'
        properties: {
          privateDnsZoneId: managementBlobDns.id
        }
      }
    ]
  }
}

output privateEndpointId string = taskBlobEndpoint.id
output privateDnsZoneGroupId string = taskBlobZoneGroup.id