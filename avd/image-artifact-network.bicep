targetScope = 'resourceGroup'

@allowed([
  'swedencentral'
])
param location string

@minLength(1)
@maxLength(3)
param instance string

param workloadNetworkId string
param storageAccountId string
param tags resourceInput<'Microsoft.Network/privateEndpoints@2024-05-01'>.tags

var networkParts = split(workloadNetworkId, '/')
var storageParts = split(storageAccountId, '/')
var endpointName = 'pep-avd-artifacts-swc-${instance}'

resource network 'Microsoft.Network/virtualNetworks@2024-05-01' existing = {
  scope: resourceGroup(networkParts[2], networkParts[4])
  name: last(networkParts)
}

resource subnet 'Microsoft.Network/virtualNetworks/subnets@2024-05-01' existing = {
  parent: network
  name: 'snet-avd'
}

resource storage 'Microsoft.Storage/storageAccounts@2025-01-01' existing = {
  scope: resourceGroup(storageParts[2], storageParts[4])
  name: last(storageParts)
}

resource artifactDns 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: 'privatelink.blob.${environment().suffixes.storage}'
  location: 'global'
  tags: tags
}

resource networkLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: artifactDns
  name: 'link-avd-artifacts-swc-${instance}'
  location: 'global'
  tags: tags
  properties: {
    registrationEnabled: false
    resolutionPolicy: 'Default'
    virtualNetwork: {
      id: network.id
    }
  }
}

resource artifactEndpoint 'Microsoft.Network/privateEndpoints@2024-05-01' = {
  name: endpointName
  location: location
  tags: tags
  properties: {
    customNetworkInterfaceName: 'nic-avd-artifacts-swc-${instance}'
    subnet: {
      id: subnet.id
    }
    privateLinkServiceConnections: [
      {
        name: 'blob'
        properties: {
          privateLinkServiceId: storage.id
          groupIds: [
            'blob'
          ]
        }
      }
    ]
  }
}

resource zoneGroup 'Microsoft.Network/privateEndpoints/privateDnsZoneGroups@2024-05-01' = {
  parent: artifactEndpoint
  name: 'blob'
  properties: {
    privateDnsZoneConfigs: [
      {
        name: 'blob'
        properties: {
          privateDnsZoneId: artifactDns.id
        }
      }
    ]
  }
}

output endpointId string = artifactEndpoint.id
output privateDnsZoneId string = artifactDns.id
output virtualNetworkLinkId string = networkLink.id
