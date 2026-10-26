targetScope = 'resourceGroup'

type profileDnsBinding = {
  location: 'swedencentral'
  @minLength(1)
  @maxLength(3)
  instance: string
  storageAccountId: string
  workloadNetworkId: string
  subnetName: string
  fileDnsZoneId: string
}

param binding profileDnsBinding
param tags resourceInput<'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01'>.tags

var networkParts = split(binding.workloadNetworkId, '/')

resource network 'Microsoft.Network/virtualNetworks@2024-05-01' existing = {
  scope: resourceGroup(networkParts[2], networkParts[4])
  name: last(networkParts)
}

resource fileDns 'Microsoft.Network/privateDnsZones@2024-06-01' existing = {
  name: last(split(binding.fileDnsZoneId, '/'))
}

resource networkLink 'Microsoft.Network/privateDnsZones/virtualNetworkLinks@2024-06-01' = {
  parent: fileDns
  name: 'link-avd-profiles-swc-${binding.instance}'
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