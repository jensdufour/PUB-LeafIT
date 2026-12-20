targetScope = 'resourceGroup'

param location string
param vmName string
@allowed(['Preview', 'Apply', 'Verify'])
param mode string = 'Preview'
param definitionBase64 string
param approvalBase64 string = ''
param expectedComputerSha256 string
param expectedDomainSha256 string

@secure()
param canaryPassword string = ''

resource machine 'Microsoft.Compute/virtualMachines@2024-07-01' existing = {
  name: vmName
}

resource canary 'Microsoft.Compute/virtualMachines/runCommands@2024-07-01' = {
  parent: machine
  name: 'ConfigurePilotCanary'
  location: location
  properties: {
    asyncExecution: false
    timeoutInSeconds: 300
    treatFailureAsDeploymentFailure: true
    source: {
      script: loadTextContent('Configure-PilotCanary.ps1')
    }
    parameters: [
      { name: 'Mode', value: mode }
      { name: 'DefinitionBase64', value: definitionBase64 }
      { name: 'ApprovalBase64', value: approvalBase64 }
      { name: 'ExpectedComputerSha256', value: expectedComputerSha256 }
      { name: 'ExpectedDomainSha256', value: expectedDomainSha256 }
    ]
    protectedParameters: [
      { name: 'CanaryPassword', value: canaryPassword }
    ]
  }
}