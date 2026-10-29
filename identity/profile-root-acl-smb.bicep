targetScope = 'resourceGroup'

param location string
param vmName string
param runCommandName string
param scriptText string
param metadataBase64 string = ''
param runAsUser string = ''

@secure()
param runAsPassword string = ''

resource machine 'Microsoft.Compute/virtualMachines@2024-07-01' existing = {
  name: vmName
}

resource inspection 'Microsoft.Compute/virtualMachines/runCommands@2024-07-01' = {
  parent: machine
  name: runCommandName
  location: location
  properties: {
    asyncExecution: false
    timeoutInSeconds: 180
    treatFailureAsDeploymentFailure: true
    source: {
      script: scriptText
    }
    parameters: [
      { name: 'MetadataBase64', value: metadataBase64 }
    ]
    runAsUser: runAsUser
    runAsPassword: runAsPassword
  }
}

output resultText string = inspection.properties.instanceView.?output ?? ''
output executionState string = inspection.properties.instanceView.?executionState ?? 'Unknown'
output exitCode int = inspection.properties.instanceView.?exitCode ?? -1