targetScope = 'resourceGroup'

@minLength(3)
@maxLength(80)
param galleryName string

@allowed([
  'swedencentral'
])
param location string

param tags resourceInput<'Microsoft.Compute/galleries@2024-03-03'>.tags

resource gallery 'Microsoft.Compute/galleries@2024-03-03' = {
  name: galleryName
  location: location
  tags: tags
  properties: {
    description: 'Private gallery for repository-defined Nerdio desktop images.'
  }
}

output galleryId string = gallery.id
