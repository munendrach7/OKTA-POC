param location string = resourceGroup().location
param suffix string = take(uniqueString(resourceGroup().id), 8)
param oktaIssuer string
param oktaAudience string = '0oa1aa1zra9nSeFD8698'
param spaClientId string = '0oa1aa1zpww5fJAGa698'

var prefix = 'oktapoc-${suffix}'

resource storage 'Microsoft.Storage/storageAccounts@2023-05-01' existing = {
  name: 'stokta${suffix}'
}

resource insights 'Microsoft.Insights/components@2020-02-02' existing = {
  name: '${prefix}-insights'
}

resource blobService 'Microsoft.Storage/storageAccounts/blobServices@2023-05-01' existing = {
  parent: storage
  name: 'default'
}

resource deploymentContainer 'Microsoft.Storage/storageAccounts/blobServices/containers@2023-05-01' = {
  parent: blobService
  name: 'okta-function-deployments'
  properties: { publicAccess: 'None' }
}

var storageConnection = 'DefaultEndpointsProtocol=https;AccountName=${storage.name};AccountKey=${storage.listKeys().keys[0].value};EndpointSuffix=${environment().suffixes.storage}'

resource plan 'Microsoft.Web/serverfarms@2024-04-01' = {
  name: '${prefix}-okta-plan'
  location: location
  sku: { name: 'FC1', tier: 'FlexConsumption' }
  kind: 'functionapp'
  properties: { reserved: true }
}

resource function 'Microsoft.Web/sites@2024-04-01' = {
  name: '${prefix}-okta-api'
  location: location
  kind: 'functionapp,linux'
  properties: {
    serverFarmId: plan.id
    reserved: true
    httpsOnly: true
    clientAffinityEnabled: false
    functionAppConfig: {
      runtime: { name: 'node', version: '22' }
      scaleAndConcurrency: { maximumInstanceCount: 40, instanceMemoryMB: 512 }
      deployment: {
        storage: {
          type: 'blobContainer'
          value: '${storage.properties.primaryEndpoints.blob}${deploymentContainer.name}'
          authentication: {
            type: 'StorageAccountConnectionString'
            storageAccountConnectionStringName: 'DEPLOYMENT_STORAGE_CONNECTION_STRING'
          }
        }
      }
    }
    siteConfig: {
      minTlsVersion: '1.2'
      ftpsState: 'Disabled'
      http20Enabled: true
      appSettings: [
        { name: 'AzureWebJobsStorage', value: storageConnection }
        { name: 'DEPLOYMENT_STORAGE_CONNECTION_STRING', value: storageConnection }
        { name: 'APPLICATIONINSIGHTS_CONNECTION_STRING', value: insights.properties.ConnectionString }
        { name: 'EASYAUTH_ENFORCED', value: 'true' }
        { name: 'OKTA_ISSUER', value: oktaIssuer }
        { name: 'OKTA_AUDIENCE', value: oktaAudience }
        { name: 'EXPECTED_OKTA_CLIENT_ID', value: spaClientId }
      ]
    }
  }
}

resource auth 'Microsoft.Web/sites/config@2024-04-01' = {
  parent: function
  name: 'authsettingsV2'
  properties: {
    platform: { enabled: true, runtimeVersion: '~1' }
    globalValidation: {
      requireAuthentication: true
      unauthenticatedClientAction: 'Return401'
    }
    httpSettings: { requireHttps: true }
    login: { tokenStore: { enabled: false } }
    identityProviders: {
      azureActiveDirectory: { enabled: false }
      customOpenIdConnectProviders: {
        // Function authorization requires this exact provider name in auth_typ.
        okta: {
          enabled: true
          registration: {
            clientId: oktaAudience
            openIdConnectConfiguration: {
              wellKnownOpenIdConfiguration: '${oktaIssuer}/.well-known/openid-configuration'
            }
          }
          login: {
            scopes: ['openid', 'profile', 'email', 'pocbackendapi']
          }
        }
      }
    }
  }
}

resource ftpPolicy 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: function
  name: 'ftp'
  properties: { allow: false }
}

resource scmPolicy 'Microsoft.Web/sites/basicPublishingCredentialsPolicies@2024-04-01' = {
  parent: function
  name: 'scm'
  properties: { allow: false }
}

output functionName string = function.name
output functionUrl string = 'https://${function.properties.defaultHostName}'
output issuer string = oktaIssuer
output audience string = oktaAudience
