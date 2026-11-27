param location string = resourceGroup().location
param webName string
param environmentId string
param identityId string
param identityClientId string
param registryServer string
param image string
@secure()
param authCookieKey string
param appOrigin string
param functionUrl string
param apiClientId string
param oktaIssuer string = 'https://integrator-7063632.okta.com/oauth2/default'
param oktaClientId string = '0oa1a6da1uvd2EKFd698'
param oktaFunctionIssuer string = ''
param oktaFunctionAudience string = ''
param oktaFunctionClientId string = ''
param oktaFunctionUrl string = ''

resource web 'Microsoft.App/containerApps@2024-03-01' = {
  name: webName
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identityId}': {} }
  }
  properties: {
    managedEnvironmentId: environmentId
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        external: true
        targetPort: 3000
        transport: 'auto'
        allowInsecure: false
      }
      registries: [{ server: registryServer, identity: identityId }]
      secrets: [{ name: 'auth-cookie-key', value: authCookieKey }]
    }
    template: {
      containers: [
        {
          name: 'nextjs'
          image: image
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: concat([
            { name: 'NODE_ENV', value: 'production' }
            { name: 'PORT', value: '3000' }
            { name: 'HOSTNAME', value: '0.0.0.0' }
            { name: 'APP_ORIGIN', value: appOrigin }
            { name: 'AUTH_COOKIE_KEY', secretRef: 'auth-cookie-key' }
            { name: 'OKTA_ISSUER', value: oktaIssuer }
            { name: 'OKTA_CLIENT_ID', value: oktaClientId }
            { name: 'OKTA_AUDIENCE', value: 'api://default' }
            { name: 'AZURE_CLIENT_ID', value: identityClientId }
            { name: 'AUTH_CREDENTIAL', value: 'managed-identity' }
            { name: 'FUNCTION_API_URL', value: '${functionUrl}/api/profile' }
            { name: 'FUNCTION_TOKEN_SCOPE', value: 'api://${apiClientId}/.default' }
          ], empty(oktaFunctionIssuer) ? [] : [
            { name: 'OKTA_FUNCTION_ISSUER', value: oktaFunctionIssuer }
            { name: 'OKTA_FUNCTION_CLIENT_ID', value: oktaFunctionClientId }
            { name: 'OKTA_FUNCTION_AUDIENCE', value: oktaFunctionAudience }
            { name: 'OKTA_FUNCTION_API_URL', value: '${oktaFunctionUrl}/api/okta-profile' }
          ])
          probes: [
            {
              type: 'Startup'
              httpGet: { path: '/api/health', port: 3000 }
              initialDelaySeconds: 5
              periodSeconds: 5
              failureThreshold: 30
            }
            {
              type: 'Readiness'
              httpGet: { path: '/api/health', port: 3000 }
              periodSeconds: 10
            }
            {
              type: 'Liveness'
              httpGet: { path: '/api/health', port: 3000 }
              periodSeconds: 30
            }
          ]
        }
      ]
      scale: {
        minReplicas: 1
        maxReplicas: 2
        rules: [
          { name: 'http', http: { metadata: { concurrentRequests: '10' } } }
        ]
      }
    }
  }
}

output webUrl string = 'https://${web.properties.configuration.ingress.fqdn}'
