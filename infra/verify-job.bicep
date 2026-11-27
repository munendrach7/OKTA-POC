param location string = resourceGroup().location
param jobName string
param environmentId string
param identityId string
param identityClientId string
param identityPrincipalId string
param tenantId string = subscription().tenantId
param registryServer string
param image string
param functionUrl string
param apiClientId string
param oktaIssuer string = 'https://integrator-7063632.okta.com/oauth2/default'
param oktaClientId string = '0oa1a6da1uvd2EKFd698'

resource probe 'Microsoft.App/jobs@2024-03-01' = {
  name: jobName
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: { '${identityId}': {} }
  }
  properties: {
    environmentId: environmentId
    workloadProfileName: 'Consumption'
    configuration: {
      triggerType: 'Manual'
      replicaTimeout: 300
      replicaRetryLimit: 1
      manualTriggerConfig: { parallelism: 1, replicaCompletionCount: 1 }
      registries: [{ server: registryServer, identity: identityId }]
    }
    template: {
      containers: [
        {
          name: 'probe'
          image: image
          command: ['node']
          args: ['--input-type=module', '-e', loadTextContent('../scripts/managed-identity-probe.mjs')]
          resources: { cpu: json('0.5'), memory: '1Gi' }
          env: [
            { name: 'AZURE_CLIENT_ID', value: identityClientId }
            { name: 'EXPECTED_CALLER_OBJECT_ID', value: identityPrincipalId }
            { name: 'EXPECTED_TENANT_ID', value: tenantId }
            { name: 'FUNCTION_API_URL', value: '${functionUrl}/api/profile' }
            { name: 'FUNCTION_TOKEN_RESOURCE', value: 'api://${apiClientId}' }
            { name: 'OKTA_ISSUER', value: oktaIssuer }
            { name: 'OKTA_CLIENT_ID', value: oktaClientId }
          ]
        }
      ]
    }
  }
}
