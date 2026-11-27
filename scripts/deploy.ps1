[CmdletBinding()]
param(
    [ValidateSet('Foundation', 'Functions', 'Applications', 'Web', 'OktaFoundation', 'OktaFunctions', 'Verify', 'IdentityProbe')]
    [string] $Stage = 'Foundation',
    [string] $Subscription = '4a17026c-794c-4263-9343-8d3385118576',
    [string] $ResourceGroup = 'rg-oktapoc',
    [string] $ExistingImageTag = '',
    [string] $OktaFunctionIssuer = 'https://integrator-7063632.okta.com/oauth2/aus1aa233o3CLJNj9698',
    [string] $OktaFunctionAudience = '0oa1aa1zra9nSeFD8698',
    [string] $OktaFunctionClientId = '0oa1aa1zpww5fJAGa698',
    [string] $OktaIssuer = 'https://integrator-7063632.okta.com/oauth2/default',
    [string] $OktaClientId = '0oa1a6da1uvd2EKFd698'
)

$ErrorActionPreference = 'Stop'
$env:PYTHONIOENCODING = 'utf-8'
$env:PYTHONUTF8 = '1'
$root = Split-Path $PSScriptRoot -Parent
$stateDirectory = Join-Path $root '.azure'
$statePath = Join-Path $stateDirectory 'deployment.json'
New-Item -ItemType Directory -Path $stateDirectory -Force | Out-Null

function Invoke-Azure {
    param([string[]] $Arguments)
    $text = & az @Arguments --only-show-errors
    if ($LASTEXITCODE -ne 0) {
        throw "Azure CLI failed: az $($Arguments[0..([Math]::Min(2, $Arguments.Length - 1))] -join ' ')`n$($text -join "`n")"
    }
    return ($text -join "`n")
}

function Save-Json {
    param($Value, [string] $Path)
    $Value | ConvertTo-Json -Depth 30 | Set-Content -Path $Path -Encoding utf8
}

function Get-OutputValue {
    param($Outputs, [string] $Name)
    return $Outputs.$Name.value
}

$account = (Invoke-Azure @('account', 'show', '--subscription', $Subscription, '-o', 'json')) | ConvertFrom-Json
$group = (Invoke-Azure @('group', 'show', '--subscription', $Subscription, '--name', $ResourceGroup, '-o', 'json')) | ConvertFrom-Json

if ($Stage -eq 'Foundation') {
    $appName = "oktapoc-function-api-$ResourceGroup"
    $existing = (Invoke-Azure @('ad', 'app', 'list', '--filter', "displayName eq '$appName'", '-o', 'json')) | ConvertFrom-Json
    if ($existing.Count -gt 1) { throw "Multiple Entra apps named $appName; resolve before deploying." }
    if ($existing.Count -eq 1) {
        $api = $existing[0]
    } else {
        $api = (Invoke-Azure @('ad', 'app', 'create', '--display-name', $appName, '--sign-in-audience', 'AzureADMyOrg', '-o', 'json')) | ConvertFrom-Json
    }

    $roles = Get-Content (Join-Path $root 'infra\app-roles.json') -Raw | ConvertFrom-Json
    $appBody = @{
        identifierUris = @("api://$($api.appId)")
        api = @{ requestedAccessTokenVersion = 2 }
        appRoles = @($roles)
    }
    $appBodyPath = Join-Path $stateDirectory 'api-registration.json'
    Save-Json $appBody $appBodyPath
    Invoke-Azure @('rest', '--method', 'PATCH', '--uri', "https://graph.microsoft.com/v1.0/applications/$($api.id)", '--body', "@$appBodyPath") | Out-Null

    $principals = (Invoke-Azure @('ad', 'sp', 'list', '--filter', "appId eq '$($api.appId)'", '-o', 'json')) | ConvertFrom-Json
    if ($principals.Count -eq 0) {
        $apiPrincipal = (Invoke-Azure @('ad', 'sp', 'create', '--id', $api.appId, '-o', 'json')) | ConvertFrom-Json
    } else {
        $apiPrincipal = $principals[0]
    }
    $spBodyPath = Join-Path $stateDirectory 'api-principal.json'
    Save-Json @{ appRoleAssignmentRequired = $true } $spBodyPath
    Invoke-Azure @('rest', '--method', 'PATCH', '--uri', "https://graph.microsoft.com/v1.0/servicePrincipals/$($apiPrincipal.id)", '--body', "@$spBodyPath") | Out-Null

    $state = @{
        subscriptionId = $Subscription
        tenantId = $account.tenantId
        resourceGroup = $ResourceGroup
        location = $group.location
        apiClientId = $api.appId
        apiApplicationObjectId = $api.id
        apiServicePrincipalId = $apiPrincipal.id
    }
    if (Test-Path $statePath) {
        $previousState = Get-Content $statePath -Raw | ConvertFrom-Json
        if ($previousState.subscriptionId -ne $Subscription -or $previousState.resourceGroup -ne $ResourceGroup) {
            throw 'Existing deployment state does not match the requested target.'
        }
        foreach ($property in $previousState.PSObject.Properties) {
            if (-not $state.ContainsKey($property.Name)) {
                $state[$property.Name] = $property.Value
            }
        }
    }
    Save-Json $state $statePath

    $deployment = (Invoke-Azure @(
        'deployment', 'group', 'create', '--subscription', $Subscription,
        '--resource-group', $ResourceGroup, '--name', 'oktapoc-foundation',
        '--template-file', (Join-Path $root 'infra\main.bicep'),
        '--parameters', "apiClientId=$($api.appId)", "tenantId=$($account.tenantId)",
        "oktaIssuer=$OktaIssuer", "oktaClientId=$OktaClientId", '-o', 'json'
    )) | ConvertFrom-Json
    $outputs = $deployment.properties.outputs
    foreach ($property in $outputs.PSObject.Properties) {
        $state[$property.Name] = $property.Value.value
    }
    Save-Json $state $statePath

    $assignments = (Invoke-Azure @(
        'rest', '--method', 'GET', '--uri',
        "https://graph.microsoft.com/v1.0/servicePrincipals/$($state.identityPrincipalId)/appRoleAssignments"
    )) | ConvertFrom-Json
    $roleId = '2a3055cc-7b3d-41fa-8610-a5c22da17571'
    $assigned = @($assignments.value | Where-Object { $_.resourceId -eq $apiPrincipal.id -and $_.appRoleId -eq $roleId })
    if ($assigned.Count -eq 0) {
        $assignmentBodyPath = Join-Path $stateDirectory 'role-assignment.json'
        Save-Json @{
            principalId = $state.identityPrincipalId
            resourceId = $apiPrincipal.id
            appRoleId = $roleId
        } $assignmentBodyPath
        Invoke-Azure @(
            'rest', '--method', 'POST', '--uri',
            "https://graph.microsoft.com/v1.0/servicePrincipals/$($state.identityPrincipalId)/appRoleAssignments",
            '--body', "@$assignmentBodyPath"
        ) | Out-Null
    }
    Write-Output "Foundation provisioned. Function: $($state.functionUrl)"
    Write-Output "Entra API application: $($state.apiClientId)"
    return
}

if (-not (Test-Path $statePath)) { throw 'Run the Foundation stage first.' }
$state = Get-Content $statePath -Raw | ConvertFrom-Json
if ($state.subscriptionId -ne $Subscription -or $state.resourceGroup -ne $ResourceGroup) {
    throw 'Deployment state does not match the requested subscription and resource group.'
}

if ($Stage -eq 'OktaFoundation') {
    $deployment = (Invoke-Azure @(
        'deployment', 'group', 'create', '--subscription', $Subscription,
        '--resource-group', $ResourceGroup, '--name', 'oktapoc-okta-function',
        '--template-file', (Join-Path $root 'infra\okta-function.bicep'),
        '--parameters', "oktaIssuer=$OktaFunctionIssuer", "oktaAudience=$OktaFunctionAudience",
        "spaClientId=$OktaFunctionClientId", '-o', 'json'
    )) | ConvertFrom-Json
    foreach ($entry in @{
        oktaFunctionName = 'functionName'; oktaFunctionUrl = 'functionUrl'
        oktaFunctionIssuer = 'issuer'; oktaFunctionAudience = 'audience'
    }.GetEnumerator()) {
        $state | Add-Member -NotePropertyName $entry.Key -NotePropertyValue (Get-OutputValue $deployment.properties.outputs $entry.Value) -Force
    }
    $state | Add-Member -NotePropertyName oktaFunctionClientId -NotePropertyValue $OktaFunctionClientId -Force
    Save-Json $state $statePath
    Write-Output "Separate Okta Function provisioned (authorized bearer invocation not yet verified): $($state.oktaFunctionUrl)"
    return
}

if ($Stage -in @('Functions', 'Applications', 'Web', 'OktaFunctions')) {
    if ($Stage -ne 'Web') {
        if ($Stage -eq 'OktaFunctions' -and -not $state.oktaFunctionName) { throw 'Run the OktaFoundation stage first.' }
        if ($Stage -ne 'OktaFunctions') {
            Invoke-Azure @(
                'functionapp', 'config', 'appsettings', 'set', '--subscription', $Subscription,
                '--resource-group', $ResourceGroup, '--name', $state.functionName,
                '--settings', "OKTA_ISSUER=$OktaIssuer", "OKTA_CLIENT_ID=$OktaClientId", '-o', 'none'
            ) | Out-Null
        }
        $functionDirectory = Join-Path $root 'functions'
        Push-Location $functionDirectory
        try {
            & npm run build
            if ($LASTEXITCODE -ne 0) { throw 'Function build failed.' }
        } finally { Pop-Location }

        $artifactDirectory = Join-Path $root '.artifacts'
        New-Item -ItemType Directory -Path $artifactDirectory -Force | Out-Null
        $packageDirectory = Join-Path $artifactDirectory ("function-" + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $packageDirectory | Out-Null
        Copy-Item (Join-Path $functionDirectory 'dist') $packageDirectory -Recurse
        foreach ($name in @('host.json', 'package.json', 'package-lock.json')) {
            Copy-Item (Join-Path $functionDirectory $name) $packageDirectory
        }
        Push-Location $packageDirectory
        try {
            & npm ci --omit=dev
            if ($LASTEXITCODE -ne 0) { throw 'Function production dependency installation failed.' }
            $zipPath = Join-Path $artifactDirectory 'function.zip'
            Compress-Archive -Path (Join-Path $packageDirectory '*') -DestinationPath $zipPath -Force
        } finally { Pop-Location }
        Invoke-Azure @(
            'functionapp', 'deployment', 'source', 'config-zip', '--subscription', $Subscription,
            '--resource-group', $ResourceGroup, '--name', $(if ($Stage -eq 'OktaFunctions') { $state.oktaFunctionName } else { $state.functionName }),
            '--src', $zipPath, '-o', 'json'
        ) | Out-Null
        Remove-Item -LiteralPath $packageDirectory -Recurse -Force
        if ($Stage -in @('Functions', 'OktaFunctions')) {
            $url = if ($Stage -eq 'OktaFunctions') { $state.oktaFunctionUrl } else { $state.functionUrl }
            Write-Output "Function code deployed: $url"
            return
        }
    }

    $tag = $ExistingImageTag
    if ($tag) {
        Invoke-Azure @('acr', 'repository', 'show', '--subscription', $Subscription, '--name', $state.registryName, '--image', $tag, '-o', 'json') | Out-Null
    } else {
        $tag = 'nextjs:' + (Get-Date -Format 'yyyyMMddHHmmss')
        Invoke-Azure @(
            'acr', 'build', '--subscription', $Subscription, '--registry', $state.registryName,
            '--image', $tag, '--no-logs', '--file', (Join-Path $root 'web\Dockerfile'), (Join-Path $root 'web')
        ) | Out-Null
    }
    $image = "$($state.registryServer)/$tag"
    $cookieKey = if ($state.webUrl) {
        Invoke-Azure @(
            'containerapp', 'secret', 'list', '--subscription', $Subscription,
            '--resource-group', $ResourceGroup, '--name', $state.webName, '--show-values',
            '--query', "[?name=='auth-cookie-key'].value | [0]", '-o', 'tsv'
        )
    } else { '' }
    if (-not $cookieKey) {
        $cookieKey = [Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    }
    $appOrigin = if ($state.webUrl) { $state.webUrl } else {
        $domain = Invoke-Azure @('containerapp', 'env', 'show', '--ids', $state.environmentId, '--query', 'properties.defaultDomain', '-o', 'tsv')
        "https://$($state.webName).$domain"
    }
    $authParametersPath = Join-Path $stateDirectory ("web-auth-" + [guid]::NewGuid().ToString('N') + '.parameters.json')
    Save-Json @{
        '$schema' = 'https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#'
        contentVersion = '1.0.0.0'
        parameters = @{ authCookieKey = @{ value = $cookieKey }; appOrigin = @{ value = $appOrigin } }
    } $authParametersPath
    try {
      $deployment = (Invoke-Azure @(
        'deployment', 'group', 'create', '--subscription', $Subscription,
        '--resource-group', $ResourceGroup, '--name', 'oktapoc-web',
        '--template-file', (Join-Path $root 'infra\web.bicep'), '--parameters',
        "@$authParametersPath", "webName=$($state.webName)", "environmentId=$($state.environmentId)",
        "identityId=$($state.identityId)", "identityClientId=$($state.identityClientId)",
        "registryServer=$($state.registryServer)", "image=$image",
        "functionUrl=$($state.functionUrl)", "apiClientId=$($state.apiClientId)",
        "oktaIssuer=$OktaIssuer", "oktaClientId=$OktaClientId",
        "oktaFunctionIssuer=$($state.oktaFunctionIssuer)", "oktaFunctionAudience=$($state.oktaFunctionAudience)",
        "oktaFunctionClientId=$($state.oktaFunctionClientId)",
        "oktaFunctionUrl=$($state.oktaFunctionUrl)", '-o', 'json'
    )) | ConvertFrom-Json
    } finally {
        Remove-Item -LiteralPath $authParametersPath -Force
        $cookieKey = $null
    }
    $currentWeb = (Invoke-Azure @(
        'containerapp', 'show', '--subscription', $Subscription,
        '--resource-group', $ResourceGroup, '--name', $state.webName, '-o', 'json'
    )) | ConvertFrom-Json
    if ($currentWeb.properties.template.containers[0].image -ne $image) {
        throw 'The deployed web image changed unexpectedly; do not verify a different deployment.'
    }
    $targetRevision = $currentWeb.properties.latestRevisionName
    $deadline = (Get-Date).AddMinutes(10)
    while ($currentWeb.properties.latestReadyRevisionName -ne $targetRevision) {
        if ((Get-Date) -ge $deadline) {
            throw "Web revision $targetRevision did not become ready in time. The previous revision may still be serving traffic."
        }
        Start-Sleep -Seconds 10
        $currentWeb = (Invoke-Azure @(
            'containerapp', 'show', '--subscription', $Subscription,
            '--resource-group', $ResourceGroup, '--name', $state.webName, '-o', 'json'
        )) | ConvertFrom-Json
        if ($currentWeb.properties.latestRevisionName -ne $targetRevision) {
            throw 'The latest web revision changed while waiting; resolve the concurrent deployment before verifying.'
        }
    }
    $state | Add-Member -NotePropertyName webUrl -NotePropertyValue (Get-OutputValue $deployment.properties.outputs 'webUrl') -Force
    $state | Add-Member -NotePropertyName image -NotePropertyValue $image -Force
    Save-Json $state $statePath
    Write-Output "Next.js: $($state.webUrl)"
    Write-Output "Okta sign-in redirect: $($state.webUrl)/login/callback"
    Write-Output "Okta sign-out redirect and Trusted Origin: $($state.webUrl)"
    return
}

if ($Stage -eq 'IdentityProbe') {
    if (-not $state.image) { throw 'Run the Applications stage first.' }
    $jobName = "$($state.webName)-probe"
    Invoke-Azure @(
        'deployment', 'group', 'create', '--subscription', $Subscription,
        '--resource-group', $ResourceGroup, '--name', 'oktapoc-identity-probe',
        '--template-file', (Join-Path $root 'infra\verify-job.bicep'), '--parameters',
        "jobName=$jobName", "environmentId=$($state.environmentId)",
        "identityId=$($state.identityId)", "identityClientId=$($state.identityClientId)",
        "identityPrincipalId=$($state.identityPrincipalId)", "tenantId=$($state.tenantId)",
        "registryServer=$($state.registryServer)", "image=$($state.image)",
        "functionUrl=$($state.functionUrl)", "apiClientId=$($state.apiClientId)",
        "oktaIssuer=$OktaIssuer", "oktaClientId=$OktaClientId", '-o', 'json'
    ) | Out-Null
    $execution = (Invoke-Azure @(
        'containerapp', 'job', 'start', '--subscription', $Subscription,
        '--resource-group', $ResourceGroup, '--name', $jobName, '-o', 'json'
    )) | ConvertFrom-Json
    $deadline = (Get-Date).AddMinutes(10)
    do {
        Start-Sleep -Seconds 10
        $executionState = (Invoke-Azure @(
            'containerapp', 'job', 'execution', 'show', '--subscription', $Subscription,
            '--resource-group', $ResourceGroup, '--name', $jobName,
            '--job-execution-name', $execution.name, '-o', 'json'
        )) | ConvertFrom-Json
        $status = $executionState.properties.status
    } while ($status -notin @('Succeeded', 'Failed', 'Stopped') -and (Get-Date) -lt $deadline)
    if ($status -ne 'Succeeded') {
        throw "Managed identity probe ended with status $status. Inspect job $jobName execution $($execution.name); it was retained for diagnostics."
    }
    $state | Add-Member -NotePropertyName identityProbeSucceeded -NotePropertyValue $true -Force
    Save-Json $state $statePath
    Invoke-Azure @(
        'containerapp', 'job', 'delete', '--subscription', $Subscription,
        '--resource-group', $ResourceGroup, '--name', $jobName, '--yes'
    ) | Out-Null
    Write-Output 'PASS authorized managed identity reaches Function ID-token validation; missing/malformed/forged ID context, anonymous, invalid-token, and wrong-audience rejection. Real-user success still requires interactive verification.'
    return
}

function Assert-HttpStatus {
    param([string] $Url, [int] $Expected)
    $status = & curl.exe --silent --show-error --max-time 120 --output NUL --write-out '%{http_code}' $Url
    if ($LASTEXITCODE -ne 0) { throw "HTTP request failed: $Url" }
    if ([int]$status -ne $Expected) { throw "$Url returned $status; expected $Expected." }
    Write-Output "PASS $Expected $Url"
}

if (-not $state.webUrl) { throw 'Run the Applications stage first.' }
Assert-HttpStatus "$($state.webUrl)/api/health" 200
$page = Invoke-WebRequest -Uri $state.webUrl -TimeoutSec 120
$policy = $page.Headers['Content-Security-Policy'] -join ' '
if ($policy -notmatch "'nonce-[^']+'" -or $policy -match "'unsafe-inline'|'unsafe-eval'" -or
    ($page.Headers['Referrer-Policy'] -join '') -ne 'no-referrer') {
    throw 'The deployed page does not enforce the expected nonce-based production CSP and referrer policy.'
}
$browserSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
$csrfResponse = Invoke-WebRequest -Uri "$($state.webUrl)/api/auth/csrf" -WebSession $browserSession -TimeoutSec 120
$csrf = ($csrfResponse.Content | ConvertFrom-Json).csrfToken
$cookieAttributes = $csrfResponse.Headers['Set-Cookie'] -join '; '
if (-not $csrf -or $cookieAttributes -notmatch '__Host-entra-csrf=' -or
    $cookieAttributes -notmatch '(?i)HttpOnly' -or $cookieAttributes -notmatch '(?i)Secure' -or
    $cookieAttributes -notmatch '(?i)SameSite=Lax') {
    throw 'The deployed CSRF bootstrap does not set the expected host-only HttpOnly cookie.'
}
$authHeaders = @{ Origin = $state.webUrl; 'X-CSRF-Token' = $csrf; 'Sec-Fetch-Site' = 'same-origin' }
foreach ($headers in @(@{ Origin = 'https://untrusted.example' }, @{ Origin = $state.webUrl })) {
    $rejected = Invoke-WebRequest -Uri "$($state.webUrl)/api/auth/refresh" -Method Post -Body '{}' -ContentType 'application/json' -Headers $headers -WebSession $browserSession -SkipHttpErrorCheck -TimeoutSec 120
    if ($rejected.StatusCode -ne 403) { throw 'The refresh endpoint failed to reject a cross-origin or missing-CSRF request.' }
}
$missingSession = Invoke-WebRequest -Uri "$($state.webUrl)/api/auth/refresh" -Method Post -Body '{}' -ContentType 'application/json' -Headers $authHeaders -WebSession $browserSession -SkipHttpErrorCheck -TimeoutSec 120
if ($missingSession.StatusCode -ne 401) { throw 'Refresh without a refresh cookie must require sign-in.' }
$login = Invoke-WebRequest -Uri "$($state.webUrl)/api/auth/login" -Method Post -Body '{"returnPath":"/"}' -ContentType 'application/json' -Headers $authHeaders -WebSession $browserSession -TimeoutSec 120
$authorization = [Uri](($login.Content | ConvertFrom-Json).authorizationUrl)
if ($authorization.GetLeftPart([UriPartial]::Authority) -ne ([Uri]$OktaIssuer).GetLeftPart([UriPartial]::Authority) -or
    $authorization.Query -notmatch 'code_challenge_method=S256') {
    throw 'Server-mediated login did not initialize the expected Okta PKCE flow.'
}
$logout = Invoke-WebRequest -Uri "$($state.webUrl)/api/auth/logout" -Method Post -Body '{}' -ContentType 'application/json' -Headers $authHeaders -WebSession $browserSession -TimeoutSec 120
if ($logout.StatusCode -ne 204) { throw 'The test browser session could not be cleared.' }
Write-Output 'PASS production CSP, HttpOnly CSRF cookie, origin/CSRF rejection, missing-session rejection and server-mediated PKCE initialization.'
Assert-HttpStatus "$($state.webUrl)/api/flow" 401
Assert-HttpStatus "$($state.webUrl)/api/profile" 401
Assert-HttpStatus "$($state.functionUrl)/api/profile" 401
if ($state.oktaFunctionUrl) {
    Assert-HttpStatus "$($state.webUrl)/api/okta-function/config" 200
    $config = Invoke-RestMethod -Uri "$($state.webUrl)/api/okta-function/config" -TimeoutSec 120
    if ($config.issuer -ne $state.oktaFunctionIssuer -or
        $config.audience -ne $state.oktaFunctionAudience -or
        $config.clientId -ne $state.oktaFunctionClientId) {
        throw 'The frontend issuer, API audience, or dedicated SPA client differs from deployment state.'
    }
    $appSettings = (Invoke-Azure @(
        'functionapp', 'config', 'appsettings', 'list', '--subscription', $Subscription,
        '--resource-group', $ResourceGroup, '--name', $state.oktaFunctionName, '-o', 'json'
    )) | ConvertFrom-Json
    foreach ($expected in @{
        EASYAUTH_ENFORCED = 'true'
        OKTA_ISSUER = $state.oktaFunctionIssuer
        OKTA_AUDIENCE = $state.oktaFunctionAudience
        EXPECTED_OKTA_CLIENT_ID = $state.oktaFunctionClientId
    }.GetEnumerator()) {
        $matching = @($appSettings | Where-Object { $_.name -eq $expected.Key })
        if ($matching.Count -ne 1 -or $matching[0].value -ne $expected.Value) {
            throw "The Function policy setting $($expected.Key) does not match deployment state."
        }
    }
    Write-Output 'PASS frontend and Function use the same issuer, API audience and dedicated SPA client.'
    Assert-HttpStatus "$($state.webUrl)/api/okta-function/profile" 401
    Assert-HttpStatus "$($state.oktaFunctionUrl)/api/okta-profile" 401
    foreach ($headers in @(@{}, @{ Authorization = 'Bearer invalid' })) {
        $response = Invoke-WebRequest -Uri "$($state.webUrl)/api/okta-function/profile" -Headers $headers -SkipHttpErrorCheck -TimeoutSec 120
        $body = $response.Content | ConvertFrom-Json
        if ($response.StatusCode -ne 401 -or $body.code -ne 'function_auth_rejected') {
            throw 'The Okta relay did not return the Function authentication rejection.'
        }
    }
    Write-Output 'PASS missing/invalid Okta credentials reach the Function; the relay returns Function-originated 401.'
    $authUri = "https://management.azure.com/subscriptions/$Subscription/resourceGroups/$ResourceGroup/providers/Microsoft.Web/sites/$($state.oktaFunctionName)/config/authsettingsV2/list?api-version=2024-04-01"
    $settings = ((Invoke-Azure @('rest', '--method', 'GET', '--uri', $authUri, '-o', 'json')) | ConvertFrom-Json).properties
    $provider = $settings.identityProviders.customOpenIdConnectProviders.okta
    if (-not $settings.platform.enabled -or -not $settings.globalValidation.requireAuthentication -or
        $settings.globalValidation.unauthenticatedClientAction -ne 'Return401' -or
        $settings.identityProviders.azureActiveDirectory.enabled -ne $false -or
        -not $provider.enabled -or $provider.registration.clientId -ne $state.oktaFunctionAudience -or
        $provider.registration.openIdConnectConfiguration.wellKnownOpenIdConfiguration -ne "$($state.oktaFunctionIssuer)/.well-known/openid-configuration") {
        throw 'The separate Function does not have the expected enforced Okta-only Easy Auth configuration.'
    }
    Write-Output 'PASS enforced Okta custom OIDC provider, exact issuer/audience, and disabled Entra provider.'
}
if ($state.oktaFunctionAuthorizedInvocationVerified) {
    Write-Output "A real Okta Function invocation was previously verified at $($state.oktaFunctionAuthorizedInvocationVerifiedAt). This check validates configuration and negative cases; it does not repeat that user sign-in."
}
Write-Output 'A successful Entra-backed browser request requires separate interactive verification.'
