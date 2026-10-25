#requires -Version 7.6
param(
    [Alias('CheckOnly')][switch]$RunAuthenticationChecks,
    [Alias('Verify')][switch]$VerifyAuthentication
)

if ($RunAuthenticationChecks -and $VerifyAuthentication) { throw 'Run offline checks and live read-only verification separately.' }

function Assert-LeafNmeRestTokenClaims {
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns','',Justification='Preserves the existing shared public claim-validation function name and its callers.')]
    param($Claims, [string]$TenantId, [string]$ClientId, [string]$ResourceAppId)
    if ($Claims -isnot [System.Collections.IDictionary] -or $Claims.tid -isnot [string] -or $Claims.azp -isnot [string] -or $Claims.aud -isnot [string] -or $Claims.ver -isnot [string] -or $Claims.tid -ne $TenantId -or $Claims.azp -ne $ClientId -or $Claims.aud -ne $ResourceAppId -or $Claims.ver -cne '2.0') { throw 'The API token does not match the exact target, owned client, resource and token version.' }
    if ($Claims.roles -isnot [array] -or $Claims.roles.Count -ne 1 -or $Claims.roles[0] -isnot [string] -or $Claims.roles[0] -cne 'RestClient') { throw 'The API token lacks the exact single approved application role.' }
    if (($Claims.exp -isnot [int] -and $Claims.exp -isnot [long]) -or [DateTimeOffset]::FromUnixTimeSeconds($Claims.exp) -le [DateTimeOffset]::UtcNow.AddMinutes(2)) { throw 'The API token is expired or too close to expiry.' }
}

function Get-LeafNmeRestConnection {
    param([Parameter(Mandatory)][string]$RepositoryRoot)
    $ErrorActionPreference = 'Stop'
    . (Join-Path $RepositoryRoot 'identity/Target.ps1')
    $settings = Read-LeafPrivateTarget $RepositoryRoot
    Assert-LeafTargetContext $settings (Get-AzContext)
    $context = Get-MgContext
    if (-not $context -or $context.TenantId -ne $settings.TARGET_TENANT_ID) { throw 'Use the verified retained target Graph session to resolve the exact installed API.' }
    $inputs = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $RepositoryRoot '.env'))) {
        $entry = [regex]::Match($line, '^\s*(?<key>TARGET_NME_API_(?:CLIENT_ID|CERTIFICATE_THUMBPRINT))\s*=\s*(?<value>.*)$')
        if (-not $entry.Success) { continue }
        $key = $entry.Groups['key'].Value
        if ($inputs.ContainsKey($key)) { throw 'Duplicate private API-client input.' }
        $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34, [char]39)
    }
    $journal = Get-Content -LiteralPath (Join-Path $RepositoryRoot 'private/nme/rest-api-client.json') -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    if ($journal.phase -cne 'Ready' -or $journal.applicationRoleVerified -ne $true -or $inputs.TARGET_NME_API_CLIENT_ID -ne $journal.clientId -or $inputs.TARGET_NME_API_CERTIFICATE_THUMBPRINT -ne $journal.certificateThumbprint) { throw 'The certificate API client is not bound to verified local inputs and readback.' }
    $brand = Get-Content -LiteralPath (Join-Path $RepositoryRoot 'branding/brand.json') -Raw | ConvertFrom-Json -AsHashtable
    $filter = [uri]::EscapeDataString("displayName eq '" + ($brand.name + ' NMe').Replace("'", "''") + "'")
    $applications = @(Get-LeafTargetGraphCollection -Settings $settings -Path ('/v1.0/applications?$filter=' + $filter + '&$select=appId,api,identifierUris,appRoles'))
    if ($applications.Count -ne 1) { throw 'The installed API application is missing or ambiguous.' }
    $resource = $applications[0]
    $roles = @($resource.appRoles | Where-Object { $_.value -eq 'RestClient' -and $_.isEnabled -eq $true -and 'Application' -in $_.allowedMemberTypes })
    if ($roles.Count -ne 1 -or $resource.api.requestedAccessTokenVersion -ne 2 -or ('api://' + $resource.appId) -notin @($resource.identifierUris)) { throw 'The installed API no longer matches the approved role, audience or token version.' }
    $bindingText = @($settings.TARGET_TENANT_ID, $settings.TARGET_SUBSCRIPTION_ID, $resource.appId, $roles[0].id, ($brand.name + ' NMe REST client')) -join "`n"
    if ([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($bindingText))) -cne $journal.bindingSha256) { throw 'The API-client journal belongs to another target or resource.' }
    $installation = Get-Content -LiteralPath (Join-Path $RepositoryRoot 'private/nme/installation-plan.json') -Raw | ConvertFrom-Json -AsHashtable
    $baseUri = [uri]$installation.appUrl
    if ($installation.deploymentSucceeded -ne $true -or $baseUri.Scheme -cne 'https' -or $baseUri.Port -ne 443 -or $baseUri.Query -or $baseUri.Fragment -or $baseUri.UserInfo -or $baseUri.Host -notlike '*.azurewebsites.net') { throw 'The installed API requires the reviewed Azure HTTPS origin.' }
    $certificate = $null
    $result = $null
    $payload = $null
    $claims = $null
    $client = $null
    try {
        $certificate = Get-Item -LiteralPath ('Cert:\CurrentUser\My\' + $journal.certificateThumbprint) -ErrorAction Stop
        if (-not $certificate.HasPrivateKey -or $certificate.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow.AddDays(7)) { throw 'The owned certificate needs reviewed recovery or renewal.' }
        $assemblies = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -eq 'Microsoft.Identity.Client' -and $_.GetType('Microsoft.Identity.Client.ConfidentialClientApplicationBuilder', $false) })
        if (-not $assemblies.Count) { throw 'The installed Microsoft identity client must already be loaded by the authenticated session.' }
        $builderType = $assemblies[0].GetType('Microsoft.Identity.Client.ConfidentialClientApplicationBuilder', $true)
        $builder = $builderType.GetMethod('Create', [type[]]@([string])).Invoke($null, [object[]]@([string]$journal.clientId))
        $client = $builder.WithAuthority('https://login.microsoftonline.com/' + $settings.TARGET_TENANT_ID).WithCertificate($certificate).Build()
        try { $result = $client.AcquireTokenForClient([string[]]@('api://' + $resource.appId + '/.default')).ExecuteAsync().GetAwaiter().GetResult() } catch { throw 'Native certificate authentication to the reviewed API failed; no token, assertion or raw error body was displayed.' }
        if ([string]::IsNullOrWhiteSpace($result.AccessToken)) { throw 'The native identity provider returned no API token.' }
        $payload = $result.AccessToken.Split('.')[1].Replace('-', '+').Replace('_', '/')
        $payload = $payload.PadRight($payload.Length + (4 - $payload.Length % 4) % 4, '=')
        $claims = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($payload)) | ConvertFrom-Json -AsHashtable
        Assert-LeafNmeRestTokenClaims $claims $settings.TARGET_TENANT_ID $journal.clientId $resource.appId
        return [pscustomobject]@{ BaseUri = $baseUri; AccessToken = [Net.NetworkCredential]::new('', $result.AccessToken).SecurePassword; ExpiresUtc = $result.ExpiresOn; TenantClientAudienceAndRoleVerified = $true; ResourceAppId = $resource.appId; TargetClientBindingSha256 = $journal.bindingSha256 }
    } finally {
        $claims = $null
        $payload = $null
        $result = $null
        $client = $null
        if ($certificate) { $certificate.Dispose() }
    }
}

function Invoke-LeafNmeRestRead {
    param([Parameter(Mandatory)]$Connection, [Parameter(Mandatory)][string]$Path)
    $ErrorActionPreference = 'Stop'
    $allowedPath = $Path -cin @('/swagger/v1/swagger.json', '/api/v1/workspace')
    if ($Connection.TenantClientAudienceAndRoleVerified -ne $true -or $Connection.AccessToken -isnot [securestring] -or -not $allowedPath -or $Path.Contains('..') -or $Path.Contains('#') -or $Path.Contains('//') -or $Path -match '(?i)%2f|%5c|%2e') { throw 'Only an explicit supported read path on the verified API origin is allowed.' }
    $uri = [uri]::new($Connection.BaseUri, $Path)
    if ($uri.Scheme -cne 'https' -or $uri.Host -cne $Connection.BaseUri.Host -or $uri.Port -ne 443) { throw 'The API read escapes the verified origin.' }
    try { $response = Invoke-WebRequest -Method GET -Uri $uri -Authentication Bearer -Token $Connection.AccessToken -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop } catch { throw 'The API read transport stopped; no signed URL, token or raw body was displayed.' }
    if ($response.StatusCode -lt 200 -or $response.StatusCode -ge 300) { throw "The API read returned HTTP $($response.StatusCode); access, absence and acceptance are not assumed." }
    try { return $response.Content | ConvertFrom-Json -AsHashtable -Depth 80 -DateKind String -ErrorAction Stop } catch { throw 'The reviewed API read did not return valid JSON; no raw body was displayed.' }
}

function Assert-LeafNmePortalJobReadback {
    param($Observation, $Receipt, $Journal, [int]$JobId, [DateTimeOffset]$Now = [DateTimeOffset]::UtcNow)
    if (-not $Observation -or -not $Receipt -or -not $Journal -or $Observation.provenance -cne 'NerdioMcpAuthorizedJobMetadata' -or $Observation.bindingSha256 -cne $Journal.bindingSha256 -or $Receipt.bindingSha256 -cne $Journal.bindingSha256 -or $Receipt.phase -cne 'NativeRunningAfterSupportedResume' -or $Receipt.complete -cne $true -or $Receipt.expected.jobId -ne $JobId -or $Receipt.expected.preparationVerified -cne $true -or $Receipt.expected.originalCreateRetained -cne $true -or $Receipt.supportedPortalRequest.acceptedMutatingRequests -ne 1) { throw 'An API-invisible resumed job requires its exact approved portal receipt and independently authorized native metadata.' }
    $entries = @($Journal.images.PSBase.Values | Where-Object { $_.captureJobId -eq $JobId })
    if ($entries.Count -ne 1 -or $Observation.job.id -ne $JobId -or $Observation.job.targetVmId -ine $entries[0].vmId -or $Observation.job.jobCategory -cne 'DesktopImage' -or $Observation.job.jobRunMode -cne 'Restart' -or $Observation.job.jobStatus -cnotin @('Pending','Running','Completed','Failed','Cancelled')) { throw 'The independently read native job does not match the exact owned resumed capture.' }
    $observed = [DateTimeOffset]::Parse($Observation.observedUtc,[Globalization.CultureInfo]::InvariantCulture)
    $created = [DateTimeOffset]::Parse($Observation.job.creationDateUtc,[Globalization.CultureInfo]::InvariantCulture)
    if ($observed.Offset -ne [TimeSpan]::Zero -or $observed -lt $Now.AddMinutes(-5) -or $observed -gt $Now.AddMinutes(1) -or [Math]::Abs(($created - [DateTimeOffset]::Parse($entries[0].captureIntendedUtc)).TotalMinutes) -gt 10) { throw 'The authorized native job readback is stale, future-dated or not bound to the original capture interval.' }
}

function Get-LeafNmeImageJob {
    param([string]$RepositoryRoot, $Connection, [int]$JobId)
    if ($JobId -lt 1 -or $Connection.TenantClientAudienceAndRoleVerified -ne $true -or $Connection.AccessToken -isnot [securestring]) { throw 'An exact positive job id and verified certificate API connection are required.' }
    try { $response = Invoke-WebRequest -Method GET -Uri ([uri]::new($Connection.BaseUri,('/api/v1/job/' + $JobId))) -Authentication Bearer -Token $Connection.AccessToken -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop }
    catch { throw 'The exact image-job metadata read stopped; no raw response was displayed.' }
    if ($response.StatusCode -eq 200) {
        $job = $response.Content | ConvertFrom-Json -AsHashtable -Depth 15 -DateKind String
        if ($job.id -ne $JobId) { throw 'The native job response does not match the selected id.' }
        return $job
    }
    if ($response.StatusCode -ne 404) { throw ('The exact image-job metadata read returned HTTP ' + [int]$response.StatusCode + '; no alternate authorization or absence was assumed.') }
    $root = Join-Path $RepositoryRoot 'private/avd'
    $paths = @('desktop-image-portal-job-readback.json','desktop-image-portal-resume.json','desktop-images-state.json')
    if (@($paths | Where-Object { -not (Test-Path -LiteralPath (Join-Path $root $_)) }).Count) { throw 'The certificate API cannot see this job; obtain fresh authorized Nerdio MCP job metadata rather than guessing absence or changing permissions.' }
    $observation = Get-Content -LiteralPath (Join-Path $root $paths[0]) -Raw | ConvertFrom-Json -AsHashtable -Depth 20 -DateKind String
    $receipt = Get-Content -LiteralPath (Join-Path $root $paths[1]) -Raw | ConvertFrom-Json -AsHashtable -Depth 25 -DateKind String
    $journal = Get-Content -LiteralPath (Join-Path $root $paths[2]) -Raw | ConvertFrom-Json -AsHashtable -Depth 50 -DateKind String
    Assert-LeafNmePortalJobReadback $observation $receipt $journal $JobId
    return $observation.job
}

if ($RunAuthenticationChecks) {
    & {
        param([string]$Library)
        $CheckOnly = $true
        $Verify = $true
        . $Library
        if ($CheckOnly -ne $true -or $Verify -ne $true) { throw 'The imported authentication library changed caller mode switches.' }
    } $PSCommandPath
    $tenant = [guid]::NewGuid().ToString()
    $clientId = [guid]::NewGuid().ToString()
    $resourceId = [guid]::NewGuid().ToString()
    $claims = @{ tid = $tenant; azp = $clientId; aud = $resourceId; ver = '2.0'; roles = @('RestClient'); exp = [DateTimeOffset]::UtcNow.AddHours(1).ToUnixTimeSeconds() }
    Assert-LeafNmeRestTokenClaims $claims $tenant $clientId $resourceId
    foreach ($kind in @('WrongTenant', 'WrongClient', 'WrongAudience', 'WrongVersion', 'ExtraRole', 'Expired', 'BooleanExpiry', 'BooleanTenant', 'BooleanClient', 'BooleanAudience', 'BooleanRole')) {
        $invalid = $claims.Clone()
        switch ($kind) {
            'WrongTenant' { $invalid.tid = [guid]::NewGuid().ToString() }
            'WrongClient' { $invalid.azp = [guid]::NewGuid().ToString() }
            'WrongAudience' { $invalid.aud = [guid]::NewGuid().ToString() }
            'WrongVersion' { $invalid.ver = '1.0' }
            'ExtraRole' { $invalid.roles = @('RestClient', 'SyntheticUnapprovedRole') }
            'Expired' { $invalid.exp = [DateTimeOffset]::UtcNow.AddMinutes(-5).ToUnixTimeSeconds() }
            'BooleanExpiry' { $invalid.exp = $true }
            'BooleanTenant' { $invalid.tid = $true }
            'BooleanClient' { $invalid.azp = $true }
            'BooleanAudience' { $invalid.aud = $true }
            'BooleanRole' { $invalid.roles = @($true) }
        }
        $rejected = $false
        try { Assert-LeafNmeRestTokenClaims $invalid $tenant $clientId $resourceId } catch { $rejected = $true }
        if (-not $rejected) { throw 'An invalid API token-claim fixture was accepted.' }
    }
    $now = [DateTimeOffset]::UtcNow
    $vm = '/subscriptions/fixture/resourceGroups/fixture/providers/Microsoft.Compute/virtualMachines/fixture-image'
    $observation = @{ provenance = 'NerdioMcpAuthorizedJobMetadata'; bindingSha256 = 'SyntheticBinding'; observedUtc = $now.ToString('o'); job = @{ id = 1; targetVmId = $vm; jobCategory = 'DesktopImage'; jobRunMode = 'Restart'; jobStatus = 'Running'; creationDateUtc = $now.AddHours(-1).ToString('o') } }
    $receipt = @{ bindingSha256 = 'SyntheticBinding'; phase = 'NativeRunningAfterSupportedResume'; complete = $true; expected = @{ jobId = 1; preparationVerified = $true; originalCreateRetained = $true }; supportedPortalRequest = @{ acceptedMutatingRequests = 1 } }
    $journal = @{ bindingSha256 = 'SyntheticBinding'; images = @{ base = @{ captureJobId = 1; vmId = $vm; captureIntendedUtc = $now.AddHours(-1).ToString('o') } } }
    Assert-LeafNmePortalJobReadback $observation $receipt $journal 1 $now
    foreach ($kind in @('WrongJob','WrongBinding','Stale','Future','WrongVm','WrongRunMode','UnknownStatus','UnapprovedResume')) {
        $invalid = $observation | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable
        $invalidReceipt = $receipt | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable
        switch ($kind) {
            WrongJob { $invalid.job.id = 2 }
            WrongBinding { $invalid.bindingSha256 = 'AnotherSyntheticBinding' }
            Stale { $invalid.observedUtc = $now.AddMinutes(-6).ToString('o') }
            Future { $invalid.observedUtc = $now.AddMinutes(2).ToString('o') }
            WrongVm { $invalid.job.targetVmId += '-other' }
            WrongRunMode { $invalid.job.jobRunMode = 'Default' }
            UnknownStatus { $invalid.job.jobStatus = 'Unknown' }
            UnapprovedResume { $invalidReceipt.complete = $false }
        }
        $rejected = $false
        try { Assert-LeafNmePortalJobReadback $invalid $invalidReceipt $journal 1 $now } catch { $rejected = $true }
        if (-not $rejected) { throw 'Unowned, stale or unauthorized resumed-job metadata was accepted.' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; WrongTenantClientAudienceAndRoleRejected = $true; ExpiredAndMalformedClaimsRejected = $true; IndependentlyAuthorizedFreshPortalJobReadbackRequired = $true; StaleWrongJobAndUnapprovedResumeRejected = $true; NoCredentialsOrTenantAccess = $true }
    return
}

if ($VerifyAuthentication) {
    $ErrorActionPreference = 'Stop'
    $repo = Split-Path $PSScriptRoot -Parent
    $connection = $null
    try {
        $connection = Get-LeafNmeRestConnection -RepositoryRoot $repo
        $schema = Invoke-LeafNmeRestRead -Connection $connection -Path '/swagger/v1/swagger.json'
        if (-not $schema.paths['/api/v1/workspace'].get -or -not $schema.openapi) { throw 'The installed schema does not declare the reviewed workspace GET operation.' }
        $null = Invoke-LeafNmeRestRead -Connection $connection -Path '/api/v1/workspace'
        $result = [ordered]@{ checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); verificationType = 'CertificateAuthenticatedNativeApiRead'; targetClientBindingSha256 = $connection.TargetClientBindingSha256; authenticationSourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; bootstrapSourceSha256 = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'Initialize-RestApi.ps1') -Algorithm SHA256).Hash; targetClientAudienceAndRoleVerified = $true; installedOpenApiVersion = [string]$schema.openapi; workspaceGetAcceptedByInstalledService = $true; passwordCredentialsUsed = $false; applicationOrResourceMutationRequests = 0; workloadOrCleanTenantAcceptanceClaimed = $false }
        $evidencePath = Join-Path $repo 'private/nme/rest-api-verification.json'
        $temporary = Join-Path (Split-Path $evidencePath -Parent) ('rest-api-verification.' + [guid]::NewGuid().ToString('N') + '.tmp')
        try { [IO.File]::WriteAllText($temporary, ($result | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false)); [IO.File]::Move($temporary, $evidencePath, $true) }
        finally { if (Test-Path -LiteralPath $temporary) { [IO.File]::Delete($temporary) } }
        [pscustomobject]@{ CertificateApiAuthenticationVerified = $true; InstalledSchemaAndWorkspaceGetVerified = $true; SourceBoundPrivateEvidenceWritten = $true; MutationRequests = 0; WorkloadAcceptanceClaimed = $false }
    } finally { if ($connection -and $connection.AccessToken -is [securestring]) { $connection.AccessToken.Dispose() } }
}