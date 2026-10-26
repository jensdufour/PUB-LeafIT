#requires -Version 7.6
<#
.SYNOPSIS
Inspects the installed join contract without changing directory, storage or NMe configuration.
.DESCRIPTION
Default reuses the approved certificate client for two fixed GETs and saves one new private
schema projection. CheckOnly uses public sources and synthetic metadata without authentication.
#>
[CmdletBinding(PositionalBinding = $false)]
param([switch]$CheckOnly)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$output = 'private/avd/profile-join-contract.json'
$runtime = @{ Gate = 'PublicSources'; PrivateInputsRead = $false; NativeCommandsInvoked = 0; ApiReads = 0 }
$frozen = [ordered]@{}; $handles = [Collections.Generic.List[IO.FileStream]]::new()
$certificate = $result = $client = $builder = $protectedToken = $connection = $null
$sourcePaths = @('nme/Test-ProfileJoinContract.ps1', 'nme/RestApi.ps1', 'avd/Preview-ProfileAuthentication.ps1', 'avd/Test-ProfileNetwork.ps1', 'avd/Deploy-ProfileStorage.ps1', 'identity/Target.ps1', 'identity/Deploy-PilotCounterpart.ps1', 'branding/brand.json')

function Get-LeafJoinPath {
    param([string]$Relative)
    if ($Relative -cnotmatch '^(?:\.env|(?:avd|identity|nme|branding|private/(?:avd|nme))/(?:[A-Za-z0-9_.-]+/)*[A-Za-z0-9_.-]+)$' -or @($Relative.Split('/') | Where-Object { $_ -cin @('.', '..') }).Count) { throw 'PathRejected' }
    $path = Join-Path $root $Relative
    for ($ancestor = $path; $ancestor; $ancestor = Split-Path $ancestor -Parent) {
        $item = Get-Item -LiteralPath $ancestor -Force -ErrorAction Ignore
        if ($item -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'PathRejected' }
    }
    return $path
}
function Assert-LeafJoinPrivate {
    param([string[]]$Paths = @())
    foreach ($relative in @('.env', 'private/', 'private/avd/', 'private/nme/', $output, ($output + '.placeholder.tmp')) + $Paths) {
        $runtime.NativeCommandsInvoked++; $reply = Invoke-LeafProfileProcess 'git' @('-C', $root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'PrivatePathsRejected' }
    }
    $runtime.NativeCommandsInvoked++; $reply = Invoke-LeafProfileProcess 'git' @('-C', $root, 'ls-files', '--', '.env', 'private')
    if ($reply.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($reply.stdout)) { throw 'PrivatePathsRejected' }
    if (Get-Item -LiteralPath (Get-LeafJoinPath $output) -Force -ErrorAction Ignore) { throw 'ExistingContractMustNotBeOverwritten' }
}
function Add-LeafJoinFrozenFile {
    param([string]$Relative, [string]$Expected)
    if ($Expected -and $Expected -cnotmatch '^[A-F0-9]{64}$') { throw 'FrozenInputChanged' }
    if ($frozen.Contains($Relative)) { if ($Expected -and $frozen[$Relative] -cne $Expected) { throw 'FrozenInputChanged' }; return }
    $path = Get-LeafJoinPath $Relative
    if ($Relative -ceq '.env' -or $Relative.StartsWith('private/')) { Assert-LeafJoinPrivate @($Relative); $runtime.PrivateInputsRead = $true }
    $item = Get-Item -LiteralPath $path -Force
    if ($item.PSIsContainer -or $item.Length -le 0 -or $item.Length -gt 8MB) { throw 'FrozenInputRejected' }
    $handles.Add([IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read))
    $frozen[$Relative] = Get-LeafProfileFileHash $path
    if ($Expected -and $frozen[$Relative] -cne $Expected) { throw 'FrozenInputChanged' }
}
function Assert-LeafJoinFrozenFile {
    foreach ($relative in $frozen.Keys) { if ((Get-LeafProfileFileHash (Get-LeafJoinPath $relative)) -cne $frozen[$relative]) { throw 'FrozenInputChanged' } }
}
function Get-LeafJoinBinding {
    param($Settings, $Native, $Journal, [string]$Text, [string]$Brand)
    $inputs = @{}
    foreach ($line in $Text -split '\r?\n') {
        $entry = [regex]::Match($line, '^\s*(?<key>TARGET_NME_API_(?:CLIENT_ID|CERTIFICATE_THUMBPRINT))\s*=\s*(?<value>.*)$')
        if ($entry.Success) { $key = $entry.Groups['key'].Value; if ($inputs.ContainsKey($key)) { throw 'NativeApiBindingRejected' }; $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34, [char]39) }
    }
    $roles = @($Native.AppRole | Where-Object { $_.Value -ceq 'RestClient' -and $_.IsEnabled -is [bool] -and $_.IsEnabled -and 'Application' -cin @($_.AllowedMemberType) })
    if ($roles.Count -ne 1 -or $Native.Api.RequestedAccessTokenVersion -isnot [int] -or $Native.Api.RequestedAccessTokenVersion -ne 2 -or ('api://' + $Native.AppId) -cnotin @($Native.IdentifierUri) -or [string]::IsNullOrWhiteSpace($Brand) -or $Brand -match '[\x00-\x1f]' -or $Journal.phase -cne 'Ready' -or $Journal.applicationRoleVerified -isnot [bool] -or -not $Journal.applicationRoleVerified -or $inputs.TARGET_NME_API_CLIENT_ID -ine $Journal.clientId -or $inputs.TARGET_NME_API_CERTIFICATE_THUMBPRINT -ine $Journal.certificateThumbprint -or [string]$Journal.certificateThumbprint -cnotmatch '^[A-Fa-f0-9]{40}$') { throw 'NativeApiBindingRejected' }
    foreach ($value in @($Settings.TARGET_TENANT_ID, $Settings.TARGET_SUBSCRIPTION_ID, $Native.AppId, $roles[0].Id, $Journal.clientId, $Journal.applicationObjectId)) { $parsed = [guid]::Empty; if (-not [guid]::TryParseExact([string]$value, 'D', [ref]$parsed) -or $parsed -eq [guid]::Empty) { throw 'NativeApiBindingRejected' } }
    if ($Journal.roleAssignmentId -isnot [string] -or $Journal.roleAssignmentId -cnotmatch '^[A-Za-z0-9_-]{16,128}$') { throw 'NativeApiBindingRejected' }
    $binding = @($Settings.TARGET_TENANT_ID, $Settings.TARGET_SUBSCRIPTION_ID, $Native.AppId, $roles[0].Id, ($Brand + ' NMe REST client')) -join "`n"
    if ((Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($binding))) -cne $Journal.bindingSha256) { throw 'NativeApiBindingRejected' }
    return 'api://' + $Native.AppId + '/.default'
}
function Assert-LeafJoinAuthentication {
    param($Result, [string]$Tenant, [string]$Scope)
    $scopes = @($Result.Scopes)
    if ($Result.AccessToken -isnot [string] -or [string]::IsNullOrWhiteSpace($Result.AccessToken) -or $scopes.Count -ne 1 -or $scopes[0] -isnot [string] -or $scopes[0] -cne $Scope -or $Result.ExpiresOn -isnot [DateTimeOffset] -or $Result.ExpiresOn -le [DateTimeOffset]::UtcNow.AddMinutes(2) -or (-not [string]::IsNullOrEmpty($Result.TenantId) -and $Result.TenantId -ine $Tenant)) { throw 'AuthenticationMetadataRejected' }
}
function Get-LeafJoinReadUri {
    param([uri]$BaseUri, [string]$Path)
    if (-not $BaseUri.IsAbsoluteUri -or $BaseUri.Scheme -cne 'https' -or $BaseUri.Port -ne 443 -or $BaseUri.Host -notlike '*.azurewebsites.net' -or $BaseUri.UserInfo -or $BaseUri.Query -or $BaseUri.Fragment -or $BaseUri.AbsolutePath -cne '/' -or $BaseUri.OriginalString -cnotin @($BaseUri.GetLeftPart([UriPartial]::Authority), ($BaseUri.GetLeftPart([UriPartial]::Authority) + '/')) -or $Path -cnotin @('/swagger/v1/swagger.json', '/api/v1/workspace')) { throw 'ReadRouteRejected' }
    $uri = [uri]::new($BaseUri, $Path)
    if ($uri.Host -cne $BaseUri.Host -or $uri.Scheme -cne 'https' -or $uri.Port -ne 443) { throw 'ReadRouteRejected' }
    return $uri
}
function Invoke-LeafJoinRead {
    param($Connection, [string]$Path)
    $uri = Get-LeafJoinReadUri $Connection.BaseUri $Path
    if ($Connection.NativeTargetAndClientBindingVerified -cne $true -or $Connection.AccessToken -isnot [securestring] -or $Connection.ExpiresUtc -le [DateTimeOffset]::UtcNow.AddMinutes(2) -or $runtime.ApiReads -ge 2) { throw 'AuthenticationMetadataRejected' }
    $runtime.ApiReads++
    try { $response = Invoke-WebRequest -Method GET -Uri $uri -Authentication Bearer -Token $Connection.AccessToken -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop } catch { throw 'ApiReadRejected' }
    if ($response.StatusCode -ne 200 -or $response.RawContentStream -isnot [IO.MemoryStream] -or $response.RawContentStream.Length -le 0 -or $response.RawContentStream.Length -gt 32MB) { throw 'ApiReadRejected' }
    try { return @{ sha256 = Get-LeafProfileHash ($response.RawContentStream.ToArray()); document = ConvertFrom-Json -InputObject $response.Content -AsHashtable -NoEnumerate -Depth 80 -DateKind String -ErrorAction Stop } } catch { throw 'ApiReadRejected' }
}
function Get-LeafJoinSchemaProjection {
    param($Schema)
    if ($Schema -isnot [Collections.IDictionary] -or [string]$Schema.openapi -cnotmatch '^3\.[0-9]+\.[0-9]+$' -or $Schema.paths -isnot [Collections.IDictionary] -or $Schema.paths.PSBase.Count -gt 4096 -or $Schema.paths['/api/v1/workspace'].get -isnot [Collections.IDictionary]) { throw 'OpenApiSchemaRejected' }
    $catalog = $Schema.components.schemas; if ($null -eq $catalog) { $catalog = @{} }; if ($catalog -isnot [Collections.IDictionary]) { throw 'OpenApiSchemaRejected' }
    $queue = [Collections.Generic.Queue[string]]::new(); $seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $components = [ordered]@{}; $operations = [Collections.Generic.List[object]]::new(); $budget = @{ nodes = 0 }
    function Read-LeafJoinShape {
        param($Node, [string]$Trail, [int]$Depth, [bool]$Request)
        $budget.nodes++; if ($Node -isnot [Collections.IDictionary] -or $Depth -gt 12 -or $budget.nodes -gt 8192) { throw 'OpenApiSchemaRejected' }
        $reference = $null
        if ($Node.Contains('$ref')) {
            $reference = $Node['$ref']; if ($reference -isnot [string] -or $reference -cnotmatch '^#/components/schemas/[A-Za-z0-9_.-]{1,160}$' -or -not $catalog.Contains($reference.Split('/')[-1]) -or $catalog[$reference.Split('/')[-1]] -isnot [Collections.IDictionary]) { throw 'OpenApiSchemaRejected' }
            if ($Request -and $seen.Add($reference)) { if ($seen.Count -gt 64) { throw 'OpenApiSchemaRejected' }; $queue.Enqueue($reference) }
        }
        $required = @(); $enums = @()
        if ($Request -and $Node.Contains('required')) { if ($Node.required -isnot [array] -or $Node.required.Count -gt 128) { throw 'OpenApiSchemaRejected' }; $required = @($Node.required); foreach ($name in $required) { if ($name -isnot [string] -or $name -cnotmatch '^[A-Za-z_][A-Za-z0-9_.-]{0,127}$') { throw 'OpenApiSchemaRejected' } } }
        if ($Request -and $Node.Contains('enum')) {
            if ($Node.enum -isnot [array] -or $Node.enum.Count -gt 64) { throw 'OpenApiSchemaRejected' }
            foreach ($value in $Node.enum) { if (($value -is [string] -and $value -cmatch '^[A-Za-z][A-Za-z0-9_ -]{0,79}$') -or $value -is [bool] -or $value -is [int] -or $value -is [long] -or $value -is [double] -or $null -eq $value) { $enums += ,$value } else { throw 'OpenApiSchemaRejected' } }
        }
        [ordered]@{ propertyPath = $Trail; schemaRef = $reference; required = $required; enum = $enums }
        if ($Node.Contains('properties')) {
            if ($Node.properties -isnot [Collections.IDictionary] -or $Node.properties.PSBase.Count -gt 128) { throw 'OpenApiSchemaRejected' }
            foreach ($name in $Node.properties.PSBase.Keys | Sort-Object -CaseSensitive) { if ($name -cnotmatch '^[A-Za-z_][A-Za-z0-9_.-]{0,127}$') { throw 'OpenApiSchemaRejected' }; Read-LeafJoinShape $Node.properties[$name] ($Trail + '/properties/' + $name) ($Depth + 1) $Request }
        }
        foreach ($kind in @('items', 'additionalProperties')) { if ($Node[$kind] -is [Collections.IDictionary]) { Read-LeafJoinShape $Node[$kind] ($Trail + '/' + $kind) ($Depth + 1) $Request } }
        foreach ($kind in @('allOf', 'oneOf', 'anyOf')) { if ($Node.Contains($kind)) { if ($Node[$kind] -isnot [array] -or $Node[$kind].Count -gt 16) { throw 'OpenApiSchemaRejected' }; foreach ($child in $Node[$kind]) { Read-LeafJoinShape $child ($Trail + '/' + $kind) ($Depth + 1) $Request } } }
    }
    foreach ($path in $Schema.paths.PSBase.Keys | Sort-Object -CaseSensitive) {
        if ($path -cnotmatch '^/[A-Za-z0-9_./{}-]*$' -or $path.Contains('..') -or $path.Contains('//')) { throw 'OpenApiSchemaRejected' }
        if ($path -inotmatch 'azure.?file|storage.?account|join|directory|ad.?profile') { continue }
        $item = $Schema.paths[$path]; if ($item -isnot [Collections.IDictionary] -or $item.Contains('$ref')) { throw 'OpenApiSchemaRejected' }
        foreach ($method in @('get', 'post', 'put', 'patch', 'delete', 'head', 'options', 'trace')) {
            if (-not $item.Contains($method)) { continue }; $operation = $item[$method]; $request = @(); $parameters = @(); $responses = @()
            if ($operations.Count -ge 128 -or $operation -isnot [Collections.IDictionary] -or $operation.responses -isnot [Collections.IDictionary] -or $operation.responses.PSBase.Count -lt 1 -or $operation.responses.PSBase.Count -gt 32) { throw 'OpenApiSchemaRejected' }
            foreach ($container in @($item, $operation)) { if ($container.Contains('parameters')) { if ($container.parameters -isnot [array] -or $container.parameters.Count -gt 128) { throw 'OpenApiSchemaRejected' }; foreach ($parameter in $container.parameters) { if ($parameter -isnot [Collections.IDictionary]) { throw 'OpenApiSchemaRejected' }; if ($parameter.Contains('$ref')) { if ([string]$parameter['$ref'] -cnotmatch '^#/components/parameters/[A-Za-z0-9_.-]{1,160}$') { throw 'OpenApiSchemaRejected' }; $parameter = $Schema.components.parameters[([string]$parameter['$ref']).Split('/')[-1]] }; if ($parameter.name -isnot [string] -or $parameter.name -cnotmatch '^[A-Za-z_][A-Za-z0-9_.-]{0,127}$') { throw 'OpenApiSchemaRejected' }; $parameters += $parameter.name } } }
            if ($operation.Contains('requestBody')) { if ($operation.requestBody.content -isnot [Collections.IDictionary] -or $operation.requestBody.content.PSBase.Count -lt 1 -or $operation.requestBody.content.PSBase.Count -gt 16) { throw 'OpenApiSchemaRejected' }; foreach ($media in $operation.requestBody.content.GetEnumerator()) { $request += @(Read-LeafJoinShape $media.Value.schema '$' 0 $true) } }
            foreach ($status in $operation.responses.PSBase.Keys | Sort-Object -CaseSensitive) {
                if ($status -cnotmatch '^(?:[1-5](?:[0-9]{2}|XX)|default)$') { throw 'OpenApiSchemaRejected' }; $response = $operation.responses[$status]; $references = @()
                if ($response -isnot [Collections.IDictionary] -or $response.Contains('$ref')) { throw 'OpenApiSchemaRejected' }
                if ($response.Contains('content')) { if ($response.content -isnot [Collections.IDictionary] -or $response.content.PSBase.Count -gt 16) { throw 'OpenApiSchemaRejected' }; foreach ($media in $response.content.GetEnumerator()) { $references += @(Read-LeafJoinShape $media.Value.schema '$' 0 $false | Where-Object { $_.schemaRef } | ForEach-Object { $_.schemaRef }) } }
                $responses += @{ statusCode = $status; schemaRefs = @($references | Sort-Object -Unique -CaseSensitive) }
            }
            $operations.Add(@{ path = $path; method = $method.ToUpperInvariant(); parameterNames = @($parameters | Sort-Object -Unique -CaseSensitive); requestBody = @{ schemaRefs = @($request | Where-Object { $_.schemaRef } | ForEach-Object { $_.schemaRef } | Sort-Object -Unique -CaseSensitive); properties = $request }; responses = $responses })
        }
    }
    while ($queue.Count) { $reference = $queue.Dequeue(); $components[$reference] = @(Read-LeafJoinShape $catalog[$reference.Split('/')[-1]] '$' 0 $true) }
    $joinCount = @($operations | Where-Object { $_.path -imatch 'join' } | ForEach-Object { $_.path } | Sort-Object -Unique).Count
    return @{ openApiVersion = $Schema.openapi; operations = $operations.ToArray(); requestComponents = $components; joinPathTemplateCount = $joinCount; joinOnlyOperationEstablished = $false; readyForApply = $false; status = $(if ($joinCount) { 'JoinPathsRequireContractReview' } else { 'NoJoinPathTemplateFoundNeedsReview' }) }
}
function Save-LeafJoinContract {
    param($State)
    $json = ConvertTo-Json -InputObject $State -Depth 12 -Compress -WarningAction Stop
    if (-not (Test-LeafProfileEqual $State (ConvertFrom-Json -InputObject $json -AsHashtable -NoEnumerate -DateKind String))) { throw 'ProjectionSerializationRejected' }
    $relative = $output + '.' + [guid]::NewGuid().ToString('N') + '.tmp'; $temporary = Get-LeafJoinPath $relative
    Assert-LeafJoinPrivate @($relative, ($relative + '.placeholder.tmp')); Assert-LeafJoinFrozenFile
    if (Get-Item -LiteralPath $temporary -Force -ErrorAction Ignore) { throw 'PrivatePathsRejected' }
    try {
        Save-LeafCanaryHostJournal $State $temporary
        if ((Get-LeafProfileFileHash $temporary) -cne (Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($json)))) { throw 'ProjectionSerializationRejected' }
        Assert-LeafJoinPrivate @($relative); Assert-LeafJoinFrozenFile
        [IO.File]::Move($temporary, (Get-LeafJoinPath $output), $false)
    } finally { if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) } }
}
function Test-LeafJoinOffline {
    $settings = Read-LeafTargetSettings "TARGET_TENANT_ID=00000000-0000-0000-0000-000000000001`nTARGET_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000002`nTARGET_DNS_ZONE_NAME=example.invalid"
    $native = [pscustomobject]@{ AppId = '00000000-0000-0000-0000-000000000003'; Api = [pscustomobject]@{ RequestedAccessTokenVersion = 2 }; IdentifierUri = @('api://00000000-0000-0000-0000-000000000003'); AppRole = @([pscustomobject]@{ Id = '00000000-0000-0000-0000-000000000004'; Value = 'RestClient'; IsEnabled = $true; AllowedMemberType = @('Application') }) }
    $journal = @{ phase = 'Ready'; applicationRoleVerified = $true; clientId = '00000000-0000-0000-0000-000000000005'; certificateThumbprint = 'A' * 40; applicationObjectId = '00000000-0000-0000-0000-000000000006'; roleAssignmentId = '00000000-0000-0000-0000-000000000007'; bindingSha256 = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes((@($settings.TARGET_TENANT_ID, $settings.TARGET_SUBSCRIPTION_ID, $native.AppId, $native.AppRole[0].Id, 'Fixture NMe REST client') -join "`n"))) }
    $text = 'TARGET_NME_API_CLIENT_ID=' + $journal.clientId + "`nTARGET_NME_API_CERTIFICATE_THUMBPRINT=" + $journal.certificateThumbprint
    $scope = 'api://' + $native.AppId + '/.default'; $auth = @{ AccessToken = 'NON_CREDENTIAL_PLACEHOLDER'; Scopes = @($scope); TenantId = $null; ExpiresOn = [DateTimeOffset]::UtcNow.AddHours(1) }
    $body = { param($Name) @{ content = @{ 'application/json' = @{ schema = @{ '$ref' = '#/components/schemas/' + $Name } } } } }
    $schema = @{ openapi = '3.0.1'; servers = @(@{ url = 'https://example.invalid' }); paths = @{ '/api/v1/workspace' = @{ get = @{ responses = @{ '200' = @{} } } }; '/api/v1/storage-account' = @{ post = @{ parameters = @(@{ name = 'workspaceId' }); requestBody = & $body 'CreateStorage'; responses = @{ '202' = & $body 'Job' } } }; '/api/v1/storage-account/{id}/join' = @{ post = @{ requestBody = & $body 'Join'; responses = @{ '204' = @{} } } } }; components = @{ schemas = @{ CreateStorage = @{ properties = @{ name = @{ type = 'string'; default = 'OMIT_DEFAULT' } } }; Join = @{ required = @('adProfile'); properties = @{ adProfile = @{ '$ref' = '#/components/schemas/AdProfile' } } }; AdProfile = @{ properties = @{ mode = @{ enum = @('Existing'); example = 'OMIT_EXAMPLE' } } }; Job = @{} } } }
    $checks = 0
    foreach ($case in @('NativeBinding', 'OpaqueGrantId', 'InvalidGrantId', 'WrongTenant', 'WrongClientHash', 'EmptyNativeTenant', 'ExpiredResult', 'ExtraScopes', 'ConflictingNativeTenant', 'SchemaProjection', 'NoJoinRoute', 'PathEscape', 'InvalidSchema', 'PublicAndAtomicContract')) {
        $runtime.Gate = $case; $rejected = $false; $invalidAuth = $auth.Clone()
        try {
            switch ($case) {
                NativeBinding { if ((Get-LeafJoinBinding $settings $native $journal $text 'Fixture') -cne $scope) { throw 'OfflineAssertionFailed' } }
                OpaqueGrantId { $invalid = $journal.Clone(); $invalid.roleAssignmentId = 'NON_CREDENTIAL_OPAQUE_ASSIGNMENT_REFERENCE'; if ((Get-LeafJoinBinding $settings $native $invalid $text 'Fixture') -cne $scope) { throw 'OfflineAssertionFailed' } }
                InvalidGrantId { $invalid = $journal.Clone(); $invalid.roleAssignmentId = '../INVALID_ASSIGNMENT_REFERENCE'; $null = Get-LeafJoinBinding $settings $native $invalid $text 'Fixture' }
                WrongTenant { $invalid = $settings.Clone(); $invalid.TARGET_TENANT_ID = $settings.TARGET_SUBSCRIPTION_ID; $null = Get-LeafJoinBinding $invalid $native $journal $text 'Fixture' }
                WrongClientHash { $invalid = $journal.Clone(); $invalid.bindingSha256 = 'B' * 64; $null = Get-LeafJoinBinding $settings $native $invalid $text 'Fixture' }
                EmptyNativeTenant { Assert-LeafJoinAuthentication $auth $settings.TARGET_TENANT_ID $scope }
                ExpiredResult { $invalidAuth.ExpiresOn = [DateTimeOffset]::UtcNow.AddMinutes(-1); Assert-LeafJoinAuthentication $invalidAuth $settings.TARGET_TENANT_ID $scope }
                ExtraScopes { $invalidAuth.Scopes = @($scope, 'UNAPPROVED_SCOPE_PLACEHOLDER'); Assert-LeafJoinAuthentication $invalidAuth $settings.TARGET_TENANT_ID $scope }
                ConflictingNativeTenant { $invalidAuth.TenantId = $settings.TARGET_SUBSCRIPTION_ID; Assert-LeafJoinAuthentication $invalidAuth $settings.TARGET_TENANT_ID $scope }
                SchemaProjection {
                    $projection = Get-LeafJoinSchemaProjection $schema; $serialized = ConvertTo-Json -InputObject $projection -Depth 12 -Compress -WarningAction Stop
                    $create = @($projection.operations | Where-Object { $_.path -ceq '/api/v1/storage-account' })[0]; $join = @($projection.operations | Where-Object { $_.path -clike '*/join' })[0]
                    $mode = @($projection.requestComponents['#/components/schemas/AdProfile'] | Where-Object { $_.propertyPath -ceq '$/properties/mode' })[0]
                    $required = @($projection.requestComponents['#/components/schemas/Join'] | Where-Object { $_.propertyPath -ceq '$' })[0].required
                    if ($projection.operations.Count -ne 2 -or $projection.requestComponents.Count -ne 3 -or $projection.requestComponents.Contains('#/components/schemas/Job') -or $serialized -match 'example.invalid|OMIT_DEFAULT|OMIT_EXAMPLE' -or -not (Test-LeafProfileEqual $mode.enum @('Existing')) -or -not (Test-LeafProfileEqual $required @('adProfile')) -or -not (Test-LeafProfileEqual $create.parameterNames @('workspaceId')) -or $create.responses[0].statusCode -cne '202' -or $create.responses[0].schemaRefs[0] -cne '#/components/schemas/Job' -or $join.requestBody.schemaRefs[0] -cne '#/components/schemas/Join' -or $projection.joinPathTemplateCount -ne 1 -or $projection.joinOnlyOperationEstablished -or $projection.readyForApply) { throw 'OfflineAssertionFailed' }
                }
                NoJoinRoute { $invalid = Copy-LeafProfileValue $schema; $null = $invalid.paths.Remove('/api/v1/storage-account/{id}/join'); $projection = Get-LeafJoinSchemaProjection $invalid; if ($projection.joinPathTemplateCount -ne 0 -or $projection.status -cne 'NoJoinPathTemplateFoundNeedsReview' -or $projection.readyForApply) { throw 'OfflineAssertionFailed' } }
                PathEscape { $null = Get-LeafJoinReadUri 'https://fixture.azurewebsites.net/' '/api/v1/workspace?unexpected=1' }
                InvalidSchema { $invalid = Copy-LeafProfileValue $schema; $invalid.paths = @(); $null = Get-LeafJoinSchemaProjection $invalid }
                PublicAndAtomicContract {
                    $tokens = $null; $errors = $null; $ast = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$errors)
                    $save = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Save-LeafJoinContract' }, $false))[0]
                    $moves = @($save.FindAll({ param($node) $node -is [Management.Automation.Language.InvokeMemberExpressionAst] -and $node.Member.Value -ceq 'Move' }, $true))
                    $writer = (Get-LeafProfileProbeFunctions (Join-Path $root 'identity/Deploy-PilotCounterpart.ps1') @('Save-LeafCanaryHostJournal')) -join "`n"
                    if ($errors.Count -or $ast.ParamBlock.Parameters.Count -ne 1 -or $ast.ParamBlock.Parameters[0].Name.VariablePath.UserPath -cne 'CheckOnly' -or $moves.Count -ne 1 -or $moves[0].Arguments.Count -ne 3 -or $moves[0].Arguments[2].VariablePath.UserPath -cne 'false' -or $writer -notmatch '\[IO.FileMode\]::CreateNew' -or $writer -notmatch '\.Flush\(\$true\)' -or $save.Extent.Text -notmatch 'Save-LeafCanaryHostJournal') { throw 'OfflineAssertionFailed' }
                    $route = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafJoinReadUri' }, $false))[0]
                    $allow = @($route.FindAll({ param($node) $node -is [Management.Automation.Language.BinaryExpressionAst] -and $node.Left.Extent.Text -ceq '$Path' -and $node.Operator -eq 'CnotIn' }, $true))
                    if ($allow.Count -ne 1 -or -not (Test-LeafProfileEqual @($allow[0].Right.FindAll({ param($node) $node -is [Management.Automation.Language.StringConstantExpressionAst] }, $true) | ForEach-Object { $_.Value }) @('/swagger/v1/swagger.json', '/api/v1/workspace'))) { throw 'OfflineAssertionFailed' }
                    foreach ($path in @('/swagger/v1/swagger.json', '/api/v1/workspace')) { if ((Get-LeafJoinReadUri 'https://fixture.azurewebsites.net/' $path).AbsolutePath -cne $path) { throw 'OfflineAssertionFailed' } }
                    $refused = 0; foreach ($path in @('/api/v1/storage-account', '//example.invalid/api/v1/workspace')) { try { $null = Get-LeafJoinReadUri 'https://fixture.azurewebsites.net/' $path } catch { $refused++ } }; try { $null = Get-LeafJoinPath 'nme/../outside.json' } catch { $refused++ }; if ($refused -ne 3) { throw 'OfflineAssertionFailed' }
                }
            }
        } catch { $rejected = $true; if ($_.Exception.Message -ceq 'OfflineAssertionFailed') { throw } }
        $expectedRejection = $case -cin @('InvalidGrantId', 'WrongTenant', 'WrongClientHash', 'ExpiredResult', 'ExtraScopes', 'ConflictingNativeTenant', 'PathEscape', 'InvalidSchema')
        if ($rejected -ne $expectedRejection) { throw 'OfflineAssertionFailed' }; $checks++
    }
    Assert-LeafJoinFrozenFile
    [pscustomobject]@{ OfflineChecksPassed = $true; Checks = $checks; PrivateInputsRead = $runtime.PrivateInputsRead; NativeCommandsInvoked = $runtime.NativeCommandsInvoked; ConfigurationMutationRequests = 0; CredentialsOrKeysRetrieved = $false; ReadyForApply = $false }
}

try {
    $loaded = [ordered]@{}; foreach ($path in $sourcePaths) { $loaded[$path] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([IO.File]::ReadAllBytes((Get-LeafJoinPath $path)))) }
    $tokens = $null; $errors = $null; $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'avd/Test-ProfileNetwork.ps1'), [ref]$tokens, [ref]$errors)
    $loader = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileProbeFunctions' }, $false)); if ($errors.Count -or $loader.Count -ne 1) { throw 'PublicSourceRejected' }; . ([scriptblock]::Create($loader[0].Extent.Text))
    foreach ($import in @(@{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Test-LeafProfileEqual', 'Copy-LeafProfileValue', 'Invoke-LeafProfileProcess', 'Read-LeafProfileTarget', 'Get-LeafProfileSources', 'Get-LeafProfileWriterSource') }, @{ path = 'identity/Target.ps1'; names = @('Read-LeafTargetSettings', 'Read-LeafPrivateTarget', 'Assert-LeafTargetContext') }, @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') }, @{ path = 'avd/Test-ProfileNetwork.ps1'; names = @('Read-LeafProfileProbeDocument') })) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $import.path) $import.names) -join "`n"))) }
    foreach ($path in $sourcePaths) { Add-LeafJoinFrozenFile $path $loaded[$path] }
    if ($CheckOnly) { Test-LeafJoinOffline; return }
    $runtime.Gate = 'FrozenPreview'; Assert-LeafJoinPrivate
    foreach ($path in @('.env', 'private/avd/profile-authentication-preview.json', 'private/nme/rest-api-client.json', 'private/nme/installation-plan.json')) { Add-LeafJoinFrozenFile $path }
    $preview = Read-LeafProfileProbeDocument (Get-LeafJoinPath 'private/avd/profile-authentication-preview.json')
    if ($preview.owner -cne 'avd.profile-authentication.preview' -or ($preview.schemaVersion -isnot [int] -and $preview.schemaVersion -isnot [long]) -or $preview.schemaVersion -ne 1 -or ($preview.configurationMutationRequests -isnot [long] -and $preview.configurationMutationRequests -isnot [int]) -or $preview.configurationMutationRequests -ne 0) { throw 'FrozenPreviewRejected' }
    foreach ($flag in @('readyForApply', 'currentADConfigured', 'keysOrCredentialsRetrieved')) { if ($preview[$flag] -isnot [bool] -or $preview[$flag]) { throw 'FrozenPreviewRejected' } }
    foreach ($map in @($preview.inputs, $preview.sources)) { if ($map -isnot [Collections.IDictionary] -or -not $map.PSBase.Count) { throw 'FrozenPreviewRejected' }; foreach ($path in $map.PSBase.Keys) { if ($map[$path] -isnot [string] -or $map[$path] -cnotmatch '^[A-F0-9]{64}$') { throw 'FrozenPreviewRejected' }; Add-LeafJoinFrozenFile $path $map[$path] } }
    if (-not $preview.inputs.Contains('.env') -or -not $preview.sources.Contains('avd/Preview-ProfileAuthentication.ps1') -or -not (Test-LeafProfileEqual $preview.creatorSources (Get-LeafProfileSources $root))) { throw 'FrozenPreviewRejected' }
    $settings = Read-LeafProfileTarget $root; $runtime.NativeCommandsInvoked++; $context = Get-AzContext; Assert-LeafTargetContext $settings $context
    if ($context.Environment.Name -cne 'AzureCloud' -or -not (Test-LeafProfileEqual $preview.target @{ tenantId = $settings.TARGET_TENANT_ID; subscriptionId = $settings.TARGET_SUBSCRIPTION_ID })) { throw 'NativeTargetRejected' }
    $journal = Read-LeafProfileProbeDocument (Get-LeafJoinPath 'private/nme/rest-api-client.json'); $installation = Read-LeafProfileProbeDocument (Get-LeafJoinPath 'private/nme/installation-plan.json'); $brand = Read-LeafProfileProbeDocument (Get-LeafJoinPath 'branding/brand.json')
    if ($installation.deploymentSucceeded -isnot [bool] -or -not $installation.deploymentSucceeded) { throw 'NativeApiBindingRejected' }; $baseUri = [uri]$installation.appUrl; $null = Get-LeafJoinReadUri $baseUri '/swagger/v1/swagger.json'
    $runtime.Gate = 'NativeBinding'; Assert-LeafJoinFrozenFile; $runtime.NativeCommandsInvoked++
    $applications = @(Get-AzADApplication -DisplayName ($brand.name + ' NMe') -Select @('appId', 'api', 'identifierUris', 'appRoles') -ErrorAction Stop)
    if ($applications.Count -ne 1) { throw 'NativeApiBindingRejected' }; $scope = Get-LeafJoinBinding $settings $applications[0] $journal ([IO.File]::ReadAllText((Get-LeafJoinPath '.env'))) $brand.name
    $runtime.Gate = 'NativeCertificateAuth'; $certificate = Get-Item -LiteralPath ('Cert:\CurrentUser\My\' + $journal.certificateThumbprint) -ErrorAction Stop
    if (-not $certificate.HasPrivateKey -or $certificate.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or $certificate.NotAfter.ToUniversalTime() -le [DateTime]::UtcNow.AddDays(7)) { throw 'NativeCertificateRejected' }
    $assemblies = @([AppDomain]::CurrentDomain.GetAssemblies() | Where-Object { $_.GetName().Name -ceq 'Microsoft.Identity.Client' -and $_.GetType('Microsoft.Identity.Client.ConfidentialClientApplicationBuilder', $false) }); if (-not $assemblies.Count) { throw 'NativeIdentityClientUnavailable' }
    $builder = $assemblies[0].GetType('Microsoft.Identity.Client.ConfidentialClientApplicationBuilder', $true).GetMethod('Create', [type[]]@([string])).Invoke($null, [object[]]@([string]$journal.clientId))
    $client = $builder.WithAuthority('https://login.microsoftonline.com/' + $settings.TARGET_TENANT_ID).WithCertificate($certificate).Build(); $result = $client.AcquireTokenForClient([string[]]@($scope)).ExecuteAsync().GetAwaiter().GetResult()
    Assert-LeafJoinAuthentication $result $settings.TARGET_TENANT_ID $scope; $protectedToken = [Net.NetworkCredential]::new('', $result.AccessToken).SecurePassword
    $connection = @{ BaseUri = $baseUri; AccessToken = $protectedToken; ExpiresUtc = $result.ExpiresOn; NativeTargetAndClientBindingVerified = $true }; $result = $null
    $runtime.Gate = 'SchemaRead'; $schemaRead = Invoke-LeafJoinRead $connection '/swagger/v1/swagger.json'; $projection = Get-LeafJoinSchemaProjection $schemaRead.document
    $runtime.Gate = 'WorkspaceRead'; $workspaceRead = Invoke-LeafJoinRead $connection '/api/v1/workspace'; if ($workspaceRead.document -isnot [Collections.IDictionary] -and $workspaceRead.document -isnot [array]) { throw 'ApiReadRejected' }
    $runtime.Gate = 'SaveNewContract'
    $state = @{ schemaVersion = 1; owner = 'nme.profile-join.contract'; scope = 'InstalledSchemaReadOnly'; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); inputsAndSources = $frozen; rawSchemaSha256 = $schemaRead.sha256; contract = $projection; nativeTargetAndClientBindingVerified = $true; workspaceGetAcceptedByInstalledService = $true; currentGrantSetIndependentlyUnknown = $true; grantExclusivityVerified = $false; currentADConfigured = $false; readyForApply = $false; configurationMutationRequests = 0; credentialsOrKeysRetrieved = $false; apiBearerAuthenticationUsed = $true; fullWorkloadAcceptance = $false }
    Save-LeafJoinContract $state
    [pscustomobject]@{ Status = 'ContractSavedNeedsReview'; ApiReadRequests = $runtime.ApiReads; ProjectedOperations = $projection.operations.Count; RequestComponents = $projection.requestComponents.Count; JoinPathTemplates = $projection.joinPathTemplateCount; CurrentGrantSetIndependentlyUnknown = $true; ReadyForApply = $false; ConfigurationMutationRequests = 0; CredentialsOrKeysRetrieved = $false }
} catch {
    if ($CheckOnly) { throw 'OfflineContractChecksFailed' }
    $reason = if ($_.Exception.Message -cin @('PathRejected', 'PrivatePathsRejected', 'ExistingContractMustNotBeOverwritten', 'FrozenInputChanged', 'FrozenPreviewRejected', 'NativeTargetRejected', 'NativeApiBindingRejected', 'NativeCertificateRejected', 'NativeIdentityClientUnavailable', 'AuthenticationMetadataRejected', 'ReadRouteRejected', 'ApiReadRejected', 'OpenApiSchemaRejected', 'ProjectionSerializationRejected')) { $_.Exception.Message } else { 'ContractInspectionStopped' }
    [pscustomobject]@{ Status = 'Blocked'; Gate = $runtime.Gate; Reason = $reason; ApiReadRequests = $runtime.ApiReads; ReadyForApply = $false; ConfigurationMutationRequests = 0; CredentialsOrKeysRetrieved = $false }
} finally {
    if ($protectedToken) { $protectedToken.Dispose() }; if ($certificate) { $certificate.Dispose() }; foreach ($handle in $handles) { $handle.Dispose() }
    $result = $client = $builder = $protectedToken = $connection = $certificate = $schemaRead = $workspaceRead = $null
}