#requires -Version 7.6
<#
.SYNOPSIS
Checks AVD readiness without changing the environment.
.DESCRIPTION
Defaults to GET metadata reads and one read-only Resource Graph POST query projecting
host-pool id and type only. Reuses existing target-verified Azure and native Graph
sessions; no interactive sign-in, deployment, registration-token retrieval, or apply approval is performed.
Denied, malformed, or incomplete reads remain unknown, never proof of absence.
.EXAMPLE
./nme/Test-AvdReadiness.ps1
.EXAMPLE
./nme/Test-AvdReadiness.ps1 -CheckOnly
Runs offline synthetic checks without private inputs, credentials, or cloud access.
#>
[CmdletBinding()]
param([switch]$CheckOnly)

$ErrorActionPreference = 'Stop'
$WarningPreference = $InformationPreference = $VerbosePreference = $DebugPreference = 'SilentlyContinue'
$repo = Split-Path $PSScriptRoot -Parent
try { . (Join-Path $repo 'identity/Target.ps1') } catch { throw 'BlockedSharedTargetHelperUnavailable' }

function Get-LeafAvdSourceStatus {
    param([bool]$Present, [AllowNull()][string]$Text, [switch]$Script)
    if (-not $Present) { return 'BlockedMissingSource' }
    if ([string]::IsNullOrWhiteSpace($Text)) { return 'BlockedEmptySource' }
    try {
        if ($Script) {
            $tokens = $null; $failures = $null
            $parsed = [Management.Automation.Language.Parser]::ParseInput($Text, [ref]$tokens, [ref]$failures)
            if ($failures.Count -or -not $parsed.EndBlock.Statements.Count) { return 'BlockedInvalidScriptShape' }
        } else {
            $parsed = ConvertFrom-Json -InputObject $Text -AsHashtable -DateKind String
            if ($parsed -isnot [Collections.IDictionary] -or -not $parsed.Count) { return 'BlockedInvalidJsonShape' }
        }
        return 'ReadySourceSyntaxOnly'
    } catch { return 'BlockedInvalidSourceSyntax' }
}

function Assert-LeafAvdGraphContext {
    param($Settings, $Context)
    if (-not $Context -or $Context.TenantId -ine $Settings.TARGET_TENANT_ID -or $Context.ClientId -ine '14d82eec-204b-4c2f-b7e8-296a70dab67e' -or [string]$Context.AuthType -cne 'Delegated' -or [string]$Context.TokenCredentialType -cnotin @('DeviceCode','InteractiveBrowser') -or [string]$Context.ContextScope -cnotin @('Process','CurrentUser')) { throw 'BlockedExistingNativeDelegatedGraphContextRequired' }
}

function Get-LeafAvdProfileRequestStatus {
    param([bool]$Present, [AllowNull()][string]$Text)
    if (-not $Present) { return 'UnknownProfileStorageIntentNotFound' }
    if ([string]::IsNullOrWhiteSpace($Text)) { return 'UnknownProfileStorageIntentUnreadable' }
    try {
        $document = ConvertFrom-Json -InputObject $Text -AsHashtable -DateKind String
        if ($document -isnot [Collections.IDictionary] -or $document['schemaVersion'] -ne 1 -or $document['phase'] -isnot [string]) { return 'UnknownProfileStorageIntentUnreadable' }
        if ($document['phase'] -ceq 'SubmissionPending' -or ($document['unknownOutcomeMustNotReplay'] -is [bool] -and $document['unknownOutcomeMustNotReplay'])) { return 'BlockedProfileStorageOutcomeUnknownDoNotReplay' }
        return 'UnknownProfileStorageOutcomeRequiresOwnerVerification'
    } catch { return 'UnknownProfileStorageIntentUnreadable' }
}

function Get-LeafAvdHash {
    param([string]$Text)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text)))
}

function Get-LeafAvdCurrentImageMetadata {
    param($Settings, [string]$DefinitionHash, $Document, $Verification)
    $foundation = Get-LeafAvdHash ($Settings.TARGET_TENANT_ID + "`n" + $Settings.TARGET_SUBSCRIPTION_ID + "`n" + $DefinitionHash)
    $binding = Get-LeafAvdHash ($foundation + "`nImageGeneration=2")
    $plan = $Document.plan
    if ($Document -isnot [Collections.IDictionary] -or $Document.bindingSha256 -cne $binding -or $Document.definitionSha256 -cne $DefinitionHash -or $plan -isnot [Collections.IDictionary] -or $plan.subscriptionId -ine $Settings.TARGET_SUBSCRIPTION_ID -or $plan.location -cne 'swedencentral' -or $plan.resourceGroupName -cnotmatch '^rg-avd-swc-[0-9]{1,3}$') { throw 'BlockedCurrentImageTargetBindingUnknown' }
    $groupId = '/subscriptions/' + $Settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $plan.resourceGroupName
    $states = [ordered]@{ base = 'UnknownCurrentImageEvidence'; m365 = 'UnknownCurrentImageEvidence' }
    if ($Verification -is [Collections.IDictionary] -and $Verification.bindingSha256 -ceq $binding -and $Verification.results -is [array]) {
        foreach ($key in @('base','m365')) {
            $entries = @($Verification.results | Where-Object { $_.logicalKey -ceq $key })
            if ($entries.Count -eq 1) { $states[$key] = if ($entries[0].status -ceq 'VerifiedDeallocatedImage') { 'RecordedCompleteDoNotRecreate' } else { 'BlockedCurrentImageNotRecordedComplete' } }
        }
    }
    $complete = $Verification.complete -is [bool] -and $Verification.complete -and $Verification.results.Count -eq 2 -and @($states.Values | Where-Object { $_ -ceq 'RecordedCompleteDoNotRecreate' }).Count -eq 2
    return [pscustomobject]@{ GroupId = $groupId; Images = $states; Completion = if ($complete) { 'RecordedCompleteNotLiveVerified' } else { 'UnknownFullCurrentImageCompletion' } }
}

function Read-LeafAvdArmMetadata {
    param($Settings, [string]$Path)
    Assert-LeafTargetContext $Settings (Get-AzContext)
    $response = Invoke-AzRestMethod -Method GET -Path $Path -ErrorAction Stop 2>$null
    if ($response.StatusCode -ne 200) { throw 'UnknownArmMetadataRead' }
    return ConvertFrom-Json -InputObject $response.Content -AsHashtable -DateKind String -Depth 30
}

function Get-LeafAvdGroupCollectionStatus {
    param($Settings, [string]$GroupId, [ValidateSet('workspaces','applicationGroups')][string]$Kind)
    $prefix = '/subscriptions/' + $Settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/'
    if (-not $GroupId.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or $GroupId.Substring($prefix.Length) -cnotmatch '^rg-avd-swc-[0-9]{1,3}$') { throw 'BlockedExactTargetGroupRequired' }
    $collection = $GroupId + '/providers/Microsoft.DesktopVirtualization/' + $Kind
    $path = $collection + '?api-version=2024-04-03'; $pages = 0; $total = 0
    do {
        if (++$pages -gt 32) { throw 'UnknownIncompleteGroupCollection' }
        $batch = Read-LeafAvdArmMetadata $Settings $path
        if ($batch -isnot [Collections.IDictionary] -or $batch.value -isnot [array]) { throw 'UnknownMalformedGroupCollection' }
        foreach ($entry in $batch.value) { if ($entry.id -isnot [string] -or -not $entry.id.StartsWith(($collection + '/'), [StringComparison]::OrdinalIgnoreCase) -or $entry.id.Substring($collection.Length + 1) -notmatch '^[a-zA-Z0-9_.-]+$' -or $entry.type -ine ('Microsoft.DesktopVirtualization/' + $Kind)) { throw 'BlockedUnexpectedResourceMetadata' } }
        $total += $batch.value.Count
        if ($batch.nextLink) {
            $next = [uri]$batch.nextLink; $query = [System.Web.HttpUtility]::ParseQueryString($next.Query)
            if ($next.Scheme -cne 'https' -or $next.Host -cne 'management.azure.com' -or $next.Port -ne 443 -or $next.UserInfo -or $next.Fragment -or $next.AbsolutePath -ine $collection -or $query.GetValues('api-version').Count -ne 1 -or $query['api-version'] -cne '2024-04-03' -or @($query.AllKeys | Where-Object { $_ -cnotin @('api-version','pageSize','isDescending','initialSkip') }).Count) { throw 'BlockedPaginationOutsideReviewedMetadataRoute' }
            $path = $next.PathAndQuery
        }
    } while ($batch.nextLink)
    return $(if ($total) { 'ReadyObservedExactGroupMetadataOnly' } else { 'ReadyEmptyExactGroupCollectionOnly' })
}

function Get-LeafAvdHostPoolStatus {
    param($Settings, [string]$GroupId)
    try {
        Assert-LeafTargetContext $Settings (Get-AzContext)
        $prefix = '/subscriptions/' + $Settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/'
        if (-not $GroupId.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) { throw 'UnknownExactTargetGroupRequired' }
        $groupName = $GroupId.Substring($prefix.Length)
        if ($groupName -cnotmatch '\Arg-avd-swc-[0-9]{1,3}\z') { throw 'UnknownExactTargetGroupRequired' }
        $payload = ConvertTo-Json -InputObject @{
            subscriptions = @($Settings.TARGET_SUBSCRIPTION_ID)
            query = "Resources | where resourceGroup =~ '$groupName' | where type =~ 'microsoft.desktopvirtualization/hostpools' | project id, type"
            options = @{ '$top' = 1000; resultFormat = 'objectArray'; allowPartialScopes = $false }
        } -Depth 4 -Compress -WarningAction Stop
        $response = Invoke-AzRestMethod -Method POST -Path '/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01' -Payload $payload -ErrorAction Stop 2>$null
        if ($response.StatusCode -ne 200 -or $response.Content -isnot [string] -or $response.Content.Length -gt 1048576) { throw 'UnknownHostPoolQueryResponse' }
        $batch = ConvertFrom-Json -InputObject $response.Content -AsHashtable -NoEnumerate -DateKind String -Depth 8
        if ($batch -isnot [Collections.IDictionary] -or @($batch.PSBase.Keys | Where-Object { $_ -cnotin @('count','totalRecords','resultTruncated','data','facets') }).Count -or $batch['data'] -isnot [array] -or $batch['resultTruncated'] -isnot [string] -or $batch['resultTruncated'] -cne 'false' -or ($batch.Contains('facets') -and ($batch['facets'] -isnot [array] -or $batch['facets'].Count))) { throw 'UnknownIncompleteHostPoolQuery' }
        foreach ($field in @('count','totalRecords')) {
            if (($batch[$field] -isnot [long] -and $batch[$field] -isnot [int]) -or $batch[$field] -lt 0 -or $batch[$field] -gt 1000) { throw 'UnknownIncompleteHostPoolQuery' }
        }
        if ($batch['count'] -ne $batch['totalRecords'] -or $batch['count'] -ne $batch['data'].Count) { throw 'UnknownIncompleteHostPoolQuery' }
        $collection = $GroupId + '/providers/Microsoft.DesktopVirtualization/hostPools/'
        $ids = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($entry in $batch['data']) {
            if ($entry -isnot [Collections.IDictionary] -or $entry.PSBase.Count -ne 2 -or $entry['id'] -isnot [string] -or $entry['type'] -isnot [string] -or $entry['type'] -ine 'microsoft.desktopvirtualization/hostpools' -or -not $entry['id'].StartsWith($collection, [StringComparison]::OrdinalIgnoreCase) -or $entry['id'].Substring($collection.Length) -cnotmatch '\A[a-zA-Z0-9_.-]+\z' -or -not $ids.Add($entry['id'])) { throw 'UnknownUnexpectedHostPoolMetadata' }
        }
        return $(if ($batch['count']) { 'ReadyObservedExactGroupResourceGraphMetadataOnly' } else { 'ReadyEmptyExactGroupResourceGraphQueryOnly' })
    } catch { return 'UnknownDeniedMalformedOrIncompleteMetadataRead' }
}

function Get-LeafAvdReadiness {
    $report = [ordered]@{ Status = 'BlockedWorkloadGatesUnverified'; Sources = [ordered]@{}; ProfileStorageRequest = 'UnknownNotRead'; Target = 'UnknownNotRead'; Graph = 'UnknownNotRead'; Subscription = 'UnknownNotRead'; Provider = 'UnknownNotRead'; ImageEvidence = 'UnknownNotRead'; Images = [ordered]@{ base = 'UnknownNotRead'; m365 = 'UnknownNotRead' }; ResourceGroup = 'UnknownTargetBoundGroup'; AvdResources = [ordered]@{ workspaces = 'UnknownTargetBoundGroup'; applicationGroups = 'UnknownTargetBoundGroup'; hostPools = 'UnknownTargetBoundGroup' }; Nerdio = 'UnknownNotRead'; FullWorkloadAcceptance = $false; MutationRequests = 0 }
    $report.UnverifiedGates = @('ExactPreviewOwnershipSpendingAndExecutionApproval','NativeNerdioEntitlementHardeningAndWriteInterface','HybridIdentityPilotRightsAndLicensing','NetworkProfileAuthenticationIsolationAndProtection','HostsApplicationsClientPowerRecoveryAndCleanTenantAcceptance')
    foreach ($file in @('avd-pilot.json','avd-hostpool.json','avd-profile-storage.json','permissions.json','Deploy-AvdWorkspace.ps1','Deploy-AvdHostPool.ps1','Initialize-RestApi.ps1')) {
        try {
            $path = Join-Path $PSScriptRoot $file
            $present = Test-Path -LiteralPath $path -PathType Leaf
            $text = if ($present) { [IO.File]::ReadAllText($path) } else { $null }
            $report.Sources[$file] = Get-LeafAvdSourceStatus $present $text -Script:($file.EndsWith('.ps1'))
        } catch { $report.Sources[$file] = 'UnknownSourceUnreadable' }
    }
    try {
        $profileIntentPath = Join-Path $repo 'private/avd/profile-storage-state.json'
        $profileIntentPresent = Test-Path -LiteralPath $profileIntentPath -PathType Leaf
        $profileIntentText = if ($profileIntentPresent) { [IO.File]::ReadAllText($profileIntentPath) } else { $null }
        $report.ProfileStorageRequest = Get-LeafAvdProfileRequestStatus $profileIntentPresent $profileIntentText
    } catch { $report.ProfileStorageRequest = 'UnknownProfileStorageIntentUnreadable' }
    try {
        $settings = Read-LeafPrivateTarget $repo 2>$null
        Assert-LeafTargetContext $settings (Get-AzContext)
        $report.Target = 'ReadyExistingTargetContext'
    } catch { $report.Target = 'BlockedPrivateTargetOrExistingAzureContext'; return [pscustomobject]$report }
    try {
        Assert-LeafAvdGraphContext $settings (Get-MgContext)
        $organization = Invoke-LeafTargetGraph -Settings $settings -Path '/v1.0/organization?$select=id' -Method GET 2>$null
        if (@($organization.value).Count -ne 1 -or $organization.value[0].id -ine $settings.TARGET_TENANT_ID -or $organization.'@odata.nextLink') { throw 'BlockedOrganizationMismatch' }
        $report.Graph = 'ReadyNativeContextAndAuthoritativeOrganizationGet'
    } catch { $report.Graph = 'BlockedGraphContextOrOrganizationRead'; return [pscustomobject]$report }
    $subscriptionPath = '/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID
    try {
        $subscription = Read-LeafAvdArmMetadata $settings ($subscriptionPath + '?api-version=2022-12-01')
        if ($subscription.subscriptionId -ine $settings.TARGET_SUBSCRIPTION_ID -or $subscription.tenantId -ine $settings.TARGET_TENANT_ID) { throw 'BlockedSubscriptionOwnership' }
        $report.Subscription = if ($subscription.state -ceq 'Enabled') { 'ReadyEnabledSubscriptionMetadata' } else { 'BlockedSubscriptionNotKnownEnabled' }
    } catch { $report.Subscription = 'UnknownSubscriptionOwnershipOrRead'; return [pscustomobject]$report }
    try {
        $provider = Read-LeafAvdArmMetadata $settings ($subscriptionPath + '/providers/Microsoft.DesktopVirtualization?api-version=2021-04-01')
        $report.Provider = if ($provider.namespace -cne 'Microsoft.DesktopVirtualization' -or -not $provider.registrationState) { 'UnknownProviderResponse' } elseif ($provider.registrationState -ceq 'Registered') { 'ReadyRegisteredMetadataOnly' } else { 'BlockedProviderNotRegistered' }
    } catch { $report.Provider = 'UnknownProviderRead' }
    try {
        $definitionHash = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'desktop-images.json') -Algorithm SHA256).Hash
        $document = [IO.File]::ReadAllText((Join-Path $repo 'private/avd/desktop-images-g2-plan.json')) | ConvertFrom-Json -AsHashtable -DateKind String
        $verification = $null
        try { $verification = [IO.File]::ReadAllText((Join-Path $repo 'private/avd/desktop-images-g2-verification.json')) | ConvertFrom-Json -AsHashtable -DateKind String } catch { }
        $current = Get-LeafAvdCurrentImageMetadata $settings $definitionHash $document $verification
        $report.Images = $current.Images; $report.ImageEvidence = $current.Completion
        $group = Read-LeafAvdArmMetadata $settings ($current.GroupId + '?api-version=2021-04-01')
        if ($group.id -ine $current.GroupId -or $group.tags.project -cne 'LeafIT' -or $group.tags.workload -cne 'avd' -or $group.tags.'managed-by' -cne 'bicep') { throw 'BlockedGroupOwnership' }
        $report.ResourceGroup = 'ReadyTargetBoundOwnedGroupMetadata'
        foreach ($kind in @('workspaces','applicationGroups')) {
            try { $report.AvdResources[$kind] = Get-LeafAvdGroupCollectionStatus $settings $current.GroupId $kind }
            catch { $report.AvdResources[$kind] = 'UnknownDeniedMalformedOrIncompleteMetadataRead' }
        }
        $report.AvdResources.hostPools = Get-LeafAvdHostPoolStatus $settings $current.GroupId
    } catch { $report.ResourceGroup = 'UnknownCurrentGroupBindingOwnershipOrRead' }
    $connection = $null
    try {
        Assert-LeafAvdGraphContext $settings (Get-MgContext)
        . (Join-Path $PSScriptRoot 'RestApi.ps1')
        $connection = Get-LeafNmeRestConnection -RepositoryRoot $repo 2>$null
        $schema = Invoke-LeafNmeRestRead -Connection $connection -Path '/swagger/v1/swagger.json'
        if (-not $schema.openapi -or -not $schema.paths['/api/v1/workspace'].get) { throw 'BlockedInstalledWorkspaceReadUndeclared' }
        $null = Invoke-LeafNmeRestRead -Connection $connection -Path '/api/v1/workspace'
        $report.Nerdio = 'ReadyDeclaredWorkspaceGetOnlyNotResourceAbsenceOrWriteApproval'
    } catch { $report.Nerdio = 'UnknownNativeSchemaOrWorkspaceRead' }
    finally { if ($connection -and $connection.AccessToken -is [securestring]) { $connection.AccessToken.Dispose() } }
    return [pscustomobject]$report
}

if ($CheckOnly) {
    $null = Test-LeafTargetGuards
    foreach ($fixture in @(
        @($false,$null,'UnknownProfileStorageIntentNotFound'),
        @($true,'','UnknownProfileStorageIntentUnreadable'),
        @($true,'{','UnknownProfileStorageIntentUnreadable'),
        @($true,'[]','UnknownProfileStorageIntentUnreadable'),
        @($true,'{}','UnknownProfileStorageIntentUnreadable'),
        @($true,'{"schemaVersion":1,"phase":"SubmissionPending","actualSubmitObserved":false}','BlockedProfileStorageOutcomeUnknownDoNotReplay'),
        @($true,'{"schemaVersion":1,"phase":"SubmissionPending","unknownOutcomeMustNotReplay":false}','BlockedProfileStorageOutcomeUnknownDoNotReplay'),
        @($true,'{"schemaVersion":1,"phase":"Prepared","unknownOutcomeMustNotReplay":true}','BlockedProfileStorageOutcomeUnknownDoNotReplay'),
        @($true,'{"schemaVersion":1,"phase":"Verified"}','UnknownProfileStorageOutcomeRequiresOwnerVerification')
    )) {
        if ((Get-LeafAvdProfileRequestStatus $fixture[0] $fixture[1]) -cne $fixture[2]) { throw 'OfflineProfileStorageUncertaintyFixtureFailed' }
    }
    foreach ($fixture in @(@($false,$null,'BlockedMissingSource'), @($true,'  ','BlockedEmptySource'), @($true,'{','BlockedInvalidSourceSyntax'), @($true,'{}','BlockedInvalidJsonShape'), @($true,'null','BlockedInvalidJsonShape'), @($true,'[]','BlockedInvalidJsonShape'), @($true,'{"schemaVersion":1}','ReadySourceSyntaxOnly'))) {
        if ((Get-LeafAvdSourceStatus $fixture[0] $fixture[1]) -cne $fixture[2]) { throw 'OfflineSourceFixtureFailed' }
    }
    if ((Get-LeafAvdSourceStatus $true 'function {' -Script) -cne 'BlockedInvalidScriptShape' -or (Get-LeafAvdSourceStatus $true 'param(); return' -Script) -cne 'ReadySourceSyntaxOnly') { throw 'OfflineScriptFixtureFailed' }
    $settings = Read-LeafTargetSettings "TARGET_TENANT_ID=00000000-0000-0000-0000-000000000001`nTARGET_SUBSCRIPTION_ID=00000000-0000-0000-0000-000000000002`nTARGET_DNS_ZONE_NAME=example.invalid"
    $context = @{ TenantId = $settings.TARGET_TENANT_ID; ClientId = '14d82eec-204b-4c2f-b7e8-296a70dab67e'; AuthType = 'Delegated'; TokenCredentialType = 'DeviceCode'; ContextScope = 'Process' }
    foreach ($scope in @('Process','CurrentUser')) { $context.ContextScope = $scope; Assert-LeafAvdGraphContext $settings $context }
    foreach ($field in @('TenantId','ClientId','AuthType','TokenCredentialType','ContextScope')) {
        $invalid = $context.Clone(); $invalid[$field] = 'NON_CREDENTIAL_FORBIDDEN_CONTEXT'
        $rejected = $false
        try { Assert-LeafAvdGraphContext $settings $invalid } catch { $rejected = $true }
        if (-not $rejected) { throw 'OfflineForbiddenGraphContextAccepted' }
    }
    $hash = 'A' * 64
    $foundation = Get-LeafAvdHash ($settings.TARGET_TENANT_ID + "`n" + $settings.TARGET_SUBSCRIPTION_ID + "`n" + $hash)
    $binding = Get-LeafAvdHash ($foundation + "`nImageGeneration=2")
    $document = @{ bindingSha256 = $binding; definitionSha256 = $hash; plan = @{ subscriptionId = $settings.TARGET_SUBSCRIPTION_ID; location = 'swedencentral'; resourceGroupName = 'rg-avd-swc-001' } }
    $verification = @{ bindingSha256 = $binding; complete = $true; results = @(@{logicalKey='base';status='VerifiedDeallocatedImage'},@{logicalKey='m365';status='VerifiedDeallocatedImage'}) }
    $current = Get-LeafAvdCurrentImageMetadata $settings $hash $document $verification
    if ($current.Completion -cne 'RecordedCompleteNotLiveVerified' -or $current.Images.base -cne 'RecordedCompleteDoNotRecreate') { throw 'OfflineCurrentImageCompletionLost' }
    $document.bindingSha256 = $foundation
    $rejected = $false
    try { $null = Get-LeafAvdCurrentImageMetadata $settings $hash $document $verification } catch { $rejected = $true }
    if (-not $rejected) { throw 'OfflineHistoricalGenerationBindingAccepted' }
    & {
        $observed = @{ Calls = 0; Kind = 'Valid' }; $groupId = '/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/rg-avd-swc-001'
        function Read-LeafAvdArmMetadata {
            param($Settings, $Path)
            $observed.Calls++; if ($observed.Kind -ceq 'Denied') { throw 'NON_CREDENTIAL_TRANSPORT_ERROR' }
            $uri = 'https://management.azure.com' + $groupId + '/providers/Microsoft.DesktopVirtualization/workspaces?api-version=2024-04-03&initialSkip=1'
            if ($observed.Kind -ceq 'CrossOrigin') { $uri = $uri.Replace('management.azure.com','example.invalid') }
            if ($observed.Kind -ceq 'CrossGroup') { $uri = $uri.Replace('rg-avd-swc-001','rg-avd-swc-002') }
            return @{ value = @(); nextLink = if ($observed.Calls -eq 1 -or $observed.Kind -ceq 'Limit') { $uri } else { $null } }
        }
        foreach ($case in @('Valid','Denied','CrossOrigin','CrossGroup','Limit')) { $observed.Calls = 0; $observed.Kind = $case; $accepted = $false; try { $accepted = (Get-LeafAvdGroupCollectionStatus $settings $groupId workspaces) -ceq 'ReadyEmptyExactGroupCollectionOnly' } catch { }; if ($accepted -ne ($case -ceq 'Valid') -or ($case -ceq 'Valid' -and $observed.Calls -ne 2)) { throw 'OfflineBoundedMetadataPagingFixtureFailed' } }
    }
    & {
        $observed = @{ Calls = 0; Kind = 'Observed'; RequestVerified = $false }
        $groupId = '/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/rg-avd-swc-001'
        $poolId = $groupId + '/providers/Microsoft.DesktopVirtualization/hostPools/pool-001'
        $fixtureContext = @{ Tenant = @{ Id = $settings.TARGET_TENANT_ID }; Subscription = @{ Id = $settings.TARGET_SUBSCRIPTION_ID } }
        function Get-AzContext { return $fixtureContext }
        function Invoke-AzRestMethod {
            param($Method, $Path, $Payload, $ErrorAction)
            $observed.Calls++
            $request = ConvertFrom-Json -InputObject $Payload -AsHashtable -NoEnumerate -DateKind String
            $expectedQuery = "Resources | where resourceGroup =~ 'rg-avd-swc-001' | where type =~ 'microsoft.desktopvirtualization/hostpools' | project id, type"
            if ($Method -cne 'POST' -or $Path -cne '/providers/Microsoft.ResourceGraph/resources?api-version=2022-10-01' -or $ErrorAction -cne 'Stop' -or $request.PSBase.Count -ne 3 -or $request['subscriptions'] -isnot [array] -or $request['subscriptions'].Count -ne 1 -or $request['subscriptions'][0] -cne $settings.TARGET_SUBSCRIPTION_ID -or $request['query'] -cne $expectedQuery -or $request['options'].PSBase.Count -ne 3 -or $request['options']['$top'] -ne 1000 -or $request['options']['resultFormat'] -cne 'objectArray' -or $request['options']['allowPartialScopes'] -isnot [bool] -or $request['options']['allowPartialScopes']) { throw 'OfflineUnexpectedResourceGraphRequest' }
            $observed.RequestVerified = $true
            $batch = @{ count = 1; totalRecords = 1; resultTruncated = 'false'; data = @(@{ id = $poolId; type = 'microsoft.desktopvirtualization/hostpools' }); facets = @() }
            switch ($observed.Kind) {
                'Empty' { $batch['count'] = $batch.totalRecords = 0; $batch.data = @() }
                'Limit' { $batch['count'] = $batch.totalRecords = 1000; $batch.data = @(1..1000 | ForEach-Object { @{ id = $poolId + '-' + $_; type = 'microsoft.desktopvirtualization/hostpools' } }) }
                'Denied' { return @{ StatusCode = 403; Content = 'NON_CREDENTIAL_DENIED_SENTINEL' } }
                'TransportError' { throw 'NON_CREDENTIAL_TRANSPORT_SENTINEL' }
                'Malformed' { return @{ StatusCode = 200; Content = '{' } }
                'MissingData' { $batch.Remove('data') }
                'TableData' { $batch.data = @{ columns = @(); rows = @() } }
                'MissingCount' { $batch.Remove('count') }
                'StringCount' { $batch['count'] = '1' }
                'BooleanCount' { $batch['count'] = $true }
                'FractionalCount' { $batch['count'] = 1.5 }
                'NegativeCount' { $batch['count'] = $batch.totalRecords = -1; $batch.data = @() }
                'CountMismatch' { $batch['count'] = 0 }
                'TotalMismatch' { $batch.totalRecords = 2 }
                'StringTotal' { $batch.totalRecords = '1' }
                'TooMany' { $batch['count'] = $batch.totalRecords = 1001; $batch.data = @($batch.data * 1001) }
                'Truncated' { $batch.resultTruncated = 'true' }
                'MissingTruncation' { $batch.Remove('resultTruncated') }
                'BooleanTruncation' { $batch.resultTruncated = $false }
                'SkipToken' { $batch['$skipToken'] = 'NON_CREDENTIAL_SKIP_SENTINEL' }
                'EmptySkipToken' { $batch['$skipToken'] = '' }
                'Facets' { $batch.facets = @(@{ resultType = 'FacetError' }) }
                'CrossSubscription' { $batch.data[0].id = $poolId.Replace($settings.TARGET_SUBSCRIPTION_ID, '00000000-0000-0000-0000-000000000003') }
                'CrossGroup' { $batch.data[0].id = $poolId.Replace('rg-avd-swc-001', 'rg-avd-swc-002') }
                'WrongType' { $batch.data[0].type = 'microsoft.desktopvirtualization/workspaces' }
                'ChildId' { $batch.data[0].id += '/sessionHosts/child' }
                'NullRow' { $batch.data = @($null) }
                'DuplicateId' { $batch['count'] = $batch.totalRecords = 2; $batch.data = @($batch.data[0], $batch.data[0]) }
                'TokenField' { $batch.data[0].properties = @{ registrationInfo = @{ token = 'NON_CREDENTIAL_TOKEN_SENTINEL' } } }
                'EnvelopeToken' { $batch.registrationInfo = @{ token = 'NON_CREDENTIAL_TOKEN_SENTINEL' } }
                'RootArray' { $batch = @($batch) }
            }
            return @{ StatusCode = 200; Content = (ConvertTo-Json -InputObject $batch -Depth 8 -Compress) }
        }
        foreach ($case in @('Empty','Observed','Limit','Denied','TransportError','Malformed','MissingData','TableData','MissingCount','StringCount','BooleanCount','FractionalCount','NegativeCount','CountMismatch','TotalMismatch','StringTotal','TooMany','Truncated','MissingTruncation','BooleanTruncation','SkipToken','EmptySkipToken','Facets','CrossSubscription','CrossGroup','WrongType','ChildId','NullRow','DuplicateId','TokenField','EnvelopeToken','RootArray')) {
            $observed.Calls = 0; $observed.Kind = $case; $observed.RequestVerified = $false
            $output = @(Get-LeafAvdHostPoolStatus $settings $groupId *>&1)
            $expected = if ($case -ceq 'Empty') { 'ReadyEmptyExactGroupResourceGraphQueryOnly' } elseif ($case -cin @('Observed','Limit')) { 'ReadyObservedExactGroupResourceGraphMetadataOnly' } else { 'UnknownDeniedMalformedOrIncompleteMetadataRead' }
            if ($observed.Calls -ne 1 -or -not $observed.RequestVerified -or $output.Count -ne 1 -or $output[0] -cne $expected -or (ConvertTo-Json -InputObject $output -Compress) -match 'NON_CREDENTIAL|00000000-|registrationInfo') { throw 'OfflineProjectedHostPoolQueryFixtureFailed' }
        }
        foreach ($invalidGroup in @($groupId.Replace($settings.TARGET_SUBSCRIPTION_ID, '00000000-0000-0000-0000-000000000003'), ($groupId + '/child'), ($groupId + "'"), ($groupId + "`n"))) {
            $observed.Calls = 0
            if ((Get-LeafAvdHostPoolStatus $settings $invalidGroup) -cne 'UnknownDeniedMalformedOrIncompleteMetadataRead' -or $observed.Calls) { throw 'OfflineUnsafeHostPoolScopeAccepted' }
        }
        foreach ($field in @('Tenant','Subscription')) {
            $fixtureContext = @{ Tenant = @{ Id = $settings.TARGET_TENANT_ID }; Subscription = @{ Id = $settings.TARGET_SUBSCRIPTION_ID } }
            $fixtureContext[$field].Id = '00000000-0000-0000-0000-000000000003'; $observed.Calls = 0
            if ((Get-LeafAvdHostPoolStatus $settings $groupId) -cne 'UnknownDeniedMalformedOrIncompleteMetadataRead' -or $observed.Calls) { throw 'OfflineWrongHostPoolContextAccepted' }
        }
    }
    & {
        function Read-LeafPrivateTarget { throw 'NON_CREDENTIAL_PRIVATE_ERROR_SENTINEL' }
        function Get-AzContext { throw 'OfflineUnexpectedContextAccess' }
        function Invoke-AzRestMethod { throw 'OfflineRealTransportForbidden' }
        function Invoke-MgGraphRequest { throw 'OfflineRealTransportForbidden' }
        $result = Get-LeafAvdReadiness
        $serialized = $result | ConvertTo-Json -Depth 8 -Compress
        if ($serialized -match 'NON_CREDENTIAL|example\.invalid|00000000-' -or $result.Target -cne 'BlockedPrivateTargetOrExistingAzureContext' -or $result.FullWorkloadAcceptance -ne $false -or $result.MutationRequests -ne 0) { throw 'OfflineDisclosureOrBoundaryFixtureFailed' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; SyntheticSourceAndTargetGuardsPassed = $true; BothNativeGraphContextScopesAccepted = $true; CurrentGenerationCompletionPreserved = $true; ProjectedHostPoolQueryFixturesPassed = $true; FixedOutputNoRawErrors = $true; CredentialsAndCloudAccessUsed = $false; FullWorkloadAcceptance = $false; MutationRequests = 0 }
    return
}
Get-LeafAvdReadiness