#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly, [switch]$Apply)

$ErrorActionPreference = 'Stop'
if ($CheckOnly -and $Apply) { throw 'Offline checks cannot resume the provision worker.' }
$repo = Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'identity/Target.ps1')
$desired = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'desired.json') -Raw | ConvertFrom-Json -AsHashtable

function Get-NmeWorkerPlan($State, $Operations) {
    if ($Operations.alwaysOn -ne $true -or $Operations.provisionWebJob -cne 'provision') { throw 'Only Always On and the provision worker are supported.' }
    if ($State.Configuration.alwaysOn -isnot [bool]) { throw 'The current Always On setting is unknown.' }
    $workers = @($State.Jobs | Where-Object { $_.Name -ceq $Operations.provisionWebJob })
    if ($workers.Count -ne 1 -or $workers[0].Status -notin @('Running', 'Stopped', 'Starting', 'Initializing', 'PendingRestart')) { throw 'The provision worker is missing, ambiguous, or in an unsupported state.' }
    [pscustomobject]@{
        EnableAlwaysOn = -not $State.Configuration.alwaysOn
        StartProvision = $workers[0].Status -eq 'Stopped'
        ProvisionStatus = $workers[0].Status
    }
}

function Assert-NmeWorkerPreservation($Before, $After) {
    $snapshots = @(foreach ($state in @($Before, $After)) {
        $configuration = @{}
        foreach ($key in $state.Configuration.Keys) {
            if ($key -cne 'alwaysOn') { $configuration[$key] = $state.Configuration[$key] }
        }
        $site = @{}
        foreach ($key in @('serverFarmId', 'virtualNetworkSubnetId', 'httpsOnly', 'publicNetworkAccess', 'hostNames', 'enabledHostNames', 'hostNameSslStates')) {
            $site[$key] = $state.Site[$key]
        }
        $snapshot = @{
            Configuration = $configuration
            Site = $site
            Tags = $state.Tags
            Identity = $state.Identity
            OtherJobs = @($state.Jobs | Where-Object { $_.Name -cne 'provision' } | Sort-Object Name)
        }
        ConvertTo-Json -InputObject $snapshot -Depth 80 -Compress
    })
    if (-not [Text.Json.Nodes.JsonNode]::DeepEquals([Text.Json.Nodes.JsonNode]::Parse($snapshots[0]), [Text.Json.Nodes.JsonNode]::Parse($snapshots[1]))) { throw 'Unrelated app configuration, hosting, networking, identity, tags, or WebJobs changed. No further recovery action was performed.' }
}

function Get-NmeWorkerState([string]$AppId, $Context) {
    $data = @{}
    foreach ($entry in @{
        Site = $AppId
        Configuration = $AppId + '/config/web'
        Jobs = $AppId + '/continuouswebjobs'
    }.GetEnumerator()) {
        try { $response = Invoke-AzRestMethod -Method GET -Path ($entry.Value + '?api-version=2024-04-01') -DefaultProfile $Context -ErrorAction Stop } catch { throw 'A read-only provision-worker prerequisite request failed.' }
        if ($response.StatusCode -ne 200) { throw 'A provision-worker prerequisite is unreadable; missing access is not treated as a compliant setting.' }
        try { $data[$entry.Key] = $response.Content | ConvertFrom-Json -AsHashtable -DateKind String } catch { throw 'Provision-worker prerequisite metadata could not be parsed safely.' }
    }
    [pscustomobject]@{
        Configuration = $data.Configuration.properties
        Site = $data.Site.properties
        Tags = $data.Site.tags
        Identity = $data.Site.identity
        Jobs = @(foreach ($job in @($data.Jobs.value)) {
            $name = if ($job.properties.name) { [string]$job.properties.name } else { ([string]$job.name -split '/')[-1] }
            [pscustomobject]@{ Name = $name; Status = [string]$job.properties.status }
        })
    }
}

if ($CheckOnly) {
    Test-LeafTargetGuards
    $probe = @{
        Configuration = @{ alwaysOn = $false; ftpsState = 'Disabled'; minTlsVersion = '1.2' }
        Site = @{ serverFarmId = 'example-plan'; httpsOnly = $true; publicNetworkAccess = 'Enabled' }
        Tags = @{ purpose = 'fixture' }
        Identity = @{ type = 'SystemAssigned' }
        Jobs = @(@{ Name = 'provision'; Status = 'Stopped' }, @{ Name = 'DaaS'; Status = 'Stopped' })
    }
    $plan = Get-NmeWorkerPlan $probe $desired.operations
    if (-not $plan.EnableAlwaysOn -or -not $plan.StartProvision) { throw 'The stopped-worker fixture did not request the approved recovery.' }
    $converged = $probe | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable
    $converged.Configuration.alwaysOn = $true
    $converged.Jobs[0].Status = 'Running'
    Assert-NmeWorkerPreservation $probe $converged
    $plan = Get-NmeWorkerPlan $converged $desired.operations
    if ($plan.EnableAlwaysOn -or $plan.StartProvision) { throw 'A converged worker must be NoChange.' }
    foreach ($status in @('Starting', 'Initializing', 'PendingRestart')) {
        $converged.Jobs[0].Status = $status
        if ((Get-NmeWorkerPlan $converged $desired.operations).StartProvision) { throw 'A transitioning worker must not be started again.' }
    }
    foreach ($change in @('MissingWorker', 'DuplicateWorker', 'UnknownStatus', 'UnknownAlwaysOn', 'UnrelatedConfiguration', 'Hosting', 'Tags', 'OtherJob')) {
        $invalid = $probe | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable
        switch ($change) {
            MissingWorker { $invalid.Jobs = @($invalid.Jobs | Where-Object Name -ne 'provision') }
            DuplicateWorker { $invalid.Jobs += @{ Name = 'provision'; Status = 'Stopped' } }
            UnknownStatus { $invalid.Jobs[0].Status = 'Unknown' }
            UnknownAlwaysOn { $invalid.Configuration.Remove('alwaysOn') }
            UnrelatedConfiguration { $invalid.Configuration.ftpsState = 'AllAllowed' }
            Hosting { $invalid.Site.serverFarmId = 'different-plan' }
            Tags { $invalid.Tags.purpose = 'changed' }
            OtherJob { $invalid.Jobs[1].Status = 'Running' }
        }
        $rejected = $false
        try {
            if ($change -in @('MissingWorker', 'DuplicateWorker', 'UnknownStatus', 'UnknownAlwaysOn')) { $null = Get-NmeWorkerPlan $invalid $desired.operations }
            else { Assert-NmeWorkerPreservation $probe $invalid }
        } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unsafe worker-recovery fixture was accepted.' }
    }
    $rejected = $false
    try { $null = Get-NmeWorkerPlan $probe @{ alwaysOn = $true; provisionWebJob = 'DaaS' } } catch { $rejected = $true }
    if (-not $rejected) { throw 'An unrelated worker was accepted.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ScopeGuardsPassed = $true; PreservationGuardsPassed = $true; RepeatAndTransitionChecksPassed = $true; AzureCallsMade = $false }
    return
}

$settings = Read-LeafPrivateTarget $repo
Import-Module Az.Accounts -MinimumVersion 5.3.3 -ErrorAction Stop
Import-Module Az.Resources -ErrorAction Stop
Import-Module Az.Websites -DisableNameChecking -ErrorAction Stop
$context = Get-AzContext
Assert-LeafTargetContext $settings $context
$installation = Get-Content -LiteralPath (Join-Path $repo 'private/nme/installation-plan.json') -Raw | ConvertFrom-Json -AsHashtable -DateKind String
if ($installation.deploymentSucceeded -ne $true -or $installation.vendorTemplateSha256 -cne $desired.installation.templateSha256 -or $installation.resourceGroupName -notmatch '^rg-nme-swc-[0-9]{1,3}$') { throw 'The dedicated NMe installation is unverified.' }
$groupId = '/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $installation.resourceGroupName
$apps = @(Get-AzResource -ResourceGroupName $installation.resourceGroupName -ResourceType 'Microsoft.Web/sites' -DefaultProfile $context -ErrorAction Stop)
if ($apps.Count -ne 1 -or -not ([string]$apps[0].ResourceId).StartsWith($groupId + '/providers/Microsoft.Web/sites/', [StringComparison]::OrdinalIgnoreCase)) { throw 'The target NMe app is missing, ambiguous, or outside its dedicated group.' }
$app = $apps[0]
$before = Get-NmeWorkerState $app.ResourceId $context
if ($before.Site.state -cne 'Running' -or $before.Site.publicNetworkAccess -cne 'Enabled' -or $before.Site.httpsOnly -ne $true) { throw 'The running public-HTTPS management app must be preserved.' }
$planId = [string]$before.Site.serverFarmId
if (-not $planId.StartsWith('/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/', [StringComparison]::OrdinalIgnoreCase) -or $planId -notmatch '/providers/Microsoft.Web/serverfarms/[^/]+$') { throw 'The hosting plan does not belong to the private target.' }
try { $response = Invoke-AzRestMethod -Method GET -Path ($planId + '?api-version=2024-04-01') -DefaultProfile $context -ErrorAction Stop } catch { throw 'The current hosting plan could not be read.' }
if ($response.StatusCode -ne 200) { throw 'The current hosting plan is unreadable.' }
$hosting = $response.Content | ConvertFrom-Json -AsHashtable -DateKind String
if ($hosting.sku.tier -notin @('Basic', 'Standard', 'Premium', 'PremiumV2', 'PremiumV3', 'PremiumV4', 'Isolated', 'IsolatedV2')) { throw 'Always On is unsupported or unverified at the current tier; no tier change is authorized.' }
$plan = Get-NmeWorkerPlan $before $desired.operations
if (-not $Apply) {
    [pscustomobject]@{ Mode = 'Preview'; EnableAlwaysOn = $plan.EnableAlwaysOn; StartProvisionWorker = $plan.StartProvision; ProvisionStatus = $plan.ProvisionStatus; HostingTier = $hosting.sku.tier; ExclusionTagsAdded = $false; TierChangesIncluded = $false; AzureChangesMade = $false }
    return
}

$state = $before
$changed = $false
$stage = 'BeforeApply'
$evidencePath = Join-Path $repo 'private/nme/provision-worker.json'
try {
    if ($plan.EnableAlwaysOn) {
        $stage = 'EnableAlwaysOn'
        Assert-LeafTargetContext $settings (Get-AzContext)
        try { $null = Set-AzWebApp -ResourceGroupName $installation.resourceGroupName -Name $app.Name -AlwaysOn $true -DefaultProfile $context -ErrorAction Stop } catch { throw 'The Always On update failed. No governance exclusion or retry was attempted; read current state before recovery.' }
        $changed = $true
        $state = Get-NmeWorkerState $app.ResourceId $context
        Assert-NmeWorkerPreservation $before $state
        if ($state.Configuration.alwaysOn -ne $true) { throw 'Always On did not persist. Stop and review effective governance; no exclusion is applied automatically.' }
    }
    $plan = Get-NmeWorkerPlan $state $desired.operations
    if ($plan.StartProvision) {
        $stage = 'StartProvision'
        Assert-LeafTargetContext $settings (Get-AzContext)
        try { $null = Start-AzWebAppContinuousWebJob -ResourceGroupName $installation.resourceGroupName -AppName $app.Name -Name $desired.operations.provisionWebJob -DefaultProfile $context -ErrorAction Stop } catch { throw 'The provision start request failed. No retry, app restart, or other WebJob action was attempted.' }
        $changed = $true
    }
    $state = Get-NmeWorkerState $app.ResourceId $context
    Assert-NmeWorkerPreservation $before $state
    $plan = Get-NmeWorkerPlan $state $desired.operations
    if ($plan.EnableAlwaysOn -or $plan.StartProvision) { throw 'The approved recovery did not converge. Inspect current state and governance before another action.' }
    $stage = if ($plan.ProvisionStatus -ceq 'Running') { 'Verified' } else { 'PendingWorkerStartup' }
} finally {
    $evidence = [ordered]@{
        timeUtc = [datetimeoffset]::UtcNow.ToString('o')
        targetVerified = $true
        stage = $stage
        alwaysOn = $state.Configuration.alwaysOn
        provisionStatus = @($state.Jobs | Where-Object Name -CEQ 'provision')[0].Status
        appConfigurationPreserved = $stage -in @('Verified', 'PendingWorkerStartup')
        exclusionTagsAdded = $false
        hostingTierChanged = $false
        explicitAppRestartRequested = $false
        azureChangesMade = $changed
    }
    [IO.File]::WriteAllText($evidencePath, ($evidence | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))
}
[pscustomobject]@{ Mode = if ($stage -eq 'PendingWorkerStartup') { 'Pending' } elseif ($changed) { 'Applied' } else { 'NoChange' }; AlwaysOn = $state.Configuration.alwaysOn; ProvisionStatus = $plan.ProvisionStatus; UnrelatedConfigurationPreserved = $true; ExclusionTagsAdded = $false; TierChanged = $false; AzureChangesMade = $changed }