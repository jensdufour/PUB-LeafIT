#requires -Version 7.6
[CmdletBinding()]
param(
    [switch]$CheckOnly,
    [switch]$Apply,
    [switch]$BriefReapplication,
    [ValidateSet('DataProtection', 'ScriptedActions', 'TaskAutomation')][string]$StorageRole = 'DataProtection'
)

$ErrorActionPreference = 'Stop'
if ($CheckOnly -and $Apply) { throw 'Offline checks cannot apply a storage exception.' }
$repo = Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'identity/Target.ps1')

function Assert-NmePrivateStorage($Storage, [string]$GroupId, [string]$Role = 'DataProtection') {
    $prefix = $GroupId + '/providers/Microsoft.Storage/storageAccounts/'
    $roleMatches = if ($Role -ceq 'DataProtection') {
        $Storage.Name -cmatch '^dps[a-z0-9]{13}$'
    } elseif ($Role -ceq 'ScriptedActions') {
        $Storage.Name -cmatch '^[a-z0-9]{3,24}$' -and $Storage.Tags -and ($Storage.Tags['role'] -ceq 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT' -or $Storage.Tags['NMW_OBJECT_TYPE'] -ceq 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT')
    } elseif ($Role -ceq 'TaskAutomation') {
        $Storage.Name -cmatch '^[a-z0-9]{3,24}$' -and $Storage.Tags -and $Storage.Tags['NMW_OBJECT_TYPE'] -ceq 'TASK_RUNNER_DEPLOYMENT_RESOURCE'
    } else { $false }
    if ($Storage.ResourceType -ne 'Microsoft.Storage/storageAccounts' -or -not ([string]$Storage.ResourceId).StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or -not $roleMatches) { throw 'The resource is not the selected dedicated NMe storage account.' }
    if ($Storage.Properties.publicNetworkAccess -ne 'Disabled' -or $Storage.Properties.allowBlobPublicAccess -ne $false -or $Storage.Properties.supportsHttpsTrafficOnly -ne $true) { throw 'NMe storage must remain private, HTTPS-only, and unavailable to anonymous blob access.' }
}

function Select-NmePrivateStorage($Accounts, [string]$GroupId, [string]$Role) {
    $selected = @($Accounts | Where-Object {
        if ($Role -ceq 'DataProtection') { $_.Name -cmatch '^dps[a-z0-9]{13}$' }
        elseif ($Role -ceq 'ScriptedActions') { $_.Tags -and ($_.Tags['role'] -ceq 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT' -or $_.Tags['NMW_OBJECT_TYPE'] -ceq 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT') }
        elseif ($Role -ceq 'TaskAutomation') { $_.Tags -and $_.Tags['NMW_OBJECT_TYPE'] -ceq 'TASK_RUNNER_DEPLOYMENT_RESOURCE' }
    })
    if ($selected.Count -ne 1) { throw 'The selected NMe storage account is missing or ambiguous.' }
    Assert-NmePrivateStorage $selected[0] $GroupId $Role
    return $selected[0]
}

function Assert-NmeExceptionWindow([string]$Approved, [string]$Expires, [int]$MaximumDays, [bool]$PermitElapsedOriginalWindow = $false) {
    try {
        $approvedAt = [datetimeoffset]::Parse($Approved, [Globalization.CultureInfo]::InvariantCulture)
        $expiresAt = [datetimeoffset]::Parse($Expires, [Globalization.CultureInfo]::InvariantCulture)
    } catch { throw 'The private exception timestamps are invalid.' }
    if ($MaximumDays -lt 1 -or $approvedAt.Offset -ne [timespan]::Zero -or $expiresAt.Offset -ne [timespan]::Zero -or $approvedAt -gt [datetimeoffset]::UtcNow -or (-not $PermitElapsedOriginalWindow -and $expiresAt -le [datetimeoffset]::UtcNow) -or $expiresAt -le $approvedAt -or $expiresAt -gt $approvedAt.AddDays($MaximumDays)) { throw 'The private exception is expired, future-dated, or exceeds its documented window. Automatic renewal is prohibited.' }
}

function Assert-NmeBriefReapplication {
    param([string]$Role, [bool]$NewInputs, $Validity)
    if ($Role -cne 'DataProtection' -or $NewInputs -or $Validity.reapplicationResetsFullWindow -cne $false -or $Validity.fullWindowsPerTrackedResourceOrGroup -ne 1 -or $Validity.reapplicationCaveat -isnot [string] -or $Validity.reapplicationCaveat.IndexOf('brief reapplication before daily removal', [StringComparison]::OrdinalIgnoreCase) -lt 0 -or $Validity.reapplicationCaveat.IndexOf('not a new full exemption period', [StringComparison]::OrdinalIgnoreCase) -lt 0) { throw 'DocumentedOneOffOriginalResourceReapplicationRequired' }
}

if ($CheckOnly) {
    Test-LeafTargetGuards
    $group = '/subscriptions/example/resourceGroups/nme'
    $probe = @{ ResourceType = 'Microsoft.Storage/storageAccounts'; ResourceId = $group + '/providers/Microsoft.Storage/storageAccounts/dps0000000000000'; Name = 'dps0000000000000'; Tags = @{}; Properties = @{ publicNetworkAccess = 'Disabled'; allowBlobPublicAccess = $false; supportsHttpsTrafficOnly = $true } }
    Assert-NmePrivateStorage $probe $group
    $scriptStorage = $probe | ConvertTo-Json -Depth 6 | ConvertFrom-Json -AsHashtable
    $scriptStorage.Name = 'fixturecssastorage'
    $scriptStorage.ResourceId = $group + '/providers/Microsoft.Storage/storageAccounts/' + $scriptStorage.Name
    $scriptStorage.Tags = @{ NMW_OBJECT_TYPE = 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT' }
    $taskStorage = $probe | ConvertTo-Json -Depth 6 | ConvertFrom-Json -AsHashtable
    $taskStorage.Name = 'fixturetasksstorage'
    $taskStorage.ResourceId = $group + '/providers/Microsoft.Storage/storageAccounts/' + $taskStorage.Name
    $taskStorage.Tags = @{ NMW_OBJECT_TYPE = 'TASK_RUNNER_DEPLOYMENT_RESOURCE' }
    $inventory = @($probe, $scriptStorage, $taskStorage)
    if ((Select-NmePrivateStorage $inventory $group 'DataProtection').Name -cne $probe.Name -or (Select-NmePrivateStorage $inventory $group 'ScriptedActions').Name -cne $scriptStorage.Name -or (Select-NmePrivateStorage $inventory $group 'TaskAutomation').Name -cne $taskStorage.Name) { throw 'Role-specific selection did not isolate the intended storage account.' }
    $scriptStorage.Tags = @{ role = 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT' }
    $null = Select-NmePrivateStorage $inventory $group 'ScriptedActions'
    foreach ($invalidAccounts in @(@($probe, $taskStorage), @($probe, $scriptStorage, $scriptStorage))) {
        $rejected = $false
        try { $null = Select-NmePrivateStorage $invalidAccounts $group 'ScriptedActions' } catch { $rejected = $true }
        if (-not $rejected) { throw 'A missing or duplicate scripted-actions account was accepted.' }
    }
    $wrongTaskRole = $taskStorage | ConvertTo-Json -Depth 6 | ConvertFrom-Json -AsHashtable
    $wrongTaskRole.Tags = @{ role = 'TASK_RUNNER_DEPLOYMENT_RESOURCE' }
    foreach ($invalidAccounts in @(@($probe, $scriptStorage), @($probe, $taskStorage, $taskStorage), @($probe, $wrongTaskRole))) {
        $rejected = $false
        try { $null = Select-NmePrivateStorage $invalidAccounts $group 'TaskAutomation' } catch { $rejected = $true }
        if (-not $rejected) { throw 'A missing, duplicate or incorrectly vendor-tagged Task Automation account was accepted.' }
    }
    foreach ($change in @('Scope', 'PublicAccess', 'AnonymousBlobs', 'HttpsOnly')) {
        $invalid = $taskStorage | ConvertTo-Json -Depth 6 | ConvertFrom-Json -AsHashtable
        switch ($change) {
            Scope { $invalid.ResourceId = $invalid.ResourceId.Replace('/resourceGroups/nme/', '/resourceGroups/other/') }
            PublicAccess { $invalid.Properties.publicNetworkAccess = 'Enabled' }
            AnonymousBlobs { $invalid.Properties.allowBlobPublicAccess = $true }
            HttpsOnly { $invalid.Properties.supportsHttpsTrafficOnly = $false }
        }
        $rejected = $false
        try { Assert-NmePrivateStorage $invalid $group 'TaskAutomation' } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unsafe Task Automation exception target was accepted.' }
    }
    foreach ($change in @('Scope', 'PublicAccess', 'AnonymousBlobs')) {
        $invalid = $probe | ConvertTo-Json -Depth 6 | ConvertFrom-Json -AsHashtable
        switch ($change) {
            Scope { $invalid.ResourceId = $invalid.ResourceId.Replace('/resourceGroups/nme/', '/resourceGroups/other/') }
            PublicAccess { $invalid.Properties.publicNetworkAccess = 'Enabled' }
            AnonymousBlobs { $invalid.Properties.allowBlobPublicAccess = $true }
        }
        $rejected = $false
        try { Assert-NmePrivateStorage $invalid $group } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unsafe storage exception target was accepted.' }
    }
    $now = [datetimeoffset]::UtcNow
    Assert-NmeExceptionWindow $now.AddMinutes(-1).ToString('o') $now.AddHours(1).ToString('o') 1
    foreach ($expires in @($now.AddMinutes(-1), $now.AddDays(2))) {
        $rejected = $false
        try { Assert-NmeExceptionWindow $now.AddMinutes(-2).ToString('o') $expires.ToString('o') 1 } catch { $rejected = $true }
        if (-not $rejected) { throw 'An expired or overlong exception was accepted.' }
    }
    Assert-NmeExceptionWindow $now.AddDays(-2).ToString('o') $now.AddDays(-1).ToString('o') 1 $true
    $validity = @{ reapplicationResetsFullWindow = $false; fullWindowsPerTrackedResourceOrGroup = 1; reapplicationCaveat = 'brief reapplication before daily removal, not a new full exemption period' }
    Assert-NmeBriefReapplication 'DataProtection' $false $validity
    foreach ($case in @(@{ role = 'TaskAutomation'; newInputs = $false; validity = $validity }, @{ role = 'DataProtection'; newInputs = $true; validity = $validity }, @{ role = 'DataProtection'; newInputs = $false; validity = @{ reapplicationResetsFullWindow = $true; fullWindowsPerTrackedResourceOrGroup = 1; reapplicationCaveat = $validity.reapplicationCaveat } })) {
        $rejected = $false
        try { Assert-NmeBriefReapplication $case.role $case.newInputs $case.validity } catch { $rejected = $true }
        if (-not $rejected) { throw 'RenewalOrUnselectedBriefReapplicationAccepted' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; StorageOnlyScopeChecked = $true; RoleSpecificSelectionVerified = $true; TaskAutomationRequiresExplicitRole = $true; PrivateAccessGuardsPassed = $true; ExpiryGuardsPassed = $true; AzureCallsMade = $false }
    return
}

$settings = Read-LeafPrivateTarget $repo
Import-Module Az.Accounts -MinimumVersion 5.3.3 -ErrorAction Stop
Import-Module Az.Resources -ErrorAction Stop
$context = Get-AzContext
Assert-LeafTargetContext $settings $context
$desired = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'desired.json') -Raw | ConvertFrom-Json -AsHashtable
$plan = Get-Content -LiteralPath (Join-Path $repo 'private/nme/installation-plan.json') -Raw | ConvertFrom-Json -AsHashtable
$guide = Get-Content -LiteralPath (Join-Path $repo 'private/nme-governance.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 100
if ($plan.deploymentSucceeded -ne $true -or $plan.vendorTemplateSha256 -ne $desired.installation.templateSha256 -or $plan.resourceGroupName -notmatch '^rg-nme-swc-[0-9]{1,3}$') { throw 'The installed vendor package or dedicated workload group is unverified.' }
if ($guide.scope.individualResourceSupported -ne $true -or $guide.validity.reapplicationResetsFullWindow -ne $false -or $guide.validity.fullWindowsPerTrackedResourceOrGroup -ne 1 -or [int]$guide.validity.fullWindowDays -lt 1) { throw 'The stored guidance does not establish the selected finite, resource-only exception.' }
$groupId = '/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $plan.resourceGroupName
$accounts = @(Get-AzResource -ResourceGroupName $plan.resourceGroupName -ResourceType 'Microsoft.Storage/storageAccounts' -ExpandProperties -DefaultProfile $context)
$storage = Select-NmePrivateStorage $accounts $groupId $StorageRole
$beforeTags = @{}
foreach ($key in $storage.Tags.Keys) { $beforeTags[$key] = $storage.Tags[$key] }

$inputPrefix = switch ($StorageRole) {
    'DataProtection' { 'TARGET_NME_STORAGE_EXCEPTION_' }
    'ScriptedActions' { 'TARGET_NME_SCRIPTED_ACTIONS_STORAGE_EXCEPTION_' }
    'TaskAutomation' { 'TARGET_NME_TASK_AUTOMATION_STORAGE_EXCEPTION_' }
}
$names = @('TAG_NAME', 'TAG_VALUE', 'APPROVED_UTC', 'EXPIRES_UTC') | ForEach-Object { $inputPrefix + $_ }
$inputs = @{}
foreach ($line in [IO.File]::ReadAllLines((Join-Path $repo '.env'))) {
    $entry = [regex]::Match($line, '^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=\s*(?<value>.*)$')
    if (-not $entry.Success -or $entry.Groups['key'].Value -notin $names) { continue }
    $key = $entry.Groups['key'].Value
    if ($inputs.ContainsKey($key)) { throw 'Duplicate private NMe exception input.' }
    $inputs[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34, [char]39)
}
$newInputs = $inputs.Count -eq 0
if ($newInputs) {
    if ($beforeTags.ContainsKey([string]$guide.tagDefinitions.security.name)) { throw 'An existing security exception has no reviewed expiry record; a fresh window is not assumed.' }
    $now = [datetimeoffset]::UtcNow
    $inputs[$names[0]] = [string]$guide.tagDefinitions.security.name
    $inputs[$names[1]] = [string]$guide.tagDefinitions.security.value
    $inputs[$names[2]] = $now.ToString('o')
    $inputs[$names[3]] = $now.AddDays([int]$guide.validity.fullWindowDays).ToString('o')
}
if ($inputs.Count -ne $names.Count -or $inputs[$names[0]] -cne [string]$guide.tagDefinitions.security.name -or $inputs[$names[1]] -cne [string]$guide.tagDefinitions.security.value) { throw 'Private exception inputs are incomplete or differ from the reviewed security-only mechanism.' }
foreach ($name in $names) {
    if ([string]::IsNullOrWhiteSpace($inputs[$name]) -or $inputs[$name] -match '[\r\n"''=]') { throw 'A private exception input cannot be safely recorded as dotenv data.' }
}
if ($BriefReapplication) { Assert-NmeBriefReapplication $StorageRole $newInputs $guide.validity }
Assert-NmeExceptionWindow $inputs[$names[2]] $inputs[$names[3]] ([int]$guide.validity.fullWindowDays) $BriefReapplication.IsPresent
$tagName = $inputs[$names[0]]
$tagValue = $inputs[$names[1]]
if ($beforeTags.ContainsKey($tagName) -and $beforeTags[$tagName] -cne $tagValue) { throw 'The existing storage security tag conflicts with the reviewed exception.' }
if (-not $Apply) {
    [pscustomobject]@{ Mode = 'Preview'; StorageRole = $StorageRole; BriefOneOffReapplication = $BriefReapplication.IsPresent; ResourceOnlyScope = $true; PrivateNetworkingPreserved = $true; ExceptionTagRequired = -not $beforeTags.ContainsKey($tagName); SharedKeyChangeRequired = $storage.Properties.allowSharedKeyAccess -ne $true; ExistingExpiryPreserved = -not $newInputs; AzureChangesMade = $false }
    return
}

& git -C $repo check-ignore -q -- .env
if ($LASTEXITCODE -ne 0) { throw 'The private exception inputs must be ignored before apply.' }
$trackedInputs = @(& git -C $repo ls-files -- .env private)
if ($LASTEXITCODE -ne 0 -or $trackedInputs.Count) { throw 'Private inputs and evidence must remain untracked.' }
$briefIntentPath = Join-Path $repo 'private/nme/dataprotection-brief-reapplication-intent.json'
if ($BriefReapplication -and (-not $beforeTags.ContainsKey($tagName) -or $storage.Properties.allowSharedKeyAccess -ne $true)) {
    & git -C $repo check-ignore -q -- 'private/nme/dataprotection-brief-reapplication-intent.json'
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $briefIntentPath)) { throw 'BriefReapplicationAlreadyConsumedOrPendingDoNotRepeat' }
    $state = @{ schemaVersion = 1; owner = 'nme.dataprotection.brief-reapplication'; resourceId = $storage.ResourceId; sourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath).Hash; governanceSha256 = (Get-FileHash -LiteralPath (Join-Path $repo 'private/nme-governance.json')).Hash; originalApprovedUtc = $inputs[$names[2]]; originalExpiresUtc = $inputs[$names[3]]; createdUtc = [datetimeoffset]::UtcNow.ToString('o'); oneOffOnly = $true; windowReset = $false; status = 'WriteIntentDoNotReplay'; credentialRequests = 0 }
    $bytes = [Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $state -Depth 5 -Compress -WarningAction Stop))
    $stream = [IO.File]::Open($briefIntentPath, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) } finally { $stream.Dispose() }
}
if ($newInputs) {
    $lines = @('') + @($names | ForEach-Object { $_ + '=' + $inputs[$_] })
    [IO.File]::AppendAllText((Join-Path $repo '.env'), ([string]::Join([Environment]::NewLine, $lines) + [Environment]::NewLine), [Text.UTF8Encoding]::new($false))
}
Assert-LeafTargetContext $settings (Get-AzContext)
$changed = $false
if (-not $beforeTags.ContainsKey($tagName)) {
    $null = Update-AzTag -ResourceId $storage.ResourceId -Operation Merge -Tag @{ $tagName = $tagValue } -DefaultProfile $context
    $changed = $true
}
$tagReadback = Get-AzResource -ResourceId $storage.ResourceId -ExpandProperties -DefaultProfile $context
if ($tagReadback.Tags[$tagName] -cne $tagValue) { throw 'The storage-only exception tag was not read back; key access was not changed.' }
Assert-NmePrivateStorage $tagReadback $groupId $StorageRole
foreach ($key in $beforeTags.Keys) {
    if ($tagReadback.Tags[$key] -cne $beforeTags[$key]) { throw 'An unrelated pre-existing storage tag changed; key access was not changed.' }
}
if ($tagReadback.Properties.allowSharedKeyAccess -ne $true) {
    Assert-LeafTargetContext $settings (Get-AzContext)
    $payload = @{ properties = @{ allowSharedKeyAccess = $true } } | ConvertTo-Json -Depth 3 -Compress
    try { $response = Invoke-AzRestMethod -Method PATCH -Path ($storage.ResourceId + '?api-version=2025-01-01') -Payload $payload -DefaultProfile $context -ErrorAction Stop }
    catch { throw 'The storage management-property update stopped; no credential request or raw response was displayed. Inspect readback before retrying.' }
    if ($response.StatusCode -ne 200) { throw 'The storage management-property update did not return its documented success status; inspect readback before retrying.' }
    $changed = $true
}
$after = Get-AzResource -ResourceId $storage.ResourceId -ExpandProperties -DefaultProfile $context
Assert-NmePrivateStorage $after $groupId $StorageRole
if ($after.Properties.allowSharedKeyAccess -ne $true -or $after.Tags[$tagName] -cne $tagValue) { throw 'The approved storage authentication compatibility change did not persist.' }
[pscustomobject]@{ Mode = if ($changed) { 'Applied' } else { 'NoChange' }; StorageRole = $StorageRole; BriefOneOffReapplication = $BriefReapplication.IsPresent; StorageOnlyScope = $true; PrivateNetworkingPreserved = $true; SharedKeyAccessVerified = $true; OriginalExpiryPreserved = $true; AutomaticRenewalEnabled = $false; StorageCredentialsRetrieved = $false; AzureChangesMade = $changed }