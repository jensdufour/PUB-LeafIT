#requires -Version 7.6
[CmdletBinding()]
param(
    [ValidateSet('ReadOnly', 'Implementation')][string]$PermissionSet = 'ReadOnly',
    [switch]$Connect,
    [switch]$Interactive,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
. (Join-Path $repo 'identity/Target.ps1')
$definition = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'permissions.json') -Raw | ConvertFrom-Json -AsHashtable

function Get-LeafIntuneRequestedScopes {
    param([System.Collections.IDictionary]$Definition, [string]$Set)
    if ($Definition.permissionType -ne 'Delegated' -or $Definition.consentDoesNotAuthorizeDeployment -ne $true) { throw 'The Intune permission definition must preserve delegated auth and separate deployment approval.' }
    $allowed = @(
        'DeviceManagementConfiguration.Read.All', 'DeviceManagementConfiguration.ReadWrite.All',
        'DeviceManagementApps.Read.All', 'DeviceManagementApps.ReadWrite.All',
        'DeviceManagementServiceConfig.Read.All', 'DeviceManagementServiceConfig.ReadWrite.All',
        'DeviceManagementScripts.Read.All', 'DeviceManagementScripts.ReadWrite.All',
        'DeviceManagementManagedDevices.Read.All', 'Group.Read.All', 'Group.ReadWrite.All', 'Organization.Read.All'
    )
    foreach ($key in @('readOnlyScopes', 'implementationScopes')) {
        $scopes = @($Definition[$key])
        if ($scopes.Count -eq 0 -or @($scopes | Sort-Object -Unique).Count -ne $scopes.Count -or @($scopes | Where-Object { $_ -notin $allowed }).Count -gt 0) { throw 'The requested Intune permissions exceed the reviewed allowlist or contain duplicates.' }
        if ($scopes -notcontains 'DeviceManagementManagedDevices.Read.All' -or $scopes -notcontains 'Organization.Read.All') { throw 'Target/license and device read capabilities must remain explicit.' }
        foreach ($scope in $scopes) {
            if ($scope.EndsWith('.ReadWrite.All') -and $scopes -contains $scope.Replace('.ReadWrite.All', '.Read.All')) { throw 'Do not request redundant read and read/write permissions.' }
        }
    }
    if (@($Definition.readOnlyScopes | Where-Object { $_ -like '*.ReadWrite.*' }).Count -gt 0) { throw 'ReadOnly mode must not request write scopes.' }
    foreach ($family in @('DeviceManagementConfiguration', 'DeviceManagementApps', 'DeviceManagementServiceConfig', 'DeviceManagementScripts', 'Group')) {
        if ($Definition.readOnlyScopes -notcontains ($family + '.Read.All') -or $Definition.implementationScopes -notcontains ($family + '.ReadWrite.All')) { throw 'The permission sets do not match the selected feature contracts.' }
    }
    switch ($Set) {
        'ReadOnly' { return @($Definition.readOnlyScopes) }
        'Implementation' { return @($Definition.implementationScopes) }
        default { throw 'Unknown permission set.' }
    }
}

function Get-LeafIntuneScopeStatus {
    param([string[]]$Requested, [string[]]$Granted)
    $grants = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($scope in $Granted) { [void]$grants.Add($scope) }
    $missing = @($Requested | Where-Object { -not $grants.Contains($_) -and -not ($_.EndsWith('.Read.All') -and $grants.Contains($_.Replace('.Read.All', '.ReadWrite.All'))) })
    return [pscustomobject]@{ Complete = $missing.Count -eq 0; MissingScopes = $missing }
}

$requested = @(Get-LeafIntuneRequestedScopes $definition $PermissionSet)
if ($CheckOnly) {
    Test-LeafTargetGuards
    $read = @(Get-LeafIntuneRequestedScopes $definition 'ReadOnly')
    $write = @(Get-LeafIntuneRequestedScopes $definition 'Implementation')
    if (-not (Get-LeafIntuneScopeStatus $read $write).Complete -or (Get-LeafIntuneScopeStatus $write $read).Complete -or (Get-LeafIntuneScopeStatus $write @()).Complete) { throw 'Read/write capability comparison is invalid.' }
    foreach ($extra in @('DeviceManagementManagedDevices.ReadWrite.All', 'DeviceManagementManagedDevices.PrivilegedOperations.All', 'Directory.ReadWrite.All', 'Policy.ReadWrite.ConditionalAccess', 'RoleManagement.ReadWrite.Directory')) {
        $invalid = $definition | ConvertTo-Json -Depth 10 | ConvertFrom-Json -AsHashtable
        $invalid.implementationScopes += $extra
        $rejected = $false
        try { $null = Get-LeafIntuneRequestedScopes $invalid 'Implementation' } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unapproved privileged capability was accepted.' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; SelectedPermissionSet = $PermissionSet; RequestedScopes = $requested.Count; ManagedDevicesReadOnly = $true; ConsentDoesNotAuthorizeDeployment = $true; TenantAccess = $false }
    return
}

$settings = Read-LeafPrivateTarget $repo
Import-Module Az.Accounts -MinimumVersion 5.3.3 -ErrorAction Stop
Import-Module Microsoft.Graph.Authentication -MinimumVersion 2.37.0 -ErrorAction Stop
Assert-LeafTargetContext $settings (Get-AzContext)
$existing = Get-MgContext
if ($existing -and $existing.TenantId -ne $settings.TARGET_TENANT_ID) { throw 'An unrelated Graph context exists. No automatic tenant switch or disconnect is permitted.' }
$status = Get-LeafIntuneScopeStatus $requested $(if ($existing) { @($existing.Scopes) } else { @() })
$reusable = [bool]($existing -and $existing.AuthType -eq 'Delegated' -and $status.Complete)
if (-not $Connect) {
    [pscustomobject]@{ Mode = 'Preview'; TargetAzureContextVerified = $true; PermissionSet = $PermissionSet; RequestedScopes = $requested; ExistingMatchingGraphContext = [bool]$existing; RequestedCapabilitiesPresent = $status.Complete; NativeSignInRequired = -not $reusable; PermissionConsentMayBeRequired = -not $reusable; IntuneOrGroupWritesPerformed = $false }
    return
}

$startedAuthentication = $false
try {
    if (-not $reusable) {
        if (-not $Interactive) { throw 'Use -Connect -Interactive for the separately approved permission sign-in. No automatic consent or role assignment is performed.' }
        if (-not $IsWindows) { throw 'The selected Edge Beta authentication path requires Windows.' }
        $candidates = @(
            (Join-Path ${env:ProgramFiles(x86)} 'Microsoft/Edge Beta/Application/msedge.exe'),
            (Join-Path $env:ProgramFiles 'Microsoft/Edge Beta/Application/msedge.exe'),
            (Join-Path $env:LOCALAPPDATA 'Microsoft/Edge Beta/Application/msedge.exe')
        )
        $browser = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
        if (-not $browser) { throw 'Microsoft Edge Beta is required; no default-browser fallback is permitted.' }
        if (-not (Get-Command Connect-MgGraph).Parameters.ContainsKey('UseDeviceCode')) { throw 'The installed Graph SDK does not expose the supported native device-code flow.' }
        if ($existing) { $null = Disconnect-MgGraph -ErrorAction Stop }
        $startedAuthentication = $true
        $null = Start-Process -FilePath $browser -ArgumentList @('--new-window', 'https://microsoft.com/devicelogin') -ErrorAction Stop
        Connect-MgGraph -TenantId $settings.TARGET_TENANT_ID -Scopes $requested -UseDeviceCode -ContextScope Process -NoWelcome -ErrorAction Stop
    }
    $current = Get-MgContext
    $status = Get-LeafIntuneScopeStatus $requested @($current.Scopes)
    if (-not $current -or $current.TenantId -ne $settings.TARGET_TENANT_ID -or $current.AuthType -ne 'Delegated' -or -not $status.Complete) { throw 'The resulting delegated Graph session does not match the target or requested capabilities.' }
    $organization = Invoke-LeafTargetGraph -Settings $settings -Path '/v1.0/organization?$select=id'
    if (@($organization.value).Count -ne 1 -or $organization.value[0].id -ne $settings.TARGET_TENANT_ID) { throw 'Post-sign-in organization readback does not match the target.' }
    $privateRoot = Join-Path $repo 'private/endpoint/intune'
    [void][IO.Directory]::CreateDirectory($privateRoot)
    $evidence = [ordered]@{ TimeUtc = [DateTimeOffset]::UtcNow.ToString('o'); TargetVerified = $true; PermissionSet = $PermissionSet; RequestedScopes = $requested; RequestedCapabilitiesPresent = $true; Authentication = if ($startedAuthentication) { 'NativeGraphDeviceSignInInEdgeBeta' } else { 'ExistingMatchingDelegatedSession' }; ContextScope = $current.ContextScope; ConsentHandledOnlyInMicrosoftSignIn = $true; TenantPolicyOrApplicationWritesPerformed = $false; GroupOrAssignmentWritesPerformed = $false; ManagedDeviceWritePermissionRequested = $false; EffectiveIntuneRbacVerified = $false; PolicyDeploymentApprovedByThisSession = $false }
    [IO.File]::WriteAllText((Join-Path $privateRoot 'session.json'), ($evidence | ConvertTo-Json -Depth 8), [Text.UTF8Encoding]::new($false))
    [pscustomobject]@{ TargetGraphSessionVerified = $true; PermissionSet = $PermissionSet; RequestedCapabilitiesPresent = $true; ManagedDevicesReadOnly = $true; ActualIntuneAccessStillNeedsDiscovery = $true; TenantPolicyOrAssignmentWritesPerformed = $false }
} catch {
    $failureType = $_.Exception.GetType().Name
    if ($startedAuthentication) { $null = Disconnect-MgGraph -ErrorAction SilentlyContinue }
    throw "Intune permission sign-in stopped ($failureType); identifiers and credential details suppressed. No policy, group, assignment, role or license write was performed."
}