#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Inspect','CheckOnly')][string]$Mode = 'Inspect',
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256,
    [string]$ExpectedComputerOuSha256,
    [bool]$ExpectedSeamlessSsoEnabled = $true
)

$ErrorActionPreference = 'Stop'

function Get-LeafConnectConfigurationHash {
    param([string]$Text)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function Get-LeafConnectConfigurationProjection {
    param($Scheduler, [string]$IdentityType, [object[]]$GlobalParameters, [object[]]$Connectors, [int]$RunningConnectorCount, [string]$ComputerOuSha256, [bool]$SeamlessSsoEnabled)
    foreach ($property in @('StagingModeEnabled','SyncCycleEnabled','MaintenanceEnabled','SchedulerSuspended')) {
        if (-not $Scheduler -or $Scheduler.$property -isnot [bool]) { throw 'The native scheduler flags are incomplete.' }
    }
    if (-not $Scheduler.StagingModeEnabled -or $Scheduler.SyncCycleEnabled -or $RunningConnectorCount -ne 0) { throw 'The sync engine must remain staged, disabled and idle.' }
    if ($IdentityType -cne 'Application') { throw 'Application-based connector authentication is required.' }
    $anchor = @($GlobalParameters | Where-Object { $_.Name -ceq 'Microsoft.SynchronizationOption.AnchorAttribute' })
    $sso = @($GlobalParameters | Where-Object { $_.Name -ceq 'Microsoft.UserSignIn.DesktopSsoEnabled' })
    if ($anchor.Count -ne 1 -or [string]$anchor[0].Value -cne 'mS-DS-ConsistencyGuid') { throw 'The reviewed source-anchor attribute differs.' }
    if ($sso.Count -ne 1 -or [string]$sso[0].Value -cnotin @('True','False') -or ([string]$sso[0].Value -ceq 'True') -ne $SeamlessSsoEnabled) { throw 'The saved Seamless SSO flag differs from the reviewed choice.' }
    $ad = @($Connectors | Where-Object { [string]$_.ConnectorTypeName -match '(?i)active.directory|^AD$' -or [string]$_.ConnectorType -ceq 'AD' })
    if ($Connectors.Count -ne 2 -or $ad.Count -ne 1) { throw 'Exactly one AD connector and one other connector are required.' }
    $partitions = @($ad[0].Partitions | Where-Object { $_.Selected })
    if ($partitions.Count -ne 1) { throw 'Exactly one selected AD partition is required.' }
    $scope = $partitions[0].ConnectorPartitionScope
    if ('ContainerInclusionList' -notin @($scope.PSObject.Properties.Name) -or 'ContainerExclusionList' -notin @($scope.PSObject.Properties.Name)) { throw 'The native container-scope schema differs.' }
    $included = @($scope.ContainerInclusionList | Where-Object { $null -ne $_ })
    $excluded = @($scope.ContainerExclusionList | Where-Object { $null -ne $_ })
    if ($ComputerOuSha256 -cnotmatch '^[A-F0-9]{64}$' -or $included.Count -ne 1 -or $included[0] -isnot [string] -or (Get-LeafConnectConfigurationHash $included[0]) -cne $ComputerOuSha256) { throw 'Only the exact reviewed computer OU may be included.' }
    return [ordered]@{
        status = 'VerifiedLocalStagedConfiguration'
        stagingModeEnabled = $true
        syncCycleEnabled = $false
        activeConnectorCount = $RunningConnectorCount
        applicationIdentityConfigured = $true
        sourceAnchor = 'mS-DS-ConsistencyGuid'
        desktopSsoEnabled = $SeamlessSsoEnabled
        exactReviewedComputerOuOnly = $true
        nativeExclusionCount = $excluded.Count
        maintenanceEnabled = $Scheduler.MaintenanceEnabled
        schedulerSuspended = $Scheduler.SchedulerSuspended
        maintenanceCanRun = $Scheduler.MaintenanceEnabled -and -not $Scheduler.SchedulerSuspended
        tenantApiAndForestSsoAcceptanceVerified = $false
        pilotMatchingPasswordsAndWorkloadAcceptanceVerified = $false
        mutationRequests = 0
    }
}

if ($Mode -ceq 'CheckOnly') {
    $ou = 'OU=ReviewedComputers,DC=example,DC=invalid'
    $fixture = @{
        Scheduler = @{ StagingModeEnabled = $true; SyncCycleEnabled = $false; MaintenanceEnabled = $true; SchedulerSuspended = $false }
        IdentityType = 'Application'
        GlobalParameters = @(
            @{ Name = 'Microsoft.SynchronizationOption.AnchorAttribute'; Value = 'mS-DS-ConsistencyGuid' }
            @{ Name = 'Microsoft.UserSignIn.DesktopSsoEnabled'; Value = 'True' }
        )
        Connectors = @(
            @{ ConnectorTypeName = 'AD'; Name = 'NON_CREDENTIAL_FIXTURE_DO_NOT_RETURN'; Partitions = @(@{ Selected = $true; ConnectorPartitionScope = @{ ContainerInclusionList = @($ou); ContainerExclusionList = @('ExcludedOne','ExcludedTwo') } }) }
            @{ ConnectorTypeName = 'Extensible2'; Name = 'NON_CREDENTIAL_FIXTURE_DO_NOT_RETURN' }
        )
        RunningConnectorCount = 0
        ComputerOuSha256 = Get-LeafConnectConfigurationHash $ou
        SeamlessSsoEnabled = $true
    }
    function Invoke-LeafConnectConfigurationFixture {
        param($Fixture)
        $native = $Fixture | ConvertTo-Json -Depth 15 | ConvertFrom-Json
        Get-LeafConnectConfigurationProjection -Scheduler $native.Scheduler -IdentityType $native.IdentityType -GlobalParameters $native.GlobalParameters -Connectors $native.Connectors -RunningConnectorCount $native.RunningConnectorCount -ComputerOuSha256 $native.ComputerOuSha256 -SeamlessSsoEnabled $native.SeamlessSsoEnabled
    }
    $projection = Invoke-LeafConnectConfigurationFixture $fixture
    $serialized = $projection | ConvertTo-Json -Depth 8 -Compress
    if ($projection.status -cne 'VerifiedLocalStagedConfiguration' -or $projection.nativeExclusionCount -ne 2 -or -not $projection.maintenanceCanRun -or $serialized.Contains('NON_CREDENTIAL_FIXTURE_DO_NOT_RETURN') -or $serialized.Contains($ou)) { throw 'The local staged projection or non-disclosure check failed.' }
    foreach ($kind in @('NotStaged','SyncEnabled','Running','LegacyIdentity','WrongAnchor','MissingAnchor','DuplicateSso','WrongSso','MissingFlag','NoAdConnector','ExtraConnector','WrongOu','BroadScope','MissingScope','BadOuHash')) {
        $invalid = $fixture | ConvertTo-Json -Depth 15 | ConvertFrom-Json
        switch ($kind) {
            'NotStaged' { $invalid.Scheduler.StagingModeEnabled = $false }
            'SyncEnabled' { $invalid.Scheduler.SyncCycleEnabled = $true }
            'Running' { $invalid.RunningConnectorCount = 1 }
            'LegacyIdentity' { $invalid.IdentityType = 'ServiceAccount' }
            'WrongAnchor' { $invalid.GlobalParameters[0].Value = 'objectGUID' }
            'MissingAnchor' { $invalid.GlobalParameters = @($invalid.GlobalParameters[1]) }
            'DuplicateSso' { $invalid.GlobalParameters = @($invalid.GlobalParameters) + @($invalid.GlobalParameters[1]) }
            'WrongSso' { $invalid.GlobalParameters[1].Value = 'False' }
            'MissingFlag' { $invalid.Scheduler.StagingModeEnabled = $null }
            'NoAdConnector' { $invalid.Connectors[0].ConnectorTypeName = 'Other' }
            'ExtraConnector' { $invalid.Connectors = @($invalid.Connectors) + @($invalid.Connectors[1]) }
            'WrongOu' { $invalid.Connectors[0].Partitions[0].ConnectorPartitionScope.ContainerInclusionList = @('OU=Other,DC=example,DC=invalid') }
            'BroadScope' { $invalid.Connectors[0].Partitions[0].ConnectorPartitionScope.ContainerInclusionList = @($ou,'DC=example,DC=invalid') }
            'MissingScope' { $invalid.Connectors[0].Partitions[0].ConnectorPartitionScope = $null }
            'BadOuHash' { $invalid.ComputerOuSha256 = 'NON_CREDENTIAL_INVALID_HASH' }
        }
        $rejected = $false
        try { $null = Invoke-LeafConnectConfigurationFixture $invalid } catch { $rejected = $true }
        if (-not $rejected) { throw 'An invalid staged configuration fixture was accepted.' }
    }
    $fixture.Scheduler.SchedulerSuspended = $true
    if ((Invoke-LeafConnectConfigurationFixture $fixture).maintenanceCanRun) { throw 'An open wizard must not be reported as allowing maintenance.' }
    $tokens = $null; $errors = $null
    $syntax = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$tokens,[ref]$errors)
    if (@($errors).Count) { throw 'The read-only verifier has parser errors.' }
    $commands = @($syntax.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
    if (@($commands | Where-Object { $_ -match '^(Set|Add|Remove|New|Start|Stop|Restart|Enable|Disable|Export|Connect)-' -or $_ -in @('Invoke-Expression','Invoke-Command','Invoke-WebRequest','Invoke-RestMethod') }).Count) { throw 'A mutation, sign-in or network command is outside this local read-only verifier.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; StagingIdleApplicationAnchorSsoAndExactOuRequired = $true; NativeExclusionsPreserved = $true; RawNamesAndFixtureNotReturned = $true; SuspendedMaintenanceReported = $true; MutationSignInAndNetworkCommandsAbsent = $true; TenantOrGuestAccess = $false }
    return
}

try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256,$ExpectedComputerOuSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Explicit reviewed member, domain and OU hashes are required.' } }
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -ge 4 -or (Get-LeafConnectConfigurationHash $env:COMPUTERNAME) -cne $ExpectedComputerSha256 -or (Get-LeafConnectConfigurationHash $system.Domain) -cne $ExpectedDomainSha256) { throw 'The verifier is restricted to the exact reviewed non-DC domain member.' }
    $service = Get-Service -Name ADSync -ErrorAction Stop
    if ($service.Status -ne 'Running') { throw 'The installed sync service must already be running; it will not be started.' }
    $null = Import-Module (Join-Path $env:ProgramFiles 'Microsoft Azure AD Sync\Bin\ADSync\ADSync.psd1') -ErrorAction Stop -WarningAction SilentlyContinue
    $scheduler = Get-ADSyncScheduler -ErrorAction Stop
    $authentication = Get-ADSyncEntraConnectorCredential -ErrorAction Stop
    $identityType = [string]$authentication.ConnectorIdentityType
    $authentication = $null
    $globals = Get-ADSyncGlobalSettings -ErrorAction Stop
    $connectors = @(Get-ADSyncConnector -ErrorAction Stop)
    $running = @(Get-ADSyncConnectorRunStatus -ErrorAction Stop)
    $projection = Get-LeafConnectConfigurationProjection $scheduler $identityType $globals.Parameters $connectors $running.Count $ExpectedComputerOuSha256 $ExpectedSeamlessSsoEnabled
    $projection.exactNonDcMemberAndDomainVerified = $true
    $projection.syncServiceAlreadyRunning = $true
    'LEAFIT_CONNECT_CONFIGURATION_TEST=' + ($projection | ConvertTo-Json -Depth 8 -Compress)
} catch {
    'LEAFIT_CONNECT_CONFIGURATION_TEST=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorCommand = [string]$_.InvocationInfo.MyCommand.Name; errorLine = $_.InvocationInfo.ScriptLineNumber; mutationRequests = 0 } | ConvertTo-Json -Compress)
    exit 1
} finally {
    $authentication = $null
    $globals = $null
    $connectors = $null
}