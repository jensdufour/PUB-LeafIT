#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Inspect','Refresh','CheckOnly')][string]$Mode = 'Inspect',
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256
)

$ErrorActionPreference = 'Stop'

function Get-LeafDiscoveryHash {
    param([string]$Text)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function Get-LeafDiscoveryAction {
    param([bool]$DomainMember, [bool]$ServiceRunning, [bool]$TrustKnown, [bool]$TrustValid, [string]$RequestedMode)
    if (-not $DomainMember -or -not $ServiceRunning -or -not $TrustKnown) { throw 'The exact running domain-member service and known trust state are required.' }
    if ($RequestedMode -ceq 'Refresh' -and -not $TrustValid) { return 'RestartNetlogon' }
    return 'None'
}

if ($Mode -ceq 'CheckOnly') {
    if ((Get-LeafDiscoveryAction $true $true $true $false 'Refresh') -cne 'RestartNetlogon' -or (Get-LeafDiscoveryAction $true $true $true $true 'Refresh') -cne 'None' -or (Get-LeafDiscoveryAction $true $true $true $false 'Inspect') -cne 'None') { throw 'Only a known failed secure channel may request the one-service refresh.' }
    foreach ($kind in @('NotDomainMember','ServiceStopped','TrustUnknown')) {
        $rejected = $false
        try { $null = Get-LeafDiscoveryAction ($kind -cne 'NotDomainMember') ($kind -cne 'ServiceStopped') ($kind -cne 'TrustUnknown') $false 'Refresh' } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unverified or stopped service state was accepted.' }
    }
    $tokens = $null; $errors = $null
    $syntax = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$tokens,[ref]$errors)
    if (@($errors).Count) { throw 'The guest refresh script has parser errors.' }
    $commands = @($syntax.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
    if (@($commands | Where-Object { $_ -match '^(Reset|Repair|Add|Remove|Set)-' -or $_ -in @('Restart-Computer','Stop-Computer','Invoke-Expression','Invoke-Command') }).Count) { throw 'A password/account/network/power repair command is outside the one-service refresh.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ExactKnownFailedTrustRequired = $true; HealthyRepeatNoChange = $true; InspectHasNoServiceAction = $true; PasswordRejoinFirewallAndRebootCommandsAbsent = $true; TenantOrGuestAccess = $false }
    return
}

$restartAttempted = $false
$restartCompleted = $false
try {
    foreach ($hash in @($ExpectedComputerSha256,$ExpectedDomainSha256)) { if ($hash -cnotmatch '^[A-F0-9]{64}$') { throw 'Explicit reviewed target hashes are required.' } }
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if ($system.DomainRole -ge 4 -or (Get-LeafDiscoveryHash $env:COMPUTERNAME) -cne $ExpectedComputerSha256 -or (Get-LeafDiscoveryHash $system.Domain) -cne $ExpectedDomainSha256) { throw 'The refresh is restricted to the exact non-DC Connect member.' }
    $service = Get-Service -Name Netlogon -ErrorAction Stop
    $before = Test-ComputerSecureChannel -ErrorAction Stop
    $action = Get-LeafDiscoveryAction $system.PartOfDomain ($service.Status -eq 'Running') $true $before $Mode
    if ($action -ceq 'RestartNetlogon') {
        $restartAttempted = $true
        Restart-Service -Name Netlogon -ErrorAction Stop
        $restartCompleted = $true
    }
    $after = Test-ComputerSecureChannel -ErrorAction Stop
    $queryOutput = & nltest.exe ('/sc_query:' + $system.Domain) 2>&1
    $queryExitCode = $LASTEXITCODE
    $statusMatches = [regex]::Matches(($queryOutput -join "`n"),'(?m)(?:Status\s*=|status\s*=)\s*(?<status>[0-9]+)')
    $codes = @($statusMatches | ForEach-Object { [int]$_.Groups['status'].Value } | Sort-Object -Unique)
    $queryOutput = $null
    $serviceRunning = (Get-Service -Name Netlogon -ErrorAction Stop).Status -eq 'Running'
    'LEAFIT_DISCOVERY_REFRESH=' + (@{ status = 'Inspected'; mode = $Mode; exactNonDcMemberVerified = $true; secureChannelBefore = $before; secureChannelAfter = $after; restartAttempted = $restartAttempted; restartCompleted = $restartCompleted; netlogonRunning = $serviceRunning; netlogonQueryExitCode = $queryExitCode; netlogonStatusCodes = $codes; serviceRestartRequests = [int]$restartAttempted; passwordResetRejoinFirewallDnsAndRebootCommandsUsed = $false; actualWizardSuccessVerified = $false } | ConvertTo-Json -Depth 8 -Compress)
} catch {
    'LEAFIT_DISCOVERY_REFRESH=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorCommand = [string]$_.InvocationInfo.MyCommand.Name; errorLine = $_.InvocationInfo.ScriptLineNumber; restartAttempted = $restartAttempted; restartCompleted = $restartCompleted; passwordResetRejoinFirewallDnsAndRebootCommandsUsed = $false } | ConvertTo-Json -Compress)
    exit 1
}