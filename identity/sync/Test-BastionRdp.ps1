#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Inspect','CheckOnly')][string]$Mode='Inspect',
    [string]$ExpectedComputerSha256,
    [string]$ExpectedDomainSha256
)

$ErrorActionPreference='Stop'

function Get-LeafBastionRdpHash {
    param([string]$Text)
    $algorithm=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-','') }
    finally { $algorithm.Dispose() }
}

function Get-LeafBastionRdpProjection {
    param([string]$ServiceStatus,[int]$DenyConnections,[int]$Port,[int]$ListenerCount,[bool]$PolicyBlocksRdp)
    if($ServiceStatus -cnotin @('Running','Stopped','StartPending','StopPending','Paused') -or $DenyConnections -notin @(0,1) -or $Port -lt 1 -or $Port -gt 65535 -or $ListenerCount -lt 0){throw 'The native RDP service/configuration metadata is incomplete.'}
    return [ordered]@{
        status='ReadOnlyExactBastionRdpGuestState'
        rdpServiceRunning=$ServiceStatus -ceq 'Running'
        rdpEnabled=$DenyConnections -eq 0 -and -not$PolicyBlocksRdp
        policyExplicitlyBlocksRdp=$PolicyBlocksRdp
        configuredPort=$Port
        tcp3389ListenerPresent=$Port -eq 3389 -and $ListenerCount -gt 0
        guestReadyForDefaultRdp=$ServiceStatus -ceq 'Running' -and $DenyConnections -eq 0 -and -not$PolicyBlocksRdp -and $Port -eq 3389 -and $ListenerCount -gt 0
        guestConfigurationOrServiceWrites=0
    }
}

if($Mode -ceq 'CheckOnly'){
    $ready=Get-LeafBastionRdpProjection 'Running' 0 3389 1 $false
    if(-not$ready.guestReadyForDefaultRdp){throw 'A native listening RDP guest was not recognized.'}
    foreach($fixture in @(@{service='Stopped';deny=0;port=3389;listeners=0;policy=$false},@{service='Running';deny=1;port=3389;listeners=1;policy=$false},@{service='Running';deny=0;port=3389;listeners=0;policy=$false},@{service='Running';deny=0;port=3390;listeners=1;policy=$false},@{service='Running';deny=0;port=3389;listeners=1;policy=$true})){
        if((Get-LeafBastionRdpProjection $fixture.service $fixture.deny $fixture.port $fixture.listeners $fixture.policy).guestReadyForDefaultRdp){throw 'A stopped, disabled, unbound, custom-port or policy-blocked guest escaped detection.'}
    }
    $tokens=$null;$parseErrors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$tokens,[ref]$parseErrors)
    $commands=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.CommandAst]},$true)|ForEach-Object{$_.GetCommandName()})
    if($parseErrors.Count -or @($commands|Where-Object{$_ -match '^(Set|New|Remove|Add|Start|Stop|Restart|Enable|Disable|Connect|Export)-' -or $_ -cin @('Invoke-Expression','Invoke-WebRequest','Invoke-RestMethod','Invoke-Command')}).Count){throw 'The exact guest RDP inspector contains a parser error or mutation/auth/network writer.'}
    [pscustomobject]@{OfflineChecksPassed=$true;StoppedDisabledUnboundCustomPortAndPolicyBlockedDetected=$true;ConfigurationServicePowerAndAuthWritersAbsent=$true;GuestOrCloudAccess=$false}
    return
}

try {
    foreach($digest in @($ExpectedComputerSha256,$ExpectedDomainSha256)){if($digest -cnotmatch '^[A-F0-9]{64}$'){throw 'Exact expected member/domain digests are required.'}}
    $system=Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if(-not$system.PartOfDomain -or $system.DomainRole -ge 4 -or (Get-LeafBastionRdpHash $env:COMPUTERNAME) -cne $ExpectedComputerSha256 -or (Get-LeafBastionRdpHash $system.Domain) -cne $ExpectedDomainSha256){throw 'The exact original non-DC member/domain differs.'}
    $service=Get-Service -Name TermService -ErrorAction Stop
    $terminal=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -ErrorAction Stop
    $rdp=Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name PortNumber -ErrorAction Stop
    $policyBlocks=$false
    $policyPath='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
    if(Test-Path -LiteralPath $policyPath){$policy=Get-ItemProperty -LiteralPath $policyPath -ErrorAction Stop;if($policy.PSObject.Properties['fDenyTSConnections']){$policyBlocks=[int]$policy.fDenyTSConnections -eq 1}}
    $listeners=@(Get-NetTCPConnection -State Listen -ErrorAction Stop|Where-Object{$_.LocalPort -eq [int]$rdp.PortNumber})
    $result=Get-LeafBastionRdpProjection ([string]$service.Status) ([int]$terminal.fDenyTSConnections) ([int]$rdp.PortNumber) $listeners.Count $policyBlocks
    $allowCount=0;$blockCount=0
    foreach($rule in @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Enabled True -ErrorAction Stop)){
        $filters=@($rule|Get-NetFirewallPortFilter -ErrorAction Stop)
        if(@($filters|Where-Object{[string]$_.Protocol -cin @('TCP','6') -and '3389' -cin @($_.LocalPort)}).Count){if([string]$rule.Action -ceq 'Allow'){$allowCount++}elseif([string]$rule.Action -ceq 'Block'){$blockCount++}}
    }
    $result.explicitEnabledTcp3389FirewallAllows=$allowCount
    $result.explicitEnabledTcp3389FirewallBlocks=$blockCount
    $result.firewallRuleScopeOrCompletePacketAcceptanceNotClaimed=$true
    $result.checkedUtc=[DateTimeOffset]::UtcNow.ToString('o')
    'LEAFIT_BASTION_RDP_STATE='+(ConvertTo-Json -InputObject $result -Depth 5 -Compress)
} catch {
    'LEAFIT_BASTION_RDP_STATE='+(@{status='Stopped';errorType=$_.Exception.GetType().Name;errorLine=$_.InvocationInfo.ScriptLineNumber;guestConfigurationOrServiceWrites=0;rawErrorsOrPrivateValuesReturned=$false}|ConvertTo-Json -Compress)
    exit 1
}