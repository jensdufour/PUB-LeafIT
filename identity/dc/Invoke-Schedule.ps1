[CmdletBinding()]
param(
    [ValidateSet('Start', 'Stop')]
    [string]$Action,
    [string]$TenantId,
    [string]$SubscriptionId,
    [string]$ResourceGroupName,
    [ValidatePattern('^vm-[a-z0-9-]+-dc1$')]
    [string]$VmName1,
    [ValidatePattern('^vm-[a-z0-9-]+-dc2$')]
    [string]$VmName2,
    [ValidatePattern('^(?:vm-[a-z0-9-]+-sync)?$')]
    [string]$SyncVmName = '',
    [switch]$Manual,
    [switch]$OperatorApproved,
    [switch]$Preview,
    [switch]$CheckOnly
)

$ErrorActionPreference = 'Stop'

function Test-ScheduleWindow {
    param([string]$Operation, [datetimeoffset]$UtcTime)
    $local = [TimeZoneInfo]::ConvertTime($UtcTime, [TimeZoneInfo]::FindSystemTimeZoneById('Romance Standard Time'))
    if ($local.DayOfWeek -in @([DayOfWeek]::Saturday, [DayOfWeek]::Sunday)) { return $false }
    switch ($Operation) {
        'Start' { return $local.Hour -eq 6 }
        'Stop' { return $local.Hour -eq 18 }
    }
    return $false
}

function Get-ScheduledIdentityVmOrder {
    param([string]$FirstDc, [string]$SecondDc, [string]$SyncVm, [ValidateSet('Start','Stop')][string]$Operation)
    if ($FirstDc -cnotmatch '^vm-[a-z0-9-]+-dc1$' -or $SecondDc -cne ($FirstDc -creplace '-dc1$','-dc2')) { throw 'The two exact paired DC names are required.' }
    if ($SyncVm -and $SyncVm -cne ($FirstDc -creplace '-dc1$','-sync')) { throw 'The optional sync VM must be the exact identity member paired with these DCs.' }
    $names = @($FirstDc,$SecondDc)
    if ($SyncVm) { $names += $SyncVm }
    if ($Operation -ceq 'Stop') { [array]::Reverse($names) }
    return $names
}

function Assert-ManualIdentityPowerRequest {
    param([string]$Operation, [bool]$ManualRequested, [bool]$Approved, [bool]$PreviewRequested)
    if ($ManualRequested -and ($Operation -cne 'Start' -or (-not $PreviewRequested -and -not $Approved))) { throw 'Manual identity power supports only explicitly approved Start or read-only Start preview.' }
    if (-not $ManualRequested -and ($Approved -or $PreviewRequested)) { throw 'Manual approval/preview cannot alter scheduled execution.' }
}

function Get-ManualDcReadinessScript {
    return @'
param([string]$ExpectedComputerSha256,[string]$ExpectedDomainSha256)
$ErrorActionPreference = 'Stop'
try {
    function Get-ReadinessHash {
        param([string]$Text)
        $algorithm = [Security.Cryptography.SHA256]::Create()
        try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-','') } finally { $algorithm.Dispose() }
    }
    if ($ExpectedComputerSha256 -cnotmatch '^[A-F0-9]{64}$' -or $ExpectedDomainSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'Exact expected DC/domain digests are required.' }
    $system = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop
    if (-not $system.PartOfDomain -or $system.DomainRole -lt 4 -or (Get-ReadinessHash $env:COMPUTERNAME) -cne $ExpectedComputerSha256 -or (Get-ReadinessHash $system.Domain) -cne $ExpectedDomainSha256) { throw 'The exact original DC/domain differs.' }
    $services = @(Get-Service -Name NTDS,DNS,Netlogon,ADWS -ErrorAction Stop)
    if ($services.Count -ne 4 -or @($services | Where-Object { $_.Status -ne 'Running' }).Count) { throw 'The original AD/DNS services are not ready.' }
    $null = Import-Module ActiveDirectory -ErrorAction Stop -WarningAction SilentlyContinue
    $domain = Get-ADDomain -Server $env:COMPUTERNAME -ErrorAction Stop
    if ((Get-ReadinessHash $domain.DNSRoot) -cne $ExpectedDomainSha256) { throw 'The native local directory domain read differs.' }
    $records = @(Resolve-DnsName -Name ('_ldap._tcp.dc._msdcs.' + $domain.DNSRoot) -Type SRV -Server 127.0.0.1 -DnsOnly -ErrorAction Stop | Where-Object { $_.Type -eq 'SRV' })
    if (-not $records.Count) { throw 'The local AD DNS SRV lookup is not ready.' }
    'LEAFIT_MANUAL_DC_READY=' + (@{status='ExactDcAdAndDnsReady';directoryOrConfigurationWrites=0} | ConvertTo-Json -Compress)
} catch {
    'LEAFIT_MANUAL_DC_READY=' + (@{status='Stopped';errorType=$_.Exception.GetType().Name;errorLine=$_.InvocationInfo.ScriptLineNumber;directoryOrConfigurationWrites=0} | ConvertTo-Json -Compress)
    exit 1
}
'@
}

if ($CheckOnly) {
    foreach ($case in @(
        @{ operation = 'Start'; time = '2026-01-05T05:00:00Z'; expected = $true },
        @{ operation = 'Start'; time = '2026-07-06T04:00:00Z'; expected = $true },
        @{ operation = 'Start'; time = '2026-07-06T05:00:00Z'; expected = $false },
        @{ operation = 'Start'; time = '2026-07-05T04:00:00Z'; expected = $false },
        @{ operation = 'Stop'; time = '2026-07-06T16:00:00Z'; expected = $true },
        @{ operation = 'Stop'; time = '2026-01-05T17:00:00Z'; expected = $true },
        @{ operation = 'Stop'; time = '2026-07-05T16:00:00Z'; expected = $false },
        @{ operation = 'Start'; time = '2026-10-26T05:00:00Z'; expected = $true }
    )) {
        if ((Test-ScheduleWindow $case.operation ([datetimeoffset]$case.time)) -ne $case.expected) { throw 'Schedule guard check failed.' }
    }
    foreach ($operation in @('Start','Stop')) {
        $dcOnly = @(Get-ScheduledIdentityVmOrder 'vm-example-dc1' 'vm-example-dc2' '' $operation)
        $withSync = @(Get-ScheduledIdentityVmOrder 'vm-example-dc1' 'vm-example-dc2' 'vm-example-sync' $operation)
        $expected = if ($operation -ceq 'Start') { 'vm-example-dc1,vm-example-dc2,vm-example-sync' } else { 'vm-example-sync,vm-example-dc2,vm-example-dc1' }
        if ($dcOnly.Count -ne 2 -or $withSync.Count -ne 3 -or ($withSync -join ',') -cne $expected) { throw 'DC compatibility or ordered sync-member power control failed.' }
    }
    foreach ($invalid in @('vm-other-sync','vm-example-dc1','vm-example-dc2','vm-example-unrelated')) {
        $rejected = $false
        try { $null = Get-ScheduledIdentityVmOrder 'vm-example-dc1' 'vm-example-dc2' $invalid 'Start' } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unrelated or duplicate optional VM was accepted.' }
    }
    Assert-ManualIdentityPowerRequest 'Start' $true $true $false
    Assert-ManualIdentityPowerRequest 'Start' $true $false $true
    foreach ($case in @(@{operation='Stop';manual=$true;approved=$true;preview=$false},@{operation='Start';manual=$true;approved=$false;preview=$false},@{operation='Start';manual=$false;approved=$true;preview=$false},@{operation='Start';manual=$false;approved=$false;preview=$true})) {
        $rejected = $false; try { Assert-ManualIdentityPowerRequest $case.operation $case.manual $case.approved $case.preview } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unapproved manual start, manual stop or scheduled-mode override escaped refusal.' }
    }
    $lex = $null; $errorsFound = $null
    $readinessAst = [Management.Automation.Language.Parser]::ParseInput((Get-ManualDcReadinessScript),[ref]$lex,[ref]$errorsFound)
    $readinessCommands = @($readinessAst.FindAll({param($node) $node -is [Management.Automation.Language.CommandAst]},$true) | ForEach-Object { $_.GetCommandName() })
    if ($errorsFound.Count -or @($readinessCommands | Where-Object { $_ -match '^(Set-|New-|Remove-|Start-|Stop-|Restart-|Invoke-ADSync|Connect-)' }).Count) { throw 'The exact DC readiness guest has a parse error or mutating command.' }
    'PASS: schedule guards reject weekends and out-of-window starts; winter/summer/DST checks pass.'
    'PASS: optional sync VM starts after both DCs and stops before them; DC-only behavior and exact paired names are preserved.'
    'PASS: manual mode is Start-only, needs explicit approval outside preview, and cannot alter scheduled-mode guards.'
    return
}
foreach ($value in @($Action, $TenantId, $SubscriptionId, $ResourceGroupName, $VmName1, $VmName2)) {
    if ([string]::IsNullOrWhiteSpace($value)) { throw 'Explicit action, target, resource group, and two VM names are required.' }
}
foreach ($value in @($TenantId, $SubscriptionId)) {
    $identifier = [guid]::Empty
    if (-not [guid]::TryParse($value, [ref]$identifier) -or $identifier -eq [guid]::Empty) { throw 'Invalid expected target identity.' }
}
$names = @(Get-ScheduledIdentityVmOrder $VmName1 $VmName2 $SyncVmName $Action)
Assert-ManualIdentityPowerRequest $Action $Manual.IsPresent $OperatorApproved.IsPresent $Preview.IsPresent
if (-not $Manual -and -not (Test-ScheduleWindow $Action ([datetimeoffset]::UtcNow))) {
    [pscustomobject]@{ Action = $Action; Skipped = $true; Reason = 'OutsideScheduleWindow' }
    return
}
if ($Manual) {
    $repo = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    . (Join-Path $repo 'identity/Target.ps1')
    $settings = Read-LeafPrivateTarget $repo
    $context = Get-AzContext
    Assert-LeafTargetContext $settings $context
    if ($TenantId -ine $settings.TARGET_TENANT_ID -or $SubscriptionId -ine $settings.TARGET_SUBSCRIPTION_ID -or $context.Account.Type -cne 'User') { throw 'Manual start requires the existing exact target user session; no sign-in or context switch.' }
    $naming = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $repo '.env'))) {
        $entry = [regex]::Match($line,'^\s*(?<key>TARGET_(?:LOCATION|REGION_CODE|INSTANCE|AD_DOMAIN_NAME))\s*=\s*(?<value>.*)$')
        if ($entry.Success) { $key = $entry.Groups['key'].Value; if ($naming.ContainsKey($key)) { throw 'A private identity naming input is duplicated.' }; $naming[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34,[char]39) }
    }
    if ($naming.TARGET_LOCATION -cne 'swedencentral' -or $naming.TARGET_REGION_CODE -cne 'swc' -or $naming.TARGET_INSTANCE -cnotmatch '^\d{1,3}$' -or $naming.TARGET_AD_DOMAIN_NAME -cnotmatch '^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$') { throw 'The selected identity region/domain/naming inputs differ.' }
    $prefix = 'vm-identity-' + $naming.TARGET_REGION_CODE + '-' + $naming.TARGET_INSTANCE
    if ($ResourceGroupName -cne ('rg-identity-' + $naming.TARGET_REGION_CODE + '-' + $naming.TARGET_INSTANCE) -or $VmName1 -cne ($prefix + '-dc1') -or $VmName2 -cne ($prefix + '-dc2') -or $SyncVmName -cne ($prefix + '-sync')) { throw 'Manual start is limited to the exact two existing target DCs and paired sync VM.' }
    $manualDefinitions = @{}
    foreach ($name in $names) {
        $definition = Get-AzVM -ResourceGroupName $ResourceGroupName -Name $name -DefaultProfile $context -ErrorAction Stop
        $expectedId = '/subscriptions/' + $settings.TARGET_SUBSCRIPTION_ID + '/resourceGroups/' + $ResourceGroupName + '/providers/Microsoft.Compute/virtualMachines/' + $name
        if ($definition.Id -ine $expectedId -or -not $definition.VmId -or $definition.Tags['workload'] -cne 'identity' -or $definition.Tags['managed-by'] -cne 'bicep') { throw 'An existing identity VM instance or repository owner differs; no adoption or creation.' }
        $manualDefinitions[$name] = $definition
    }
} else {
    Disable-AzContextAutosave -Scope Process | Out-Null
    $connection = Connect-AzAccount -Identity -Tenant $TenantId -Subscription $SubscriptionId
    $context = $connection.Context
}
if ($context.Tenant.Id -ne $TenantId -or $context.Subscription.Id -ne $SubscriptionId) { throw 'Managed identity target mismatch.' }
$failed = 0
$powerWrites = 0
foreach ($name in $names) {
    if ($Action -ceq 'Start' -and $name -ceq $SyncVmName -and $failed) {
        [pscustomobject]@{ Action = $Action; Succeeded = $false; Reason = 'DomainControllerStartFailedSyncSkipped' }
        continue
    }
    try {
        if ($Manual) { Assert-LeafTargetContext $settings (Get-AzContext) }
        if ($Manual -and -not $Preview -and $name -ceq $SyncVmName) {
            foreach ($dcName in @($VmName1,$VmName2)) {
                $computerHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(([string]$manualDefinitions[$dcName].OSProfile.ComputerName).Trim().ToLowerInvariant())))
                $domainHash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($naming.TARGET_AD_DOMAIN_NAME.Trim().ToLowerInvariant())))
                $reply = Invoke-AzVMRunCommand -ResourceGroupName $ResourceGroupName -VMName $dcName -CommandId RunPowerShellScript -ScriptString (Get-ManualDcReadinessScript) -Parameter @{ExpectedComputerSha256=$computerHash;ExpectedDomainSha256=$domainHash} -DefaultProfile $context -ErrorAction Stop
                $text = @($reply.Value | ForEach-Object { $_.Message }) -join "`n"
                $markers = [regex]::Matches($text,'(?m)^LEAFIT_MANUAL_DC_READY=(?<json>\{[^\r\n]*\})\s*$')
                if ($markers.Count -ne 1) { throw 'The exact read-only DC readiness marker is missing; sync start is blocked.' }
                $ready = $markers[0].Groups['json'].Value | ConvertFrom-Json -ErrorAction Stop
                if ($ready.status -cne 'ExactDcAdAndDnsReady' -or $ready.directoryOrConfigurationWrites -ne 0) { throw 'A DC has not passed native AD/DNS readiness; sync start is blocked without repair or replay.' }
            }
        }
        $vm = Get-AzVM -ResourceGroupName $ResourceGroupName -Name $name -Status -DefaultProfile $context
        $power = @($vm.Statuses | Where-Object Code -like 'PowerState/*' | ForEach-Object Code)
        if ($power.Count -ne 1) { throw 'VM power state is unknown.' }
        switch ($Action) {
            'Start' {
                if ($power[0] -in @('PowerState/deallocated', 'PowerState/stopped')) {
                    if (-not $Preview) { Start-AzVM -ResourceGroupName $ResourceGroupName -Name $name -DefaultProfile $context -ErrorAction Stop | Out-Null; $powerWrites++ }
                } elseif ($power[0] -ne 'PowerState/running') { throw 'VM is in a transitional state.' }
            }
            'Stop' {
                if ($power[0] -in @('PowerState/running', 'PowerState/stopped')) {
                    Stop-AzVM -ResourceGroupName $ResourceGroupName -Name $name -Force -DefaultProfile $context | Out-Null
                } elseif ($power[0] -ne 'PowerState/deallocated') { throw 'VM is in a transitional state.' }
            }
        }
        if ($Manual -and -not $Preview) {
            $readback = Get-AzVM -ResourceGroupName $ResourceGroupName -Name $name -Status -DefaultProfile $context -ErrorAction Stop
            if (@($readback.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1) { throw 'The native start has no verified running readback; do not replay.' }
        }
        [pscustomobject]@{ Action = $Action; Succeeded = $true }
    } catch {
        $failed++
        [pscustomobject]@{ Action = $Action; Succeeded = $false; ErrorType = $_.Exception.GetType().Name }
        if ($Action -ceq 'Stop' -and $name -ceq $SyncVmName) { break }
    }
}
    if ($failed) { throw 'One or more owned identity VM operations failed; operator review required. No automatic AD repair attempted.' }
if ($Manual) { [pscustomobject]@{ Status = if ($Preview) { 'ManualStartPreview' } elseif ($powerWrites) { 'ManualIdentityStartVerified' } else { 'NoChange' }; PowerWrites = $powerWrites; ExactExistingVmCount = $names.Count; BothDcAdAndDnsReadinessVerified = -not $Preview; ScheduleOrSyncSettingsChanged = $false } }