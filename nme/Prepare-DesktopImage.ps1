#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly, [switch]$Apply, [switch]$RetrySysprep, [switch]$StartPreparedClone, [switch]$SourceImage, [ValidateSet(1,2)][int]$ImageGeneration = 1, [ValidateSet('base','m365')][string]$Image = 'base')

$ErrorActionPreference = 'Stop'
if (($CheckOnly -and ($Apply -or $RetrySysprep -or $StartPreparedClone)) -or ($RetrySysprep -and (-not $Apply -or $StartPreparedClone))) { throw 'Choose offline checks, preparation preview, one-time Sysprep retry, or the separate prepared-clone runtime start.' }
if ($SourceImage -and ($ImageGeneration -ne 2 -or $RetrySysprep -or $StartPreparedClone)) { throw 'Source preparation is limited to the clean source-only generation and never runs Sysprep or the clone-start assist.' }
$repo = Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'identity/Target.ps1')
. (Join-Path $PSScriptRoot 'RestApi.ps1')

function Assert-LeafImagePreparationState {
    param([int]$ProtectionStatus, [int]$ConversionStatus, [bool]$DomainJoined, [bool]$EntraJoined, [int]$PolicyCount)
    if ($ProtectionStatus -ne 0 -or $ConversionStatus -notin @(0,1,2,3,4,5) -or $DomainJoined -or $EntraJoined -or $PolicyCount -ne 0) { throw 'Only the unprotected workgroup image OS volume without FVE policy may be prepared; no active encryption control may be bypassed.' }
}

function Assert-LeafPreparedCloneStart {
    param($Receipt, $Job, [string]$Binding, [string]$CloneId)
    $knownAgentFailure = $Job.jobStatus -ceq 'Failed' -and $Job.failureKind -ceq 'VmAgentUnavailableOnStoppedPreparedClone'
    if ($Receipt.bindingSha256 -cne $Binding -or $Receipt.cloneId -ine $CloneId -or $Receipt.nativeJobId -ne $Job.id -or ($Job.jobStatus -cne 'Running' -and -not $knownAgentFailure) -or $Job.jobRunMode -cne 'Restart' -or $Receipt.lastResult.FullyDecrypted -cne $true -or $Receipt.lastResult.KnownFailedSysprepRestarted -cne $true -or $Receipt.lastResult.RecoveryKeyRead -cne $false -or $Receipt.lastResult.EncryptionPolicyChanged -cne $false) { throw 'Only the exact prepared clone in the same resumed capture or its diagnosed VM-agent prerequisite failure can receive the one-time runtime start assist.' }
}

function Get-LeafImagePreparationSource {
    return @'
param([string]$ApplyPreparation,[string]$RetryKnownSysprep,[string]$CaptureNotBeforeUtc)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$apply = $ApplyPreparation -ceq 'True'
$retry = $RetryKnownSysprep -ceq 'True'
$domainJoined = [bool](Get-CimInstance -ClassName Win32_ComputerSystem).PartOfDomain
$entraJoined = Test-Path -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\CloudDomainJoin\JoinInfo'
$fve = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\FVE' -ErrorAction SilentlyContinue
$policyCount = @($fve.PSObject.Properties | Where-Object { $_.Name -notmatch '^PS' }).Count
$volumes = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='" + $env:SystemDrive + "'"))
if ($volumes.Count -ne 1) { throw 'ImageVolumeAmbiguous' }
$volume = $volumes[0]
$conversion = Invoke-CimMethod -InputObject $volume -MethodName GetConversionStatus
$protection = Invoke-CimMethod -InputObject $volume -MethodName GetProtectionStatus
if ($conversion.ReturnValue -ne 0 -or $protection.ReturnValue -ne 0 -or $protection.ProtectionStatus -ne 0 -or $domainJoined -or $entraJoined -or $policyCount -ne 0) { throw 'ProtectedJoinedPolicyManagedOrUnknownVolume' }
$before = [int]$conversion.ConversionStatus
$decryptRequested = $false
$sysprepRestarted = $false
if ($apply -and $before -in @(1,2,4)) {
    $result = Invoke-CimMethod -InputObject $volume -MethodName Decrypt
    if ($result.ReturnValue -ne 0) { throw 'ImageVolumeDecryptionRejected' }
    $decryptRequested = $true
}
$conversion = Invoke-CimMethod -InputObject $volume -MethodName GetConversionStatus
if ($conversion.ReturnValue -ne 0) { throw 'ImageVolumeReadbackFailed' }
if ($apply -and $retry -and $conversion.ConversionStatus -eq 0) {
    $logPath = Join-Path $env:windir 'System32\Sysprep\Panther\setuperr.log'
    if (-not (Test-Path -LiteralPath $logPath -PathType Leaf)) { throw 'NoKnownCurrentSysprepFailure' }
    $log = Get-Item -LiteralPath $logPath
    $minimumTime = [datetimeoffset]::Parse($CaptureNotBeforeUtc)
    $text = (Get-Content -LiteralPath $logPath -Tail 100) -join "`n"
    if ([datetimeoffset]$log.LastWriteTimeUtc -lt $minimumTime.AddMinutes(-1) -or $text -notmatch '(?i)0x80310039' -or $text -match '(?i)AppxSysprep|not provisioned for all users') { throw 'NoKnownCurrentBitlockerOnlyFailure' }
    $sysprepPath = Join-Path $env:windir 'System32\Sysprep\sysprep.exe'
    $processes = @(Get-Process -Name sysprep -ErrorAction SilentlyContinue)
    foreach ($process in $processes) {
        if ($process.Path -ine $sysprepPath -or [datetimeoffset]$process.StartTime.ToUniversalTime() -lt $minimumTime.AddMinutes(-1) -or [datetimeoffset]$log.LastWriteTimeUtc -lt [datetimeoffset]$process.StartTime.ToUniversalTime()) { throw 'UnexpectedSysprepProcess' }
    }
    foreach ($process in $processes) { Stop-Process -Id $process.Id -Force -ErrorAction Stop }
    $started = Start-Process -FilePath $sysprepPath -ArgumentList @('/generalize','/oobe','/shutdown','/quiet','/mode:vm') -PassThru -ErrorAction Stop
    $sysprepRestarted = [bool]$started
    $text = $null
}
[ordered]@{ LeafImagePreparation = $true; PreviewOnly = -not $apply; OriginalProtectionStatus = [int]$protection.ProtectionStatus; OriginalConversionStatus = $before; ConversionStatus = [int]$conversion.ConversionStatus; EncryptionPercentage = [int]$conversion.EncryptionPercentage; FullyDecrypted = $conversion.ConversionStatus -eq 0; DomainJoined = $domainJoined; EntraJoined = $entraJoined; FvePolicyCount = $policyCount; DecryptionRequested = $decryptRequested; KnownFailedSysprepRestarted = $sysprepRestarted; RecoveryKeyRead = $false; EncryptionPolicyChanged = $false; RawLogTextReturned = $false } | ConvertTo-Json -Compress
'@
}

if ($CheckOnly) {
    Assert-LeafImagePreparationState 0 1 $false $false 0
    Assert-LeafImagePreparationState 0 0 $false $false 0
    foreach ($kind in @('Protected','Unknown','Domain','Entra','Policy')) {
        $protection = 0
        $conversion = 1
        $domain = $false
        $entra = $false
        $policies = 0
        switch ($kind) {
            Protected { $protection = 1 }
            Unknown { $conversion = -1 }
            Domain { $domain = $true }
            Entra { $entra = $true }
            Policy { $policies = 1 }
        }
        $rejected = $false
        try { Assert-LeafImagePreparationState $protection $conversion $domain $entra $policies } catch { $rejected = $true }
        if (-not $rejected) { throw 'Protected, joined, policy-managed or unknown guest encryption was accepted.' }
    }
    $source = Get-LeafImagePreparationSource
    $tokens = $null
    $syntax = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$syntax)
    $methods = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-CimMethod' },$true))
    if ($syntax.Count -or @($methods | Where-Object { $_.Extent.Text -notmatch '-MethodName (?:GetConversionStatus|GetProtectionStatus|Decrypt)\b' }).Count -or $source -match 'GetKeyProtector|RecoveryPassword|DisableKeyProtector|Set-ItemProperty|Remove-Item|Invoke-WebRequest|Get-BitLockerVolume|Disable-BitLocker') { throw 'The image preparation source exceeds its exact OS-volume preparation boundary.' }
    if ($source.IndexOf('$protection.ProtectionStatus -ne 0') -gt $source.IndexOf('-MethodName Decrypt')) { throw 'Unprotected-volume validation must precede decryption.' }
    $cloneId = '/subscriptions/fixture/resourceGroups/fixture/providers/Microsoft.Compute/virtualMachines/fixture-clone'
    $job = @{ id = 1; jobStatus = 'Running'; jobRunMode = 'Restart' }
    $receipt = @{ bindingSha256 = 'SyntheticBinding'; cloneId = $cloneId; nativeJobId = 1; lastResult = @{ FullyDecrypted = $true; KnownFailedSysprepRestarted = $true; RecoveryKeyRead = $false; EncryptionPolicyChanged = $false } }
    Assert-LeafPreparedCloneStart $receipt $job 'SyntheticBinding' $cloneId
    Assert-LeafPreparedCloneStart $receipt @{ id = 1; jobStatus = 'Failed'; jobRunMode = 'Restart'; failureKind = 'VmAgentUnavailableOnStoppedPreparedClone' } 'SyntheticBinding' $cloneId
    foreach ($kind in @('WrongClone','WrongJob','NotRestart','NotPrepared','UnrelatedFailure')) {
        $invalid = $receipt | ConvertTo-Json -Depth 8 | ConvertFrom-Json -AsHashtable
        $invalidJob = $job.Clone()
        switch ($kind) {
            WrongClone { $invalid.cloneId += '-other' }
            WrongJob { $invalidJob.id = 2 }
            NotRestart { $invalidJob.jobRunMode = 'Default' }
            NotPrepared { $invalid.lastResult.FullyDecrypted = $false }
            UnrelatedFailure { $invalidJob.jobStatus = 'Failed'; $invalidJob.failureKind = 'UnrelatedFailure' }
        }
        $rejected = $false
        try { Assert-LeafPreparedCloneStart $invalid $invalidJob 'SyntheticBinding' $cloneId } catch { $rejected = $true }
        if (-not $rejected) { throw 'An unowned or unprepared runtime clone start was accepted.' }
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; ProtectedJoinedPolicyOrUnknownVolumesRejected = $true; ExactOsVolumeMethodsOnly = $true; NoRecoveryKeyOrPolicyOperations = $true; SysprepRetryRequiresCurrentKnownBitlockerFailure = $true; RuntimeStartRequiresExactPreparedResumedClone = $true; CloudCallsMade = $false }
    return
}

$settings = Read-LeafPrivateTarget $repo
Assert-LeafTargetContext $settings (Get-AzContext)
$documentPrefix = if ($ImageGeneration -eq 1) { 'desktop-images' } else { 'desktop-images-g2' }
$journal = Get-Content -LiteralPath (Join-Path $repo ('private/avd/' + $documentPrefix + '-state.json')) -Raw | ConvertFrom-Json -AsHashtable -Depth 50 -DateKind String
$plan = (Get-Content -LiteralPath (Join-Path $repo ('private/avd/' + $documentPrefix + '-plan.json')) -Raw | ConvertFrom-Json -AsHashtable -Depth 45 -DateKind String).plan
$definition = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'desktop-images.json') -Raw | ConvertFrom-Json -AsHashtable
if ($ImageGeneration -eq 2) { $definition.tags['source-key'] += '.g2' }
$specifications = @($plan.images | Where-Object { $_.logicalKey -ceq $Image })
$entry = $journal.images[$Image]
if ($specifications.Count -ne 1 -or -not $entry -or $entry.vmId -ine $specifications[0].vmId) { throw 'The image preparation request is not the exact journal-owned image.' }
$jobId = if (-not $SourceImage -and $entry.captureJobId) { $entry.captureJobId } else { $entry.jobId }
$intent = if (-not $SourceImage -and $entry.captureIntendedUtc) { $entry.captureIntendedUtc } else { $entry.intendedUtc }
if ($SourceImage -and ($entry.sourceOnlyRequested -cne $true -or $entry.captureIntendedUtc -or $entry.captureJobId)) { throw 'Only the exact completed source-only VM with no prior capture may enter source preparation.' }
if (($jobId -isnot [int] -and $jobId -isnot [long]) -or $jobId -le 0 -or -not $intent) { throw 'A known active native image job is required.' }
$sourceIds = @($plan.images | ForEach-Object { $_.vmId })
$clones = @(Get-AzVM -ResourceGroupName $plan.resourceGroupName -ErrorAction Stop | Where-Object { $_.Tags['source-key'] -ceq $definition.tags['source-key'] -and $(if ($SourceImage) { $_.Id -ieq $entry.vmId } else { $_.Id -notin $sourceIds }) })
if ($clones.Count -ne 1) { throw 'The current owned capture clone is missing or ambiguous.' }
$vmResponse = Invoke-AzRestMethod -Method GET -Path ($clones[0].Id + '?api-version=2024-07-01') -ErrorAction Stop
if ($vmResponse.StatusCode -ne 200) { throw 'The exact clone metadata cannot be read.' }
$vm = $vmResponse.Content | ConvertFrom-Json -AsHashtable -Depth 40 -DateKind String
if (-not $vm.properties.timeCreated -or [datetimeoffset]::Parse($vm.properties.timeCreated) -lt [datetimeoffset]::Parse($intent).AddMinutes(-1) -or $vm.location -cne $plan.location -or $vm.properties.securityProfile.securityType -cne 'TrustedLaunch' -or $vm.properties.securityProfile.uefiSettings.secureBootEnabled -cne $true -or $vm.properties.securityProfile.uefiSettings.vTpmEnabled -cne $true) { throw 'The fresh clone does not retain the exact capture time, region and Trusted Launch protections.' }
$diskResponse = Invoke-AzRestMethod -Method GET -Path ($vm.properties.storageProfile.osDisk.managedDisk.id + '?api-version=2024-03-02') -ErrorAction Stop
if ($diskResponse.StatusCode -ne 200) { throw 'The current clone OS disk is unreadable.' }
$disk = $diskResponse.Content | ConvertFrom-Json -AsHashtable -Depth 35 -DateKind String
if ($disk.properties.encryption.type -notin @('EncryptionAtRestWithPlatformKey','EncryptionAtRestWithCustomerKey','EncryptionAtRestWithPlatformAndCustomerKeys')) { throw 'Azure managed-disk encryption must remain enabled.' }
$api = $null
$lock = $null
try {
    $api = Get-LeafNmeRestConnection -RepositoryRoot $repo
    $job = Get-LeafNmeImageJob -RepositoryRoot $repo -Connection $api -JobId $jobId
    if ($job.id -ne $jobId -or $(if ($SourceImage) { $job.jobStatus -cne 'Completed' -or $job.jobType -cne 'CreateDesktopImage' } else { $job.jobStatus -notin @('Running','Failed') })) { throw 'Preparation requires the exact completed source-only job or the diagnosed active/failed native capture.' }
    if ($job.jobStatus -ceq 'Failed') {
        $diagnosis = Get-Content -LiteralPath (Join-Path $repo 'private/avd/desktop-image-sysprep-status.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 20 -DateKind String
        if ($jobId -ne $entry.captureJobId -or $diagnosis.bindingSha256 -cne $journal.bindingSha256 -or $diagnosis.captureJobId -ne $jobId -or $diagnosis.diagnostic.BitLockerErrorMentioned -cne $true -or $diagnosis.diagnostic.OsVolumeProtectionStatus -ne 0 -or '0x80310039' -notin $diagnosis.diagnostic.NativeErrorCodes -or $diagnosis.diagnostic.AppxProvisioningMismatch -cne $false -or $diagnosis.rawGuestLogsReceivedOnDevice -cne $false) { throw 'A failed capture requires its exact fixed BitLocker-only guest diagnosis; no unrelated failed job may be prepared.' }
    }
    $lock = [IO.File]::Open((Join-Path $repo 'private/avd/desktop-image-preparation.lock'),[IO.FileMode]::OpenOrCreate,[IO.FileAccess]::ReadWrite,[IO.FileShare]::None)
    $preparationPrefix = if ($ImageGeneration -eq 1) { 'desktop-image-preparation-' } else { 'desktop-image-preparation-g2-' }
    $path = Join-Path $repo ('private/avd/' + $preparationPrefix + $Image + '.json')
    $receipt = if (Test-Path -LiteralPath $path) { Get-Content -LiteralPath $path -Raw | ConvertFrom-Json -AsHashtable -Depth 25 -DateKind String } else { @{ bindingSha256 = $journal.bindingSha256; image = $Image; nativeJobId = $jobId; cloneId = $clones[0].Id; sourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; sourceImagePreparation = $SourceImage.IsPresent } }
    if ($receipt.bindingSha256 -cne $journal.bindingSha256 -or $receipt.nativeJobId -ne $jobId -or $receipt.cloneId -ine $clones[0].Id) { throw 'An existing preparation receipt belongs to another image or native job.' }
    if ($StartPreparedClone) {
        Assert-LeafPreparedCloneStart $receipt $job $journal.bindingSha256 $clones[0].Id
        $status = Get-AzVM -ResourceGroupName $plan.resourceGroupName -Name $clones[0].Name -Status -ErrorAction Stop
        $running = @($status.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -eq 1
        $stopped = @($status.Statuses | Where-Object { $_.Code -in @('PowerState/stopped','PowerState/deallocated') }).Count -eq 1
        if (-not $running -and -not $stopped) { throw 'The prepared clone is transitioning or unknown; no runtime power request was repeated.' }
        if (-not $Apply) { [pscustomobject]@{ Mode = if ($running) { 'NoChange' } else { 'Preview' }; ExactPreparedResumedCloneVerified = $true; WouldStartTemporaryClone = -not $running; RuntimePowerRequests = 0 }; return }
        if (-not $running) {
            if ($receipt.runtimeStartIntentUtc) { throw 'A temporary-clone runtime start was already attempted; inspect readback instead of replaying it.' }
            $receipt.runtimeStartIntentUtc = [DateTimeOffset]::UtcNow.ToString('o')
            [IO.File]::WriteAllText($path,($receipt | ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
            Assert-LeafTargetContext $settings (Get-AzContext)
            try { $powerResult = Start-AzVM -ResourceGroupName $plan.resourceGroupName -Name $clones[0].Name -ErrorAction Stop }
            catch { throw 'The exact clone runtime start stopped; inspect its retained intent and current power state before any retry.' }
            $null = $powerResult
        }
        $status = Get-AzVM -ResourceGroupName $plan.resourceGroupName -Name $clones[0].Name -Status -ErrorAction Stop
        if (@($status.Statuses | Where-Object { $_.Code -ceq 'PowerState/running' }).Count -ne 1) { throw 'The exact clone runtime start has not converged to Running.' }
        $receipt.runtimeStartVerified = $true
        $receipt.runtimeStartDoesNotDeclareImageAcceptance = $true
        $receipt.finalGeneralizationAndPowerOwner = 'Nerdio'
        [IO.File]::WriteAllText($path,($receipt | ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
        [pscustomobject]@{ Mode = if ($running) { 'NoChange' } else { 'RuntimeStarted' }; ExactPreparedCloneRunningVerified = $true; RuntimePowerRequests = [int](-not $running); SourceVmsDcSchedulesVmDefinitionsAndTenantPoliciesChanged = $false; NativeCaptureStillOwnsFinalGeneralizationAndPower = $true }
        return
    }
    if ($Apply -and $RetrySysprep -and $receipt.sysprepRetryIntentUtc) { throw 'The selected Sysprep retry was already attempted; inspect actual guest/native job state instead of replaying it.' }
    if ($Apply) {
        $receipt.lastPreparationIntentUtc = [DateTimeOffset]::UtcNow.ToString('o')
        if ($RetrySysprep) { $receipt.sysprepRetryIntentUtc = $receipt.lastPreparationIntentUtc }
        [IO.File]::WriteAllText($path,($receipt | ConvertTo-Json -Depth 15),[Text.UTF8Encoding]::new($false))
    }
    try { $native = Invoke-AzVMRunCommand -ResourceGroupName $plan.resourceGroupName -VMName $clones[0].Name -CommandId RunPowerShellScript -ScriptString (Get-LeafImagePreparationSource) -Parameter @{ ApplyPreparation = [string]$Apply.IsPresent; RetryKnownSysprep = [string]$RetrySysprep.IsPresent; CaptureNotBeforeUtc = $intent } -ErrorAction Stop }
    catch { throw 'The selected image preparation request stopped; no raw guest/platform response was displayed. Read the retained receipt before any retry.' }
    $messages = @($native.Value | Where-Object { $_.Code -match 'StdOut' } | ForEach-Object { $_.Message })
    $json = @($messages | ForEach-Object { [regex]::Matches([string]$_,'(?m)^\{[^\r\n]*\}\s*$') } | ForEach-Object { $_.Value })
    if ($json.Count -ne 1) { throw 'The image preparation request returned no unique fixed result; raw output was not displayed.' }
    $result = $json[0] | ConvertFrom-Json -AsHashtable -Depth 10
    Assert-LeafImagePreparationState ([int]$result.OriginalProtectionStatus) ([int]$result.OriginalConversionStatus) ([bool]$result.DomainJoined) ([bool]$result.EntraJoined) ([int]$result.FvePolicyCount)
    if ($result.LeafImagePreparation -cne $true -or $result.RecoveryKeyRead -cne $false -or $result.EncryptionPolicyChanged -cne $false -or $result.RawLogTextReturned -cne $false) { throw 'The image preparation result violates its scope.' }
    $receipt.lastResult = $result
    $receipt.checkedUtc = [DateTimeOffset]::UtcNow.ToString('o')
    $receipt.azureDiskEncryptionAndTrustedLaunchPreserved = $true
    [IO.File]::WriteAllText($path,($receipt | ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    [pscustomobject]@{ Mode = if ($Apply) { 'Preparation' } else { 'Preview' }; Image = $Image; Result = $result; AzureDiskEncryptionSecureBootAndVtpmPreserved = $true; NoRecoveryKeyReadOrTenantPolicyChange = $true }
} finally { if ($lock) { $lock.Dispose() }; if ($api -and $api.AccessToken -is [securestring]) { $api.AccessToken.Dispose() } }