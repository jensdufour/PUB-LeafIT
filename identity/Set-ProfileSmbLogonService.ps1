#requires -Version 7.6
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateSet('Preview', 'Start', 'Restore', 'Verify', 'CheckOnly')][string]$Mode = 'Preview',
    [switch]$OperatorApproved,
    [string]$PreviewSha256,
    [switch]$CheckOnly,
    [switch]$FreshReadRetry,
    [switch]$CaptureRecovery,
    [switch]$AccessDiagnostic,
    [switch]$NativeReadControl,
    [switch]$AfterMetadataRepair,
    [switch]$PreparationRecovery
)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$owner = 'identity.profile-smb-root-acl.secondary-service'
$files = [ordered]@{}
$lock = $null
$runtime = @{ Submissions = 0; ConfigurationWrites = 0; IntentRecorded = $false; NonceSha256 = $null; Check = 0 }

function Get-LeafSmbServiceIdentityHash {
    param([string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { ([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-', '') } finally { $sha.Dispose() }
}

function ConvertFrom-LeafSmbServiceMetadata {
    param([string]$MetadataBase64)
    if (-not $MetadataBase64 -or $MetadataBase64.Length -gt 8192) { throw 'MetadataRejected' }
    $metadata = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($MetadataBase64)) | ConvertFrom-Json -ErrorAction Stop
    $fields = @('Nonce', 'ComputerSha256', 'DomainSha256', 'AdministratorSidSha256', 'AdminGroupSidSha256', 'PilotSidSha256', 'DomainSid', 'AccountName', 'ShareName', 'PrivateIp')
    if ($metadata -isnot [pscustomobject] -or @($metadata.PSObject.Properties).Count -ne $fields.Count -or @($metadata.PSObject.Properties | Where-Object { $_.Name -cnotin $fields -or $_.Value -isnot [string] }).Count) { throw 'MetadataRejected' }
    foreach ($field in @('ComputerSha256', 'DomainSha256', 'AdministratorSidSha256', 'AdminGroupSidSha256', 'PilotSidSha256')) { if ($metadata.$field -cnotmatch '^[A-F0-9]{64}$') { throw 'MetadataRejected' } }
    $address = $null
    if ($metadata.Nonce -cnotmatch '^[a-f0-9]{32}$' -or $metadata.DomainSid -cnotmatch '^S-1-5-21-\d+-\d+-\d+$' -or $metadata.AccountName -cnotmatch '^[a-z0-9]{3,24}$' -or $metadata.ShareName -cne 'profiles' -or -not [Net.IPAddress]::TryParse($metadata.PrivateIp, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $metadata.PrivateIp -cnotmatch '^(10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)') { throw 'MetadataRejected' }
    return $metadata
}

function Get-LeafSmbServiceIsSystem {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    try { return [bool]$identity.IsSystem } finally { $identity.Dispose() }
}

function Get-LeafSmbServiceSnapshot {
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec 5 -ErrorAction Stop
    $service = @(Get-CimInstance -ClassName Win32_Service -Filter "Name='seclogon'" -Property Name, State, StartMode, ProcessId -OperationTimeoutSec 5 -ErrorAction Stop)
    if ($service.Count -ne 1 -or $service[0].Name -cne 'seclogon' -or $computer.PartOfDomain -isnot [bool]) { throw 'NativeServiceRejected' }
    $processHash = $null
    if ($service[0].State -ceq 'Running') {
        $processNumber = 0L
        if (-not [long]::TryParse([string]$service[0].ProcessId, [ref]$processNumber) -or $processNumber -le 0) { throw 'NativeProcessRejected' }
        $processHash = Get-LeafSmbServiceIdentityHash ([string]$processNumber)
    }
    return @{
        computerSha256 = Get-LeafSmbServiceIdentityHash ([string]$computer.Name)
        domainSha256 = Get-LeafSmbServiceIdentityHash ([string]$computer.Domain)
        member = $computer.PartOfDomain -and $computer.DomainRole -in @(1, 3)
        system = Get-LeafSmbServiceIsSystem
        name = $service[0].Name; state = $service[0].State; startupMode = $service[0].StartMode; processSha256 = $processHash
    }
}

function Get-LeafSmbServiceAdapter {
    return @{
        Read = { Get-LeafSmbServiceSnapshot }
        Start = { Start-Service -Name 'seclogon' -ErrorAction Stop }
        Stop = { Stop-Service -Name 'seclogon' -ErrorAction Stop }
    }
}

function Assert-LeafSmbServiceSnapshot {
    param($Snapshot, $Metadata)
    if ($Snapshot -isnot [Collections.IDictionary] -or $Snapshot.name -cne 'seclogon' -or $Snapshot.member -isnot [bool] -or -not $Snapshot.member -or $Snapshot.system -isnot [bool] -or -not $Snapshot.system -or $Snapshot.computerSha256 -cne $Metadata.ComputerSha256 -or $Snapshot.domainSha256 -cne $Metadata.DomainSha256 -or $Snapshot.state -cnotin @('Running', 'Stopped') -or $Snapshot.startupMode -cnotin @('Manual', 'Auto', 'Disabled')) { throw 'NativeIdentityRejected' }
    if (($Snapshot.state -ceq 'Running' -and $Snapshot.processSha256 -cnotmatch '^[A-F0-9]{64}$') -or ($Snapshot.state -ceq 'Stopped' -and $null -ne $Snapshot.processSha256)) { throw 'NativeProcessRejected' }
}

function Invoke-LeafSmbServiceGuest {
    param([string]$Mode, [string]$MetadataBase64, [string]$ExpectedProcessSha256, $Io)
    $result = [ordered]@{ status = 'Refused'; nonce = $null; exactMemberDomainVerified = $false; systemVerified = $false; serviceState = 'Unknown'; startupMode = 'Unknown'; serviceProcessSha256 = $null; configurationWrites = 0; credentialsRead = $false }
    try {
        if ($Mode -cnotin @('Start', 'Restore', 'Verify') -or ($Mode -ceq 'Restore' -and $ExpectedProcessSha256 -cnotmatch '^[A-F0-9]{64}$') -or ($Mode -cne 'Restore' -and $ExpectedProcessSha256)) { throw 'GuestModeRejected' }
        $metadata = ConvertFrom-LeafSmbServiceMetadata $MetadataBase64
        $result.nonce = $metadata.Nonce
        $before = & $Io.Read
        Assert-LeafSmbServiceSnapshot $before $metadata
        $result.exactMemberDomainVerified = $result.systemVerified = $true
        $result.serviceState = $before.state; $result.startupMode = $before.startupMode; $result.serviceProcessSha256 = $before.processSha256
        if ($Mode -ceq 'Verify') { $result.status = 'Verified'; return $result }
        if ($before.startupMode -cne 'Manual') { throw 'ManualStartupRequired' }
        if ($Mode -ceq 'Start') {
            if ($before.state -cne 'Stopped') { throw 'AlreadyRunningNotOwned' }
            $result.configurationWrites = 1
            $null = & $Io.Start
        } elseif ($before.state -ceq 'Stopped') {
            $result.status = 'Restored'; return $result
        } else {
            if ($before.processSha256 -cne $ExpectedProcessSha256) { throw 'OwnedProcessRequired' }
            $result.configurationWrites = 1
            $null = & $Io.Stop
        }
        $after = & $Io.Read
        Assert-LeafSmbServiceSnapshot $after $metadata
        if ($after.startupMode -cne 'Manual' -or $after.state -cne $(if ($Mode -ceq 'Start') { 'Running' } else { 'Stopped' })) { throw 'NativeReadbackRequired' }
        $result.serviceState = $after.state; $result.startupMode = $after.startupMode; $result.serviceProcessSha256 = $after.processSha256
        $result.status = if ($Mode -ceq 'Start') { 'Started' } else { 'Restored' }
    } catch { $result.status = if ($result.configurationWrites) { 'OutcomeUnknown' } else { 'Refused' } }
    finally { $metadata = $before = $after = $MetadataBase64 = $null; $Error.Clear() }
    return $result
}

function Get-LeafSmbServiceEvidencePath {
    param([string]$Name, [bool]$Retry = $false, [bool]$Capture = $false, [bool]$Access = $false, [bool]$Native = $false, [bool]$Repair = $false, [bool]$Preparation = $false)
    if ($Name -cnotin @('preview', 'state', 'start-intent', 'start-result', 'restore-intent', 'restore-result', 'lock')) { throw 'OwnedServiceEvidenceNameRequired' }
    $prefix = 'private/avd/profile-smb-acl-' + $(if ($Preparation) { 'netbios-ready-service' } elseif ($Repair) { 'netbios-service' } elseif ($Native) { 'native-service' } elseif ($Access) { 'access-service' } elseif ($Capture) { 'capture-service' } elseif ($Retry) { 'read-retry-service' } else { 'secondary-service' })
    return $prefix + $(if ($Name -ceq 'lock') { '.lock' } else { '-' + $Name + '.json' })
}

function Get-LeafSmbPreparationProofPaths {
    return [ordered]@{
        PreparationPreview = 'private/avd/profile-smb-acl-netbios-service-preview.json'
        PreparationStart = 'private/avd/profile-smb-acl-netbios-service-start-result.json'
        PreparationRestore = 'private/avd/profile-smb-acl-netbios-service-restore-result.json'
        PreparationReaderArchive = 'private/avd/profile-smb-acl-reader-before-preparation-recovery.ps1'
        PreparationServiceArchive = 'private/avd/profile-smb-acl-service-before-preparation-recovery.ps1'
    }
}

function Assert-LeafSmbPreparationProof {
    param($Vm, $Documents, $Hashes)
    $preview = $Documents.PreparationPreview
    Assert-LeafSmbServiceFields $preview.binding @{ vmInstanceId = $Vm.vmInstanceId; originalServiceState = 'Stopped'; originalStartupMode = 'Manual'; startupModeChanged = $false }
    foreach ($entry in @(@{ path = 'identity/Read-ProfileRootAclSmb.ps1'; alias = 'PreparationReaderArchive' }, @{ path = 'identity/Set-ProfileSmbLogonService.ps1'; alias = 'PreparationServiceArchive' })) { if ($preview.sources[$entry.path] -cne $Hashes[$entry.alias]) { throw 'ExactClosedPreparationSourceArchivesRequired' } }
    Assert-LeafSmbServiceFields $Documents.PreparationStart @{ operation = 'Start'; previewSha256 = $Hashes.PreparationPreview; vmInstanceId = $Vm.vmInstanceId; restoreRequired = $true }
    Assert-LeafSmbServiceFields $Documents.PreparationStart.result @{ status = 'Started'; serviceState = 'Running'; startupMode = 'Manual'; credentialsRead = $false }
    Assert-LeafSmbServiceFields $Documents.PreparationRestore @{ operation = 'Restore'; previewSha256 = $Hashes.PreparationPreview; vmInstanceId = $Vm.vmInstanceId; restoreRequired = $false; startupModeChanged = $false }
    Assert-LeafSmbServiceFields $Documents.PreparationRestore.result @{ status = 'Restored'; serviceState = 'Stopped'; startupMode = 'Manual'; credentialsRead = $false }
}

function Get-LeafSmbPostRepairProofPaths {
    return [ordered]@{
        RepairPrevious = 'private/avd/profile-smb-acl-native-read-preview.json'
        RepairResult = 'private/avd/profile-smb-acl-native-read-result.json'
        RepairProbeRemoval = 'private/avd/profile-smb-acl-native-read-probe-removal.json'
        RepairRemoval = 'private/avd/profile-smb-acl-native-read-removal.json'
        RepairRestore = 'private/avd/profile-smb-acl-native-service-restore-result.json'
        RepairReaderArchive = 'private/avd/profile-smb-acl-reader-before-netbios-repair.ps1'
        RepairServiceArchive = 'private/avd/profile-smb-acl-service-before-netbios-repair.ps1'
        RepairOwnerProof = 'private/avd/profile-nme-netbios-independent-owner-verification.json'
        RepairGetter = 'private/avd/profile-nme-netbios-execution-baseline-result.json'
        RepairApply = 'private/avd/profile-nme-netbios-execution-apply-result.json'
        RepairPrepared = 'private/avd/profile-nme-netbios-execution-prepared.json'
    }
}

function Assert-LeafSmbPostRepairProof {
    param($Vm, $Documents, $Hashes)
    $previous = $Documents.RepairPrevious
    Assert-LeafSmbServiceFields $previous @{ vm = $Vm }
    foreach ($entry in @(@{ path = 'identity/Read-ProfileRootAclSmb.ps1'; archive = 'RepairReaderArchive' }, @{ path = 'identity/Set-ProfileSmbLogonService.ps1'; archive = 'RepairServiceArchive' })) { if ($previous.sources[$entry.path] -cne $Hashes[$entry.archive]) { throw 'ExactClosedNativeSourceArchivesRequired' } }
    Assert-LeafSmbServiceFields $Documents.RepairResult @{ owner = $previous.owner; previewSha256 = $Hashes.RepairPrevious; nonce = $previous.attempts.Inspect.nonce }
    Assert-LeafSmbServiceFields $Documents.RepairResult.terminal @{ Found = $true; Owned = $true; Terminal = $true; ExecutionState = 'Succeeded'; ExitCode = 0; Accepted = $false; Outcome = 'GuestNotAccepted' }
    Assert-LeafSmbServiceFields $Documents.RepairResult.terminal.Guest @{ Status = 'Stopped'; Nonce = $previous.attempts.Inspect.nonce; Reason = 'RootAclReadFailed'; RootAclErrorCode = 53; RootAclRequests = 1; AclWrites = 0; ConfigurationWrites = 0; RootAcl = $null }
    foreach ($entry in @(@{ alias = 'RepairProbeRemoval'; kind = 'Probe' }, @{ alias = 'RepairRemoval'; kind = 'Inspect' })) { $attempt = $previous.attempts[$entry.kind]; Assert-LeafSmbServiceFields $Documents[$entry.alias] @{ owner = $previous.owner; previewSha256 = $Hashes.RepairPrevious; nonce = $attempt.nonce; resourceId = $Vm.id + '/runCommands/' + $attempt.commandName; httpStatus = 404; verifiedAbsent = $true } }
    Assert-LeafSmbServiceFields $Documents.RepairRestore @{ operation = 'Restore'; vmInstanceId = $Vm.vmInstanceId; restoreRequired = $false; startupModeChanged = $false }
    Assert-LeafSmbServiceFields $Documents.RepairRestore.result @{ status = 'Restored'; serviceState = 'Stopped'; startupMode = 'Manual'; credentialsRead = $false }
    Assert-LeafSmbServiceFields $Documents.RepairOwnerProof @{ owner = 'nme.profile-netbios.independent-owner-verification'; baselineMatchesOriginal = $true; accountShareRolesPreserved = $true; dcNetbiosChanged = $false; getterMutationRequests = 0; freshGetterResultSha256 = $Hashes.RepairGetter; applyResultSha256 = $Hashes.RepairApply; permitsOnlyNextReadOnlySmbCheck = $true }
    Assert-LeafSmbServiceFields $Documents.RepairGetter @{ owner = 'nme.profile-netbios.fixed-result'; operation = 'Baseline'; runtimeBindingsVerified = $true; jobStatus = 'Completed'; taskStatus = 'Success' }
    Assert-LeafSmbServiceFields $Documents.RepairGetter.result @{ Status = 'MetadataBaselineRead'; RuntimeInputsSha256 = $Documents.RepairPrepared.binding.inputsSha256; ExpectedBaselineMatches = $true; MutationRequests = 0; RawMetadataReturned = $false }
    Assert-LeafSmbServiceFields $Documents.RepairApply @{ owner = 'nme.profile-netbios.fixed-result'; operation = 'Apply'; runtimeBindingsVerified = $true; jobStatus = 'Completed'; taskStatus = 'Success' }
    Assert-LeafSmbServiceFields $Documents.RepairApply.result @{ Status = 'VerifiedOneFieldMetadataRepair'; RuntimeInputsSha256 = $Documents.RepairPrepared.binding.inputsSha256; AccountShareRolesPreserved = $true; DefaultSharePermissionNone = $true; PatchRequests = 1; DcNetbiosWrites = 0; CredentialReads = 0; KeyOperations = 0 }
    if ($previous.inputs['.env'] -cne $Documents.RepairPrepared.binding.privateInputsSha256) { throw 'UnchangedPostRepairPrivateInputsRequired' }
}

function Get-LeafSmbNativeProofPaths {
    return [ordered]@{
        NativePrevious = 'private/avd/profile-smb-acl-access-read-preview.json'
        NativeResult = 'private/avd/profile-smb-acl-access-read-result.json'
        NativeProbeRemoval = 'private/avd/profile-smb-acl-access-read-probe-removal.json'
        NativeRemoval = 'private/avd/profile-smb-acl-access-read-removal.json'
        NativeRestore = 'private/avd/profile-smb-acl-access-service-restore-result.json'
    }
}

function Assert-LeafSmbNativeProof {
    param($Vm, $Documents, $Hashes)
    $previous = $Documents.NativePrevious
    Assert-LeafSmbServiceFields $previous @{ vm = $Vm }
    Assert-LeafSmbServiceFields $Documents.NativeResult @{ owner = $previous.owner; previewSha256 = $Hashes.NativePrevious; nonce = $previous.attempts.Inspect.nonce }
    Assert-LeafSmbServiceFields $Documents.NativeResult.terminal @{ Found = $true; Owned = $true; Terminal = $true; ExecutionState = 'Succeeded'; ExitCode = 0; Accepted = $false; Outcome = 'GuestNotAccepted' }
    Assert-LeafSmbServiceFields $Documents.NativeResult.terminal.Guest @{ Status = 'Stopped'; Nonce = $previous.attempts.Inspect.nonce; Reason = 'RootAclReadFailed'; ExactMemberDomainVerified = $true; ExactAdministratorVerified = $true; AdminGroupInTokenVerified = $true; PrivateDnsVerified = $true; PrivateSmbVerified = $true; RootAclRequests = 1; RootAcl = $null; RootAclErrorCode = -1; AclWrites = 0; ConfigurationWrites = 0 }
    foreach ($entry in @(@{ alias = 'NativeProbeRemoval'; kind = 'Probe' }, @{ alias = 'NativeRemoval'; kind = 'Inspect' })) { $attempt = $previous.attempts[$entry.kind]; Assert-LeafSmbServiceFields $Documents[$entry.alias] @{ owner = $previous.owner; previewSha256 = $Hashes.NativePrevious; nonce = $attempt.nonce; resourceId = $Vm.id + '/runCommands/' + $attempt.commandName; httpStatus = 404; verifiedAbsent = $true } }
    Assert-LeafSmbServiceFields $Documents.NativeRestore @{ owner = 'identity.profile-smb-root-acl.secondary-service'; operation = 'Restore'; vmInstanceId = $Vm.vmInstanceId; restoreRequired = $false; startupModeChanged = $false }
    Assert-LeafSmbServiceFields $Documents.NativeRestore.result @{ status = 'Restored'; serviceState = 'Stopped'; startupMode = 'Manual'; exactMemberDomainVerified = $true; systemVerified = $true; credentialsRead = $false }
}

function Get-LeafSmbAccessProofPaths {
    return [ordered]@{
        AccessPrevious = 'private/avd/profile-smb-acl-capture-read-preview.json'
        AccessWrapped = 'private/avd/profile-smb-acl-capture-read-wrap-diagnostic.json'
        AccessProbeRemoval = 'private/avd/profile-smb-acl-capture-read-probe-removal.json'
        AccessRemoval = 'private/avd/profile-smb-acl-capture-read-removal.json'
        AccessRestore = 'private/avd/profile-smb-acl-capture-service-restore-result.json'
    }
}

function Assert-LeafSmbAccessProof {
    param($Vm, $Documents, $Hashes)
    Assert-LeafSmbServiceFields $Documents.AccessPrevious @{ vm = $Vm }
    Assert-LeafSmbServiceFields $Documents.AccessWrapped @{ owner = 'identity.profile-smb-root-acl.owned-wrap-diagnostic'; previewSha256 = $Hashes.AccessPrevious; commandOwned = $true; fixedWidthAscii = $true; jsonParsed = $true; nonceVerified = $true; credentialReads = 0; guestSubmissions = 0; newSmbRequests = 0 }
    Assert-LeafSmbServiceFields $Documents.AccessWrapped.validatedGuest @{ Status = 'Stopped'; Nonce = $Documents.AccessPrevious.attempts.Inspect.nonce; Reason = 'RootAclReadFailed'; ExactMemberDomainVerified = $true; ExactAdministratorVerified = $true; AdminGroupInTokenVerified = $true; PrivateDnsVerified = $true; PrivateSmbVerified = $true; RootAclRequests = 1; RootAcl = $null; AclWrites = 0; ConfigurationWrites = 0 }
    foreach ($entry in @(@{ alias = 'AccessProbeRemoval'; kind = 'Probe' }, @{ alias = 'AccessRemoval'; kind = 'Inspect' })) {
        $attempt = $Documents.AccessPrevious.attempts[$entry.kind]
        Assert-LeafSmbServiceFields $Documents[$entry.alias] @{ owner = $Documents.AccessPrevious.owner; previewSha256 = $Hashes.AccessPrevious; nonce = $attempt.nonce; resourceId = $Vm.id + '/runCommands/' + $attempt.commandName; httpStatus = 404; verifiedAbsent = $true }
    }
    Assert-LeafSmbServiceFields $Documents.AccessRestore @{ owner = 'identity.profile-smb-root-acl.secondary-service'; operation = 'Restore'; vmInstanceId = $Vm.vmInstanceId; restoreRequired = $false; startupModeChanged = $false }
    Assert-LeafSmbServiceFields $Documents.AccessRestore.result @{ status = 'Restored'; serviceState = 'Stopped'; startupMode = 'Manual'; exactMemberDomainVerified = $true; systemVerified = $true; credentialsRead = $false }
}

function Get-LeafSmbCaptureProofPaths {
    return [ordered]@{
        CaptureClosed = 'private/avd/profile-smb-acl-read-retry-closeout.json'
        CapturePrevious = 'private/avd/profile-smb-acl-read-retry-preview.json'
        CaptureRestore = 'private/avd/profile-smb-acl-read-retry-service-restore-result.json'
        CapturePreview = 'private/avd/profile-smb-acl-capture-canary-preview.json'
        CaptureIntent = 'private/avd/profile-smb-acl-capture-canary-probe-intent.json'
        CaptureResult = 'private/avd/profile-smb-acl-capture-canary-probe-result.json'
        CaptureRemoval = 'private/avd/profile-smb-acl-capture-canary-probe-removal.json'
    }
}

function Assert-LeafSmbCaptureProof {
    param($Vm, $Documents, $Hashes)
    $closed = $Documents.CaptureClosed; $previous = $Documents.CapturePrevious; $preview = $Documents.CapturePreview
    Assert-LeafSmbServiceFields $closed @{ owner = 'identity.profile-smb-root-acl.fresh-closeout'; status = 'ApprovedFreshAttemptConsumedRootAclNotAcceptedServiceRestored'; previewSha256 = $Hashes.CapturePrevious; protectedAttemptConsumed = $true; rootAclAccepted = $false; ownedManagedCommandsVerifiedAbsent = 2 }
    Assert-LeafSmbServiceFields $closed.serviceRestoration @{ state = 'Stopped'; startupMode = 'Manual'; restoreRequired = $false }
    Assert-LeafSmbServiceFields $previous @{ vm = $Vm }
    Assert-LeafSmbServiceFields $preview @{ owner = 'identity.profile-smb-root-acl'; vm = $Vm; target = $previous.target; selectors = $previous.selectors; operatorSha256 = $previous.operatorSha256; credentialSelector = 'None'; rootAclRequestLimit = 0; aclWrites = 0; configurationWrites = 0 }
    Assert-LeafSmbServiceFields $preview.captureCanary @{ previousCloseoutSha256 = $Hashes.CaptureClosed; previousPreviewSha256 = $Hashes.CapturePrevious; credentialReadsAllowed = 0; rootAclRequestsAllowed = 0 }
    $probe = $preview.attempts.Probe
    Assert-LeafSmbServiceFields $Documents.CaptureIntent @{ owner = $preview.owner; previewSha256 = $Hashes.CapturePreview; kind = 'Probe'; nonce = $probe.nonce; vmId = $Vm.id; vmInstanceId = $Vm.vmInstanceId; sourceSha256 = $probe.sourceSha256; metadataSha256 = $probe.metadataSha256; operatorApproved = $true; unknownOutcomeMustNotReplay = $true }
    Assert-LeafSmbServiceFields $Documents.CaptureResult @{ owner = $preview.owner; previewSha256 = $Hashes.CapturePreview; intentSha256 = $Hashes.CaptureIntent; nonce = $probe.nonce }
    Assert-LeafSmbServiceFields $Documents.CaptureResult.terminal @{ Found = $true; Owned = $true; Terminal = $true; ExecutionState = 'Succeeded'; ExitCode = 0; Accepted = $false; Outcome = 'GuestNotAccepted' }
    Assert-LeafSmbServiceFields $Documents.CaptureResult.terminal.Guest @{ Status = 'Stopped'; Nonce = $probe.nonce; Reason = 'ProbeFailed'; ExactMemberDomainVerified = $true; SystemVerified = $true; SecondaryLogonRunning = $false; RootAclRequests = 0; PasswordReceivedByScript = $false; AclWrites = 0; ConfigurationWrites = 0 }
    Assert-LeafSmbServiceFields $Documents.CaptureResult.terminal.Diagnostic @{ Stage = 'GuestStopped'; StderrPresent = $false }
    Assert-LeafSmbServiceFields $Documents.CaptureRemoval @{ owner = $preview.owner; previewSha256 = $Hashes.CapturePreview; intentSha256 = $Hashes.CaptureIntent; resultSha256 = $Hashes.CaptureResult; nonce = $probe.nonce; resourceId = $Vm.id + '/runCommands/' + $probe.commandName; httpStatus = 404; verifiedAbsent = $true }
    Assert-LeafSmbServiceFields $Documents.CaptureRestore @{ operation = 'Restore'; vmInstanceId = $Vm.vmInstanceId; restoreRequired = $false }
    Assert-LeafSmbServiceFields $Documents.CaptureRestore.result @{ status = 'Restored'; serviceState = 'Stopped'; startupMode = 'Manual'; credentialsRead = $false }
    if ($closed.evidence['private/avd/profile-smb-acl-read-retry-service-restore-result.json'] -cne $Hashes.CaptureRestore -or $previous.inputs['.env'] -cne $preview.inputs['.env']) { throw 'ExactRestoredCaptureSourceTargetRequired' }
}

function Get-LeafSmbReadRetryInputs {
    param([switch]$Archives)
    if ($Archives) {
        return [ordered]@{
            RetryReaderArchive = 'private/avd/profile-smb-acl-reader-before-approved-retry.ps1'
            RetryServiceArchive = 'private/avd/profile-smb-acl-service-before-approved-retry.ps1'
            RetryAttemptArchive = 'private/avd/profile-smb-acl-reader-with-service-receipt.ps1'
        }
    }
    return [ordered]@{
        RetryApproval = 'private/avd/profile-smb-acl-read-retry-approval.json'
        RetryCloseout = 'private/avd/profile-smb-acl-seclogon-closeout.json'
        RetryPreview = 'private/avd/profile-smb-acl-seclogon-preview.json'
        RetryProbeIntent = 'private/avd/profile-smb-acl-seclogon-probe-intent.json'
        RetryProbeResult = 'private/avd/profile-smb-acl-seclogon-probe-result.json'
        RetryProbeRemoval = 'private/avd/profile-smb-acl-seclogon-probe-removal.json'
        RetryIntent = 'private/avd/profile-smb-acl-seclogon-intent.json'
        RetryResult = 'private/avd/profile-smb-acl-seclogon-result.json'
        RetryRemoval = 'private/avd/profile-smb-acl-seclogon-removal.json'
        RetryServicePreview = 'private/avd/profile-smb-acl-secondary-service-preview.json'
        RetryServiceStartIntent = 'private/avd/profile-smb-acl-secondary-service-start-intent.json'
        RetryServiceStart = 'private/avd/profile-smb-acl-secondary-service-start-result.json'
        RetryServiceRestoreIntent = 'private/avd/profile-smb-acl-secondary-service-restore-intent.json'
        RetryServiceRestore = 'private/avd/profile-smb-acl-secondary-service-restore-result.json'
    }
}

function Assert-LeafSmbReadRetryClosed {
    param($Original, $Documents, $Hashes)
    $closed = $Documents.RetryCloseout; $old = $Documents.RetryPreview; $approval = $Documents.RetryApproval
    Assert-LeafSmbServiceFields $closed @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.closeout'; status = 'BlockedRootAclNotAcceptedAttemptClosedServiceRestored'; previewSha256 = $Hashes.RetryPreview; protectedAttemptConsumed = $true; mustNotReplay = $true; rootAclAccepted = $false; ownedManagedCommandsVerifiedAbsent = 2; aclWriteRequests = 0; ownershipWriteRequests = 0 }
    Assert-LeafSmbServiceFields $closed.serviceRestoredAndIndependentlyVerified @{ state = 'Stopped'; startupMode = 'Manual'; nativeVerificationConfigurationWrites = 0; restoreRequired = $false }
    Assert-LeafSmbServiceFields $approval @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.fresh-read-approval'; status = 'ApprovedOneFreshReadOnlyAttempt'; previousCloseoutSha256 = $Hashes.RetryCloseout; previousPreviewSha256 = $Hashes.RetryPreview; previousInspectionResultSha256 = $Hashes.RetryResult; rootAclRequestLimit = 1; credentialSubmissionLimit = 1; servicePreparationAndOriginalStateRestorationApproved = $true; aclWrites = 0; ownershipWrites = 0; profileEnumeration = $false; profileContentsRead = $false; noOldIntentReplay = $true; noPasswordScriptParameter = $true; noStorageKeysOrSas = $true }
    Assert-LeafSmbServiceFields $old @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl'; scope = $Original.scope; target = $Original.target; vm = $Original.vm; operatorSha256 = $Original.operatorSha256; credentialSelector = 'TARGET_VM_ADMIN_PASSWORD_DPAPI'; rootAclRequestLimit = 1; aclWrites = 0; configurationWrites = 0; templateSha256 = $Original.templateSha256 }
    foreach ($entry in @(@{ source = 'identity/Read-ProfileRootAclSmb.ps1'; archive = 'RetryReaderArchive' }, @{ source = 'identity/Set-ProfileSmbLogonService.ps1'; archive = 'RetryServiceArchive' })) {
        if ($Hashes[$entry.archive] -cnotmatch '^[A-F0-9]{64}$' -or $closed.publicSourceHashes[$entry.source] -cne $Hashes[$entry.archive] -or $approval.sourceHashesBeforeRetry[$entry.source] -cne $Hashes[$entry.archive]) { throw 'ExactApprovedRetrySourceArchivesRequired' }
    }
    if ($Hashes.RetryAttemptArchive -cne $old.sources['identity/Read-ProfileRootAclSmb.ps1'] -or $old.sources['identity/Inspect-ProfileRootAclSmb.ps1'] -cne $Original.sources['identity/Inspect-ProfileRootAclSmb.ps1'] -or $old.inputs['.env'] -cne $Original.inputs['.env']) { throw 'UnchangedRetryGuestAndPrivateInputsRequired' }
    foreach ($kind in @('Probe', 'Inspect')) {
        $stem = if ($kind -ceq 'Probe') { 'RetryProbe' } else { 'Retry' }; $attempt = $old.attempts[$kind]
        $intent = $Documents[$stem + 'Intent']; $result = $Documents[$stem + 'Result']; $removal = $Documents[$stem + 'Removal']
        Assert-LeafSmbServiceFields $intent @{ schemaVersion = 1; owner = $old.owner; previewSha256 = $Hashes.RetryPreview; kind = $kind; nonce = $attempt.nonce; vmId = $old.vm.id; vmInstanceId = $old.vm.vmInstanceId; sourceSha256 = $attempt.sourceSha256; metadataSha256 = $attempt.metadataSha256; commandName = $attempt.commandName; deploymentName = $attempt.deploymentName; operatorApproved = $true; unknownOutcomeMustNotReplay = $true }
        Assert-LeafSmbServiceFields $result @{ schemaVersion = 1; owner = $old.owner; previewSha256 = $Hashes.RetryPreview; intentSha256 = $Hashes[$stem + 'Intent']; nonce = $attempt.nonce }
        Assert-LeafSmbServiceFields $result.terminal @{ HttpStatus = 200; Found = $true; Owned = $true; Terminal = $true; ExecutionState = 'Succeeded'; ExitCode = 0; Accepted = ($kind -ceq 'Probe'); Outcome = $(if ($kind -ceq 'Probe') { 'GuestAccepted' } else { 'GuestNotAccepted' }) }
        if ($kind -ceq 'Probe') { Assert-LeafSmbServiceFields $result.terminal.Guest @{ Status = 'ProbeVerified'; ExactMemberDomainVerified = $true; SystemVerified = $true; SecondaryLogonRunning = $true } }
        elseif ($null -ne $result.terminal.Guest) { throw 'ExactConsumedRejectedInspectionRequired' }
        Assert-LeafSmbServiceFields $removal @{ schemaVersion = 1; owner = $old.owner; previewSha256 = $Hashes.RetryPreview; intentSha256 = $Hashes[$stem + 'Intent']; resultSha256 = $Hashes[$stem + 'Result']; nonce = $attempt.nonce; resourceId = $old.vm.id + '/runCommands/' + $attempt.commandName; httpStatus = 404; verifiedAbsent = $true }
    }
    foreach ($operation in @('Start', 'Restore')) {
        $alias = 'RetryService' + $operation; $proof = $Documents[$alias]
        Assert-LeafSmbServiceFields $proof @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.secondary-service'; operation = $operation; sourceSha256 = $Hashes.RetryServiceArchive; vmInstanceId = $old.vm.vmInstanceId; previewSha256 = $Hashes.RetryServicePreview; intentSha256 = $Hashes[$alias + 'Intent']; originalServiceState = 'Stopped'; originalStartupMode = 'Manual'; startupModeChanged = $false; restoreRequired = ($operation -ceq 'Start') }
        Assert-LeafSmbServiceFields $proof.result @{ status = $(if ($operation -ceq 'Start') { 'Started' } else { 'Restored' }); exactMemberDomainVerified = $true; systemVerified = $true; serviceState = $(if ($operation -ceq 'Start') { 'Running' } else { 'Stopped' }); startupMode = 'Manual'; credentialsRead = $false }
        if ($operation -ceq 'Restore' -and ($proof.result.configurationWrites -notin @(0L, 1L) -or $null -ne $proof.result.serviceProcessSha256)) { throw 'ExactCompletedServiceRestoreRequired' }
    }
    $paths = Get-LeafSmbReadRetryInputs
    foreach ($alias in @('RetryPreview', 'RetryProbeRemoval', 'RetryIntent', 'RetryResult', 'RetryRemoval', 'RetryServiceStart', 'RetryServiceRestore')) { if ($closed.evidence[$paths[$alias]] -cne $Hashes[$alias]) { throw 'ExactClosedRetryEvidenceHashesRequired' } }
}

function Test-LeafSmbReadRetryClosed {
    $paths = Get-LeafSmbReadRetryInputs; $hashes = @{}; foreach ($alias in @($paths.Keys) + @('RetryReaderArchive', 'RetryServiceArchive', 'RetryAttemptArchive')) { $hashes[$alias] = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes('synthetic-' + $alias)) }
    $original = @{ scope = 'OneExistingMemberOneReadOnlyShareRootAcl'; target = @{ tenantId = '00000000-0000-0000-0000-000000000001'; subscriptionId = '00000000-0000-0000-0000-000000000002' }; vm = @{ id = '/synthetic/member'; vmInstanceId = '00000000-0000-0000-0000-000000000003' }; operatorSha256 = 'A' * 64; templateSha256 = 'B' * 64; sources = @{ 'identity/Inspect-ProfileRootAclSmb.ps1' = 'C' * 64 }; inputs = @{ '.env' = 'D' * 64 } }
    $old = Copy-LeafProfileValue $original; $old.schemaVersion = 1; $old.owner = 'identity.profile-smb-root-acl'; $old.credentialSelector = 'TARGET_VM_ADMIN_PASSWORD_DPAPI'; $old.rootAclRequestLimit = 1; $old.aclWrites = 0; $old.configurationWrites = 0; $old.sources['identity/Read-ProfileRootAclSmb.ps1'] = $hashes.RetryAttemptArchive; $old.attempts = @{}
    $documents = @{ RetryPreview = $old }
    foreach ($kind in @('Probe', 'Inspect')) {
        $stem = if ($kind -ceq 'Probe') { 'RetryProbe' } else { 'Retry' }; $nonce = $(if ($kind -ceq 'Probe') { 'a' } else { 'b' }) * 32
        $attempt = @{ nonce = $nonce; sourceSha256 = 'E' * 64; metadataSha256 = 'F' * 64; commandName = 'LeafProfileAcl' + $nonce; deploymentName = 'LeafProfileAclDeploy' + $nonce }; $old.attempts[$kind] = $attempt
        $documents[$stem + 'Intent'] = @{ schemaVersion = 1; owner = $old.owner; previewSha256 = $hashes.RetryPreview; kind = $kind; nonce = $nonce; vmId = $old.vm.id; vmInstanceId = $old.vm.vmInstanceId; sourceSha256 = $attempt.sourceSha256; metadataSha256 = $attempt.metadataSha256; commandName = $attempt.commandName; deploymentName = $attempt.deploymentName; operatorApproved = $true; unknownOutcomeMustNotReplay = $true }
        $documents[$stem + 'Result'] = @{ schemaVersion = 1; owner = $old.owner; previewSha256 = $hashes.RetryPreview; intentSha256 = $hashes[$stem + 'Intent']; nonce = $nonce; terminal = @{ HttpStatus = 200; Found = $true; Owned = $true; Terminal = $true; ExecutionState = 'Succeeded'; ExitCode = 0; Accepted = ($kind -ceq 'Probe'); Outcome = $(if ($kind -ceq 'Probe') { 'GuestAccepted' } else { 'GuestNotAccepted' }); Guest = $(if ($kind -ceq 'Probe') { @{ Status = 'ProbeVerified'; ExactMemberDomainVerified = $true; SystemVerified = $true; SecondaryLogonRunning = $true } } else { $null }) } }
        $documents[$stem + 'Removal'] = @{ schemaVersion = 1; owner = $old.owner; previewSha256 = $hashes.RetryPreview; intentSha256 = $hashes[$stem + 'Intent']; resultSha256 = $hashes[$stem + 'Result']; nonce = $nonce; resourceId = $old.vm.id + '/runCommands/' + $attempt.commandName; httpStatus = 404; verifiedAbsent = $true }
    }
    foreach ($operation in @('Start', 'Restore')) { $documents['RetryService' + $operation] = @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.secondary-service'; operation = $operation; sourceSha256 = $hashes.RetryServiceArchive; vmInstanceId = $old.vm.vmInstanceId; previewSha256 = $hashes.RetryServicePreview; intentSha256 = $hashes['RetryService' + $operation + 'Intent']; originalServiceState = 'Stopped'; originalStartupMode = 'Manual'; startupModeChanged = $false; restoreRequired = ($operation -ceq 'Start'); result = @{ status = $(if ($operation -ceq 'Start') { 'Started' } else { 'Restored' }); exactMemberDomainVerified = $true; systemVerified = $true; serviceState = $(if ($operation -ceq 'Start') { 'Running' } else { 'Stopped' }); startupMode = 'Manual'; credentialsRead = $false; configurationWrites = 1; serviceProcessSha256 = $(if ($operation -ceq 'Start') { 'A' * 64 } else { $null }) } } }
    $sourceHashes = @{ 'identity/Read-ProfileRootAclSmb.ps1' = $hashes.RetryReaderArchive; 'identity/Set-ProfileSmbLogonService.ps1' = $hashes.RetryServiceArchive }
    $evidence = @{}; foreach ($alias in @('RetryPreview', 'RetryProbeRemoval', 'RetryIntent', 'RetryResult', 'RetryRemoval', 'RetryServiceStart', 'RetryServiceRestore')) { $evidence[$paths[$alias]] = $hashes[$alias] }
    $documents.RetryCloseout = @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.closeout'; status = 'BlockedRootAclNotAcceptedAttemptClosedServiceRestored'; previewSha256 = $hashes.RetryPreview; protectedAttemptConsumed = $true; mustNotReplay = $true; rootAclAccepted = $false; ownedManagedCommandsVerifiedAbsent = 2; aclWriteRequests = 0; ownershipWriteRequests = 0; serviceRestoredAndIndependentlyVerified = @{ state = 'Stopped'; startupMode = 'Manual'; nativeVerificationConfigurationWrites = 0; restoreRequired = $false }; publicSourceHashes = $sourceHashes; evidence = $evidence }
    $documents.RetryApproval = @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.fresh-read-approval'; status = 'ApprovedOneFreshReadOnlyAttempt'; previousCloseoutSha256 = $hashes.RetryCloseout; previousPreviewSha256 = $hashes.RetryPreview; previousInspectionResultSha256 = $hashes.RetryResult; rootAclRequestLimit = 1; credentialSubmissionLimit = 1; servicePreparationAndOriginalStateRestorationApproved = $true; aclWrites = 0; ownershipWrites = 0; profileEnumeration = $false; profileContentsRead = $false; noOldIntentReplay = $true; noPasswordScriptParameter = $true; noStorageKeysOrSas = $true; sourceHashesBeforeRetry = $sourceHashes }
    Assert-LeafSmbReadRetryClosed $original $documents $hashes; $checks = 1
    foreach ($case in @('Approval', 'Consumed', 'RootAccepted', 'MissingRemoval', 'ServiceRunning', 'SourceArchive', 'OldIntent', 'RestoreHash')) {
        $changed = Copy-LeafProfileValue $documents; $changedHashes = Copy-LeafProfileValue $hashes
        switch ($case) { Approval { $changed.RetryApproval.credentialSubmissionLimit = 2 }; Consumed { $changed.RetryCloseout.protectedAttemptConsumed = $false }; RootAccepted { $changed.RetryResult.terminal.Accepted = $true }; MissingRemoval { $changed.RetryRemoval.verifiedAbsent = $false }; ServiceRunning { $changed.RetryServiceRestore.result.serviceState = 'Running' }; SourceArchive { $changedHashes.RetryReaderArchive = '0' * 64 }; OldIntent { $changed.RetryIntent.nonce = 'c' * 32 }; RestoreHash { $changed.RetryCloseout.evidence[$paths.RetryServiceRestore] = '0' * 64 } }
        $rejected = $false; try { Assert-LeafSmbReadRetryClosed $original $changed $changedHashes } catch { $rejected = $true }; if (-not $rejected) { throw 'UnsafeFreshReadClosureAccepted' }; $checks++
    }
    return $checks
}

function Assert-LeafSmbServicePath {
    param([string]$Relative)
    $knownRepairInput = $AfterMetadataRepair -and ($Relative -cin @((Get-LeafSmbPostRepairProofPaths).Values) -or ($PreparationRecovery -and $Relative -cin @((Get-LeafSmbPreparationProofPaths).Values)))
    if ((-not $knownRepairInput -and $Relative -cnotmatch '^(?:(?:identity|avd|nme)/[A-Za-z0-9._/-]+\.(?:ps1|bicep|json|mjs|md)|private/avd/profile-smb-acl-(?:host-before-seclogon|reader-before-approved-retry|service-before-approved-retry|reader-with-service-receipt|inspect-before-access-diagnostic)\.ps1|private/avd/profile-smb-acl-template-before-output-capture\.bicep|private/avd(?:/profile-smb-acl-[a-z-]+\.(?:json|lock)(?:\.[a-f0-9]{32}\.tmp)?)?/?)$') -or $Relative -match '(?:^|/)\.\.(?:/|$)|//') { throw 'PathRejected' }
    $path = [IO.Path]::GetFullPath((Join-Path $root $Relative))
    if (-not $path.StartsWith(($root.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase)) { throw 'PathRejected' }
    for ($cursor = $path; $cursor; $cursor = [IO.Path]::GetDirectoryName($cursor)) {
        try { if ([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) { throw 'ReparsePathRejected' } }
        catch [IO.FileNotFoundException] { }
        catch [IO.DirectoryNotFoundException] { }
    }
    return $path
}

function Open-LeafSmbServiceFile {
    param([string]$Relative)
    if (-not $files.Contains($Relative)) {
        $stream = [IO.File]::Open((Assert-LeafSmbServicePath $Relative), 'Open', 'Read', 'Read')
        try {
            if ($stream.Length -le 0 -or $stream.Length -gt 4MB) { throw 'BoundedInputRequired' }
            $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)); $stream.Position = 0
            $files[$Relative] = @{ stream = $stream; sha256 = $hash }; $stream = $null
        } finally { if ($stream) { $stream.Dispose() } }
    }
    $entry = $files[$Relative]; $entry.stream.Position = 0
    $reader = [IO.StreamReader]::new($entry.stream, [Text.UTF8Encoding]::new($false, $true), $false, 4096, $true)
    try { return $reader.ReadToEnd() } finally { $reader.Dispose(); $entry.stream.Position = 0 }
}

function Get-LeafSmbServiceFunctions {
    param([string]$Relative, [string[]]$Names)
    if ($Relative.StartsWith('private/', [StringComparison]::Ordinal)) { throw 'PublicFunctionsRequired' }
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput((Open-LeafSmbServiceFile $Relative), [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'PublicSyntaxRejected' }
    foreach ($name in $Names) {
        $found = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name })
        if ($found.Count -ne 1) { throw 'ExactPublicFunctionRequired' }
        $found[0].Extent.Text
    }
}

function Get-LeafSmbServiceSource {
    $names = @('Get-LeafSmbServiceIdentityHash', 'ConvertFrom-LeafSmbServiceMetadata', 'Get-LeafSmbServiceIsSystem', 'Get-LeafSmbServiceSnapshot', 'Get-LeafSmbServiceAdapter', 'Assert-LeafSmbServiceSnapshot', 'Invoke-LeafSmbServiceGuest')
    return (@'
param([string]$Mode, [string]$MetadataBase64, [string]$ExpectedProcessSha256)
$ErrorActionPreference = 'Stop'
$ProgressPreference = $VerbosePreference = $DebugPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'
'@ + "`n" + ((Get-LeafSmbServiceFunctions 'identity/Set-ProfileSmbLogonService.ps1' $names) -join "`n") + "`n" + @'
'LEAFIT_SMB_SECLOGON_SERVICE=' + (ConvertTo-Json -InputObject (Invoke-LeafSmbServiceGuest $Mode $MetadataBase64 $ExpectedProcessSha256 (Get-LeafSmbServiceAdapter)) -Depth 4 -Compress)
'@).Replace("`r`n", "`n").TrimEnd() + "`n"
}

function ConvertFrom-LeafSmbServiceJson {
    param([string]$Text)
    if ([Text.Encoding]::UTF8.GetByteCount($Text) -gt 4MB) { throw 'BoundedJsonRequired' }
    $document = [Text.Json.JsonDocument]::Parse($Text)
    try {
        $pending = [Collections.Generic.Stack[Text.Json.JsonElement]]::new(); $pending.Push($document.RootElement)
        while ($pending.Count) {
            $element = $pending.Pop()
            if ($element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
                $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($property in $element.EnumerateObject()) { if (-not $names.Add($property.Name)) { throw 'DuplicateJsonFieldRejected' }; $pending.Push($property.Value) }
            } elseif ($element.ValueKind -eq [Text.Json.JsonValueKind]::Array) { foreach ($child in $element.EnumerateArray()) { $pending.Push($child) } }
        }
        return ,(ConvertFrom-Json -InputObject $Text -AsHashtable -NoEnumerate -DateKind String)
    } finally { $document.Dispose() }
}

function Assert-LeafSmbServiceFields {
    param($Value, $Expected)
    if ($Value -isnot [Collections.IDictionary]) { throw 'FieldsRejected' }
    foreach ($field in $Expected.Keys) { if (-not $Value.Contains($field) -or -not (Test-LeafProfileEqual $Value[$field] $Expected[$field])) { throw 'BindingRejected' } }
}

function Assert-LeafSmbServiceOriginal {
    param($Original, $Documents, $Hashes, [string]$ProbeSourceSha256)
    Assert-LeafSmbServiceFields $Original @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl'; scope = 'OneExistingMemberOneReadOnlyShareRootAcl' }
    foreach ($field in @('tenantId', 'subscriptionId')) { if ($Original.target[$field] -isnot [string] -or $Original.target[$field] -cnotmatch '^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$') { throw 'OriginalTargetRejected' } }
    $vm = $Original.vm
    if ($vm -isnot [Collections.IDictionary] -or $vm.Count -ne 4 -or $vm.name -cnotmatch '^vm-identity-swc-(?<instance>[0-9]{1,3})-sync$' -or $vm.resourceGroupName -cne ('rg-identity-swc-' + $Matches.instance) -or $vm.id -ine ('/subscriptions/' + $Original.target.subscriptionId + '/resourceGroups/' + $vm.resourceGroupName + '/providers/Microsoft.Compute/virtualMachines/' + $vm.name) -or $vm.vmInstanceId -cnotmatch '^[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}$') { throw 'OriginalVmRejected' }
    $probe = $Original.attempts.Probe
    $null = ConvertFrom-LeafSmbServiceJson ([Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($probe.metadataBase64)))
    $metadata = ConvertFrom-LeafSmbServiceMetadata $probe.metadataBase64
    $metadataHash = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($probe.metadataBase64))
    Assert-LeafSmbServiceFields $Original.memberBinding @{ computerSha256 = $metadata.ComputerSha256; domainSha256 = $metadata.DomainSha256 }
    Assert-LeafSmbServiceFields $probe @{ kind = 'Probe'; nonce = $metadata.Nonce; metadataSha256 = $metadataHash; sourceSha256 = $ProbeSourceSha256; runAsUser = ''; commandName = 'LeafProfileAcl' + $metadata.Nonce; deploymentName = 'LeafProfileAclDeploy' + $metadata.Nonce }
    $common = @{ schemaVersion = 1; owner = $Original.owner; previewSha256 = $Hashes.Original; nonce = $metadata.Nonce }
    Assert-LeafSmbServiceFields $Documents.ProbeIntent $common
    Assert-LeafSmbServiceFields $Documents.ProbeIntent @{ kind = 'Probe'; vmId = $vm.id; vmInstanceId = $vm.vmInstanceId; sourceSha256 = $probe.sourceSha256; metadataSha256 = $metadataHash; commandName = $probe.commandName; deploymentName = $probe.deploymentName; operatorApproved = $true; unknownOutcomeMustNotReplay = $true }
    Assert-LeafSmbServiceFields $Documents.ProbeResult $common
    Assert-LeafSmbServiceFields $Documents.ProbeResult @{ intentSha256 = $Hashes.ProbeIntent }
    Assert-LeafSmbServiceFields $Documents.ProbeResult.terminal @{ HttpStatus = 200; Found = $true; Owned = $true; Terminal = $true; ExecutionState = 'Succeeded'; ExitCode = 0; Accepted = $false; Outcome = 'GuestNotAccepted' }
    Assert-LeafSmbServiceFields $Documents.ProbeResult.terminal.Guest @{ schemaVersion = 1; Status = 'Stopped'; Nonce = $metadata.Nonce; Reason = 'ProbeFailed'; ExactMemberDomainVerified = $true; SystemVerified = $true; SecondaryLogonRunning = $false; RootAclRequests = 0; PasswordReceivedByScript = $false; FileContentsRead = $false; ProfileEnumeration = $false; AclWrites = 0; ConfigurationWrites = 0 }
    Assert-LeafSmbServiceFields $Documents.ProbeRemoval $common
    Assert-LeafSmbServiceFields $Documents.ProbeRemoval @{ intentSha256 = $Hashes.ProbeIntent; resultSha256 = $Hashes.ProbeResult; resourceId = $vm.id + '/runCommands/' + $probe.commandName; httpStatus = 404; verifiedAbsent = $true }
    $statusOwner = 'identity.profile-smb-root-acl.secondary-logon-status'
    Assert-LeafSmbServiceFields $Documents.StatusIntent @{ owner = $statusOwner; previewSha256 = $Hashes.Original; nonce = $metadata.Nonce; configurationWrites = 0; credentialsRead = $false; unknownOutcomeMustNotReplay = $true }
    foreach ($optional in @(@{ name = 'schemaVersion'; value = 1 }, @{ name = 'vmInstanceId'; value = $vm.vmInstanceId }, @{ name = 'metadataSha256'; value = $metadataHash })) { if ($Documents.StatusIntent.Contains($optional.name) -and -not (Test-LeafProfileEqual $Documents.StatusIntent[$optional.name] $optional.value)) { throw 'StatusIntentOptionalBindingChanged' } }
    if ($Documents.StatusIntent.sourceSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'StatusSourceProofRequired' }
    Assert-LeafSmbServiceFields $Documents.StatusResult @{ schemaVersion = 1; owner = $statusOwner; previewSha256 = $Hashes.Original; intentSha256 = $Hashes.StatusIntent }
    Assert-LeafSmbServiceFields $Documents.StatusResult.result @{ status = 'Verified'; nonce = $metadata.Nonce; exactMemberDomainVerified = $true; serviceState = 'Stopped'; startupMode = 'Manual'; configurationWrites = 0; credentialsRead = $false }
    return $metadata
}

function Assert-LeafSmbServiceFrozen {
    foreach ($relative in $files.Keys) {
        $null = Assert-LeafSmbServicePath $relative
        $entry = $files[$relative]; $entry.stream.Position = 0
        try { $actual = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($entry.stream)) } finally { $entry.stream.Position = 0 }
        if ($actual -cne $entry.sha256) { throw 'FrozenSourceOrEvidenceChanged' }
    }
}

function Assert-LeafSmbServicePrivatePaths {
    param([string[]]$Paths)
    foreach ($relative in @('private/avd/') + $Paths) {
        $null = Assert-LeafSmbServicePath $relative
        $reply = Invoke-LeafProfileProcess git @('-C', $root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'IgnoredPathRequired' }
        $reply = Invoke-LeafProfileProcess git @('-C', $root, 'ls-files', '--', $relative)
        if ($reply.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($reply.stdout)) { throw 'UntrackedPathRequired' }
    }
}

function Assert-LeafSmbServiceNativeTarget {
    param($Original, $Metadata, $Context, $Cli, $Vm, $Power)
    if (-not $Context -or $Context.Environment.Name -cne 'AzureCloud' -or $Context.Environment.ResourceManagerUrl -cne 'https://management.azure.com/' -or $Context.Tenant.Id -ine $Original.target.tenantId -or $Context.Subscription.Id -ine $Original.target.subscriptionId -or [string]::IsNullOrWhiteSpace($Context.Account.Id)) { throw 'CurrentSdkTargetRejected' }
    Assert-LeafSmbServiceFields $Cli @{ id = $Original.target.subscriptionId; tenantId = $Original.target.tenantId; environmentName = 'AzureCloud'; state = 'Enabled' }
    if ($Cli.user.name -ine $Context.Account.Id -or $Original.operatorSha256 -cne (Get-LeafSmbServiceIdentityHash $Context.Account.Id)) { throw 'CurrentOperatorRejected' }
    $states = @($Power.Statuses | Where-Object { [string]$_.Code -like 'PowerState/*' })
    if ($Vm.Id -ine $Original.vm.id -or [string]$Vm.VmId -ine $Original.vm.vmInstanceId -or $Vm.Name -cne $Original.vm.name -or ($Vm.Location -replace ' ', '').ToLowerInvariant() -cne 'swedencentral' -or $Vm.Tags['managed-by'] -cne 'bicep' -or $Vm.Tags['workload'] -cne 'identity' -or $Vm.StorageProfile.OsDisk.OsType -cne 'Windows' -or (Get-LeafSmbServiceIdentityHash $Vm.OSProfile.ComputerName) -cne $Metadata.ComputerSha256 -or $states.Count -ne 1 -or $states[0].Code -cne 'PowerState/running') { throw 'SameRunningOriginalMemberRequired' }
}

function Assert-LeafSmbServiceCurrent {
    param($Data)
    Assert-LeafSmbServiceFrozen
    if ($Data.hashes.Contains('state')) {
        $path = Assert-LeafSmbServicePath $Data.paths.state
        if (-not [IO.File]::Exists($path) -or ([IO.FileInfo]::new($path)).Length -gt 64KB -or (Get-LeafProfileFileHash $path) -cne $Data.hashes.state) { throw 'MutableStateChanged' }
    }
    $context = Get-AzContext -ErrorAction Stop
    if (-not $context -or $context.Tenant.Id -ine $Data.original.target.tenantId -or $context.Subscription.Id -ine $Data.original.target.subscriptionId) { throw 'CurrentSdkTargetRejected' }
    $cli = Invoke-LeafProfileAzRead @('account', 'show', '--query', '{id:id,tenantId:tenantId,environmentName:environmentName,state:state,user:{name:user.name,type:user.type}}')
    Assert-LeafSmbServiceFields $cli @{ id = $Data.original.target.subscriptionId; tenantId = $Data.original.target.tenantId; environmentName = 'AzureCloud'; state = 'Enabled' }
    $vm = Get-AzVM -ResourceGroupName $Data.original.vm.resourceGroupName -Name $Data.original.vm.name -DefaultProfile $context -ErrorAction Stop
    $power = Get-AzVM -ResourceGroupName $Data.original.vm.resourceGroupName -Name $Data.original.vm.name -Status -DefaultProfile $context -ErrorAction Stop
    Assert-LeafSmbServiceNativeTarget $Data.original $Data.metadata $context $cli $vm $power
    $Data.context = $context
}

function Save-LeafSmbServiceDocument {
    param($Data, [string]$Kind, $Value)
    $relative = $Data.paths[$Kind]; $path = Assert-LeafSmbServicePath $relative
    Assert-LeafSmbServicePrivatePaths @($relative, ($relative + '.' + [guid]::Empty.ToString('N') + '.tmp'))
    Assert-LeafSmbServiceFrozen
    $actual = if ([IO.File]::Exists($path)) { Get-LeafProfileFileHash $path } else { $null }
    if ($actual -cne $Data.hashes[$Kind] -or ($Kind -cne 'state' -and $actual)) { throw 'ImmutableOrChangedJournalRejected' }
    $text = ConvertTo-Json -InputObject $Value -Depth 12 -Compress -WarningAction Stop
    if (-not (Test-LeafProfileEqual $Value (ConvertFrom-LeafSmbServiceJson $text))) { throw 'JournalRoundTripRejected' }
    Save-LeafCanaryHostJournal $Value $path
    if ($Kind -cin @('start-intent', 'restore-intent')) { $runtime.IntentRecorded = $true }
    $Data.hashes[$Kind] = Get-LeafProfileFileHash $path
    $Data.documents[$Kind] = Copy-LeafProfileValue $Value
    if ($Kind -cne 'state') { $null = Open-LeafSmbServiceFile $relative }
}

function Read-LeafSmbServiceGuestResult {
    param([string]$Text, [string]$Nonce, [string]$Operation)
    if ([Text.Encoding]::UTF8.GetByteCount($Text) -gt 8192) { throw 'BoundedNativeOutputRequired' }
    $markers = [regex]::Matches($Text, '(?m)^LEAFIT_SMB_SECLOGON_SERVICE=(?<json>\{[^\r\n]*\})\s*$')
    if ($markers.Count -ne 1) { throw 'OneCompleteNativeMarkerRequired' }
    $result = ConvertFrom-LeafSmbServiceJson $markers[0].Groups['json'].Value
    $keys = @('status', 'nonce', 'exactMemberDomainVerified', 'systemVerified', 'serviceState', 'startupMode', 'serviceProcessSha256', 'configurationWrites', 'credentialsRead')
    if ($result -isnot [Collections.IDictionary] -or $result.Count -ne $keys.Count -or @($result.Keys | Where-Object { $_ -cnotin $keys }).Count) { throw 'ExactNativeResultRequired' }
    Assert-LeafSmbServiceFields $result @{ nonce = $Nonce; exactMemberDomainVerified = $true; systemVerified = $true; credentialsRead = $false }
    if ($result.configurationWrites -isnot [long] -or $result.configurationWrites -notin @(0L, 1L) -or $result.serviceState -cnotin @('Running', 'Stopped') -or $result.startupMode -cnotin @('Manual', 'Auto', 'Disabled')) { throw 'NativeResultRejected' }
    if (($result.serviceState -ceq 'Running' -and $result.serviceProcessSha256 -cnotmatch '^[A-F0-9]{64}$') -or ($result.serviceState -ceq 'Stopped' -and $null -ne $result.serviceProcessSha256)) { throw 'NativeProcessRejected' }
    if ($Operation -ceq 'Start') { Assert-LeafSmbServiceFields $result @{ status = 'Started'; serviceState = 'Running'; startupMode = 'Manual'; configurationWrites = 1 } }
    elseif ($Operation -ceq 'Restore') { Assert-LeafSmbServiceFields $result @{ status = 'Restored'; serviceState = 'Stopped'; startupMode = 'Manual' } }
    else { Assert-LeafSmbServiceFields $result @{ status = 'Verified'; configurationWrites = 0 } }
    return $result
}

function Invoke-LeafSmbServiceNative {
    param($Data, [string]$Operation, [string]$ProcessHash)
    Assert-LeafSmbServiceCurrent $Data
    $parameters = @{ Mode = $Operation; MetadataBase64 = $Data.original.attempts.Probe.metadataBase64 }
    if ($Operation -ceq 'Restore') { $parameters.ExpectedProcessSha256 = $ProcessHash }
    $runtime.Submissions++
    if ($Operation -cne 'Verify') { $runtime.ConfigurationWrites = $null }
    $reply = Invoke-AzVMRunCommand -ResourceGroupName $Data.original.vm.resourceGroupName -VMName $Data.original.vm.name -CommandId RunPowerShellScript -ScriptString $Data.source -Parameter $parameters -DefaultProfile $Data.context -ErrorAction Stop
    $text = @($reply.Value | ForEach-Object { $_.Message }) -join "`n"
    $result = Read-LeafSmbServiceGuestResult $text $Data.metadata.Nonce $Operation
    $runtime.ConfigurationWrites = $result.configurationWrites
    return $result
}

function New-LeafSmbServiceBinding {
    param($Data)
    return [ordered]@{
        schemaVersion = 1; owner = $owner; originalPreviewSha256 = $Data.originalHash
        sourceSha256 = $files['identity/Set-ProfileSmbLogonService.ps1'].sha256
        guestSourceSha256 = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($Data.source))
        metadataSha256 = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($Data.original.attempts.Probe.metadataBase64))
        vmInstanceId = $Data.original.vm.vmInstanceId; nonce = $Data.metadata.Nonce
        targetSha256 = Get-LeafProfileJsonHash ([ordered]@{ target = $Data.original.target; vm = $Data.original.vm })
        originalServiceState = 'Stopped'; originalStartupMode = 'Manual'; startupModeChanged = $false
    }
}

function New-LeafSmbServiceRecord {
    param($Data, [string]$Operation)
    $record = Copy-LeafProfileValue $Data.plan.binding
    $record.operation = $Operation; $record.previewSha256 = $Data.hashes.preview
    return $record
}

function Assert-LeafSmbServiceHistory {
    param($Data)
    if (-not (Test-LeafProfileEqual $Data.plan $Data.expectedPlan)) { throw 'ExactServicePreviewRequired' }
    $state = $Data.documents.state
    Assert-LeafSmbServiceFields $state @{ binding = $Data.plan.binding; previewSha256 = $Data.hashes.preview }
    if ($state.mode -cnotin @('Prepared', 'StartPending', 'Started', 'RestorePending', 'Restored')) { throw 'OwnedStateRequired' }
    if ($state.restoreRequired -isnot [bool] -or $state.restoreRequired -ne ($state.mode -cnotin @('Prepared', 'Restored'))) { throw 'OwnedRestorationStateRequired' }
    foreach ($operation in @('Start', 'Restore')) {
        $stem = $operation.ToLowerInvariant(); $intent = $Data.documents[$stem + '-intent']; $proof = $Data.documents[$stem + '-result']
        if ($proof -and -not $intent) { throw 'ResultWithoutIntentRejected' }
        if (-not $intent) { continue }
        $expected = New-LeafSmbServiceRecord $Data $operation
        $expected.operatorApproved = $true; $expected.unknownOutcomeMustNotReplay = $true
        if ($operation -ceq 'Restore') {
            if (-not $Data.documents['start-result']) { throw 'OwnedStartProofRequired' }
            $expected.startResultSha256 = $Data.hashes['start-result']
            $expected.expectedProcessSha256 = $Data.documents['start-result'].result.serviceProcessSha256
        }
        if (-not (Test-LeafProfileEqual $intent $expected)) { throw 'ExactImmutableIntentRequired' }
        if ($proof) {
            Assert-LeafSmbServiceFields $proof (New-LeafSmbServiceRecord $Data $operation)
            Assert-LeafSmbServiceFields $proof @{ intentSha256 = $Data.hashes[$stem + '-intent']; restoreRequired = ($operation -ceq 'Start') }
            $null = Read-LeafSmbServiceGuestResult ('LEAFIT_SMB_SECLOGON_SERVICE=' + (ConvertTo-Json -InputObject $proof.result -Depth 4 -Compress)) $Data.plan.binding.nonce $operation
        }
    }
    $pending = ($Data.documents['start-intent'] -and -not $Data.documents['start-result']) -or ($Data.documents['restore-intent'] -and -not $Data.documents['restore-result']) -or $state.mode -cin @('StartPending', 'RestorePending')
    if ($state.mode -ceq 'Prepared' -and $Data.documents['start-result']) { throw 'StateResultMismatch' }
    if ($state.mode -ceq 'Started' -and (-not $Data.documents['start-result'] -or $state.startResultSha256 -cne $Data.hashes['start-result'])) { throw 'StateResultMismatch' }
    if ($state.mode -ceq 'Restored' -and (-not $Data.documents['restore-result'] -or $state.restoreResultSha256 -cne $Data.hashes['restore-result'] -or $state.restoreRequired -isnot [bool] -or $state.restoreRequired)) { throw 'StateResultMismatch' }
    return [bool]$pending
}

function Invoke-LeafSmbServiceHost {
    param([string]$Operation, $Data, [bool]$Approved, [string]$Hash, $Io)
    if ($Operation -cnotin @('Start', 'Restore', 'Verify') -or ($Operation -cne 'Verify' -and (-not $Approved -or $Hash -cne $Data.hashes.preview))) { throw 'ExactApprovalRequired' }
    $pending = Assert-LeafSmbServiceHistory $Data
    if ($Operation -cne 'Verify' -and $pending) { throw 'PendingOutcomeUnresolved' }
    if ($Operation -ceq 'Start' -and ($Data.documents['start-intent'] -or $Data.documents.state.mode -cne 'Prepared')) { throw 'ConsumedStartMustNotReplay' }
    $repeatedRestore = $Operation -ceq 'Restore' -and $Data.documents.state.mode -ceq 'Restored'
    if ($Operation -ceq 'Restore' -and -not $repeatedRestore -and ($Data.documents.state.mode -cne 'Started' -or $Data.documents['restore-intent'])) { throw 'OwnedCompletedStartRequired' }
    $null = & $Io.Check $Data
    if ($Operation -ceq 'Verify' -or $repeatedRestore) {
        $observed = & $Io.Guest $Data Verify $null
        $owned = -not $pending -and $Data.documents.state.mode -cin @('Started', 'Restored')
        if ($owned -and $Data.documents.state.mode -ceq 'Started') {
            if ($observed.serviceState -cne 'Running' -or $observed.startupMode -cne 'Manual' -or $observed.serviceProcessSha256 -cne $Data.documents['start-result'].result.serviceProcessSha256) { throw 'OwnedProcessNoLongerCurrent' }
        } elseif ($owned -and ($observed.serviceState -cne 'Stopped' -or $observed.startupMode -cne 'Manual')) { throw 'OriginalStoppedStateNotCurrent' }
        return @{ status = $(if ($pending) { 'PendingOutcomeUnresolved' } elseif ($repeatedRestore) { 'NoChange' } elseif ($owned) { 'VerifiedOwned' } else { 'VerifiedUnowned' }); ownershipVerified = [bool]$owned; result = $observed }
    }
    $stem = $Operation.ToLowerInvariant(); $intent = New-LeafSmbServiceRecord $Data $Operation
    $intent.operatorApproved = $true; $intent.unknownOutcomeMustNotReplay = $true
    $processHash = $null
    if ($Operation -ceq 'Restore') {
        $processHash = $Data.documents['start-result'].result.serviceProcessSha256
        $intent.startResultSha256 = $Data.hashes['start-result']; $intent.expectedProcessSha256 = $processHash
    }
    $null = & $Io.Save $Data ($stem + '-intent') $intent
    $state = Copy-LeafProfileValue $Data.documents.state
    $state.mode = $Operation + 'Pending'; $state.restoreRequired = $true
    $null = & $Io.Save $Data state $state
    $null = & $Io.Check $Data
    $observed = & $Io.Guest $Data $Operation $processHash
    $proof = New-LeafSmbServiceRecord $Data $Operation
    $proof.intentSha256 = $Data.hashes[$stem + '-intent']; $proof.result = $observed; $proof.restoreRequired = $Operation -ceq 'Start'
    $null = & $Io.Save $Data ($stem + '-result') $proof
    $state.mode = if ($Operation -ceq 'Start') { 'Started' } else { 'Restored' }
    $state[$stem + 'ResultSha256'] = $Data.hashes[$stem + '-result']; $state.restoreRequired = $proof.restoreRequired
    $null = & $Io.Save $Data state $state
    return @{ status = $state.mode; ownershipVerified = $true; result = $observed }
}

function New-LeafSmbServiceFixture {
    return @{ Name = 'fixture-member'; Domain = 'fixture.invalid'; Role = 3; Member = $true; System = $true; ServiceName = 'seclogon'; State = 'Stopped'; StartupMode = 'Manual'; Process = 0; Starts = 0; Stops = 0; Reads = 0; Intent = $true; FailStart = $false; FailStop = $false; FailReadback = $false }
}

function Invoke-LeafSmbServiceSynthetic {
    param($Fixture, [string]$Operation, [string]$Packet, [string]$ProcessHash)
    & {
        param($Fixture, $Operation, $Packet, $ProcessHash)
        function Get-CimInstance {
            param($ClassName, $Filter, $Property, $OperationTimeoutSec, $ErrorAction)
            if ($ClassName -ceq 'Win32_ComputerSystem') {
                $Fixture.Reads++
                if ($Fixture.FailReadback -and $Fixture.Reads -gt 1) { throw 'SyntheticReadFailure' }
                return [pscustomobject]@{ Name = $Fixture.Name; Domain = $Fixture.Domain; DomainRole = $Fixture.Role; PartOfDomain = $Fixture.Member }
            }
            if ($ClassName -cne 'Win32_Service' -or $Filter -cne "Name='seclogon'") { throw 'SyntheticScopeFailure' }
            [pscustomobject]@{ Name = $Fixture.ServiceName; State = $Fixture.State; StartMode = $Fixture.StartupMode; ProcessId = $Fixture.Process }
        }
        function Get-LeafSmbServiceIsSystem { return $Fixture.System }
        function Start-Service {
            param($Name, $ErrorAction)
            if ($Name -cne 'seclogon' -or -not $Fixture.Intent -or $Fixture.State -cne 'Stopped' -or $Fixture.StartupMode -cne 'Manual') { throw 'SyntheticWriteGuardFailure' }
            $Fixture.Starts++; if ($Fixture.FailStart) { throw 'SyntheticStartFailure' }
            $Fixture.State = 'Running'; $Fixture.Process = 42
        }
        function Stop-Service {
            param($Name, $ErrorAction)
            if ($Name -cne 'seclogon' -or -not $Fixture.Intent -or $Fixture.State -cne 'Running' -or $Fixture.StartupMode -cne 'Manual') { throw 'SyntheticWriteGuardFailure' }
            $Fixture.Stops++; if ($Fixture.FailStop) { throw 'SyntheticStopFailure' }
            $Fixture.State = 'Stopped'; $Fixture.Process = 0
        }
        Invoke-LeafSmbServiceGuest $Operation $Packet $ProcessHash (Get-LeafSmbServiceAdapter)
    } $Fixture $Operation $Packet $ProcessHash
}

function Test-LeafSmbServiceOffline {
    param([string]$Source)
    $runtime.Check = Test-LeafSmbReadRetryClosed
    foreach ($retry in @($false, $true)) {
        foreach ($name in @('preview', 'state', 'start-intent', 'start-result', 'restore-intent', 'restore-result', 'lock')) {
            $runtime.Check++
            $expected = 'private/avd/profile-smb-acl-' + $(if ($retry) { 'read-retry-service' } else { 'secondary-service' }) + $(if ($name -ceq 'lock') { '.lock' } else { '-' + $name + '.json' })
            if ((Get-LeafSmbServiceEvidencePath $name $retry) -cne $expected) { throw 'OfflineAssertion' }
        }
    }
    foreach ($relative in @('nme/Stage-ProfileAdJoin.mjs', 'nme/Stage-ProfileAdJoinCleanRetry.mjs', 'nme/README.md')) { $runtime.Check++; $null = Assert-LeafSmbServicePath $relative }
    foreach ($relative in @('private/avd/unowned.mjs', 'nme/../identity/Target.ps1', 'nme/unapproved.js')) {
        $runtime.Check++; $rejected = $false
        try { $null = Assert-LeafSmbServicePath $relative } catch { $rejected = $true }
        if (-not $rejected) { throw 'OfflineAssertion' }
    }
    $metadata = @{ Nonce = 'a' * 32; ComputerSha256 = Get-LeafSmbServiceIdentityHash 'fixture-member'; DomainSha256 = Get-LeafSmbServiceIdentityHash 'fixture.invalid'; AdministratorSidSha256 = 'C' * 64; AdminGroupSidSha256 = 'D' * 64; PilotSidSha256 = 'E' * 64; DomainSid = 'S-1-5-21-1-2-3'; AccountName = 'stfixture'; ShareName = 'profiles'; PrivateIp = '10.0.0.4' }
    $packet = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $metadata -Compress)))
    $fixture = New-LeafSmbServiceFixture
    $runtime.Check++; $started = Invoke-LeafSmbServiceSynthetic $fixture Start $packet
    if ($started.status -cne 'Started' -or $fixture.Starts -ne 1 -or $started.serviceProcessSha256 -cne (Get-LeafSmbServiceIdentityHash '42')) { throw 'OfflineAssertion' }
    $runtime.Check++; $restored = Invoke-LeafSmbServiceSynthetic $fixture Restore $packet $started.serviceProcessSha256
    if ($restored.status -cne 'Restored' -or $fixture.Stops -ne 1 -or $restored.configurationWrites -ne 1) { throw 'OfflineAssertion' }
    $runtime.Check++; $again = Invoke-LeafSmbServiceSynthetic $fixture Restore $packet $started.serviceProcessSha256
    if ($again.status -cne 'Restored' -or $again.configurationWrites -or $fixture.Stops -ne 1 -or $fixture.Starts -ne 1) { throw 'OfflineAssertion' }
    foreach ($case in @('Disabled', 'Auto', 'Running', 'ForeignService', 'Computer', 'Domain', 'Dc', 'Workgroup', 'NotSystem', 'WrongProcess', 'BadMetadata', 'MissingProcess', 'InvalidMode')) {
        $runtime.Check++; $fixture = New-LeafSmbServiceFixture; $operation = 'Start'; $argument = $packet; $process = $null
        switch ($case) {
            Disabled { $fixture.StartupMode = 'Disabled' }; Auto { $fixture.StartupMode = 'Auto' }; Running { $fixture.State = 'Running'; $fixture.Process = 42 }
            ForeignService { $fixture.ServiceName = 'other' }; Computer { $fixture.Name = 'other' }; Domain { $fixture.Domain = 'other.invalid' }
            Dc { $fixture.Role = 5 }; Workgroup { $fixture.Member = $false }; NotSystem { $fixture.System = $false }
            WrongProcess { $operation = 'Restore'; $fixture.State = 'Running'; $fixture.Process = 43; $process = $started.serviceProcessSha256 }
            BadMetadata { $argument = 'invalid' }; MissingProcess { $operation = 'Restore' }; InvalidMode { $operation = 'other' }
        }
        $result = Invoke-LeafSmbServiceSynthetic $fixture $operation $argument $process
        if ($result.status -cne 'Refused' -or $fixture.Starts -or $fixture.Stops -or $result.configurationWrites) { throw 'OfflineAssertion' }
    }
    foreach ($case in @('FailStart', 'FailReadback', 'FailStop')) {
        $runtime.Check++; $fixture = New-LeafSmbServiceFixture; $fixture[$case] = $true; $operation = 'Start'; $process = $null
        if ($case -ceq 'FailStop') { $operation = 'Restore'; $fixture.State = 'Running'; $fixture.Process = 42; $process = $started.serviceProcessSha256 }
        $result = Invoke-LeafSmbServiceSynthetic $fixture $operation $packet $process
        if ($result.status -cne 'OutcomeUnknown' -or $result.configurationWrites -ne 1 -or ($fixture.Starts + $fixture.Stops) -ne 1) { throw 'OfflineAssertion' }
    }
    $runtime.Check++; $fixture = New-LeafSmbServiceFixture; $fixture.StartupMode = 'Disabled'
    if ((Invoke-LeafSmbServiceSynthetic $fixture Verify $packet).status -cne 'Verified' -or $fixture.Starts -or $fixture.Stops) { throw 'OfflineAssertion' }
    $runtime.Check++
    $original = @{
        schemaVersion = 1; owner = 'identity.profile-smb-root-acl'; scope = 'OneExistingMemberOneReadOnlyShareRootAcl'
        target = @{ tenantId = '00000000-0000-0000-0000-000000000001'; subscriptionId = '00000000-0000-0000-0000-000000000002' }
        vm = @{ id = '/subscriptions/00000000-0000-0000-0000-000000000002/resourceGroups/rg-identity-swc-1/providers/Microsoft.Compute/virtualMachines/vm-identity-swc-1-sync'; name = 'vm-identity-swc-1-sync'; resourceGroupName = 'rg-identity-swc-1'; vmInstanceId = '00000000-0000-0000-0000-000000000003' }
        memberBinding = @{ computerSha256 = $metadata.ComputerSha256; domainSha256 = $metadata.DomainSha256 }
        operatorSha256 = Get-LeafSmbServiceIdentityHash 'fixture-operator'
        attempts = @{ Probe = @{ kind = 'Probe'; nonce = $metadata.Nonce; metadataBase64 = $packet; metadataSha256 = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($packet)); sourceSha256 = 'E' * 64; runAsUser = ''; commandName = 'LeafProfileAcl' + $metadata.Nonce; deploymentName = 'LeafProfileAclDeploy' + $metadata.Nonce } }
    }
    $context = @{ Environment = @{ Name = 'AzureCloud'; ResourceManagerUrl = 'https://management.azure.com/' }; Tenant = @{ Id = $original.target.tenantId }; Subscription = @{ Id = $original.target.subscriptionId }; Account = @{ Id = 'fixture-operator' } }
    $cli = @{ id = $original.target.subscriptionId; tenantId = $original.target.tenantId; environmentName = 'AzureCloud'; state = 'Enabled'; user = @{ name = 'fixture-operator' } }
    $vm = @{ Id = $original.vm.id; VmId = $original.vm.vmInstanceId; Name = $original.vm.name; Location = 'Sweden Central'; Tags = @{ 'managed-by' = 'bicep'; workload = 'identity' }; StorageProfile = @{ OsDisk = @{ OsType = 'Windows' } }; OSProfile = @{ ComputerName = 'fixture-member' } }
    $power = @{ Statuses = @(@{ Code = 'PowerState/running' }) }
    Assert-LeafSmbServiceNativeTarget $original ([pscustomobject]$metadata) $context $cli $vm $power
    foreach ($case in @('SdkTenant', 'CliSubscription', 'Instance', 'Owner', 'Region', 'Power', 'Computer')) {
        $native = Copy-LeafProfileValue @{ context = $context; cli = $cli; vm = $vm; power = $power }
        switch ($case) {
            SdkTenant { $native.context.Tenant.Id = 'synthetic-other' }; CliSubscription { $native.cli.id = 'synthetic-other' }
            Instance { $native.vm.VmId = '00000000-0000-0000-0000-000000000004' }; Owner { $native.vm.Tags['managed-by'] = 'other' }
            Region { $native.vm.Location = 'germanywestcentral' }; Power { $native.power.Statuses[0].Code = 'PowerState/stopped' }; Computer { $native.vm.OSProfile.ComputerName = 'other' }
        }
        $rejected = $false; try { Assert-LeafSmbServiceNativeTarget $original ([pscustomobject]$metadata) $native.context $native.cli $native.vm $native.power } catch { $rejected = $true }
        if (-not $rejected) { throw 'OfflineAssertion' }
    }
    $runtime.Check++
    $hashes = @{ Original = 'A' * 64; ProbeIntent = 'B' * 64; ProbeResult = 'C' * 64; StatusIntent = 'D' * 64 }
    $probeIntent = @{ schemaVersion = 1; owner = $original.owner; previewSha256 = $hashes.Original; nonce = $metadata.Nonce; kind = 'Probe'; vmId = $original.vm.id; vmInstanceId = $original.vm.vmInstanceId; sourceSha256 = $original.attempts.Probe.sourceSha256; metadataSha256 = $original.attempts.Probe.metadataSha256; commandName = $original.attempts.Probe.commandName; deploymentName = $original.attempts.Probe.deploymentName; operatorApproved = $true; unknownOutcomeMustNotReplay = $true }
    $guest = @{ schemaVersion = 1; Status = 'Stopped'; Nonce = $metadata.Nonce; Reason = 'ProbeFailed'; ExactMemberDomainVerified = $true; SystemVerified = $true; SecondaryLogonRunning = $false; RootAclRequests = 0; PasswordReceivedByScript = $false; FileContentsRead = $false; ProfileEnumeration = $false; AclWrites = 0; ConfigurationWrites = 0 }
    $documents = @{
        ProbeIntent = $probeIntent
        ProbeResult = @{ schemaVersion = 1; owner = $original.owner; previewSha256 = $hashes.Original; intentSha256 = $hashes.ProbeIntent; nonce = $metadata.Nonce; terminal = @{ HttpStatus = 200; Found = $true; Owned = $true; Terminal = $true; ExecutionState = 'Succeeded'; ExitCode = 0; Accepted = $false; Outcome = 'GuestNotAccepted'; Guest = $guest } }
        ProbeRemoval = @{ schemaVersion = 1; owner = $original.owner; previewSha256 = $hashes.Original; intentSha256 = $hashes.ProbeIntent; resultSha256 = $hashes.ProbeResult; nonce = $metadata.Nonce; resourceId = $original.vm.id + '/runCommands/' + $original.attempts.Probe.commandName; httpStatus = 404; verifiedAbsent = $true }
        StatusIntent = @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.secondary-logon-status'; previewSha256 = $hashes.Original; nonce = $metadata.Nonce; vmInstanceId = $original.vm.vmInstanceId; metadataSha256 = $original.attempts.Probe.metadataSha256; sourceSha256 = 'F' * 64; configurationWrites = 0; credentialsRead = $false; unknownOutcomeMustNotReplay = $true }
        StatusResult = @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.secondary-logon-status'; previewSha256 = $hashes.Original; intentSha256 = $hashes.StatusIntent; result = @{ status = 'Verified'; nonce = $metadata.Nonce; exactMemberDomainVerified = $true; serviceState = 'Stopped'; startupMode = 'Manual'; configurationWrites = 0; credentialsRead = $false } }
    }
    $null = Assert-LeafSmbServiceOriginal $original $documents $hashes ('E' * 64)
    $runtime.Check++; $minimal = Copy-LeafProfileValue $documents
    foreach ($field in @('schemaVersion', 'vmInstanceId', 'metadataSha256')) { $minimal.StatusIntent.Remove($field) }
    $null = Assert-LeafSmbServiceOriginal $original $minimal $hashes ('E' * 64)
    foreach ($case in @('OptionalInstance', 'CredentialRead', 'ConfigurationWrite', 'Replay')) {
        $runtime.Check++; $proofs = Copy-LeafProfileValue $documents
        switch ($case) { OptionalInstance { $proofs.StatusIntent.vmInstanceId = 'synthetic-other' }; CredentialRead { $proofs.StatusIntent.credentialsRead = $true }; ConfigurationWrite { $proofs.StatusIntent.configurationWrites = 1 }; Replay { $proofs.StatusIntent.unknownOutcomeMustNotReplay = $false } }
        $rejected = $false; try { $null = Assert-LeafSmbServiceOriginal $original $proofs $hashes ('E' * 64) } catch { $rejected = $true }
        if (-not $rejected) { throw 'OfflineAssertion' }
    }
    foreach ($case in @('Nonce', 'Source', 'StatusIntentHash', 'ProbeResultHash', 'Removed', 'Terminal', 'Disabled', 'ForeignOwner')) {
        $proofs = Copy-LeafProfileValue $documents
        switch ($case) {
            Nonce { $proofs.StatusResult.result.nonce = 'b' * 32 }; Source { $proofs.ProbeIntent.sourceSha256 = '0' * 64 }
            StatusIntentHash { $proofs.StatusResult.intentSha256 = '0' * 64 }; ProbeResultHash { $proofs.ProbeRemoval.resultSha256 = '0' * 64 }
            Removed { $proofs.ProbeRemoval.verifiedAbsent = $false }; Terminal { $proofs.ProbeResult.terminal.Terminal = $false }
            Disabled { $proofs.StatusResult.result.startupMode = 'Disabled' }; ForeignOwner { $proofs.StatusResult.owner = 'other' }
        }
        $rejected = $false; try { $null = Assert-LeafSmbServiceOriginal $original $proofs $hashes ('E' * 64) } catch { $rejected = $true }
        if (-not $rejected) { throw 'OfflineAssertion' }
    }
    $binding = @{ schemaVersion = 1; owner = $owner; originalPreviewSha256 = 'A' * 64; sourceSha256 = 'B' * 64; guestSourceSha256 = 'C' * 64; metadataSha256 = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($packet)); vmInstanceId = '00000000-0000-0000-0000-000000000003'; nonce = $metadata.Nonce; targetSha256 = 'D' * 64; originalServiceState = 'Stopped'; originalStartupMode = 'Manual'; startupModeChanged = $false }
    $plan = @{ binding = $binding; sources = @{}; inputs = @{} }; $planHash = 'F' * 64
    $data = @{ plan = Copy-LeafProfileValue $plan; expectedPlan = Copy-LeafProfileValue $plan; hashes = @{ preview = $planHash }; documents = @{ state = @{ binding = Copy-LeafProfileValue $binding; previewSha256 = $planHash; mode = 'Prepared'; restoreRequired = $false } }; fixture = New-LeafSmbServiceFixture; failGuest = $false; rejectTarget = $false; calls = 0 }
    $io = @{
        Check = { param($Data) if ($Data.rejectTarget) { throw 'SyntheticTargetMismatch' } }
        Save = { param($Data, $Kind, $Value) $Data.documents[$Kind] = Copy-LeafProfileValue $Value; $Data.hashes[$Kind] = Get-LeafProfileJsonHash $Value }
        Guest = {
            param($Data, $Operation, $ProcessHash)
            $Data.calls++
            if ($Operation -cne 'Verify' -and (-not $Data.documents[$Operation.ToLowerInvariant() + '-intent'] -or $Data.documents.state.mode -cne ($Operation + 'Pending'))) { throw 'SyntheticIntentRequired' }
            if ($Data.failGuest) { throw 'SyntheticUnknownOutcome' }
            $result = Invoke-LeafSmbServiceSynthetic $Data.fixture $Operation $packet $ProcessHash
            Read-LeafSmbServiceGuestResult ('LEAFIT_SMB_SECLOGON_SERVICE=' + (ConvertTo-Json -InputObject $result -Compress)) $metadata.Nonce $Operation
        }
    }
    $baseline = Copy-LeafProfileValue $data
    $runtime.Check++; $null = Invoke-LeafSmbServiceHost Start $data $true $planHash $io
    $proof = $data.documents['start-result']
    Assert-LeafSmbServiceFields $proof @{ schemaVersion = 1; owner = $owner; operation = 'Start'; originalPreviewSha256 = $binding.originalPreviewSha256; sourceSha256 = $binding.sourceSha256; vmInstanceId = $binding.vmInstanceId; metadataSha256 = $binding.metadataSha256; intentSha256 = $data.hashes['start-intent']; originalServiceState = 'Stopped'; originalStartupMode = 'Manual'; startupModeChanged = $false; restoreRequired = $true }
    if ($proof.result.status -cne 'Started' -or $data.fixture.Starts -ne 1 -or $data.documents.state.mode -cne 'Started') { throw 'OfflineAssertion' }
    $ownedStart = Copy-LeafProfileValue $data
    $runtime.Check++; $null = Invoke-LeafSmbServiceHost Restore $data $true $planHash $io
    $runtime.Check++; $repeat = Invoke-LeafSmbServiceHost Restore $data $true $planHash $io
    if ($repeat.status -cne 'NoChange' -or $data.fixture.Starts -ne 1 -or $data.fixture.Stops -ne 1 -or $data.documents.state.mode -cne 'Restored') { throw 'OfflineAssertion' }
    foreach ($case in @('Approval', 'PreviewHash', 'Source', 'Nonce', 'Target', 'UnknownIntent', 'MissingStartProof', 'WrongOwnedProcess')) {
        $runtime.Check++; $data = Copy-LeafProfileValue $(if ($case -ceq 'WrongOwnedProcess') { $ownedStart } else { $baseline }); $approved = $true; $hash = $planHash; $operation = 'Start'
        switch ($case) {
            Approval { $approved = $false }; PreviewHash { $hash = '0' * 64 }; Source { $data.plan.binding.sourceSha256 = '0' * 64 }; Nonce { $data.plan.binding.nonce = 'b' * 32 }; Target { $data.rejectTarget = $true }
            UnknownIntent { $data.failGuest = $true; try { $null = Invoke-LeafSmbServiceHost Start $data $true $planHash $io } catch { }; $data.failGuest = $false; $data.calls = 0 }
            MissingStartProof { $operation = 'Restore' }; WrongOwnedProcess { $operation = 'Restore'; $data.fixture.Process = 43; $data.fixture.Starts = 0; $data.calls = 0 }
        }
        $rejected = $false; try { $null = Invoke-LeafSmbServiceHost $operation $data $approved $hash $io } catch { $rejected = $true }
        if (-not $rejected -or $data.fixture.Starts -or $data.fixture.Stops) { throw 'OfflineAssertion' }
        if ($case -ceq 'UnknownIntent' -and $data.calls) { throw 'OfflineAssertion' }
    }
    $runtime.Check++; $data = Copy-LeafProfileValue $baseline; $data.failGuest = $true
    try { $null = Invoke-LeafSmbServiceHost Start $data $true $planHash $io } catch { }
    $data.failGuest = $false; $data.fixture.State = 'Running'; $data.fixture.Process = 42
    $verified = Invoke-LeafSmbServiceHost Verify $data $false $null $io
    if ($verified.status -cne 'PendingOutcomeUnresolved' -or $verified.ownershipVerified -or $data.fixture.Starts -or $data.fixture.Stops -or $data.documents.Contains('start-result')) { throw 'OfflineAssertion' }
    $runtime.Check++; $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($Source, [ref]$tokens, [ref]$errors)
    $commands = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true))
    if ($errors.Count -or @($commands | Where-Object { $_.GetCommandName() -cin @('Start-Service', 'Stop-Service') }).Count -ne 2 -or $Source -match 'Set-Service|Set-ItemProperty|Start-Sleep|Start-AzVM|Invoke-Expression|Get-AD|Get-AzAccessToken') { throw 'OfflineAssertion' }
    foreach ($command in @($commands | Where-Object { $_.GetCommandName() -cin @('Start-Service', 'Stop-Service') })) { if ($command.Extent.Text -cnotin @("Start-Service -Name 'seclogon' -ErrorAction Stop", "Stop-Service -Name 'seclogon' -ErrorAction Stop")) { throw 'OfflineAssertion' } }
    $runtime.Check++; $rejected = $false; try { $null = ConvertFrom-LeafSmbServiceJson '{"nonce":"a","Nonce":"b"}' } catch { $rejected = $true }; if (-not $rejected) { throw 'OfflineAssertion' }
    $runtime.Check++; $ps51 = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    if (-not [IO.File]::Exists($ps51)) { throw 'WindowsPowerShell51RequiredForOfflineCheck' }
    $definitions = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Extent.Text }) -join "`n"
    $testFunctions = (Get-LeafSmbServiceFunctions 'identity/Set-ProfileSmbLogonService.ps1' @('New-LeafSmbServiceFixture', 'Invoke-LeafSmbServiceSynthetic')) -join "`n"
    $payload = "`$source = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('" + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Source)) + "'));`$tokens = `$errors = `$null;`$null = [Management.Automation.Language.Parser]::ParseInput(`$source, [ref]`$tokens, [ref]`$errors);if (`$errors.Count -or `$PSVersionTable.PSVersion.Major -ne 5) { throw 'ParseFailed' }`n" + $definitions + "`n" + $testFunctions + "`n`$packet = '$packet'`n" + @'
$fixture = New-LeafSmbServiceFixture
$started = Invoke-LeafSmbServiceSynthetic $fixture Start $packet
$restored = Invoke-LeafSmbServiceSynthetic $fixture Restore $packet $started.serviceProcessSha256
$repeat = Invoke-LeafSmbServiceSynthetic $fixture Restore $packet $started.serviceProcessSha256
if ($started.status -cne 'Started' -or $restored.status -cne 'Restored' -or $repeat.configurationWrites -ne 0 -or $fixture.Starts -ne 1 -or $fixture.Stops -ne 1) { throw 'ScmFailed' }
[Console]::Out.Write('PS51_SERVICE_CHECKS_PASSED')
'@
    $start = [Diagnostics.ProcessStartInfo]::new(); $start.FileName = $ps51; $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $start.RedirectStandardOutput = $start.RedirectStandardError = $true
    foreach ($argument in @('-NoProfile', '-NonInteractive', '-Command', '$ErrorActionPreference="Stop"; try { & ([scriptblock]::Create([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd())))) } catch { [Console]::Out.Write("PS51_SERVICE_CHECKS_FAILED"); exit 1 }')) { $start.ArgumentList.Add($argument) }
    $process = [Diagnostics.Process]::new(); $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'OfflineProcessFailed' }
        $process.StandardInput.Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($payload))); $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync(); $process.WaitForExit()
        $output = $stdout.GetAwaiter().GetResult(); $errorOutput = $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0 -or $output -cne 'PS51_SERVICE_CHECKS_PASSED' -or -not [string]::IsNullOrWhiteSpace($errorOutput)) { throw 'OfflinePs51Failed' }
    } finally { $process.Dispose() }
    return [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $runtime.Check; ComposedWindowsPowerShell51Parsed = $true; NativeMutationAdapterFaked = $true; PrivateInputsRead = $false; CloudActions = 0; ServiceChanges = 0; StateWrites = 0 }
}

try {
    if ($CaptureRecovery -and $FreshReadRetry) { throw 'SeparateCaptureServiceNamespaceRequired' }
    if ($AccessDiagnostic -and -not $CaptureRecovery) { throw 'AccessDiagnosticRequiresVerifiedCapture' }
    if ($NativeReadControl -and -not $AccessDiagnostic) { throw 'NativeReadRequiresClosedAccessDiagnostic' }
    if ($AfterMetadataRepair -and -not $NativeReadControl) { throw 'PostRepairRequiresClosedNativeRead' }
    if ($PreparationRecovery -and -not $AfterMetadataRepair) { throw 'PreparationRecoveryRequiresPostRepairProof' }
    if ($CheckOnly) { if ($Mode -cnotin @('Preview', 'CheckOnly')) { throw 'ArgumentsRejected' }; $Mode = 'CheckOnly' }
    if (($Mode -cin @('Preview', 'Verify', 'CheckOnly') -and ($OperatorApproved -or $PreviewSha256)) -or ($Mode -cin @('Start', 'Restore') -and (-not $OperatorApproved -or $PreviewSha256 -cnotmatch '^[A-F0-9]{64}$'))) { throw 'ArgumentsRejected' }
    foreach ($library in @(
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Get-LeafProfileJsonHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead') },
        @{ path = 'identity/Deploy-PilotCounterpart.ps1'; names = @('Save-LeafCanaryHostJournal') }
    )) { . ([scriptblock]::Create(((Get-LeafSmbServiceFunctions $library.path $library.names) -join "`n"))) }
    $source = Get-LeafSmbServiceSource
    if ($Mode -ceq 'CheckOnly') { Test-LeafSmbServiceOffline $source; return }
    foreach ($library in @(
        @{ path = 'identity/Read-ProfileRootAclSmb.ps1'; names = @('Get-LeafSmbSources') },
        @{ path = 'identity/Inspect-ProfileRootAclSmb.ps1'; names = @('Get-LeafSmbRootAclSource') },
        @{ path = 'nme/Test-ProfileRootAcl.ps1'; names = @('Get-LeafProfileRootAclWorkerSource') }
    )) { . ([scriptblock]::Create(((Get-LeafSmbServiceFunctions $library.path $library.names) -join "`n"))) }
    $inputPaths = [ordered]@{
        Original = 'private/avd/profile-smb-acl-preview.json'
        StatusIntent = 'private/avd/profile-smb-acl-secondary-logon-status-intent.json'
        StatusResult = 'private/avd/profile-smb-acl-secondary-logon-status-result.json'
        ProbeIntent = 'private/avd/profile-smb-acl-probe-intent.json'
        ProbeResult = 'private/avd/profile-smb-acl-probe-result.json'
        ProbeRemoval = 'private/avd/profile-smb-acl-probe-removal.json'
    }
    if ($FreshReadRetry) { $retryInputs = Get-LeafSmbReadRetryInputs; foreach ($alias in $retryInputs.Keys) { $inputPaths[$alias] = $retryInputs[$alias] } }
    if ($CaptureRecovery) { $captureInputs = Get-LeafSmbCaptureProofPaths; foreach ($alias in $captureInputs.Keys) { $inputPaths[$alias] = $captureInputs[$alias] } }
    if ($AccessDiagnostic) { $accessInputs = Get-LeafSmbAccessProofPaths; foreach ($alias in $accessInputs.Keys) { $inputPaths[$alias] = $accessInputs[$alias] } }
    if ($NativeReadControl) { $nativeInputs = Get-LeafSmbNativeProofPaths; foreach ($alias in $nativeInputs.Keys) { $inputPaths[$alias] = $nativeInputs[$alias] } }
    if ($AfterMetadataRepair) { $repairInputs = Get-LeafSmbPostRepairProofPaths; foreach ($alias in $repairInputs.Keys) { $inputPaths[$alias] = $repairInputs[$alias] } }
    if ($PreparationRecovery) { $preparationInputs = Get-LeafSmbPreparationProofPaths; foreach ($alias in $preparationInputs.Keys) { $inputPaths[$alias] = $preparationInputs[$alias] }; if ($Mode -cin @('Preview', 'Start')) { foreach ($path in @('private/avd/profile-smb-acl-netbios-read-preview.json', 'private/avd/profile-smb-acl-netbios-read-probe-intent.json', 'private/avd/profile-smb-acl-netbios-read-intent.json')) { if (Test-Path -LiteralPath (Join-Path $root $path)) { throw 'PreparationRecoveryMustPrecedeAnyReaderAttempt' } } } }
    $paths = [ordered]@{}
    foreach ($kind in @('preview', 'state', 'start-intent', 'start-result', 'restore-intent', 'restore-result')) { $paths[$kind] = Get-LeafSmbServiceEvidencePath $kind ([bool]$FreshReadRetry) ([bool]$CaptureRecovery) ([bool]$AccessDiagnostic) ([bool]$NativeReadControl) ([bool]$AfterMetadataRepair) ([bool]$PreparationRecovery) }
    $lockPath = Get-LeafSmbServiceEvidencePath lock ([bool]$FreshReadRetry) ([bool]$CaptureRecovery) ([bool]$AccessDiagnostic) ([bool]$NativeReadControl) ([bool]$AfterMetadataRepair) ([bool]$PreparationRecovery)
    Assert-LeafSmbServicePrivatePaths (@($inputPaths.Values) + @($paths.Values) + @($lockPath))
    $lock = [IO.FileStream]::new((Assert-LeafSmbServicePath $lockPath), [IO.FileMode]::OpenOrCreate, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    $inputs = @{}; $inputHashes = @{}
    foreach ($kind in $inputPaths.Keys) {
        $text = Open-LeafSmbServiceFile $inputPaths[$kind]
        $inputs[$kind] = if ($kind -cin @('RepairReaderArchive', 'RepairServiceArchive', 'PreparationReaderArchive', 'PreparationServiceArchive')) { $null } else { ConvertFrom-LeafSmbServiceJson $text }
        $inputHashes[$kind] = $files[$inputPaths[$kind]].sha256
    }
    if ($CaptureRecovery) { Assert-LeafSmbCaptureProof $inputs.Original.vm $inputs $inputHashes }
    if ($AccessDiagnostic) { Assert-LeafSmbAccessProof $inputs.Original.vm $inputs $inputHashes }
    if ($NativeReadControl) { Assert-LeafSmbNativeProof $inputs.Original.vm $inputs $inputHashes }
    if ($AfterMetadataRepair) { Assert-LeafSmbPostRepairProof $inputs.Original.vm $inputs $inputHashes }
    if ($PreparationRecovery) { Assert-LeafSmbPreparationProof $inputs.Original.vm $inputs $inputHashes }
    if ($FreshReadRetry) {
        $archives = Get-LeafSmbReadRetryInputs -Archives
        foreach ($alias in $archives.Keys) { Assert-LeafSmbServicePrivatePaths @($archives[$alias]); $null = Open-LeafSmbServiceFile $archives[$alias]; $inputHashes[$alias] = $files[$archives[$alias]].sha256 }
        Assert-LeafSmbReadRetryClosed $inputs.Original $inputs $inputHashes
    }
    $oldSources = Get-LeafSmbSources
    $oldProbeHash = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($oldSources.Probe.Replace("`r`n", "`n").TrimEnd() + "`n"))
    $metadata = Assert-LeafSmbServiceOriginal $inputs.Original $inputs $inputHashes $oldProbeHash
    $runtime.NonceSha256 = Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($metadata.Nonce))
    if ($inputs.Original.sources -isnot [Collections.IDictionary] -or -not $inputs.Original.sources.Count) { throw 'OriginalPublicSourcesRequired' }
    foreach ($relative in $inputs.Original.sources.Keys) {
        if ($relative -cnotmatch '^(?:identity|avd|nme)/') { throw 'PublicSourceOnlyRequired' }
        $null = Open-LeafSmbServiceFile $relative
        if ($files[$relative].sha256 -cne $inputs.Original.sources[$relative]) {
            if ($AccessDiagnostic -and $relative -ceq 'identity/Inspect-ProfileRootAclSmb.ps1') {
                $archive = 'private/avd/profile-smb-acl-inspect-before-access-diagnostic.ps1'
                Assert-LeafSmbServicePrivatePaths @($archive)
                $null = Open-LeafSmbServiceFile $archive
                if ($files[$archive].sha256 -cne $inputs.Original.sources[$relative]) { throw 'ExactOriginalReadOnlyGuestArchiveRequired' }
                continue
            }
            if ($CaptureRecovery -and $relative -ceq 'identity/profile-root-acl-smb.bicep') {
                $archive = 'private/avd/profile-smb-acl-template-before-output-capture.bicep'
                Assert-LeafSmbServicePrivatePaths @($archive)
                $oldTemplate = Open-LeafSmbServiceFile $archive
                if ($files[$archive].sha256 -cne $inputs.Original.sources[$relative]) { throw 'ExactOriginalTemplateArchiveRequired' }
                $expected = $oldTemplate.Replace("`r`n", "`n").TrimEnd()
                foreach ($line in @("output resultText string = inspection.properties.instanceView.?output ?? ''", "output executionState string = inspection.properties.instanceView.?executionState ?? 'Unknown'", 'output exitCode int = inspection.properties.instanceView.?exitCode ?? -1')) { if (-not $expected.Contains($line)) { throw 'OnlyRedundantTemplateOutputsMayChange' }; $expected = $expected.Replace($line, '').TrimEnd() }
                if ((Open-LeafSmbServiceFile $relative).Replace("`r`n", "`n").TrimEnd() -cne $expected.TrimEnd()) { throw 'OnlyRedundantTemplateOutputsMayChange' }
                continue
            }
            if ($relative -cne 'identity/Read-ProfileRootAclSmb.ps1') { throw 'OriginalPublicSourceChanged' }
            $archive = 'private/avd/profile-smb-acl-host-before-seclogon.ps1'
            Assert-LeafSmbServicePrivatePaths @($archive)
            $null = Open-LeafSmbServiceFile $archive
            if ($files[$archive].sha256 -cne $inputs.Original.sources[$relative] -or $oldProbeHash -cne $inputs.Original.attempts.Probe.sourceSha256) { throw 'ExactOriginalProbeHostArchiveRequired' }
        }
    }
    $data = @{ original = $inputs.Original; originalHash = $inputHashes.Original; metadata = $metadata; source = $source; paths = $paths; documents = @{}; hashes = @{}; context = $null }
    $publicHashes = [ordered]@{}
    foreach ($relative in $files.Keys) { if (-not $relative.StartsWith('private/', [StringComparison]::Ordinal)) { $publicHashes[$relative] = $files[$relative].sha256 } }
    $data.expectedPlan = [ordered]@{ binding = New-LeafSmbServiceBinding $data; sources = $publicHashes; inputs = $inputHashes }
    foreach ($kind in $paths.Keys) {
        $path = Assert-LeafSmbServicePath $paths[$kind]
        if (-not [IO.File]::Exists($path)) { continue }
        if ($kind -ceq 'state') {
            $stream = [IO.File]::Open($path, 'Open', 'Read', 'Read')
            $reader = $null
            try {
                if ($stream.Length -le 0 -or $stream.Length -gt 64KB) { throw 'BoundedStateRequired' }
                $data.hashes[$kind] = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)); $stream.Position = 0
                $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true), $false, 4096, $true)
                $data.documents[$kind] = ConvertFrom-LeafSmbServiceJson ($reader.ReadToEnd())
            } finally { if ($reader) { $reader.Dispose() }; $stream.Dispose() }
        }
        else { $data.documents[$kind] = ConvertFrom-LeafSmbServiceJson (Open-LeafSmbServiceFile $paths[$kind]); $data.hashes[$kind] = $files[$paths[$kind]].sha256 }
    }
    $io = @{ Check = { param($Data) Assert-LeafSmbServiceCurrent $Data }; Save = { param($Data, $Kind, $Value) Save-LeafSmbServiceDocument $Data $Kind $Value }; Guest = { param($Data, $Operation, $ProcessHash) Invoke-LeafSmbServiceNative $Data $Operation $ProcessHash } }
    if ($Mode -ceq 'Preview') {
        if (-not $data.documents.preview) {
            if ($data.documents.Count) { throw 'OrphanServiceEvidenceRejected' }
            Assert-LeafSmbServiceCurrent $data
            Save-LeafSmbServiceDocument $data preview $data.expectedPlan
            Save-LeafSmbServiceDocument $data state @{ binding = $data.expectedPlan.binding; previewSha256 = $data.hashes.preview; mode = 'Prepared'; restoreRequired = $false }
        }
        $data.plan = $data.documents.preview
        $pending = Assert-LeafSmbServiceHistory $data
        if ($pending) { throw 'PendingOutcomeUnresolved' }
        Assert-LeafSmbServiceCurrent $data
        [pscustomobject]@{ Status = 'PreviewReady'; PreviewSha256 = $data.hashes.preview; SourceSha256 = $data.plan.binding.sourceSha256; MetadataSha256 = $data.plan.binding.metadataSha256; NonceSha256 = $runtime.NonceSha256; Submissions = 0; ConfigurationWrites = 0; CredentialsRead = $false }
    } else {
        $data.plan = $data.documents.preview
        $outcome = Invoke-LeafSmbServiceHost $Mode $data ([bool]$OperatorApproved) $PreviewSha256 $io
        [pscustomobject]@{ Status = $outcome.status; OwnershipVerified = $outcome.ownershipVerified; ServiceState = $outcome.result.serviceState; StartupMode = $outcome.result.startupMode; ServiceProcessSha256 = $outcome.result.serviceProcessSha256; NonceSha256 = $runtime.NonceSha256; Submissions = $runtime.Submissions; ConfigurationWrites = $runtime.ConfigurationWrites; CredentialsRead = $false; RestoreRequired = ($data.documents.state.mode -cne 'Restored' -and [bool]$data.documents['start-intent']) }
    }
} catch {
    if ($Mode -ceq 'CheckOnly') { throw ('OfflineCheckFailedCase' + $runtime.Check) }
    $unresolved = $runtime.IntentRecorded -or $_.Exception.Message -ceq 'PendingOutcomeUnresolved' -or ($runtime.Submissions -and $Mode -cin @('Start', 'Restore'))
    $known = @('BindingRejected', 'OriginalVmRejected', 'OriginalPublicSourceChanged', 'OriginalTargetRejected', 'CurrentSdkTargetRejected', 'CurrentOperatorRejected', 'SameRunningOriginalMemberRequired', 'StatusIntentOptionalBindingChanged', 'ExactOriginalProbeHostArchiveRequired', 'PendingOutcomeUnresolved')
    $reason = if ($_.Exception.Message -cin $known) { $_.Exception.Message } else { 'ServicePreparationGuardStopped' }
    [pscustomobject]@{ Status = $(if ($unresolved) { 'PendingOutcomeUnresolved' } else { 'Stopped' }); Reason = $reason; ErrorLine = $_.InvocationInfo.ScriptLineNumber; NonceSha256 = $runtime.NonceSha256; Submissions = $runtime.Submissions; ConfigurationWrites = $runtime.ConfigurationWrites; CredentialsRead = $false }
} finally {
    foreach ($entry in $files.Values) { $entry.stream.Dispose() }
    if ($lock) { $lock.Dispose() }
    $Error.Clear()
}