#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly, [switch]$Run, [switch]$GuestSysprep, [Parameter()][ValidateRange(1,2147483647)][int]$TaskId)

$ErrorActionPreference = 'Stop'
if ($CheckOnly -and $Run) { throw 'Offline checks cannot run a remote diagnostic.' }
if ($Run -and -not $GuestSysprep -and -not $TaskId) { throw 'Select the exact metadata-reviewed failed task.' }
if ($GuestSysprep -and $TaskId) { throw 'Guest Sysprep status and failed-task projection are separate diagnostics.' }
$repo = Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'identity/Target.ps1')
. (Join-Path $PSScriptRoot 'RestApi.ps1')
. (Join-Path $PSScriptRoot 'PrivateWorker.ps1')

function Get-LeafImageSysprepProbeSource {
    return @'
param([string]$CaptureNotBeforeUtc)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$minimumTime = [datetimeoffset]::Parse($CaptureNotBeforeUtc)
$processes = @(Get-Process -Name 'sysprep' -ErrorAction SilentlyContinue)
$status = Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\Setup\Status\SysprepStatus' -ErrorAction SilentlyContinue
$setup = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Setup\State' -ErrorAction SilentlyContinue
$encryptionState = -1
$protectionState = -1
$encryptionPercentage = -1
$volumes = @(Get-CimInstance -Namespace 'root/CIMV2/Security/MicrosoftVolumeEncryption' -ClassName Win32_EncryptableVolume -Filter ("DriveLetter='" + $env:SystemDrive + "'") -ErrorAction SilentlyContinue)
if ($volumes.Count -eq 1) {
    $conversion = Invoke-CimMethod -InputObject $volumes[0] -MethodName GetConversionStatus -ErrorAction Stop
    $protection = Invoke-CimMethod -InputObject $volumes[0] -MethodName GetProtectionStatus -ErrorAction Stop
    if ($conversion.ReturnValue -eq 0 -and $protection.ReturnValue -eq 0) {
        $encryptionState = [int]$conversion.ConversionStatus
        $encryptionPercentage = [int]$conversion.EncryptionPercentage
        $protectionState = [int]$protection.ProtectionStatus
    }
}
$imageState = if ($setup.ImageState -in @('IMAGE_STATE_COMPLETE','IMAGE_STATE_UNDEPLOYABLE','IMAGE_STATE_GENERALIZE_RESEAL_TO_OOBE','IMAGE_STATE_GENERALIZE_RESEAL_TO_AUDIT','IMAGE_STATE_SPECIALIZE_RESEAL_TO_OOBE','IMAGE_STATE_SPECIALIZE_RESEAL_TO_AUDIT')) { [string]$setup.ImageState } else { 'Unknown' }
$path = Join-Path $env:windir 'System32\Sysprep\Panther\setuperr.log'
$currentLog = $false
$text = ''
if (Test-Path -LiteralPath $path -PathType Leaf) {
    $file = Get-Item -LiteralPath $path
    $currentLog = [datetimeoffset]$file.LastWriteTimeUtc -ge $minimumTime.AddMinutes(-1)
    if ($currentLog) { $text = (Get-Content -LiteralPath $path -Tail 100 -ErrorAction Stop) -join "`n" }
}
$codes = @([regex]::Matches($text,'(?i)\b0x[0-9a-f]{8}\b') | ForEach-Object { $_.Value.ToLowerInvariant() } | Sort-Object -Unique)
[ordered]@{
    LeafImageSysprepStatus = $true
    SysprepProcessRunning = $processes.Count -gt 0
    GeneralizationState = if ($null -ne $status.GeneralizationState) { [int]$status.GeneralizationState } else { -1 }
    CleanupState = if ($null -ne $status.CleanupState) { [int]$status.CleanupState } else { -1 }
    ImageState = $imageState
    CurrentCaptureErrorLog = $currentLog
    CurrentCaptureErrorLogHasContent = $currentLog -and -not [string]::IsNullOrWhiteSpace($text)
    NativeErrorCodes = $codes
    AppxProvisioningMismatch = $text -match '(?i)Appx|AppxSysprep|was installed for a user|not provisioned for all users'
    BitLockerErrorMentioned = $text -match '(?i)BitLocker|encrypted volume'
    PendingRebootErrorMentioned = $text -match '(?i)pending.*reboot|restart.*required|reboot.*required'
    OsVolumeConversionStatus = $encryptionState
    OsVolumeProtectionStatus = $protectionState
    OsVolumeEncryptionPercentage = $encryptionPercentage
    RecoveryKeyRead = $false
    GuestStateChanged = $false
    RawLogTextReturned = $false
} | ConvertTo-Json -Depth 4 -Compress
$text = $null
'@
}

function Get-LeafDesktopTaskProjectionSource {
    return @'
param([string]$PacketName)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
function ReadWorkerSetting([string]$Name) {
    foreach ($key in @($Name,('APPSETTING_' + $Name),$Name.Replace(':','__'),('APPSETTING_' + $Name.Replace(':','__')))) {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($value) { return $value }
    }
    return $null
}
function ConvertToSafeTaskDiagnostic {
    param([string]$Text, [object[]]$StorageTargets = @())
    $knownCodes = @('VMExtensionProvisioningError','VMExtensionHandlerNonTransientError','VMExtensionHandlerNonTransientError','VMExtensionManagementError','VMExtensionProvisioningTimeout','OperationNotAllowed','AuthorizationFailed','AuthorizationFailure','AuthenticationFailed','KeyBasedAuthenticationNotPermitted','ResourceNotFound','RequestDisallowedByPolicy','ExtensionOperationFailedForUnhealthyVM')
    $exitCodes = @([regex]::Matches($Text,'(?i)exit(?:\s+code|code)[^0-9-]{0,12}(?<code>-?[0-9]{1,6})') | ForEach-Object { [int]$_.Groups['code'].Value } | Sort-Object -Unique)
    $vocabulary = @{}
    foreach ($word in ('a an and are as at be been by can cannot check client code command configuration connect connection context could create credentials data delete denied deployment diagnostic did directory do does download during enabled endpoint error exception execute execution extension failed failure file find for forbidden from get guest handler has have host http https image in information install installer invalid is it key log logs machine method module name network no not of on operation or output package path permission policy process protocol publishing read remote remove request required resource response result returned run script security server service set signature source status storage supported task tenant that the this timeout to token unable unavailable uninstall url use user using valid value vm was were when which while windows with'.Split(' '))) { $vocabulary[$word] = $word }
    $failure = [regex]::Match($Text,'(?i)forbidden|\b403\b|\berror\b|\bfailed\b')
    $offset = if ($failure.Success) { [math]::Max(0,$failure.Index - 120) } else { 0 }
    $context = $Text.Substring($offset,[math]::Min(1200,$Text.Length - $offset))
    $safeWords = @([regex]::Matches($context,'\b[A-Za-z]{2,32}\b') | ForEach-Object { $word = $_.Value.ToLowerInvariant(); if ($vocabulary.ContainsKey($word)) { $vocabulary[$word] } } | Select-Object -First 100)
    return [ordered]@{
        NativeCodes = @($knownCodes | Where-Object { $Text.IndexOf($_,[StringComparison]::OrdinalIgnoreCase) -ge 0 } | Sort-Object -Unique)
        GuestExitCodes = $exitCodes
        ArtifactDownloadMentioned = $Text -match '(?i)download|fileUris|blob\.core'
        StorageAuthorizationMentioned = $Text -match '(?i)KeyBasedAuthenticationNotPermitted|AuthorizationFailure|AuthenticationFailed'
        HttpForbiddenMentioned = $Text -match '(?i)\b403\b|Forbidden'
        DnsOrNetworkMentioned = $Text -match '(?i)NameResolution|No such host|unreachable|network path|DNS'
        ScriptSignatureOrExecutionPolicyMentioned = $Text -match '(?i)not digitally signed|execution policy|PSSecurityException|UnauthorizedAccess'
        UnsupportedOsMentioned = $Text -match '(?i)unsupported operating system|unsupported OS|not supported on this operating system'
        RebootRequiredMentioned = $Text -match '(?i)reboot|restart required|\b3010\b'
        GuestAgentUnhealthyMentioned = $Text -match '(?i)guest agent.*not ready|unhealthy.*VM|VM agent.*not ready'
        AccessDeniedMentioned = $Text -match '(?i)Access is denied|permission denied|does not have authorization'
        MissingCommandMentioned = $Text -match '(?i)is not recognized as the name of|CommandNotFoundException|module.*not found'
        HandlerConflictMentioned = $Text -match '(?i)handler.*conflict|multiple.*extension|already.*extension|handler.*not.*supported'
        FslogixMentioned = $Text -match '(?i)FSLogix'
        AvdAgentMentioned = $Text -match '(?i)RDAgent|RemoteDesktop|AVD Agent|RDS Agent'
        MatchedStorageRoles = @($StorageTargets | Where-Object { $_.Role -in @('DataProtection','ScriptedActions','TaskAutomation') -and $_.Name -match '^[a-z0-9]{3,24}$' -and $Text.IndexOf(($_.Name + '.blob.core.windows.net'),[StringComparison]::OrdinalIgnoreCase) -ge 0 } | ForEach-Object { [string]$_.Role } | Sort-Object -Unique)
        AzureBlobHostMentioned = $Text -match '(?i)\.blob\.core\.windows\.net'
        MicrosoftPublicDownloadMentioned = $Text -match '(?i)aka\.ms|download\.microsoft\.com|go\.microsoft\.com|query\.prod\.cms\.rt\.microsoft\.com'
        GithubPublicDownloadMentioned = $Text -match '(?i)raw\.githubusercontent\.com|github\.com'
        NerdioPublicDownloadMentioned = $Text -match '(?i)getnerdio\.(net|com)|nerdio\.com'
        AppServiceHostMentioned = $Text -match '(?i)\.azurewebsites\.net'
        ScmHostOrPublishingMentioned = $Text -match '(?i)\.scm\.azurewebsites\.net|SCM|publishing credentials|basic auth'
        ExpiredOrInvalidSignatureMentioned = $Text -match '(?i)signature.*(?:expired|invalid)|expired.*token|token.*expired|validity.*expired'
        RedirectOrProxyMentioned = $Text -match '(?i)redirect|proxy|gateway'
        RunCommandMentioned = $Text -match '(?i)run.?command'
        TaskAutomationMentioned = $Text -match '(?i)task.?runner|task automation|scripted sequence'
        FixedVocabularyFailureContext = $safeWords
        RawTextReturned = $false
    }
}
$packetPath = $null
$packet = $null
$tasks = $null
$rawText = $null
$stage = 'ReadPacket'
try {
    if ($PacketName -notmatch '^[a-f0-9]{32}$') { throw 'InvalidPacket' }
    $packetPath = Join-Path $env:HOME ('data\leafit-nme-bootstrap\' + $PacketName + '.json')
    try { $packet = [IO.File]::ReadAllText($packetPath) | ConvertFrom-Json }
    finally { if (Test-Path -LiteralPath $packetPath) { Remove-Item -LiteralPath $packetPath -Force } }
    $stage = 'ValidateTarget'
    $tenant = ReadWorkerSetting 'Deployment:TenantId'
    $expectedHost = $env:WEBSITE_SITE_NAME + '.azurewebsites.net'
    $origin = [uri]$packet.Origin
    if (-not $tenant -or $tenant -ine $packet.TenantId -or $origin.Scheme -cne 'https' -or $origin.Host -ine $expectedHost -or $origin.Port -ne 443 -or $origin.Query -or $origin.UserInfo -or $origin.Fragment -or [datetimeoffset]::Parse($packet.ExpiresUtc) -le [datetimeoffset]::UtcNow -or [datetimeoffset]::Parse($packet.ExpiresUtc) -gt [datetimeoffset]::UtcNow.AddMinutes(5) -or $packet.JobId -lt 1 -or $packet.TaskId -lt 1 -or $packet.AccessToken -notmatch '^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$') { throw 'WrongTargetOrExpiredPacket' }
    $uri = 'https://' + $expectedHost + '/api/v1/job/' + [int]$packet.JobId + '/tasks'
    $stage = 'ReadApi'
    $response = Invoke-WebRequest -Uri $uri -Method GET -Headers @{ Authorization = 'Bearer ' + $packet.AccessToken } -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 60 -ErrorAction Stop
    $stage = 'SelectExactTask'
    $tasks = @($response.Content | ConvertFrom-Json)
    $selected = @($tasks | Where-Object { $_.id -eq [int]$packet.TaskId })
    if ($selected.Count -ne 1) { throw 'ExactTaskNotFound' }
    $rawText = [string]$selected[0].resultPlain
    if ($rawText.Length -gt 1048576) { throw 'TaskResultTooLarge' }
    $stage = 'ClassifyTask'
    @{ Success = $true; JobId = [int]$packet.JobId; TaskId = [int]$packet.TaskId; Diagnostic = (ConvertToSafeTaskDiagnostic $rawText @($packet.StorageTargets)) } | ConvertTo-Json -Depth 6 -Compress
} catch {
    $reason = if ($_.Exception.Message -in @('InvalidPacket','WrongTargetOrExpiredPacket','ExactTaskNotFound','TaskResultTooLarge')) { [string]$_.Exception.Message } else { 'NativeFailure' }
    $httpStatus = if ($_.Exception.Response) { [int]$_.Exception.Response.StatusCode } else { 0 }
    @{ Success = $false; ErrorType = $_.Exception.GetType().Name; Stage = $stage; Reason = $reason; HttpStatus = $httpStatus; RawTextReturned = $false } | ConvertTo-Json -Compress
    exit 1
} finally {
    if ($packetPath -and (Test-Path -LiteralPath $packetPath)) { Remove-Item -LiteralPath $packetPath -Force }
    $packet = $null
    $tasks = $null
    $rawText = $null
    $response = $null
    $selected = $null
}
'@
}

if ($CheckOnly) {
    $source = Get-LeafDesktopTaskProjectionSource
    $tokens = $null
    $syntax = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$syntax)
    if ($syntax.Count -or $source -match 'Write-Host|Write-Verbose|Write-Debug|Get-AzStorageAccountKey|Start-Sleep') { throw 'The diagnostic worker source failed its syntax or safety checks.' }
    if ($source.IndexOf('Remove-Item -LiteralPath $packetPath') -gt $source.IndexOf('Invoke-WebRequest -Uri $uri')) { throw 'The one-use packet must be removed before the remote metadata read.' }
    $projection = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'ConvertToSafeTaskDiagnostic' },$false))
    if ($projection.Count -ne 1) { throw 'The fixed server projection is ambiguous.' }
    $result = & $projection[0].Body.GetScriptBlock() 'VMExtensionProvisioningError: download failed with Forbidden 403; exit code 3010; restart required.'
    if ($result.RawTextReturned -ne $false -or 'VMExtensionProvisioningError' -notin $result.NativeCodes -or 3010 -notin $result.GuestExitCodes -or $result.ArtifactDownloadMentioned -ne $true -or $result.HttpForbiddenMentioned -ne $true -or $result.RebootRequiredMentioned -ne $true) { throw 'The actual fixed server projection fixture failed.' }
    $empty = & $projection[0].Body.GetScriptBlock() 'NonCredentialPlaceholderNotReturned'
    if ($empty.RawTextReturned -ne $false -or $empty.NativeCodes.Count -or ($empty | ConvertTo-Json -Compress).Contains('NonCredentialPlaceholderNotReturned')) { throw 'The diagnostic returned unallowlisted source text.' }
    if ('forbidden' -notin $result.FixedVocabularyFailureContext -or @($result.FixedVocabularyFailureContext | Where-Object { $_ -notmatch '^[a-z]+$' }).Count) { throw 'The error context must contain fixed vocabulary only, not source text or identifiers.' }
    $classified = & $projection[0].Body.GetScriptBlock() 'Download failed from fixturestorage.blob.core.windows.net; Forbidden.' @(@{ Role = 'ScriptedActions'; Name = 'fixturestorage' })
    if ($classified.MatchedStorageRoles.Count -ne 1 -or $classified.MatchedStorageRoles[0] -cne 'ScriptedActions' -or ($classified | ConvertTo-Json -Compress).Contains('fixturestorage')) { throw 'The diagnostic exposed a storage hostname instead of its logical role.' }
    $guestSource = Get-LeafImageSysprepProbeSource
    $guestTokens = $null
    $guestErrors = $null
    $guestAst = [Management.Automation.Language.Parser]::ParseInput($guestSource,[ref]$guestTokens,[ref]$guestErrors)
    $allowedGuestCommands = @('Get-Process','Get-ItemProperty','Get-CimInstance','Invoke-CimMethod','Join-Path','Test-Path','Get-Item','Get-Content','ForEach-Object','Sort-Object','ConvertTo-Json')
    $guestCommands = @($guestAst.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] },$true) | ForEach-Object { $_.GetCommandName() })
    $cimCommands = @($guestAst.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-CimMethod' },$true))
    if ($guestErrors.Count -or @($guestCommands | Where-Object { $_ -notin $allowedGuestCommands }).Count -or $guestSource -match 'Remove-|Set-|Start-|Stop-|Write-|Download|AccessToken|GetKeyProtector' -or $cimCommands.Count -ne 2 -or @($cimCommands | Where-Object { $_.Extent.Text -notmatch '-MethodName Get(?:Conversion|Protection)Status\b' }).Count) { throw 'The Sysprep probe exceeds the fixed read-only guest-command and CIM-method allowlist.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; OneUsePacketDeletedBeforeRead = $true; ActualFixedProjectionVerified = $true; UnknownSourceTextNotReturned = $true; GuestSysprepProbeReadOnlyCommandsVerified = $true; CloudCallsMade = $false }
    return
}

$settings = Read-LeafPrivateTarget $repo
$context = Get-AzContext
Assert-LeafTargetContext $settings $context
$journal = Get-Content -LiteralPath (Join-Path $repo 'private/avd/desktop-images-state.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 45 -DateKind String
$plan = (Get-Content -LiteralPath (Join-Path $repo 'private/avd/desktop-images-plan.json') -Raw | ConvertFrom-Json -AsHashtable -Depth 45 -DateKind String).plan
$entry = $journal.images.base
if (($entry.jobId -isnot [int] -and $entry.jobId -isnot [long]) -or $entry.jobId -le 0 -or $entry.vmId -ine $plan.images[0].vmId) { throw 'Only the exact journal-owned base image job can be diagnosed.' }
if ($GuestSysprep) {
    if (($entry.captureJobId -isnot [int] -and $entry.captureJobId -isnot [long]) -or $entry.captureJobId -le 0 -or -not $entry.captureIntendedUtc) { throw 'The read-only guest probe requires the exact known native capture.' }
    $definition = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'desktop-images.json') -Raw | ConvertFrom-Json -AsHashtable
    $sourceIds = @($plan.images | ForEach-Object { $_.vmId })
    $clones = @(Get-AzVM -ResourceGroupName $plan.resourceGroupName -ErrorAction Stop | Where-Object { $_.Tags['source-key'] -ceq $definition.tags['source-key'] -and $_.Id -notin $sourceIds })
    if ($clones.Count -ne 1) { throw 'The current owned capture clone is missing or ambiguous; no guest action was attempted.' }
    $metadataResponse = Invoke-AzRestMethod -Method GET -Path ($clones[0].Id + '?api-version=2024-07-01') -ErrorAction Stop
    if ($metadataResponse.StatusCode -ne 200) { throw 'The selected capture clone metadata is unavailable.' }
    $metadata = $metadataResponse.Content | ConvertFrom-Json -AsHashtable -Depth 35 -DateKind String
    if (-not $metadata.properties.timeCreated -or [DateTimeOffset]::Parse($metadata.properties.timeCreated) -lt [DateTimeOffset]::Parse($entry.captureIntendedUtc).AddMinutes(-1) -or $metadata.location -cne $plan.location) { throw 'The selected clone does not match this capture time and region.' }
    $api = $null
    try {
        $api = Get-LeafNmeRestConnection -RepositoryRoot $repo
        $response = Invoke-WebRequest -Method GET -Uri ([uri]::new($api.BaseUri,('/api/v1/job/' + $entry.captureJobId))) -Authentication Bearer -Token $api.AccessToken -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop
        if ($response.StatusCode -ne 200) { throw 'The exact capture job is unreadable.' }
        $job = $response.Content | ConvertFrom-Json -AsHashtable -DateKind String
        if ($job.id -ne $entry.captureJobId -or $job.jobStatus -cne 'Running') { throw 'The clone probe requires the exact capture to still be Running.' }
        if (-not $Run) { [pscustomobject]@{ Mode = 'Preview'; ExactRunningCaptureAndOwnedCloneVerified = $true; GuestReadOnlyQueryInvoked = $false }; return }
        try { $native = Invoke-AzVMRunCommand -ResourceGroupName $plan.resourceGroupName -VMName $clones[0].Name -CommandId RunPowerShellScript -ScriptString (Get-LeafImageSysprepProbeSource) -Parameter @{ CaptureNotBeforeUtc = $entry.captureIntendedUtc } -ErrorAction Stop }
        catch { throw 'The read-only clone status request stopped; no raw guest or platform response was displayed.' }
        $messages = @($native.Value | Where-Object { $_.Code -match 'StdOut' } | ForEach-Object { $_.Message })
        $jsonLines = @($messages | ForEach-Object { [regex]::Matches([string]$_,'(?m)^\{[^\r\n]*\}\s*$') } | ForEach-Object { $_.Value })
        if ($jsonLines.Count -ne 1) { throw 'The guest status request returned no unique fixed JSON; no raw output was displayed.' }
        $projection = $jsonLines[0] | ConvertFrom-Json -AsHashtable -Depth 8 -DateKind String
        $allowed = @('LeafImageSysprepStatus','SysprepProcessRunning','GeneralizationState','CleanupState','ImageState','CurrentCaptureErrorLog','CurrentCaptureErrorLogHasContent','NativeErrorCodes','AppxProvisioningMismatch','BitLockerErrorMentioned','PendingRebootErrorMentioned','OsVolumeConversionStatus','OsVolumeProtectionStatus','OsVolumeEncryptionPercentage','RecoveryKeyRead','GuestStateChanged','RawLogTextReturned')
        if ($projection.LeafImageSysprepStatus -cne $true -or $projection.GuestStateChanged -cne $false -or $projection.RawLogTextReturned -cne $false -or @($projection.PSBase.Keys | Where-Object { $_ -notin $allowed }).Count) { throw 'The clone status result is not the fixed read-only projection.' }
        $evidence = @{ bindingSha256 = $journal.bindingSha256; captureJobId = $entry.captureJobId; checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); diagnostic = $projection; guestReadOnlyQueryInvoked = $true; imageOrPowerConfigurationChanged = $false; rawGuestLogsReceivedOnDevice = $false }
        [IO.File]::WriteAllText((Join-Path $repo 'private/avd/desktop-image-sysprep-status.json'),($evidence | ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
        [pscustomobject]@{ ReadOnlyOwnedCaptureCloneStatus = $projection; NoImageJobRestartOrPowerChange = $true; NoRawGuestLogsReturned = $true }
        return
    } finally { if ($api -and $api.AccessToken -is [securestring]) { $api.AccessToken.Dispose() } }
}
$api = $null
$packet = $null
$worker = $null
$packetPath = $null
$sourcePath = $null
try {
    $api = Get-LeafNmeRestConnection -RepositoryRoot $repo
    $response = Invoke-WebRequest -Method GET -Uri ([uri]::new($api.BaseUri,('/api/v1/job/' + $entry.jobId))) -Authentication Bearer -Token $api.AccessToken -MaximumRedirection 0 -SkipHttpErrorCheck -ErrorAction Stop
    if ($response.StatusCode -ne 200) { throw 'The exact failed image job metadata is not readable.' }
    $job = $response.Content | ConvertFrom-Json -AsHashtable -DateKind String
    if ($job.id -ne $entry.jobId -or $job.jobStatus -cne 'Failed' -or $job.jobType -cne 'CreateDesktopImage') { throw 'The diagnostic requires the exact terminal failed image-create job.' }
    if (-not $Run) { [pscustomobject]@{ Mode = 'Preview'; ExactFailedImageJobVerified = $true; RemoteProjectionRequests = 0; TaskResultDownloaded = $false }; return }
    $installation = Get-Content -LiteralPath (Join-Path $repo 'private/nme/installation-plan.json') -Raw | ConvertFrom-Json -AsHashtable
    $sites = @(Get-AzResource -ResourceGroupName $installation.resourceGroupName -ResourceType 'Microsoft.Web/sites' -ExpandProperties -DefaultProfile $context | Where-Object { $_.Properties.defaultHostName -ieq $api.BaseUri.Host })
    if ($sites.Count -ne 1) { throw 'The existing NMe App Service is missing or ambiguous.' }
    $hosts = @($sites[0].Properties.enabledHostNames | Where-Object { $_ -match '^[a-z0-9-]+\.scm\.azurewebsites\.net$' })
    $address = $null
    if ($hosts.Count -ne 1 -or -not [Net.IPAddress]::TryParse([string]$sites[0].Properties.inboundIpAddress,[ref]$address)) { throw 'The existing verified SCM endpoint cannot be resolved from ARM metadata.' }
    $worker = @{ Settings = $settings; Context = $context; Host = $hosts[0]; Address = $address.ToString() }
    $packetName = [guid]::NewGuid().ToString('N')
    $packetPath = '/api/vfs/data/leafit-nme-bootstrap/' + $packetName + '.json'
    $sourcePath = '/api/vfs/data/leafit-nme-bootstrap/' + $packetName + '.ps1'
    $accounts = @(Get-AzResource -ResourceGroupName $installation.resourceGroupName -ResourceType 'Microsoft.Storage/storageAccounts' -ExpandProperties -DefaultProfile $context)
    $targets = @(foreach ($account in $accounts) { $role = if ($account.Name -match '^dps[a-z0-9]{13}$') { 'DataProtection' } elseif ($account.Tags['NMW_OBJECT_TYPE'] -ceq 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT' -or $account.Tags['role'] -ceq 'CUSTOM_SCRIPTS_STORAGE_ACCOUNT') { 'ScriptedActions' } elseif ($account.Tags['NMW_OBJECT_TYPE'] -ceq 'TASK_RUNNER_DEPLOYMENT_RESOURCE') { 'TaskAutomation' } else { $null }; if ($role) { @{ Role = $role; Name = $account.Name } } })
    $packet = @{ TenantId = $settings.TARGET_TENANT_ID; Origin = $api.BaseUri.GetLeftPart([UriPartial]::Authority); JobId = $entry.jobId; TaskId = $TaskId; StorageTargets = $targets; ExpiresUtc = [DateTimeOffset]::UtcNow.AddMinutes(3).ToString('o'); AccessToken = [Net.NetworkCredential]::new('', $api.AccessToken).Password }
    $entryCommand = '$sourcePath = Join-Path $env:HOME ''data\leafit-nme-bootstrap\' + $packetName + '.ps1''; try { $source = [IO.File]::ReadAllText($sourcePath) } finally { if (Test-Path -LiteralPath $sourcePath) { Remove-Item -LiteralPath $sourcePath -Force } }; & ([scriptblock]::Create($source)) -PacketName ' + $packetName
    $command = 'powershell.exe -NoProfile -NonInteractive -EncodedCommand ' + [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($entryCommand))
    $null = Invoke-NmePrivateWorkerHttp $worker 'PUT' '/api/vfs/data/leafit-nme-bootstrap/'
    $null = Invoke-NmePrivateWorkerHttp $worker 'PUT' $sourcePath (Get-LeafDesktopTaskProjectionSource)
    $null = Invoke-NmePrivateWorkerHttp $worker 'PUT' $packetPath ($packet | ConvertTo-Json -Depth 5 -Compress)
    $packet.AccessToken = $null
    $response = Invoke-NmePrivateWorkerHttp $worker 'POST' '/api/command' (@{ command = $command; dir = 'site\wwwroot' } | ConvertTo-Json -Compress) -SensitiveResponse
    if (-not $response.Output) { throw 'The remote diagnostic returned no fixed projection; no raw worker output was displayed.' }
    $result = ([string]$response.Output).Trim() | ConvertFrom-Json -AsHashtable -Depth 10
    if ($result.Success -eq $false -and $result.RawTextReturned -eq $false -and $result.Stage -in @('ReadPacket','ValidateTarget','ReadApi','SelectExactTask','ClassifyTask') -and $result.Reason -in @('InvalidPacket','WrongTargetOrExpiredPacket','ExactTaskNotFound','TaskResultTooLarge','NativeFailure')) { throw ('The remote diagnostic stopped at ' + $result.Stage + ' (' + $result.Reason + '; HTTP ' + [int]$result.HttpStatus + '); raw output was not returned.') }
    if ($response.ExitCode -ne 0) { throw ('The remote diagnostic returned process exit code ' + [int]$response.ExitCode + '; no raw worker output was displayed.') }
    if ($result.Success -ne $true -or $result.JobId -ne $entry.jobId -or $result.TaskId -ne $TaskId -or $result.Diagnostic.RawTextReturned -ne $false) { throw 'The worker did not return the exact fixed diagnostic projection.' }
    $allowedKeys = @('NativeCodes','GuestExitCodes','ArtifactDownloadMentioned','StorageAuthorizationMentioned','HttpForbiddenMentioned','DnsOrNetworkMentioned','ScriptSignatureOrExecutionPolicyMentioned','UnsupportedOsMentioned','RebootRequiredMentioned','GuestAgentUnhealthyMentioned','AccessDeniedMentioned','MissingCommandMentioned','HandlerConflictMentioned','FslogixMentioned','AvdAgentMentioned','MatchedStorageRoles','AzureBlobHostMentioned','MicrosoftPublicDownloadMentioned','GithubPublicDownloadMentioned','NerdioPublicDownloadMentioned','AppServiceHostMentioned','ScmHostOrPublishingMentioned','ExpiredOrInvalidSignatureMentioned','RedirectOrProxyMentioned','RunCommandMentioned','TaskAutomationMentioned','FixedVocabularyFailureContext','RawTextReturned')
    if (@($result.Diagnostic.PSBase.Keys | Where-Object { $_ -notin $allowedKeys }).Count) { throw 'The diagnostic contains an unallowlisted output field.' }
    $evidence = @{ checkedUtc = [DateTimeOffset]::UtcNow.ToString('o'); bindingSha256 = $journal.bindingSha256; sourceSha256 = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash; jobId = $entry.jobId; taskId = $TaskId; diagnostic = $result.Diagnostic; workerStderrSuppressed = [bool]$response.Error; rawTaskResultReceivedOnDevice = $false; imageJobRestartedOrReplayed = $false; networkingOrPermissionsChanged = $false }
    $path = Join-Path $repo 'private/avd/desktop-image-task-diagnostic.json'
    [IO.File]::WriteAllText($path,($evidence | ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
    [pscustomobject]@{ DiagnosticProjectedInsideAzure = $true; Diagnostic = $result.Diagnostic; RawTaskResultReceivedOnDevice = $false; NoImageRetryOrConfigurationChange = $true }
} finally {
    if ($packet) { $packet.AccessToken = $null }
    if ($worker -and $packetPath) { try { $null = Invoke-NmePrivateWorkerHttp $worker 'DELETE' $packetPath } finally { if ($sourcePath) { $null = Invoke-NmePrivateWorkerHttp $worker 'DELETE' $sourcePath } } }
    if ($api -and $api.AccessToken -is [securestring]) { $api.AccessToken.Dispose() }
}