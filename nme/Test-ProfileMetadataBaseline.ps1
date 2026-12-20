#requires -Version 7.6
[CmdletBinding(PositionalBinding = $false)]
param([ValidateSet('Prepare', 'Register', 'Run', 'Readback')][string]$Mode = 'Prepare', [switch]$OperatorApproved, [switch]$CheckOnly)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = 'SilentlyContinue'
$repo = Split-Path $PSScriptRoot -Parent
$prefix = 'private/avd/profile-nme-netbios-execution-baseline'

function Get-ProfileBaselineProbeSource {
    param([string]$RunbookPath)
    $tokens = $syntax = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($RunbookPath, [ref]$tokens, [ref]$syntax)
    $names = @('ConvertFrom-LeafNmeJson', 'ConvertTo-LeafNmeCanonical', 'Get-LeafNmeStateHash', 'Copy-LeafNmeMetadata', 'Get-LeafNmeStableAccount', 'Invoke-LeafNmeMetadataRead', 'Get-LeafNmeProfileState')
    $definitions = @()
    foreach ($name in $names) {
        $found = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name })
        if ($syntax.Count -or $found.Count -ne 1) { throw 'ExactFrozenMetadataFunctionsRequired' }
        $definitions += $found[0].Extent.Text
    }
    $header = @'
#description: Read-only comparison of exact profile account, share and role metadata hashes.
#tags: ChatGPT, AzureFiles, Validation
#execution mode: Individual
<#
Variables:
{
    "MetadataBase64": {
        "Description": "Privately verified target and expected baseline metadata only.",
        "IsRequired": true
    }
}
#>
$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = 'SilentlyContinue'
'@
    $body = @'
$stage = 'ValidateMetadata'
try {
    if ($MetadataBase64 -isnot [string] -or $MetadataBase64.Length -gt 8192) { throw 'BoundedMetadataRequired' }
    $metadata = ConvertFrom-LeafNmeJson ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($MetadataBase64)))
    if ($metadata.Count -ne 2 -or $metadata.inputs.Count -ne 7 -or $metadata.expectedBaselineSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactComparisonMetadataRequired' }
    $inputs = $metadata.inputs
    $context = Get-AzContext -ErrorAction Stop
    if ($context.Tenant.Id -ine $inputs.ExpectedTenantId -or $context.Subscription.Id -ine $inputs.ExpectedSubscriptionId -or $context.Account.Type -cne 'ServicePrincipal' -or $context.Environment.ResourceManagerUrl -cne 'https://management.azure.com/') { throw 'ExactNmeContextRequired' }
    $AccountId = $inputs.AccountId
    if ($AccountId -inotmatch ('^/subscriptions/' + [regex]::Escape($inputs.ExpectedSubscriptionId) + '/resourceGroups/[A-Za-z0-9._()-]+/providers/Microsoft.Storage/storageAccounts/[a-z0-9]{3,24}$')) { throw 'ExactAccountScopeRequired' }
    $stage = 'ReadMetadata'
    $state = Get-LeafNmeProfileState
    $ad = $state.account.properties.azureFilesIdentityBasedAuthentication
    if ($ad.activeDirectoryProperties.netBiosDomainName -ine $inputs.DesiredNetbios -or $ad.activeDirectoryProperties.azureStorageSid -cne $inputs.ExpectedStorageSid -or $ad.activeDirectoryProperties.domainSid -cne $inputs.ExpectedDomainSid) { throw 'CurrentVerifiedStorageIdentityRequired' }
    $normalized = Copy-LeafNmeMetadata $state
    $normalized.account.properties.azureFilesIdentityBasedAuthentication.activeDirectoryProperties.netBiosDomainName = $inputs.BeforeNetbios
    $normalizedHash = Get-LeafNmeStateHash $normalized
    [pscustomobject]@{ Status = 'MetadataBaselineRead'; RuntimeInputsSha256 = Get-LeafNmeStateHash $inputs; AccountSha256 = Get-LeafNmeStateHash $state.account; ShareSha256 = Get-LeafNmeStateHash $state.share; RolesSha256 = Get-LeafNmeStateHash $state.roles; NormalizedStateSha256 = $normalizedHash; ExpectedBaselineMatches = ($normalizedHash -ceq $metadata.expectedBaselineSha256); RoleCount = $state.roles.Count; PowerShellVersion = $PSVersionTable.PSVersion.ToString(); AccountFieldCount = $state.account.Count; ShareFieldCount = $state.share.Count; MutationRequests = 0; CredentialReads = 0; RawMetadataReturned = $false } | ConvertTo-Json -Compress
} catch {
    [pscustomobject]@{ Status = 'MetadataBaselineReadStopped'; Stage = $stage; MutationRequests = 0; RawMetadataReturned = $false } | ConvertTo-Json -Compress
    throw 'ReadOnlyBaselineInspectionStopped'
}
'@
    return $header + "`n" + ($definitions -join "`n") + "`n" + $body
}

function Get-ProfileBaselineSourceHash {
    param([string]$Text)
    return [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($Text -replace '\r\n', "`n"))))
}

if ($CheckOnly) {
    $source = Get-ProfileBaselineProbeSource (Join-Path $repo 'nme/Repair-ProfileNetbios.ps1')
    $tokens = $syntax = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$syntax)
    $commands = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true))
    $native = @($commands | Where-Object { $_.GetCommandName() -ceq 'Invoke-AzRestMethod' })
    if ($syntax.Count -or $ast.ParamBlock -or $native.Count -ne 1 -or $native[0].Extent.Text -notmatch '\-Method GET' -or @($commands | Where-Object { $_.GetCommandName() -match '^(Set-|New-Az|Remove-|Start-|Stop-|Restart-|Connect-|Get-AzStorageAccountKey)' }).Count) { throw 'GetterOnlyComposedSourceRequired' }
    if ($source -match '\-Method PATCH|\-Method POST|Set-Acl|WriteFile|Get-ChildItem|Read-Host') { throw 'NoMutationOrProfileContentReadRequired' }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = 3; ExactFrozenGettersComposed = $true; NativeMetadataGetters = 1; CloudActions = 0 }
    return
}

if (($Mode -cin @('Register', 'Run') -and -not $OperatorApproved) -or ($OperatorApproved -and $Mode -cnotin @('Register', 'Run'))) { throw 'ExplicitReadOnlyInspectionSubmissionRequired' }
. (Join-Path $repo 'identity/Target.ps1')
. (Join-Path $repo 'nme/RestApi.ps1')
$settings = Read-LeafPrivateTarget $repo
Assert-LeafTargetContext $settings (Get-AzContext)
$preparedPath = Join-Path $repo ($prefix + '-prepared.json')
$registerIntentPath = Join-Path $repo ($prefix + '-register-intent.json')
$registerResultPath = Join-Path $repo ($prefix + '-register-result.json')
$runIntentPath = Join-Path $repo ($prefix + '-intent.json')
$runJobPath = Join-Path $repo ($prefix + '-job.json')
foreach ($path in @('.env', $preparedPath, $registerIntentPath, $registerResultPath, $runIntentPath, $runJobPath)) { $git = (Get-Command git.exe -CommandType Application).Source; & $git -C $repo check-ignore --quiet -- $path; if ($LASTEXITCODE -ne 0) { throw 'IgnoredReadOnlyInspectionEvidenceRequired' }; $tracked = @(& $git -C $repo ls-files -- $path); if ($LASTEXITCODE -ne 0 -or $tracked.Count) { throw 'UntrackedReadOnlyEvidenceRequired' } }
$runbookPath = Join-Path $repo 'nme/Repair-ProfileNetbios.ps1'
$prepared = Get-Content -LiteralPath (Join-Path $repo 'private/avd/profile-nme-netbios-execution-prepared.json') -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$preview = Get-Content -LiteralPath (Join-Path $repo 'private/avd/profile-nme-netbios-execution-preview-result.json') -Raw | ConvertFrom-Json -AsHashtable -DateKind String
$apply = Get-Content -LiteralPath (Join-Path $repo 'private/avd/profile-nme-netbios-execution-apply-result.json') -Raw | ConvertFrom-Json -AsHashtable -DateKind String
if ($apply.result.Status -cne 'VerifiedOneFieldMetadataRepair' -or $apply.runtimeBindingsVerified -cne $true -or $prepared.binding.runbookSourceSha256 -cne (Get-FileHash -LiteralPath $runbookPath).Hash -or $prepared.inputs.ExpectedTenantId -ine $settings.TARGET_TENANT_ID -or $prepared.inputs.ExpectedSubscriptionId -ine $settings.TARGET_SUBSCRIPTION_ID) { throw 'CompletedOriginalNativeRepairRequired' }
$tokens = $syntax = $null
$writerAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'identity/Deploy-PilotCounterpart.ps1'), [ref]$tokens, [ref]$syntax)
$writer = @($writerAst.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Save-LeafCanaryHostJournal' })
if ($syntax.Count -or $writer.Count -ne 1) { throw 'AtomicInspectionEvidenceWriterRequired' }
. ([scriptblock]::Create($writer[0].Extent.Text))
$source = Get-ProfileBaselineProbeSource $runbookPath
$binding = $prepared.binding | ConvertTo-Json -Compress | ConvertFrom-Json -AsHashtable
$binding.inspectionSourceSha256 = Get-ProfileBaselineSourceHash $source
$binding.inspectionControllerSha256 = (Get-FileHash -LiteralPath $PSCommandPath).Hash
if ($Mode -ceq 'Prepare') {
    if (Test-Path -LiteralPath $preparedPath) { throw 'ExistingInspectionPreparationImmutable' }
    $metadata = @{ inputs = $prepared.inputs; expectedBaselineSha256 = $preview.result.PreviewStateSha256 }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $metadata -Depth 5 -Compress)))
    Save-LeafCanaryHostJournal @{ owner = 'nme.profile-baseline.inspection'; binding = $binding; source = $source; metadataBase64 = $encoded; metadataInputContainsCredentials = $false; mutationRequests = 0 } $preparedPath
    [pscustomobject]@{ Status = 'NewReadOnlyBaselineInspectionPrepared'; MutationRequests = 0; OriginalJobsReplayed = $false }
    return
}
$inspection = Get-Content -LiteralPath $preparedPath -Raw | ConvertFrom-Json -AsHashtable -DateKind String
if ($inspection.binding.inspectionSourceSha256 -cne $binding.inspectionSourceSha256 -or $inspection.binding.inspectionControllerSha256 -cne $binding.inspectionControllerSha256 -or $inspection.binding.inputsSha256 -cne $binding.inputsSha256) { throw 'FrozenReadOnlyInspectionSourceRequired' }
$apiAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'nme/Register-ProfileNetbiosRepair.ps1'), [ref]$tokens, [ref]$syntax)
$api = @($apiAst.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Invoke-LeafNetbiosRegistrationApi' })
$runAst = [Management.Automation.Language.Parser]::ParseFile((Join-Path $repo 'nme/Invoke-ProfileNetbiosRepair.ps1'), [ref]$tokens, [ref]$syntax)
$runApi = @($runAst.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'Invoke-LeafNetbiosRunApi' })
if ($syntax.Count -or $api.Count -ne 1 -or $runApi.Count -ne 1) { throw 'ExistingExactNmeApiAdaptersRequired' }
. ([scriptblock]::Create($api[0].Extent.Text)); . ([scriptblock]::Create($runApi[0].Extent.Text))
$session = $connection = $null
try {
    $session = Connect-LeafTargetGraph -Settings $settings
    $connection = Get-LeafNmeRestConnection -RepositoryRoot $repo
    if ($Mode -ceq 'Register') {
        if ((Test-Path -LiteralPath $registerIntentPath) -or (Test-Path -LiteralPath $registerResultPath)) { throw 'InspectionRegistrationExistsDoNotRepeat' }
        Save-LeafCanaryHostJournal @{ owner = 'nme.profile-baseline.inspection'; binding = $binding; status = 'RegisterIntentDoNotReplay'; runRequests = 0 } $registerIntentPath
        $definition = @{ name = 'Inspect - Profile Metadata Baseline'; script = $source; executionEnvironment = 'AzureAutomation'; executionMode = 'Individual'; executionTimeout = 30; tags = @('ChatGPT', 'AzureFiles', 'Validation'); description = 'Unassigned getter-only profile metadata hash comparison; no Apply path.' }
        $reply = Invoke-LeafNetbiosRegistrationApi $connection 'POST' '/api/v1/scripted-actions' $definition
        if (($reply.job.id -isnot [int] -and $reply.job.id -isnot [long]) -or $reply.job.id -le 0) { throw 'AcceptedReadOnlyRegistrationJobRequired' }
        $result = @{ owner = 'nme.profile-baseline.inspection'; binding = $binding; jobId = $reply.job.id; actionId = $null; storedSourceVerified = $false; runRequests = 0 }
        Save-LeafCanaryHostJournal $result $registerResultPath
        if ($reply.payload -and (Get-ProfileBaselineSourceHash $reply.payload.script) -ceq $binding.inspectionSourceSha256) { $result.actionId = $reply.payload.id; $result.storedSourceVerified = $true; Save-LeafCanaryHostJournal $result $registerResultPath }
        [pscustomobject]@{ Status = 'NewReadOnlyInspectionRegistered'; StoredSourceVerified = $result.storedSourceVerified; RunRequests = 0 }
        return
    }
    $registered = Get-Content -LiteralPath $registerResultPath -Raw | ConvertFrom-Json -AsHashtable -DateKind String
    if ($registered.storedSourceVerified -cne $true -or $registered.actionId -lt 1) { throw 'OwnReadOnlySourceVerificationRequired' }
    if ($Mode -ceq 'Readback') { $record = Get-Content -LiteralPath $runJobPath -Raw | ConvertFrom-Json -AsHashtable -DateKind String; $job = Invoke-LeafNetbiosRunApi $connection 'GET' $record.job.id; [pscustomobject]@{ Status = 'ExistingInspectionJobRead'; JobStatus = $job.jobStatus; RunRequests = 0 }; return }
    if ((Test-Path -LiteralPath $runIntentPath) -or (Test-Path -LiteralPath $runJobPath)) { throw 'InspectionRunExistsDoNotRepeat' }
    $registerJob = Invoke-LeafNetbiosRunApi $connection 'GET' $registered.jobId
    if ($registerJob.jobStatus -cne 'Completed') { throw 'ReadOnlyRegistrationNotTerminal' }
    $body = @{ subscriptionId = $settings.TARGET_SUBSCRIPTION_ID; minutesToWait = 30; paramsBindings = @{ MetadataBase64 = @{ value = $inspection.metadataBase64; isSecure = $false } } }
    Save-LeafCanaryHostJournal @{ owner = 'nme.profile-baseline.inspection'; binding = $binding; status = 'RunIntentDoNotReplay'; mutationRequests = 0 } $runIntentPath
    $job = Invoke-LeafNetbiosRunApi $connection 'POST' $registered.actionId $body
    Save-LeafCanaryHostJournal @{ owner = 'nme.profile-netbios.execution'; operation = 'Baseline'; binding = $binding; job = $job; body = $body; inspectionActionId = $registered.actionId; runRequests = 1; metadataMutationRequests = 0 } $runJobPath
    [pscustomobject]@{ Status = 'NewGetterOnlyInspectionSubmitted'; JobStatus = $job.jobStatus; RunRequests = 1; MetadataMutationRequests = 0; OriginalJobsReplayed = $false }
} finally { if ($connection -and $connection.AccessToken -is [securestring]) { $connection.AccessToken.Dispose() }; Disconnect-LeafTargetGraph $session }