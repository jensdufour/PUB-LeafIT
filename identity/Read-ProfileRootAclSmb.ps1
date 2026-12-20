#requires -Version 7.6
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateSet('Preview', 'Probe', 'Inspect', 'Readback', 'CheckOnly')][string]$Mode = 'Preview',
    [switch]$OperatorApproved,
    [string]$PreviewSha256,
    [switch]$SecondaryLogonRecovery,
    [switch]$FreshReadRetry,
    [switch]$CaptureCanary,
    [switch]$CaptureRecovery,
    [switch]$AccessDiagnostic,
    [switch]$NativeReadControl,
    [switch]$AfterMetadataRepair,
    [switch]$PreparationRecovery
)

$ErrorActionPreference = $WarningPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $InformationPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$runtime = @{ Gate = 'PublicSource'; CredentialReads = 0; Submissions = 0; Removals = 0; HttpRequests = 0 }
$publicHashes = [ordered]@{}

function Assert-LeafSmbPath {
    param([string]$Relative, [string]$RepositoryRoot = $root)
    if ($Relative -cnotmatch '^(?:\.env|private/|(?:private|identity|avd|nme)/[A-Za-z0-9._/-]+)$' -or $Relative -match '(?:^|/)\.\.(?:/|$)|//') { throw 'RepositoryPathRejected' }
    $path = [IO.Path]::GetFullPath((Join-Path $RepositoryRoot $Relative))
    if (-not $path.StartsWith(($RepositoryRoot.TrimEnd('\', '/') + [IO.Path]::DirectorySeparatorChar), [StringComparison]::OrdinalIgnoreCase)) { throw 'RepositoryPathRejected' }
    for ($ancestor = $path; $ancestor; $ancestor = [IO.Path]::GetDirectoryName($ancestor)) {
        if ([IO.File]::Exists($ancestor) -or [IO.Directory]::Exists($ancestor)) {
            if ([IO.File]::GetAttributes($ancestor) -band [IO.FileAttributes]::ReparsePoint) { throw 'ReparsePathRejected' }
        }
    }
    return $path
}

function Get-LeafSmbFunctions {
    param([string]$Relative, [string[]]$Names)
    if ($Relative -cnotmatch '^(?:identity|avd|nme)/[A-Za-z0-9./-]+\.ps1$') { throw 'PublicHelperRequired' }
    $bytes = [IO.File]::ReadAllBytes((Assert-LeafSmbPath $Relative))
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $publicHashes[$Relative] = [Convert]::ToHexString($sha.ComputeHash($bytes)) } finally { $sha.Dispose() }
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput([Text.UTF8Encoding]::new($false, $true).GetString($bytes), [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'PublicHelperSyntaxRejected' }
    foreach ($name in $Names) {
        $found = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name })
        if ($found.Count -ne 1) { throw 'ExactPublicHelperRequired' }
        $found[0].Extent.Text
    }
}

function Get-LeafSmbTextHash {
    param([string]$Text, [switch]$Canonical)
    if ($Canonical) { $Text = $Text.Replace("`r`n", "`n").TrimEnd() + "`n" }
    Get-LeafProfileHash ([Text.Encoding]::UTF8.GetBytes($Text))
}

function Assert-LeafSmbTemplate {
    param($Template)
    $keys = @('$schema', 'contentVersion', 'metadata', 'parameters', 'resources')
    if ($Template.Contains('outputs')) { $keys += 'outputs'; if ($Template.outputs -isnot [Collections.IDictionary] -or $Template.outputs.Count) { throw 'DeploymentOutputsNotUsedForCapture' } }
    Assert-LeafAclHostKeys $Template $keys
    if ($Template['$schema'] -cne 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#' -or $Template.contentVersion -cne '1.0.0.0') { throw 'ExactCompiledTemplateRequired' }
    $names = @('location', 'vmName', 'runCommandName', 'scriptText', 'metadataBase64', 'runAsUser', 'runAsPassword')
    Assert-LeafAclHostKeys $Template.parameters $names
    foreach ($name in $names) {
        $parameter = $Template.parameters[$name]
        if (@($parameter.Keys | Where-Object { $_ -cnotin @('type', 'defaultValue') }).Count -or $parameter.type -cne $(if ($name -ceq 'runAsPassword') { 'securestring' } else { 'string' }) -or ($parameter.Contains('defaultValue') -and $parameter.defaultValue -cne '')) { throw 'SecureTemplateParameterRequired' }
    }
    if ($Template.resources -isnot [array] -or $Template.resources.Count -ne 1) { throw 'OneExistingVmCommandRequired' }
    $resource = $Template.resources[0]
    Assert-LeafAclHostKeys $resource @('type', 'apiVersion', 'name', 'location', 'properties')
    if ($resource.type -cne 'Microsoft.Compute/virtualMachines/runCommands' -or $resource.apiVersion -cne '2024-07-01' -or $resource.name -cne "[format('{0}/{1}', parameters('vmName'), parameters('runCommandName'))]" -or $resource.location -cne "[parameters('location')]") { throw 'OneExistingVmCommandRequired' }
    $properties = $resource.properties
    Assert-LeafAclHostKeys $properties @('asyncExecution', 'timeoutInSeconds', 'treatFailureAsDeploymentFailure', 'source', 'parameters', 'runAsUser', 'runAsPassword')
    if ($properties.asyncExecution -isnot [bool] -or $properties.asyncExecution -or $properties.treatFailureAsDeploymentFailure -isnot [bool] -or -not $properties.treatFailureAsDeploymentFailure -or $properties.timeoutInSeconds -ne 180 -or $properties.runAsUser -cne "[parameters('runAsUser')]" -or $properties.runAsPassword -cne "[parameters('runAsPassword')]") { throw 'ProtectedServiceLogonRequired' }
    Assert-LeafAclHostKeys $properties.source @('script')
    if ($properties.source.script -cne "[parameters('scriptText')]" -or $properties.parameters -isnot [array] -or $properties.parameters.Count -ne 1) { throw 'InlineMetadataOnlyGuestRequired' }
    Assert-LeafAclHostKeys $properties.parameters[0] @('name', 'value')
    if ($properties.parameters[0].name -cne 'MetadataBase64' -or $properties.parameters[0].value -cne "[parameters('metadataBase64')]") { throw 'NoGuestPasswordParameterAllowed' }
}

function Get-LeafSmbCompiledTemplate {
    $file = Assert-LeafSmbPath 'identity/profile-root-acl-smb.bicep'
    $binary = Join-Path ([Environment]::GetFolderPath('UserProfile')) '.azure/bin/bicep.exe'
    if (-not [IO.File]::Exists($binary)) { throw 'ExistingLocalBicepRequiredNoInstall' }
    $az = Get-Command az -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $start.RedirectStandardError = $start.RedirectStandardInput = $true
    $start.StandardOutputEncoding = $start.StandardErrorEncoding = [Text.Encoding]::UTF8
    $start.Environment['AZURE_BICEP_CHECK_VERSION'] = 'false'
    $start.Environment['AZURE_BICEP_USE_BINARY_FROM_PATH'] = 'true'
    $start.Environment['AZURE_EXTENSION_USE_DYNAMIC_INSTALL'] = 'no'
    $start.Environment['AZURE_CORE_COLLECT_TELEMETRY'] = 'false'
    $start.Environment['PATH'] = [IO.Path]::GetDirectoryName($binary) + [IO.Path]::PathSeparator + $start.Environment['PATH']
    $arguments = @('bicep', 'build', '--file', $file, '--stdout', '--no-restore', '--only-show-errors')
    if ([IO.Path]::GetExtension($az.Source) -iin @('.cmd', '.bat')) {
        foreach ($argument in @($az.Source) + $arguments) { if ($argument -match '["%!^&|<>\r\n]') { throw 'CompilerArgumentRejected' } }
        $start.FileName = $env:ComSpec
        $start.Arguments = '/d /s /c ""' + $az.Source + '" ' + (($arguments | ForEach-Object { '"' + $_ + '"' }) -join ' ') + '"'
    } else {
        $start.FileName = $az.Source
        foreach ($argument in $arguments) { $start.ArgumentList.Add($argument) }
    }
    $process = [Diagnostics.Process]::new(); $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw 'LocalCompilerFailed' }
        $process.StandardInput.Close()
        $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $text = $stdout.GetAwaiter().GetResult(); $null = $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0) { throw 'LocalCompilerFailed' }
        $template = ConvertFrom-LeafAclHostJson $text
        Assert-LeafSmbTemplate $template
        return @{ text = $text; sha256 = Get-LeafSmbTextHash $text }
    } finally { $process.Dispose() }
}

function Get-LeafSmbRoute {
    param($Preview, $Attempt, [ValidateSet('Command', 'Deployment')][string]$Kind)
    $subscription = [string]$Preview.target.subscriptionId
    $group = [string]$Preview.vm.resourceGroupName
    $name = [string]$Preview.vm.name
    if ($subscription -cnotmatch '^[a-f0-9-]{36}$' -or $group -cnotmatch '^[A-Za-z0-9_.()-]{1,90}$' -or $name -cnotmatch '^[A-Za-z0-9_-]{1,64}$' -or $Attempt.nonce -cnotmatch '^[a-f0-9]{32}$') { throw 'ExactArmTargetRequired' }
    $prefix = '/subscriptions/' + $subscription + '/resourceGroups/' + $group
    if ($Preview.vm.id -ine ($prefix + '/providers/Microsoft.Compute/virtualMachines/' + $name)) { throw 'ExactArmTargetRequired' }
    if ($Attempt.commandName -cne ('LeafProfileAcl' + $Attempt.nonce) -or $Attempt.deploymentName -cne ('LeafProfileAclDeploy' + $Attempt.nonce)) { throw 'FreshOwnedCommandNameRequired' }
    if ($Kind -ceq 'Command') { return $Preview.vm.id + '/runCommands/' + $Attempt.commandName }
    return $prefix + '/providers/Microsoft.Resources/deployments/' + $Attempt.deploymentName
}

function Set-LeafSmbRequestContent {
    param([Net.Http.HttpRequestMessage]$Request, $Preview, $Attempt, [string]$TemplateText, [string]$Source, [Security.SecureString]$Password)
    Assert-LeafSmbTemplate (ConvertFrom-LeafAclHostJson $TemplateText)
    if ((Get-LeafSmbTextHash $TemplateText) -cne $Preview.templateSha256 -or (Get-LeafSmbTextHash $Source -Canonical) -cne $Attempt.sourceSha256 -or (Get-LeafSmbTextHash $Attempt.metadataBase64) -cne $Attempt.metadataSha256) { throw 'RequestSourceBindingRejected' }
    $expected = 'https://management.azure.com' + (Get-LeafSmbRoute $Preview $Attempt 'Deployment') + '?api-version=2022-09-01'
    if ($Request.Method.Method -cne 'PUT' -or $Request.RequestUri.AbsoluteUri -cne $expected -or $Request.RequestUri.UserInfo -or $Request.RequestUri.Fragment) { throw 'ExactDeploymentRouteRequired' }
    if ($Attempt.kind -cnotin @('Probe', 'Inspect') -or ($Attempt.kind -ceq 'Probe' -and ($Password -or $Attempt.runAsUser)) -or ($Attempt.kind -ceq 'Inspect' -and (-not $Password -or $Password.Length -le 0 -or $Attempt.runAsUser -cnotmatch '^[A-Za-z0-9_-]{1,15}\\[A-Za-z0-9][A-Za-z0-9_.-]{0,19}$'))) { throw 'ExactProtectedLogonModeRequired' }
    $pointer = [IntPtr]::Zero
    $document = $properties = $parameters = $plain = $body = $null
    try {
        $document = [Text.Json.Nodes.JsonObject]::new()
        $properties = [Text.Json.Nodes.JsonObject]::new()
        $properties.Add('mode', [Text.Json.Nodes.JsonValue]::Create[string]('Incremental'))
        $properties.Add('template', [Text.Json.Nodes.JsonNode]::Parse($TemplateText))
        $parameters = [Text.Json.Nodes.JsonObject]::new()
        foreach ($entry in @(
            @{ name = 'location'; value = 'swedencentral' }, @{ name = 'vmName'; value = $Preview.vm.name },
            @{ name = 'runCommandName'; value = $Attempt.commandName }, @{ name = 'scriptText'; value = $Source },
            @{ name = 'metadataBase64'; value = $Attempt.metadataBase64 }, @{ name = 'runAsUser'; value = $Attempt.runAsUser }
        )) {
            $value = [Text.Json.Nodes.JsonObject]::new()
            $value.Add('value', [Text.Json.Nodes.JsonValue]::Create[string]([string]$entry.value)); $parameters.Add($entry.name, $value)
        }
        $plain = ''
        if ($Password) { $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password); $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer) }
        $value = [Text.Json.Nodes.JsonObject]::new()
        $value.Add('value', [Text.Json.Nodes.JsonValue]::Create[string]($plain)); $parameters.Add('runAsPassword', $value)
        $properties.Add('parameters', $parameters); $document.Add('properties', $properties)
        $body = $document.ToJsonString()
        $Request.Content = [Net.Http.StringContent]::new($body, [Text.Encoding]::UTF8, 'application/json')
    } finally {
        if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
        $plain = $body = $document = $properties = $parameters = $value = $null
    }
}

function Assert-LeafSmbProjection {
    param($Acl)
    Assert-LeafAclHostKeys $Acl @('SddlSha256', 'Owner', 'Group', 'DaclProtected', 'AceCount', 'Aces', 'RawSddlReturned', 'FileContentsRead')
    if ($Acl.SddlSha256 -cnotmatch '^[A-F0-9]{64}$' -or $Acl.DaclProtected -isnot [bool] -or $Acl.AceCount -isnot [long] -or $Acl.AceCount -lt 0 -or $Acl.AceCount -gt 64 -or $Acl.Aces -isnot [array] -or $Acl.Aces.Count -ne $Acl.AceCount) { throw 'BoundedHashOnlyAclRequired' }
    $classes = @('Unset', 'CreatorOwner', 'System', 'AuthenticatedUsers', 'Everyone', 'BuiltinAdministrators', 'BuiltinUsers', 'ExactPilotGroup', 'DomainAdministrators', 'DomainUsers', 'OtherSid')
    foreach ($principal in @($Acl.Owner, $Acl.Group)) {
        Assert-LeafAclHostKeys $principal @('Class', 'Sha256')
        if ($principal.Class -cnotin $classes -or ($principal.Class -ceq 'Unset' -and $null -ne $principal.Sha256) -or ($principal.Class -cne 'Unset' -and $principal.Sha256 -cnotmatch '^[A-F0-9]{64}$')) { throw 'HashOnlyPrincipalRequired' }
    }
    foreach ($ace in $Acl.Aces) {
        Assert-LeafAclHostKeys $ace @('Type', 'PrincipalClass', 'PrincipalSha256', 'AccessMask', 'AceFlags')
        if ($ace.Type -cnotin @('AccessAllowed', 'AccessDenied') -or $ace.PrincipalClass -cnotin $classes[1..10] -or $ace.PrincipalSha256 -cnotmatch '^[A-F0-9]{64}$' -or $ace.AccessMask -isnot [long] -or $ace.AccessMask -lt [int]::MinValue -or $ace.AccessMask -gt [int]::MaxValue -or $ace.AceFlags -isnot [long] -or $ace.AceFlags -lt 0 -or $ace.AceFlags -gt 255) { throw 'HashOnlyAceRequired' }
    }
    foreach ($field in @('RawSddlReturned', 'FileContentsRead')) { if ($Acl[$field] -isnot [bool] -or $Acl[$field]) { throw 'ReadOnlyProjectionRequired' } }
}

function ConvertFrom-LeafSmbConsoleWrap {
    param([string]$Output)
    $lines = @($Output -split '\r?\n' | Where-Object { $_.Length })
    if ($lines.Count -lt 2 -or $lines.Count -gt 16 -or $Output -match '[^\x20-\x7e\r\n]') { return $Output }
    for ($index = 0; $index -lt ($lines.Count - 1); $index++) { if ($lines[$index].Length -ne 256) { return $Output } }
    if ($lines[-1].Length -gt 256) { return $Output }
    return ($lines -join '')
}

function Read-LeafSmbGuestMarker {
    param([string]$Output, $Attempt)
    if ([Text.Encoding]::UTF8.GetByteCount($Output) -gt 3600) { throw 'GuestOutputIncompleteOrOverBudget' }
    $Output = ConvertFrom-LeafSmbConsoleWrap $Output
    $lines = @($Output -split '\r?\n' | Where-Object { $_.Length })
    $marker = if ($Attempt.kind -ceq 'Probe') { 'LEAFIT_PROFILE_SMB_LOGON_PROBE=' } else { 'LEAFIT_PROFILE_SMB_ROOT_ACL=' }
    if ($lines.Count -ne 1 -or -not $lines[0].StartsWith($marker, [StringComparison]::Ordinal)) { throw 'OneCompleteGuestMarkerRequired' }
    $result = ConvertFrom-LeafAclHostJson $lines[0].Substring($marker.Length) -Limit 3600
    $common = @('schemaVersion', 'Status', 'Nonce', 'Reason', 'ExactMemberDomainVerified', 'RootAclRequests', 'PasswordReceivedByScript', 'FileContentsRead', 'ProfileEnumeration', 'AclWrites', 'ConfigurationWrites')
    $fields = if ($Attempt.kind -ceq 'Probe') { @('SystemVerified', 'SecondaryLogonRunning') } else { @('ExactAdministratorVerified', 'AdminGroupInTokenVerified', 'PrivateDnsVerified', 'PrivateSmbVerified', 'RootAcl') }
    if ($Attempt.kind -ceq 'Inspect' -and $result.Contains('RootAclErrorCode')) {
        $fields += 'RootAclErrorCode'
        if (($result.RootAclErrorCode -isnot [long] -and $result.RootAclErrorCode -isnot [int]) -or $result.RootAclErrorCode -lt -1 -or $result.RootAclErrorCode -gt 65535 -or ($result.Reason -cne 'RootAclReadFailed' -and $result.RootAclErrorCode -ne -1)) { throw 'NumericRootAclErrorCodeRequired' }
    }
    Assert-LeafAclHostKeys $result ($common + $fields)
    Assert-LeafAclHostInteger $result.schemaVersion 1
    if ($result.Nonce -cne $Attempt.nonce -or $result.Status -cnotin @('Inspected', 'ProbeVerified', 'Stopped')) { throw 'ExactGuestNonceRequired' }
    foreach ($field in @('PasswordReceivedByScript', 'FileContentsRead', 'ProfileEnumeration')) { if ($result[$field] -isnot [bool] -or $result[$field]) { throw 'ReadOnlyGuestRequired' } }
    foreach ($field in @('AclWrites', 'ConfigurationWrites')) { Assert-LeafAclHostInteger $result[$field] 0 }
    if ($result.ExactMemberDomainVerified -isnot [bool]) { throw 'ExactNativeFlagRequired' }
    if ($Attempt.kind -ceq 'Probe') {
        Assert-LeafAclHostInteger $result.RootAclRequests 0
        foreach ($field in @('SystemVerified', 'SecondaryLogonRunning')) { if ($result[$field] -isnot [bool]) { throw 'ExactNativeFlagRequired' } }
        if ($result.Status -ceq 'ProbeVerified') {
            if ($null -ne $result.Reason -or -not $result.ExactMemberDomainVerified -or -not $result.SystemVerified -or -not $result.SecondaryLogonRunning) { throw 'SecondaryLogonPrerequisiteNotVerified' }
        } elseif ($result.Status -cne 'Stopped' -or $result.Reason -cne 'ProbeFailed') { throw 'FixedProbeFailureRequired' }
    } else {
        $flags = @('ExactMemberDomainVerified', 'ExactAdministratorVerified', 'AdminGroupInTokenVerified', 'PrivateDnsVerified', 'PrivateSmbVerified')
        foreach ($field in $flags) { if ($result[$field] -isnot [bool]) { throw 'ExactNativeFlagRequired' } }
        if ($result.Status -ceq 'Stopped') {
            $reasons = @('ExactMemberDomainMismatch', 'ExactAdministratorMismatch', 'AdministratorGroupMissingFromLogonToken', 'PrivateDnsMismatch', 'PrivateSmbUnavailable', 'RootAclReadFailed', 'RootAclProjectionFailed')
            $stage = [array]::IndexOf($reasons, $result.Reason)
            if ($stage -lt 0 -or $null -ne $result.RootAcl) { throw 'FixedRejectedInspectionRequired' }
            Assert-LeafAclHostInteger $result.RootAclRequests $(if ($stage -ge $flags.Count) { 1 } else { 0 })
            for ($index = 0; $index -lt $flags.Count; $index++) { if ($result[$flags[$index]] -ne ($index -lt [Math]::Min($stage, $flags.Count))) { throw 'RejectedInspectionStageFlagsRequired' } }
        } else {
            Assert-LeafAclHostInteger $result.RootAclRequests 1
            foreach ($field in $flags) { if (-not $result[$field]) { throw 'ExactNativeFlagRequired' } }
            if ($result.Status -cne 'Inspected' -or $null -ne $result.Reason) { throw 'RootAclNotAccepted' }
            Assert-LeafSmbProjection $result.RootAcl
        }
    }
    return $result
}

function Get-LeafSmbSources {
    param([bool]$UseNativeReadControl = $false)
    $tokens = $errors = $null
    $worker = Get-LeafProfileRootAclWorkerSource
    $ast = [Management.Automation.Language.Parser]::ParseInput($worker, [ref]$tokens, [ref]$errors)
    $projection = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'ConvertTo-LeafProfileRootAclProjection' }, $false))
    if ($errors.Count -or $projection.Count -ne 1) { throw 'OriginalAclProjectorRequired' }
    $source = Get-LeafSmbRootAclSource $projection[0].Extent.Text -NativeReadControl:$UseNativeReadControl
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'ComposedGuestSyntaxRejected' }
    $helpers = foreach ($name in @('GetSmbIdentityHash', 'AssertSmbRootMetadata')) {
        $found = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq $name })
        if ($found.Count -ne 1) { throw 'ExactGuestGuardRequired' }; $found[0].Extent.Text
    }
    $probe = @'
param([string]$MetadataBase64)
$ErrorActionPreference = 'Stop'
$ProgressPreference = $VerbosePreference = $DebugPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'
'@ + "`n" + ($helpers -join "`n") + "`n" + @'
$result = [ordered]@{ schemaVersion = 1; Status = 'Stopped'; Nonce = $null; Reason = 'ProbeFailed'; ExactMemberDomainVerified = $false; SystemVerified = $false; SecondaryLogonRunning = $false; RootAclRequests = 0; PasswordReceivedByScript = $false; FileContentsRead = $false; ProfileEnumeration = $false; AclWrites = 0; ConfigurationWrites = 0 }
$identity = $null
try {
    if (-not $MetadataBase64 -or $MetadataBase64.Length -gt 8192) { throw 'Rejected' }
    $metadata = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($MetadataBase64)) | ConvertFrom-Json
    AssertSmbRootMetadata $metadata
    $result.Nonce = $metadata.Nonce
    $system = Get-CimInstance Win32_ComputerSystem -OperationTimeoutSec 5
    if (-not $system.PartOfDomain -or $system.DomainRole -notin @(1, 3) -or (GetSmbIdentityHash $system.Name) -cne $metadata.ComputerSha256 -or (GetSmbIdentityHash $system.Domain) -cne $metadata.DomainSha256) { throw 'Rejected' }
    $result.ExactMemberDomainVerified = $true
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $result.SystemVerified = $identity.IsSystem
    $result.SecondaryLogonRunning = (Get-Service -Name seclogon -ErrorAction Stop).Status -eq 'Running'
    if (-not $result.SystemVerified -or -not $result.SecondaryLogonRunning) { throw 'Rejected' }
    $result.Status = 'ProbeVerified'; $result.Reason = $null
} catch { $result.Status = 'Stopped' }
finally { if ($identity) { $identity.Dispose() }; $identity = $metadata = $MetadataBase64 = $system = $null; $Error.Clear() }
'LEAFIT_PROFILE_SMB_LOGON_PROBE=' + (ConvertTo-Json -InputObject $result -Depth 4 -Compress)
'@
    return @{ Inspect = $source; Probe = $probe; Projection = $projection[0].Extent.Text }
}

function Get-LeafSmbEvidencePath {
    param([string]$Name, [switch]$Original)
    if ($Name -cnotin @('preview', 'probe-intent', 'probe-result', 'probe-removal-intent', 'probe-removal', 'intent', 'result', 'removal-intent', 'removal', 'lock')) { throw 'OwnedEvidenceNameRequired' }
    return 'private/avd/profile-smb-acl-' + $(if (-not $Original) { if ($AfterMetadataRepair) { 'netbios-read-' } elseif ($NativeReadControl) { 'native-read-' } elseif ($AccessDiagnostic) { 'access-read-' } elseif ($CaptureRecovery) { 'capture-read-' } elseif ($CaptureCanary) { 'capture-canary-' } elseif ($FreshReadRetry) { 'read-retry-' } elseif ($SecondaryLogonRecovery) { 'seclogon-' } }) + $Name + $(if ($Name -ceq 'lock') { '.lock' } else { '.json' })
}

function Assert-LeafSmbPrivatePaths {
    param([string[]]$Extra = @())
    $paths = @('.env', 'private/', 'private/avd/') + $Extra
    foreach ($name in @('preview', 'probe-intent', 'probe-result', 'probe-removal-intent', 'probe-removal', 'intent', 'result', 'removal-intent', 'removal', 'lock')) { $paths += Get-LeafSmbEvidencePath $name }
    foreach ($relative in $paths) {
        $null = Assert-LeafSmbPath $relative
        $reply = Invoke-LeafProfileProcess git @('-C', $root, 'check-ignore', '--quiet', '--', $relative)
        if ($reply.exitCode -ne 0) { throw 'IgnoredPrivatePathRequired' }
    }
    $reply = Invoke-LeafProfileProcess git @('-C', $root, 'ls-files', '--', '.env', 'private')
    if ($reply.exitCode -ne 0 -or -not [string]::IsNullOrWhiteSpace($reply.stdout)) { throw 'UntrackedPrivatePathsRequired' }
}

function Add-LeafSmbFrozen {
    param($Data, [string]$Relative)
    if ($Data.files.Contains($Relative)) { return }
    if ($Relative -ceq '.env' -or $Relative.StartsWith('private/', [StringComparison]::Ordinal)) { Assert-LeafSmbPrivatePaths @($Relative) }
    $path = Assert-LeafSmbPath $Relative
    $stream = [IO.File]::Open($path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    try {
        if ($stream.Length -le 0 -or $stream.Length -gt 4MB) { throw 'BoundedEvidenceRequired' }
        $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($stream)); $stream.Position = 0
        $Data.files[$Relative] = @{ stream = $stream; sha256 = $hash }
        $stream = $null
    } finally { if ($stream) { $stream.Dispose() } }
}

function Read-LeafSmbDocument {
    param($Data, [string]$Relative, [switch]$Optional)
    $path = Assert-LeafSmbPath $Relative
    if ($Optional -and -not [IO.File]::Exists($path)) { return $null }
    Add-LeafSmbFrozen $Data $Relative
    $stream = $Data.files[$Relative].stream; $stream.Position = 0
    $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true), $false, 4096, $true)
    try { $text = $reader.ReadToEnd() } finally { $reader.Dispose(); $stream.Position = 0 }
    return (ConvertFrom-LeafAclHostJson $text -Limit 4MB)
}

function Read-LeafSmbBoundDocument {
    param($Data, [string]$Digest, [string[]]$Candidates)
    if ($Digest -cnotmatch '^[A-F0-9]{64}$') { throw 'OriginalEvidenceDigestRequired' }
    $matchedPaths = @()
    foreach ($relative in $Candidates) {
        if ([IO.File]::Exists((Assert-LeafSmbPath $relative))) {
            Add-LeafSmbFrozen $Data $relative
            if ($Data.files[$relative].sha256 -ceq $Digest) { $matchedPaths += $relative }
        }
    }
    if ($matchedPaths.Count -ne 1) { throw 'OneExactOriginalEvidenceBindingRequired' }
    return (Read-LeafSmbDocument $Data $matchedPaths[0])
}

function Assert-LeafSmbFrozen {
    param($Data)
    foreach ($relative in $Data.files.Keys) {
        $null = Assert-LeafSmbPath $relative
        $entry = $Data.files[$relative]; $entry.stream.Position = 0
        try { $hash = [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($entry.stream)) } finally { $entry.stream.Position = 0 }
        if ($hash -cne $entry.sha256) { throw 'FrozenInputOrSourceChanged' }
    }
}

function Save-LeafSmbDocument {
    param($Data, [string]$Name, $Value)
    $relative = Get-LeafSmbEvidencePath $Name
    if ($Name -ceq 'lock') { throw 'ImmutableJsonEvidenceRequired' }
    Assert-LeafSmbPrivatePaths @($relative, ($relative + '.placeholder.tmp'))
    Assert-LeafSmbFrozen $Data
    $path = Assert-LeafSmbPath $relative
    if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) { throw 'ImmutableEvidenceMustNotBeOverwritten' }
    $text = ConvertTo-Json -InputObject $Value -Depth 24 -Compress -WarningAction Stop
    if ($text -match '(?i)"(?:password|runAsPassword|token|authorization|headers|body|parameters)"\s*:' -or -not (Test-LeafProfileEqual $Value (ConvertFrom-LeafAclHostJson $text))) { throw 'SecretFreeEvidenceRequired' }
    $temporary = $path + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    $stream = $null
    try {
        $null = Assert-LeafSmbPath ($relative + '.placeholder.tmp')
        $stream = [IO.FileStream]::new($temporary, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
        $bytes = [Text.UTF8Encoding]::new($false).GetBytes($text)
        $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true); $stream.Dispose(); $stream = $null
        Assert-LeafSmbFrozen $Data
        [IO.File]::Move($temporary, $path, $false)
    } finally {
        if ($stream) { $stream.Dispose() }
        if ([IO.File]::Exists($temporary)) { [IO.File]::Delete($temporary) }
    }
    Add-LeafSmbFrozen $Data $relative
}

function Read-LeafSmbSelectors {
    param($Data)
    $names = @('TARGET_TENANT_ID', 'TARGET_SUBSCRIPTION_ID', 'TARGET_VM_ADMIN_USERNAME', 'TARGET_AD_DOMAIN_NAME', 'TARGET_AD_NETBIOS_NAME')
    $selected = [ordered]@{}
    $stream = $Data.files['.env'].stream; $stream.Position = 0
    $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true), $false, 4096, $true)
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            $match = [regex]::Match($line, '^\s*(?<key>TARGET_[A-Z0-9_]+)\s*=')
            if (-not $match.Success -or $match.Groups['key'].Value -cnotin $names) { $line = $null; continue }
            $key = $match.Groups['key'].Value
            if ($selected.Contains($key)) { throw 'DuplicateAllowlistedSelector' }
            $selected[$key] = $line.Substring($match.Length).Trim().Trim([char]34, [char]39); $line = $null
        }
    } finally { $line = $match = $null; $reader.Dispose(); $stream.Position = 0 }
    Assert-LeafAclHostKeys $selected $names
    foreach ($name in $names[0..1]) { Assert-LeafAclAdminGuid $selected[$name]; $selected[$name] = ([guid]$selected[$name]).ToString('D') }
    if ($selected.TARGET_VM_ADMIN_USERNAME -cnotmatch '^[A-Za-z0-9][A-Za-z0-9_.-]{0,19}$' -or $selected.TARGET_AD_NETBIOS_NAME -cnotmatch '^[A-Za-z0-9_-]{1,15}$' -or $selected.TARGET_AD_DOMAIN_NAME -cnotmatch '^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$') { throw 'ExactAdministratorDomainSelectorsRequired' }
    return $selected
}

function Read-LeafSmbCredential {
    param($Data)
    Assert-LeafSmbFrozen $Data
    $runtime.CredentialReads++
    $stream = $Data.files['.env'].stream; $stream.Position = 0
    $reader = [IO.StreamReader]::new($stream, [Text.UTF8Encoding]::new($false, $true), $false, 4096, $true)
    $encrypted = $line = $credential = $null; $count = 0
    try {
        while ($null -ne ($line = $reader.ReadLine())) {
            $match = [regex]::Match($line, '^\s*TARGET_VM_ADMIN_PASSWORD_DPAPI\s*=')
            if ($match.Success) { $count++; $encrypted = $line.Substring($match.Length).Trim().Trim([char]34, [char]39) }
            $line = $null
        }
        if ($count -ne 1 -or [string]::IsNullOrWhiteSpace($encrypted)) { throw 'OneExistingProtectedAdministratorCredentialRequired' }
        $credential = ConvertTo-SecureString -String $encrypted -ErrorAction Stop
        if ($credential.Length -le 0) { throw 'ExistingProtectedAdministratorCredentialRequired' }
        $credential.MakeReadOnly()
        return $credential
    } finally { $encrypted = $line = $match = $null; $reader.Dispose(); $stream.Position = 0 }
}

function Assert-LeafSmbNativeReceipt {
    param($Completion, $Plan, $Native, $Intent, [string]$NativeHash, [string]$IntentHash)
    $owner = 'identity.profile-acl-administrators.pre-role-native-read'
    if ($Completion.nativePreRoleVerificationSha256 -cne $NativeHash -or $Native.owner -cne $owner -or $Native.planSha256 -cne $Completion.planSha256 -or $Native.intentSha256 -cne $IntentHash -or $Intent.owner -cne $owner -or $Intent.planSha256 -cne $Completion.planSha256 -or $Intent.guestSourceSha256 -cne $Plan.guestSourceSha256 -or $Intent.metadataSha256 -cne $Plan.metadataSha256 -or $Intent.operation -cne 'Verify' -or $Intent.unknownOutcomeMustNotReplay -isnot [bool] -or -not $Intent.unknownOutcomeMustNotReplay) { throw 'ExactRecordedPreRoleNativeReceiptRequired' }
    if ($Native.result.status -cne 'VerifiedNoChange' -or $Native.result.credentialsRead -isnot [bool] -or $Native.result.credentialsRead) { throw 'ReadOnlyPreRoleNativeResultRequired' }
    foreach ($value in @($Native.result.directoryWrites, $Native.directoryWrites, $Native.roleAssignments, $Intent.directoryWrites, $Intent.roleAssignments)) { Assert-LeafAclHostInteger $value 0 }
}

function Read-LeafSmbOriginalEvidence {
    param($Data)
    $completion = Read-LeafSmbDocument $Data 'private/avd/profile-administrator-role-completion.json'
    if ($completion.status -cne 'VerifiedExactShareRoleAndRepeatedNoChange') { throw 'CompletedExactShareRoleRequired' }
    $plan = Read-LeafSmbBoundDocument $Data $completion.planSha256 @('private/avd/profile-administrator-ou-selection-plan.json')
    $nativePath = 'private/avd/profile-administrator-pre-role-native-result.json'
    $nativeIntentPath = 'private/avd/profile-administrator-pre-role-native-intent.json'
    $native = Read-LeafSmbBoundDocument $Data $completion.nativePreRoleVerificationSha256 @($nativePath)
    $nativeIntent = Read-LeafSmbBoundDocument $Data $native.intentSha256 @($nativeIntentPath)
    Assert-LeafSmbNativeReceipt $completion $plan $native $nativeIntent $Data.files[$nativePath].sha256 $Data.files[$nativeIntentPath].sha256
    $roleState = Read-LeafSmbBoundDocument $Data $completion.roleStateSha256 @('private/avd/profile-administrator-ou-selection-role-state.json')
    $roleVerification = Read-LeafSmbBoundDocument $Data $completion.roleVerificationSha256 @('private/avd/profile-administrator-ou-selection-role-verification.json')
    $clearance = Read-LeafSmbDocument $Data 'private/avd/profile-administrator-role-metadata-clearance.json'
    $member = Read-LeafSmbDocument $Data 'private/avd/profile-root-acl-member-handoff-preview.json'
    $proven = Read-LeafSmbDocument $Data 'private/avd/profile-permissions-proven-preview.json'
    if ($plan.inputsAndSourcesSha256 -isnot [Collections.IDictionary] -or -not $plan.inputsAndSourcesSha256.Count) { throw 'OriginalAdministratorSourceBindingsRequired' }
    foreach ($relative in $plan.inputsAndSourcesSha256.Keys) {
        Add-LeafSmbFrozen $Data $relative
        if ($plan.inputsAndSourcesSha256[$relative] -cnotmatch '^[A-F0-9]{64}$' -or $Data.files[$relative].sha256 -cne $plan.inputsAndSourcesSha256[$relative]) { throw 'OriginalAdministratorSourceOrInputChanged' }
    }
    foreach ($relative in @('identity/Deploy-ProfileAclAdministrators.ps1', 'identity/dc/Configure-ProfileAclAdministrators.ps1')) {
        if (-not $plan.inputsAndSourcesSha256.Contains($relative)) { throw 'OriginalAdministratorHostAndGuestBindingRequired' }
    }
    foreach ($entry in @(
        @{ path = 'identity/Deploy-ProfileAclAdministrators.ps1'; hash = $clearance.originalHostSha256 },
        @{ path = 'identity/Complete-ProfileAclAdministratorRole.ps1'; hash = $clearance.currentWrapperSha256 }
    )) {
        Add-LeafSmbFrozen $Data $entry.path
        if ($entry.hash -cnotmatch '^[A-F0-9]{64}$' -or $Data.files[$entry.path].sha256 -cne $entry.hash) { throw 'CompletedAdministratorSourceChanged' }
    }
    $snapshot = $native.result.snapshot
    foreach ($field in @('administratorEnabled', 'administratorDomainSidMatches', 'administratorHasDomainAdminMembership', 'pilotMembersUnchanged')) { if ($snapshot[$field] -isnot [bool] -or -not $snapshot[$field]) { throw 'VerifiedOriginalAdministratorRequired' } }
    foreach ($field in @('administratorSidSha256', 'administratorGuidSha256')) { if ($snapshot[$field] -cnotmatch '^[A-F0-9]{64}$' -or $snapshot[$field] -cne $plan.nativePreview.snapshot[$field]) { throw 'OriginalAdministratorIdentityChanged' } }
    $group = $snapshot.ownedGroup
    if ($group.sidSha256 -cnotmatch '^[A-F0-9]{64}$' -or $group.guidSha256 -cnotmatch '^[A-F0-9]{64}$' -or $group.memberCount -ne 1 -or $group.ownerMarkerVerified -isnot [bool] -or -not $group.ownerMarkerVerified -or $group.placementVerified -isnot [bool] -or -not $group.placementVerified) { throw 'OriginalOwnedAdministratorGroupRequired' }
    if ($roleState.planSha256 -cne $completion.planSha256 -or $roleState.nativeSidSha256 -cne $group.sidSha256 -or $clearance.planSha256 -cne $completion.planSha256 -or $clearance.nativeSidSha256 -cne $group.sidSha256 -or $clearance.cloudGroupId -ine $roleState.owned.principalId) { throw 'NativeGroupRoleBindingsChanged' }
    if ($roleVerification.status -cne 'VerifiedExactShareRole' -or $roleVerification.planSha256 -cne $completion.planSha256 -or $roleVerification.roleStateSha256 -cne $completion.roleStateSha256 -or $roleVerification.nativeSidSha256 -cne $group.sidSha256 -or -not (Test-LeafProfileEqual $roleVerification.assignment $roleState.owned) -or $roleVerification.baselineSha256 -cne (Get-LeafProfileJsonHash $roleState.baseline)) { throw 'ExactRoleVerificationBindingsRequired' }
    foreach ($field in @('fullBaselinePlusOwnedPreserved', 'pilotContributorAndDefaultNonePreserved')) { if ($roleVerification[$field] -isnot [bool] -or -not $roleVerification[$field]) { throw 'CompleteOriginalRolePreservationRequired' } }
    if ($plan.roleScope -ine ($plan.accountId + '/fileServices/default/fileshares/profiles') -or $plan.shareId -ine ($plan.accountId + '/fileServices/default/shares/profiles') -or $roleState.owned.scope -ine $plan.roleScope -or $roleState.owned.principalType -cne 'Group' -or $roleState.owned.principalId -ieq $plan.originalGroupId -or $roleState.owned.roleDefinitionId -ine $plan.roleDefinition.id -or $roleState.owned.id -ine ($plan.roleScope + '/providers/Microsoft.Authorization/roleAssignments/' + $plan.roleAssignmentName)) { throw 'OriginalExactShareAdministratorRoleRequired' }
    $vm = Get-LeafAclHostVmRoute $member.vm
    $sync = Get-LeafAclHostVmRoute $plan.syncVm
    if (-not (Test-LeafProfileEqual $vm $sync) -or $member.binding.domainSha256 -cne (Get-LeafAclAdminHash $plan.nativeAdProperties.domainName) -or $member.binding.computerSha256 -cnotmatch '^[A-F0-9]{64}$' -or $proven.pilot.originalGroupSidSha256 -cnotmatch '^[A-F0-9]{64}$' -or $snapshot.pilotGroupSidSha256 -cne $proven.pilot.originalGroupSidSha256 -or $group.sidSha256 -ceq $proven.pilot.originalGroupSidSha256) { throw 'OriginalMemberDomainAndPilotBindingRequired' }
    $Data.original = @{ plan = $plan; completion = $completion; native = $native; roleState = $roleState; member = $member; proven = $proven; vm = $vm }
}

function Assert-LeafSmbCurrent {
    param($Data)
    Assert-LeafSmbFrozen $Data
    $preview = $Data.preview
    $context = Get-AzContext -ErrorAction Stop
    if (-not $context -or $context.Environment.Name -cne 'AzureCloud' -or $context.Environment.ResourceManagerUrl -cne 'https://management.azure.com/' -or $context.Tenant.Id -ine $preview.target.tenantId -or $context.Subscription.Id -ine $preview.target.subscriptionId -or [string]::IsNullOrWhiteSpace($context.Account.Id)) { throw 'ExistingExactAzureContextRequired' }
    $cli = Invoke-LeafProfileAzRead @('account', 'show', '--query', '{id:id,tenantId:tenantId,environmentName:environmentName,state:state,user:{name:user.name,type:user.type}}')
    if ($cli.id -ine $preview.target.subscriptionId -or $cli.tenantId -ine $preview.target.tenantId -or $cli.environmentName -cne 'AzureCloud' -or $cli.state -cne 'Enabled' -or $cli.user.name -ine $context.Account.Id) { throw 'SameTargetAndOperatorCliContextRequired' }
    $operatorHash = Get-LeafAclAdminHash $context.Account.Id
    if ($preview.operatorSha256 -and $preview.operatorSha256 -cne $operatorHash) { throw 'OriginalOperatorChanged' }
    $Data.operatorSha256 = $operatorHash
    $expected = $preview.vm
    if ($expected.name -cnotmatch '^vm-identity-swc-(?<instance>[0-9]{1,3})-sync$' -or $expected.resourceGroupName -cne ('rg-identity-swc-' + $Matches.instance)) { throw 'OriginalExistingSyncMemberRequired' }
    $vm = Get-AzVM -ResourceGroupName $expected.resourceGroupName -Name $expected.name -ErrorAction Stop
    $power = Get-AzVM -ResourceGroupName $expected.resourceGroupName -Name $expected.name -Status -ErrorAction Stop
    $states = @($power.Statuses | Where-Object { [string]$_.Code -like 'PowerState/*' })
    if ($vm.Id -ine $expected.id -or [string]$vm.VmId -ine $expected.vmInstanceId -or $vm.Name -cne $expected.name -or ($vm.Location -replace ' ', '').ToLowerInvariant() -cne 'swedencentral' -or $vm.Tags['managed-by'] -cne 'bicep' -or $vm.Tags['workload'] -cne 'identity' -or $vm.StorageProfile.OsDisk.OsType -cne 'Windows' -or (Get-LeafAclAdminHash $vm.OSProfile.ComputerName) -cne $preview.memberBinding.computerSha256 -or $states.Count -ne 1 -or $states[0].Code -cne 'PowerState/running') { throw 'SameRunningWindowsBicepMemberRequired' }
    $plan = $Data.original.plan
    $roles = Invoke-LeafProfileAzRead @('role', 'assignment', 'list', '--scope', $plan.roleScope, '--include-inherited', '--fill-principal-name', 'false', '--fill-role-definition-name', 'false', '--subscription', $preview.target.subscriptionId, '--query', '[].{id:id,principalId:principalId,roleDefinitionId:roleDefinitionId,scope:scope,principalType:principalType,condition:condition,conditionVersion:conditionVersion,description:description}')
    Assert-LeafAclHostRoleReadback $roles $Data.original.roleState.baseline $Data.original.roleState.owned $plan
}

function Open-LeafSmbArmSession {
    param($Data)
    if ($Data.client) { return }
    Assert-LeafSmbCurrent $Data
    $token = $secure = $plain = $handler = $client = $null; $pointer = [IntPtr]::Zero
    try {
        $token = Get-AzAccessToken -ResourceUrl 'https://management.azure.com/' -TenantId $Data.preview.target.tenantId -ErrorAction Stop
        $secure = $token.Token
        if ($secure -isnot [Security.SecureString] -or $secure.Length -le 0 -or $token.ExpiresOn -le [datetimeoffset]::UtcNow -or ($token.TenantId -and $token.TenantId -ine $Data.preview.target.tenantId)) { throw 'OpaqueSecureArmTokenRequired' }
        Assert-LeafSmbCurrent $Data
        $handler = [Net.Http.HttpClientHandler]::new(); $handler.AllowAutoRedirect = $false; $handler.UseCookies = $false
        $client = [Net.Http.HttpClient]::new($handler, $true); $handler = $null
        $client.Timeout = [timespan]::FromSeconds(230)
        $pointer = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secure)
        $plain = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($pointer)
        $client.DefaultRequestHeaders.Authorization = [Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $plain)
        $Data.client = $client; $client = $null
    } finally {
        if ($pointer -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($pointer) }
        if ($secure) { $secure.Dispose() }; if ($client) { $client.Dispose() }; if ($handler) { $handler.Dispose() }
        $plain = $secure = $token = $null
    }
}

function Assert-LeafSmbCaptureDiagnostic {
    param($Diagnostic)
    Assert-LeafAclHostKeys $Diagnostic @('Stage', 'StdoutBytes', 'NonEmptyLines', 'StderrPresent')
    if ($Diagnostic.Stage -cnotin @('ExecutionNotSuccessful', 'TimingNotAccepted', 'StderrPresent', 'OutputMissing', 'OutputOverBudget', 'MarkerMismatch', 'JsonShapeRejected', 'VocabularyRejected', 'GuestContractRejected', 'GuestAccepted', 'GuestStopped') -or $Diagnostic.StderrPresent -isnot [bool]) { throw 'FixedCaptureDiagnosticRequired' }
    foreach ($field in @('StdoutBytes', 'NonEmptyLines')) { if (($Diagnostic[$field] -isnot [long] -and $Diagnostic[$field] -isnot [int]) -or $Diagnostic[$field] -lt -1 -or $Diagnostic[$field] -gt 262144) { throw 'BoundedCaptureCountRequired' } }
    if ($Diagnostic.StderrPresent -ne ($Diagnostic.Stage -ceq 'StderrPresent')) { throw 'CaptureStderrFlagMismatch' }
}

function Invoke-LeafSmbHttp {
    param($Data, $Attempt, [ValidateSet('GET', 'PUT', 'DELETE')][string]$Method, [Security.SecureString]$Password, [scriptblock]$SyntheticSend)
    $kind = if ($Method -ceq 'PUT') { 'Deployment' } else { 'Command' }
    $uri = 'https://management.azure.com' + (Get-LeafSmbRoute $Data.preview $Attempt $kind) + $(if ($Method -ceq 'GET') { '?$expand=instanceView&api-version=2024-07-01' } elseif ($Method -ceq 'PUT') { '?api-version=2022-09-01' } else { '?api-version=2024-07-01' })
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method), $uri)
    $response = $document = $text = $output = $markerDocument = $null
    try {
        if ($Method -ceq 'PUT') {
            Set-LeafSmbRequestContent $request $Data.preview $Attempt $Data.compiled.text $Data.sources[$Attempt.kind] $Password
            $request.Headers.IfNoneMatch.Add([Net.Http.Headers.EntityTagHeaderValue]::Any)
        } elseif ($Password) { throw 'CredentialFreeReadbackRequired' }
        if ($SyntheticSend) { $response = & $SyntheticSend $request } else { $runtime.HttpRequests++; $response = $Data.client.SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult() }
        $status = [int]$response.StatusCode
        if ($Method -cne 'GET') {
            if ($status -notin @(200, 201, 202, 204)) { throw 'ArmRequestStoppedNoReplay' }
            return @{ HttpStatus = $status }
        }
        if ($status -eq 404) { return @{ HttpStatus = 404; Found = $false } }
        if ($status -ne 200) { throw 'ArmReadStoppedNoReplay' }
        $null = $response.Content.LoadIntoBufferAsync(262144).GetAwaiter().GetResult()
        $text = $response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $document = [Text.Json.JsonDocument]::Parse($text)
        $pending = [Collections.Generic.Stack[Text.Json.JsonElement]]::new(); $pending.Push($document.RootElement)
        while ($pending.Count) {
            $element = $pending.Pop()
            if ($element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
                $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                foreach ($property in $element.EnumerateObject()) { if (-not $names.Add($property.Name)) { throw 'ArmSchemaRejected' }; $pending.Push($property.Value) }
            } elseif ($element.ValueKind -eq [Text.Json.JsonValueKind]::Array) { foreach ($child in $element.EnumerateArray()) { $pending.Push($child) } }
        }
        $resource = $document.RootElement
        foreach ($property in $resource.EnumerateObject()) { if ($property.Name -cnotin @('id', 'name', 'type', 'location', 'properties', 'etag', 'systemData', 'tags')) { throw 'ArmSchemaRejected' } }
        if ($resource.GetProperty('id').GetString() -ine (Get-LeafSmbRoute $Data.preview $Attempt Command) -or $resource.GetProperty('name').GetString() -cnotin @($Attempt.commandName, ($Data.preview.vm.name + '/' + $Attempt.commandName)) -or $resource.GetProperty('type').GetString() -ine 'Microsoft.Compute/virtualMachines/runCommands' -or ($resource.GetProperty('location').GetString() -replace ' ', '').ToLowerInvariant() -cne 'swedencentral') { throw 'ArmOwnershipRejected' }
        $properties = $resource.GetProperty('properties')
        foreach ($property in $properties.EnumerateObject()) {
            if ($property.Name -cnotin @('source', 'parameters', 'protectedParameters', 'runAsUser', 'runAsPassword', 'asyncExecution', 'timeoutInSeconds', 'treatFailureAsDeploymentFailure', 'provisioningState', 'instanceView', 'outputBlobUri', 'errorBlobUri', 'outputBlobManagedIdentity', 'errorBlobManagedIdentity')) { throw 'ArmSchemaRejected' }
            if ($property.Name -cin @('outputBlobUri', 'errorBlobUri', 'outputBlobManagedIdentity', 'errorBlobManagedIdentity') -and $property.Value.ValueKind -ne [Text.Json.JsonValueKind]::Null -and -not ($property.Value.ValueKind -eq [Text.Json.JsonValueKind]::String -and $property.Value.GetString() -ceq '')) { throw 'ArmExternalOutputRejected' }
            if ($property.Name -ceq 'protectedParameters' -and $property.Value.ValueKind -ne [Text.Json.JsonValueKind]::Null -and -not ($property.Value.ValueKind -eq [Text.Json.JsonValueKind]::Array -and $property.Value.GetArrayLength() -eq 0)) { throw 'ArmGuestCredentialRejected' }
        }
        $inline = $properties.GetProperty('source')
        if (@($inline.EnumerateObject()).Count -ne 1 -or [Convert]::ToHexString([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($inline.GetProperty('script').GetString().Replace("`r`n", "`n").TrimEnd() + "`n"))) -cne $Attempt.sourceSha256) { throw 'ArmInlineOwnerSourceRejected' }
        $parameters = $properties.GetProperty('parameters')
        $runAs = [Text.Json.JsonElement]::new(); $actualUser = ''
        if ($properties.TryGetProperty('runAsUser', [ref]$runAs) -and $runAs.ValueKind -ne [Text.Json.JsonValueKind]::Null) { $actualUser = $runAs.GetString() }
        if ($parameters.ValueKind -ne [Text.Json.JsonValueKind]::Array -or $parameters.GetArrayLength() -ne 1 -or @($parameters[0].EnumerateObject()).Count -ne 2 -or $parameters[0].GetProperty('name').GetString() -cne 'MetadataBase64' -or $parameters[0].GetProperty('value').GetString() -cne $Attempt.metadataBase64 -or $actualUser -cne $Attempt.runAsUser -or $properties.GetProperty('asyncExecution').GetBoolean() -or $properties.GetProperty('timeoutInSeconds').GetInt32() -ne 180 -or -not $properties.GetProperty('treatFailureAsDeploymentFailure').GetBoolean()) { throw 'ArmCommandContractRejected' }
        $view = [Text.Json.JsonElement]::new()
        if (-not $properties.TryGetProperty('instanceView', [ref]$view) -or $view.ValueKind -eq [Text.Json.JsonValueKind]::Null) { return @{ HttpStatus = 200; Found = $true; Owned = $true; Terminal = $false } }
        $state = [Text.Json.JsonElement]::new()
        if (-not $view.TryGetProperty('executionState', [ref]$state) -or $state.ValueKind -ne [Text.Json.JsonValueKind]::String -or $state.GetString() -cnotin @('Succeeded', 'Failed', 'TimedOut', 'Canceled')) { return @{ HttpStatus = 200; Found = $true; Owned = $true; Terminal = $false } }
        $diagnostic = @{ Stage = 'ExecutionNotSuccessful'; StdoutBytes = -1; NonEmptyLines = -1; StderrPresent = $false }
        $result = @{ HttpStatus = 200; Found = $true; Owned = $true; Terminal = $true; ExecutionState = $state.GetString(); ExitCode = $null; Accepted = $false; Outcome = 'GuestNotAccepted'; Guest = $null; Diagnostic = $diagnostic }
        $exit = [Text.Json.JsonElement]::new()
        if ($view.TryGetProperty('exitCode', [ref]$exit) -and $exit.ValueKind -eq [Text.Json.JsonValueKind]::Number) { $result.ExitCode = $exit.GetInt32() }
        if ($result.ExecutionState -cne 'Succeeded' -or $result.ExitCode -ne 0) { return $result }
        $diagnostic.Stage = 'TimingNotAccepted'
        $started = [datetimeoffset]::MinValue; $ended = [datetimeoffset]::MinValue
        if (-not [datetimeoffset]::TryParse($view.GetProperty('startTime').GetString(), [ref]$started) -or -not [datetimeoffset]::TryParse($view.GetProperty('endTime').GetString(), [ref]$ended) -or $ended -lt $started) { return $result }
        $errorOutput = [Text.Json.JsonElement]::new()
        if ($view.TryGetProperty('error', [ref]$errorOutput) -and $errorOutput.ValueKind -ne [Text.Json.JsonValueKind]::Null -and ($errorOutput.ValueKind -ne [Text.Json.JsonValueKind]::String -or -not [string]::IsNullOrWhiteSpace($errorOutput.GetString()))) { $diagnostic.Stage = 'StderrPresent'; $diagnostic.StderrPresent = $true; return $result }
        try {
            $diagnostic.Stage = 'OutputMissing'
            $output = $view.GetProperty('output').GetString()
            $diagnostic.StdoutBytes = [Text.Encoding]::UTF8.GetByteCount($output)
            $diagnostic.Stage = 'OutputOverBudget'
            if ($diagnostic.StdoutBytes -gt 3600) { throw 'Rejected' }
            $output = ConvertFrom-LeafSmbConsoleWrap $output
            $marker = if ($Attempt.kind -ceq 'Probe') { 'LEAFIT_PROFILE_SMB_LOGON_PROBE=' } else { 'LEAFIT_PROFILE_SMB_ROOT_ACL=' }
            $lines = @($output -split '\r?\n' | Where-Object { $_.Length })
            $diagnostic.NonEmptyLines = $lines.Count; $diagnostic.Stage = 'MarkerMismatch'
            if ($lines.Count -ne 1 -or -not $lines[0].StartsWith($marker, [StringComparison]::Ordinal)) { throw 'Rejected' }
            $diagnostic.Stage = 'JsonShapeRejected'
            $markerDocument = [Text.Json.JsonDocument]::Parse($lines[0].Substring($marker.Length))
            $pending.Clear(); $pending.Push($markerDocument.RootElement)
            $vocabulary = @('Inspected', 'ProbeVerified', 'Stopped', 'ProbeFailed', 'ExactMemberDomainMismatch', 'ExactAdministratorMismatch', 'AdministratorGroupMissingFromLogonToken', 'PrivateDnsMismatch', 'PrivateSmbUnavailable', 'RootAclReadFailed', 'RootAclProjectionFailed', 'Unset', 'CreatorOwner', 'System', 'AuthenticatedUsers', 'Everyone', 'BuiltinAdministrators', 'BuiltinUsers', 'ExactPilotGroup', 'DomainAdministrators', 'DomainUsers', 'OtherSid', 'AccessAllowed', 'AccessDenied')
            while ($pending.Count) {
                $element = $pending.Pop()
                if ($element.ValueKind -eq [Text.Json.JsonValueKind]::Object) {
                    $names = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    foreach ($property in $element.EnumerateObject()) {
                        if (-not $names.Add($property.Name) -or $property.Name -cnotin @('schemaVersion', 'Status', 'Nonce', 'Reason', 'ExactMemberDomainVerified', 'SystemVerified', 'SecondaryLogonRunning', 'RootAclRequests', 'RootAclErrorCode', 'PasswordReceivedByScript', 'FileContentsRead', 'ProfileEnumeration', 'AclWrites', 'ConfigurationWrites', 'ExactAdministratorVerified', 'AdminGroupInTokenVerified', 'PrivateDnsVerified', 'PrivateSmbVerified', 'RootAcl', 'SddlSha256', 'Owner', 'Group', 'DaclProtected', 'AceCount', 'Aces', 'RawSddlReturned', 'Class', 'Sha256', 'Type', 'PrincipalClass', 'PrincipalSha256', 'AccessMask', 'AceFlags')) { throw 'Rejected' }
                        $pending.Push($property.Value)
                    }
                } elseif ($element.ValueKind -eq [Text.Json.JsonValueKind]::Array) { foreach ($child in $element.EnumerateArray()) { $pending.Push($child) } }
                elseif ($element.ValueKind -eq [Text.Json.JsonValueKind]::String) {
                    $value = $element.GetString()
                    if ($value -cnotin $vocabulary -and $value -cne $Attempt.nonce -and $value -cnotmatch '^[A-F0-9]{64}$') { $diagnostic.Stage = 'VocabularyRejected'; throw 'Rejected' }
                }
            }
            $diagnostic.Stage = 'GuestContractRejected'
            $result.Guest = Read-LeafSmbGuestMarker $output $Attempt
            $result.Accepted = ($Attempt.kind -ceq 'Inspect' -and $result.Guest.Status -ceq 'Inspected') -or ($Attempt.kind -ceq 'Probe' -and $result.Guest.Status -ceq 'ProbeVerified')
            $result.Outcome = if ($result.Accepted) { 'GuestAccepted' } else { 'GuestNotAccepted' }
            $diagnostic.Stage = if ($result.Accepted) { 'GuestAccepted' } else { 'GuestStopped' }
        } catch { $result.Guest = $null; $result.Accepted = $false; $result.Outcome = 'GuestNotAccepted' }
        return $result
    } catch { throw 'NativeArmTransportOrOwnershipStopped' }
    finally {
        if ($markerDocument) { $markerDocument.Dispose() }; if ($document) { $document.Dispose() }
        if ($response) { $response.Dispose() }; $request.Headers.Clear(); $request.Dispose()
        $text = $output = $lines = $properties = $resource = $inline = $parameters = $element = $property = $value = $actualUser = $null
    }
}

function Assert-LeafSmbDomainSelectorProof {
    param($Proof, $Intent, $Plan, $Selectors, [string]$PlanHash, [string]$InputHash, [string]$IntentHash)
    $owner = 'identity.profile-smb-root-acl.domain-binding-read'
    $original = (ConvertFrom-LeafAclHostJson ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Plan.metadataBase64)))).original
    if ($Proof.schemaVersion -ne 1 -or $Proof.owner -cne $owner -or $Intent.owner -cne $owner -or $Proof.planSha256 -cne $PlanHash -or $Intent.planSha256 -cne $PlanHash -or $Proof.privateInputsSha256 -cne $InputHash -or $Proof.intentSha256 -cne $IntentHash -or $Intent.sourceSha256 -cnotmatch '^[A-F0-9]{64}$' -or $Intent.nonce -cne $Proof.metadata.nonce -or $Proof.result.nonce -cne $Proof.metadata.nonce -or $Proof.result.status -cne 'Verified') { throw 'ExactNativeDomainSelectorProofRequired' }
    $expected = @{ computerSha256 = $original.computerSha256; domainSha256 = $original.domainSha256; domainSidSha256 = $original.domainSidSha256; privateNetbiosSha256 = Get-LeafAclAdminHash $Selectors.TARGET_AD_NETBIOS_NAME; storageNetbiosSha256 = Get-LeafAclAdminHash $Plan.nativeAdProperties.netBiosDomainName }
    foreach ($field in $expected.Keys) { if ($Proof.metadata[$field] -cne $expected[$field]) { throw 'NativeDomainSelectorIdentityChanged' } }
    foreach ($field in @('domainAndSidVerified', 'privateNetbiosMatchesNative')) { if ($Proof.result[$field] -isnot [bool] -or -not $Proof.result[$field]) { throw 'NativeDomainLogonSelectorNotVerified' } }
    foreach ($value in @($Proof.result.storageNetbiosMatchesNative, $Proof.result.credentialsRead, $Proof.storageConfigurationChanged)) { if ($value -isnot [bool] -or $value) { throw 'ExactUnchangedStorageSelectorDifferenceRequired' } }
    foreach ($value in @($Proof.result.directoryWrites, $Proof.credentialReads, $Proof.submissions, $Intent.directoryWrites)) { Assert-LeafAclHostInteger $value 0 }
}

function New-LeafSmbMetadata {
    param($Original, [string]$Nonce)
    return [ordered]@{
        Nonce = $Nonce; ComputerSha256 = $Original.member.binding.computerSha256; DomainSha256 = $Original.member.binding.domainSha256
        AdministratorSidSha256 = $Original.native.result.snapshot.administratorSidSha256; AdminGroupSidSha256 = $Original.native.result.snapshot.ownedGroup.sidSha256
        PilotSidSha256 = $Original.proven.pilot.originalGroupSidSha256; DomainSid = $Original.plan.nativeAdProperties.domainSid
        AccountName = $Original.plan.storagePlan.storageAccountName; ShareName = 'profiles'; PrivateIp = $Original.member.binding.privateIp
    }
}

function Assert-LeafSmbSecondaryLogonRecovery {
    param($Data, $Selectors, $Evidence, $FrozenHashes, [bool]$OldInspectExists)
    $servicePaths = @{}; foreach ($name in @('preview', 'start-intent', 'start-result')) { $servicePaths[$name] = Get-LeafSmbServiceEvidencePath $name ([bool]$FreshReadRetry) }
    if ($OldInspectExists) { throw 'OriginalInspectionMustNeverHaveStarted' }
    $old = $Evidence.preview; $probe = $old.attempts.Probe
    Assert-LeafAclHostKeys $old @('schemaVersion', 'owner', 'scope', 'target', 'vm', 'memberBinding', 'selectors', 'operatorSha256', 'inputs', 'sources', 'templateSha256', 'attempts', 'credentialSelector', 'rootAclRequestLimit', 'aclWrites', 'configurationWrites')
    Assert-LeafAclHostInteger $old.schemaVersion 1
    if ($old.owner -cne 'identity.profile-smb-root-acl' -or $old.scope -cne 'OneExistingMemberOneReadOnlyShareRootAcl' -or $old.credentialSelector -cne 'TARGET_VM_ADMIN_PASSWORD_DPAPI' -or $old.operatorSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactOriginalSmbPreviewRequired' }
    Assert-LeafAclHostInteger $old.rootAclRequestLimit 1
    foreach ($field in @('aclWrites', 'configurationWrites')) { Assert-LeafAclHostInteger $old[$field] 0 }
    foreach ($field in @('sources', 'inputs')) {
        if ($old[$field] -isnot [Collections.IDictionary] -or -not $old[$field].Count) { throw 'OriginalRecoveryBindingsRequired' }
        foreach ($relative in $old[$field].Keys) {
            if (($field -ceq 'sources' -and $relative -cnotmatch '^(?:identity|avd|nme)/[A-Za-z0-9._/-]+$') -or ($field -ceq 'inputs' -and $relative -cne '.env' -and -not $relative.StartsWith('private/', [StringComparison]::Ordinal))) { throw 'OriginalRecoveryBindingPathRejected' }
            $boundPath = if ($field -ceq 'sources' -and $relative -ceq 'identity/Read-ProfileRootAclSmb.ps1') { 'private/avd/profile-smb-acl-host-before-seclogon.ps1' } else { $relative }
            if ($old[$field][$relative] -cnotmatch '^[A-F0-9]{64}$' -or $FrozenHashes[$boundPath] -cne $old[$field][$relative]) { throw 'OriginalRecoveryInputOrSourceChanged' }
        }
    }
    foreach ($relative in @('identity/Read-ProfileRootAclSmb.ps1', 'identity/Inspect-ProfileRootAclSmb.ps1', 'identity/profile-root-acl-smb.bicep', 'nme/Test-ProfileRootAcl.ps1')) { if (-not $old.sources.Contains($relative)) { throw 'OriginalHostGuestTemplateAndProjectorRequired' } }
    if (-not $old.inputs.Contains('.env') -or $old.templateSha256 -cne $Data.compiled.sha256 -or -not (Test-LeafProfileEqual $old.vm $Data.original.vm) -or -not (Test-LeafProfileEqual $old.selectors $Selectors) -or -not (Test-LeafProfileEqual $old.target @{ tenantId = $Selectors.TARGET_TENANT_ID; subscriptionId = $Selectors.TARGET_SUBSCRIPTION_ID }) -or -not (Test-LeafProfileEqual $old.memberBinding @{ computerSha256 = $Data.original.member.binding.computerSha256; domainSha256 = $Data.original.member.binding.domainSha256 })) { throw 'OriginalRecoveryTargetOrMemberChanged' }
    Assert-LeafAclHostKeys $old.attempts @('Probe', 'Inspect')
    foreach ($kind in @('Probe', 'Inspect')) {
        $attempt = $old.attempts[$kind]
        Assert-LeafAclHostKeys $attempt @('kind', 'nonce', 'commandName', 'deploymentName', 'sourceSha256', 'metadataBase64', 'metadataSha256', 'runAsUser')
        $null = Get-LeafSmbRoute $old $attempt Command
        if ($attempt.kind -cne $kind -or $attempt.sourceSha256 -cne (Get-LeafSmbTextHash $Data.sources[$kind] -Canonical) -or $attempt.metadataSha256 -cne (Get-LeafSmbTextHash $attempt.metadataBase64) -or $attempt.runAsUser -cne $(if ($kind -ceq 'Inspect') { $Selectors.TARGET_AD_NETBIOS_NAME + '\' + $Selectors.TARGET_VM_ADMIN_USERNAME } else { '' })) { throw 'OriginalRecoveryGuestBindingChanged' }
        $metadata = ConvertFrom-LeafAclHostJson ([Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($attempt.metadataBase64))) -Limit 12288
        if (-not (Test-LeafProfileEqual $metadata (New-LeafSmbMetadata $Data.original $attempt.nonce))) { throw 'OriginalRecoveryMetadataChanged' }
    }
    if ($probe.nonce -ceq $old.attempts.Inspect.nonce) { throw 'SeparateOriginalAttemptsRequired' }
    foreach ($relative in @('private/avd/profile-smb-acl-preview.json', 'private/avd/profile-smb-acl-probe-intent.json', 'private/avd/profile-smb-acl-probe-result.json', 'private/avd/profile-smb-acl-probe-removal-intent.json', 'private/avd/profile-smb-acl-probe-removal.json', 'identity/Set-ProfileSmbLogonService.ps1') + @($servicePaths.Values)) { if ($FrozenHashes[$relative] -cnotmatch '^[A-F0-9]{64}$') { throw 'ExactFrozenRecoveryArtifactRequired' } }
    $oldContext = @{ preview = $old; previewHash = $FrozenHashes['private/avd/profile-smb-acl-preview.json']; hashes = $FrozenHashes; io = @{ Hash = { param($State, $Name); $State.hashes[(Get-LeafSmbEvidencePath $Name -Original)] } } }
    Assert-LeafSmbRetained $oldContext $probe $Evidence.probeIntent $Evidence.probeResult $Evidence.probeRemoval
    $terminal = $Evidence.probeResult.terminal; $guest = $terminal.Guest
    if (-not $Evidence.probeRemoval -or $terminal.Accepted -or $terminal.ExecutionState -cne 'Succeeded' -or $guest.Status -cne 'Stopped' -or $guest.Reason -cne 'ProbeFailed' -or -not $guest.SystemVerified -or -not $guest.ExactMemberDomainVerified -or $guest.SecondaryLogonRunning) { throw 'OnlyCleanedFailedNoCredentialProbeRecoverable' }
    Assert-LeafAclHostInteger $terminal.HttpStatus 200
    Assert-LeafAclHostInteger $terminal.ExitCode 0
    $expectedRemoval = [ordered]@{ schemaVersion = 1; owner = $old.owner; previewSha256 = $oldContext.previewHash; intentSha256 = $FrozenHashes['private/avd/profile-smb-acl-probe-intent.json']; resultSha256 = $FrozenHashes['private/avd/profile-smb-acl-probe-result.json']; nonce = $probe.nonce; resourceId = Get-LeafSmbRoute $old $probe Command; unknownOutcomeMustNotReplay = $true }
    if (-not (Test-LeafProfileEqual $Evidence.probeRemovalIntent $expectedRemoval)) { throw 'ExactOriginalProbeRemovalIntentRequired' }
    $service = $Evidence.service
    Assert-LeafAclHostKeys $service @('schemaVersion', 'owner', 'operation', 'originalPreviewSha256', 'sourceSha256', 'guestSourceSha256', 'nonce', 'targetSha256', 'previewSha256', 'vmInstanceId', 'metadataSha256', 'intentSha256', 'result', 'originalServiceState', 'originalStartupMode', 'startupModeChanged', 'restoreRequired')
    Assert-LeafAclHostInteger $service.schemaVersion 1
    if ($service.owner -cne 'identity.profile-smb-root-acl.secondary-service' -or $service.operation -cne 'Start' -or $service.originalPreviewSha256 -cne $oldContext.previewHash -or $service.sourceSha256 -cne $FrozenHashes['identity/Set-ProfileSmbLogonService.ps1'] -or $service.vmInstanceId -cne $old.vm.vmInstanceId -or $service.metadataSha256 -cne (Get-LeafSmbTextHash $probe.metadataBase64) -or $service.intentSha256 -cne $FrozenHashes[$servicePaths['start-intent']] -or $service.originalServiceState -cne 'Stopped' -or $service.originalStartupMode -cne 'Manual' -or $service.startupModeChanged -isnot [bool] -or $service.startupModeChanged -or $service.restoreRequired -isnot [bool] -or -not $service.restoreRequired) { throw 'ExactNormalSecondaryLogonStartReceiptRequired' }
    $servicePreview = $Evidence.servicePreview
    Assert-LeafAclHostKeys $servicePreview @('binding', 'sources', 'inputs')
    $bindingKeys = @('schemaVersion', 'owner', 'originalPreviewSha256', 'sourceSha256', 'guestSourceSha256', 'metadataSha256', 'vmInstanceId', 'nonce', 'targetSha256', 'originalServiceState', 'originalStartupMode', 'startupModeChanged')
    Assert-LeafAclHostKeys $servicePreview.binding $bindingKeys
    $receiptBinding = [ordered]@{}; foreach ($field in $bindingKeys) { $receiptBinding[$field] = $service[$field] }
    if (-not (Test-LeafProfileEqual $servicePreview.binding $receiptBinding) -or $service.previewSha256 -cne $FrozenHashes[$servicePaths.preview] -or $service.nonce -cne $probe.nonce -or $service.guestSourceSha256 -cnotmatch '^[A-F0-9]{64}$' -or $service.targetSha256 -cne (Get-LeafProfileJsonHash ([ordered]@{ target = $old.target; vm = $old.vm })) -or $servicePreview.sources -isnot [Collections.IDictionary] -or $servicePreview.sources['identity/Set-ProfileSmbLogonService.ps1'] -cne $service.sourceSha256) { throw 'ExactSecondaryServicePreviewProvenanceRequired' }
    Assert-LeafAclHostKeys $service.result @('status', 'nonce', 'exactMemberDomainVerified', 'systemVerified', 'serviceState', 'startupMode', 'serviceProcessSha256', 'configurationWrites', 'credentialsRead')
    if ($service.result.status -cne 'Started' -or $service.result.nonce -cne $probe.nonce -or $service.result.serviceState -cne 'Running' -or $service.result.startupMode -cne 'Manual' -or $service.result.serviceProcessSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'VerifiedRunningManualSecondaryLogonRequired' }
    foreach ($field in @('exactMemberDomainVerified', 'systemVerified')) { if ($service.result[$field] -isnot [bool] -or -not $service.result[$field]) { throw 'ExactSecondaryServiceMemberRequired' } }
    Assert-LeafAclHostInteger $service.result.configurationWrites 1
    if ($service.result.credentialsRead -isnot [bool] -or $service.result.credentialsRead) { throw 'CredentialFreeSecondaryServicePreparationRequired' }
}

function Read-LeafSmbSecondaryLogonRecovery {
    param($Data, $Selectors)
    $evidence = [ordered]@{}
    $servicePaths = @{}; foreach ($name in @('preview', 'start-intent', 'start-result')) { $servicePaths[$name] = Get-LeafSmbServiceEvidencePath $name ([bool]$FreshReadRetry) }
    foreach ($entry in @(
        @{ key = 'preview'; path = 'private/avd/profile-smb-acl-preview.json' },
        @{ key = 'probeIntent'; path = 'private/avd/profile-smb-acl-probe-intent.json' },
        @{ key = 'probeResult'; path = 'private/avd/profile-smb-acl-probe-result.json' },
        @{ key = 'probeRemovalIntent'; path = 'private/avd/profile-smb-acl-probe-removal-intent.json' },
        @{ key = 'probeRemoval'; path = 'private/avd/profile-smb-acl-probe-removal.json' },
        @{ key = 'servicePreview'; path = $servicePaths.preview },
        @{ key = 'service'; path = $servicePaths['start-result'] }
    )) { $evidence[$entry.key] = Read-LeafSmbDocument $Data $entry.path }
    foreach ($field in @('sources', 'inputs')) {
        if ($evidence.preview[$field] -isnot [Collections.IDictionary]) { throw 'OriginalRecoveryBindingsRequired' }
        foreach ($relative in $evidence.preview[$field].Keys) { Add-LeafSmbFrozen $Data $relative }
    }
    foreach ($relative in @('private/avd/profile-smb-acl-host-before-seclogon.ps1', 'identity/Set-ProfileSmbLogonService.ps1', $servicePaths['start-intent'])) { Add-LeafSmbFrozen $Data $relative }
    if ($FreshReadRetry) {
        $documents = @{}; $retryHashes = @{}
        $inputs = Get-LeafSmbReadRetryInputs
        foreach ($alias in $inputs.Keys) { $documents[$alias] = Read-LeafSmbDocument $Data $inputs[$alias]; $retryHashes[$alias] = $Data.files[$inputs[$alias]].sha256 }
        $archives = Get-LeafSmbReadRetryInputs -Archives
        foreach ($alias in $archives.Keys) { Add-LeafSmbFrozen $Data $archives[$alias]; $retryHashes[$alias] = $Data.files[$archives[$alias]].sha256 }
        Assert-LeafSmbReadRetryClosed $evidence.preview $documents $retryHashes
        $Data.readRetry = @{ previousPreviewSha256 = $retryHashes.RetryPreview; previousInspectionResultSha256 = $retryHashes.RetryResult; approvalSha256 = $retryHashes.RetryApproval }
        $Data.retryPreviousPreview = $documents.RetryPreview
    }
    $hashes = [ordered]@{}; foreach ($relative in $Data.files.Keys) { $hashes[$relative] = $Data.files[$relative].sha256 }
    $oldInspectExists = $false
    foreach ($name in @('intent', 'result', 'removal-intent', 'removal')) {
        $path = Assert-LeafSmbPath (Get-LeafSmbEvidencePath $name -Original)
        if ([IO.File]::Exists($path) -or [IO.Directory]::Exists($path)) { $oldInspectExists = $true }
    }
    Assert-LeafSmbSecondaryLogonRecovery $Data $Selectors $evidence $hashes $oldInspectExists
    $Data.secondaryLogonOriginal = $evidence.preview
    $Data.secondaryLogonRecovery = @{ originalPreviewSha256 = $hashes['private/avd/profile-smb-acl-preview.json']; serviceStartResultSha256 = $hashes[$servicePaths['start-result']] }
}

function Read-LeafSmbCaptureCanaryEvidence {
    param($Data, $Selectors)
    $closeout = Read-LeafSmbDocument $Data 'private/avd/profile-smb-acl-read-retry-closeout.json'
    $old = Read-LeafSmbDocument $Data 'private/avd/profile-smb-acl-read-retry-preview.json'
    $oldHash = $Data.files['private/avd/profile-smb-acl-read-retry-preview.json'].sha256
    if ($closeout.owner -cne 'identity.profile-smb-root-acl.fresh-closeout' -or $closeout.status -cne 'ApprovedFreshAttemptConsumedRootAclNotAcceptedServiceRestored' -or $closeout.previewSha256 -cne $oldHash -or $closeout.protectedAttemptConsumed -ne $true -or $closeout.rootAclAccepted -ne $false -or $closeout.ownedManagedCommandsVerifiedAbsent -ne 2 -or $closeout.serviceRestoration.state -cne 'Stopped' -or $closeout.serviceRestoration.startupMode -cne 'Manual' -or $closeout.serviceRestoration.restoreRequired -ne $false) { throw 'ClosedRestoredReadRequiredBeforeCaptureCanary' }
    if (-not (Test-LeafProfileEqual $old.vm $Data.original.vm) -or -not (Test-LeafProfileEqual $old.selectors $Selectors) -or $old.inputs['.env'] -cne $Data.files['.env'].sha256 -or $old.operatorSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'SameCaptureCanaryTargetRequired' }
    foreach ($stem in @('probe-', '')) {
        $relative = 'private/avd/profile-smb-acl-read-retry-' + $stem + 'removal.json'
        $removal = Read-LeafSmbDocument $Data $relative
        $intentPath = 'private/avd/profile-smb-acl-read-retry-' + $stem + 'intent.json'; $resultPath = 'private/avd/profile-smb-acl-read-retry-' + $stem + 'result.json'
        Add-LeafSmbFrozen $Data $intentPath; Add-LeafSmbFrozen $Data $resultPath
        if ($closeout.evidence[$relative] -cne $Data.files[$relative].sha256 -or $removal.previewSha256 -cne $oldHash -or $removal.httpStatus -ne 404 -or $removal.verifiedAbsent -ne $true -or $removal.intentSha256 -cne $Data.files[$intentPath].sha256 -or $removal.resultSha256 -cne $Data.files[$resultPath].sha256) { throw 'BothClosedCommandsRequiredBeforeCaptureCanary' }
    }
    $restorePath = 'private/avd/profile-smb-acl-read-retry-service-restore-result.json'
    $restore = Read-LeafSmbDocument $Data $restorePath
    if ($closeout.evidence[$restorePath] -cne $Data.files[$restorePath].sha256 -or $restore.result.status -cne 'Restored' -or $restore.result.serviceState -cne 'Stopped' -or $restore.result.startupMode -cne 'Manual' -or $restore.restoreRequired -ne $false) { throw 'OriginalServiceRestorationRequiredBeforeCaptureCanary' }
    $Data.captureCanaryBinding = @{ previousCloseoutSha256 = $Data.files['private/avd/profile-smb-acl-read-retry-closeout.json'].sha256; previousPreviewSha256 = $oldHash; credentialReadsAllowed = 0; rootAclRequestsAllowed = 0 }
    $Data.captureCanaryOperatorSha256 = $old.operatorSha256
}

function Read-LeafSmbCaptureRecoveryEvidence {
    param($Data, $Selectors)
    Read-LeafSmbCaptureCanaryEvidence $Data $Selectors
    $documents = @{}; $hashes = @{}; $paths = Get-LeafSmbCaptureProofPaths
    foreach ($alias in $paths.Keys) { $documents[$alias] = Read-LeafSmbDocument $Data $paths[$alias]; $hashes[$alias] = $Data.files[$paths[$alias]].sha256 }
    Assert-LeafSmbCaptureProof $Data.original.vm $documents $hashes
    if ($AccessDiagnostic) {
        $accessPaths = Get-LeafSmbAccessProofPaths
        foreach ($alias in $accessPaths.Keys) { $documents[$alias] = Read-LeafSmbDocument $Data $accessPaths[$alias]; $hashes[$alias] = $Data.files[$accessPaths[$alias]].sha256 }
        Assert-LeafSmbAccessProof $Data.original.vm $documents $hashes
    }
    if ($NativeReadControl) {
        $nativePaths = Get-LeafSmbNativeProofPaths
        foreach ($alias in $nativePaths.Keys) { $documents[$alias] = Read-LeafSmbDocument $Data $nativePaths[$alias]; $hashes[$alias] = $Data.files[$nativePaths[$alias]].sha256 }
        Assert-LeafSmbNativeProof $Data.original.vm $documents $hashes
    }
    if ($AfterMetadataRepair) {
        $repairPaths = Get-LeafSmbPostRepairProofPaths
        foreach ($alias in $repairPaths.Keys) { if ($alias -cin @('RepairReaderArchive', 'RepairServiceArchive')) { Add-LeafSmbFrozen $Data $repairPaths[$alias]; $documents[$alias] = $null } else { $documents[$alias] = Read-LeafSmbDocument $Data $repairPaths[$alias] }; $hashes[$alias] = $Data.files[$repairPaths[$alias]].sha256 }
        Assert-LeafSmbPostRepairProof $Data.original.vm $documents $hashes
        if ($documents.RepairPrepared.inputs.AccountId -ine $Data.original.plan.accountId -or $documents.RepairPrepared.inputs.ExpectedDomainSid -cne $Data.original.plan.nativeAdProperties.domainSid) { throw 'ExactOriginalProfileAccountAndDomainRequiredAfterRepair' }
    }
    if ($PreparationRecovery) {
        $preparationPaths = Get-LeafSmbPreparationProofPaths
        foreach ($alias in $preparationPaths.Keys) { if ($alias -cin @('PreparationReaderArchive', 'PreparationServiceArchive')) { Add-LeafSmbFrozen $Data $preparationPaths[$alias]; $documents[$alias] = $null } else { $documents[$alias] = Read-LeafSmbDocument $Data $preparationPaths[$alias] }; $hashes[$alias] = $Data.files[$preparationPaths[$alias]].sha256 }
        Assert-LeafSmbPreparationProof $Data.original.vm $documents $hashes
    }
    $original = Read-LeafSmbDocument $Data 'private/avd/profile-smb-acl-preview.json'
    $originalHash = $Data.files['private/avd/profile-smb-acl-preview.json'].sha256
    $servicePaths = @{}; foreach ($name in @('preview', 'start-intent', 'start-result')) { $servicePaths[$name] = Get-LeafSmbServiceEvidencePath $name $false $true ([bool]$AccessDiagnostic) ([bool]$NativeReadControl) ([bool]$AfterMetadataRepair) ([bool]$PreparationRecovery) }
    $plan = Read-LeafSmbDocument $Data $servicePaths.preview
    $intent = Read-LeafSmbDocument $Data $servicePaths['start-intent']
    $proof = Read-LeafSmbDocument $Data $servicePaths['start-result']
    $binding = $plan.binding
    Assert-LeafSmbServiceFields $binding @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.secondary-service'; originalPreviewSha256 = $originalHash; sourceSha256 = $Data.files['identity/Set-ProfileSmbLogonService.ps1'].sha256; metadataSha256 = (Get-LeafSmbTextHash $original.attempts.Probe.metadataBase64); vmInstanceId = $Data.original.vm.vmInstanceId; nonce = $original.attempts.Probe.nonce; originalServiceState = 'Stopped'; originalStartupMode = 'Manual'; startupModeChanged = $false }
    if ($binding.guestSourceSha256 -cnotmatch '^[A-F0-9]{64}$' -or $binding.targetSha256 -cne (Get-LeafProfileJsonHash ([ordered]@{ target = $original.target; vm = $original.vm }))) { throw 'ExactCaptureServiceTargetAndGuestRequired' }
    Assert-LeafSmbServiceFields $intent $binding
    Assert-LeafSmbServiceFields $intent @{ operation = 'Start'; previewSha256 = $Data.files[$servicePaths.preview].sha256; operatorApproved = $true; unknownOutcomeMustNotReplay = $true }
    Assert-LeafSmbServiceFields $proof $binding
    Assert-LeafSmbServiceFields $proof @{ operation = 'Start'; previewSha256 = $Data.files[$servicePaths.preview].sha256; intentSha256 = $Data.files[$servicePaths['start-intent']].sha256; restoreRequired = $true }
    Assert-LeafSmbServiceFields $proof.result @{ status = 'Started'; nonce = $binding.nonce; exactMemberDomainVerified = $true; systemVerified = $true; serviceState = 'Running'; startupMode = 'Manual'; configurationWrites = 1; credentialsRead = $false }
    if ($proof.result.serviceProcessSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'OwnedCaptureServiceProcessRequired' }
    foreach ($relative in @('identity/Read-ProfileRootAclSmb.ps1', 'identity/Set-ProfileSmbLogonService.ps1', 'identity/profile-root-acl-smb.bicep')) { if ($plan.sources[$relative] -cne $Data.files[$relative].sha256) { throw 'SameFrozenCaptureReaderAndServiceRequired' } }
    $Data.captureRecoveryBinding = @{ canaryPreviewSha256 = $hashes.CapturePreview; canaryResultSha256 = $hashes.CaptureResult; previousCloseoutSha256 = $hashes.CaptureClosed; serviceStartResultSha256 = $Data.files[$servicePaths['start-result']].sha256; credentialSubmissionLimit = 1; rootAclRequestLimit = 1 }
    $Data.capturePreviousAttempts = @($documents.CapturePrevious.attempts.Probe.nonce, $documents.CapturePrevious.attempts.Inspect.nonce, $documents.CapturePreview.attempts.Probe.nonce, $documents.CapturePreview.attempts.Inspect.nonce)
}

function New-LeafSmbPreview {
    param($Data, $Selectors, $Retained)
    $original = $Data.original; $plan = $original.plan
    if ($plan.target.tenantId -ine $Selectors.TARGET_TENANT_ID -or $plan.target.subscriptionId -ine $Selectors.TARGET_SUBSCRIPTION_ID -or $plan.nativeAdProperties.domainName -ine $Selectors.TARGET_AD_DOMAIN_NAME) { throw 'OriginalPrivateTargetAndDomainRequired' }
    if ($plan.nativeAdProperties.netBiosDomainName -ine $Selectors.TARGET_AD_NETBIOS_NAME) {
        $proof = Read-LeafSmbDocument $Data 'private/avd/profile-smb-acl-domain-binding-result.json'
        $intentPath = 'private/avd/profile-smb-acl-domain-binding-intent.json'
        $intent = Read-LeafSmbBoundDocument $Data $proof.intentSha256 @($intentPath)
        Assert-LeafSmbDomainSelectorProof $proof $intent $plan $Selectors $Data.files['private/avd/profile-administrator-ou-selection-plan.json'].sha256 $Data.files['.env'].sha256 $Data.files[$intentPath].sha256
    }
    $frameText = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($plan.metadataBase64))
    $frame = ConvertFrom-LeafAclHostJson $frameText -Limit 12288
    if ($frame.administratorSam -cne $Selectors.TARGET_VM_ADMIN_USERNAME -or (Get-LeafAclAdminHash $Selectors.TARGET_AD_DOMAIN_NAME) -cne $original.member.binding.domainSha256) { throw 'OriginalAdministratorSelectorRequired' }
    $inputs = [ordered]@{}; $sources = [ordered]@{}
    $ownPaths = @('preview', 'probe-intent', 'probe-result', 'probe-removal-intent', 'probe-removal', 'intent', 'result', 'removal-intent', 'removal', 'lock') | ForEach-Object { Get-LeafSmbEvidencePath $_ }
    foreach ($relative in $Data.files.Keys) {
        if ($SecondaryLogonRecovery -or $CaptureCanary -or $CaptureRecovery) { if ($relative -cin $ownPaths) { continue } }
        elseif ($relative -clike 'private/avd/profile-smb-acl-*' -and $relative -cnotin @('private/avd/profile-smb-acl-domain-binding-result.json', 'private/avd/profile-smb-acl-domain-binding-intent.json')) { continue }
        if ($relative -ceq '.env' -or $relative.StartsWith('private/', [StringComparison]::Ordinal)) { $inputs[$relative] = $Data.files[$relative].sha256 }
        else { $sources[$relative] = $Data.files[$relative].sha256 }
    }
    $attempts = [ordered]@{}
    foreach ($kind in @('Probe', 'Inspect')) {
        $nonce = if ($Retained) { [string]$Retained.attempts[$kind].nonce } else { [guid]::NewGuid().ToString('N') }
        $metadata = New-LeafSmbMetadata $original $nonce
        $tokens = $errors = $null
        $ast = [Management.Automation.Language.Parser]::ParseInput($Data.sources.Inspect, [ref]$tokens, [ref]$errors)
        $validator = @($ast.EndBlock.Statements | Where-Object { $_ -is [Management.Automation.Language.FunctionDefinitionAst] -and $_.Name -ceq 'AssertSmbRootMetadata' })
        if ($errors.Count -or $validator.Count -ne 1) { throw 'OriginalGuestMetadataGuardRequired' }
        & $validator[0].Body.GetScriptBlock() ([pscustomobject]$metadata)
        $base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $metadata -Depth 4 -Compress)))
        $attempt = [ordered]@{
            kind = $kind; nonce = $nonce; commandName = 'LeafProfileAcl' + $nonce; deploymentName = 'LeafProfileAclDeploy' + $nonce
            sourceSha256 = Get-LeafSmbTextHash $Data.sources[$kind] -Canonical; metadataBase64 = $base64; metadataSha256 = Get-LeafSmbTextHash $base64
            runAsUser = $(if ($kind -ceq 'Inspect') { $Selectors.TARGET_AD_NETBIOS_NAME + '\' + $Selectors.TARGET_VM_ADMIN_USERNAME } else { '' })
        }
        $attempts[$kind] = $attempt
    }
    $preview = [ordered]@{
        schemaVersion = 1; owner = 'identity.profile-smb-root-acl'; scope = 'OneExistingMemberOneReadOnlyShareRootAcl'
        target = @{ tenantId = $Selectors.TARGET_TENANT_ID; subscriptionId = $Selectors.TARGET_SUBSCRIPTION_ID }; vm = $original.vm
        memberBinding = @{ computerSha256 = $original.member.binding.computerSha256; domainSha256 = $original.member.binding.domainSha256 }
        selectors = $Selectors; operatorSha256 = $(if ($Retained) { $Retained.operatorSha256 } elseif ($CaptureCanary -or $CaptureRecovery) { $Data.captureCanaryOperatorSha256 } elseif ($SecondaryLogonRecovery) { $Data.secondaryLogonOriginal.operatorSha256 } else { $null })
        inputs = $inputs; sources = $sources; templateSha256 = $Data.compiled.sha256; attempts = $attempts
        credentialSelector = 'TARGET_VM_ADMIN_PASSWORD_DPAPI'; rootAclRequestLimit = 1; aclWrites = 0; configurationWrites = 0
    }
    foreach ($kind in @('Probe', 'Inspect')) { $null = Get-LeafSmbRoute $preview $attempts[$kind] Command }
    if ($attempts.Probe.nonce -ceq $attempts.Inspect.nonce) { throw 'SeparateProbeAndInspectionResourcesRequired' }
    if ($SecondaryLogonRecovery) {
        if (-not $Data.secondaryLogonRecovery -or -not $Data.secondaryLogonOriginal) { throw 'SecondaryLogonRecoveryGuardRequired' }
        foreach ($kind in @('Probe', 'Inspect')) { if ($attempts[$kind].nonce -cin @($Data.secondaryLogonOriginal.attempts.Probe.nonce, $Data.secondaryLogonOriginal.attempts.Inspect.nonce)) { throw 'FreshSecondaryLogonRecoveryAttemptsRequired' } }
        $preview.secondaryLogonRecovery = $Data.secondaryLogonRecovery
    }
    if ($FreshReadRetry) {
        if (-not $Data.readRetry -or -not $Data.retryPreviousPreview) { throw 'ClosedApprovedReadRetryRequired' }
        foreach ($kind in @('Probe', 'Inspect')) { if ($attempts[$kind].nonce -cin @($Data.retryPreviousPreview.attempts.Probe.nonce, $Data.retryPreviousPreview.attempts.Inspect.nonce)) { throw 'FreshReadRetryNoncesRequired' } }
        $preview.readRetry = $Data.readRetry
    }
    if ($CaptureCanary) {
        if (-not $Data.captureCanaryBinding) { throw 'ClosedCaptureCanaryBindingRequired' }
        $preview.captureCanary = $Data.captureCanaryBinding
        $preview.credentialSelector = 'None'; $preview.rootAclRequestLimit = 0
    }
    if ($CaptureRecovery) {
        if (-not $Data.captureRecoveryBinding) { throw 'VerifiedOutputCaptureAndOwnedServiceRequired' }
        foreach ($kind in @('Probe', 'Inspect')) { if ($attempts[$kind].nonce -cin $Data.capturePreviousAttempts) { throw 'FreshCaptureReadNoncesRequired' } }
        $preview.captureRecovery = $Data.captureRecoveryBinding
    }
    return $preview
}

function New-LeafSmbIntent {
    param($Data, $Attempt)
    return [ordered]@{
        schemaVersion = 1; owner = $Data.preview.owner; kind = $Attempt.kind; nonce = $Attempt.nonce
        previewSha256 = $Data.previewHash; vmId = $Data.preview.vm.id; vmInstanceId = $Data.preview.vm.vmInstanceId
        sourceSha256 = $Attempt.sourceSha256; metadataSha256 = $Attempt.metadataSha256; templateSha256 = $Data.preview.templateSha256
        commandName = $Attempt.commandName; deploymentName = $Attempt.deploymentName; operatorApproved = $true; unknownOutcomeMustNotReplay = $true
    }
}

function Get-LeafSmbStageNames {
    param([string]$Kind)
    if ($Kind -cnotin @('Probe', 'Inspect')) { throw 'ExactLifecycleStageRequired' }
    $prefix = if ($Kind -ceq 'Probe') { 'probe-' } else { '' }
    return @{ intent = $prefix + 'intent'; result = $prefix + 'result'; removalIntent = $prefix + 'removal-intent'; removal = $prefix + 'removal' }
}

function Assert-LeafSmbRetained {
    param($Data, $Attempt, $Intent, $Result, $Removal)
    $names = Get-LeafSmbStageNames $Attempt.kind
    if (-not (Test-LeafProfileEqual $Intent (New-LeafSmbIntent $Data $Attempt))) { throw 'ImmutableOriginalIntentRequired' }
    if ($Result) {
        Assert-LeafAclHostKeys $Result @('schemaVersion', 'owner', 'previewSha256', 'intentSha256', 'nonce', 'terminal')
        Assert-LeafAclHostInteger $Result.schemaVersion 1
        if ($Result.owner -cne $Data.preview.owner -or $Result.previewSha256 -cne $Data.previewHash -or $Result.intentSha256 -cne (& $Data.io.Hash $Data $names.intent) -or $Result.nonce -cne $Attempt.nonce) { throw 'RetainedResultBindingRejected' }
        $terminalKeys = @('HttpStatus', 'Found', 'Owned', 'Terminal', 'ExecutionState', 'ExitCode', 'Accepted', 'Outcome', 'Guest')
        if ($Result.terminal.Contains('Diagnostic')) {
            $terminalKeys += 'Diagnostic'; Assert-LeafSmbCaptureDiagnostic $Result.terminal.Diagnostic
            if ($Result.terminal.Accepted -ne ($Result.terminal.Diagnostic.Stage -ceq 'GuestAccepted')) { throw 'CaptureDiagnosticCannotChangeAcceptance' }
        }
        Assert-LeafAclHostKeys $Result.terminal $terminalKeys
        foreach ($field in @('Found', 'Owned', 'Terminal')) { if ($Result.terminal[$field] -isnot [bool] -or -not $Result.terminal[$field]) { throw 'OwnedTerminalResultRequired' } }
        if ($Result.terminal.ExecutionState -cnotin @('Succeeded', 'Failed', 'TimedOut', 'Canceled') -or $Result.terminal.Accepted -isnot [bool] -or $Result.terminal.Outcome -cne $(if ($Result.terminal.Accepted) { 'GuestAccepted' } else { 'GuestNotAccepted' })) { throw 'FixedTerminalResultRequired' }
        if ($Result.terminal.Accepted) {
            if ($Result.terminal.ExecutionState -cne 'Succeeded' -or $Result.terminal.ExitCode -ne 0) { throw 'SuccessfulGuestExecutionRequired' }
            $marker = if ($Attempt.kind -ceq 'Probe') { 'LEAFIT_PROFILE_SMB_LOGON_PROBE=' } else { 'LEAFIT_PROFILE_SMB_ROOT_ACL=' }
            $null = Read-LeafSmbGuestMarker ($marker + (ConvertTo-Json -InputObject $Result.terminal.Guest -Depth 12 -Compress)) $Attempt
        } elseif ($null -ne $Result.terminal.Guest) {
            $marker = if ($Attempt.kind -ceq 'Probe') { 'LEAFIT_PROFILE_SMB_LOGON_PROBE=' } else { 'LEAFIT_PROFILE_SMB_ROOT_ACL=' }
            $null = Read-LeafSmbGuestMarker ($marker + (ConvertTo-Json -InputObject $Result.terminal.Guest -Depth 4 -Compress)) $Attempt
            if ($Result.terminal.Guest.Status -cne 'Stopped') { throw 'FixedRejectedGuestRequired' }
        }
    }
    if ($Removal) {
        Assert-LeafAclHostKeys $Removal @('schemaVersion', 'owner', 'previewSha256', 'intentSha256', 'resultSha256', 'nonce', 'resourceId', 'httpStatus', 'verifiedAbsent')
        if (-not $Result -or $Removal.schemaVersion -ne 1 -or $Removal.owner -cne $Data.preview.owner -or $Removal.previewSha256 -cne $Data.previewHash -or $Removal.intentSha256 -cne (& $Data.io.Hash $Data $names.intent) -or $Removal.resultSha256 -cne (& $Data.io.Hash $Data $names.result) -or $Removal.nonce -cne $Attempt.nonce -or $Removal.resourceId -ine (Get-LeafSmbRoute $Data.preview $Attempt Command) -or $Removal.httpStatus -ne 404 -or $Removal.verifiedAbsent -isnot [bool] -or -not $Removal.verifiedAbsent) { throw 'ExactOwnedRemovalProofRequired' }
    }
}

function Complete-LeafSmbAttempt {
    param($Data, $Attempt, $Intent, $Result, [bool]$ReadOnly, $Observed)
    $names = Get-LeafSmbStageNames $Attempt.kind
    $removalIntent = & $Data.io.Read $Data $names.removalIntent
    $expectedRemoval = [ordered]@{ schemaVersion = 1; owner = $Data.preview.owner; previewSha256 = $Data.previewHash; intentSha256 = & $Data.io.Hash $Data $names.intent; resultSha256 = & $Data.io.Hash $Data $names.result; nonce = $Attempt.nonce; resourceId = Get-LeafSmbRoute $Data.preview $Attempt Command; unknownOutcomeMustNotReplay = $true }
    if ($removalIntent -and -not (Test-LeafProfileEqual $removalIntent $expectedRemoval)) { throw 'ExactOwnedRemovalIntentRequired' }
    $null = & $Data.io.Open $Data
    $current = if ($Observed) { $Observed } else { & $Data.io.Get $Data $Attempt }
    if ($current.Found) {
        if (-not $current.Owned -or -not $current.Terminal) { throw 'PendingOrUnownedCommandCannotBeRemoved' }
        if ($ReadOnly) { return @{ Status = 'TerminalReadbackCleanupRequired'; Kind = $Attempt.kind; Accepted = $Result.terminal.Accepted } }
        if ($removalIntent) { return @{ Status = 'PendingRemovalReadback'; Kind = $Attempt.kind; Accepted = $false } }
        $null = & $Data.io.Save $Data $names.removalIntent $expectedRemoval
        $null = & $Data.io.Check $Data
        $null = & $Data.io.Remove $Data $Attempt
        $current = & $Data.io.Get $Data $Attempt
    }
    if ($current.Found -or $current.HttpStatus -ne 404) { return @{ Status = 'PendingRemovalReadback'; Kind = $Attempt.kind; Accepted = $false } }
    $removal = [ordered]@{ schemaVersion = 1; owner = $Data.preview.owner; previewSha256 = $Data.previewHash; intentSha256 = & $Data.io.Hash $Data $names.intent; resultSha256 = & $Data.io.Hash $Data $names.result; nonce = $Attempt.nonce; resourceId = Get-LeafSmbRoute $Data.preview $Attempt Command; httpStatus = 404; verifiedAbsent = $true }
    $null = & $Data.io.Save $Data $names.removal $removal
    Assert-LeafSmbRetained $Data $Attempt $Intent $Result $removal
    return @{ Status = $(if ($Result.terminal.Accepted) { 'VerifiedAndRemoved' } else { 'RejectedAndRemoved' }); Kind = $Attempt.kind; Accepted = $Result.terminal.Accepted }
}

function Invoke-LeafSmbLifecycle {
    param($Data, [string]$Operation, [bool]$Approved, [string]$Hash)
    if ($Operation -cin @('Probe', 'Inspect')) {
        if (-not $Approved -or $Hash -cnotmatch '^[A-F0-9]{64}$' -or $Hash -cne $Data.previewHash) { throw 'OperatorApprovalAndExactPreviewHashRequired' }
    } elseif ($Approved -or $Hash) { throw 'ApprovalIsProbeOrInspectOnly' }
    $null = & $Data.io.Check $Data
    if ($Operation -ceq 'Preview') { return @{ Status = 'PreviewReady'; Kind = 'Preview'; Accepted = $false } }
    if ($Operation -ceq 'Readback') {
        $open = @(); $closed = @()
        foreach ($kind in @('Probe', 'Inspect')) {
            $names = Get-LeafSmbStageNames $kind
            $intent = & $Data.io.Read $Data $names.intent
            $result = & $Data.io.Read $Data $names.result
            $removal = & $Data.io.Read $Data $names.removal
            if (($result -or $removal) -and -not $intent) { throw 'EvidenceWithoutOriginalIntentRejected' }
            if ($intent) {
                Assert-LeafSmbRetained $Data $Data.preview.attempts[$kind] $intent $result $removal
                if ($removal) { $closed += $kind } else { $open += $kind }
            }
        }
        if ($open.Count -gt 1) { throw 'AmbiguousPendingStageRejected' }
        if (-not $open.Count) {
            if (-not $closed.Count) { throw 'NoReadbackIntentExists' }
            $closedResult = & $Data.io.Read $Data (Get-LeafSmbStageNames $closed[-1]).result
            return @{ Status = 'Retained'; Kind = $closed[-1]; Accepted = $closedResult.terminal.Accepted }
        }
        $Operation = $open[0]; $readOnly = $true
    } else { $readOnly = $false }
    if ($Operation -cnotin @('Probe', 'Inspect')) { throw 'ExactLifecycleOperationRequired' }
    $attempt = $Data.preview.attempts[$Operation]; $names = Get-LeafSmbStageNames $Operation
    $intent = & $Data.io.Read $Data $names.intent
    $result = & $Data.io.Read $Data $names.result
    $removal = & $Data.io.Read $Data $names.removal
    if (($result -or $removal) -and -not $intent) { throw 'EvidenceWithoutOriginalIntentRejected' }
    if ($intent) {
        Assert-LeafSmbRetained $Data $attempt $intent $result $removal
        if ($removal) { return @{ Status = 'Retained'; Kind = $Operation; Accepted = $result.terminal.Accepted } }
        if ($result) { return (Complete-LeafSmbAttempt $Data $attempt $intent $result $readOnly) }
        if (-not $readOnly) { return @{ Status = 'PendingReadback'; Kind = $Operation; Accepted = $false } }
    } else {
        if ($readOnly) { throw 'ReadbackCannotCreateIntent' }
        if ($Operation -ceq 'Inspect') {
            $probeIntent = & $Data.io.Read $Data 'probe-intent'; $probeResult = & $Data.io.Read $Data 'probe-result'; $probeRemoval = & $Data.io.Read $Data 'probe-removal'
            Assert-LeafSmbRetained $Data $Data.preview.attempts.Probe $probeIntent $probeResult $probeRemoval
            if (-not $probeResult -or -not $probeResult.terminal.Accepted -or -not $probeRemoval -or -not $probeResult.terminal.Guest.SecondaryLogonRunning) { throw 'SuccessfulCleanedSecondaryLogonProbeRequired' }
        }
        $null = & $Data.io.Open $Data
        $absent = & $Data.io.Get $Data $attempt
        if ($absent.Found -or $absent.HttpStatus -ne 404) { throw 'FreshOwnedCommandMustBeAbsent' }
        $intent = New-LeafSmbIntent $Data $attempt
        $null = & $Data.io.Save $Data $names.intent $intent
        $null = & $Data.io.Check $Data
        $password = $null
        try {
            if ($Operation -ceq 'Inspect') { $password = & $Data.io.Credential $Data }
            $null = & $Data.io.Check $Data
            $null = & $Data.io.Submit $Data $attempt $password
        } finally { if ($password) { $password.Dispose() }; $password = $null }
    }
    $null = & $Data.io.Open $Data
    $current = & $Data.io.Get $Data $attempt
    if (-not $current.Found -or -not $current.Terminal) { return @{ Status = 'PendingReadback'; Kind = $Operation; Accepted = $false } }
    if (-not $current.Owned) { throw 'ForeignCommandCannotBeAccepted' }
    $result = [ordered]@{ schemaVersion = 1; owner = $Data.preview.owner; previewSha256 = $Data.previewHash; intentSha256 = & $Data.io.Hash $Data $names.intent; nonce = $attempt.nonce; terminal = $current }
    $null = & $Data.io.Save $Data $names.result $result
    Assert-LeafSmbRetained $Data $attempt $intent $result $null
    if ($readOnly) { return @{ Status = 'TerminalReadbackCleanupRequired'; Kind = $Operation; Accepted = $current.Accepted } }
    return (Complete-LeafSmbAttempt $Data $attempt $intent $result $false $current)
}

function New-LeafSmbIo {
    return @{
        Check = { param($State); Assert-LeafSmbCurrent $State }
        Open = { param($State); Open-LeafSmbArmSession $State }
        Read = { param($State, $Name); Read-LeafSmbDocument $State (Get-LeafSmbEvidencePath $Name) -Optional }
        Hash = { param($State, $Name); $relative = Get-LeafSmbEvidencePath $Name; Add-LeafSmbFrozen $State $relative; $State.files[$relative].sha256 }
        Save = { param($State, $Name, $Value); Save-LeafSmbDocument $State $Name $Value }
        Credential = { param($State); Read-LeafSmbCredential $State }
        Get = { param($State, $Attempt); Invoke-LeafSmbHttp $State $Attempt GET $null }
        Submit = { param($State, $Attempt, [Security.SecureString]$Protected); $runtime.Submissions++; Invoke-LeafSmbHttp $State $Attempt PUT $Protected }
        Remove = { param($State, $Attempt); $runtime.Removals++; Invoke-LeafSmbHttp $State $Attempt DELETE $null }
    }
}

function Get-LeafSmbSyntheticGuest {
    param([string]$Kind, [string]$Nonce, [string]$ProjectionSource)
    $result = [ordered]@{ schemaVersion = 1; Status = $(if ($Kind -ceq 'Probe') { 'ProbeVerified' } else { 'Inspected' }); Nonce = $Nonce; Reason = $null; ExactMemberDomainVerified = $true; RootAclRequests = $(if ($Kind -ceq 'Probe') { 0 } else { 1 }); PasswordReceivedByScript = $false; FileContentsRead = $false; ProfileEnumeration = $false; AclWrites = 0; ConfigurationWrites = 0 }
    if ($Kind -ceq 'Probe') { $result.SystemVerified = $true; $result.SecondaryLogonRunning = $true }
    else {
        foreach ($name in @('ExactAdministratorVerified', 'AdminGroupInTokenVerified', 'PrivateDnsVerified', 'PrivateSmbVerified')) { $result[$name] = $true }
        . ([scriptblock]::Create($ProjectionSource))
        $result.RootAcl = ConvertTo-LeafProfileRootAclProjection 'O:BAG:BAD:P(A;;FA;;;BA)(A;OICIIO;FA;;;CO)(A;;0x1301bf;;;S-1-5-21-1-2-3-1000)' 'S-1-5-21-1-2-3' (Get-LeafAclAdminHash 'S-1-5-21-1-2-3-1000')
    }
    return (Copy-LeafProfileValue $result)
}

function New-LeafSmbSyntheticState {
    param($Compiled, $Sources)
    $preview = [ordered]@{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl'; target = @{ tenantId = '00000000-0000-0000-0000-000000000002'; subscriptionId = '00000000-0000-0000-0000-000000000001' }; vm = @{ name = 'vm-synthetic-sync'; resourceGroupName = 'rg-synthetic'; id = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-synthetic/providers/Microsoft.Compute/virtualMachines/vm-synthetic-sync'; vmInstanceId = '00000000-0000-0000-0000-000000000003' }; templateSha256 = $Compiled.sha256; attempts = [ordered]@{} }
    foreach ($kind in @('Probe', 'Inspect')) {
        $nonce = if ($kind -ceq 'Probe') { 'a' * 32 } else { 'b' * 32 }
        $metadata = [ordered]@{ Nonce = $nonce; ComputerSha256 = 'A' * 64; DomainSha256 = 'B' * 64; AdministratorSidSha256 = 'C' * 64; AdminGroupSidSha256 = 'D' * 64; PilotSidSha256 = 'E' * 64; DomainSid = 'S-1-5-21-1-2-3'; AccountName = 'stsynthetic'; ShareName = 'profiles'; PrivateIp = '10.0.0.4' }
        $base64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $metadata -Compress)))
        $preview.attempts[$kind] = [ordered]@{ kind = $kind; nonce = $nonce; commandName = 'LeafProfileAcl' + $nonce; deploymentName = 'LeafProfileAclDeploy' + $nonce; metadataBase64 = $base64; metadataSha256 = Get-LeafSmbTextHash $base64; sourceSha256 = Get-LeafSmbTextHash $Sources[$kind] -Canonical; runAsUser = $(if ($kind -ceq 'Probe') { '' } else { 'FIXTURE\synthetic' }) }
    }
    $fixture = @{ records = [ordered]@{}; resources = @{}; submits = 0; credentials = 0; removes = 0; gets = 0; opens = 0; ready = $true; pending = $false; failedProbe = $false; credentialFailure = $false; unknownSubmit = $false; removalPending = $false; previewHash = Get-LeafProfileJsonHash $preview }
    $state = @{ preview = $preview; previewHash = $fixture.previewHash; compiled = $Compiled; sources = $Sources; fixture = $fixture }
    $state.io = @{
        Check = { param($State); if (-not $State.fixture.ready -or (Get-LeafProfileJsonHash $State.preview) -cne $State.fixture.previewHash) { throw 'SyntheticReadinessDrift' } }
        Open = { param($State); $State.fixture.opens++ }
        Read = { param($State, $Name); if ($State.fixture.records.Contains($Name)) { return (Copy-LeafProfileValue $State.fixture.records[$Name]) }; return $null }
        Hash = { param($State, $Name); Get-LeafProfileJsonHash $State.fixture.records[$Name] }
        Save = {
            param($State, $Name, $Value)
            if ($State.fixture.records.Contains($Name)) { throw 'SyntheticOverwriteRejected' }
            if ((ConvertTo-Json -InputObject $Value -Depth 24 -Compress).Contains('NON_CREDENTIAL_PLACEHOLDER')) { throw 'SyntheticCredentialInJournal' }
            $State.fixture.records[$Name] = Copy-LeafProfileValue $Value
        }
        Credential = {
            param($State)
            $State.fixture.credentials++
            if ($State.fixture.credentialFailure) { throw 'SyntheticCredentialFailure' }
            $protected = [Security.SecureString]::new()
            foreach ($character in 'NON_CREDENTIAL_PLACEHOLDER'.ToCharArray()) { $protected.AppendChar($character) }; $protected.MakeReadOnly()
            return $protected
        }
        Get = {
            param($State, $Attempt)
            $State.fixture.gets++
            if (-not $State.fixture.resources.ContainsKey($Attempt.kind)) { return @{ HttpStatus = 404; Found = $false } }
            return (Copy-LeafProfileValue $State.fixture.resources[$Attempt.kind])
        }
        Submit = {
            param($State, $Attempt, [Security.SecureString]$Protected)
            $names = Get-LeafSmbStageNames $Attempt.kind
            if (-not $State.fixture.records.Contains($names.intent) -or ($Attempt.kind -ceq 'Inspect' -and (-not $Protected -or $State.fixture.credentials -ne 1)) -or ($Attempt.kind -ceq 'Probe' -and $Protected)) { throw 'SyntheticIntentOrCredentialBoundaryFailed' }
            $State.fixture.submits++
            if ($State.fixture.unknownSubmit) { throw 'SyntheticUnknownSubmit' }
            $guest = Get-LeafSmbSyntheticGuest $Attempt.kind $Attempt.nonce $State.sources.Projection
            $accepted = -not ($Attempt.kind -ceq 'Probe' -and $State.fixture.failedProbe)
            if (-not $accepted) { $guest.Status = 'Stopped'; $guest.Reason = 'ProbeFailed'; $guest.SecondaryLogonRunning = $false }
            $State.fixture.resources[$Attempt.kind] = @{ HttpStatus = 200; Found = $true; Owned = $true; Terminal = (-not $State.fixture.pending); ExecutionState = 'Succeeded'; ExitCode = 0; Accepted = $accepted; Outcome = $(if ($accepted) { 'GuestAccepted' } else { 'GuestNotAccepted' }); Guest = $guest }
        }
        Remove = {
            param($State, $Attempt)
            $names = Get-LeafSmbStageNames $Attempt.kind; $current = $State.fixture.resources[$Attempt.kind]
            if (-not $State.fixture.records.Contains($names.result) -or -not $State.fixture.records.Contains($names.removalIntent) -or -not $current.Owned -or -not $current.Terminal) { throw 'SyntheticUnsafeDelete' }
            $State.fixture.removes++
            if (-not $State.fixture.removalPending) { $State.fixture.resources.Remove($Attempt.kind) }
        }
    }
    return $state
}

function Test-LeafSmbLifecycle {
    param($Compiled, $Sources)
    $checks = 0
    $state = New-LeafSmbSyntheticState $Compiled $Sources
    $reply = Invoke-LeafSmbLifecycle $state Preview $false ''
    if ($reply.Status -cne 'PreviewReady' -or $state.fixture.credentials -or $state.fixture.submits -or $state.fixture.records.Count) { throw 'FixturePreviewAccessedCredentialOrWroteIntent' }; $checks++
    foreach ($kind in @('Probe', 'Inspect')) {
        $reply = Invoke-LeafSmbLifecycle $state $kind $true $state.previewHash
        if ($reply.Status -cne 'VerifiedAndRemoved' -or -not $reply.Accepted -or $state.fixture.submits -ne $(if ($kind -ceq 'Probe') { 1 } else { 2 }) -or $state.fixture.credentials -ne $(if ($kind -ceq 'Probe') { 0 } else { 1 })) { throw 'FixtureOneShotLifecycleFailed' }; $checks++
    }
    $before = @($state.fixture.credentials, $state.fixture.submits, $state.fixture.removes, $state.fixture.gets)
    $reply = Invoke-LeafSmbLifecycle $state Inspect $true $state.previewHash
    if ($reply.Status -cne 'Retained' -or -not $reply.Accepted -or ($before -join '|') -cne (@($state.fixture.credentials, $state.fixture.submits, $state.fixture.removes, $state.fixture.gets) -join '|')) { throw 'FixtureCompletedInspectionReplayed' }; $checks++
    $reply = Invoke-LeafSmbLifecycle $state Readback $false ''
    if ($reply.Status -cne 'Retained' -or -not $reply.Accepted -or $state.fixture.credentials -ne 1) { throw 'FixtureClosedReadbackFailed' }; $checks++
    foreach ($case in @('Approval', 'Hash', 'Precheck', 'Target', 'Source', 'RoleSid')) {
        $state = New-LeafSmbSyntheticState $Compiled $Sources
        $approved = $true; $digest = $state.previewHash
        switch ($case) {
            Approval { $approved = $false }
            Hash { $digest = 'F' * 64 }
            Precheck { $state.fixture.ready = $false }
            Target { $state.preview.target.subscriptionId = '00000000-0000-0000-0000-000000000009' }
            Source { $state.preview.attempts.Inspect.sourceSha256 = 'F' * 64 }
            RoleSid { $state.preview.attempts.Inspect.metadataBase64 = 'NON_CREDENTIAL_PLACEHOLDER' }
        }
        $rejected = $false; try { $null = Invoke-LeafSmbLifecycle $state Probe $approved $digest } catch { $rejected = $true }
        if (-not $rejected -or $state.fixture.credentials -or $state.fixture.submits -or $state.fixture.records.Count) { throw 'FixturePrecheckDidNotFailClosed' }; $checks++
    }
    $state = New-LeafSmbSyntheticState $Compiled $Sources; $state.fixture.failedProbe = $true
    $reply = Invoke-LeafSmbLifecycle $state Probe $true $state.previewHash
    if ($reply.Status -cne 'RejectedAndRemoved' -or $state.fixture.credentials -or $state.fixture.records['probe-result'].terminal.Guest.SecondaryLogonRunning -isnot [bool] -or $state.fixture.records['probe-result'].terminal.Guest.SecondaryLogonRunning) { throw 'FixtureFailedProbeReadCredentialOrLostFlag' }; $checks++
    $rejected = $false; try { $null = Invoke-LeafSmbLifecycle $state Inspect $true $state.previewHash } catch { $rejected = $true }
    if (-not $rejected -or $state.fixture.credentials -or $state.fixture.records.Contains('intent')) { throw 'FixtureFailedProbeAdmittedInspection' }; $checks++
    foreach ($case in @('CredentialFailure', 'UnknownSubmit', 'Pending')) {
        $state = New-LeafSmbSyntheticState $Compiled $Sources
        $null = Invoke-LeafSmbLifecycle $state Probe $true $state.previewHash
        switch ($case) { CredentialFailure { $state.fixture.credentialFailure = $true }; UnknownSubmit { $state.fixture.unknownSubmit = $true }; Pending { $state.fixture.pending = $true } }
        try { $null = Invoke-LeafSmbLifecycle $state Inspect $true $state.previewHash } catch { if ($case -ceq 'Pending') { throw 'FixturePendingSubmissionUnexpectedlyBlocked' } }
        $submits = $state.fixture.submits
        $reply = Invoke-LeafSmbLifecycle $state Inspect $true $state.previewHash
        if ($reply.Status -cne 'PendingReadback' -or $state.fixture.credentials -ne 1 -or $state.fixture.submits -ne $submits -or -not $state.fixture.records.Contains('intent')) { throw 'FixtureUnknownOrPendingInspectionReplayed' }; $checks++
        $before = $state.fixture.removes
        $reply = Invoke-LeafSmbLifecycle $state Readback $false ''
        if ($reply.Status -cne 'PendingReadback' -or $state.fixture.credentials -ne 1 -or $state.fixture.submits -ne $submits -or $state.fixture.removes -ne $before) { throw 'FixtureReadbackResubmittedOrReadCredential' }; $checks++
        if ($case -ceq 'Pending') {
            $state.fixture.resources.Inspect.Terminal = $true
            $reply = Invoke-LeafSmbLifecycle $state Readback $false ''
            if ($reply.Status -cne 'TerminalReadbackCleanupRequired' -or $state.fixture.removes -ne $before) { throw 'FixtureReadOnlyReadbackDeletedCommand' }; $checks++
            $state.fixture.resources.Inspect.Owned = $false
            $rejected = $false; try { $null = Invoke-LeafSmbLifecycle $state Inspect $true $state.previewHash } catch { $rejected = $true }
            if (-not $rejected -or $state.fixture.removes -ne $before) { throw 'FixtureForeignResourceDeleted' }; $checks++
            $state.fixture.resources.Inspect.Owned = $true
            $reply = Invoke-LeafSmbLifecycle $state Inspect $true $state.previewHash
            if ($reply.Status -cne 'VerifiedAndRemoved' -or $state.fixture.credentials -ne 1 -or $state.fixture.submits -ne $submits) { throw 'FixtureApprovedCleanupReplayedCredentialOrSubmission' }; $checks++
        }
    }
    $state = New-LeafSmbSyntheticState $Compiled $Sources
    $state.fixture.resources.Probe = @{ HttpStatus = 200; Found = $true; Owned = $false; Terminal = $true }
    $rejected = $false; try { $null = Invoke-LeafSmbLifecycle $state Probe $true $state.previewHash } catch { $rejected = $true }
    if (-not $rejected -or $state.fixture.submits -or $state.fixture.credentials -or $state.fixture.removes -or $state.fixture.records.Count) { throw 'FixtureExistingResourceOverwritten' }; $checks++
    $state = New-LeafSmbSyntheticState $Compiled $Sources; $state.fixture.removalPending = $true
    $reply = Invoke-LeafSmbLifecycle $state Probe $true $state.previewHash
    if ($reply.Status -cne 'PendingRemovalReadback' -or $state.fixture.removes -ne 1) { throw 'FixtureUncertainRemovalNotRetained' }; $checks++
    $null = Invoke-LeafSmbLifecycle $state Probe $true $state.previewHash
    $null = Invoke-LeafSmbLifecycle $state Readback $false ''
    if ($state.fixture.removes -ne 1 -or $state.fixture.submits -ne 1 -or $state.fixture.credentials) { throw 'FixtureUncertainRemovalReplayed' }; $checks++
    return $checks
}

function Test-LeafSmbHttp {
    param($Compiled, $Sources)
    $checks = 0
    $state = New-LeafSmbSyntheticState $Compiled $Sources
    $send = {
        param($Request)
        if ($Request.Method.Method -cne 'GET' -or $Request.RequestUri.Host -cne 'management.azure.com' -or $Request.RequestUri.Query -cne '?$expand=instanceView&api-version=2024-07-01') { throw 'FixtureReadbackRouteFailed' }
        $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::OK)
        $response.Content = [Net.Http.StringContent]::new((ConvertTo-Json -InputObject $state.fixture.arm -Depth 24 -Compress), [Text.Encoding]::UTF8, 'application/json')
        return $response
    }
    foreach ($kind in @('Probe', 'Inspect')) {
        $attempt = $state.preview.attempts[$kind]
        $guest = Get-LeafSmbSyntheticGuest $kind $attempt.nonce $Sources.Projection
        $marker = if ($kind -ceq 'Probe') { 'LEAFIT_PROFILE_SMB_LOGON_PROBE=' } else { 'LEAFIT_PROFILE_SMB_ROOT_ACL=' }
        $baseline = @{ id = Get-LeafSmbRoute $state.preview $attempt Command; name = $attempt.commandName; type = 'Microsoft.Compute/virtualMachines/runCommands'; location = 'swedencentral'; properties = @{ source = @{ script = $Sources[$kind] }; parameters = @(@{ name = 'MetadataBase64'; value = $attempt.metadataBase64 }); runAsUser = $attempt.runAsUser; runAsPassword = 'NON_CREDENTIAL_PLACEHOLDER'; asyncExecution = $false; timeoutInSeconds = 180; treatFailureAsDeploymentFailure = $true; provisioningState = 'Succeeded'; instanceView = @{ executionState = 'Succeeded'; exitCode = 0; startTime = '2000-01-01T00:00:00Z'; endTime = '2000-01-01T00:00:01Z'; output = $marker + (ConvertTo-Json -InputObject $guest -Depth 12 -Compress); error = '' } } }
        $state.fixture.arm = Copy-LeafProfileValue $baseline
        $reply = Invoke-LeafSmbHttp $state $attempt GET $null $send
        if (-not $reply.Accepted -or -not $reply.Owned -or -not $reply.Terminal -or (ConvertTo-Json -InputObject $reply -Depth 12 -Compress).Contains('NON_CREDENTIAL_PLACEHOLDER')) { throw 'FixtureNativeResponseProjectionFailed' }; $checks++
        $plainOutput = $baseline.properties.instanceView.output; $wrapped = @()
        for ($offset = 0; $offset -lt $plainOutput.Length; $offset += 256) { $wrapped += $plainOutput.Substring($offset, [Math]::Min(256, $plainOutput.Length - $offset)) }
        $state.fixture.arm.properties.instanceView.output = $wrapped -join "`r`n"
        $reply = Invoke-LeafSmbHttp $state $attempt GET $null $send
        if (-not $reply.Accepted -or $reply.Guest.Nonce -cne $attempt.nonce) { throw 'FixtureExactConsoleWrapRejected' }; $checks++
        $state.fixture.arm.properties.instanceView.output = $plainOutput.Substring(0, 255) + "`n" + $plainOutput.Substring(255)
        $reply = Invoke-LeafSmbHttp $state $attempt GET $null $send
        if ($reply.Accepted -or $null -ne $reply.Guest) { throw 'FixtureArbitraryLineJoiningAccepted' }; $checks++
        $state.fixture.arm = Copy-LeafProfileValue $baseline
        if ($kind -ceq 'Probe') {
            $state.fixture.arm.properties.Remove('runAsUser')
            $reply = Invoke-LeafSmbHttp $state $attempt GET $null $send
            if (-not $reply.Accepted) { throw 'FixtureNativeSystemDefaultRejected' }; $checks++
            $stopped = Copy-LeafProfileValue $guest; $stopped.Status = 'Stopped'; $stopped.Reason = 'ProbeFailed'; $stopped.SecondaryLogonRunning = $false
            $state.fixture.arm.properties.instanceView.output = $marker + (ConvertTo-Json -InputObject $stopped -Compress)
            $reply = Invoke-LeafSmbHttp $state $attempt GET $null $send
            if ($reply.Accepted -or $reply.Guest.SecondaryLogonRunning -isnot [bool] -or $reply.Guest.SecondaryLogonRunning) { throw 'FixtureNativeSecondaryLogonFailureLost' }; $checks++
        } else {
            $flags = @('ExactMemberDomainVerified', 'ExactAdministratorVerified', 'AdminGroupInTokenVerified', 'PrivateDnsVerified', 'PrivateSmbVerified')
            $reasons = @('ExactMemberDomainMismatch', 'ExactAdministratorMismatch', 'AdministratorGroupMissingFromLogonToken', 'PrivateDnsMismatch', 'PrivateSmbUnavailable', 'RootAclReadFailed', 'RootAclProjectionFailed')
            for ($stage = 0; $stage -lt $reasons.Count; $stage++) {
                $stopped = Copy-LeafProfileValue $guest; $stopped.Status = 'Stopped'; $stopped.Reason = $reasons[$stage]; $stopped.RootAcl = $null; $stopped.RootAclRequests = $(if ($stage -ge $flags.Count) { 1 } else { 0 })
                for ($index = 0; $index -lt $flags.Count; $index++) { $stopped[$flags[$index]] = $index -lt [Math]::Min($stage, $flags.Count) }
                $state.fixture.arm = Copy-LeafProfileValue $baseline
                $state.fixture.arm.properties.instanceView.output = $marker + (ConvertTo-Json -InputObject $stopped -Depth 4 -Compress)
                $reply = Invoke-LeafSmbHttp $state $attempt GET $null $send
                if ($reply.Accepted -or $reply.Outcome -cne 'GuestNotAccepted' -or $reply.Guest.Status -cne 'Stopped' -or $reply.Guest.Reason -cne $reasons[$stage] -or $null -ne $reply.Guest.RootAcl) { throw 'FixtureStoppedInspectionAcceptedOrDiagnosticLost' }; $checks++
            }
            $intent = New-LeafSmbIntent $state $attempt; $state.fixture.records.intent = $intent
            $retained = @{ schemaVersion = 1; owner = $state.preview.owner; previewSha256 = $state.previewHash; intentSha256 = & $state.io.Hash $state 'intent'; nonce = $attempt.nonce; terminal = $reply }
            Assert-LeafSmbRetained $state $attempt $intent $retained $null; $checks++
            foreach ($case in @('Reason', 'StageFlag', 'Acl')) {
                $modified = Copy-LeafProfileValue $stopped
                switch ($case) { Reason { $modified.Reason = 'NON_CREDENTIAL_PLACEHOLDER' }; StageFlag { $modified.ExactAdministratorVerified = $false }; Acl { $modified.RootAcl = $guest.RootAcl } }
                $state.fixture.arm.properties.instanceView.output = $marker + (ConvertTo-Json -InputObject $modified -Depth 12 -Compress)
                $reply = Invoke-LeafSmbHttp $state $attempt GET $null $send
                if ($reply.Accepted -or $null -ne $reply.Guest) { throw 'FixtureUntrustedStoppedDiagnosticRetained' }; $checks++
            }
        }
        foreach ($case in @('Vm', 'Source', 'Nonce', 'User', 'Parameters', 'ScriptUri', 'BlobUri', 'ProtectedParameters')) {
            $state.fixture.arm = Copy-LeafProfileValue $baseline
            switch ($case) {
                Vm { $state.fixture.arm.id += '-foreign' }
                Source { $state.fixture.arm.properties.source.script += "`n'FOREIGN_SOURCE'" }
                Nonce { $state.fixture.arm.properties.parameters[0].value += 'AA==' }
                User { $state.fixture.arm.properties.runAsUser += '-foreign' }
                Parameters { $state.fixture.arm.properties.parameters += @{ name = 'Other'; value = 'NON_CREDENTIAL_PLACEHOLDER' } }
                ScriptUri { $state.fixture.arm.properties.source.scriptUri = 'https://example.invalid/' }
                BlobUri { $state.fixture.arm.properties.outputBlobUri = 'https://example.invalid/' }
                ProtectedParameters { $state.fixture.arm.properties.protectedParameters = @(@{ name = 'Password'; value = 'NON_CREDENTIAL_PLACEHOLDER' }) }
            }
            $rejected = $false; try { $null = Invoke-LeafSmbHttp $state $attempt GET $null $send } catch { $rejected = $true }
            if (-not $rejected) { throw 'FixtureForeignNativeCommandAccepted' }; $checks++
        }
        foreach ($case in @('Pending', 'Failed', 'Truncated', 'DuplicateMarker', 'RawField', 'RawSid', 'FalseFlag', 'Stderr', 'MissingOutput', 'EmptyOutput', 'TooLargeOutput', 'InvalidTiming')) {
            $state.fixture.arm = Copy-LeafProfileValue $baseline
            switch ($case) {
                Pending { $state.fixture.arm.properties.instanceView.executionState = 'Running' }
                Failed { $state.fixture.arm.properties.instanceView.executionState = 'Failed'; $state.fixture.arm.properties.instanceView.error = 'NON_CREDENTIAL_PLACEHOLDER' }
                Truncated { $state.fixture.arm.properties.instanceView.output = ($marker + '{') }
                DuplicateMarker { $state.fixture.arm.properties.instanceView.output += "`n" + $marker + '{}' }
                RawField { $modified = Copy-LeafProfileValue $guest; $modified.Unexpected = 'NON_CREDENTIAL_PLACEHOLDER'; $state.fixture.arm.properties.instanceView.output = $marker + (ConvertTo-Json -InputObject $modified -Depth 12 -Compress) }
                RawSid { $state.fixture.arm.properties.instanceView.output = $marker + '{"RawSid":"S-1-5-21-1-2-3-1000"}' }
                FalseFlag { $modified = Copy-LeafProfileValue $guest; $modified.ExactMemberDomainVerified = $false; $state.fixture.arm.properties.instanceView.output = $marker + (ConvertTo-Json -InputObject $modified -Depth 12 -Compress) }
                Stderr { $state.fixture.arm.properties.instanceView.error = 'NON_CREDENTIAL_PLACEHOLDER' }
                MissingOutput { $state.fixture.arm.properties.instanceView.Remove('output') }
                EmptyOutput { $state.fixture.arm.properties.instanceView.output = '' }
                TooLargeOutput { $state.fixture.arm.properties.instanceView.output = 'X' * 3601 }
                InvalidTiming { $state.fixture.arm.properties.instanceView.endTime = '1999-12-31T23:59:59Z' }
            }
            $reply = Invoke-LeafSmbHttp $state $attempt GET $null $send
            if ($reply.Accepted -or ($case -ceq 'Pending' -and $reply.Terminal) -or (ConvertTo-Json -InputObject $reply -Depth 12 -Compress).Contains('NON_CREDENTIAL_PLACEHOLDER')) { throw 'FixtureUnsafeGuestOutputAccepted' }; $checks++
            $expectedStage = @{ Stderr = 'StderrPresent'; MissingOutput = 'OutputMissing'; EmptyOutput = 'MarkerMismatch'; TooLargeOutput = 'OutputOverBudget'; InvalidTiming = 'TimingNotAccepted' }[$case]
            if ($expectedStage) { Assert-LeafSmbCaptureDiagnostic $reply.Diagnostic; if ($reply.Diagnostic.Stage -cne $expectedStage -or $null -ne $reply.Guest) { throw 'FixtureCaptureGateLost' }; $checks++ }
        }
    }
    return $checks
}

function Test-LeafSmbGuestRuntime {
    param($Sources)
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($Sources.Inspect, [ref]$tokens, [ref]$errors)
    $native = $Sources.Inspect.Contains('function GetSmbNativeRootAcl {')
    $expectedRead = if ($native) { '$acl = GetSmbNativeRootAcl -Path $shareRoot' } else { '$acl = Get-Acl -LiteralPath $shareRoot -ErrorAction Stop' }
    $reads = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq '$acl' -and $node.Right.Extent.Text -clike 'Get*RootAcl *' -or ($node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left.Extent.Text -ceq '$acl' -and $node.Right.Extent.Text -clike 'Get-Acl *') }, $true))
    if ($errors.Count -or $reads.Count -ne 1 -or $reads[0].Extent.Text -cne $expectedRead) { throw 'ExactSingleGuestGetAclRequired' }
    $fixture = $Sources.Projection + "`n" + @'
$ErrorActionPreference = 'Stop'
$script:syntheticAclReads = 0
function Get-Acl {
    param([string]$LiteralPath, [string]$ErrorAction)
    if ($LiteralPath -cne '\\stsynthetic.file.core.windows.net\profiles' -or $ErrorAction -cne 'Stop') { throw 'FixtureRootOnlyReadRequired' }
    $script:syntheticAclReads++
    $descriptor = [Security.AccessControl.DirectorySecurity]::new()
    $descriptor.SetSecurityDescriptorSddlForm('O:BAG:BAD:P(A;;FA;;;BA)(A;OICIIO;FA;;;CO)(A;;0x1301bf;;;S-1-5-21-1-2-3-1000)')
    return $descriptor
}
$shareRoot = '\\stsynthetic.file.core.windows.net\profiles'
'@ + "`n" + $reads[0].Extent.Text + "`n" + @'
$sddl = $acl.GetSecurityDescriptorSddlForm([Security.AccessControl.AccessControlSections]::Owner -bor [Security.AccessControl.AccessControlSections]::Group -bor [Security.AccessControl.AccessControlSections]::Access)
$sha = [Security.Cryptography.SHA256]::Create()
try { $pilot = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes('s-1-5-21-1-2-3-1000'))).Replace('-', '') } finally { $sha.Dispose() }
$projection = ConvertTo-LeafProfileRootAclProjection $sddl 'S-1-5-21-1-2-3' $pilot
if ($script:syntheticAclReads -ne 1 -or $projection.AceCount -ne 3 -or $projection.Aces[2].PrincipalClass -cne 'ExactPilotGroup' -or (ConvertTo-Json -InputObject $projection -Depth 8 -Compress) -match 'S-1-5-21|O:BAG:') { throw 'FixtureProjectionFailed' }
'LeafSmbGuestFixturePassed'
'@
    if ($native) { $fixture = $fixture.Replace('function Get-Acl {', 'function GetSmbNativeRootAcl {').Replace('[string]$LiteralPath', '[Alias("Path")][string]$LiteralPath').Replace(" -or `$ErrorAction -cne 'Stop'", '') }
    if ((& ([scriptblock]::Create($fixture))) -cne 'LeafSmbGuestFixturePassed') { throw 'SyntheticGetAclFixtureFailed' }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = Join-Path $env:SystemRoot 'System32/WindowsPowerShell/v1.0/powershell.exe'
    $start.UseShellExecute = $false; $start.CreateNoWindow = $true
    $start.RedirectStandardInput = $start.RedirectStandardOutput = $start.RedirectStandardError = $true
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -Command "& { $publicSource = [Console]::In.ReadToEnd(); & ([scriptblock]::Create($publicSource)) }"'
    $process = [Diagnostics.Process]::new(); $process.StartInfo = $start
    $parseGuests = '$tokens = $errors = $null' + "`n"
    foreach ($kind in @('Inspect', 'Probe')) {
        $publicSource = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Sources[$kind]))
        $parseGuests += '$null = [Management.Automation.Language.Parser]::ParseInput([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String(''' + $publicSource + ''')), [ref]$tokens, [ref]$errors); if ($errors.Count) { exit 1 }' + "`n"
    }
    try {
        if (-not $process.Start()) { throw 'ExistingWindowsPowerShell51Required' }
        $stdout = $process.StandardOutput.ReadToEndAsync(); $stderr = $process.StandardError.ReadToEndAsync()
        $process.StandardInput.Write($parseGuests + $fixture); $process.StandardInput.Close(); $process.WaitForExit()
        $text = $stdout.GetAwaiter().GetResult(); $null = $stderr.GetAwaiter().GetResult()
        if ($process.ExitCode -ne 0 -or $text.Trim() -cne 'LeafSmbGuestFixturePassed') { throw 'WindowsPowerShell51GuestFixtureFailed' }
    } finally { $process.Dispose() }
    return 4
}

function Test-LeafSmbTransportAst {
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$errors)
    if ($errors.Count) { throw 'HostSyntaxRejected' }
    $forbidden = @('Invoke-WebRequest', 'Invoke-RestMethod', 'Invoke-AzRestMethod', 'New-AzResourceGroupDeployment', 'Set-AzVMRunCommand', 'Invoke-AzVMRunCommand', 'Get-AzStorageAccountKey', 'Connect-AzAccount', 'Start-Service', 'Start-Sleep', 'Set-Acl', 'Get-ChildItem', 'curl', 'az')
    $commands = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true))
    foreach ($command in $commands) { if ($command.GetCommandName() -cin $forbidden) { throw 'ForbiddenHostTransportOrMutation' } }
    $members = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.MemberExpressionAst] }, $true))
    if (@($members | Where-Object { $_.Member.Value -cin @('UseProxy', 'Proxy', 'ServerCertificateCustomValidationCallback', 'IsEnabled', 'SslProtocols') }).Count -or @($members | Where-Object { $_.Member.Value -ceq 'SendAsync' }).Count -ne 1) { throw 'NativeTransportPolicyBoundaryFailed' }
    return 2
}

function Test-LeafSmbCore {
    param($Compiled, $Sources)
    $FreshReadRetry = $CaptureCanary = $CaptureRecovery = $AccessDiagnostic = $NativeReadControl = $AfterMetadataRepair = $PreparationRecovery = $false
    $checks = Test-LeafSmbReadRetryClosed
    & {
        $FreshReadRetry = $true
        foreach ($name in @('preview', 'probe-intent', 'probe-result', 'probe-removal-intent', 'probe-removal', 'intent', 'result', 'removal-intent', 'removal', 'lock')) {
            if ((Get-LeafSmbEvidencePath $name) -cne ('private/avd/profile-smb-acl-read-retry-' + $name + $(if ($name -ceq 'lock') { '.lock' } else { '.json' })) -or (Get-LeafSmbEvidencePath $name -Original) -cne ('private/avd/profile-smb-acl-' + $name + $(if ($name -ceq 'lock') { '.lock' } else { '.json' }))) { throw 'FixtureFreshReadNamespaceEscaped' }
        }
    }; $checks++
    & {
        $CaptureCanary = $true
        foreach ($name in @('preview', 'probe-intent', 'probe-result', 'probe-removal-intent', 'probe-removal', 'intent', 'result', 'removal-intent', 'removal', 'lock')) {
            if ((Get-LeafSmbEvidencePath $name) -cne ('private/avd/profile-smb-acl-capture-canary-' + $name + $(if ($name -ceq 'lock') { '.lock' } else { '.json' }))) { throw 'FixtureCaptureCanaryNamespaceEscaped' }
        }
    }; $checks++
    foreach ($enabled in @($false, $true)) {
        & {
            param($SecondaryLogonRecovery)
            foreach ($name in @('preview', 'probe-intent', 'probe-result', 'probe-removal-intent', 'probe-removal', 'intent', 'result', 'removal-intent', 'removal', 'lock')) {
                $suffix = $name + $(if ($name -ceq 'lock') { '.lock' } else { '.json' })
                if ((Get-LeafSmbEvidencePath $name) -cne ('private/avd/profile-smb-acl-' + $(if ($SecondaryLogonRecovery) { 'seclogon-' }) + $suffix) -or (Get-LeafSmbEvidencePath $name -Original) -cne ('private/avd/profile-smb-acl-' + $suffix)) { throw 'FixtureRecoveryNamespaceEscaped' }
            }
        } $enabled
        $checks++
    }
    $recoveryState = New-LeafSmbSyntheticState $Compiled $Sources
    $recoverySelectors = @{ TARGET_TENANT_ID = $recoveryState.preview.target.tenantId; TARGET_SUBSCRIPTION_ID = $recoveryState.preview.target.subscriptionId; TARGET_VM_ADMIN_USERNAME = 'synthetic'; TARGET_AD_DOMAIN_NAME = 'synthetic.invalid'; TARGET_AD_NETBIOS_NAME = 'FIXTURE' }
    $recoveryState.original = @{
        vm = Copy-LeafProfileValue $recoveryState.preview.vm
        member = @{ binding = @{ computerSha256 = 'A' * 64; domainSha256 = Get-LeafAclAdminHash 'synthetic.invalid'; privateIp = '10.0.0.4' } }
        native = @{ result = @{ snapshot = @{ administratorSidSha256 = 'C' * 64; ownedGroup = @{ sidSha256 = 'D' * 64 } } } }
        proven = @{ pilot = @{ originalGroupSidSha256 = 'E' * 64 } }
        plan = @{ target = $recoveryState.preview.target; nativeAdProperties = @{ domainName = 'synthetic.invalid'; netBiosDomainName = 'FIXTURE'; domainSid = 'S-1-5-21-1-2-3' }; storagePlan = @{ storageAccountName = 'stsynthetic' }; metadataBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('{"administratorSam":"synthetic"}')) }
    }
    $recoveryState.files = [ordered]@{}
    foreach ($relative in @('.env', 'identity/Read-ProfileRootAclSmb.ps1', 'identity/Inspect-ProfileRootAclSmb.ps1', 'identity/profile-root-acl-smb.bicep', 'nme/Test-ProfileRootAcl.ps1', 'private/avd/profile-smb-acl-domain-binding-result.json', 'private/avd/profile-smb-acl-domain-binding-intent.json')) { $recoveryState.files[$relative] = @{ sha256 = '1' * 64 } }
    $recoveryState.preview = & { $SecondaryLogonRecovery = $false; if ($SecondaryLogonRecovery) { throw 'FixtureOriginalPreviewModeRequired' }; New-LeafSmbPreview $recoveryState $recoverySelectors $null }
    $recoveryState.preview.operatorSha256 = 'F' * 64
    $recoveryState.previewHash = Get-LeafProfileJsonHash $recoveryState.preview; $recoveryState.fixture.previewHash = $recoveryState.previewHash
    $recoveryState.fixture.failedProbe = $true
    $null = Invoke-LeafSmbLifecycle $recoveryState Probe $true $recoveryState.previewHash
    $recoveryEvidence = @{ preview = Copy-LeafProfileValue $recoveryState.preview; probeIntent = $recoveryState.fixture.records['probe-intent']; probeResult = $recoveryState.fixture.records['probe-result']; probeRemovalIntent = $recoveryState.fixture.records['probe-removal-intent']; probeRemoval = $recoveryState.fixture.records['probe-removal'] }
    $recoveryHashes = [ordered]@{}; foreach ($relative in $recoveryState.files.Keys) { $recoveryHashes[$relative] = $recoveryState.files[$relative].sha256 }
    $recoveryHashes['private/avd/profile-smb-acl-preview.json'] = $recoveryState.previewHash
    foreach ($name in @('probe-intent', 'probe-result', 'probe-removal-intent', 'probe-removal')) { $recoveryHashes[(Get-LeafSmbEvidencePath $name -Original)] = & $recoveryState.io.Hash $recoveryState $name }
    $recoveryHashes['private/avd/profile-smb-acl-host-before-seclogon.ps1'] = $recoveryHashes['identity/Read-ProfileRootAclSmb.ps1']
    $recoveryHashes['identity/Read-ProfileRootAclSmb.ps1'] = '2' * 64
    $recoveryHashes['identity/Set-ProfileSmbLogonService.ps1'] = '3' * 64
    $recoveryHashes['private/avd/profile-smb-acl-secondary-service-start-intent.json'] = '4' * 64
    $recoveryEvidence.service = @{ schemaVersion = 1; owner = 'identity.profile-smb-root-acl.secondary-service'; operation = 'Start'; originalPreviewSha256 = $recoveryState.previewHash; sourceSha256 = '3' * 64; vmInstanceId = $recoveryState.preview.vm.vmInstanceId; metadataSha256 = $recoveryState.preview.attempts.Probe.metadataSha256; intentSha256 = '4' * 64; originalServiceState = 'Stopped'; originalStartupMode = 'Manual'; startupModeChanged = $false; restoreRequired = $true; result = @{ status = 'Started'; nonce = $recoveryState.preview.attempts.Probe.nonce; exactMemberDomainVerified = $true; systemVerified = $true; serviceState = 'Running'; startupMode = 'Manual'; serviceProcessSha256 = '5' * 64; configurationWrites = 1; credentialsRead = $false } }
    $recoveryEvidence.service.guestSourceSha256 = '6' * 64; $recoveryEvidence.service.nonce = $recoveryState.preview.attempts.Probe.nonce; $recoveryEvidence.service.targetSha256 = Get-LeafProfileJsonHash ([ordered]@{ target = $recoveryState.preview.target; vm = $recoveryState.preview.vm }); $recoveryEvidence.service.previewSha256 = '7' * 64
    $serviceBinding = [ordered]@{}; foreach ($field in @('schemaVersion', 'owner', 'originalPreviewSha256', 'sourceSha256', 'guestSourceSha256', 'metadataSha256', 'vmInstanceId', 'nonce', 'targetSha256', 'originalServiceState', 'originalStartupMode', 'startupModeChanged')) { $serviceBinding[$field] = $recoveryEvidence.service[$field] }
    $recoveryEvidence.servicePreview = @{ binding = $serviceBinding; sources = @{ 'identity/Set-ProfileSmbLogonService.ps1' = '3' * 64 }; inputs = @{ Original = $recoveryState.previewHash } }
    $recoveryHashes['private/avd/profile-smb-acl-secondary-service-preview.json'] = '7' * 64
    $recoveryHashes['private/avd/profile-smb-acl-secondary-service-start-result.json'] = Get-LeafProfileJsonHash $recoveryEvidence.service
    $beforeRecovery = Get-LeafProfileJsonHash $recoveryEvidence
    Assert-LeafSmbSecondaryLogonRecovery $recoveryState $recoverySelectors $recoveryEvidence $recoveryHashes $false
    if ((Get-LeafProfileJsonHash $recoveryEvidence) -cne $beforeRecovery -or $recoveryState.fixture.credentials) { throw 'FixtureRecoveryChangedOriginalEvidenceOrReadCredential' }; $checks++
    foreach ($case in @('OldPreviewHash', 'HostArchive', 'Vm', 'Source', 'Dependency', 'Member', 'ProbeAccepted', 'ProbeReason', 'ProbeRootRead', 'RemovalNonce', 'RemovalResource', 'RemovalResultHash', 'MissingCleanup', 'OldInspect', 'ServiceDisabled', 'WasRunning', 'StartupChanged', 'ProcessHash', 'ServiceSourceChanged', 'StartIntentMismatch', 'ServiceNonce', 'ServiceTarget', 'ServiceGuestSource', 'ServicePreviewHash', 'ServicePreviewBinding', 'ServiceUnexpectedField', 'SystemUnverified', 'PasswordRead', 'ConfigurationWrite', 'MetadataChanged', 'ExtraHostSource')) {
        $changed = Copy-LeafProfileValue $recoveryEvidence; $hashes = Copy-LeafProfileValue $recoveryHashes; $inspectExists = $false
        switch ($case) {
            OldPreviewHash { $hashes['private/avd/profile-smb-acl-preview.json'] = '9' * 64 }
            HostArchive { $hashes['private/avd/profile-smb-acl-host-before-seclogon.ps1'] = '9' * 64 }
            Vm { $changed.service.vmInstanceId = '00000000-0000-0000-0000-000000000009' }
            Source { $changed.preview.attempts.Probe.sourceSha256 = '9' * 64 }
            Dependency { $hashes['identity/profile-root-acl-smb.bicep'] = '9' * 64 }
            Member { $changed.preview.memberBinding.computerSha256 = '9' * 64 }
            ProbeAccepted { $changed.probeResult.terminal.Accepted = $true; $changed.probeResult.terminal.Outcome = 'GuestAccepted'; $changed.probeResult.terminal.Guest.Status = 'ProbeVerified'; $changed.probeResult.terminal.Guest.Reason = $null; $changed.probeResult.terminal.Guest.SecondaryLogonRunning = $true }
            ProbeReason { $changed.probeResult.terminal.Guest.Reason = 'OtherFailure' }
            ProbeRootRead { $changed.probeResult.terminal.Guest.RootAclRequests = 1 }
            RemovalNonce { $changed.probeRemoval.nonce = 'c' * 32 }
            RemovalResource { $changed.probeRemoval.resourceId += '-foreign' }
            RemovalResultHash { $changed.probeRemoval.resultSha256 = '9' * 64 }
            MissingCleanup { $changed.probeRemoval = $null }
            OldInspect { $inspectExists = $true }
            ServiceDisabled { $changed.service.originalStartupMode = 'Disabled'; $changed.service.result.startupMode = 'Disabled' }
            WasRunning { $changed.service.originalServiceState = 'Running' }
            StartupChanged { $changed.service.startupModeChanged = $true }
            ProcessHash { $changed.service.result.serviceProcessSha256 = 'not-a-process-hash' }
            ServiceSourceChanged { $hashes['identity/Set-ProfileSmbLogonService.ps1'] = '9' * 64 }
            StartIntentMismatch { $changed.service.intentSha256 = '9' * 64 }
            ServiceNonce { $changed.service.nonce = '9' * 32 }
            ServiceTarget { $changed.service.targetSha256 = '9' * 64 }
            ServiceGuestSource { $changed.service.guestSourceSha256 = '9' * 64 }
            ServicePreviewHash { $hashes['private/avd/profile-smb-acl-secondary-service-preview.json'] = '9' * 64 }
            ServicePreviewBinding { $changed.servicePreview.binding.sourceSha256 = '9' * 64 }
            ServiceUnexpectedField { $changed.service.unexpected = $true }
            SystemUnverified { $changed.probeResult.terminal.Guest.SystemVerified = $false }
            PasswordRead { $changed.probeResult.terminal.Guest.PasswordReceivedByScript = $true }
            ConfigurationWrite { $changed.probeResult.terminal.Guest.ConfigurationWrites = 1 }
            MetadataChanged { $changed.service.metadataSha256 = '9' * 64 }
            ExtraHostSource { $changed.preview.sources['identity/Read-ProfileRootAclSmb-extra.ps1'] = '1' * 64; $hashes['identity/Read-ProfileRootAclSmb-extra.ps1'] = '9' * 64 }
        }
        $rejected = $false; try { Assert-LeafSmbSecondaryLogonRecovery $recoveryState $recoverySelectors $changed $hashes $inspectExists } catch { $rejected = $true }
        if (-not $rejected) { throw ('FixtureUnsafeSecondaryLogonRecoveryAccepted:' + $case) }; $checks++
    }
    $recoveryState.secondaryLogonOriginal = $recoveryEvidence.preview
    $recoveryState.secondaryLogonRecovery = @{ originalPreviewSha256 = $recoveryState.previewHash; serviceStartResultSha256 = $recoveryHashes['private/avd/profile-smb-acl-secondary-service-start-result.json'] }
    foreach ($relative in $recoveryHashes.Keys) { $recoveryState.files[$relative] = @{ sha256 = $recoveryHashes[$relative] } }
    $fresh = & { $SecondaryLogonRecovery = $true; if (-not $SecondaryLogonRecovery) { throw 'FixtureRecoveryModeRequired' }; New-LeafSmbPreview $recoveryState $recoverySelectors $null }
    foreach ($relative in $recoveryHashes.Keys) {
        $bindings = if ($relative.StartsWith('private/', [StringComparison]::Ordinal) -or $relative -ceq '.env') { $fresh.inputs } else { $fresh.sources }
        if ($bindings[$relative] -cne $recoveryHashes[$relative]) { throw 'FixtureRecoveryProofNotSealed' }
    }
    if ((Get-LeafProfileJsonHash $recoveryEvidence) -cne $beforeRecovery) { throw 'FixtureFreshPreviewChangedOldProof' }; $checks++
    foreach ($name in @('preview', 'probe-intent', 'probe-result', 'probe-removal-intent', 'probe-removal', 'intent', 'result', 'removal-intent', 'removal')) { $recoveryState.files[('private/avd/profile-smb-acl-seclogon-' + $name + '.json')] = @{ sha256 = '9' * 64 } }
    $retained = & { $SecondaryLogonRecovery = $true; if (-not $SecondaryLogonRecovery) { throw 'FixtureRecoveryModeRequired' }; New-LeafSmbPreview $recoveryState $recoverySelectors $fresh }
    if (-not (Test-LeafProfileEqual $fresh $retained)) { throw 'FixtureRecoveryOwnEvidenceChangedSealedPreview' }; $checks++
    $recoveryState.readRetry = @{ previousPreviewSha256 = '6' * 64; previousInspectionResultSha256 = '7' * 64; approvalSha256 = '8' * 64 }
    $recoveryState.retryPreviousPreview = $fresh
    $retryPreview = & { $SecondaryLogonRecovery = $FreshReadRetry = $true; New-LeafSmbPreview $recoveryState $recoverySelectors $null }
    if (-not (Test-LeafProfileEqual $retryPreview.readRetry $recoveryState.readRetry) -or $retryPreview.attempts.Inspect.nonce -cin @($fresh.attempts.Probe.nonce, $fresh.attempts.Inspect.nonce)) { throw 'FixtureFreshReadBindingsOrNoncesRejected' }; $checks++
    $retryRetained = & { $SecondaryLogonRecovery = $FreshReadRetry = $true; New-LeafSmbPreview $recoveryState $recoverySelectors $retryPreview }
    if (-not (Test-LeafProfileEqual $retryPreview $retryRetained)) { throw 'FixtureFreshReadPreviewNotStable' }; $checks++
    $reused = Copy-LeafProfileValue $retryPreview; $reused.attempts.Inspect.nonce = $fresh.attempts.Inspect.nonce
    $rejected = $false; try { $null = & { $SecondaryLogonRecovery = $FreshReadRetry = $true; New-LeafSmbPreview $recoveryState $recoverySelectors $reused } } catch { $rejected = $true }
    if (-not $rejected) { throw 'FixtureConsumedInspectionNonceReused' }; $checks++
    foreach ($serviceRunning in @($false, $true)) {
        $freshState = New-LeafSmbSyntheticState $Compiled $Sources
        $freshState.preview = Copy-LeafProfileValue $fresh
        $freshState.previewHash = Get-LeafProfileJsonHash $freshState.preview; $freshState.fixture.previewHash = $freshState.previewHash
        $rejected = $false; try { $null = Invoke-LeafSmbLifecycle $freshState Inspect $true $freshState.previewHash } catch { $rejected = $true }
        if (-not $rejected -or $freshState.fixture.credentials -or $freshState.fixture.submits -or $freshState.fixture.records.Count) { throw 'FixtureHistoricalStartReceiptAdmittedInspection' }
        $freshState.fixture.failedProbe = -not $serviceRunning
        $reply = Invoke-LeafSmbLifecycle $freshState Probe $true $freshState.previewHash
        if ($serviceRunning) {
            if ($reply.Status -cne 'VerifiedAndRemoved' -or -not $reply.Accepted -or $freshState.fixture.credentials) { throw 'FixtureRecoveryFreshProbeNotVerifiedAndCleaned' }
            $reply = Invoke-LeafSmbLifecycle $freshState Inspect $true $freshState.previewHash
            if ($reply.Status -cne 'VerifiedAndRemoved' -or -not $reply.Accepted -or $freshState.fixture.submits -ne 2 -or $freshState.fixture.credentials -ne 1 -or $freshState.fixture.removes -ne 2) { throw 'FixtureRecoveryFreshFullInspectionFailed' }
        } else {
            if ($reply.Status -cne 'RejectedAndRemoved' -or $reply.Accepted) { throw 'FixtureRestoredServiceProbeAccepted' }
            $rejected = $false; try { $null = Invoke-LeafSmbLifecycle $freshState Inspect $true $freshState.previewHash } catch { $rejected = $true }
            if (-not $rejected -or $freshState.fixture.credentials -or $freshState.fixture.records.Contains('intent')) { throw 'FixtureRestoredServiceReadCredential' }
        }
        if ((Get-LeafProfileJsonHash $recoveryEvidence) -cne $beforeRecovery) { throw 'FixtureRecoveryLifecycleChangedOriginalEvidence' }; $checks++
        $before = @($freshState.fixture.credentials, $freshState.fixture.submits, $freshState.fixture.removes, $freshState.fixture.gets) -join '|'
        $reply = Invoke-LeafSmbLifecycle $freshState $(if ($serviceRunning) { 'Inspect' } else { 'Probe' }) $true $freshState.previewHash
        if ($reply.Status -cne 'Retained' -or $reply.Accepted -ne $serviceRunning -or $before -cne (@($freshState.fixture.credentials, $freshState.fixture.submits, $freshState.fixture.removes, $freshState.fixture.gets) -join '|')) { throw 'FixtureRecoveryConsumedAttemptReplayed' }; $checks++
    }
    $retained.attempts.Probe.nonce = $recoveryEvidence.preview.attempts.Probe.nonce
    $rejected = $false; try { $null = & { $SecondaryLogonRecovery = $true; if (-not $SecondaryLogonRecovery) { throw 'FixtureRecoveryModeRequired' }; New-LeafSmbPreview $recoveryState $recoverySelectors $retained } } catch { $rejected = $true }
    if (-not $rejected) { throw 'FixtureConsumedOriginalProbeNonceReused' }; $checks++
    $domainOriginal = @{ computerSha256 = 'A' * 64; domainSha256 = 'B' * 64; domainSidSha256 = 'C' * 64 }
    $domainPlan = @{ metadataBase64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @{ original = $domainOriginal } -Compress))); nativeAdProperties = @{ netBiosDomainName = 'stored-fixture' } }
    $domainSelectors = @{ TARGET_AD_NETBIOS_NAME = 'NATIVEFIXTURE' }
    $domainIntent = @{ owner = 'identity.profile-smb-root-acl.domain-binding-read'; planSha256 = 'D' * 64; sourceSha256 = 'E' * 64; nonce = 'a' * 32; directoryWrites = 0 }
    $domainProof = @{ schemaVersion = 1; owner = $domainIntent.owner; planSha256 = 'D' * 64; privateInputsSha256 = 'F' * 64; intentSha256 = '1' * 64; metadata = @{ computerSha256 = 'A' * 64; domainSha256 = 'B' * 64; domainSidSha256 = 'C' * 64; privateNetbiosSha256 = Get-LeafAclAdminHash 'NATIVEFIXTURE'; storageNetbiosSha256 = Get-LeafAclAdminHash 'stored-fixture'; nonce = 'a' * 32 }; result = @{ nonce = 'a' * 32; status = 'Verified'; domainAndSidVerified = $true; privateNetbiosMatchesNative = $true; storageNetbiosMatchesNative = $false; directoryWrites = 0; credentialsRead = $false }; storageConfigurationChanged = $false; credentialReads = 0; submissions = 0 }
    Assert-LeafSmbDomainSelectorProof $domainProof $domainIntent $domainPlan $domainSelectors ('D' * 64) ('F' * 64) ('1' * 64); $checks++
    foreach ($case in @('PrivateSelector', 'NativeDomain', 'ProofInput', 'ProofNonce', 'StorageChange', 'Writes')) {
        $changed = Copy-LeafProfileValue $domainProof
        switch ($case) { PrivateSelector { $changed.result.privateNetbiosMatchesNative = $false }; NativeDomain { $changed.metadata.domainSidSha256 = '9' * 64 }; ProofInput { $changed.privateInputsSha256 = '9' * 64 }; ProofNonce { $changed.result.nonce = 'b' * 32 }; StorageChange { $changed.storageConfigurationChanged = $true }; Writes { $changed.result.directoryWrites = 1 } }
        $rejected = $false; try { Assert-LeafSmbDomainSelectorProof $changed $domainIntent $domainPlan $domainSelectors ('D' * 64) ('F' * 64) ('1' * 64) } catch { $rejected = $true }; if (-not $rejected) { throw 'FixtureUnverifiedDomainSelectorAccepted' }; $checks++
    }
    $fixturePlan = @{ guestSourceSha256 = 'C' * 64; metadataSha256 = 'B' * 64 }
    $fixtureCompletion = @{ planSha256 = 'A' * 64; nativePreRoleVerificationSha256 = 'E' * 64 }
    $fixtureIntent = @{ owner = 'identity.profile-acl-administrators.pre-role-native-read'; planSha256 = 'A' * 64; guestSourceSha256 = 'C' * 64; metadataSha256 = 'B' * 64; operation = 'Verify'; unknownOutcomeMustNotReplay = $true; directoryWrites = 0; roleAssignments = 0 }
    $fixtureNative = @{ owner = $fixtureIntent.owner; planSha256 = 'A' * 64; intentSha256 = 'D' * 64; directoryWrites = 0; roleAssignments = 0; result = @{ status = 'VerifiedNoChange'; directoryWrites = 0; credentialsRead = $false } }
    Assert-LeafSmbNativeReceipt $fixtureCompletion $fixturePlan $fixtureNative $fixtureIntent ('E' * 64) ('D' * 64); $checks++
    foreach ($case in @('ResultHash', 'IntentHash', 'Source', 'Metadata', 'Operation', 'Writes', 'Credentials')) {
        $intent = Copy-LeafProfileValue $fixtureIntent; $native = Copy-LeafProfileValue $fixtureNative; $actualHash = 'E' * 64
        switch ($case) { ResultHash { $actualHash = 'F' * 64 }; IntentHash { $native.intentSha256 = 'F' * 64 }; Source { $intent.guestSourceSha256 = 'F' * 64 }; Metadata { $intent.metadataSha256 = 'F' * 64 }; Operation { $intent.operation = 'Apply' }; Writes { $native.roleAssignments = 1 }; Credentials { $native.result.credentialsRead = $true } }
        $rejected = $false; try { Assert-LeafSmbNativeReceipt $fixtureCompletion $fixturePlan $native $intent $actualHash ('D' * 64) } catch { $rejected = $true }; if (-not $rejected) { throw 'FixtureWrongNativeReceiptAccepted' }; $checks++
    }
    $fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('leafit-smb-path-' + [guid]::NewGuid().ToString('N'))
    $privateRoot = Assert-LeafSmbPath 'private/' $fixtureRoot
    if ($privateRoot.TrimEnd('\', '/') -cne [IO.Path]::GetFullPath((Join-Path $fixtureRoot 'private'))) { throw 'FixturePrivateRootRejected' }; $checks++
    foreach ($relative in @('private/../outside.json', 'private//outside.json', '../outside.json')) {
        $rejected = $false; try { $null = Assert-LeafSmbPath $relative $fixtureRoot } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixturePrivateTraversalAccepted' }; $checks++
    }
    $template = ConvertFrom-LeafAclHostJson $Compiled.text
    Assert-LeafSmbTemplate $template; $checks++
    foreach ($case in @('PlainPassword', 'GuestPassword', 'BlobUri', 'NewVm', 'OutputSecret', 'InstanceViewOutput')) {
        $changed = Copy-LeafProfileValue $template
        switch ($case) {
            PlainPassword { $changed.parameters.runAsPassword.type = 'string' }
            GuestPassword { $changed.resources[0].properties.parameters += @{ name = 'Password'; value = 'NON_CREDENTIAL_PLACEHOLDER' } }
            BlobUri { $changed.resources[0].properties.outputBlobUri = 'NON_CREDENTIAL_PLACEHOLDER' }
            NewVm { $changed.resources[0].type = 'Microsoft.Compute/virtualMachines' }
            OutputSecret { $changed.outputs = @{ resultText = @{ type = 'string'; value = "[parameters('runAsPassword')]" } } }
            InstanceViewOutput { $changed.outputs = @{ resultText = @{ type = 'string'; value = "[reference('synthetic', '2024-07-01').instanceView.output]" } } }
        }
        $rejected = $false; try { Assert-LeafSmbTemplate $changed } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixtureUnsafeTemplateAccepted' }; $checks++
    }
    $preview = @{ target = @{ subscriptionId = '00000000-0000-0000-0000-000000000001' }; vm = @{ name = 'vm-synthetic-sync'; resourceGroupName = 'rg-synthetic'; id = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-synthetic/providers/Microsoft.Compute/virtualMachines/vm-synthetic-sync' }; templateSha256 = $Compiled.sha256 }
    $attempt = @{ kind = 'Inspect'; nonce = 'a' * 32; commandName = 'LeafProfileAcl' + ('a' * 32); deploymentName = 'LeafProfileAclDeploy' + ('a' * 32); metadataBase64 = 'U1lOVEhFVElD'; runAsUser = 'FIXTURE\synthetic'; sourceSha256 = Get-LeafSmbTextHash $Sources.Inspect -Canonical }
    $attempt.metadataSha256 = Get-LeafSmbTextHash $attempt.metadataBase64
    $uri = 'https://management.azure.com' + (Get-LeafSmbRoute $preview $attempt Deployment) + '?api-version=2022-09-01'
    $password = [Security.SecureString]::new()
    foreach ($character in 'NON_CREDENTIAL_PLACEHOLDER'.ToCharArray()) { $password.AppendChar($character) }; $password.MakeReadOnly()
    $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Put, $uri)
    try {
        Set-LeafSmbRequestContent $request $preview $attempt $Compiled.text $Sources.Inspect $password
        $document = [Text.Json.Nodes.JsonNode]::Parse($request.Content.ReadAsStringAsync().GetAwaiter().GetResult())
        if ($document['properties']['parameters']['runAsPassword']['value'].GetValue[string]() -cne 'NON_CREDENTIAL_PLACEHOLDER' -or $document['properties']['template']['parameters']['runAsPassword']['type'].GetValue[string]() -cne 'securestring') { throw 'FixtureSecureBodyMismatch' }
        $document['properties']['parameters'].AsObject().Remove('runAsPassword') | Out-Null
        if ($document.ToJsonString().Contains('NON_CREDENTIAL_PLACEHOLDER')) { throw 'FixturePasswordEscapedSecureParameter' }; $checks++
    } finally { $document = $null; $request.Dispose(); $password.Dispose() }
    foreach ($case in @('Host', 'Traversal', 'Vm', 'Source', 'Metadata')) {
        $changed = Copy-LeafProfileValue $attempt; $target = Copy-LeafProfileValue $preview; $targetUri = $uri
        switch ($case) {
            Host { $targetUri = $uri.Replace('management.azure.com', 'example.invalid') }
            Traversal { $target.vm.resourceGroupName = '../other' }
            Vm { $target.vm.id += '-other' }
            Source { $changed.sourceSha256 = 'B' * 64 }
            Metadata { $changed.metadataBase64 += 'AA==' }
        }
        $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Put, $targetUri)
        $rejected = $false
        try { Set-LeafSmbRequestContent $request $target $changed $Compiled.text $Sources.Inspect $null } catch { $rejected = $true } finally { $request.Dispose() }
        if (-not $rejected) { throw 'FixtureUnsafeRequestAccepted' }; $checks++
    }
    $tokens = $errors = $null
    foreach ($kind in @('Inspect', 'Probe')) {
        $ast = [Management.Automation.Language.Parser]::ParseInput($Sources[$kind], [ref]$tokens, [ref]$errors)
        $reads = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -cin @('Get-Acl', 'GetSmbNativeRootAcl') }, $true))
        if ($errors.Count -or $ast.ParamBlock.Parameters.Count -ne 1 -or $ast.ParamBlock.Parameters[0].Name.VariablePath.UserPath -cne 'MetadataBase64' -or $reads.Count -ne $(if ($kind -ceq 'Inspect') { 1 } else { 0 })) { throw 'FixtureGuestReadBoundaryFailed' }; $checks++
    }
    foreach ($relative in @('../foreign', 'private/../foreign', '.env/other', 'identity/test.ps1:stream')) {
        $rejected = $false; try { $null = Assert-LeafSmbPath $relative } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixtureUnsafePathAccepted' }; $checks++
    }
    $scope = '/subscriptions/' + $preview.target.subscriptionId + '/resourceGroups/rg-synthetic/providers/Microsoft.Storage/storageAccounts/stsynthetic/fileServices/default/fileshares/profiles'
    $role = '/subscriptions/' + $preview.target.subscriptionId + '/providers/Microsoft.Authorization/roleDefinitions/00000000-0000-0000-0000-000000000004'
    $owned = @{ id = $scope + '/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000005'; principalId = '00000000-0000-0000-0000-000000000006'; roleDefinitionId = $role; scope = $scope; principalType = 'Group'; condition = $null; conditionVersion = $null; description = 'NON_CREDENTIAL_PRESERVE' }
    $baseline = @(Copy-LeafProfileValue $owned); $baseline[0].id = $scope + '/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000007'
    $baseline[0].principalId = '00000000-0000-0000-0000-000000000008'
    $current = @($baseline) + @($owned)
    Assert-LeafAclHostRoleReadback $current $baseline $owned @{ target = $preview.target }; $checks++
    foreach ($case in @('MissingBaseline', 'WrongGroup', 'ExtraAssignment')) {
        $changed = Copy-LeafProfileValue $current
        switch ($case) {
            MissingBaseline { $changed = @($changed[1]) }
            WrongGroup { $changed[1].principalId = '00000000-0000-0000-0000-000000000009' }
            ExtraAssignment { $changed += Copy-LeafProfileValue $owned; $changed[2].id = $scope + '/providers/Microsoft.Authorization/roleAssignments/00000000-0000-0000-0000-000000000010' }
        }
        $rejected = $false; try { Assert-LeafAclHostRoleReadback $changed $baseline $owned @{ target = $preview.target } } catch { $rejected = $true }
        if (-not $rejected) { throw 'FixtureRoleBaselineOrGroupDriftAccepted' }; $checks++
    }
    return $checks
}

try {
    if ($CaptureRecovery -and ($CaptureCanary -or $SecondaryLogonRecovery -or $FreshReadRetry)) { throw 'SeparateVerifiedCaptureReadNamespaceRequired' }
    if ($AccessDiagnostic -and -not $CaptureRecovery) { throw 'AccessDiagnosticRequiresVerifiedCapture' }
    if ($NativeReadControl -and -not $AccessDiagnostic) { throw 'NativeReadRequiresClosedAccessDiagnostic' }
    if ($AfterMetadataRepair -and -not $NativeReadControl) { throw 'PostRepairRequiresClosedNativeRead' }
    if ($PreparationRecovery -and -not $AfterMetadataRepair) { throw 'PreparationRecoveryRequiresPostRepairProof' }
    if ($CaptureCanary -and ($SecondaryLogonRecovery -or $FreshReadRetry -or $Mode -ceq 'Inspect')) { throw 'CaptureCanaryMustBeCredentialFreeProbeOnly' }
    if ($FreshReadRetry -and -not $SecondaryLogonRecovery) { throw 'FreshReadRequiresSecondaryLogonRecovery' }
    foreach ($library in @(
        @{ path = 'avd/Deploy-ProfileStorage.ps1'; names = @('Get-LeafProfileHash', 'Get-LeafProfileFileHash', 'Get-LeafProfileJsonHash', 'Copy-LeafProfileValue', 'Test-LeafProfileEqual', 'Invoke-LeafProfileProcess', 'Invoke-LeafProfileAzRead') },
        @{ path = 'identity/Deploy-ProfileAclAdministrators.ps1'; names = @('Assert-LeafAclHostKeys', 'Assert-LeafAclHostInteger', 'ConvertFrom-LeafAclHostJson', 'Assert-LeafAclHostAssignments', 'Assert-LeafAclHostRoleReadback', 'Get-LeafAclHostVmRoute') },
        @{ path = 'identity/dc/Configure-ProfileAclAdministrators.ps1'; names = @('Get-LeafAclAdminHash', 'Assert-LeafAclAdminGuid') },
        @{ path = 'nme/Test-ProfileRootAcl.ps1'; names = @('Get-LeafProfileRootAclWorkerSource') },
        @{ path = 'identity/Inspect-ProfileRootAclSmb.ps1'; names = @('Get-LeafSmbRootAclSource', 'Get-LeafSmbNativeAclSource') },
        @{ path = 'identity/Set-ProfileSmbLogonService.ps1'; names = @('Get-LeafSmbServiceEvidencePath', 'Get-LeafSmbReadRetryInputs', 'Assert-LeafSmbServiceFields', 'Assert-LeafSmbReadRetryClosed', 'Test-LeafSmbReadRetryClosed', 'Get-LeafSmbCaptureProofPaths', 'Assert-LeafSmbCaptureProof', 'Get-LeafSmbAccessProofPaths', 'Assert-LeafSmbAccessProof', 'Get-LeafSmbNativeProofPaths', 'Assert-LeafSmbNativeProof', 'Get-LeafSmbPostRepairProofPaths', 'Assert-LeafSmbPostRepairProof', 'Get-LeafSmbPreparationProofPaths', 'Assert-LeafSmbPreparationProof') }
    )) { . ([scriptblock]::Create(((Get-LeafSmbFunctions $library.path $library.names) -join "`n"))) }
    $data = @{ files = [ordered]@{}; client = $null }
    foreach ($relative in @($publicHashes.Keys) + @('identity/Read-ProfileRootAclSmb.ps1', 'identity/profile-root-acl-smb.bicep')) {
        Add-LeafSmbFrozen $data $relative
        if ($publicHashes.Contains($relative) -and $publicHashes[$relative] -cne $data.files[$relative].sha256) { throw 'ExecutingPublicSourceChanged' }
    }
    $sources = Get-LeafSmbSources -UseNativeReadControl ([bool]$NativeReadControl)
    $runtime.Gate = 'LocalTemplate'
    $compiled = Get-LeafSmbCompiledTemplate
    if ($Mode -ceq 'CheckOnly') {
        if ($OperatorApproved -or $PreviewSha256) { throw 'OfflineModeCannotCarryApproval' }
        $runtime.Gate = 'OfflineCoreChecks'
        $checks = Test-LeafSmbCore $compiled $sources
        $runtime.Gate = 'OfflineGuestRuntimeChecks'
        $guestChecks = Test-LeafSmbGuestRuntime $sources
        $contract = & (Join-Path $root 'identity/Inspect-ProfileRootAclSmb.ps1') -CheckOnly
        if ($contract.Status -cne 'OfflineChecksPassed' -or $contract.ChecksPassed -ne 8) { throw 'OriginalGuestContractCheckFailed' }
        $runtime.Gate = 'OfflineNativeHttpChecks'
        $httpChecks = Test-LeafSmbHttp $compiled $sources
        $runtime.Gate = 'OfflineLifecycleChecks'
        $lifecycleChecks = Test-LeafSmbLifecycle $compiled $sources
        $runtime.Gate = 'OfflineTransportAstChecks'
        $astChecks = Test-LeafSmbTransportAst
        [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = ($checks + $guestChecks + $contract.ChecksPassed + $httpChecks + $lifecycleChecks + $astChecks); CoreChecks = $checks; GuestRuntimeChecks = $guestChecks; GuestContractChecks = $contract.ChecksPassed; NativeHttpChecks = $httpChecks; LifecycleChecks = $lifecycleChecks; TransportAstChecks = $astChecks; WindowsPowerShell51GuestVerified = $true; LiveOperations = 0; CredentialReads = 0; Submissions = 0; AclWrites = 0; ConfigurationWrites = 0 }
        return
    }
    if (-not $IsWindows) { throw 'WindowsPowerShell76HostRequired' }
    if ($Mode -cin @('Probe', 'Inspect')) {
        if (-not $OperatorApproved -or $PreviewSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'OperatorApprovalAndPreviewHashRequired' }
    } elseif ($OperatorApproved -or $PreviewSha256) { throw 'ApprovalIsProbeOrInspectOnly' }
    $runtime.Gate = 'IgnoredPathsAndExclusiveLock'
    Assert-LeafSmbPrivatePaths
    $lock = [IO.FileStream]::new((Assert-LeafSmbPath (Get-LeafSmbEvidencePath lock)), [IO.FileMode]::CreateNew, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None, 4096, [IO.FileOptions]::DeleteOnClose)
    Add-LeafSmbFrozen $data '.env'
    $data.compiled = $compiled; $data.sources = $sources; $data.io = New-LeafSmbIo
    $runtime.Gate = 'OriginalMemberAdministratorAndRoleEvidence'
    Read-LeafSmbOriginalEvidence $data
    $saved = Read-LeafSmbDocument $data (Get-LeafSmbEvidencePath preview) -Optional
    if (-not $saved -and $Mode -cne 'Preview') { throw 'SeparateImmutablePreviewRequired' }
    $selectors = if ($Mode -ceq 'Preview') { Read-LeafSmbSelectors $data } else { $saved.selectors }
    if ($CaptureCanary) { $runtime.Gate = 'ClosedCredentialFreeCaptureCanaryEvidence'; Read-LeafSmbCaptureCanaryEvidence $data $selectors }
    if ($CaptureRecovery) { $runtime.Gate = 'VerifiedCaptureAndOwnedServiceEvidence'; Read-LeafSmbCaptureRecoveryEvidence $data $selectors }
    if ($SecondaryLogonRecovery) { $runtime.Gate = 'SecondaryLogonRecoveryEvidence'; Read-LeafSmbSecondaryLogonRecovery $data $selectors }
    $data.preview = New-LeafSmbPreview $data $selectors $saved
    if ($saved -and -not (Test-LeafProfileEqual $saved $data.preview)) { throw 'SealedSourceTargetRoleOrSidDrift' }
    $runtime.Gate = 'CurrentExactTargetMemberAndFullRoleBaseline'
    Assert-LeafSmbCurrent $data
    if (-not $saved) {
        foreach ($name in @('probe-intent', 'probe-result', 'probe-removal-intent', 'probe-removal', 'intent', 'result', 'removal-intent', 'removal')) {
            if ([IO.File]::Exists((Assert-LeafSmbPath (Get-LeafSmbEvidencePath $name)))) { throw 'OriginalNamespaceMustNotBeReused' }
        }
        $data.preview.operatorSha256 = $data.operatorSha256
        Save-LeafSmbDocument $data preview $data.preview
    }
    $data.previewHash = $data.files[(Get-LeafSmbEvidencePath preview)].sha256
    $runtime.Gate = 'OneShotReadOnlyLifecycle'
    $outcome = Invoke-LeafSmbLifecycle $data $Mode ([bool]$OperatorApproved) $PreviewSha256
    Assert-LeafSmbFrozen $data
    $output = [ordered]@{ Status = $outcome.Status; Kind = $outcome.Kind; PreviewSha256 = $data.previewHash; Accepted = $outcome.Accepted; CredentialReads = $runtime.CredentialReads; Submissions = $runtime.Submissions; Removals = $runtime.Removals; HttpRequests = $runtime.HttpRequests; AclWrites = 0; ConfigurationWrites = 0; FileContentsRead = $false; ProfileEnumeration = $false; RawErrorReturned = $false }
    if ($outcome.Kind -ceq 'Inspect') {
        $retained = & $data.io.Read $data result
        if ($retained -and $retained.terminal.Contains('Diagnostic')) { $output.CaptureDiagnostic = $retained.terminal.Diagnostic }
        if ($retained -and $retained.terminal.Accepted) { $output.RootAcl = $retained.terminal.Guest.RootAcl }
        elseif ($retained -and $retained.terminal.Guest -and $retained.terminal.Guest.Status -ceq 'Stopped') {
            $output.FailureReason = $retained.terminal.Guest.Reason; $output.RootAclRequests = $retained.terminal.Guest.RootAclRequests
            if ($retained.terminal.Guest.Contains('RootAclErrorCode')) { $output.RootAclErrorCode = $retained.terminal.Guest.RootAclErrorCode }
            foreach ($flag in @('ExactMemberDomainVerified', 'ExactAdministratorVerified', 'AdminGroupInTokenVerified', 'PrivateDnsVerified', 'PrivateSmbVerified')) { $output[$flag] = $retained.terminal.Guest[$flag] }
        }
    } elseif ($outcome.Kind -ceq 'Probe') {
        $retained = & $data.io.Read $data 'probe-result'
        $output.SecondaryLogonRunning = if ($retained -and $retained.terminal.Guest) { $retained.terminal.Guest.SecondaryLogonRunning } else { $null }
        $output.SystemVerified = if ($retained -and $retained.terminal.Guest) { $retained.terminal.Guest.SystemVerified } else { $null }
        $output.ExactMemberDomainVerified = if ($retained -and $retained.terminal.Guest) { $retained.terminal.Guest.ExactMemberDomainVerified } else { $null }
    }
    [pscustomobject]$output
} catch {
    [pscustomobject]@{ Status = 'Blocked'; FailureClass = 'ProfileSmbAclStopped'; Gate = $runtime.Gate; ErrorLine = $_.InvocationInfo.ScriptLineNumber; CredentialReads = $runtime.CredentialReads; Submissions = $runtime.Submissions; Removals = $runtime.Removals; RawErrorReturned = $false; AclWrites = 0; ConfigurationWrites = 0 }
    exit 1
} finally {
    if ($data -and $data.client) { $data.client.DefaultRequestHeaders.Clear(); $data.client.Dispose(); $data.client = $null }
    if ($data -and $data.files) { foreach ($entry in $data.files.Values) { $entry.stream.Dispose() } }
    if ($lock) { $lock.Dispose() }
}