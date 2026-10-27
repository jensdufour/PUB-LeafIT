#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly)

function Get-LeafProfileExtensionProjectionSource {
    return @'
param([string]$PacketName)
$ErrorActionPreference = 'Stop'
$ProgressPreference = $VerbosePreference = $DebugPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'
function ReadWorkerSetting([string]$Name) {
    foreach ($key in @($Name, ('APPSETTING_' + $Name), $Name.Replace(':', '__'), ('APPSETTING_' + $Name.Replace(':', '__')))) {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($value) { return $value }
    }
    return $null
}
function ConvertTo-LeafProfileExtensionDiagnostic {
    param([string]$Text)
    try {
        if ([Text.Encoding]::UTF8.GetByteCount($Text) -gt 1048576) { throw 'Rejected' }
        $Text = [regex]::Replace($Text, '(?i)\b[a-z][a-z0-9+.-]*://[^\s<>"'']+|(?:[A-Za-z]:[\\/]|\\\\)[^\r\n]*', ' ')
        $Text = [regex]::Replace($Text, '(?im)\b(?:password|passwd|pwd|token|secret|credential|accountkey|access[_-]?key|api[_-]?key|client[_-]?secret|authorization|sas|sig)\s*[:=][^\r\n]*|\b(?:bearer|basic)\s+\S+', ' ')
        $nativeCodes = @('AuthorizationFailed','AuthenticationFailed','KeyBasedAuthenticationNotPermitted','RequestDisallowedByPolicy','ResourceNotFound','CommandNotFoundException','ParameterBindingException','ADUnauthorizedAccessException','UnauthorizedAccessException','ModuleNotFound')
        $commandNames = @('New-ADComputer','Set-ADComputer','New-ADUser','Set-ADAccountPassword','Join-AzStorageAccount','Set-AzStorageAccount','Get-AzStorageAccountKey','Install-Module','Import-Module','Connect-AzAccount')
        $vocabulary = @{}
        foreach ($word in ('access account active already argument authentication authorization azure bind cannot cmdlet code command computer configuration connect connection context create credentials denied directory dns domain download duplicate error exception execute execution exists failed failure find forbidden found import insufficient install invalid join loaded login missing module name network not nuget object operation parameter password permission policy recognized request resolve rights server service signature spn storage succeeded tenant timeout tls unable unavailable unique valid version' -split ' ')) { $vocabulary[$word] = $word }
        $exitCodes = @([regex]::Matches($Text, '(?i)\bexit(?:\s+code|code)\s*[:=]?\s*(?<code>-?[0-9]{1,10})(?![0-9A-Za-z_-]|\.[0-9])') | ForEach-Object { $number = 0; if ([int]::TryParse($_.Groups['code'].Value, [ref]$number) -and $number -ge -65535 -and $number -le 65535) { $number } } | Sort-Object -Unique | Select-Object -First 16)
        $fixedWords = @([regex]::Matches($Text, '(?<![\w./\\:@-])[A-Za-z]{2,32}(?![\w./\\:@-])') | ForEach-Object { $candidate = $_.Value.ToLowerInvariant(); if ($vocabulary.ContainsKey($candidate)) { $vocabulary[$candidate] } } | Select-Object -First 100)
        return [ordered]@{
            ExitCodes = $exitCodes
            NativeCodes = @($nativeCodes | Where-Object { $Text -match ('(?i)(?<![\w.-])' + [regex]::Escape($_) + '(?![\w-]|\.[\w])') })
            DnsOrNetwork = $Text -match '(?i)\b(?:dns|nameresolution|socketexception|unreachable)\b|no such host|network path|could not resolve|connection (?:timed out|refused)'
            SignatureOrExecutionPolicy = $Text -match '(?i)not digitally signed|execution.?policy|PSSecurityException|signature (?:is )?(?:invalid|missing)'
            MissingModuleOrCmdlet = $Text -match '(?i)CommandNotFoundException|ModuleNotFound|\bmodule\b[^\r\n]{0,120}(?:not found|no valid module)|is not recognized as (?:the name of|a cmdlet)'
            NuGetTlsOrDownload = $Text -match '(?i)\b(?:NuGet|TLS|download)\b|secure channel|Install-PackageProvider'
            AzureLoginOrTenant = $Text -match '(?i)\b(?:Connect-AzAccount|AuthenticationFailed|AuthorizationFailed)\b|(?:Azure|tenant|subscription)[^\r\n]{0,80}(?:login|log.?in|sign.?in|mismatch|context)'
            AdObjectOrPermission = $Text -match '(?i)ADUnauthorizedAccessException|(?:Active Directory|AD object|computer account)[^\r\n]{0,120}(?:denied|permission|insufficient)|access is denied|insufficient access rights'
            AlreadyExistsOrDuplicateSpn = $Text -match '(?i)already exists|(?:duplicate|not unique)[^\r\n]{0,80}(?:SPN|service.?principal)|(?:SPN|service.?principal)[^\r\n]{0,80}(?:duplicate|not unique)|ERROR_DS_SPN_VALUE_NOT_UNIQUE_IN_FOREST'
            PasswordPolicy = $Text -match '(?i)password (?:policy|complexity|restriction|history)|password[^\r\n]{0,80}(?:does not meet|too short|requirements)'
            InvalidParameter = $Text -match '(?i)ParameterBindingException|invalid (?:argument|parameter)|parameter[^\r\n]{0,80}(?:cannot be found|cannot be null|not valid)'
            KnownCommandNames = @($commandNames | Where-Object { $Text -match ('(?i)(?<![\w.-])' + [regex]::Escape($_) + '(?![\w-]|\.[\w])') })
            FixedWords = $fixedWords
        }
    } finally { $Text = $candidate = $number = $null }
}
$packetPath = $result = $null
$reason = 'InvalidPacket'
try {
    if ($PacketName -cnotmatch '\A[a-f0-9]{32}\z') { throw 'Rejected' }
    $packetPath = [IO.Path]::Combine($env:HOME, 'data', 'leafit-nme-bootstrap', ($PacketName + '.json'))
    try { $packetText = [IO.File]::ReadAllText($packetPath) } finally { [IO.File]::Delete($packetPath) }
    if ($packetText.Length -gt 8192) { throw 'Rejected' }
    $packet = ConvertFrom-Json -InputObject $packetText
    $keys = @('TenantId','SubscriptionId','VmId','VmInstanceId','VmCreatedUtc','Sku','Location','ExpiresUtc','Nonce')
    if ($packet -isnot [pscustomobject] -or @($packet.PSObject.Properties).Count -ne $keys.Count -or @($packet.PSObject.Properties | Where-Object { $_.Name -cnotin $keys -or $_.Value -isnot [string] }).Count) { throw 'Rejected' }
    foreach ($field in @('TenantId','SubscriptionId','VmInstanceId')) { $parsedGuid = [guid]::Empty; if (-not [guid]::TryParseExact($packet.$field, 'D', [ref]$parsedGuid) -or $parsedGuid -eq [guid]::Empty) { throw 'Rejected' } }
    $reason = 'InvalidTarget'
    if ((ReadWorkerSetting 'Deployment:TenantId') -ine $packet.TenantId -or $packet.Nonce -cnotmatch '\A[a-f0-9]{32}\z' -or $packet.Sku -cne 'Standard_D2s_v5' -or $packet.Location -cne 'swedencentral') { throw 'Rejected' }
    $vmIdMatch = [regex]::Match($packet.VmId, '\A/subscriptions/(?<subscription>[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12})/resourceGroups/[A-Za-z0-9_().-]{1,90}/providers/Microsoft\.Compute/virtualMachines/[A-Za-z0-9][A-Za-z0-9_-]{0,63}\z')
    if (-not $vmIdMatch.Success -or $vmIdMatch.Groups['subscription'].Value -ine $packet.SubscriptionId -or $packet.VmId -match '\.\.') { throw 'Rejected' }
    $stampPattern = '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?(?:Z|\+00:00)\z'
    $expires = $created = [datetimeoffset]::MinValue
    if ($packet.ExpiresUtc -cnotmatch $stampPattern -or $packet.VmCreatedUtc -cnotmatch $stampPattern -or -not [datetimeoffset]::TryParse($packet.ExpiresUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$expires) -or -not [datetimeoffset]::TryParse($packet.VmCreatedUtc, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$created)) { throw 'Rejected' }
    if ($expires -le [datetimeoffset]::UtcNow -or $expires -gt [datetimeoffset]::UtcNow.AddMinutes(5) -or $created -gt [datetimeoffset]::UtcNow) { throw 'Rejected' }
    $reason = 'InvalidIdentityEndpoint'
    $identityEndpoint = $null
    if (-not [uri]::TryCreate($env:IDENTITY_ENDPOINT, [UriKind]::Absolute, [ref]$identityEndpoint) -or $identityEndpoint.Scheme -cne 'http' -or $identityEndpoint.Host -notin @('127.0.0.1','localhost') -or $identityEndpoint.Query -or $identityEndpoint.Fragment -or $identityEndpoint.UserInfo -or [string]::IsNullOrWhiteSpace($env:IDENTITY_HEADER)) { throw 'Rejected' }
    $identityUri = $identityEndpoint.AbsoluteUri + '?api-version=2019-08-01&resource=' + [uri]::EscapeDataString('https://management.azure.com/')
    $identityHeaders = @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER }
    $reason = 'IdentityRequestFailed'
    $identityResponse = Invoke-WebRequest -Uri $identityUri -Method GET -Headers $identityHeaders -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 60 -ErrorAction Stop
    $reason = 'InvalidIdentityResponse'
    $identity = ConvertFrom-Json -InputObject $identityResponse.Content
    $seconds = [long]0
    if ($identityResponse.StatusCode -ne 200 -or $identity.resource -cne 'https://management.azure.com/' -or $identity.access_token -isnot [string] -or [string]::IsNullOrWhiteSpace($identity.access_token) -or -not [long]::TryParse([string]$identity.expires_on, [ref]$seconds) -or [datetimeoffset]::FromUnixTimeSeconds($seconds) -le [datetimeoffset]::UtcNow.AddSeconds(120) -or $expires -le [datetimeoffset]::UtcNow) { throw 'Rejected' }
    $armHeaders = @{ Authorization = 'Bearer ' + $identity.access_token }
    $reason = 'VmRequestFailed'
    $armResponse = Invoke-WebRequest -Uri ('https://management.azure.com' + $packet.VmId + '?api-version=2024-07-01&$expand=instanceView') -Method GET -Headers $armHeaders -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 60 -ErrorAction Stop
    $reason = 'VmBindingMismatch'
    $vm = ConvertFrom-Json -InputObject $armResponse.Content
    $actualCreated = [datetimeoffset]::MinValue
    if ($armResponse.StatusCode -ne 200 -or $vm.id -cne $packet.VmId -or $vm.location -cne 'swedencentral' -or $vm.properties.vmId -ine $packet.VmInstanceId -or -not [datetimeoffset]::TryParse([string]$vm.properties.timeCreated, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$actualCreated) -or $actualCreated -ne $created -or $vm.properties.hardwareProfile.vmSize -cne 'Standard_D2s_v5' -or $expires -le [datetimeoffset]::UtcNow) { throw 'Rejected' }
    $reason = 'ExtensionStateRejected'
    $extensions = @($vm.properties.instanceView.extensions | Where-Object { $_.type -ceq 'Microsoft.Compute.CustomScriptExtension' })
    if ($extensions.Count -ne 1) { throw 'Rejected' }
    $selected = $extensions[0]
    $provisioning = @($selected.statuses | Where-Object { $_.code -cmatch '\AProvisioningState/' })
    if ($provisioning.Count -ne 1) { throw 'Rejected' }
    $statusMatch = [regex]::Match([string]$provisioning[0].code, '\AProvisioningState/failed(?:/(?<exit>[A-Za-z0-9_.-]{1,80}))?\z')
    if (-not $statusMatch.Success) { throw 'Rejected' }
    $actualExitCode = 0; $rawText = ''
    if ([int]::TryParse($statusMatch.Groups['exit'].Value, [ref]$actualExitCode) -and $actualExitCode -ge -65535 -and $actualExitCode -le 65535) { $rawText = 'exit code ' + $actualExitCode + "`n" }
    $reason = 'ExtensionMessagesTooLarge'
    $messageBytes = [Text.Encoding]::UTF8.GetByteCount($rawText)
    foreach ($entry in (@($selected.statuses) + @($selected.substatuses))) {
        if ($null -eq $entry -or $null -eq $entry.message) { continue }
        if ($entry.message -isnot [string]) { throw 'Rejected' }
        $message = $entry.message; $messageBytes += [Text.Encoding]::UTF8.GetByteCount($message) + 1
        if ($messageBytes -gt 1048576) { throw 'Rejected' }
        $rawText += $message + "`n"
    }
    $domainExtensions = @($vm.properties.instanceView.extensions | Where-Object { $_.type -ceq 'Microsoft.Compute.JsonADDomainExtension' })
    $joinStates = @($domainExtensions | ForEach-Object { $_.statuses } | Where-Object { $_.code -cmatch '\AProvisioningState/' })
    $joined = $domainExtensions.Count -eq 1 -and $joinStates.Count -eq 1 -and $joinStates[0].code -ceq 'ProvisioningState/succeeded'
    $reason = 'ProjectionFailed'
    $result = [ordered]@{ Success = $true; Nonce = $packet.Nonce; DomainJoinExtensionSucceeded = [bool]$joined; Diagnostic = (ConvertTo-LeafProfileExtensionDiagnostic $rawText); RawTextReturned = $false }
} catch {
    $result = [ordered]@{ Success = $false; FixedReason = $reason; RawTextReturned = $false }
} finally {
    try { if ($packetPath) { [IO.File]::Delete($packetPath) } } catch { $result = [ordered]@{ Success = $false; FixedReason = 'PacketCleanupFailed'; RawTextReturned = $false } }
    if ($identityHeaders) { $identityHeaders.Clear() }; if ($armHeaders) { $armHeaders.Clear() }
    $packetText = $packet = $identity = $identityResponse = $armResponse = $vm = $extensions = $selected = $provisioning = $domainExtensions = $joinStates = $rawText = $message = $entry = $null
    $identityHeaders = $armHeaders = $identityEndpoint = $identityUri = $packetPath = $PacketName = $vmIdMatch = $statusMatch = $parsedGuid = $expires = $created = $null
    $Error.Clear()
}
$result | ConvertTo-Json -Depth 5 -Compress
'@
}

if ($CheckOnly) {
    $source = Get-LeafProfileExtensionProjectionSource
    $tokens = $syntax = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$syntax)
    $functions = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'ConvertTo-LeafProfileExtensionDiagnostic' }, $false))
    $commands = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true))
    $allowedCommands = @('ReadWorkerSetting','ConvertTo-LeafProfileExtensionDiagnostic','ConvertFrom-Json','ConvertTo-Json','Invoke-WebRequest','Where-Object','ForEach-Object','Sort-Object','Select-Object')
    $methods = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.InvokeMemberExpressionAst] }, $true))
    $allowedMethods = @('[Environment]::GetEnvironmentVariable','$Name.Replace','[Text.Encoding]::UTF8.GetByteCount','[regex]::Replace','[regex]::Matches','[regex]::Escape','[regex]::Match','[int]::TryParse','$_.Value.ToLowerInvariant','$vocabulary.ContainsKey','[IO.Path]::Combine','[IO.File]::ReadAllText','[IO.File]::Delete','[guid]::TryParseExact','[datetimeoffset]::TryParse','[datetimeoffset]::UtcNow.AddMinutes','[uri]::TryCreate','[string]::IsNullOrWhiteSpace','[uri]::EscapeDataString','[long]::TryParse','[datetimeoffset]::FromUnixTimeSeconds','[datetimeoffset]::UtcNow.AddSeconds','$identityHeaders.Clear','$armHeaders.Clear','$Error.Clear')
    $unexpectedMethods = @($methods | Where-Object { ($_.Expression.Extent.Text + $(if ($_.Static) { '::' } else { '.' }) + $_.Member.Value) -cnotin $allowedMethods })
    $requests = @($commands | Where-Object { $_.GetCommandName() -ceq 'Invoke-WebRequest' })
    $deletes = @($methods | Where-Object { $_.Expression.Extent.Text -ceq '[IO.File]' -and $_.Member.Value -ceq 'Delete' })
    if ($syntax.Count -or $functions.Count -ne 1 -or $unexpectedMethods.Count -or @($commands | Where-Object { $_.GetCommandName() -cnotin $allowedCommands }).Count -or $requests.Count -ne 2 -or $deletes.Count -ne 2) { throw 'Worker AST boundary check failed.' }
    if (@($requests | Where-Object { $_.Extent.Text -cnotmatch '-Method GET .* -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 60 -ErrorAction Stop\z' }).Count -or @($deletes | Where-Object { $_.Arguments.Count -ne 1 -or $_.Arguments[0].Extent.Text -cne '$packetPath' }).Count -or $source.IndexOf('[IO.File]::Delete($packetPath)') -gt $source.IndexOf('Invoke-WebRequest')) { throw 'Worker read-only request or packet cleanup check failed.' }
    if ($requests[0].CommandElements[2].Extent.Text -cne '$identityUri' -or $requests[1].CommandElements[2].Extent.Text -cne '(''https://management.azure.com'' + $packet.VmId + ''?api-version=2024-07-01&$expand=instanceView'')') { throw 'Worker request target check failed.' }
    $project = $functions[0].Body.GetScriptBlock()
    $missing = & $project 'Import-Module : module NON_CREDENTIAL_PLACEHOLDER was not found. CommandNotFoundException. exit code 1.'
    if (-not $missing.MissingModuleOrCmdlet -or 'CommandNotFoundException' -notin $missing.NativeCodes -or 'Import-Module' -notin $missing.KnownCommandNames -or 1 -notin $missing.ExitCodes) { throw 'Missing module fixture failed.' }
    $permission = & $project 'New-ADComputer : ADUnauthorizedAccessException. Active Directory access is denied. exit code 5.'
    if (-not $permission.AdObjectOrPermission -or 'ADUnauthorizedAccessException' -notin $permission.NativeCodes -or 'New-ADComputer' -notin $permission.KnownCommandNames) { throw 'AD permission fixture failed.' }
    $duplicate = & $project 'Set-ADComputer : duplicate SPN; computer account already exists. exit code -1; exit code 3010; exit code 65535; exit code 65536; exit code 123456789012.'
    if (-not $duplicate.AlreadyExistsOrDuplicateSpn -or ($duplicate.ExitCodes -join ',') -cne '-1,3010,65535') { throw 'Duplicate SPN or bounded integer fixture failed.' }
    $hidden = & $project 'UNKNOWN_CONTEXT_NON_CREDENTIAL_PLACEHOLDER https://NON_CREDENTIAL_PLACEHOLDER.invalid/error/New-ADUser?signature=NON_CREDENTIAL_PLACEHOLDER'
    $credential = & $project 'password="NON_CREDENTIAL_PLACEHOLDER Set-ADComputer failed"'
    $expectedKeys = @('ExitCodes','NativeCodes','DnsOrNetwork','SignatureOrExecutionPolicy','MissingModuleOrCmdlet','NuGetTlsOrDownload','AzureLoginOrTenant','AdObjectOrPermission','AlreadyExistsOrDuplicateSpn','PasswordPolicy','InvalidParameter','KnownCommandNames','FixedWords')
    $hiddenJson = $hidden | ConvertTo-Json -Compress
    if (($hidden.Keys -join ',') -cne ($expectedKeys -join ',') -or $hiddenJson -match 'NON_CREDENTIAL_PLACEHOLDER|https?://|signature=|UNKNOWN_CONTEXT' -or $hidden.FixedWords.Count -or $hidden.KnownCommandNames.Count -or $credential.FixedWords.Count -or $credential.KnownCommandNames.Count) { throw 'Fixed-schema or non-disclosure fixture failed.' }
    $categories = & $project 'DNS network path. not digitally signed; execution policy. NuGet TLS download. Connect-AzAccount tenant mismatch. password policy. ParameterBindingException invalid parameter. AuthorizationFailed AuthenticationFailed KeyBasedAuthenticationNotPermitted RequestDisallowedByPolicy ResourceNotFound CommandNotFoundException ADUnauthorizedAccessException UnauthorizedAccessException ModuleNotFound.'
    if (@($expectedKeys | Where-Object { $_ -notin @('ExitCodes','NativeCodes','KnownCommandNames','FixedWords') -and $categories[$_] -isnot [bool] }).Count -or -not $categories.DnsOrNetwork -or -not $categories.SignatureOrExecutionPolicy -or -not $categories.NuGetTlsOrDownload -or -not $categories.AzureLoginOrTenant -or -not $categories.PasswordPolicy -or -not $categories.InvalidParameter -or $categories.NativeCodes.Count -ne 10) { throw 'Diagnostic category fixture failed.' }
    $bounded = & $project (('error ' * 150) + ((1..20 | ForEach-Object { 'exit code ' + $_ }) -join ';'))
    if ($bounded.FixedWords.Count -ne 100 -or @($bounded.FixedWords | Where-Object { $_ -cne 'error' }).Count -or $bounded.ExitCodes.Count -ne 16) { throw 'Fixed vocabulary or list ceiling fixture failed.' }
    $sameInstant = [datetimeoffset]::Parse('2026-01-01T00:00:00.0000000Z')
    if ($sameInstant -ne [datetimeoffset]::Parse('2026-01-01T00:00:00.0000000+00:00') -or $sameInstant -eq [datetimeoffset]::Parse('2026-01-01T00:00:00.0000001Z')) { throw 'Exact UTC creation-instant fixture failed.' }
    $windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $ps51 = 'NotAvailable'
    if (Test-Path -LiteralPath $windowsPowerShell) {
        $parseSource = '$tokens=$null; $syntax=$null; $source=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String([Console]::In.ReadToEnd().Trim())); $null=[Management.Automation.Language.Parser]::ParseInput($source,[ref]$tokens,[ref]$syntax); if($syntax.Count){exit 1}; exit 0'
        [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($source)) | & $windowsPowerShell -NoProfile -NonInteractive -EncodedCommand ([Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($parseSource)))
        if ($LASTEXITCODE -ne 0) { throw 'Windows PowerShell 5.1 source parsing failed.' }
        $ps51 = 'Passed'
    }
    [pscustomobject]@{ OfflineChecksPassed = $true; AssertionGroups = 8; WorkerAstBoundariesVerified = $true; ActualDiagnosticFixturesVerified = $true; WindowsPowerShell51Parser = $ps51; CloudCallsMade = $false; PrivateInputsRead = $false }
    return
}

[pscustomobject]@{
    SourceFunction = 'Get-LeafProfileExtensionProjectionSource'; WorkerRuntime = 'Windows PowerShell 5.1'; HostMode = 'ContractOnly'; RemoteExecutionImplemented = $false
    PacketFields = [ordered]@{ TenantId = 'GUID string (D, nonempty)'; SubscriptionId = 'GUID string (D, nonempty; matches VmId)'; VmId = 'Exact ARM VM ID string'; VmInstanceId = 'GUID string (D, nonempty)'; VmCreatedUtc = 'Exact ARM timeCreated UTC ISO8601 string'; Sku = 'Standard_D2s_v5'; Location = 'swedencentral'; ExpiresUtc = 'UTC ISO8601 string; future, at most 5 minutes'; Nonce = '32 lowercase hexadecimal characters' }
    PacketName = '32 lowercase hexadecimal characters'; PacketPath = 'HOME/data/leafit-nme-bootstrap/<PacketName>.json'; Transport = 'Existing Invoke-NmePrivateWorkerHttp; parent removes source before execution'
    Authentication = 'Azure application managed identity only'; NativeHttpRequests = 'One loopback identity GET and one exact ARM VM GET'; CloudCallsMade = $false; RawTextReturned = $false
}