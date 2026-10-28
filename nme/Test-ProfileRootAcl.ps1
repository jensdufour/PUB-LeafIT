#requires -Version 5.1
<#
.SYNOPSIS
Provides a bounded, keyless private-worker root ACL inspection source.
.DESCRIPTION
No permission, directory, file-content or configuration writer is implemented.
Preflight checks only the exact private endpoint. Inspect uses the worker's native
managed identity for root directory properties and its security descriptor only.
Raw descriptors, opaque permission references and tokens never leave the worker.
#>
[CmdletBinding()]
param([switch]$CheckOnly)

function Get-LeafProfileRootAclWorkerSource {
    return @'
param([string]$PacketName)
$ErrorActionPreference = 'Stop'
$ProgressPreference = $VerbosePreference = $DebugPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'
function ConvertTo-LeafProfileRootAclProjection {
    param([string]$Sddl, [string]$DomainSid, [string]$PilotSidSha256)
    function GetPrincipalProjection {
        param($Sid)
        if ($null -eq $Sid) { return @{ Class = 'Unset'; Sha256 = $null } }
        $text = [string]$Sid.Value
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text.Trim().ToLowerInvariant()))).Replace('-', '') } finally { $sha.Dispose() }
        $kind = switch ($text) {
            'S-1-3-0' { 'CreatorOwner'; break }
            'S-1-5-18' { 'System'; break }
            'S-1-5-11' { 'AuthenticatedUsers'; break }
            'S-1-1-0' { 'Everyone'; break }
            'S-1-5-32-544' { 'BuiltinAdministrators'; break }
            'S-1-5-32-545' { 'BuiltinUsers'; break }
            default { if ($hash -ceq $PilotSidSha256) { 'ExactPilotGroup' } elseif ($text -ceq ($DomainSid + '-512')) { 'DomainAdministrators' } elseif ($text -ceq ($DomainSid + '-513')) { 'DomainUsers' } else { 'OtherSid' } }
        }
        return @{ Class = $kind; Sha256 = $hash }
    }
    if ([string]::IsNullOrWhiteSpace($Sddl) -or [Text.Encoding]::UTF8.GetByteCount($Sddl) -gt 65536 -or $DomainSid -cnotmatch '^S-1-5-21-\d+-\d+-\d+$' -or $PilotSidSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'DescriptorRejected' }
    $descriptor = [Security.AccessControl.RawSecurityDescriptor]::new($Sddl)
    if ($null -eq $descriptor.DiscretionaryAcl -or $descriptor.DiscretionaryAcl.Count -gt 64) { throw 'BoundedDaclRequired' }
    $aces = @()
    foreach ($ace in $descriptor.DiscretionaryAcl) {
        if ($ace -isnot [Security.AccessControl.CommonAce] -or $ace.IsCallback -or $ace.AceQualifier -notin @([Security.AccessControl.AceQualifier]::AccessAllowed, [Security.AccessControl.AceQualifier]::AccessDenied)) { throw 'UnsupportedAceRejected' }
        $principal = GetPrincipalProjection $ace.SecurityIdentifier
        $aces += [ordered]@{ Type = [string]$ace.AceQualifier; PrincipalClass = $principal.Class; PrincipalSha256 = $principal.Sha256; AccessMask = [int]$ace.AccessMask; AceFlags = [int]$ace.AceFlags }
    }
    $owner = GetPrincipalProjection $descriptor.Owner; $group = GetPrincipalProjection $descriptor.Group
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Sddl))).Replace('-', '') } finally { $sha.Dispose() }
    return [ordered]@{ SddlSha256 = $hash; Owner = $owner; Group = $group; DaclProtected = [bool]($descriptor.ControlFlags -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected); AceCount = $aces.Count; Aces = $aces; RawSddlReturned = $false; FileContentsRead = $false }
}
function ReadRootWorkerSetting {
    param([string]$Name)
    foreach ($key in @($Name, ('APPSETTING_' + $Name), $Name.Replace(':', '__'), ('APPSETTING_' + $Name.Replace(':', '__')))) {
        $value = [Environment]::GetEnvironmentVariable($key)
        if ($value) { return $value }
    }
    return $null
}
$packetPath = $identityHeaders = $fileHeaders = $client = $null
$result = [ordered]@{ schemaVersion = 1; Status = 'Stopped'; Nonce = $null; Reason = 'InvalidPacket'; PrivateDnsVerified = $false; PrivateHttpsVerified = $false; FileMetadataRequests = 0; RootAcl = $null; CredentialsReturned = $false; FileContentsRead = $false; ConfigurationWrites = 0 }
try {
    if ($PacketName -cnotmatch '^[a-f0-9]{32}$') { throw 'Rejected' }
    $packetPath = [IO.Path]::Combine($env:HOME, 'data', 'leafit-nme-bootstrap', ($PacketName + '.json'))
    try { $packetText = [IO.File]::ReadAllText($packetPath) } finally { [IO.File]::Delete($packetPath) }
    if ([Text.Encoding]::UTF8.GetByteCount($packetText) -gt 8192) { throw 'Rejected' }
    $packet = ConvertFrom-Json -InputObject $packetText
    $keys = @('Mode', 'TenantId', 'WorkerSiteName', 'AccountName', 'ShareName', 'ExpectedPrivateIp', 'DomainSid', 'PilotSidSha256', 'Nonce', 'ExpiresUtc')
    if ($packet -isnot [pscustomobject] -or @($packet.PSObject.Properties).Count -ne $keys.Count -or @($packet.PSObject.Properties | Where-Object { $_.Name -cnotin $keys -or $_.Value -isnot [string] }).Count) { throw 'Rejected' }
    $tenantGuid = [guid]::Empty; $expires = [datetimeoffset]::MinValue; $address = $null
    if ($packet.Mode -cnotin @('Preflight', 'Inspect') -or -not [guid]::TryParseExact($packet.TenantId, 'D', [ref]$tenantGuid) -or $tenantGuid -eq [guid]::Empty -or $packet.TenantId -ine (ReadRootWorkerSetting 'Deployment:TenantId') -or $packet.WorkerSiteName -cnotmatch '^[a-z0-9][a-z0-9-]{0,59}$' -or $packet.WorkerSiteName -ine $env:WEBSITE_SITE_NAME -or $packet.AccountName -cnotmatch '^[a-z0-9]{3,24}$' -or $packet.ShareName -cne 'profiles' -or $packet.DomainSid -cnotmatch '^S-1-5-21-\d+-\d+-\d+$' -or $packet.PilotSidSha256 -cnotmatch '^[A-F0-9]{64}$' -or $packet.Nonce -cnotmatch '^[a-f0-9]{32}$' -or -not [datetimeoffset]::TryParse($packet.ExpiresUtc, [ref]$expires) -or $expires -le [datetimeoffset]::UtcNow -or $expires -gt [datetimeoffset]::UtcNow.AddMinutes(5) -or -not [Net.IPAddress]::TryParse($packet.ExpectedPrivateIp, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $packet.ExpectedPrivateIp -cnotmatch '^(10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)') { throw 'Rejected' }
    $result.Nonce = $packet.Nonce; $result.Reason = 'PrivateDnsMismatch'
    $hostName = $packet.AccountName + '.file.core.windows.net'
    $addresses = @([Net.Dns]::GetHostAddresses($hostName))
    if ($addresses.Count -ne 1 -or $addresses[0].ToString() -cne $packet.ExpectedPrivateIp) { throw 'Rejected' }
    $result.PrivateDnsVerified = $true; $result.Reason = 'PrivateHttpsUnavailable'
    $client = [Net.Sockets.TcpClient]::new()
    $pending = $client.BeginConnect($packet.ExpectedPrivateIp, 443, $null, $null)
    try { if (-not $pending.AsyncWaitHandle.WaitOne(5000)) { throw 'Rejected' }; $client.EndConnect($pending) } finally { $pending.AsyncWaitHandle.Close(); $client.Dispose(); $client = $null }
    $result.PrivateHttpsVerified = $true
    if ($packet.Mode -ceq 'Preflight') { $result.Status = 'PreflightReady'; $result.Reason = $null }
    else {
        $result.Reason = 'InvalidNativeIdentityEndpoint'; $identityEndpoint = $null
        if (-not [uri]::TryCreate($env:IDENTITY_ENDPOINT, [UriKind]::Absolute, [ref]$identityEndpoint) -or $identityEndpoint.Scheme -cne 'http' -or $identityEndpoint.Host -notin @('127.0.0.1', 'localhost') -or $identityEndpoint.Query -or $identityEndpoint.Fragment -or $identityEndpoint.UserInfo -or [string]::IsNullOrWhiteSpace($env:IDENTITY_HEADER)) { throw 'Rejected' }
        $identityUri = $identityEndpoint.AbsoluteUri + '?api-version=2019-08-01&resource=' + [uri]::EscapeDataString('https://storage.azure.com/')
        $identityHeaders = @{ 'X-IDENTITY-HEADER' = $env:IDENTITY_HEADER }
        $result.Reason = 'NativeIdentityRequestFailed'
        $identityResponse = Invoke-WebRequest -Uri $identityUri -Method GET -Headers $identityHeaders -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop
        $identity = ConvertFrom-Json -InputObject $identityResponse.Content
        $seconds = [long]0
        if ($identityResponse.StatusCode -ne 200 -or $identity.resource -cne 'https://storage.azure.com/' -or [string]::IsNullOrWhiteSpace($identity.access_token) -or -not [long]::TryParse([string]$identity.expires_on, [ref]$seconds) -or [datetimeoffset]::FromUnixTimeSeconds($seconds) -le [datetimeoffset]::UtcNow.AddSeconds(90) -or $expires -le [datetimeoffset]::UtcNow) { throw 'Rejected' }
        $fileHeaders = @{ Authorization = 'Bearer ' + $identity.access_token; 'x-ms-version' = '2024-11-04'; 'x-ms-date' = [datetime]::UtcNow.ToString('R'); 'x-ms-file-request-intent' = 'backup' }
        $shareUrl = 'https://' + $hostName + '/' + $packet.ShareName
        $result.Reason = 'RootMetadataReadFailed'; $result.FileMetadataRequests = 1
        $rootResponse = Invoke-WebRequest -Uri ($shareUrl + '?restype=directory') -Method HEAD -Headers $fileHeaders -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop
        $permissionReference = [string]$rootResponse.Headers['x-ms-file-permission-key']
        if ($rootResponse.StatusCode -ne 200 -or [string]::IsNullOrWhiteSpace($permissionReference) -or $permissionReference.Length -gt 2048 -or $permissionReference -match '[\r\n]' -or $expires -le [datetimeoffset]::UtcNow) { throw 'Rejected' }
        $fileHeaders['x-ms-file-permission-key'] = $permissionReference
        $fileHeaders['x-ms-file-permission-format'] = 'sddl'
        $result.Reason = 'RootDescriptorReadFailed'; $result.FileMetadataRequests = 2
        $permissionResponse = Invoke-WebRequest -Uri ($shareUrl + '?restype=share&comp=filepermission') -Method GET -Headers $fileHeaders -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop
        if ($permissionResponse.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetByteCount($permissionResponse.Content) -gt 98304) { throw 'Rejected' }
        $permission = ConvertFrom-Json -InputObject $permissionResponse.Content
        if ($permission.format -cne 'sddl' -or $permission.permission -isnot [string]) { throw 'Rejected' }
        $result.Reason = 'RootDescriptorProjectionFailed'
        $result.RootAcl = ConvertTo-LeafProfileRootAclProjection $permission.permission $packet.DomainSid $packet.PilotSidSha256
        $result.Status = 'Inspected'; $result.Reason = $null
    }
} catch {
    $result.Status = 'Stopped'; $result.RootAcl = $null
} finally {
    if ($client) { $client.Dispose() }
    if ($identityHeaders) { $identityHeaders.Clear() }; if ($fileHeaders) { $fileHeaders.Clear() }
    try { if ($packetPath) { [IO.File]::Delete($packetPath) } } catch { $result.Status = 'Stopped'; $result.Reason = 'PacketCleanupFailed'; $result.RootAcl = $null }
    $packetText = $packet = $identity = $identityResponse = $rootResponse = $permissionReference = $permissionResponse = $permission = $identityHeaders = $fileHeaders = $identityUri = $shareUrl = $packetPath = $PacketName = $null
    $Error.Clear()
}
$result | ConvertTo-Json -Depth 8 -Compress
'@
}

if ($CheckOnly) {
    $source = Get-LeafProfileRootAclWorkerSource
    $tokens = $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$parseErrors)
    $projection = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'ConvertTo-LeafProfileRootAclProjection' }, $false))
    $requests = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-WebRequest' }, $true))
    if ($parseErrors.Count -or $projection.Count -ne 1 -or $requests.Count -ne 3 -or @($requests | Where-Object { $_.Extent.Text -notmatch '-Method (GET|HEAD)' -or $_.Extent.Text -notmatch '-MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop' }).Count -or $source -match 'Get-AzStorageAccountKey|SharedKey |generate-sas|listkeys|Set-Acl|takeown|net use|Start-Sleep') { throw 'WorkerReadOnlyBoundaryRejected' }
    $project = $projection[0].Body.GetScriptBlock()
    $sddl = 'O:BAG:BAD:P(A;OICI;FA;;;BA)(A;OICIIO;0x1301bf;;;CO)(A;;0x1301bf;;;S-1-5-21-1-2-3-1000)'
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $pilotHash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes('s-1-5-21-1-2-3-1000'))).Replace('-', '') } finally { $sha.Dispose() }
    $result = & $project $sddl 'S-1-5-21-1-2-3' $pilotHash
    if ($result.AceCount -ne 3 -or -not $result.DaclProtected -or $result.Aces[0].PrincipalClass -cne 'BuiltinAdministrators' -or $result.Aces[1].PrincipalClass -cne 'CreatorOwner' -or $result.Aces[2].PrincipalClass -cne 'ExactPilotGroup' -or $result.Aces[2].AceFlags -ne 0 -or $result.RawSddlReturned -or $result.FileContentsRead -or (ConvertTo-Json -InputObject $result -Depth 8 -Compress) -match 'S-1-5-21|O:BAG:') { throw 'RootAclProjectionFixtureRejected' }
    $checks = 2
    foreach ($invalid in @('', 'not-an-sddl', 'O:BAG:BA', ('x' * 65537))) { $rejected = $false; try { $null = & $project $invalid 'S-1-5-21-1-2-3' $pilotHash } catch { $rejected = $true }; if (-not $rejected) { throw 'InvalidDescriptorAccepted' }; $checks++ }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $checks; PrivateInputsRead = $false; WorkerRequests = 0; ConfigurationWrites = 0; RawDescriptorsReturned = $false }
} else {
    [pscustomobject]@{ Status = 'ContractOnly'; Modes = @('Preflight', 'Inspect'); StorageMetadataRequestLimit = 2; ConfigurationWrites = 0; RawDescriptorsReturned = $false }
}