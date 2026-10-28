#requires -Version 5.1
<#
.SYNOPSIS
Builds the read-only PS5.1 member-local root ACL inspection source.
.DESCRIPTION
The guest checks exact non-DC machine/domain hashes and private DNS/TCP 443.
Only its own object-ID-selected managed identity is used. It never writes ACLs,
reads file contents, mounts SMB, receives credentials or changes configuration.
#>
[CmdletBinding()]
param([switch]$CheckOnly)

function Get-LeafRootAclMemberSource {
    param([string]$ProjectionSource)
    $tokens = $errors = $null
    $projectionAst = [Management.Automation.Language.Parser]::ParseInput($ProjectionSource, [ref]$tokens, [ref]$errors)
    $functions = @($projectionAst.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'ConvertTo-LeafProfileRootAclProjection' }, $false))
    if ($errors.Count -or $functions.Count -ne 1 -or $projectionAst.EndBlock.Statements.Count -ne 1) { throw 'ExactExistingAclProjectionRequired' }
    return (@'
param([string]$InspectionMetadataBase64)
$ErrorActionPreference = 'Stop'
$ProgressPreference = $VerbosePreference = $DebugPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'
'@ + "`n" + $ProjectionSource + "`n" + @'
function GetMemberIdentityHash {
    param([string]$Text)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant()))).Replace('-', '') } finally { $sha.Dispose() }
}
function ConvertFromMemberPacketJson {
    param([string]$Text)
    $parameters = @{ InputObject = $Text; ErrorAction = 'Stop' }
    if ((Get-Command ConvertFrom-Json).Parameters.ContainsKey('DateKind')) { $parameters.DateKind = 'String' }
    ConvertFrom-Json @parameters
}
function AssertMemberPacket {
    param($Packet)
    $keys = @('Mode', 'ComputerSha256', 'DomainSha256', 'AccountName', 'ShareName', 'PrivateIp', 'DomainSid', 'PilotSidSha256', 'PrincipalId', 'Nonce', 'ExpiresUtc')
    if ($Packet -isnot [pscustomobject] -or @($Packet.PSObject.Properties).Count -ne $keys.Count -or @($Packet.PSObject.Properties | Where-Object { $_.Name -cnotin $keys -or $_.Value -isnot [string] }).Count) { throw 'InvalidPacket' }
    $principal = [guid]::Empty; $expires = [datetimeoffset]::MinValue; $address = $null
    $validPrincipal = ($Packet.Mode -ceq 'Preflight' -and $Packet.PrincipalId -ceq 'PendingIdentityCreation') -or ($Packet.Mode -ceq 'Inspect' -and [guid]::TryParseExact($Packet.PrincipalId, 'D', [ref]$principal) -and $principal -ne [guid]::Empty)
    if ($Packet.Mode -cnotin @('Preflight', 'Inspect') -or $Packet.ComputerSha256 -cnotmatch '^[A-F0-9]{64}$' -or $Packet.DomainSha256 -cnotmatch '^[A-F0-9]{64}$' -or $Packet.PilotSidSha256 -cnotmatch '^[A-F0-9]{64}$' -or $Packet.AccountName -cnotmatch '^[a-z0-9]{3,24}$' -or $Packet.ShareName -cne 'profiles' -or $Packet.DomainSid -cnotmatch '^S-1-5-21-\d+-\d+-\d+$' -or $Packet.Nonce -cnotmatch '^[a-f0-9]{32}$' -or -not $validPrincipal -or $Packet.ExpiresUtc -cnotmatch '(?:Z|\+00:00)$' -or -not [datetimeoffset]::TryParse($Packet.ExpiresUtc, [ref]$expires) -or $expires -le [datetimeoffset]::UtcNow -or $expires -gt [datetimeoffset]::UtcNow.AddMinutes(10) -or -not [Net.IPAddress]::TryParse($Packet.PrivateIp, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $Packet.PrivateIp -cnotmatch '^(10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)') { throw 'InvalidPacket' }
}
$result = [ordered]@{ schemaVersion = 1; Status = 'Stopped'; Nonce = $null; Reason = 'InvalidPacket'; ExactMemberDomainVerified = $false; PrivateDnsVerified = $false; PrivateHttpsVerified = $false; FileMetadataRequests = 0; RootAcl = $null; CredentialsReturned = $false; FileContentsRead = $false; ConfigurationWrites = 0 }
$identityHeaders = $fileHeaders = $client = $null
try {
    if ([string]::IsNullOrWhiteSpace($InspectionMetadataBase64) -or $InspectionMetadataBase64.Length -gt 8192) { throw 'Rejected' }
    $packetText = [Text.UTF8Encoding]::new($false, $true).GetString([Convert]::FromBase64String($InspectionMetadataBase64))
    $packet = ConvertFromMemberPacketJson $packetText
    AssertMemberPacket $packet
    $result.Nonce = $packet.Nonce; $result.Reason = 'ExactMemberDomainMismatch'
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec 5 -ErrorAction Stop
    if (@($computer).Count -ne 1 -or $computer.PartOfDomain -ne $true -or $computer.DomainRole -notin @(1, 3) -or (GetMemberIdentityHash ([string]$computer.Name)) -cne $packet.ComputerSha256 -or (GetMemberIdentityHash ([string]$computer.Domain)) -cne $packet.DomainSha256) { throw 'Rejected' }
    $result.ExactMemberDomainVerified = $true; $result.Reason = 'PrivateDnsMismatch'
    $hostName = $packet.AccountName + '.file.core.windows.net'
    $addresses = @([Net.Dns]::GetHostAddresses($hostName))
    if ($addresses.Count -ne 1 -or $addresses[0].ToString() -cne $packet.PrivateIp) { throw 'Rejected' }
    $result.PrivateDnsVerified = $true; $result.Reason = 'PrivateHttpsUnavailable'
    $client = [Net.Sockets.TcpClient]::new(); $pending = $client.BeginConnect($packet.PrivateIp, 443, $null, $null)
    try { if (-not $pending.AsyncWaitHandle.WaitOne(5000)) { throw 'Rejected' }; $client.EndConnect($pending) } finally { $pending.AsyncWaitHandle.Close(); $client.Dispose(); $client = $null }
    $result.PrivateHttpsVerified = $true
    if ($packet.Mode -ceq 'Preflight') { $result.Status = 'PreflightReady'; $result.Reason = $null }
    else {
        $result.Reason = 'NativeMemberIdentityUnavailable'
        $identityUri = 'http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=' + [uri]::EscapeDataString('https://storage.azure.com/') + '&object_id=' + $packet.PrincipalId
        $identityHeaders = @{ Metadata = 'true' }
        $identityResponse = Invoke-WebRequest -Uri $identityUri -Method GET -Headers $identityHeaders -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 20 -ErrorAction Stop
        $identity = ConvertFrom-Json -InputObject $identityResponse.Content
        $seconds = [long]0
        if ($identityResponse.StatusCode -ne 200 -or $identity.resource -cne 'https://storage.azure.com/' -or [string]::IsNullOrWhiteSpace($identity.access_token) -or -not [long]::TryParse([string]$identity.expires_on, [ref]$seconds) -or [datetimeoffset]::FromUnixTimeSeconds($seconds) -le [datetimeoffset]::UtcNow.AddSeconds(90) -or [datetimeoffset]::Parse($packet.ExpiresUtc) -le [datetimeoffset]::UtcNow) { throw 'Rejected' }
        $fileHeaders = @{ Authorization = 'Bearer ' + $identity.access_token; 'x-ms-version' = '2024-11-04'; 'x-ms-date' = [datetime]::UtcNow.ToString('R'); 'x-ms-file-request-intent' = 'backup' }
        $shareUrl = 'https://' + $hostName + '/' + $packet.ShareName
        $result.Reason = 'RootMetadataReadFailed'; $result.FileMetadataRequests = 1
        $rootResponse = Invoke-WebRequest -Uri ($shareUrl + '?restype=directory') -Method HEAD -Headers $fileHeaders -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop
        $reference = [string]$rootResponse.Headers['x-ms-file-permission-key']
        if ($rootResponse.StatusCode -ne 200 -or [string]::IsNullOrWhiteSpace($reference) -or $reference.Length -gt 2048 -or $reference -match '[\r\n]') { throw 'Rejected' }
        $fileHeaders['x-ms-file-permission-key'] = $reference; $fileHeaders['x-ms-file-permission-format'] = 'sddl'
        $result.Reason = 'RootDescriptorReadFailed'; $result.FileMetadataRequests = 2
        $descriptorResponse = Invoke-WebRequest -Uri ($shareUrl + '?restype=share&comp=filepermission') -Method GET -Headers $fileHeaders -UseBasicParsing -MaximumRedirection 0 -TimeoutSec 30 -ErrorAction Stop
        if ($descriptorResponse.StatusCode -ne 200 -or [Text.Encoding]::UTF8.GetByteCount($descriptorResponse.Content) -gt 98304) { throw 'Rejected' }
        $descriptor = ConvertFrom-Json -InputObject $descriptorResponse.Content
        if ($descriptor.format -cne 'sddl' -or $descriptor.permission -isnot [string]) { throw 'Rejected' }
        $result.Reason = 'RootDescriptorProjectionFailed'
        $result.RootAcl = ConvertTo-LeafProfileRootAclProjection $descriptor.permission $packet.DomainSid $packet.PilotSidSha256
        $result.Status = 'Inspected'; $result.Reason = $null
    }
} catch { $result.Status = 'Stopped'; $result.RootAcl = $null }
finally {
    if ($client) { $client.Dispose() }; if ($identityHeaders) { $identityHeaders.Clear() }; if ($fileHeaders) { $fileHeaders.Clear() }
    $packet = $packetText = $InspectionMetadataBase64 = $identity = $identityResponse = $identityUri = $identityHeaders = $fileHeaders = $rootResponse = $reference = $descriptor = $descriptorResponse = $shareUrl = $null
    $Error.Clear()
}
'LEAFIT_MEMBER_ROOT_ACL=' + (ConvertTo-Json -InputObject $result -Depth 8 -Compress)
'@)
}

if ($CheckOnly) {
    $root = Split-Path $PSScriptRoot -Parent
    $tokens = $syntax = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'nme/Test-ProfileRootAcl.ps1'), [ref]$tokens, [ref]$syntax)
    $getter = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileRootAclWorkerSource' }, $false))
    if ($syntax.Count -or $getter.Count -ne 1) { throw 'OriginalProjectionGetterRequired' }; . ([scriptblock]::Create($getter[0].Extent.Text))
    $projectionAst = [Management.Automation.Language.Parser]::ParseInput((Get-LeafProfileRootAclWorkerSource), [ref]$tokens, [ref]$syntax)
    $projection = @($projectionAst.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'ConvertTo-LeafProfileRootAclProjection' }, $false))
    if ($syntax.Count -or $projection.Count -ne 1) { throw 'OriginalProjectionRequired' }
    $source = Get-LeafRootAclMemberSource $projection[0].Extent.Text
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$syntax)
    $requests = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-WebRequest' }, $true))
    if ($syntax.Count -or $requests.Count -ne 3 -or @($requests | Where-Object { $_.Extent.Text -notmatch '-Method (GET|HEAD)' -or $_.Extent.Text -notmatch '-MaximumRedirection 0' }).Count -or $source -match 'Get-AzStorageAccountKey|SharedKey |generate-sas|listkeys|Set-Acl|takeown|net use|Start-Sleep') { throw 'ReadOnlyMemberBoundaryRejected' }
    $packetFunction = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'AssertMemberPacket' }, $false))
    $packetCheck = $packetFunction[0].Body.GetScriptBlock()
    $packetParser = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'ConvertFromMemberPacketJson' }, $false))
    . ([scriptblock]::Create($packetParser[0].Extent.Text))
    $packet = [pscustomobject]@{ Mode = 'Inspect'; ComputerSha256 = 'A' * 64; DomainSha256 = 'B' * 64; AccountName = 'stfixture'; ShareName = 'profiles'; PrivateIp = '10.0.0.4'; DomainSid = 'S-1-5-21-1-2-3'; PilotSidSha256 = 'C' * 64; PrincipalId = '00000000-0000-0000-0000-000000000003'; Nonce = 'a' * 32; ExpiresUtc = [datetimeoffset]::UtcNow.AddMinutes(3).ToString('o') }
    & $packetCheck $packet
    $preflight = ConvertFromMemberPacketJson (ConvertTo-Json -InputObject $packet -Compress)
    $preflight.Mode = 'Preflight'; $preflight.PrincipalId = 'PendingIdentityCreation'
    & $packetCheck $preflight
    $checks = 3
    foreach ($case in @('Mode', 'Principal', 'PublicIp', 'Expired', 'Share', 'ExtraField')) {
        $copy = ConvertFromMemberPacketJson (ConvertTo-Json -InputObject $packet -Compress)
        switch ($case) { Mode { $copy.Mode = 'Write' }; Principal { $copy.PrincipalId = 'not-a-guid' }; PublicIp { $copy.PrivateIp = '192.0.2.1' }; Expired { $copy.ExpiresUtc = [datetimeoffset]::UtcNow.AddMinutes(-1).ToString('o') }; Share { $copy.ShareName = 'other' }; ExtraField { $copy | Add-Member -NotePropertyName Extra -NotePropertyValue 'fixture' } }
        $rejected = $false; try { & $packetCheck $copy } catch { $rejected = $true }; if (-not $rejected) { throw 'InvalidMemberPacketAccepted' }; $checks++
    }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = $checks; ActualComposedSourceParsed = $true; PrivateInputsRead = $false; GuestRequests = 0; ConfigurationWrites = 0 }
} else { [pscustomobject]@{ Status = 'ContractOnly'; GuestRequestModes = @('Preflight', 'Inspect'); FileMetadataRequestLimit = 2; ConfigurationWrites = 0 } }