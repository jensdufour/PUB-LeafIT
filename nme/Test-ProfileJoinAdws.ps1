#requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateSet('Inspect', 'CheckOnly')][string]$Mode = 'Inspect',
    [string]$ProbeMetadataBase64
)
$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'
$calls = @{ Native = 0; Network = 0 }
function GetHash([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { throw 'Stopped' }
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-', '') }
    finally { $algorithm.Dispose() }
}
function TestPacket([string]$Packet) {
    if ($Packet.Length -gt 2048 -or $Packet -cnotmatch '^[A-Za-z0-9+/]+={0,2}$') { throw 'Stopped' }
    $bytes = [Convert]::FromBase64String($Packet)
    if ($bytes.Length -gt 1024 -or [Convert]::ToBase64String($bytes) -cne $Packet) { throw 'Stopped' }
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    $metadata = ConvertFrom-Json -InputObject $text -ErrorAction Stop
    $keys = @('Nonce', 'ExpectedComputerSha256', 'ExpectedDomainSha256', 'Dc1IPv4', 'Dc2IPv4')
    if ($metadata -isnot [pscustomobject] -or @($metadata.PSObject.Properties).Count -ne 5 -or (ConvertTo-Json -InputObject $metadata -Depth 3 -Compress) -cne $text) { throw 'Stopped' }
    foreach ($property in $metadata.PSObject.Properties) { if ($property.Name -cnotin $keys -or $property.Value -isnot [string]) { throw 'Stopped' } }
    if ($metadata.Nonce -cnotmatch '^[a-f0-9]{32}$' -or $metadata.ExpectedComputerSha256 -cnotmatch '^[A-F0-9]{64}$' -or $metadata.ExpectedDomainSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'Stopped' }
    foreach ($name in @('Dc1IPv4', 'Dc2IPv4')) {
        $address = [Net.IPAddress]::None
        if (-not [Net.IPAddress]::TryParse($metadata.$name, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $address.ToString() -cne $metadata.$name) { throw 'Stopped' }
        $octets = $address.GetAddressBytes()
        if (-not ($octets[0] -eq 10 -or ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or ($octets[0] -eq 192 -and $octets[1] -eq 168))) { throw 'Stopped' }
    }
    if ($metadata.Dc1IPv4 -ceq $metadata.Dc2IPv4) { throw 'Stopped' }
    return $metadata
}
function TestMember($Member, $Metadata) {
    return ($Member.PartOfDomain -is [bool] -and $Member.PartOfDomain -and ($Member.DomainRole -is [uint16] -or $Member.DomainRole -is [int]) -and $Member.DomainRole -in @(1, 3) -and $Member.Name -is [string] -and $Member.Domain -is [string] -and (GetHash $Member.Name) -ceq $Metadata.ExpectedComputerSha256 -and (GetHash $Member.Domain) -ceq $Metadata.ExpectedDomainSha256)
}
function ReadMember { $calls.Native++; Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec 5 -ErrorAction Stop }
function ImportExistingAdModule {
    $calls.Native++
    if (@(Get-Module -Name ActiveDirectory).Count -eq 0 -and @(Get-Module -ListAvailable -Name ActiveDirectory).Count -eq 0) { return $false }
    try { $null = Import-Module -Name ActiveDirectory -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null; return $true } catch { return $false }
}
function ReadDefaultDomain { $calls.Native++; Get-ADDomain -ErrorAction Stop }
function TestSocket([string]$Address, [ValidateSet(389, 9389)][int]$Port) {
    $calls.Network++; $client = [Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetwork)
    try { $connection = $client.ConnectAsync([Net.IPAddress]::Parse($Address), $Port); if (-not $connection.Wait(3000)) { return $false }; return [bool]$client.Connected }
    catch { return $false }
    finally { $client.Dispose() }
}
function GetErrorKind($Failure) {
    $kind = $Failure.Exception.GetType().Name
    if ($kind -cin @('ADServerDownException', 'ADAuthenticationException', 'UnauthorizedAccessException', 'CommandNotFoundException')) { return $kind }; return 'Other'
}
function InvokeProbe([string]$Packet) {
    $result = [ordered]@{
        schemaVersion = 1; nonce = ('0' * 32); status = 'Stopped'; exactMemberDomainVerified = $false
        diagnostic = [ordered]@{ Dc1Ldap389 = $false; Dc1Adws9389 = $false; Dc2Ldap389 = $false; Dc2Adws9389 = $false; ActiveDirectoryModuleAvailable = $false; GetAdDomainDefaultSucceeded = $false; DefaultAdDomainErrorKind = 'None'; ExpectedDomainFromAdCmdletMatches = $false }
        ConfigurationWrites = 0; CredentialsRetrieved = $false; RawErrorsReturned = $false
    }
    try {
        $metadata = TestPacket $Packet; $result.nonce = $metadata.Nonce
        $member = ReadMember
        if (-not (TestMember $member $metadata)) { return $result }
        $result.exactMemberDomainVerified = $true
        foreach ($prefix in @('Dc1', 'Dc2')) {
            $result.diagnostic[$prefix + 'Ldap389'] = TestSocket $metadata.($prefix + 'IPv4') 389
            $result.diagnostic[$prefix + 'Adws9389'] = TestSocket $metadata.($prefix + 'IPv4') 9389
        }
        $result.diagnostic.ActiveDirectoryModuleAvailable = ImportExistingAdModule
        try {
            $domain = ReadDefaultDomain
            $result.diagnostic.GetAdDomainDefaultSucceeded = $true
            $result.diagnostic.ExpectedDomainFromAdCmdletMatches = ($domain.DNSRoot -is [string] -and -not [string]::IsNullOrWhiteSpace($domain.DNSRoot) -and (GetHash $domain.DNSRoot) -ceq $metadata.ExpectedDomainSha256)
        } catch { $result.diagnostic.DefaultAdDomainErrorKind = GetErrorKind $_ }
        $result.status = 'Inspected'
    } catch { $result.status = 'Stopped' } finally { $metadata = $member = $domain = $null; $Error.Clear() }
    return $result
}
function GetMarker($Result) {
    $line = 'LEAFIT_PROFILE_ADWS=' + (ConvertTo-Json -InputObject $Result -Depth 3 -Compress)
    if ([Text.Encoding]::UTF8.GetByteCount($line) -ge 2048) { throw 'Stopped' }
    return $line
}
function TestOffline {
    $checks = 0; $metadata = [ordered]@{ Nonce = ('a' * 32); ExpectedComputerSha256 = GetHash 'SYNTHETIC'; ExpectedDomainSha256 = GetHash 'example.invalid'; Dc1IPv4 = '10.0.0.4'; Dc2IPv4 = '172.16.0.5' }
    $json = ConvertTo-Json -InputObject $metadata -Compress; $packet = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
    $fixture = @{ Member = @{ Name = ' Synthetic '; Domain = 'EXAMPLE.INVALID'; PartOfDomain = $true; DomainRole = 3 }; Reads = 0; Ports = 0; Fail = $false }
    function ReadMember { $fixture.Reads++; return $fixture.Member }
    function ImportExistingAdModule { $fixture.Reads++; return $true }
    function ReadDefaultDomain { $fixture.Reads++; if ($fixture.Fail) { throw [UnauthorizedAccessException]::new('SYNTHETIC_ERROR_TEXT') }; return @{ DNSRoot = ' example.invalid ' } }
    function TestSocket([string]$Address, [int]$Port) { if ($Address -cnotin @($metadata.Dc1IPv4, $metadata.Dc2IPv4) -or $Port -notin @(389, 9389)) { throw 'OfflineAssertionFailed' }; $fixture.Ports++; return ($Port -eq 389) }
    $result = InvokeProbe $packet
    if ($result.status -cne 'Inspected' -or -not $result.exactMemberDomainVerified -or -not $result.diagnostic.GetAdDomainDefaultSucceeded -or -not $result.diagnostic.ExpectedDomainFromAdCmdletMatches -or $fixture.Reads -ne 3 -or $fixture.Ports -ne 4 -or -not $result.diagnostic.Dc1Ldap389 -or $result.diagnostic.Dc1Adws9389 -or -not $result.diagnostic.Dc2Ldap389 -or $result.diagnostic.Dc2Adws9389) { throw 'OfflineAssertionFailed' }; $checks++
    foreach ($field in @('Domain', 'Name', 'DomainRole')) {
        $original = $fixture.Member[$field]; $fixture.Member[$field] = if ($field -ceq 'DomainRole') { 4 } else { 'different.invalid' }; $fixture.Reads = 0; $fixture.Ports = 0
        $result = InvokeProbe $packet
        if ($result.status -cne 'Stopped' -or $result.exactMemberDomainVerified -or $fixture.Reads -ne 1 -or $fixture.Ports) { throw 'OfflineAssertionFailed' }; $fixture.Member[$field] = $original; $checks++
    }
    $extra = [ordered]@{}; foreach ($key in $metadata.Keys) { $extra[$key] = $metadata[$key] }; $extra.Extra = $false
    foreach ($text in @((ConvertTo-Json -InputObject $extra -Compress), ('[' + $json + ']'), $json.Replace(('"Nonce":"' + $metadata.Nonce + '"'), '"Nonce":123'), ($json + "`n"))) {
        $fixture.Reads = 0; $fixture.Ports = 0; $result = InvokeProbe ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
        if ($result.status -cne 'Stopped' -or $fixture.Reads -or $fixture.Ports) { throw 'OfflineAssertionFailed' }
    }; $checks++
    foreach ($address in @('203.0.113.5', $metadata.Dc1IPv4)) {
        $text = $json.Replace($metadata.Dc2IPv4, $address); $result = InvokeProbe ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
        if ($result.status -cne 'Stopped' -or $fixture.Reads -or $fixture.Ports) { throw 'OfflineAssertionFailed' }
    }; $checks++
    $fixture.Fail = $true; $result = InvokeProbe $packet; $marker = GetMarker $result; $parsed = ConvertFrom-Json -InputObject $marker.Substring(20)
    foreach ($key in $parsed.diagnostic.PSObject.Properties.Name) { if ($key -cne 'DefaultAdDomainErrorKind' -and $parsed.diagnostic.$key -isnot [bool]) { throw 'OfflineAssertionFailed' } }
    if ($parsed.status -cne 'Inspected' -or $parsed.diagnostic.DefaultAdDomainErrorKind -cne 'UnauthorizedAccessException' -or $parsed.diagnostic.GetAdDomainDefaultSucceeded -or $parsed.schemaVersion -ne 1 -or $parsed.ConfigurationWrites -ne 0 -or $parsed.CredentialsRetrieved -isnot [bool] -or $parsed.CredentialsRetrieved -or $parsed.RawErrorsReturned -isnot [bool] -or $parsed.RawErrorsReturned -or $marker.Contains('SYNTHETIC_ERROR_TEXT')) { throw 'OfflineAssertionFailed' }
    foreach ($value in @($metadata.ExpectedComputerSha256, $metadata.ExpectedDomainSha256, $metadata.Dc1IPv4, $metadata.Dc2IPv4)) { if ($marker.Contains($value)) { throw 'OfflineAssertionFailed' } }
    $result.nonce = 'x' * 2048; $rejected = $false; try { $null = GetMarker $result } catch { $rejected = $true }; if (-not $rejected) { throw 'OfflineAssertionFailed' }; $checks++
    if ($checks -ne 7 -or $calls.Native -or $calls.Network -or ([IO.File]::ReadAllLines($PSCommandPath)).Length -gt 130) { throw 'OfflineAssertionFailed' }
    return [pscustomobject]@{ OfflineChecksPassed = $true; Checks = $checks; NativeCalls = $calls.Native; NetworkCalls = $calls.Network; PrivateInputsRead = $false }
}
try {
    if ($Mode -eq 'CheckOnly') { TestOffline } else { GetMarker (InvokeProbe $ProbeMetadataBase64) }
} catch {
    if ($Mode -eq 'CheckOnly') { throw 'OfflineChecksFailed' }; GetMarker (InvokeProbe '')
} finally { $ProbeMetadataBase64 = $null; $Error.Clear() }