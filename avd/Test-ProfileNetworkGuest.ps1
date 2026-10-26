#requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param(
    [ValidateSet('Inspect', 'CheckOnly')][string]$Mode = 'Inspect',
    [string]$ProbeMetadataBase64
)

$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'

function Get-LeafProfileGuestHash {
    param([string]$Text)
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-', '') }
    finally { $algorithm.Dispose() }
}

function Test-LeafProfileGuestPrivateIpv4 {
    param([string]$Text)
    $address = [Net.IPAddress]::None
    if (-not [Net.IPAddress]::TryParse($Text, [ref]$address) -or $address.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork -or $address.ToString() -cne $Text) { return $false }
    $octets = $address.GetAddressBytes()
    return ($octets[0] -eq 10 -or ($octets[0] -eq 172 -and $octets[1] -ge 16 -and $octets[1] -le 31) -or ($octets[0] -eq 192 -and $octets[1] -eq 168))
}

function Read-LeafProfileProbeMetadata {
    param([string]$Base64)
    if ($Base64.Length -gt 2048 -or $Base64 -cnotmatch '^[A-Za-z0-9+/]+={0,2}$') { throw 'InvalidMetadata' }
    $bytes = [Convert]::FromBase64String($Base64)
    if ($bytes.Length -gt 1024 -or [Convert]::ToBase64String($bytes) -cne $Base64) { throw 'InvalidMetadata' }
    $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    $metadata = ConvertFrom-Json -InputObject $text -ErrorAction Stop
    $keys = @('nonce', 'expectedComputerSha256', 'expectedDomainSha256', 'fileHostName', 'expectedPrivateIpv4')
    if ($metadata -isnot [pscustomobject] -or @($metadata.PSObject.Properties).Count -ne $keys.Count -or (ConvertTo-Json -InputObject $metadata -Depth 3 -Compress) -cne $text) { throw 'InvalidMetadata' }
    foreach ($property in $metadata.PSObject.Properties) {
        if ($property.Name -cnotin $keys -or $property.Value -isnot [string]) { throw 'InvalidMetadata' }
    }
    if ($metadata.nonce -cnotmatch '^[a-f0-9]{32}$' -or $metadata.expectedComputerSha256 -cnotmatch '^[A-F0-9]{64}$' -or $metadata.expectedDomainSha256 -cnotmatch '^[A-F0-9]{64}$' -or $metadata.fileHostName -cnotmatch '^stavdprofilesswc[0-9]{1,3}\.file\.core\.windows\.net$' -or -not (Test-LeafProfileGuestPrivateIpv4 $metadata.expectedPrivateIpv4)) { throw 'InvalidMetadata' }
    return $metadata
}

function Read-LeafProfileGuestMember {
    $system = Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec 5 -ErrorAction Stop
    return @{ computerName = $env:COMPUTERNAME; domain = $system.Domain; partOfDomain = $system.PartOfDomain; domainRole = $system.DomainRole }
}

function Resolve-LeafProfileGuestDns {
    param([string]$HostName)
    Resolve-DnsName -Name $HostName -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop
}

function Test-LeafProfileGuestTcp {
    param([string]$Address)
    $client = [Net.Sockets.TcpClient]::new()
    try {
        $connection = $client.ConnectAsync($Address, 445)
        if (-not $connection.Wait(5000)) { return $false }
        return $client.Connected
    } finally { $client.Dispose() }
}

function Invoke-LeafProfileGuestProbe {
    param([string]$Base64)
    $result = [ordered]@{
        nonce = ('0' * 32); status = 'MetadataRejected'; stage = 'Metadata'; reason = 'InvalidMetadata'; errorType = 'Validation'
        dnsQuerySucceeded = $false; dnsAddressCount = 0; dnsMatchesExpectedPrivateEndpoint = $false
        tcp445Attempted = $false; tcp445Reachable = $false; exactMemberAndDomainVerified = $false; port = 445
        guestConfigurationWrites = 0; credentialsRetrieved = $false; shareMounted = $false
        shareDataReadOrWritten = $false; fullWorkloadAcceptance = $false
    }
    try {
        $metadata = Read-LeafProfileProbeMetadata $Base64
        $result.nonce = $metadata.nonce
        $result.status = 'MemberRejected'; $result.stage = 'Member'; $result.reason = 'MemberMismatch'; $result.errorType = 'NativeRead'
        $member = Read-LeafProfileGuestMember
        if ($member.partOfDomain -isnot [bool] -or -not $member.partOfDomain -or $member.domainRole -isnot [ValueType] -or $member.domainRole -lt 0 -or $member.domainRole -ge 4 -or (Get-LeafProfileGuestHash $member.computerName) -cne $metadata.expectedComputerSha256 -or (Get-LeafProfileGuestHash $member.domain) -cne $metadata.expectedDomainSha256) { return $result }
        $result.exactMemberAndDomainVerified = $true
        $result.status = 'DnsFailed'; $result.stage = 'DNS'; $result.reason = 'QueryFailed'; $result.errorType = 'DnsQuery'
        $records = @(Resolve-LeafProfileGuestDns $metadata.fileHostName)
        $addresses = @()
        foreach ($record in $records) { if ([string]$record.Type -ceq 'A') { $addresses += ,([string]$record.IPAddress) } }
        $result.dnsQuerySucceeded = $true; $result.dnsAddressCount = $addresses.Count
        $result.status = 'DnsMismatch'; $result.reason = 'AddressMismatch'; $result.errorType = 'Validation'
        if ($addresses.Count -ne 1 -or -not (Test-LeafProfileGuestPrivateIpv4 $addresses[0]) -or $addresses[0] -cne $metadata.expectedPrivateIpv4) { return $result }
        $result.dnsMatchesExpectedPrivateEndpoint = $true
        $result.status = 'TcpFailed'; $result.stage = 'TCP'; $result.reason = 'ConnectionFailed'; $result.errorType = 'Socket'
        $result.tcp445Attempted = $true
        $result.tcp445Reachable = Test-LeafProfileGuestTcp $metadata.expectedPrivateIpv4
        if (-not $result.tcp445Reachable) { return $result }
        $result.status = 'Verified'; $result.stage = 'Complete'; $result.reason = 'Passed'; $result.errorType = 'None'
    } catch { }
    return $result
}

function ConvertTo-LeafProfileGuestMarker {
    param($Result)
    $line = 'LEAFIT_PROFILE_NETWORK_PROBE=' + (ConvertTo-Json -InputObject $Result -Depth 4 -Compress)
    if ([Text.Encoding]::UTF8.GetByteCount($line) -gt 1800) { throw 'MarkerBudgetExceeded' }
    return $line
}

function Test-LeafProfileGuestOffline {
    $checks = 0
    $metadata = [ordered]@{
        nonce = ('a' * 32); expectedComputerSha256 = Get-LeafProfileGuestHash 'SYNTHETIC'
        expectedDomainSha256 = Get-LeafProfileGuestHash 'example.invalid'
        fileHostName = 'stavdprofilesswc999.file.core.windows.net'; expectedPrivateIpv4 = '10.0.0.8'
    }
    $packet = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $metadata -Depth 3 -Compress)))
    $fixture = @{ member = @{ computerName = ' Synthetic '; domain = 'EXAMPLE.INVALID'; partOfDomain = $true; domainRole = 3 }; dnsCalls = 0; tcpCalls = 0; dnsError = ''; tcpError = $false; reachable = $true; records = @(@{ Type = 'A'; IPAddress = '10.0.0.8' }) }
    function Read-LeafProfileGuestMember { return $fixture.member }
    function Resolve-LeafProfileGuestDns {
        param([string]$HostName)
        if ($HostName -cne $metadata.fileHostName) { throw 'SyntheticDestinationMismatch' }
        $fixture.dnsCalls++
        if ($fixture.dnsError) { throw $fixture.dnsError }
        return $fixture.records
    }
    function Test-LeafProfileGuestTcp {
        param([string]$Address)
        if ($Address -cne $metadata.expectedPrivateIpv4) { throw 'SyntheticDestinationMismatch' }
        $fixture.tcpCalls++
        if ($fixture.tcpError) { throw 'SyntheticSocketFailure' }
        return $fixture.reachable
    }
    $result = Invoke-LeafProfileGuestProbe $packet
    $marker = ConvertTo-LeafProfileGuestMarker $result
    if ($result.status -cne 'Verified' -or $fixture.dnsCalls -ne 1 -or $fixture.tcpCalls -ne 1 -or $marker -cnotmatch '^LEAFIT_PROFILE_NETWORK_PROBE=\{"nonce":' -or $result.guestConfigurationWrites -ne 0 -or $result.fullWorkloadAcceptance) { throw 'SyntheticSuccessFailed' }; $checks++
    foreach ($case in @('computerName', 'domain', 'domainRole', 'partOfDomain')) {
        $original = $fixture.member[$case]
        if ($case -ceq 'domainRole') { $fixture.member[$case] = 4 }
        elseif ($case -ceq 'partOfDomain') { $fixture.member[$case] = $false }
        else { $fixture.member[$case] = 'different.invalid' }
        $fixture.dnsCalls = 0; $fixture.tcpCalls = 0
        $result = Invoke-LeafProfileGuestProbe $packet
        if ($result.status -cne 'MemberRejected' -or $result.exactMemberAndDomainVerified -or $fixture.dnsCalls -or $fixture.tcpCalls) { throw 'SyntheticMemberGuardFailed' }
        $fixture.member[$case] = $original; $checks++
    }
    foreach ($failure in @('SyntheticNxdomain', 'SyntheticTimeout')) {
        $fixture.dnsError = $failure; $fixture.tcpCalls = 0
        $result = Invoke-LeafProfileGuestProbe $packet
        if ($result.status -cne 'DnsFailed' -or $result.dnsQuerySucceeded -or $fixture.tcpCalls) { throw 'SyntheticDnsFailureGuardFailed' }; $checks++
    }
    $fixture.dnsError = ''
    foreach ($addresses in @(@('203.0.113.8'), @('10.0.0.9'), @('10.0.0.8', '10.0.0.9'), @('10.0.0.8', '10.0.0.8'), @('::1'))) {
        $fixture.records = @(); $fixture.tcpCalls = 0
        foreach ($address in $addresses) { $fixture.records += ,@{ Type = 'A'; IPAddress = $address } }
        $result = Invoke-LeafProfileGuestProbe $packet
        if ($result.status -cne 'DnsMismatch' -or $result.dnsMatchesExpectedPrivateEndpoint -or $fixture.tcpCalls) { throw 'SyntheticDnsAddressGuardFailed' }; $checks++
    }
    $fixture.records = @(@{ Type = 'CNAME'; IPAddress = '' })
    $result = Invoke-LeafProfileGuestProbe $packet
    if ($result.status -cne 'DnsMismatch' -or $result.dnsAddressCount -ne 0 -or $fixture.tcpCalls) { throw 'SyntheticEmptyDnsGuardFailed' }; $checks++
    $fixture.records = @(@{ Type = 'A'; IPAddress = '10.0.0.8' }, @{ Type = 'CNAME'; IPAddress = '' })
    foreach ($socketError in @($false, $true)) {
        $fixture.reachable = $false; $fixture.tcpError = $socketError; $fixture.tcpCalls = 0
        $result = Invoke-LeafProfileGuestProbe $packet
        if ($result.status -cne 'TcpFailed' -or -not $result.dnsMatchesExpectedPrivateEndpoint -or -not $result.tcp445Attempted -or $result.tcp445Reachable -or $fixture.tcpCalls -ne 1) { throw 'SyntheticTcpFailureGuardFailed' }; $checks++
    }
    foreach ($case in @('nonce', 'expectedComputerSha256', 'expectedDomainSha256', 'fileHostName', 'expectedPrivateIpv4')) {
        $original = $metadata[$case]; $metadata[$case] = 'invalid'
        $invalid = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $metadata -Depth 3 -Compress)))
        $fixture.dnsCalls = 0; $fixture.tcpCalls = 0
        $result = Invoke-LeafProfileGuestProbe $invalid
        if ($result.status -cne 'MetadataRejected' -or $fixture.dnsCalls -or $fixture.tcpCalls) { throw 'SyntheticMetadataGuardFailed' }
        $metadata[$case] = $original; $checks++
    }
    foreach ($invalid in @('!', ('A' * 2052))) {
        $result = Invoke-LeafProfileGuestProbe $invalid
        if ($result.status -cne 'MetadataRejected' -or $fixture.dnsCalls -or $fixture.tcpCalls) { throw 'SyntheticPacketBudgetGuardFailed' }; $checks++
    }
    $result.reason = 'x' * 1801; $rejected = $false
    try { $null = ConvertTo-LeafProfileGuestMarker $result } catch { $rejected = $true }
    if (-not $rejected) { throw 'SyntheticMarkerBudgetGuardFailed' }; $checks++
    $tokens = $null; $parseErrors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$tokens, [ref]$parseErrors)
    $allowedCommands = @('Get-LeafProfileGuestHash', 'Test-LeafProfileGuestPrivateIpv4', 'Read-LeafProfileProbeMetadata', 'Read-LeafProfileGuestMember', 'Resolve-LeafProfileGuestDns', 'Test-LeafProfileGuestTcp', 'Invoke-LeafProfileGuestProbe', 'ConvertTo-LeafProfileGuestMarker', 'Test-LeafProfileGuestOffline', 'Get-CimInstance', 'Resolve-DnsName', 'ConvertFrom-Json', 'ConvertTo-Json')
    foreach ($command in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] }, $true)) {
        if ($command.GetCommandName() -cnotin $allowedCommands) { throw 'GuestCommandNotAllowlisted' }
    }
    $allowedMethods = @('Create', 'ToString', 'ComputeHash', 'GetBytes', 'Trim', 'ToLowerInvariant', 'Replace', 'Dispose', 'TryParse', 'GetAddressBytes', 'FromBase64String', 'ToBase64String', 'new', 'GetString', 'ConnectAsync', 'Wait', 'GetByteCount', 'ParseFile', 'FindAll', 'GetCommandName')
    foreach ($method in $ast.FindAll({ param($node) $node -is [Management.Automation.Language.InvokeMemberExpressionAst] }, $true)) {
        if ($method.Member.Value -cnotin $allowedMethods) { throw 'GuestMethodNotAllowlisted' }
        if ($method.Static -and ($method.Expression.Extent.Text + '::' + $method.Member.Value) -cnotin @('[Security.Cryptography.SHA256]::Create', '[BitConverter]::ToString', '[Net.IPAddress]::TryParse', '[Convert]::FromBase64String', '[Convert]::ToBase64String', '[Text.UTF8Encoding]::new', '[Net.Sockets.TcpClient]::new', '[Management.Automation.Language.Parser]::ParseFile')) { throw 'GuestStaticMethodNotAllowlisted' }
    }
    if ($parseErrors.Count) { throw 'GuestParserRejected' }; $checks++
    return [pscustomobject]@{ OfflineChecksPassed = $true; Checks = $checks; GuestOrCloudAccess = $false; ConfigurationMutationRequests = 0 }
}

if ($Mode -ceq 'CheckOnly') { Test-LeafProfileGuestOffline; return }
ConvertTo-LeafProfileGuestMarker (Invoke-LeafProfileGuestProbe $ProbeMetadataBase64)