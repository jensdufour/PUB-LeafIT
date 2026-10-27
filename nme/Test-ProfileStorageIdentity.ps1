#requires -Version 5.1
[CmdletBinding(PositionalBinding = $false)]
param([ValidateSet('Inspect', 'CheckOnly')][string]$Mode = 'Inspect', [string]$MetadataBase64)
$ErrorActionPreference = 'Stop'
$VerbosePreference = $DebugPreference = $ProgressPreference = $WarningPreference = $InformationPreference = 'SilentlyContinue'
$calls = @{ Native = 0; Network = 0 }
function GetHash([string]$Text) {
    if ([string]::IsNullOrWhiteSpace($Text)) { throw 'Stopped' }; $algorithm = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($Text.Trim().ToLowerInvariant())))).Replace('-', '') }
    finally { $algorithm.Dispose() }
}
function ReadUtc($Value) {
    if ($Value -is [datetime]) { $date = if ($Value.Kind -eq [DateTimeKind]::Unspecified) { [datetime]::SpecifyKind($Value, [DateTimeKind]::Utc) } else { $Value.ToUniversalTime() } }
    elseif ($Value -is [string] -and $Value -cmatch '\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,7})?Z\z') { $date = [datetime]::Parse($Value, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal') } else { throw 'Stopped' }
    if ($date -gt [datetime]::UtcNow) { throw 'Stopped' }; return $date
}
function TestPacket([string]$Packet) {
    if ($Packet.Length -gt 4096 -or $Packet -cnotmatch '\A[A-Za-z0-9+/]+={0,2}\z') { throw 'Stopped' }; $bytes = [Convert]::FromBase64String($Packet)
    if ($bytes.Length -gt 2048 -or [Convert]::ToBase64String($bytes) -cne $Packet) { throw 'Stopped' }; $text = [Text.UTF8Encoding]::new($false, $true).GetString($bytes)
    $keys = @('Nonce', 'ExpectedComputerSha256', 'ExpectedDomainSha256', 'StorageAccountName', 'ExpectedComputerOuDn', 'OriginalHelperCreatedUtc')
    if ($PSVersionTable.PSVersion.Major -eq 5) {
        $token = ConvertFrom-Json -InputObject $text
        if ($token -isnot [pscustomobject] -or (ConvertTo-Json -InputObject $token -Depth 3 -Compress) -cne $text) { throw 'Stopped' }; $properties = $token.PSObject.Properties
    } else {
        $null = ConvertFrom-Json -InputObject '{}'; $settings = [Newtonsoft.Json.JsonSerializerSettings]::new(); $settings.DateParseHandling = [Newtonsoft.Json.DateParseHandling]::None; $settings.MaxDepth = 3
        $token = [Newtonsoft.Json.JsonConvert]::DeserializeObject($text, $settings); if ($token -isnot [Newtonsoft.Json.Linq.JObject] -or $token.ToString([Newtonsoft.Json.Formatting]::None) -cne $text) { throw 'Stopped' }
        $properties = @($token.Properties() | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Value = $_.Value.Value } })
    }
    $metadata = [ordered]@{}
    foreach ($property in $properties) { if ($property.Name -cnotin $keys -or $property.Value -isnot [string]) { throw 'Stopped' }; $metadata[$property.Name] = $property.Value }
    if ($metadata.Count -ne 6 -or $metadata.Nonce -cnotmatch '\A[a-f0-9]{32}\z' -or $metadata.ExpectedComputerSha256 -cnotmatch '\A[A-F0-9]{64}\z' -or $metadata.ExpectedDomainSha256 -cnotmatch '\A[A-F0-9]{64}\z' -or $metadata.StorageAccountName -cnotmatch '\A[a-z0-9]{3,24}\z') { throw 'Stopped' }
    if ($metadata.ExpectedComputerOuDn.Length -gt 1024 -or $metadata.ExpectedComputerOuDn -notmatch '\A(?:OU=[A-Za-z0-9_.-](?:[A-Za-z0-9_. -]*[A-Za-z0-9_.-])?,)+DC=[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:,DC=[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\z') { throw 'Stopped' }
    $null = ReadUtc $metadata.OriginalHelperCreatedUtc; return $metadata
}
function TestMember($Member, $Metadata) { return ($Member.PartOfDomain -is [bool] -and $Member.PartOfDomain -and ($Member.DomainRole -is [uint16] -or $Member.DomainRole -is [int]) -and $Member.DomainRole -in @(1, 3) -and $Member.Name -is [string] -and $Member.Domain -is [string] -and (GetHash $Member.Name) -ceq $Metadata.ExpectedComputerSha256 -and (GetHash $Member.Domain) -ceq $Metadata.ExpectedDomainSha256) }
function ReadMember { $calls.Native++; Get-CimInstance -ClassName Win32_ComputerSystem -OperationTimeoutSec 5 -ErrorAction Stop }
function ImportExistingAdModule {
    $calls.Native++; if (@(Get-Module -Name ActiveDirectory).Count -eq 0 -and @(Get-Module -ListAvailable -Name ActiveDirectory).Count -eq 0) { return $false }
    $null = Import-Module -Name ActiveDirectory -ErrorAction Stop 3>$null 4>$null 5>$null 6>$null; return $true
}
function ReadDefaultDomain { $calls.Native++; $calls.Network++; Get-ADDomain -ErrorAction Stop }
function FindObjects([string]$Base, [string]$Filter) {
    $calls.Native++; $calls.Network++
    Get-ADObject -SearchBase $Base -SearchScope Subtree -LDAPFilter $Filter -ResultSetSize 4 -ResultPageSize 4 -Properties objectClass,objectGUID,objectSid,sAMAccountName,servicePrincipalName,msDS-SupportedEncryptionTypes,whenCreated,description,memberOf,adminCount,userAccountControl,primaryGroupID -ErrorAction Stop
}
function GetErrorKind($Failure) { $kind = $Failure.Exception.GetType().Name; if ($kind -cin @('ADServerDownException', 'ADIdentityNotFoundException', 'UnauthorizedAccessException')) { return $kind }; return 'Other' }
function InvokeProbe([string]$Packet) {
    $result = [ordered]@{
        status = 'Stopped'; nonce = ('0' * 32); ExactMemberDomainVerified = $false
        MatchCount = 0; ComputerCount = 0; UserCount = 0; OtherClassCount = 0; ExactSamCount = 0; ShortComputerSamCount = 0
        ExactCifsSpnCount = 0; InReviewedComputerOuCount = 0; CreatedAfterHelperCount = 0; HasAes256Count = 0
        PrivilegedOrUnexpectedMembershipCount = 0; OtherSpnCount = 0; ConfigurationWrites = 0; CredentialsRetrieved = $false; RawErrorsReturned = $false; ErrorKind = 'None'
    }
    try {
        $metadata = TestPacket $Packet; $result.nonce = $metadata.Nonce; $member = ReadMember
        if (-not (TestMember $member $metadata)) { return $result }; $result.ExactMemberDomainVerified = $true
        if (-not (ImportExistingAdModule)) { throw 'Stopped' }; $domain = ReadDefaultDomain
        if ($domain.DNSRoot -isnot [string] -or (GetHash $domain.DNSRoot) -cne $metadata.ExpectedDomainSha256 -or $domain.DistinguishedName -isnot [string] -or $domain.DistinguishedName -notmatch '\ADC=[A-Za-z0-9-]+(?:,DC=[A-Za-z0-9-]+)*\z' -or -not $metadata.ExpectedComputerOuDn.EndsWith((',' + $domain.DistinguishedName), [StringComparison]::OrdinalIgnoreCase)) { throw 'Stopped' }
        $cifs = 'cifs/' + $metadata.StorageAccountName + '.file.core.windows.net'; $shortSam = $metadata.StorageAccountName.Substring(0, [Math]::Min(15, $metadata.StorageAccountName.Length))
        $filter = '(|(sAMAccountName={0})(sAMAccountName={0}$)(servicePrincipalName={1})(sAMAccountName={2})(sAMAccountName={2}$))' -f $metadata.StorageAccountName, $cifs, $shortSam
        $objects = @(FindObjects $domain.DistinguishedName $filter); if ($objects.Count -gt 3) { throw 'Stopped' }; $created = (ReadUtc $metadata.OriginalHelperCreatedUtc).AddMinutes(-5); $result.MatchCount = $objects.Count
        foreach ($object in $objects) {
            $computer = $object.objectClass -is [string] -and $object.objectClass -ieq 'computer'; $user = $object.objectClass -is [string] -and $object.objectClass -ieq 'user'
            if ($computer) { $result.ComputerCount++ } elseif ($user) { $result.UserCount++ } else { $result.OtherClassCount++ }
            if ($object.sAMAccountName -is [string] -and $object.sAMAccountName -in @($metadata.StorageAccountName, ($metadata.StorageAccountName + '$'))) { $result.ExactSamCount++ }
            if ($shortSam -cne $metadata.StorageAccountName -and $object.sAMAccountName -is [string] -and $object.sAMAccountName -in @($shortSam, ($shortSam + '$'))) { $result.ShortComputerSamCount++ }
            foreach ($spn in @($object.servicePrincipalName)) { if ($null -ne $spn) { if ($spn -is [string] -and $spn -ieq $cifs) { $result.ExactCifsSpnCount++ } else { $result.OtherSpnCount++ } } }
            if ($computer -and $object.DistinguishedName -is [string] -and $object.DistinguishedName.EndsWith((',' + $metadata.ExpectedComputerOuDn), [StringComparison]::OrdinalIgnoreCase)) { $result.InReviewedComputerOuCount++ }
            if ((ReadUtc $object.whenCreated) -ge $created) { $result.CreatedAfterHelperCount++ }
            if ($null -ne $object.'msDS-SupportedEncryptionTypes' -and ([long]$object.'msDS-SupportedEncryptionTypes' -band 16)) { $result.HasAes256Count++ }
            $defaultGroup = if ($computer) { 515 } elseif ($user) { 513 } else { 0 }
            if ($object.adminCount -eq 1 -or @($object.memberOf | Where-Object { $null -ne $_ }).Count -gt 0 -or $object.primaryGroupID -ne $defaultGroup) { $result.PrivilegedOrUnexpectedMembershipCount++ }
        }
        $result.status = 'Inspected'
    } catch { $result.status = 'Stopped'; $result.ErrorKind = GetErrorKind $_; foreach ($key in @($result.Keys)) { if ($result[$key] -is [int]) { $result[$key] = 0 } } }
    finally { $metadata = $member = $domain = $objects = $object = $spn = $filter = $cifs = $created = $null; $Error.Clear() }
    return $result
}
function GetMarker($Result) { $line = 'LEAFIT_PROFILE_STORAGE_IDENTITY=' + (ConvertTo-Json -InputObject $Result -Depth 3 -Compress); if ([Text.Encoding]::UTF8.GetByteCount($line) -gt 2000) { throw 'Stopped' }; return $line }
function TestOffline {
    $checks = 0; $metadata = [ordered]@{ Nonce = ('a' * 32); ExpectedComputerSha256 = GetHash 'SYNTHETIC'; ExpectedDomainSha256 = GetHash 'example.invalid'; StorageAccountName = 'synthetic123'; ExpectedComputerOuDn = 'OU=Storage,DC=example,DC=invalid'; OriginalHelperCreatedUtc = '2020-01-02T03:04:05.1234567Z' }
    $json = ConvertTo-Json -InputObject $metadata -Compress; $packet = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json)); $cifs = 'cifs/synthetic123.file.core.windows.net'
    $computer = [pscustomobject]@{ objectClass = 'computer'; objectGUID = 'SYNTHETIC_GUID'; objectSid = 'SYNTHETIC_SID'; sAMAccountName = 'synthetic123$'; servicePrincipalName = @($cifs); 'msDS-SupportedEncryptionTypes' = 16; whenCreated = $metadata.OriginalHelperCreatedUtc; description = 'SYNTHETIC_ERROR_TEXT'; memberOf = @(); adminCount = 0; userAccountControl = 4096; primaryGroupID = 515; DistinguishedName = 'CN=synthetic123,OU=Storage,DC=example,DC=invalid' }
    $fixture = @{ Member = @{ Name = ' Synthetic '; Domain = 'EXAMPLE.INVALID'; PartOfDomain = $true; DomainRole = 3 }; Domain = @{ DNSRoot = 'example.invalid'; DistinguishedName = 'DC=example,DC=invalid' }; Objects = @($computer); Reads = 0; Ad = 0; Finds = 0; Import = $true; Failure = $null }
    function ReadMember { $fixture.Reads++; return $fixture.Member }
    function ImportExistingAdModule { $fixture.Ad++; return $fixture.Import }
    function ReadDefaultDomain { $fixture.Ad++; return $fixture.Domain }
    function FindObjects([string]$Base, [string]$Filter) { $fixture.Ad++; $fixture.Finds++; if ($Base -cne 'DC=example,DC=invalid' -or $Filter -cne '(|(sAMAccountName=synthetic123)(sAMAccountName=synthetic123$)(servicePrincipalName=cifs/synthetic123.file.core.windows.net)(sAMAccountName=synthetic123)(sAMAccountName=synthetic123$))') { throw 'OfflineAssertionFailed' }; if ($fixture.Failure) { throw $fixture.Failure }; return $fixture.Objects }
    $result = InvokeProbe $packet; $expected = @{ MatchCount = 1; ComputerCount = 1; UserCount = 0; OtherClassCount = 0; ExactSamCount = 1; ExactCifsSpnCount = 1; InReviewedComputerOuCount = 1; CreatedAfterHelperCount = 1; HasAes256Count = 1; PrivilegedOrUnexpectedMembershipCount = 0; OtherSpnCount = 0; ConfigurationWrites = 0 }
    foreach ($key in $expected.Keys) { if ($result[$key] -ne $expected[$key]) { throw 'OfflineAssertionFailed' } }
    if ($result.status -cne 'Inspected' -or -not $result.ExactMemberDomainVerified -or $fixture.Reads -ne 1 -or $fixture.Ad -ne 3 -or $fixture.Finds -ne 1 -or $result.nonce -cne $metadata.Nonce) { throw 'OfflineAssertionFailed' }; $checks++
    foreach ($field in @('Name', 'Domain', 'DomainRole', 'PartOfDomain')) {
        $original = $fixture.Member[$field]; $fixture.Member[$field] = if ($field -ceq 'DomainRole') { 5 } elseif ($field -ceq 'PartOfDomain') { $false } else { 'different.invalid' }; $fixture.Reads = $fixture.Ad = 0
        $result = InvokeProbe $packet; if ($result.status -cne 'Stopped' -or $result.ExactMemberDomainVerified -or $fixture.Reads -ne 1 -or $fixture.Ad) { throw 'OfflineAssertionFailed' }; $fixture.Member[$field] = $original
    }
    $fixture.Domain.DNSRoot = 'different.invalid'; $fixture.Finds = 0; $result = InvokeProbe $packet; if ($result.status -cne 'Stopped' -or $fixture.Finds) { throw 'OfflineAssertionFailed' }; $fixture.Domain.DNSRoot = 'example.invalid'
    $fixture.Import = $false; $result = InvokeProbe $packet; if ($result.status -cne 'Stopped' -or $fixture.Finds) { throw 'OfflineAssertionFailed' }; $fixture.Import = $true; $checks++
    foreach ($text in @($json.Replace('synthetic123', 'x*)(objectClass=*)'), $json.Replace('OU=Storage', 'CN=Storage'), $json.Replace('DC=invalid', 'DC=other'), $json.Replace($metadata.OriginalHelperCreatedUtc, [datetime]::UtcNow.AddDays(1).ToString('o')), $json.Replace('"Nonce":', '"Extra":"x","Nonce":'), $json.Replace(('"' + $metadata.Nonce + '"'), '123'), ('[' + $json + ']'), ($json + "`n"))) {
        $fixture.Reads = $fixture.Ad = $fixture.Finds = 0; $result = InvokeProbe ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)))
        if ($result.status -cne 'Stopped' -or $fixture.Finds -or ($text -notlike '*DC=other*' -and ($fixture.Reads -or $fixture.Ad))) { throw 'OfflineAssertionFailed' }
    }
    foreach ($bad in @(($packet + '='), (' ' + $packet))) { $fixture.Reads = 0; $result = InvokeProbe $bad; if ($result.status -cne 'Stopped' -or $fixture.Reads) { throw 'OfflineAssertionFailed' } }; $checks++
    $other = [pscustomobject]@{ objectClass = 'group'; servicePrincipalName = @($cifs); whenCreated = $metadata.OriginalHelperCreatedUtc; memberOf = @(); adminCount = 1 }
    $computer.memberOf = @('CN=Unexpected,DC=example,DC=invalid'); $computer.servicePrincipalName = @($cifs, 'HOST/synthetic.example.invalid'); $computer.DistinguishedName = 'CN=synthetic123,OU=NotStorage,DC=example,DC=invalid'; $fixture.Objects = @($computer, $other)
    $result = InvokeProbe $packet; if ($result.status -cne 'Inspected' -or $result.OtherClassCount -ne 1 -or $result.PrivilegedOrUnexpectedMembershipCount -ne 2 -or $result.ExactCifsSpnCount -ne 2 -or $result.OtherSpnCount -ne 1 -or $result.InReviewedComputerOuCount) { throw 'OfflineAssertionFailed' }
    $computer.memberOf = @(); $computer.servicePrincipalName = @($cifs); $computer.DistinguishedName = 'CN=synthetic123,OU=Storage,DC=example,DC=invalid'; $computer.primaryGroupID = 516; $fixture.Objects = @($computer); $result = InvokeProbe $packet; if ($result.PrivilegedOrUnexpectedMembershipCount -ne 1) { throw 'OfflineAssertionFailed' }; $computer.primaryGroupID = 515; $checks++
    foreach ($count in @(3, 4, 5)) {
        $fixture.Objects = @(1..$count | ForEach-Object { $computer }); $fixture.Finds = 0; $result = InvokeProbe $packet
        if ($fixture.Finds -ne 1 -or ($count -eq 3 -and ($result.status -cne 'Inspected' -or $result.MatchCount -ne 3)) -or ($count -gt 3 -and ($result.status -cne 'Stopped' -or $result.MatchCount))) { throw 'OfflineAssertionFailed' }
    }; $fixture.Objects = @($computer); $checks++
    $boundary = (ReadUtc $metadata.OriginalHelperCreatedUtc).AddMinutes(-5)
    foreach ($value in @($boundary, $boundary.ToLocalTime(), [datetime]::SpecifyKind($boundary, [DateTimeKind]::Unspecified), $metadata.OriginalHelperCreatedUtc)) { $computer.whenCreated = $value; $result = InvokeProbe $packet; if ($result.status -cne 'Inspected' -or $result.CreatedAfterHelperCount -ne 1) { throw 'OfflineAssertionFailed' } }
    $computer.whenCreated = $boundary.AddTicks(-1); $result = InvokeProbe $packet; if ($result.status -cne 'Inspected' -or $result.CreatedAfterHelperCount) { throw 'OfflineAssertionFailed' }
    $computer.whenCreated = [datetime]::UtcNow.AddDays(1); $result = InvokeProbe $packet; if ($result.status -cne 'Stopped' -or $result.MatchCount) { throw 'OfflineAssertionFailed' }; $computer.whenCreated = $metadata.OriginalHelperCreatedUtc; $checks++
    foreach ($failure in @([UnauthorizedAccessException]::new('SYNTHETIC_ERROR_TEXT'), [InvalidOperationException]::new('SYNTHETIC_ERROR_TEXT'))) {
        $fixture.Failure = $failure; $result = InvokeProbe $packet; $marker = GetMarker $result; $parsed = ConvertFrom-Json -InputObject $marker.Substring('LEAFIT_PROFILE_STORAGE_IDENTITY='.Length)
        $kind = if ($failure -is [UnauthorizedAccessException]) { 'UnauthorizedAccessException' } else { 'Other' }; if ($parsed.status -cne 'Stopped' -or $parsed.ErrorKind -cne $kind -or $parsed.MatchCount -or $parsed.ConfigurationWrites -ne 0 -or $parsed.CredentialsRetrieved -or $parsed.RawErrorsReturned) { throw 'OfflineAssertionFailed' }
    }
    if (@($parsed.PSObject.Properties).Count -ne 19) { throw 'OfflineAssertionFailed' }; foreach ($property in $parsed.PSObject.Properties) { if ($property.Name -notin @('status', 'nonce', 'ErrorKind') -and $property.Value -isnot [bool] -and $property.Value -isnot [int] -and $property.Value -isnot [long]) { throw 'OfflineAssertionFailed' } }
    foreach ($value in @($metadata.ExpectedComputerSha256, $metadata.ExpectedDomainSha256, $metadata.ExpectedComputerOuDn, $metadata.OriginalHelperCreatedUtc, $metadata.StorageAccountName, 'SYNTHETIC_ERROR_TEXT', 'SYNTHETIC_GUID', 'SYNTHETIC_SID', 'example.invalid')) { if ($marker.Contains($value)) { throw 'OfflineAssertionFailed' } }
    $result.nonce = 'x' * 2000; $rejected = $false; try { $null = GetMarker $result } catch { $rejected = $true }; if (-not $rejected) { throw 'OfflineAssertionFailed' }; $checks++
    $lines = ([IO.File]::ReadAllLines($PSCommandPath)).Length; if ($checks -ne 7 -or $calls.Native -or $calls.Network -or $lines -gt 130) { throw 'OfflineAssertionFailed' }
    return [pscustomobject]@{ OfflineChecksPassed = $true; Checks = $checks; NativeCalls = $calls.Native; NetworkCalls = $calls.Network; PrivateInputsRead = $false; Lines = $lines }
}
try {
    if ($Mode -eq 'CheckOnly') { TestOffline } else { GetMarker (InvokeProbe $MetadataBase64) }
} catch {
    if ($Mode -eq 'CheckOnly') { throw 'OfflineChecksFailed' }; GetMarker (InvokeProbe '')
} finally { $MetadataBase64 = $null; $Error.Clear() }