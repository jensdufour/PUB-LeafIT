#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('Inspect','CheckOnly')][string]$Mode = 'Inspect',
    [string]$ExpectedComputerSha256
)

$ErrorActionPreference = 'Stop'

function Get-LeafConnectFailureProjection {
    param([AllowEmptyCollection()][string[]]$Lines)
    $indices = @(for ($index = 0; $index -lt $Lines.Count; $index++) {
        if ($Lines[$index] -match '(?i)provided credentials are valid|current local computer.s forest|UDP and TCP ports 389|unable to establish.*forest') { $index }
    })
    if (-not $indices.Count) { return $null }
    $index = $indices[-1]
    $first = [Math]::Max(0,$index - 70)
    $last = [Math]::Min($Lines.Count - 1,$index + 35)
    $window = $Lines[$first..$last] -join "`n"
    $types = @([regex]::Matches($window,'\b(?<type>(?:System|Microsoft)\.[A-Za-z0-9_.+]*Exception)\b') | ForEach-Object { $_.Groups['type'].Value } | Sort-Object -Unique | Select-Object -First 8)
    $codes = @([regex]::Matches($window,'(?i)(?:HRESULT|HResult|ErrorCode|error code|NativeErrorCode|Win32Error)\s*[:=]?\s*(?<code>0x[0-9a-f]{8}|[0-9]{1,6})|[A-Za-z0-9_.]+Exception\s*\(\s*(?<exceptionCode>0x[0-9a-f]{8})') | ForEach-Object { if ($_.Groups['code'].Success) { $_.Groups['code'].Value } else { $_.Groups['exceptionCode'].Value } } | Sort-Object -Unique | Select-Object -First 8)
    $methods = @([regex]::Matches($window,'\bat\s+(?<method>(?:System\.DirectoryServices|System\.Security|System\.ComponentModel|System\.Net|Microsoft\.)[A-Za-z0-9_.+`]+)\s*\(') | ForEach-Object { $_.Groups['method'].Value } | Sort-Object -Unique | Select-Object -First 8)
    $parameterNames = @([regex]::Matches($window,'(?i)(?:Parameter\s+name|ParamName)\s*:\s*(?<parameter>name|contextType|userName|password|domainName|serverName|identity)\b') | ForEach-Object { $_.Groups['parameter'].Value } | Sort-Object -Unique)
    $constructorCounts = @([regex]::Matches($window,'System\.DirectoryServices\.ActiveDirectory\.DirectoryContext\.\.ctor\((?<arguments>[^)\r\n]{0,500})\)') | ForEach-Object { if ($_.Groups['arguments'].Value.Trim()) { ($_.Groups['arguments'].Value -split ',').Count } else { 0 } } | Sort-Object -Unique)
    $classifications = @()
    foreach ($signature in @(
        @{ pattern = 'server is not operational'; name = 'DirectoryServerNotOperational' },
        @{ pattern = 'server is unavailable|server unavailable'; name = 'DirectoryServerUnavailable' },
        @{ pattern = 'access is denied|access denied'; name = 'AccessDenied' },
        @{ pattern = 'target principal name is incorrect'; name = 'TargetPrincipalMismatch' },
        @{ pattern = 'logon failure|logon attempt failed'; name = 'LogonFailed' },
        @{ pattern = 'strong authentication|required signing|stronger authentication'; name = 'StrongAuthenticationOrSigning' },
        @{ pattern = 'NTLM.*blocked|NTLM.*disabled|NTLM.*restrict'; name = 'NtlmRestrictionMentioned' },
        @{ pattern = 'local error has occurred'; name = 'LdapLocalError' },
        @{ pattern = 'referral was returned'; name = 'DirectoryReferral' },
        @{ pattern = 'cannot find.*domain|domain.*does not exist|no logon servers'; name = 'DomainDiscoveryFailure' },
        @{ pattern = 'clock skew|time difference'; name = 'KerberosTimeDifference' },
        @{ pattern = 'string cannot be empty|empty string is not allowed|cannot be an empty string|name[^\r\n]*cannot be empty|name[^\r\n]*null or empty'; name = 'EmptyDirectoryContextName' },
        @{ pattern = 'contextType[^\r\n]*(?:invalid|not valid)|invalid[^\r\n]*context[^\r\n]*type'; name = 'InvalidDirectoryContextType' },
        @{ pattern = '(?:user|account)[^\r\n]*name[^\r\n]*(?:format|invalid|not valid)|not a valid[^\r\n]*(?:user|account)'; name = 'InvalidAccountNameFormat' },
        @{ pattern = 'argument combination[^\r\n]*invalid|parameter is incorrect'; name = 'InvalidArgumentCombination' }
    )) {
        if ($window -match ('(?i)' + $signature.pattern)) { $classifications += $signature.name }
    }
    return [ordered]@{ matchingMarkersInBoundedTail = $indices.Count; exceptionTypes = $types; errorCodes = $codes; stackMethods = $methods; allowlistedArgumentParameterNames = $parameterNames; directoryContextConstructorArgumentCounts = $constructorCounts; classifiedSignatures = $classifications }
}

if ($Mode -ceq 'CheckOnly') {
    $sample = @('credential=SYNTHETIC-NON-CREDENTIAL-DO-NOT-RETURN','The provided credentials are valid, however we were unable to establish a connection to the current local computer''s forest.','System.DirectoryServices.DirectoryServicesCOMException (0x8007203A): The server is not operational.','at System.DirectoryServices.DirectoryEntry.Bind()')
    $projection = Get-LeafConnectFailureProjection $sample
    $json = $projection | ConvertTo-Json -Depth 10 -Compress
    if ($projection.matchingMarkersInBoundedTail -ne 1 -or '0x8007203A' -notin $projection.errorCodes -or 'System.DirectoryServices.DirectoryEntry.Bind' -notin $projection.stackMethods -or 'DirectoryServerNotOperational' -notin $projection.classifiedSignatures -or $json.Contains('SYNTHETIC-NON-CREDENTIAL') -or $json.Contains('provided credentials')) { throw 'The sanitized projection lost the diagnostic or exposed raw source text.' }
    if ($null -ne (Get-LeafConnectFailureProjection @('SYNTHETIC-NON-CREDENTIAL-DO-NOT-RETURN'))) { throw 'A nonmatching log must not return raw data.' }
    $argumentSample = @('The provided credentials are valid, however forest discovery failed.','System.ArgumentException: String cannot be empty.','Parameter name: name','at System.DirectoryServices.ActiveDirectory.DirectoryContext..ctor(DirectoryContextType contextType, String name)')
    $argumentProjection = Get-LeafConnectFailureProjection $argumentSample
    if ('name' -notin $argumentProjection.allowlistedArgumentParameterNames -or 2 -notin $argumentProjection.directoryContextConstructorArgumentCounts -or 'EmptyDirectoryContextName' -notin $argumentProjection.classifiedSignatures) { throw 'The directory-context argument classification lost its safe parameter/count metadata.' }
    $frameworkArgument = Get-LeafConnectFailureProjection @('The provided credentials are valid, however forest discovery failed.','System.ArgumentException: Empty string is not allowed.','Parameter name: name','at System.DirectoryServices.ActiveDirectory.DirectoryContext..ctor(DirectoryContextType contextType, String name, String username, String password)')
    if ('EmptyDirectoryContextName' -notin $frameworkArgument.classifiedSignatures -or 4 -notin $frameworkArgument.directoryContextConstructorArgumentCounts) { throw 'The .NET Framework empty-name constructor error was not classified without returning its raw text.' }
    $tokens = $null; $errors = $null
    $null = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath,[ref]$tokens,[ref]$errors)
    if (@($errors).Count) { throw 'The bounded projection has parser errors.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; ContextualCodesAndExceptionMethodsProjected = $true; RawLogAndNonCredentialFixtureNotReturned = $true; GuestOrTenantAccess = $false }
    return
}

try {
    if ($ExpectedComputerSha256 -cnotmatch '^[A-F0-9]{64}$') { throw 'The exact member digest is required.' }
    $algorithm = [Security.Cryptography.SHA256]::Create()
    try { $actual = ([BitConverter]::ToString($algorithm.ComputeHash([Text.Encoding]::UTF8.GetBytes($env:COMPUTERNAME.Trim().ToLowerInvariant())))).Replace('-','') } finally { $algorithm.Dispose() }
    if ($actual -cne $ExpectedComputerSha256) { throw 'The exact member differs.' }
    $processes = @(Get-CimInstance Win32_Process -Filter "Name='AzureADConnect.exe'" -Property Name,ProcessId -ErrorAction Stop)
    $owners = @(foreach ($process in $processes) { $owner = Invoke-CimMethod -InputObject $process -MethodName GetOwner -ErrorAction Stop; @{ ownerReadSucceeded = $owner.ReturnValue -eq 0; ownerIsLocalWindowsAccount = [string]$owner.Domain -ieq $env:COMPUTERNAME; ownerIsSystem = [string]$owner.Domain -in @('NT AUTHORITY','NT SERVICE') } })
    $roots = @((Join-Path $env:ProgramData 'AADConnect'),(Join-Path $env:ProgramData 'Microsoft\Azure AD Connect'))
    $candidates = @(foreach ($root in $roots) { if (Test-Path -LiteralPath $root -PathType Container) { Get-ChildItem -LiteralPath $root -Filter '*.log' -File -Recurse -ErrorAction Stop } })
    $files = @($candidates | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 4)
    $findings = @()
    foreach ($file in $files) {
        $lines = @(Get-Content -LiteralPath $file.FullName -Tail 6000 -ErrorAction Stop)
        $projection = Get-LeafConnectFailureProjection $lines
        $lines = $null
        if ($null -ne $projection) { $projection.logLastWriteUtc = $file.LastWriteTimeUtc.ToString('o'); $findings += $projection; break }
    }
    'LEAFIT_WIZARD_EXCEPTION=' + (@{ status = 'Inspected'; exactMemberVerified = $true; wizardProcessCount = $processes.Count; wizardOwnerClassifications = $owners; boundedLogFilesAvailable = $files.Count; sanitizedExceptionFindings = $findings; rawLogsCredentialsUsernamesTokensUrlsOrParameterValuesReturned = $false; configurationChanges = 0 } | ConvertTo-Json -Depth 12 -Compress)
} catch {
    'LEAFIT_WIZARD_EXCEPTION=' + (@{ status = 'Stopped'; errorType = $_.Exception.GetType().Name; errorCommand = [string]$_.InvocationInfo.MyCommand.Name; errorLine = $_.InvocationInfo.ScriptLineNumber; configurationChanges = 0 } | ConvertTo-Json -Compress)
    exit 1
}