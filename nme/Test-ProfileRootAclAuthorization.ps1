#requires -Version 5.1
<#
.SYNOPSIS
Adds fixed HTTP rejection metadata to the immutable member ACL reader.
.DESCRIPTION
Only an HTTP status integer and allowlisted x-ms-error-code are projected. Error
messages, bodies, URIs, tokens and other headers are never read or returned.
The original request, packet, ACL projection and cleanup code stay unchanged.
#>
[CmdletBinding()]
param([switch]$CheckOnly)

function Get-LeafMemberHttpFailureSource {
    return @'
function Get-LeafMemberHttpFailure {
    param($Record)
    $result = [ordered]@{ HttpStatus = 0; StorageErrorCode = 'NotReturned' }
    $response = $headers = $values = $candidate = $null
    try {
        $response = $Record.Exception.Response
        if ($null -eq $response) { return $result }
        try { $status = [int]$response.StatusCode; if ($status -ge 200 -and $status -le 599) { $result.HttpStatus = $status } } catch { }
        $headers = $response.Headers
        if ($headers -is [Net.WebHeaderCollection] -or $headers -is [Collections.IDictionary]) { $values = @($headers['x-ms-error-code'] | Where-Object { $null -ne $_ }) }
        elseif ($null -ne $headers -and $null -ne $headers.PSObject.Methods['TryGetValues']) {
            $headerValues = $null
            if ($headers.TryGetValues('x-ms-error-code', [ref]$headerValues)) { $values = @($headerValues) }
        }
        if ($null -eq $values -or $values.Count -eq 0) { return $result }
        $result.StorageErrorCode = 'Unknown'
        if ($values.Count -ne 1 -or $values[0] -isnot [string] -or $values[0].Length -gt 80) { return $result }
        $candidate = $values[0]
        $allowed = @('AuthenticationFailed', 'AuthorizationFailure', 'AuthorizationPermissionMismatch', 'InvalidAuthenticationInfo', 'InvalidHeaderValue', 'InvalidUri', 'ResourceNotFound', 'ShareNotFound', 'PathNotFound', 'UnsupportedHttpVerb', 'InvalidQueryParameterValue', 'MissingRequiredHeader', 'InsufficientAccountPermissions', 'PublicAccessNotPermitted', 'AccountIsDisabled', 'InvalidResourceName', 'ConditionNotMet', 'ServerBusy', 'OperationNotAllowedOnShare')
        if ($candidate -cin $allowed) { $result.StorageErrorCode = $candidate }
        return $result
    } finally { $response = $headers = $values = $candidate = $headerValues = $null }
}
'@
}

function Get-LeafRootAclAuthorizationSource {
    param([string]$OriginalMemberSource)
    $tokens = $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseInput($OriginalMemberSource, [ref]$tokens, [ref]$errors)
    $results = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.AssignmentStatementAst] -and $node.Left -is [Management.Automation.Language.VariableExpressionAst] -and $node.Left.VariablePath.UserPath -ceq 'result' -and $node.Right.Extent.Text -match 'ExactMemberDomainVerified' }, $false))
    $catches = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CatchClauseAst] -and $node.Body.Statements.Count -eq 2 -and $node.Body.Statements[0].Extent.Text -ceq '$result.Status = ''Stopped''' -and $node.Body.Statements[1].Extent.Text -ceq '$result.RootAcl = $null' }, $false))
    if ($errors.Count -or $results.Count -ne 1 -or $catches.Count -ne 1 -or $OriginalMemberSource -match '\$result\.HttpStatus|function Get-LeafMemberHttpFailure') { throw 'ExactUnmodifiedMemberReaderRequired' }
    $source = $OriginalMemberSource.Insert(($catches[0].Body.Extent.EndOffset - 1), '; $httpFailure = Get-LeafMemberHttpFailure $_; $result.HttpStatus = $httpFailure.HttpStatus; $result.StorageErrorCode = $httpFailure.StorageErrorCode; $httpFailure = $null ')
    $source = $source.Insert(($results[0].Extent.EndOffset - 1), "; HttpStatus = 0; StorageErrorCode = 'NotReturned' ")
    $source.Insert($ast.ParamBlock.Extent.EndOffset, ("`n" + (Get-LeafMemberHttpFailureSource) + "`n"))
}

if ($CheckOnly) {
    . ([scriptblock]::Create((Get-LeafMemberHttpFailureSource)))
    $checks = 0
    foreach ($case in @('ExactCode', 'NoResponse', 'NoHeader', 'UnknownCode', 'OutOfRange', 'DuplicateHeader', 'OversizedCode')) {
        $headers = [Net.WebHeaderCollection]::new()
        $headers['x-ms-error-code'] = 'AuthorizationPermissionMismatch'
        $record = @{ Exception = @{ Response = @{ StatusCode = 403; Headers = $headers }; Message = 'NON_CREDENTIAL_PRIVATE_MESSAGE' }; ErrorDetails = @{ Message = 'NON_CREDENTIAL_PRIVATE_BODY' } }
        switch ($case) { NoResponse { $record.Exception.Response = $null }; NoHeader { $headers.Remove('x-ms-error-code') }; UnknownCode { $headers['x-ms-error-code'] = 'NON_CREDENTIAL_PRIVATE_CODE' }; OutOfRange { $record.Exception.Response.StatusCode = 99999 }; DuplicateHeader { $record.Exception.Response.Headers = @{ 'x-ms-error-code' = @('AuthorizationFailure', 'NON_CREDENTIAL_PRIVATE_CODE') } }; OversizedCode { $headers['x-ms-error-code'] = 'x' * 81 } }
        $result = Get-LeafMemberHttpFailure $record
        $json = ConvertTo-Json -InputObject $result -Compress
        if ($result.Count -ne 2 -or $json -match 'NON_CREDENTIAL|PRIVATE|BODY|MESSAGE' -or ($case -ceq 'ExactCode' -and ($result.HttpStatus -ne 403 -or $result.StorageErrorCode -cne 'AuthorizationPermissionMismatch')) -or ($case -ceq 'NoResponse' -and ($result.HttpStatus -ne 0 -or $result.StorageErrorCode -cne 'NotReturned')) -or ($case -ceq 'NoHeader' -and $result.StorageErrorCode -cne 'NotReturned') -or ($case -cin @('UnknownCode', 'DuplicateHeader', 'OversizedCode') -and $result.StorageErrorCode -cne 'Unknown') -or ($case -ceq 'OutOfRange' -and $result.HttpStatus -ne 0)) { throw 'FixedHttpFailureFixtureRejected' }
        $checks++
    }
    Add-Type -AssemblyName System.Net.Http
    $response = [Net.Http.HttpResponseMessage]::new([Net.HttpStatusCode]::Forbidden)
    try {
        $null = $response.Headers.TryAddWithoutValidation('x-ms-error-code', 'AuthorizationFailure')
        $result = Get-LeafMemberHttpFailure @{ Exception = @{ Response = $response } }
        if ($result.HttpStatus -ne 403 -or $result.StorageErrorCode -cne 'AuthorizationFailure') { throw 'HttpResponseMessageProjectionRejected' }
    } finally { $response.Dispose() }
    $root = Split-Path $PSScriptRoot -Parent
    $tokens = $syntax = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $root 'avd/Test-ProfileNetwork.ps1'), [ref]$tokens, [ref]$syntax)
    $loader = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'Get-LeafProfileProbeFunctions' }, $false))
    if ($syntax.Count -or $loader.Count -ne 1) { throw 'PublicLoaderRequired' }; . ([scriptblock]::Create($loader[0].Extent.Text))
    foreach ($entry in @(@{ path = 'nme/Test-ProfileRootAcl.ps1'; names = @('Get-LeafProfileRootAclWorkerSource') }, @{ path = 'nme/Test-ProfileRootAclMember.ps1'; names = @('Get-LeafRootAclMemberSource') })) { . ([scriptblock]::Create(((Get-LeafProfileProbeFunctions (Join-Path $root $entry.path) $entry.names) -join "`n"))) }
    $ast = [Management.Automation.Language.Parser]::ParseInput((Get-LeafProfileRootAclWorkerSource), [ref]$tokens, [ref]$syntax)
    $projection = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -ceq 'ConvertTo-LeafProfileRootAclProjection' }, $false))
    if ($syntax.Count -or $projection.Count -ne 1) { throw 'OriginalAclProjectionRequired' }
    $original = Get-LeafRootAclMemberSource $projection[0].Extent.Text
    $source = Get-LeafRootAclAuthorizationSource $original
    $ast = [Management.Automation.Language.Parser]::ParseInput($source, [ref]$tokens, [ref]$syntax)
    $requests = @($ast.FindAll({ param($node) $node -is [Management.Automation.Language.CommandAst] -and $node.GetCommandName() -ceq 'Invoke-WebRequest' }, $true))
    if ($syntax.Count -or $requests.Count -ne 3 -or @($requests | Where-Object { $_.Extent.Text -notmatch '-Method (GET|HEAD)' -or $_.Extent.Text -notmatch '-MaximumRedirection 0' }).Count -or (Get-LeafMemberHttpFailureSource) -match '\.Message|ErrorDetails|\.Content|GetResponseStream|ToString\(') { throw 'AuthorizationDiagnosticBoundaryRejected' }
    [pscustomobject]@{ Status = 'OfflineChecksPassed'; ChecksPassed = ($checks + 2); ActualGuestSourceParsed = $true; OriginalRequestsUnchanged = $true; PrivateInputsRead = $false; GuestRequests = 0; RawErrorMaterialReturned = $false }
} else { [pscustomobject]@{ Status = 'ContractOnly'; ErrorFields = @('HttpStatus', 'StorageErrorCode'); RawErrorMaterialReturned = $false } }