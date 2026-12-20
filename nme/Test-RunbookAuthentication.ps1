#description: Verify the expected NMe service principal with a read-only subscription request.
#tags: ChatGPT, LeafIT, Validation
#execution mode: Individual
<#
Variables:
{
    "ExpectedTenantId": {
        "Description": "Reviewed private target tenant ID.",
        "IsRequired": true
    },
    "ExpectedSubscriptionId": {
        "Description": "Reviewed private target subscription ID.",
        "IsRequired": true
    },
    "ExpectedApplicationId": {
        "Description": "Reviewed NMe primary application client ID.",
        "IsRequired": true
    }
}
#>

$ErrorActionPreference = 'Stop'

function Assert-NmeRunbookIdentity($Context, [string]$TenantId, [string]$SubscriptionId, [string]$ApplicationId) {
    foreach ($value in @($TenantId, $SubscriptionId, $ApplicationId)) {
        $parsed = [guid]::Empty
        if (-not [guid]::TryParse($value, [ref]$parsed) -or $parsed -eq [guid]::Empty) { throw 'The reviewed target identity inputs are invalid.' }
    }
    if (-not $Context -or $Context.Tenant.Id -ine $TenantId -or $Context.Subscription.Id -ine $SubscriptionId -or $Context.Account.Id -ine $ApplicationId -or $Context.Account.Type -ine 'ServicePrincipal') { throw 'The runbook authentication context does not match the reviewed NMe service principal and target.' }
}

if ('-CheckOnly' -in $args) {
    $tenant = [guid]::NewGuid().ToString()
    $subscription = [guid]::NewGuid().ToString()
    $application = [guid]::NewGuid().ToString()
    $fixture = @{ Tenant = @{ Id = $tenant }; Subscription = @{ Id = $subscription }; Account = @{ Id = $application; Type = 'ServicePrincipal' } }
    Assert-NmeRunbookIdentity $fixture $tenant $subscription $application
    foreach ($change in @('Tenant', 'Subscription', 'Application', 'AccountType', 'InvalidInput', 'MissingContext')) {
        $invalid = $fixture | ConvertTo-Json -Depth 5 | ConvertFrom-Json
        $tenantInput = $tenant
        switch ($change) {
            Tenant { $invalid.Tenant.Id = [guid]::NewGuid().ToString() }
            Subscription { $invalid.Subscription.Id = [guid]::NewGuid().ToString() }
            Application { $invalid.Account.Id = [guid]::NewGuid().ToString() }
            AccountType { $invalid.Account.Type = 'User' }
            InvalidInput { $tenantInput = 'not-an-identity' }
            MissingContext { $invalid = $null }
        }
        $rejected = $false
        try { Assert-NmeRunbookIdentity $invalid $tenantInput $subscription $application } catch { $rejected = $true }
        if (-not $rejected) { throw 'A wrong-target authentication fixture was accepted.' }
    }
    $ExpectedTenantId = $tenant
    $ExpectedSubscriptionId = $subscription
    $ExpectedApplicationId = $application
    $readCount = @{ Value = 0 }
    function Get-AzContext { return $fixture }
    function Get-AzSubscription {
        param($SubscriptionId, $TenantId, $DefaultProfile)
        if ($SubscriptionId -cne $subscription -or $TenantId -cne $tenant -or $DefaultProfile.Account.Id -cne $application) { throw 'The mocked native subscription request received the wrong target.' }
        $readCount.Value++
        return [pscustomobject]@{ Id = $subscription; TenantId = $tenant; State = 'Enabled' }
    }
    $source = [IO.File]::ReadAllText($PSCommandPath)
    $nativeResult = & ([scriptblock]::Create($source)) -TenantGroupName group-fixture -TenantName name-fixture | ConvertFrom-Json
    if ($nativeResult.AuthenticationContextVerified -ne $true -or $nativeResult.TargetSubscriptionGetSucceeded -ne $true -or $nativeResult.ResourceChangesPerformed -ne $false -or $readCount.Value -ne 1) { throw 'The metadata-injected native invocation fixture did not perform exactly one mocked subscription GET.' }
    [pscustomobject]@{ OfflineChecksPassed = $true; WrongTargetFixturesRejected = 6; NmeInjectedInputInvocationVerified = $true; MockedSubscriptionGets = $readCount.Value; AzureCallsMade = $false }
    return
}

$context = Get-AzContext -ErrorAction Stop
Assert-NmeRunbookIdentity $context $ExpectedTenantId $ExpectedSubscriptionId $ExpectedApplicationId
try { $subscriptions = @(Get-AzSubscription -SubscriptionId $ExpectedSubscriptionId -TenantId $ExpectedTenantId -DefaultProfile $context -ErrorAction Stop) }
catch { throw 'The target subscription GET failed; no sign-in, retry, context switch, or resource change was attempted.' }
if ($subscriptions.Count -ne 1 -or $subscriptions[0].Id -ine $ExpectedSubscriptionId -or $subscriptions[0].TenantId -ine $ExpectedTenantId -or $subscriptions[0].State -ine 'Enabled') { throw 'The target subscription GET did not return the expected enabled subscription.' }
[pscustomobject]@{ AuthenticationContextVerified = $true; TargetSubscriptionGetSucceeded = $true; ResourceChangesPerformed = $false } | ConvertTo-Json -Compress