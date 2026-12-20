#requires -Version 7.6
[CmdletBinding()]
param([switch]$CheckOnly, [switch]$Apply, [switch]$Verify, [switch]$OperatorApproved)

$ErrorActionPreference = 'Stop'
if (@($CheckOnly, $Apply, $Verify | Where-Object { $_ }).Count -gt 1) { throw 'Choose offline checks, preview, apply, or verification separately.' }
if ($OperatorApproved -and -not $Apply) { throw 'Operator approval is valid only with Apply.' }
if ($Apply -and -not $OperatorApproved) { throw 'Apply requires explicit operator approval.' }
$repo = Split-Path $PSScriptRoot -Parent
. (Join-Path $repo 'identity/Target.ps1')
$desired = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'desired.json') -Raw | ConvertFrom-Json -AsHashtable

function Assert-LeafSqlAuditDesiredState {
    $requiredGroups = @('BATCH_COMPLETED_GROUP', 'SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP', 'FAILED_DATABASE_AUTHENTICATION_GROUP')
    if ($desired.sqlAuditing.destination -cne 'LogAnalytics' -or $desired.sqlAuditing.diagnosticSettingName -cne 'leafit-sql-audit' -or $desired.sqlAuditing.table -cne 'SQLSecurityAuditEvents' -or $desired.sqlAuditing.retentionDays -ne 365 -or (($desired.sqlAuditing.actionGroups -join ',') -cne ($requiredGroups -join ','))) { throw 'SQL auditing desired state differs from the reviewed server policy.' }
}

function Read-LeafSqlAuditInputs {
    $values = @{}
    foreach ($line in [IO.File]::ReadAllLines((Join-Path $repo '.env'))) {
        $entry = [regex]::Match($line, '^\s*(?<key>TARGET_(?:REGION_CODE|INSTANCE|NME_RESOURCE_GROUP_NAME|NME_SQL_AUDIT_WORKSPACE_ID))\s*=\s*(?<value>.*)$')
        if (-not $entry.Success) { continue }
        $key = $entry.Groups['key'].Value
        if ($values.ContainsKey($key)) { throw 'Duplicate SQL audit target input.' }
        $values[$key] = $entry.Groups['value'].Value.Trim().Trim([char]34, [char]39)
    }
    $groupName = if ($values.TARGET_NME_RESOURCE_GROUP_NAME) { $values.TARGET_NME_RESOURCE_GROUP_NAME } else { 'rg-nme-{0}-{1}' -f $values.TARGET_REGION_CODE, $values.TARGET_INSTANCE }
    if ($groupName -notmatch '^rg-nme-swc-[0-9]{1,3}$') { throw 'A reviewed NMe resource-group input is required.' }
    $workspaceId = [string]$values.TARGET_NME_SQL_AUDIT_WORKSPACE_ID
    if ($workspaceId -notmatch '^/subscriptions/(?<subscription>[0-9a-fA-F-]{36})/resourceGroups/(?<group>[A-Za-z0-9_.()-]{1,90})/providers/Microsoft\.OperationalInsights/workspaces/(?<name>[A-Za-z0-9_.-]{1,63})$') { throw 'A private target Log Analytics workspace resource ID is required.' }
    $subscription = [guid]::Empty
    if (-not [guid]::TryParse($Matches.subscription, [ref]$subscription) -or $subscription.ToString() -cne $Settings.TARGET_SUBSCRIPTION_ID -or $Matches.group -ieq $groupName) { throw 'The audit workspace must be in the target subscription and outside the NMe resource group.' }
    return [ordered]@{ ResourceGroupName = $groupName; WorkspaceId = $workspaceId; WorkspaceGroup = $Matches.group; WorkspaceName = $Matches.name }
}

function Save-LeafSqlAuditEvidence([string]$Kind, $Value) {
    $relative = 'private/nme/sql-audit-{0}-{1}.json' -f $Kind, [DateTimeOffset]::UtcNow.ToString('yyyyMMddTHHmmssfffZ')
    git -C $repo check-ignore --quiet -- $relative
    if ($LASTEXITCODE -ne 0) { throw 'SQL audit evidence must be ignored.' }
    $tracked = @(git -C $repo ls-files -- $relative)
    if ($LASTEXITCODE -ne 0 -or $tracked.Count) { throw 'SQL audit evidence must be untracked.' }
    $path = Join-Path $repo $relative
    [IO.Directory]::CreateDirectory((Split-Path $path -Parent)) | Out-Null
    [IO.File]::WriteAllText($path, ($Value | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))
}

function Get-LeafSqlAuditPlan {
    param($Settings, $Context, $Inputs)
    Assert-LeafTargetContext $Settings $Context
    $servers = @(Get-AzResource -ResourceGroupName $Inputs.ResourceGroupName -ResourceType 'Microsoft.Sql/servers' -DefaultProfile $Context -ErrorAction Stop)
    if ($servers.Count -ne 1) { throw 'The NMe SQL server is missing or ambiguous.' }
    $server = $servers[0]
    $serverId = [string]$server.ResourceId
    $workspace = Get-AzOperationalInsightsWorkspace -ResourceGroupName $Inputs.WorkspaceGroup -Name $Inputs.WorkspaceName -DefaultProfile $Context -ErrorAction Stop
    if ($workspace.ResourceId -ine $Inputs.WorkspaceId) { throw 'The private audit workspace binding did not resolve exactly.' }
    $table = Get-AzOperationalInsightsTable -ResourceGroupName $Inputs.WorkspaceGroup -WorkspaceName $Inputs.WorkspaceName -TableName $desired.sqlAuditing.table -DefaultProfile $Context -ErrorAction Stop
    if ($table.Plan -cne 'Analytics') { throw 'The SQL audit table must remain on the Analytics plan.' }
    $databases = @(Get-AzSqlDatabase -ResourceGroupName $Inputs.ResourceGroupName -ServerName $server.Name -DefaultProfile $Context -ErrorAction Stop)
    if (-not $databases.Count) { throw 'The SQL server has no databases to receive audit events.' }
    $audit = Get-AzSqlServerAudit -ResourceGroupName $Inputs.ResourceGroupName -ServerName $server.Name -DefaultProfile $Context -ErrorAction Stop
    $groups = @($audit.AuditActionGroup | ForEach-Object { [string]$_ } | Sort-Object -Unique)
    $requiredGroups = @($desired.sqlAuditing.actionGroups | Sort-Object -Unique)
    if (@($groups | Where-Object { $_ -notin $requiredGroups }).Count -gt 0) { throw 'Existing SQL audit action groups differ from the selected policy; review before changing them.' }
    if ($audit.BlobStorageTargetState.ToString() -ceq 'Enabled' -or $audit.EventHubTargetState.ToString() -ceq 'Enabled') { throw 'An existing SQL audit destination would be overwritten; review it first.' }
    if ($audit.LogAnalyticsTargetState.ToString() -ceq 'Enabled' -and $audit.WorkspaceResourceId -ine $Inputs.WorkspaceId) { throw 'SQL auditing is already directed to another workspace.' }
    $databaseRoutes = @(foreach ($database in $databases) {
        $categories = @(Get-AzDiagnosticSettingCategory -ResourceId $database.ResourceId -ErrorAction Stop)
        if (@($categories | Where-Object Name -CEQ 'SQLSecurityAuditEvents').Count -ne 1) { throw 'A SQL database does not advertise the required audit category.' }
        $diagnosticResponse = Invoke-AzRestMethod -Method GET -Path ($database.ResourceId + '/providers/Microsoft.Insights/diagnosticSettings?api-version=2021-05-01-preview') -DefaultProfile $Context
        if ($diagnosticResponse.StatusCode -ne 200) { throw 'A SQL database diagnostic setting could not be read.' }
        $diagnostics = @( (ConvertFrom-Json -InputObject $diagnosticResponse.Content -AsHashtable).value )
        foreach ($setting in $diagnostics) {
            $auditCategory = @($setting.properties.logs | Where-Object { $_.category -ceq 'SQLSecurityAuditEvents' -and $_.enabled -eq $true }).Count -gt 0
            if ($auditCategory -and $setting.properties.workspaceId -ine $Inputs.WorkspaceId) { throw 'SQL audit events already route to another workspace.' }
        }
        $matchingRoute = @($diagnostics | Where-Object { $_.properties.workspaceId -ieq $Inputs.WorkspaceId -and @($_.properties.logs | Where-Object { $_.category -ceq 'SQLSecurityAuditEvents' -and $_.enabled -eq $true }).Count -gt 0 }).Count -gt 0
        $namedSettings = @($diagnostics | Where-Object { $_.name -ceq $desired.sqlAuditing.diagnosticSettingName })
        if ($namedSettings.Count -gt 0 -and @($namedSettings | Where-Object { $_.properties.workspaceId -ieq $Inputs.WorkspaceId -and @($_.properties.logs | Where-Object { $_.category -ceq 'SQLSecurityAuditEvents' -and $_.enabled -eq $true }).Count -gt 0 }).Count -ne 1) { throw 'The owned diagnostic setting name is already used by another configuration.' }
        if (-not $matchingRoute -and $diagnostics.Count -ge 5) { throw 'A SQL database has reached its diagnostic-setting limit.' }
        [ordered]@{ DatabaseId = [string]$database.ResourceId; RouteMatches = $matchingRoute }
    })
    $retention = [int]$table.RetentionInDays
    $totalRetention = [int]$table.TotalRetentionInDays
    $auditMatches = $audit.LogAnalyticsTargetState.ToString() -ceq 'Enabled' -and $audit.WorkspaceResourceId -ieq $Inputs.WorkspaceId -and (($groups -join ',') -ceq ($requiredGroups -join ','))
    $diagMatches = @($databaseRoutes | Where-Object { -not $_.RouteMatches }).Count -eq 0
    $tableMatches = $retention -ge $desired.sqlAuditing.retentionDays -and $totalRetention -ge $desired.sqlAuditing.retentionDays
    return [ordered]@{
        ServerId = $serverId
        ServerName = $server.Name
        ResourceGroupName = $Inputs.ResourceGroupName
        WorkspaceId = $Inputs.WorkspaceId
        WorkspaceName = $Inputs.WorkspaceName
        DatabaseRoutes = $databaseRoutes
        DatabaseCount = $databaseRoutes.Count
        TablePlan = [string]$table.Plan
        CurrentTableRetentionDays = $retention
        CurrentTableTotalRetentionDays = $totalRetention
        CurrentAuditGroups = $groups
        AuditDestinationMatches = $auditMatches
        DiagnosticSettingMatches = $diagMatches
        TableRetentionMatches = $tableMatches
        NoChange = $auditMatches -and $diagMatches -and $tableMatches
    }
}

Assert-LeafSqlAuditDesiredState
if ($CheckOnly) {
    Test-LeafTargetGuards | Out-Null
    $sample = '/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/rg-audit-swc-001/providers/Microsoft.OperationalInsights/workspaces/workspace-audit'
    if ($sample -notmatch '^/subscriptions/(?<subscription>[0-9a-fA-F-]{36})/resourceGroups/(?<group>[A-Za-z0-9_.()-]{1,90})/providers/Microsoft\.OperationalInsights/workspaces/(?<name>[A-Za-z0-9_.-]{1,63})$' -or $Matches.group -ieq 'rg-nme-swc-001') { throw 'The SQL audit workspace binding fixture failed.' }
    if (-not (Get-Command Set-AzSqlServerAudit -ErrorAction SilentlyContinue) -or -not (Get-Command Update-AzOperationalInsightsTable -ErrorAction SilentlyContinue) -or -not (Get-Command New-AzDiagnosticSetting -ErrorAction SilentlyContinue) -or -not (Get-Command New-AzDiagnosticSettingLogSettingsObject -ErrorAction SilentlyContinue)) { throw 'The native SQL audit, table-retention, and diagnostic-setting cmdlets are required.' }
    [pscustomobject]@{ Mode = 'CheckOnly'; DesiredStateValid = $true; TargetGuards = 'PASS'; NativeCmdletsAvailable = $true; CloudRequests = 0; AzureChangesMade = $false }
    return
}

$settings = Read-LeafPrivateTarget -RepositoryRoot $repo
$context = Get-AzContext
Assert-LeafTargetContext $settings $context
$inputs = Read-LeafSqlAuditInputs
$plan = Get-LeafSqlAuditPlan $settings $context $inputs
$sourceHash = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash
$desiredHash = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'desired.json') -Algorithm SHA256).Hash
if ($Verify) {
    if (-not $plan.NoChange) { throw 'SQL audit readback does not match desired state.' }
    $evidence = [ordered]@{ timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); targetVerified = $true; sourceSha256 = $sourceHash; desiredStateSha256 = $desiredHash; auditEnabled = $plan.AuditDestinationMatches; diagnosticRouteVerified = $plan.DiagnosticSettingMatches; tableRetentionDays = $plan.CurrentTableRetentionDays; tableTotalRetentionDays = $plan.CurrentTableTotalRetentionDays; noChange = $true; azureChangesMade = $false }
    Save-LeafSqlAuditEvidence 'verification' $evidence
    [pscustomobject]@{ Mode = 'Verification'; AuditEnabled = $true; DiagnosticRouteVerified = $true; RetentionDays = $plan.CurrentTableRetentionDays; NoChange = $true; AzureChangesMade = $false }
    return
}
if (-not $Apply) {
    $evidence = [ordered]@{ timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); targetVerified = $true; sourceSha256 = $sourceHash; desiredStateSha256 = $desiredHash; resourceGroupName = $plan.ResourceGroupName; serverId = $plan.ServerId; workspaceId = $plan.WorkspaceId; tablePlan = $plan.TablePlan; currentRetentionDays = $plan.CurrentTableRetentionDays; currentTotalRetentionDays = $plan.CurrentTableTotalRetentionDays; auditDestinationMatches = $plan.AuditDestinationMatches; diagnosticRouteMatches = $plan.DiagnosticSettingMatches; noChange = $plan.NoChange; azureChangesMade = $false }
    Save-LeafSqlAuditEvidence 'preview' $evidence
    [pscustomobject]@{ Mode = 'Preview'; TargetVerified = $true; AuditDestinationMatches = $plan.AuditDestinationMatches; DiagnosticRouteMatches = $plan.DiagnosticSettingMatches; CurrentRetentionDays = $plan.CurrentTableRetentionDays; RequiredRetentionDays = $desired.sqlAuditing.retentionDays; NoChange = $plan.NoChange; AzureChangesMade = $false }
    return
}
if ($plan.NoChange) {
    [pscustomobject]@{ Mode = 'Apply'; NoChange = $true; AzureChangesMade = $false }
    return
}
try {
    $stage = 'TableRetention'
    if (-not $plan.TableRetentionMatches) {
        $totalRetention = [Math]::Max([int]$desired.sqlAuditing.retentionDays, [int]$plan.CurrentTableTotalRetentionDays)
        $null = Update-AzOperationalInsightsTable -ResourceGroupName $inputs.WorkspaceGroup -WorkspaceName $inputs.WorkspaceName -TableName $desired.sqlAuditing.table -RetentionInDays $desired.sqlAuditing.retentionDays -TotalRetentionInDays $totalRetention -DefaultProfile $context -ErrorAction Stop
        $table = Get-AzOperationalInsightsTable -ResourceGroupName $inputs.WorkspaceGroup -WorkspaceName $inputs.WorkspaceName -TableName $desired.sqlAuditing.table -DefaultProfile $context -ErrorAction Stop
        if ($table.Plan -cne 'Analytics' -or $table.RetentionInDays -lt $desired.sqlAuditing.retentionDays -or $table.TotalRetentionInDays -lt $desired.sqlAuditing.retentionDays) { throw 'Table retention readback failed.' }
    }
    if (-not $plan.AuditDestinationMatches -or -not $plan.DiagnosticSettingMatches) {
        Assert-LeafTargetContext $settings (Get-AzContext)
        if (-not $plan.AuditDestinationMatches) { $stage = 'SqlServerAudit'; $null = Set-AzSqlServerAudit -ResourceGroupName $inputs.ResourceGroupName -ServerName $plan.ServerName -AuditActionGroup $desired.sqlAuditing.actionGroups -LogAnalyticsTargetState Enabled -WorkspaceResourceId $inputs.WorkspaceId -DefaultProfile $context -ErrorAction Stop }
        foreach ($databaseRoute in $plan.DatabaseRoutes | Where-Object { -not $_.RouteMatches }) {
            $stage = 'DiagnosticSetting'
            $log = New-AzDiagnosticSettingLogSettingsObject -Enabled $true -Category 'SQLSecurityAuditEvents'
            $null = New-AzDiagnosticSetting -Name $desired.sqlAuditing.diagnosticSettingName -ResourceId $databaseRoute.DatabaseId -WorkspaceId $inputs.WorkspaceId -Log @($log) -ErrorAction Stop
        }
    }
} catch {
    $status = $null
    $code = 'unknown'
    try { if ($_.Exception.Response.StatusCode) { $status = [int]$_.Exception.Response.StatusCode } } catch { }
    try {
        $message = [string]$_.ErrorDetails.Message
        $jsonStart = $message.IndexOf('{')
        if ($jsonStart -ge 0) {
            $failure = $message.Substring($jsonStart) | ConvertFrom-Json -AsHashtable -ErrorAction Stop
            if ($failure.error.code -match '^[A-Za-z0-9._-]{1,80}$') { $code = [string]$failure.error.code }
        }
    } catch { }
    Save-LeafSqlAuditEvidence 'failure' ([ordered]@{ timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); targetVerified = $true; sourceSha256 = $sourceHash; desiredStateSha256 = $desiredHash; stage = $stage; httpStatus = $status; errorCode = $code; exceptionType = $_.Exception.GetType().Name; azureChangesMade = $true })
    throw "SQL audit apply failed at $stage (HTTP $status; $code); inspect current readback before retrying."
}
$finalPlan = Get-LeafSqlAuditPlan $settings (Get-AzContext) $inputs
if (-not $finalPlan.NoChange) { throw 'SQL audit apply did not converge; inspect private readback before retrying.' }
$evidence = [ordered]@{ timeUtc = [DateTimeOffset]::UtcNow.ToString('o'); targetVerified = $true; sourceSha256 = $sourceHash; desiredStateSha256 = $desiredHash; resourceGroupName = $finalPlan.ResourceGroupName; serverId = $finalPlan.ServerId; workspaceId = $finalPlan.WorkspaceId; auditEnabled = $finalPlan.AuditDestinationMatches; diagnosticRouteVerified = $finalPlan.DiagnosticSettingMatches; tableRetentionDays = $finalPlan.CurrentTableRetentionDays; tableTotalRetentionDays = $finalPlan.CurrentTableTotalRetentionDays; noChange = $true; azureChangesMade = $true }
Save-LeafSqlAuditEvidence 'apply' $evidence
[pscustomobject]@{ Mode = 'Apply'; AuditEnabled = $true; DiagnosticRouteVerified = $true; RetentionDays = $finalPlan.CurrentTableRetentionDays; NoChange = $false; AzureChangesMade = $true }
