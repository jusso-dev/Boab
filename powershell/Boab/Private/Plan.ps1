# Transition plan generation, port of src/plan.rs and model::plan helpers.

function Get-BoabMilestoneForTier {
    param([int]$Tier)
    if ($Tier -le 2) { return 'y2028' }
    'y2030'
}

function Get-BoabFrontLoadedTargetDate {
    # model::plan::front_loaded_target_date at 00:00:00 UTC, iso8601-serialised.
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Milestone, [int]$Tier)
    $month = switch ($Tier) { 1 { 3 } 2 { 6 } 3 { 9 } default { 12 } }
    Format-BoabIso8601Parts -Parts @{
        Year = (Get-BoabMilestoneYear $Milestone); Month = $month; Day = 1
        Hour = 0; Minute = 0; Second = 0; Nanosecond = 0; OffsetMinutes = 0
    }
}

function New-BoabTransitionPlan {
    # plan::generate
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Workspace,
        [Parameter(Mandatory)][string]$Milestone,
        [AllowNull()]$Name
    )
    $weights = (Read-BoabConfig -Workspace $Workspace).scoring
    $inventory = Get-BoabStoredInventory -Workspace $Workspace
    $systems = Get-BoabStoredSystem -Workspace $Workspace
    $year = (Get-BoabNow).UtcDateTime.Year
    $milestoneYear = Get-BoabMilestoneYear $Milestone

    $scored = New-BoabList
    foreach ($a in $inventory) {
        $sys = Find-BoabSystemById -Systems $systems -Id $a.system_id
        $s = Get-BoabRiskScore -Asset $a -System $sys -CurrentYear $year -Weights $weights
        $ms = if ($null -ne $a.target_milestone -and [string]$a.target_milestone -ne '') { [string]$a.target_milestone } else { Get-BoabMilestoneForTier -Tier $s.triage_tier }
        if ((Get-BoabMilestoneYear $ms) -le $milestoneYear) {
            $scored.Add(@{ Asset = $a; Score = $s })
        }
    }
    $sorted = Sort-BoabStable -Items $scored -Compare {
        param($x, $y)
        $c = ([double]$y.Score.priority).CompareTo([double]$x.Score.priority)
        if ($c -ne 0) { return $c }
        $c = ([int]$x.Score.migration_difficulty).CompareTo([int]$y.Score.migration_difficulty)
        if ($c -ne 0) { return $c }
        Compare-BoabOrdinal $x.Asset.name $y.Asset.name
    }
    $planName = if ($null -ne $Name) { [string]$Name } else { 'PQC transition plan {0}' -f $milestoneYear }
    $plan = New-BoabPlanRecord -Name $planName -Milestone $Milestone
    foreach ($entry in $sorted) {
        $asset = $entry.Asset; $score = $entry.Score
        $plan.items.Add([ordered]@{
                id              = New-BoabUuid
                crypto_asset_id = $asset.id
                asset_name      = $asset.name
                algorithm_name  = $asset.algorithm_name
                triage_tier     = $score.triage_tier
                priority        = $score.priority
                target_action   = $score.recommended_action
                target_date     = Get-BoabFrontLoadedTargetDate -Milestone $Milestone -Tier $score.triage_tier
                assignee        = $null
                notes           = $null
                status          = 'pending'
            })
    }
    $plan
}

function Test-BoabDefaultPlanAction {
    param([int]$Tier, [string]$Action)
    if ($script:BoabSpecificActions.Values -ccontains $Action) { return $true }
    foreach ($at in $script:BoabEnums.AssetType) {
        if ((Get-BoabRecommendedAction -Tier $Tier -AssetType $at) -ceq $Action) { return $true }
        if ((Get-BoabBrokenAlgorithmAction -AssetType $at) -ceq $Action) { return $true }
    }
    $false
}

function Update-BoabTransitionPlan {
    # plan::regenerate: regenerate preserving user edits for unchanged assets.
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Workspace, [Parameter(Mandatory)][string]$Id)
    $existing = Get-BoabStoredPlan -Workspace $Workspace -Id $Id
    $edits = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    foreach ($i in $existing.items) { $edits[$i.crypto_asset_id] = $i }
    $regenerated = New-BoabTransitionPlan -Workspace $Workspace -Milestone $existing.milestone -Name $existing.name
    $regenerated.id = $existing.id
    foreach ($item in $regenerated.items) {
        if (-not $edits.ContainsKey($item.crypto_asset_id)) { continue }
        $prev = $edits[$item.crypto_asset_id]
        $item.id = $prev.id
        $tierChanged = ([int]$prev.triage_tier) -ne ([int]$item.triage_tier)
        if ($prev.target_action -cne $item.target_action -and (-not $tierChanged -or -not (Test-BoabDefaultPlanAction -Tier ([int]$prev.triage_tier) -Action $prev.target_action))) {
            $item.target_action = $prev.target_action
        }
        if ($null -eq $prev.target_date) {
            if ($null -ne $item.target_date) { $item.target_date = $null }
        }
        else {
            $prevDefaultDate = Get-BoabFrontLoadedTargetDate -Milestone $existing.milestone -Tier ([int]$prev.triage_tier)
            $sameAsNew = $null -ne $item.target_date -and (Get-BoabIso8601Key $prev.target_date) -eq (Get-BoabIso8601Key $item.target_date)
            $sameAsOldDefault = (Get-BoabIso8601Key $prev.target_date) -eq (Get-BoabIso8601Key $prevDefaultDate)
            if (-not $sameAsNew -and (-not $tierChanged -or -not $sameAsOldDefault)) { $item.target_date = $prev.target_date }
        }
        if ($null -ne $prev.assignee) { $item.assignee = $prev.assignee }
        if ($null -ne $prev.notes) { $item.notes = $prev.notes }
        if ($prev.status -cne 'pending') { $item.status = $prev.status }
    }
    $regenerated
}

function ConvertFrom-BoabPlanTargetDate {
    param([Parameter(Mandatory)][string]$Value)
    $trimmed = $Value.Trim()
    if ($trimmed -notmatch '^(\d{4})-(\d{2})-(\d{2})$') {
        throw (New-BoabException ("invalid target_date '{0}': expected YYYY-MM-DD" -f $Value))
    }
    $y = [int]$Matches[1]; $m = [int]$Matches[2]; $d = [int]$Matches[3]
    if ($m -lt 1 -or $m -gt 12) {
        throw (New-BoabException ("invalid target_date '{0}': invalid month" -f $Value))
    }
    try {
        [void][datetime]::new($y, $m, $d, 0, 0, 0, [System.DateTimeKind]::Utc)
    }
    catch {
        throw (New-BoabException ("invalid target_date '{0}': invalid calendar date" -f $Value))
    }
    Format-BoabIso8601Parts -Parts @{
        Year = $y; Month = $m; Day = $d
        Hour = 0; Minute = 0; Second = 0; Nanosecond = 0; OffsetMinutes = 0
    }
}

function Format-BoabPlanDateShort {
    param($IsoValue)
    if ($null -eq $IsoValue -or [string]$IsoValue -eq '') { return '-' }
    $s = [string]$IsoValue
    if ($s -match '^[+-]?0*(\d{4})-(\d{2})-(\d{2})') {
        return ('{0}-{1}-{2}' -f $Matches[1], $Matches[2], $Matches[3])
    }
    $s
}

function Edit-BoabTransitionPlanItem {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Workspace,
        [Parameter(Mandatory)][string]$PlanId,
        [Parameter(Mandatory)][string]$ItemOrAssetId,
        [AllowNull()]$Status,
        [AllowNull()]$Assignee,
        [AllowNull()]$TargetDate,
        [AllowNull()]$Action,
        [AllowNull()]$Notes
    )
    if ($null -eq $Status -and $null -eq $Assignee -and $null -eq $TargetDate -and $null -eq $Action -and $null -eq $Notes) {
        throw (New-BoabException 'no changes specified; pass at least one of --status, --assignee, --target-date, --action, or --notes')
    }
    $normStatus = $null
    if ($null -ne $Status) {
        $normStatus = (ConvertTo-BoabAsciiLower ([string]$Status).Trim()).Replace('-', '_')
        if ($normStatus -notin @('pending', 'in_progress', 'complete', 'deferred', 'not_applicable')) {
            throw (New-BoabException ("unknown plan item status: {0} (expected pending|in_progress|complete|deferred|not_applicable)" -f $normStatus))
        }
    }
    $plan = Get-BoabStoredPlan -Workspace $Workspace -Id $PlanId
    $matched = $null
    foreach ($item in $plan.items) {
        if ([string]$item.id -ceq $ItemOrAssetId -or [string]$item.crypto_asset_id -ceq $ItemOrAssetId) {
            $matched = $item
            break
        }
    }
    if ($null -eq $matched) {
        throw (New-BoabException ("no item or asset {0} found in plan {1}" -f $ItemOrAssetId, $PlanId))
    }
    if ($null -ne $normStatus) { $matched.status = $normStatus }
    if ($null -ne $Assignee) {
        $matched.assignee = if ([string]$Assignee -ceq '') { $null } else { [string]$Assignee }
    }
    if ($null -ne $TargetDate) {
        $matched.target_date = if (([string]$TargetDate).Trim() -ceq '') { $null } else { ConvertFrom-BoabPlanTargetDate -Value ([string]$TargetDate) }
    }
    if ($null -ne $Action) {
        $trimmed = ([string]$Action).Trim()
        if ($trimmed -ceq '') { throw (New-BoabException '--action cannot be empty') }
        $matched.target_action = $trimmed
    }
    if ($null -ne $Notes) {
        $matched.notes = if ([string]$Notes -ceq '') { $null } else { [string]$Notes }
    }
    Save-BoabStoredPlan -Workspace $Workspace -Plan $plan
    [pscustomobject]@{ Plan = $plan; ItemId = [string]$matched.id }
}
