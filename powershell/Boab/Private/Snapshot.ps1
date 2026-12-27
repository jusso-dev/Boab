# Point-in-time inventory snapshots, SHA-256 integrity verification, and diffing.
# Port of src/snapshot.rs producing byte-identical SHA-256 digests and diff output.

$script:BoabMaxSnapshotBytes = 64L * 1024L * 1024L

function Test-BoabSnapshotLabel {
    param([AllowNull()][AllowEmptyString()][string]$Label)
    if ([string]::IsNullOrEmpty($Label) -or $Label.Length -gt 80) {
        throw (New-BoabException 'snapshot label must be 1 to 80 characters')
    }
    if ($Label.StartsWith('.') -or $Label.Contains('..')) {
        throw (New-BoabException "snapshot label must not start with '.' or contain '..'")
    }
    if ($Label -notmatch '^[A-Za-z0-9._-]+\z') {
        throw (New-BoabException "snapshot label may only contain ASCII letters, digits, '-', '_' and '.'")
    }
}

function Get-BoabDefaultSnapshotLabel {
    param([datetimeoffset]$Now)
    $u = $Now.UtcDateTime
    '{0:D4}{1:D2}{2:D2}-{3:D2}{4:D2}{5:D2}Z' -f $u.Year, $u.Month, $u.Day, $u.Hour, $u.Minute, $u.Second
}

function Get-BoabSnapshotPosture {
    param([long]$Total, [long]$Vulnerable, [long]$Unknown, [long]$Tier1, [long]$Tier2)
    $exposed = $Vulnerable + $Unknown
    $exposedPct = if ($Total -eq 0) { [single]0.0 } else { ([single]$exposed) * [single]100.0 / ([single]$Total) }
    if ($Tier1 -gt 0) { return 'critical' }
    if ($Tier2 -gt 0 -or ($Total -gt 0 -and $exposedPct -ge [single]50.0)) { return 'high' }
    if ($exposed -gt 0) { return 'moderate' }
    'low'
}

function Get-BoabSnapshotKeyForAsset {
    param($Asset, [hashtable]$Workspace, [AllowNull()][string]$Collector)
    $ps = $Asset.parameter_set
    $target = Get-BoabJsonStr (Get-BoabJsonField $ps 'scan_target')
    $local = Get-BoabJsonStr (Get-BoabJsonField $ps 'local_key')
    if ($null -ne $target -and $null -ne $local) {
        $stored = Get-BoabJsonStr (Get-BoabJsonField $ps 'occurrence_key')
        $legacy = Get-BoabOccurrenceKey $target $local
        $owned = ($stored -ceq $legacy) -or ($null -ne $Collector -and $stored -ceq (Get-BoabOccurrenceKey ("$Collector/$target") $local))
        if ($owned -and [System.IO.Path]::IsPathFullyQualified($target)) {
            $rel = [System.IO.Path]::GetRelativePath($Workspace.Root, $target)
            if ($rel -ne '..' -and -not $rel.StartsWith('..' + [System.IO.Path]::DirectorySeparatorChar) -and -not [System.IO.Path]::IsPathRooted($rel)) {
                $relNorm = if ($rel -eq '.') { './' } else { './' + $rel.Replace([System.IO.Path]::DirectorySeparatorChar, '/').Replace('\', '/') }
                return (Get-BoabOccurrenceKey $relNorm $local)
            }
        }
    }
    Get-BoabAssetDedupKey -Asset $Asset
}

function ConvertTo-BoabSnapshotSummary {
    param($Summary)
    $out = [ordered]@{
        total_assets       = [long]$Summary.total_assets
        vulnerable         = [long]$Summary.vulnerable
        unknown            = [long]$Summary.unknown
        hybrid             = [long]$Summary.hybrid
        resistant          = [long]$Summary.resistant
        symmetric_ok       = [long]$Summary.symmetric_ok
        tier_1             = [long]$Summary.tier_1
        tier_2             = [long]$Summary.tier_2
        tier_3             = [long]$Summary.tier_3
        tier_4             = [long]$Summary.tier_4
        classically_broken = [long]$Summary.classically_broken
        unassigned_assets  = [long]$Summary.unassigned_assets
        migrated           = [long]$Summary.migrated
        in_progress        = [long]$Summary.in_progress
        planned            = [long]$Summary.planned
        not_started        = [long]$Summary.not_started
        posture            = [string]$Summary.posture
    }
    $cov = Get-BoabJsonField $Summary 'coverage'
    if ($null -ne $cov) {
        $out['coverage'] = [ordered]@{
            assessed   = [long]$cov.assessed
            incomplete = [long]$cov.incomplete
        }
    }
    $out
}

function ConvertTo-BoabSnapshotAsset {
    param($Asset)
    $out = [ordered]@{
        dedup_key               = [string]$Asset.dedup_key
        id                      = [string]$Asset.id
        name                    = [string]$Asset.name
        asset_type              = [string]$Asset.asset_type
        algorithm_name          = [string]$Asset.algorithm_name
        pqc_status              = [string]$Asset.pqc_status
        migration_status        = [string]$Asset.migration_status
        system_name             = if ($null -ne $Asset.system_name) { [string]$Asset.system_name } else { $null }
        priority                = [single]$Asset.priority
        triage_tier             = [long]$Asset.triage_tier
        algorithm_vulnerability = [long]$Asset.algorithm_vulnerability
    }
    $probe = Get-BoabJsonStr (Get-BoabJsonField $Asset 'pqc_probe')
    if ($null -ne $probe) { $out['pqc_probe'] = $probe }
    $out
}

function ConvertTo-BoabSnapshotRecord {
    param($Raw)
    if ($null -eq $Raw -or -not (Test-BoabJsonObjectLike $Raw)) {
        throw (New-BoabException 'expected snapshot JSON object')
    }
    $summary = ConvertTo-BoabSnapshotSummary $Raw.summary
    $systems = New-BoabList
    if ($null -ne $Raw.systems) {
        foreach ($s in $Raw.systems) { $systems.Add((ConvertTo-BoabSystemRecord $s)) }
    }
    $assets = New-BoabList
    if ($null -ne $Raw.assets) {
        foreach ($a in $Raw.assets) { $assets.Add((ConvertTo-BoabSnapshotAsset $a)) }
    }
    [ordered]@{
        schema_version = [long]$Raw.schema_version
        label          = [string]$Raw.label
        created_at     = ConvertTo-BoabCanonicalRfc3339 -Text ([string]$Raw.created_at)
        tool_version   = [string]$Raw.tool_version
        content_sha256 = [string]$Raw.content_sha256
        summary        = $summary
        systems        = $systems
        assets         = $assets
    }
}

function Get-BoabSnapshotDigest {
    param($Summary, $Systems, $Assets)
    $normSummary = ConvertTo-BoabSnapshotSummary $Summary
    $normSystems = New-BoabList
    foreach ($s in $Systems) { $normSystems.Add((ConvertTo-BoabSystemRecord $s)) }
    $normAssets = New-BoabList
    foreach ($a in $Assets) { $normAssets.Add((ConvertTo-BoabSnapshotAsset $a)) }

    $tuple = New-BoabList
    $tuple.Add($normSummary)
    $tuple.Add($normSystems)
    $tuple.Add($normAssets)
    $compact = ConvertTo-BoabJson -InputObject $tuple -Compress
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($compact)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        [System.Convert]::ToHexString($sha.ComputeHash($bytes)).ToLowerInvariant()
    }
    finally {
        $sha.Dispose()
    }
}

function Test-BoabSnapshotIntegrity {
    param($Snapshot)
    $ver = [long]$Snapshot.schema_version
    if ($ver -ne 1L -and $ver -ne 2L) {
        throw (New-BoabException ("unsupported snapshot schema {0}" -f $ver))
    }
    $expected = Get-BoabSnapshotDigest -Summary $Snapshot.summary -Systems $Snapshot.systems -Assets $Snapshot.assets
    [string]::Equals($expected, [string]$Snapshot.content_sha256, [System.StringComparison]::OrdinalIgnoreCase)
}

function New-BoabSnapshotSummaryFromScored {
    param($Scored, $Systems)
    $vulnerable = 0L; $unknown = 0L; $hybrid = 0L; $resistant = 0L; $symmetricOk = 0L
    $tier1 = 0L; $tier2 = 0L; $tier3 = 0L; $tier4 = 0L
    $broken = 0L; $unassigned = 0L
    $migrated = 0L; $inProgress = 0L; $planned = 0L; $notStarted = 0L
    foreach ($entry in $Scored) {
        $a = $entry.Asset
        $s = $entry.Score
        switch -CaseSensitive ([string]$a.pqc_status) {
            'vulnerable' { $vulnerable++ }
            'unknown' { $unknown++ }
            'hybrid' { $hybrid++ }
            'resistant' { $resistant++ }
            'symmetric_ok' { $symmetricOk++ }
        }
        switch ([int]$s.triage_tier) {
            1 { $tier1++ }
            2 { $tier2++ }
            3 { $tier3++ }
            default { $tier4++ }
        }
        if ([int]$s.algorithm_vulnerability -ge 10) { $broken++ }
        if ($null -eq (Find-BoabSystemById -Systems $Systems -Id $a.system_id)) { $unassigned++ }
        switch -CaseSensitive ([string]$a.migration_status) {
            'migrated' { $migrated++ }
            'in_progress' { $inProgress++ }
            'planned' { $planned++ }
            'not_started' { $notStarted++ }
        }
    }
    $total = [long]$Scored.Count
    $posture = Get-BoabSnapshotPosture -Total $total -Vulnerable $vulnerable -Unknown $unknown -Tier1 $tier1 -Tier2 $tier2
    [ordered]@{
        total_assets       = $total
        vulnerable         = $vulnerable
        unknown            = $unknown
        hybrid             = $hybrid
        resistant          = $resistant
        symmetric_ok       = $symmetricOk
        tier_1             = $tier1
        tier_2             = $tier2
        tier_3             = $tier3
        tier_4             = $tier4
        classically_broken = $broken
        unassigned_assets  = $unassigned
        migrated           = $migrated
        in_progress        = $inProgress
        planned            = $planned
        not_started        = $notStarted
        posture            = $posture
    }
}

function New-BoabLiveSnapshot {
    param([hashtable]$Workspace, [string]$Label)
    $weights = (Read-BoabConfig -Workspace $Workspace).scoring
    $systems = Get-BoabStoredSystem -Workspace $Workspace
    $inventory = Get-BoabStoredInventory -Workspace $Workspace
    $scans = Get-BoabScanSummaries $Workspace
    $now = Get-BoabNow
    $year = $now.UtcDateTime.Year

    $scored = New-BoabList
    foreach ($a in $inventory) {
        $sys = Find-BoabSystemById -Systems $systems -Id $a.system_id
        $score = Get-BoabRiskScore -Asset $a -System $sys -CurrentYear $year -Weights $weights
        $scored.Add(@{ Asset = $a; System = $sys; Score = $score })
    }

    $summary = New-BoabSnapshotSummaryFromScored -Scored $scored -Systems $systems
    $coverage = Get-BoabCoverage $Workspace $scans
    $covLabel = Get-BoabCoverageLabel $coverage
    if ($covLabel -cne 'assessed') { $summary.posture = $covLabel }
    $summary['coverage'] = [ordered]@{
        assessed   = [long]$coverage.assessed
        incomplete = [long]$coverage.incomplete
    }

    $collectorPath = Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Dir) 'collector-id.json'
    $collector = if ([System.IO.File]::Exists($collectorPath)) { [string](Read-BoabJsonFile $collectorPath) } else { $null }

    $assets = New-BoabList
    foreach ($entry in $scored) {
        $a = $entry.Asset
        $s = $entry.Score
        $sysName = if ($null -ne $entry.System) { [string]$entry.System.name } else { $null }
        $dk = Get-BoabSnapshotKeyForAsset -Asset $a -Workspace $Workspace -Collector $collector
        $assets.Add((ConvertTo-BoabSnapshotAsset @{
                dedup_key               = $dk
                id                      = [string]$a.id
                name                    = [string]$a.name
                asset_type              = [string]$a.asset_type
                algorithm_name          = [string]$a.algorithm_name
                pqc_status              = [string]$a.pqc_status
                migration_status        = [string]$a.migration_status
                system_name             = $sysName
                priority                = [single]$s.priority
                triage_tier             = [long]$s.triage_tier
                algorithm_vulnerability = [long]$s.algorithm_vulnerability
                pqc_probe               = Get-BoabJsonStr (Get-BoabJsonField $a.parameter_set 'pqc_probe')
            }))
    }
    $assets = Sort-BoabStable -Items $assets -Compare {
        param($x, $y)
        $c = [System.StringComparer]::Ordinal.Compare([string]$x.dedup_key, [string]$y.dedup_key)
        if ($c -ne 0) { return $c }
        [System.StringComparer]::Ordinal.Compare([string]$x.id, [string]$y.id)
    }

    $digest = Get-BoabSnapshotDigest -Summary $summary -Systems $systems -Assets $assets
    [ordered]@{
        schema_version = [long]2
        label          = $Label
        created_at     = Format-BoabRfc3339 -Value $now
        tool_version   = $script:BoabVersion
        content_sha256 = $digest
        summary        = $summary
        systems        = $systems
        assets         = $assets
    }
}

function Save-BoabSnapshot {
    param([hashtable]$Workspace, [AllowNull()][string]$Label, [AllowNull()][string]$OutputPath)
    $now = Get-BoabNow
    $finalLabel = if ([string]::IsNullOrEmpty($Label)) { Get-BoabDefaultSnapshotLabel -Now $now } else { Test-BoabSnapshotLabel -Label $Label; $Label }
    $snap = New-BoabLiveSnapshot -Workspace $Workspace -Label $finalLabel
    $snapDir = Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Dir) 'snapshots'
    $path = Join-BoabPath $snapDir ("{0}.json" -f $finalLabel)
    Write-BoabJsonFile -Path $path -Value $snap
    if (-not [string]::IsNullOrEmpty($OutputPath)) {
        Write-BoabJsonFile -Path (Resolve-BoabFullPath -Path $OutputPath) -Value $snap
    }
    @{ Snapshot = $snap; Path = $path }
}

function Read-BoabSnapshotBoundedJson {
    param([string]$Path)
    if (-not [System.IO.File]::Exists($Path)) {
        throw (New-BoabException ("read {0}: file not found" -f $Path))
    }
    $fi = [System.IO.FileInfo]::new($Path)
    if ($fi.Length -gt $script:BoabMaxSnapshotBytes) {
        throw (New-BoabException ("{0} exceeds maximum size of 64 MiB" -f $Path))
    }
    Read-BoabJsonFile -Path $Path
}

function Resolve-BoabSnapshotFilePath {
    param([hashtable]$Workspace, [string]$Spec)
    $candidateFile = Resolve-BoabFullPath -Path $Spec
    if ([System.IO.File]::Exists($candidateFile)) { return $candidateFile }
    try { Test-BoabSnapshotLabel -Label $Spec }
    catch { throw (New-BoabException ("'{0}' is neither an existing file nor a valid snapshot label: {1}" -f $Spec, (Get-BoabErrorMessage $_))) }
    $snapDir = Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Dir) 'snapshots'
    $candidate = Join-BoabPath $snapDir ("{0}.json" -f $Spec)
    if (-not [System.IO.File]::Exists($candidate)) {
        throw (New-BoabException ("no snapshot named '{0}' found in {1}" -f $Spec, $snapDir))
    }
    $candidate
}

function Get-BoabStoredSnapshots {
    param([hashtable]$Workspace)
    $snapDir = Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Dir) 'snapshots'
    if (-not [System.IO.Directory]::Exists($snapDir)) { return , (New-BoabList) }
    $out = New-BoabList
    foreach ($f in (Get-BoabJsonFilesInDirectory -Dir $snapDir)) {
        try {
            $raw = Read-BoabSnapshotBoundedJson -Path $f
            $snap = ConvertTo-BoabSnapshotRecord $raw
            $out.Add(@{ Path = $f; Snapshot = $snap; SortKey = (Get-BoabRfc3339Key -Text $snap.created_at) })
        }
        catch {
            Write-Debug ("skipped snapshot {0}: {1}" -f $f, (Get-BoabErrorMessage $_))
        }
    }
    $sorted = Sort-BoabStable -Items $out -Compare { param($a, $b) $a.SortKey.CompareTo($b.SortKey) }
    , $sorted
}

function ConvertTo-BoabSnapshotFromNativeReport {
    param([string]$Path, $Raw)
    $systems = New-BoabList
    if ($null -ne (Get-BoabJsonField $Raw 'systems')) {
        foreach ($s in $Raw.systems) { $systems.Add((ConvertTo-BoabSystemRecord $s)) }
    }
    $scored = New-BoabList
    $keysById = @{}
    if ($null -ne (Get-BoabJsonField $Raw 'inventory')) {
        foreach ($entry in $Raw.inventory) {
            $a = ConvertTo-BoabCryptoAssetRecord $entry
            $sc = $entry.risk_score
            $sys = Find-BoabSystemById -Systems $systems -Id $a.system_id
            $scored.Add(@{ Asset = $a; System = $sys; Score = $sc })
            $sk = Get-BoabJsonStr (Get-BoabJsonField $entry 'snapshot_key')
            if ($null -ne $sk) { $keysById[[string]$a.id] = $sk }
        }
    }
    $summary = New-BoabSnapshotSummaryFromScored -Scored $scored -Systems $systems
    $cov = Get-BoabJsonField $Raw 'coverage'
    $schemaVer = if ($null -ne $cov) { [long]2 } else { [long]1 }
    if ($null -ne $cov) {
        $covObj = [ordered]@{ assessed = [long]$cov.assessed; incomplete = [long]$cov.incomplete }
        $covLabel = Get-BoabCoverageLabel $covObj
        if ($covLabel -cne 'assessed') { $summary.posture = $covLabel }
        $summary['coverage'] = $covObj
    }

    $assets = New-BoabList
    foreach ($entry in $scored) {
        $a = $entry.Asset
        $s = $entry.Score
        $sysName = if ($null -ne $entry.System) { [string]$entry.System.name } else { $null }
        $dk = if ($keysById.ContainsKey([string]$a.id)) { $keysById[[string]$a.id] } else { Get-BoabAssetDedupKey -Asset $a }
        $assets.Add((ConvertTo-BoabSnapshotAsset @{
                dedup_key               = $dk
                id                      = [string]$a.id
                name                    = [string]$a.name
                asset_type              = [string]$a.asset_type
                algorithm_name          = [string]$a.algorithm_name
                pqc_status              = [string]$a.pqc_status
                migration_status        = [string]$a.migration_status
                system_name             = $sysName
                priority                = [single]$s.priority
                triage_tier             = [long]$s.triage_tier
                algorithm_vulnerability = [long]$s.algorithm_vulnerability
                pqc_probe               = Get-BoabJsonStr (Get-BoabJsonField $a.parameter_set 'pqc_probe')
            }))
    }
    $assets = Sort-BoabStable -Items $assets -Compare {
        param($x, $y)
        $c = [System.StringComparer]::Ordinal.Compare([string]$x.dedup_key, [string]$y.dedup_key)
        if ($c -ne 0) { return $c }
        [System.StringComparer]::Ordinal.Compare([string]$x.id, [string]$y.id)
    }

    $digest = Get-BoabSnapshotDigest -Summary $summary -Systems $systems -Assets $assets
    $label = [System.IO.Path]::GetFileName($Path)
    if ([string]::IsNullOrEmpty($label)) { $label = 'report' }
    [ordered]@{
        schema_version = $schemaVer
        label          = $label
        created_at     = ConvertTo-BoabCanonicalRfc3339 -Text ([string]$Raw.metadata.generated_at)
        tool_version   = [string]$Raw.metadata.version
        content_sha256 = $digest
        summary        = $summary
        systems        = $systems
        assets         = $assets
    }
}

function Read-BoabSnapshotForDiff {
    param([hashtable]$Workspace, [string]$Spec)
    $path = Resolve-BoabSnapshotFilePath -Workspace $Workspace -Spec $Spec
    $raw = Read-BoabSnapshotBoundedJson -Path $path
    if ((Test-BoabJsonHasField $raw 'schema_version') -and (Test-BoabJsonHasField $raw 'content_sha256')) {
        $snap = ConvertTo-BoabSnapshotRecord $raw
        if (-not (Test-BoabSnapshotIntegrity -Snapshot $snap)) {
            throw (New-BoabException ("snapshot integrity check FAILED for {0}" -f $path))
        }
        return $snap
    }
    if ((Test-BoabJsonHasField $raw 'inventory') -and (Test-BoabJsonHasField $raw 'metadata')) {
        return (ConvertTo-BoabSnapshotFromNativeReport -Path $path -Raw $raw)
    }
    throw (New-BoabException ("{0} is neither a Boab snapshot nor a native Boab JSON report" -f $path))
}

function Test-BoabSnapshotExposed {
    param([string]$Status)
    $Status -ceq 'vulnerable' -or $Status -ceq 'unknown'
}

function Test-BoabSnapshotProbeMissing {
    # Post-quantum support was proven before and the newer scan did not check it
    # (no probe, or no clear answer). Only a refusal shows it was removed.
    param($From, $To)
    ((Get-BoabJsonStr (Get-BoabJsonField $From 'pqc_probe')) -ceq 'supported') -and
        ((Get-BoabJsonStr (Get-BoabJsonField $To 'pqc_probe')) -cnotin @('supported', 'not_supported'))
}

function Test-BoabSnapshotAssetRegressed {
    param($From, $To)
    $tierWorsened = [long]$To.triage_tier -lt [long]$From.triage_tier
    $statusWorsened = (-not (Test-BoabSnapshotExposed ([string]$From.pqc_status))) -and (Test-BoabSnapshotExposed ([string]$To.pqc_status))
    $newlyBroken = ([long]$From.algorithm_vulnerability -lt 10L) -and ([long]$To.algorithm_vulnerability -ge 10L)
    $newlyBroken -or (($tierWorsened -or $statusWorsened) -and -not (Test-BoabSnapshotProbeMissing -From $From -To $To))
}

function Compare-BoabSnapshots {
    param($From, $To)
    $fromMap = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)
    foreach ($a in $From.assets) { $fromMap[[string]$a.dedup_key] = $a }
    $toMap = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)
    foreach ($a in $To.assets) { $toMap[[string]$a.dedup_key] = $a }

    $added = New-BoabList
    $removed = New-BoabList
    $changed = New-BoabList
    $regressions = 0L

    foreach ($kv in $toMap.GetEnumerator()) {
        $k = $kv.Key
        $toA = $kv.Value
        if (-not $fromMap.ContainsKey($k)) {
            if ((Test-BoabSnapshotExposed ([string]$toA.pqc_status)) -or ([long]$toA.algorithm_vulnerability -ge 10L)) {
                $regressions++
            }
            $added.Add((ConvertTo-BoabSnapshotAsset $toA))
        }
        else {
            $fromA = $fromMap[$k]
            $modified = ($fromA.pqc_status -cne $toA.pqc_status) -or
                ([long]$fromA.triage_tier -ne [long]$toA.triage_tier) -or
                ($fromA.migration_status -cne $toA.migration_status) -or
                ([math]::Abs([single]$fromA.priority - [single]$toA.priority) -ge [single]0.05)
            if ($modified) {
                $reg = Test-BoabSnapshotAssetRegressed -From $fromA -To $toA
                if ($reg) { $regressions++ }
                $change = [ordered]@{
                        dedup_key             = $k
                        name                  = [string]$toA.name
                        algorithm_name        = [string]$toA.algorithm_name
                        from_pqc_status       = [string]$fromA.pqc_status
                        to_pqc_status         = [string]$toA.pqc_status
                        from_tier             = [long]$fromA.triage_tier
                        to_tier               = [long]$toA.triage_tier
                        from_migration_status = [string]$fromA.migration_status
                        to_migration_status   = [string]$toA.migration_status
                        from_priority         = [single]$fromA.priority
                        to_priority           = [single]$toA.priority
                        regression            = [bool]$reg
                    }
                if (Test-BoabSnapshotProbeMissing -From $fromA -To $toA) { $change['probe_missing'] = $true }
                $changed.Add($change)
            }
        }
    }

    foreach ($kv in $fromMap.GetEnumerator()) {
        if (-not $toMap.ContainsKey($kv.Key)) {
            $removed.Add((ConvertTo-BoabSnapshotAsset $kv.Value))
        }
    }

    $fs = $From.summary; $ts = $To.summary
    $summaryDelta = [ordered]@{
        total_assets       = [long]$ts.total_assets - [long]$fs.total_assets
        vulnerable         = [long]$ts.vulnerable - [long]$fs.vulnerable
        unknown            = [long]$ts.unknown - [long]$fs.unknown
        hybrid             = [long]$ts.hybrid - [long]$fs.hybrid
        resistant          = [long]$ts.resistant - [long]$fs.resistant
        symmetric_ok       = [long]$ts.symmetric_ok - [long]$fs.symmetric_ok
        tier_1             = [long]$ts.tier_1 - [long]$fs.tier_1
        tier_2             = [long]$ts.tier_2 - [long]$fs.tier_2
        tier_3             = [long]$ts.tier_3 - [long]$fs.tier_3
        tier_4             = [long]$ts.tier_4 - [long]$fs.tier_4
        classically_broken = [long]$ts.classically_broken - [long]$fs.classically_broken
        migrated           = [long]$ts.migrated - [long]$fs.migrated
    }

    [ordered]@{
        from_label       = [string]$From.label
        to_label         = [string]$To.label
        from_posture     = [string]$From.summary.posture
        to_posture       = [string]$To.summary.posture
        summary_delta    = $summaryDelta
        added            = $added
        removed          = $removed
        changed          = $changed
        regression_count = [long]$regressions
    }
}
