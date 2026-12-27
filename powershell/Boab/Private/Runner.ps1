# Subcommand dispatcher, port of src/runner.rs. Every command writes the same
# stdout/stderr text as the Rust binary and returns the same exit code.

$script:BoabExitNotImplemented = 64

function New-BoabRunContext {
    param([switch]$Stream)
    @{
        Out    = [System.Text.StringBuilder]::new()
        Err    = [System.Text.StringBuilder]::new()
        Stream = [bool]$Stream
    }
}

function Write-BoabStdout {
    # println!
    param([hashtable]$Context, [AllowEmptyString()][string]$Text)
    $line = $Text + "`n"
    [void]$Context.Out.Append($line)
    if ($Context.Stream) { [Console]::Out.Write($line); [Console]::Out.Flush() }
}

function Write-BoabStderr {
    # eprintln!
    param([hashtable]$Context, [AllowEmptyString()][string]$Text)
    $line = $Text + "`n"
    [void]$Context.Err.Append($line)
    if ($Context.Stream) { [Console]::Error.Write($line); [Console]::Error.Flush() }
}

function Get-BoabScannerCommand {
    param([string]$Name)
    $cmd = Get-Command -Name $Name -CommandType Function -ErrorAction SilentlyContinue
    if (-not $cmd) { throw (New-BoabException ("scanner {0} is not available in this build of the Boab module" -f $Name)) }
    $cmd
}

function Invoke-BoabRunInit {
    param([hashtable]$Context, [hashtable]$Parsed)
    $v = $Parsed.Values
    if ($v.force -and -not $v.yes) { throw (New-BoabException '--force requires --yes') }
    $root = [string]$Parsed.Globals.workspace
    $result = Initialize-BoabWorkspaceLayout -Root $root -Force:([bool]$v.force)
    if ($result.Existed -and -not $v.force) { Write-BoabStdout $Context 'workspace already initialised' }
    else { Write-BoabStdout $Context ("workspace initialised at {0}/.boab" -f $root) }
    0
}

function Assert-BoabSystemName {
    param([AllowNull()][string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { throw (New-BoabException 'system name must not be empty') }
}

function Clear-BoabSystemLink {
    # Unlink assets from a deleted system: a dangling id would stop later scans
    # from assigning them to another one.
    param([hashtable]$Workspace, [string]$SystemId)
    $inventory = Get-BoabStoredInventory -Workspace $Workspace
    $linked = @($inventory | Where-Object { $_.system_id -ceq $SystemId })
    if (-not $linked.Count) { return }
    foreach ($a in $linked) { $a.system_id = $null }
    Save-BoabStoredInventory $Workspace $inventory
}

function Invoke-BoabRunSystem {
    param([hashtable]$Context, [hashtable]$Parsed, [string]$Sub)
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $v = $Parsed.Values
    switch ($Sub) {
        'add' {
            $class = ConvertFrom-BoabClassification -Value $v.classification
            if ($null -eq $class) { throw (New-BoabException ("unknown classification: {0}" -f $v.classification)) }
            $crit = ConvertFrom-BoabCriticality -Value $v.criticality
            if ($null -eq $crit) { throw (New-BoabException ("unknown criticality: {0}" -f $v.criticality)) }
            Assert-BoabSystemName $v.name
            $systems = Get-BoabStoredSystem -Workspace $ws
            $sys = New-BoabSystemRecord -Name $v.name -Description $v.description -Classification $class -Criticality $crit -IsSoci ([bool]$v.soci) -ExpectedDataLifetimeYears $v.lifetime_years
            Write-BoabStdout $Context ("added system {0} ({1})" -f $sys.name, $sys.id)
            $systems.Add($sys)
            Save-BoabStoredSystem -Workspace $ws -Systems $systems
            return 0
        }
        'list' {
            $systems = Get-BoabStoredSystem -Workspace $ws
            $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'table'))
            if ($fmt -ceq 'json') {
                Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $systems)
                return 0
            }
            if ($fmt -ceq 'csv') {
                Write-BoabStdout $Context 'id,name,classification,criticality,is_soci,expected_data_lifetime_years,description'
                foreach ($s in $systems) {
                    $fields = @(
                        [string]$s.id,
                        (Format-BoabCsvCell ([string]$s.name) $true),
                        [string]$s.classification,
                        [string]$s.criticality,
                        $(if ($s.is_soci) { 'true' } else { 'false' }),
                        $(if ($null -ne $s.expected_data_lifetime_years) { [string]$s.expected_data_lifetime_years } else { '' }),
                        (Format-BoabCsvCell $(if ($null -ne $s.description) { [string]$s.description } else { '' }) $true)
                    )
                    Write-BoabStdout $Context ($fields -join ',')
                }
                return 0
            }
            if ($fmt -cne 'table') {
                throw (New-BoabException ("unknown list format: {0} (expected table, json, or csv)" -f $v.format))
            }
            if ($systems.Count -eq 0) { Write-BoabStdout $Context '(no systems)'; return 0 }
            $rows = New-BoabList
            foreach ($s in $systems) {
                $life = if ($null -ne $s.expected_data_lifetime_years) { '{0}y' -f $s.expected_data_lifetime_years } else { '-' }
                $rows.Add(@([string]$s.id, $s.name, $s.classification, $s.criticality, $(if ($s.is_soci) { 'yes' } else { 'no' }), $life))
            }
            Write-BoabStdout $Context (Format-BoabTable -Header @('ID', 'NAME', 'CLASS', 'CRIT', 'SOCI', 'LIFETIME') -Rows $rows)
            return 0
        }
        'show' {
            $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'text'))
            if ($fmt -cnotin @('text', 'json')) {
                throw (New-BoabException ("unknown system show format: {0} (expected text or json)" -f $v.format))
            }
            $systems = Get-BoabStoredSystem -Workspace $ws
            $sysId = Resolve-BoabSystemFilterId -Systems $systems -Spec ([string]$v.system)
            $sys = Find-BoabSystemById -Systems $systems -Id $sysId
            if ($null -eq $sys) { throw (New-BoabException ("no system with id {0}" -f $sysId)) }

            $weights = (Read-BoabConfig -Workspace $ws).scoring
            $inventory = Get-BoabStoredInventory -Workspace $ws
            $year = (Get-BoabNow).UtcDateTime.Year
            $rows = New-BoabList
            foreach ($a in $inventory) {
                if ($a.system_id -ceq $sys.id) {
                    $score = Get-BoabRiskScore -Asset $a -System $sys -CurrentYear $year -Weights $weights
                    $rows.Add(@{ Asset = $a; Score = $score })
                }
            }
            $rows = Sort-BoabStable -Items $rows -Compare {
                param($x, $y)
                $c = ([double]$y.Score.priority).CompareTo([double]$x.Score.priority)
                if ($c -ne 0) { return $c }
                return [System.StringComparer]::Ordinal.Compare([string]$x.Asset.name, [string]$y.Asset.name)
            }

            $vulnerable = 0; $hybrid = 0; $resistant = 0; $symmetricOk = 0; $unknown = 0
            $tier1 = 0; $tier2 = 0; $tier3 = 0; $tier4 = 0
            $classicallyBroken = 0
            $maxPriority = [single]0.0
            $notStarted = 0; $planned = 0; $inProgress = 0; $migrated = 0; $notApplicable = 0

            foreach ($r in $rows) {
                $a = $r.Asset
                $score = $r.Score
                switch -CaseSensitive ([string]$a.pqc_status) {
                    'vulnerable' { $vulnerable++ }
                    'hybrid' { $hybrid++ }
                    'resistant' { $resistant++ }
                    'symmetric_ok' { $symmetricOk++ }
                    default { $unknown++ }
                }
                switch ([int]$score.triage_tier) {
                    1 { $tier1++ }
                    2 { $tier2++ }
                    3 { $tier3++ }
                    default { $tier4++ }
                }
                $isTls = ($a.asset_type -ceq 'protocol_endpoint') -and ((Get-BoabJsonStr (Get-BoabJsonField $a.parameter_set 'kind')) -cnotin @('os_crypto_policy', 'openssl_config'))
                if (-not $isTls -and [int]$score.algorithm_vulnerability -ge 10) {
                    $classicallyBroken++
                }
                if ([single]$score.priority -gt $maxPriority) {
                    $maxPriority = [single]$score.priority
                }
                switch -CaseSensitive ([string]$a.migration_status) {
                    'not_started' { $notStarted++ }
                    'planned' { $planned++ }
                    'in_progress' { $inProgress++ }
                    'migrated' { $migrated++ }
                    'not_applicable' { $notApplicable++ }
                }
            }

            if ($fmt -ceq 'json') {
                $assetsJson = New-BoabList
                foreach ($r in $rows) {
                    $sc = Copy-BoabJsonValue $r.Score
                    $sc.priority = [single]$sc.priority
                    $assetsJson.Add([ordered]@{
                            asset = $r.Asset
                            score = $sc
                        })
                }
                $payload = [ordered]@{
                    system  = $sys
                    summary = [ordered]@{
                        total_assets        = [long]$rows.Count
                        classically_broken  = [long]$classicallyBroken
                        max_priority        = $maxPriority
                        by_pqc_status       = [ordered]@{
                            vulnerable   = [long]$vulnerable
                            hybrid       = [long]$hybrid
                            resistant    = [long]$resistant
                            symmetric_ok = [long]$symmetricOk
                            unknown      = [long]$unknown
                        }
                        by_tier             = [ordered]@{
                            tier1 = [long]$tier1
                            tier2 = [long]$tier2
                            tier3 = [long]$tier3
                            tier4 = [long]$tier4
                        }
                        by_migration_status = [ordered]@{
                            not_started    = [long]$notStarted
                            planned        = [long]$planned
                            in_progress    = [long]$inProgress
                            migrated       = [long]$migrated
                            not_applicable = [long]$notApplicable
                        }
                    }
                    assets  = $assetsJson
                }
                Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $payload)
                return 0
            }

            Write-BoabStdout $Context ("System: {0} ({1})" -f $sys.name, $sys.id)
            if ($null -ne $sys.description -and -not [string]::IsNullOrWhiteSpace([string]$sys.description)) {
                Write-BoabStdout $Context ("Description: {0}" -f $sys.description)
            }
            $life = if ($null -ne $sys.expected_data_lifetime_years) { '{0}y' -f $sys.expected_data_lifetime_years } else { '-' }
            Write-BoabStdout $Context ("Classification: {0} | Criticality: {1} | SOCI: {2} | Data lifetime: {3}" -f `
                $sys.classification, $sys.criticality, $(if ($sys.is_soci) { 'yes' } else { 'no' }), $life)
            Write-BoabStdout $Context ("Assets: {0} (classically broken: {1}, max priority: {2})" -f `
                $rows.Count, $classicallyBroken, (Format-BoabFixed $maxPriority 1))
            Write-BoabStdout $Context ("PQC status: vulnerable {0}, hybrid {1}, resistant {2}, symmetric_ok {3}, unknown {4}" -f `
                $vulnerable, $hybrid, $resistant, $symmetricOk, $unknown)
            Write-BoabStdout $Context ("Triage tiers: Tier 1: {0} | Tier 2: {1} | Tier 3: {2} | Tier 4: {3}" -f `
                $tier1, $tier2, $tier3, $tier4)
            Write-BoabStdout $Context ("Migration: migrated {0}, in_progress {1}, planned {2}, not_started {3}, not_applicable {4}" -f `
                $migrated, $inProgress, $planned, $notStarted, $notApplicable)
            if ($rows.Count -eq 0) {
                Write-BoabStdout $Context '(no assets linked to this system)'
                return 0
            }
            $trows = New-BoabList
            foreach ($r in $rows) {
                $a = $r.Asset
                $trows.Add(@(
                        [string]$a.id,
                        [string]$a.name,
                        [string]$a.algorithm_name,
                        [string]$a.pqc_status,
                        (Format-BoabFixed ([single]$r.Score.priority) 1),
                        [string]$r.Score.triage_tier,
                        [string]$a.migration_status
                    ))
            }
            Write-BoabStdout $Context (Format-BoabTable -Header @('ID', 'NAME', 'ALGORITHM', 'PQC', 'PRIORITY', 'TIER', 'STATUS') -Rows $trows)
            return 0
        }
        'edit' {
            $systems = Get-BoabStoredSystem -Workspace $ws
            $s = Find-BoabSystemById -Systems $systems -Id $v.id
            if ($null -eq $s) { throw (New-BoabException ("no system with id {0}" -f $v.id)) }
            if ($null -ne $v.name) { Assert-BoabSystemName $v.name; $s.name = $v.name }
            if ($null -ne $v.description) { $s.description = $v.description }
            if ($null -ne $v.classification) {
                $c = ConvertFrom-BoabClassification -Value $v.classification
                if ($null -eq $c) { throw (New-BoabException ("unknown classification: {0}" -f $v.classification)) }
                $s.classification = $c
            }
            if ($null -ne $v.criticality) {
                $c = ConvertFrom-BoabCriticality -Value $v.criticality
                if ($null -eq $c) { throw (New-BoabException ("unknown criticality: {0}" -f $v.criticality)) }
                $s.criticality = $c
            }
            if ($null -ne $v.soci) { $s.is_soci = [bool]$v.soci }
            if ($null -ne $v.lifetime_years) { $s.expected_data_lifetime_years = [long]$v.lifetime_years }
            Save-BoabStoredSystem -Workspace $ws -Systems $systems
            Write-BoabStdout $Context ("updated system {0}" -f $v.id)
            return 0
        }
        'delete' {
            $systems = Get-BoabStoredSystem -Workspace $ws
            $kept = New-BoabList
            foreach ($s in $systems) { if ($s.id -cne $v.id) { $kept.Add($s) } }
            if ($kept.Count -eq $systems.Count) { throw (New-BoabException ("no system with id {0}" -f $v.id)) }
            Clear-BoabSystemLink -Workspace $ws -SystemId $v.id
            Save-BoabStoredSystem -Workspace $ws -Systems $kept
            Write-BoabStdout $Context ("deleted system {0}" -f $v.id)
            return 0
        }
    }
}

function Format-BoabCsvCell {
    param([AllowEmptyString()][string]$Value, [bool]$NeutraliseFormula = $true)
    $safe = $Value
    if ($NeutraliseFormula -and $safe.Length -gt 0 -and $safe[0] -in @([char]'=', [char]'+', [char]'-', [char]'@', [char]"`t", [char]"`r")) {
        $safe = "'" + $safe
    }
    if ($safe.IndexOfAny([char[]]@(',', '"', "`n", "`r")) -ge 0) {
        return '"' + $safe.Replace('"', '""') + '"'
    }
    $safe
}

function Resolve-BoabSystemFilterId {
    param($Systems, [string]$Spec)
    $trimmed = $Spec.Trim()
    try { return (ConvertFrom-BoabUuidText -Text $trimmed) } catch { $null = $_ }
    $matches = @($Systems | Where-Object { Test-BoabAsciiEqualIgnoreCase $_.name $trimmed })
    if ($matches.Count -eq 0) { throw (New-BoabException ("no system named '{0}' (run ``boab system list`` to view registered systems)" -f $trimmed)) }
    if ($matches.Count -gt 1) { throw (New-BoabException ("multiple systems match '{0}'; pass the system UUID instead" -f $trimmed)) }
    [string]$matches[0].id
}

function Select-BoabInventoryRow {
    # The `inventory list` filters. Returns a list of @{ Asset; System; Score }.
    param($Inventory, $Systems, [int]$Year, $PqcStatus, $Tier, $SystemId, $Algorithm, $MigrationStatus = $null, $AssetType = $null, $Tag = $null, [bool]$BrokenOnly = $false, [bool]$Unassigned = $false, [bool]$Expired = $false, $ExpiringWithin = $null, [bool]$ValidPast2030 = $false, [long]$NowTs = 0, [AllowNull()]$Weights = $null)
    $rows = New-BoabList
    $asd2030Ts = 1924992000L
    foreach ($a in $Inventory) {
        if ($null -ne $PqcStatus -and -not (Test-BoabAsciiEqualIgnoreCase (Get-BoabDebugName $a.pqc_status) ([string]$PqcStatus)) -and -not (Test-BoabAsciiEqualIgnoreCase ([string]$a.pqc_status) ([string]$PqcStatus))) { continue }
        if ($Unassigned) {
            if ($null -ne $a.system_id -and [string]$a.system_id -ne '') { continue }
        }
        elseif ($null -ne $SystemId -and $a.system_id -cne $SystemId) { continue }
        if ($null -ne $MigrationStatus -and $a.migration_status -cne $MigrationStatus) { continue }
        if ($null -ne $AssetType -and $a.asset_type -cne $AssetType) { continue }
        if ($null -ne $Tag) {
            $wantTag = ([string]$Tag).Trim()
            $hasTag = $false
            if ($null -ne $a.tags) {
                foreach ($et in $a.tags) {
                    if (Test-BoabAsciiEqualIgnoreCase ([string]$et) $wantTag) { $hasTag = $true; break }
                }
            }
            if (-not $hasTag) { continue }
        }
        if ($Expired -or $null -ne $ExpiringWithin -or $ValidPast2030) {
            if ($a.asset_type -cne 'certificate') { continue }
            $notAfterNode = Get-BoabJsonField $a.parameter_set 'not_after_unix'
            if ($null -eq $notAfterNode -or ($notAfterNode -isnot [long] -and $notAfterNode -isnot [int] -and $notAfterNode -isnot [ulong])) { continue }
            $notAfter = [long]$notAfterNode
            if ($Expired -and $notAfter -ge $NowTs) { continue }
            if ($null -ne $ExpiringWithin) {
                $daysClamped = [Math]::Min([long]$ExpiringWithin, 365000L)
                $horizon = $NowTs + ($daysClamped * 86400L)
                if ($notAfter -lt $NowTs -or $notAfter -gt $horizon) { continue }
            }
            if ($ValidPast2030 -and ($notAfter -lt $asd2030Ts -or $a.pqc_status -cnotin @('vulnerable', 'unknown'))) { continue }
        }
        if ($null -ne $Algorithm -and -not (ConvertTo-BoabAsciiLower $a.algorithm_name).Contains((ConvertTo-BoabAsciiLower ([string]$Algorithm)))) { continue }
        $sys = Find-BoabSystemById -Systems $Systems -Id $a.system_id
        $score = Get-BoabRiskScore -Asset $a -System $sys -CurrentYear $Year -Weights $Weights
        if ($null -ne $Tier -and [int]$score.triage_tier -ne [int]$Tier) { continue }
        if ($BrokenOnly) {
            $isTls = ($a.asset_type -ceq 'protocol_endpoint') -and ((Get-BoabJsonStr (Get-BoabJsonField $a.parameter_set 'kind')) -cnotin @('os_crypto_policy', 'openssl_config'))
            if ($isTls -or [int]$score.algorithm_vulnerability -lt 10) { continue }
        }
        $rows.Add(@{ Asset = $a; System = $sys; Score = $score })
    }
    , $rows
}

function Invoke-BoabRunInventory {
    param([hashtable]$Context, [hashtable]$Parsed, [string]$Sub)
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $weights = (Read-BoabConfig -Workspace $ws).scoring
    $inventory = Get-BoabStoredInventory -Workspace $ws
    $systems = Get-BoabStoredSystem -Workspace $ws
    $now = Get-BoabNow
    $year = $now.UtcDateTime.Year
    $nowTs = $now.ToUnixTimeSeconds()
    $v = $Parsed.Values
    if ($Sub -eq 'list') {
        $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'table'))
        if ($fmt -cnotin @('table', 'json', 'csv')) {
            throw (New-BoabException ("unknown inventory format: {0} (expected table, json, or csv)" -f $v.format))
        }
        $known = 'vulnerable', 'hybrid', 'resistant', 'symmetric_ok', 'unknown'
        if ($null -ne $v.pqc_status -and $v.pqc_status -notin $known -and $v.pqc_status -ne 'symmetricok') {
            throw (New-BoabException ("unknown pqc_status: {0} (expected {1})" -f $v.pqc_status, ($known -join '|')))
        }
        if ([bool]$v.unassigned -and $null -ne $v.system) {
            throw (New-BoabException 'cannot use --unassigned together with --system')
        }
        if ([bool]$v.expired -and $null -ne $v.expiring_within) {
            throw (New-BoabException 'cannot use --expired together with --expiring-within')
        }
        $sysId = if ($null -ne $v.system) { Resolve-BoabSystemFilterId -Systems $systems -Spec ([string]$v.system) } else { $null }
        $migStatus = $null
        if ($null -ne $v.status) {
            $normStatus = (ConvertTo-BoabAsciiLower ([string]$v.status).Trim()).Replace('-', '_')
            if ($normStatus -cnotin @('not_started', 'planned', 'in_progress', 'migrated', 'not_applicable')) {
                throw (New-BoabException ("unknown migration status: {0} (expected not_started|planned|in_progress|migrated|not_applicable)" -f $normStatus))
            }
            $migStatus = $normStatus
        }
        $assetType = $null
        if ($null -ne $v.asset_type) {
            $normType = (ConvertTo-BoabAsciiLower ([string]$v.asset_type).Trim()).Replace('-', '_')
            $assetType = switch ($normType) {
                'algorithm' { 'algorithm' }
                { $_ -in 'certificate', 'cert' } { 'certificate' }
                'key' { 'key' }
                { $_ -in 'library_dependency', 'library', 'lib' } { 'library_dependency' }
                { $_ -in 'protocol_endpoint', 'endpoint', 'tls' } { 'protocol_endpoint' }
                default { throw (New-BoabException ("unknown asset_type: {0} (expected algorithm, certificate, key, library_dependency, or protocol_endpoint)" -f $normType)) }
            }
        }
        $sortKey = $null
        if ($null -ne $v.sort) {
            $normSort = (ConvertTo-BoabAsciiLower ([string]$v.sort).Trim()).Replace('-', '_')
            $sortKey = switch ($normSort) {
                'priority' { 'priority' }
                { $_ -in 'tier', 'triage_tier' } { 'tier' }
                'name' { 'name' }
                { $_ -in 'algorithm', 'algo' } { 'algorithm' }
                { $_ -in 'last_seen', 'lastseen' } { 'last_seen' }
                default { throw (New-BoabException ("unknown sort field: {0} (expected priority, tier, name, algorithm, or last_seen)" -f $normSort)) }
            }
        }
        $rows = Select-BoabInventoryRow -Inventory $inventory -Systems $systems -Year $year -PqcStatus $v.pqc_status -Tier $v.tier -SystemId $sysId -Algorithm $v.algorithm -MigrationStatus $migStatus -AssetType $assetType -Tag $v.tag -BrokenOnly ([bool]$v.broken_only) -Unassigned ([bool]$v.unassigned) -Expired ([bool]$v.expired) -ExpiringWithin $v.expiring_within -ValidPast2030 ([bool]$v.valid_past_2030) -NowTs $nowTs -Weights $weights
        if ($null -ne $sortKey) {
            $rows = Sort-BoabStable -Items $rows -Compare {
                param($x, $y)
                switch ($sortKey) {
                    'priority' {
                        $c = ([double]$y.Score.priority).CompareTo([double]$x.Score.priority)
                        if ($c -ne 0) { return $c }
                        return [System.StringComparer]::Ordinal.Compare([string]$x.Asset.name, [string]$y.Asset.name)
                    }
                    'tier' {
                        $c = ([int]$x.Score.triage_tier).CompareTo([int]$y.Score.triage_tier)
                        if ($c -ne 0) { return $c }
                        $c = ([double]$y.Score.priority).CompareTo([double]$x.Score.priority)
                        if ($c -ne 0) { return $c }
                        return [System.StringComparer]::Ordinal.Compare([string]$x.Asset.name, [string]$y.Asset.name)
                    }
                    'name' {
                        $c = [System.StringComparer]::Ordinal.Compare((ConvertTo-BoabAsciiLower $x.Asset.name), (ConvertTo-BoabAsciiLower $y.Asset.name))
                        if ($c -ne 0) { return $c }
                        return [System.StringComparer]::Ordinal.Compare([string]$x.Asset.name, [string]$y.Asset.name)
                    }
                    'algorithm' {
                        $c = [System.StringComparer]::Ordinal.Compare((ConvertTo-BoabAsciiLower $x.Asset.algorithm_name), (ConvertTo-BoabAsciiLower $y.Asset.algorithm_name))
                        if ($c -ne 0) { return $c }
                        return ([double]$y.Score.priority).CompareTo([double]$x.Score.priority)
                    }
                    'last_seen' {
                        $c = [System.StringComparer]::Ordinal.Compare((Get-BoabRfc3339Key $y.Asset.last_seen_at), (Get-BoabRfc3339Key $x.Asset.last_seen_at))
                        if ($c -ne 0) { return $c }
                        return [System.StringComparer]::Ordinal.Compare([string]$x.Asset.name, [string]$y.Asset.name)
                    }
                }
                0
            }
        }
        if ($fmt -ceq 'json') {
            $items = New-BoabList
            foreach ($r in $rows) {
                $sc = Copy-BoabJsonValue $r.Score
                $sc.priority = [single]$sc.priority
                $items.Add([ordered]@{
                        asset  = $r.Asset
                        system = if ($null -ne $r.System) { $r.System.name } else { $null }
                        score  = $sc
                    })
            }
            Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $items)
            return 0
        }
        if ($fmt -ceq 'csv') {
            Write-BoabStdout $Context 'id,name,asset_type,algorithm,pqc_status,priority,triage_tier,migration_status,system,last_seen'
            foreach ($r in $rows) {
                $a = $r.Asset
                $sysName = if ($null -ne $r.System) { $r.System.name } else { '' }
                $fields = @(
                    [string]$a.id,
                    (Format-BoabCsvCell $a.name $true),
                    [string]$a.asset_type,
                    (Format-BoabCsvCell $a.algorithm_name $true),
                    [string]$a.pqc_status,
                    (Format-BoabFixed -Value ([double]$r.Score.priority) -Decimals 1),
                    [string]$r.Score.triage_tier,
                    [string]$a.migration_status,
                    (Format-BoabCsvCell $sysName $true),
                    (ConvertTo-BoabCanonicalRfc3339 -Text $a.last_seen_at)
                )
                Write-BoabStdout $Context ($fields -join ',')
            }
            return 0
        }
        if ($rows.Count -eq 0) { Write-BoabStdout $Context '(no inventory entries)'; return 0 }
        $table = New-BoabList
        foreach ($r in $rows) {
            $a = $r.Asset
            $sysName = if ($null -ne $r.System) { $r.System.name } else { '-' }
            $table.Add(@(
                    [string]$a.id, $a.name, $a.algorithm_name, $a.pqc_status,
                    (Format-BoabFixed -Value ([double]$r.Score.priority) -Decimals 1), [string]$r.Score.triage_tier,
                    $sysName, (ConvertTo-BoabCanonicalRfc3339 -Text $a.last_seen_at)))
        }
        Write-BoabStdout $Context (Format-BoabTable -Header @('ID', 'NAME', 'ALGORITHM', 'PQC', 'PRIORITY', 'TIER', 'SYSTEM', 'LAST_SEEN') -Rows $table)
        return 0
    }
    if ($Sub -eq 'edit') {
        $resolvedSystem = $null
        if ($null -ne $v.system) {
            $sid = Resolve-BoabSystemFilterId -Systems $systems -Spec ([string]$v.system)
            if ($null -eq (Find-BoabSystemById -Systems $systems -Id $sid)) {
                throw (New-BoabException ("no system with id {0}" -f $sid))
            }
            $resolvedSystem = $sid
        }
        $asset = $null
        foreach ($a in $inventory) { if ($a.id -ceq $v.id) { $asset = $a; break } }
        if ($null -eq $asset) { throw (New-BoabException ("no inventory entry with id {0}" -f $v.id)) }

        if ([bool]$v.clear_system) {
            $asset.system_id = $null
        }
        elseif ($null -ne $resolvedSystem) {
            $asset.system_id = $resolvedSystem
        }
        if ($null -ne $v.status) {
            $normStatus = (ConvertTo-BoabAsciiLower ([string]$v.status).Trim()).Replace('-', '_')
            if ($normStatus -cnotin @('not_started', 'planned', 'in_progress', 'migrated', 'not_applicable')) {
                throw (New-BoabException ("unknown migration status: {0} (expected not_started|planned|in_progress|migrated|not_applicable)" -f $normStatus))
            }
            $asset.migration_status = $normStatus
        }
        if ($null -ne $v.difficulty) {
            $normDiff = (ConvertTo-BoabAsciiLower ([string]$v.difficulty).Trim()).Replace('-', '_')
            if ($normDiff -cnotin @('trivial', 'low', 'medium', 'high', 'hardware_locked')) {
                throw (New-BoabException ("unknown migration difficulty: {0} (expected trivial|low|medium|high|hardware_locked)" -f $normDiff))
            }
            $asset.migration_difficulty = $normDiff
        }
        if ($null -ne $v.classification) {
            $c = ConvertFrom-BoabClassification -Value $v.classification
            if ($null -eq $c) { throw (New-BoabException ("unknown classification: {0}" -f $v.classification)) }
            $asset.data_classification = $c
        }
        if ($null -ne $v.milestone) {
            $ms = ConvertFrom-BoabMilestone -Value $v.milestone
            if ($null -eq $ms) { throw (New-BoabException 'milestone must be one of 2026, 2028, 2030') }
            $asset.target_milestone = $ms
        }
        if ($null -ne $v.retention_year) {
            $asset.data_retention_horizon_year = [long]$v.retention_year
        }
        if ($null -ne $v.notes) {
            $nStr = [string]$v.notes
            $asset.notes = if ($nStr.Length -eq 0) { $null } else { $nStr }
        }
        if ($null -ne $v.remove_tags -and $v.remove_tags.Count -gt 0 -and $null -ne $asset.tags) {
            $kept = New-BoabList
            foreach ($existing in $asset.tags) {
                $drop = $false
                foreach ($rm in $v.remove_tags) {
                    $r = ([string]$rm).Trim()
                    if ($r.Length -gt 0 -and (Test-BoabAsciiEqualIgnoreCase ([string]$existing) $r)) { $drop = $true; break }
                }
                if (-not $drop) { $kept.Add($existing) }
            }
            $asset.tags = $kept
        }
        if ($null -ne $v.tags -and $v.tags.Count -gt 0) {
            if ($null -eq $asset.tags) { $asset.tags = New-BoabList }
            foreach ($tag in $v.tags) {
                $t = ([string]$tag).Trim()
                if ($t.Length -gt 0 -and -not ($asset.tags -ccontains $t)) {
                    $asset.tags.Add($t)
                }
            }
        }
        $sys = Find-BoabSystemById -Systems $systems -Id $asset.system_id
        $score = Get-BoabRiskScore -Asset $asset -System $sys -CurrentYear $year -Weights $weights
        Save-BoabStoredInventory -Workspace $ws -Inventory $inventory
        Write-BoabStdout $Context ("updated asset {0} (priority {1}, tier {2})" -f $asset.id, (Format-BoabFixed ([single]$score.priority) 1), $score.triage_tier)
        return 0
    }
    $asset = $null
    foreach ($a in $inventory) { if ($a.id -ceq $v.id) { $asset = $a; break } }
    if ($null -eq $asset) { throw (New-BoabException ("no inventory entry with id {0}" -f $v.id)) }
    $sys = Find-BoabSystemById -Systems $systems -Id $asset.system_id
    $score = Get-BoabRiskScore -Asset $asset -System $sys -CurrentYear $year -Weights $weights
    $score.priority = [single]$score.priority
    Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject ([ordered]@{ asset = $asset; score = $score }))
    0
}

function Resolve-BoabOptionalSystemId {
    param([hashtable]$Workspace, [AllowNull()][string]$Spec)
    if ([string]::IsNullOrEmpty($Spec)) { return $null }
    $systems = Get-BoabStoredSystem -Workspace $Workspace
    $trimmed = $Spec.Trim()
    $parsedUuid = $null
    try { $parsedUuid = ConvertFrom-BoabUuidText -Text $trimmed } catch { $parsedUuid = $null }
    if ($null -ne $parsedUuid) {
        if ($null -ne (Find-BoabSystemById -Systems $systems -Id $parsedUuid)) { return $parsedUuid }
        throw (New-BoabException ("no system with id {0}" -f $parsedUuid))
    }
    $matches = @($systems | Where-Object { Test-BoabAsciiEqualIgnoreCase $_.name $trimmed })
    if ($matches.Count -eq 0) {
        throw (New-BoabException ("no system named '{0}' (run ``boab system list`` to view registered systems)" -f $trimmed))
    }
    if ($matches.Count -gt 1) {
        throw (New-BoabException ("multiple systems match '{0}'; pass the system UUID instead" -f $trimmed))
    }
    [string]$matches[0].id
}

function Read-BoabTlsTargetsFile {
    param([Parameter(Mandatory)][string]$Path)
    $maxBytes = 1024L * 1024L
    $full = Resolve-BoabFullPath -Path $Path
    if (-not [System.IO.File]::Exists($full)) {
        throw (New-BoabException ("read {0}: No such file or directory (os error 2)" -f $Path))
    }
    $fi = [System.IO.FileInfo]::new($full)
    if ($fi.Length -gt $maxBytes) {
        throw (New-BoabException ("{0} exceeds maximum size of {1} bytes" -f $Path, $maxBytes))
    }
    $raw = Read-BoabTextFile -Path $full
    $out = New-BoabList
    foreach ($line in ($raw -split "`n")) {
        $l = $line.TrimEnd("`r").Trim()
        if ($l.Length -gt 0 -and -not $l.StartsWith('#')) { $out.Add($l) }
    }
    , $out
}

function Invoke-BoabDryRunScanTargets {
    param(
        [hashtable]$Context,
        [hashtable]$Workspace,
        [hashtable]$Config,
        [string]$ManifestPath,
        [string]$BaseDir,
        $SelectedTargets,
        [hashtable]$Values,
        [AllowNull()][string]$ReportTheme
    )
    $airGapStr = if ([bool]$Config.scanner.air_gapped) { 'true' } else { 'false' }
    Write-BoabStdout $Context ("dry run: manifest {0} ({1} target(s), air_gapped = {2})" -f $ManifestPath, $SelectedTargets.Count, $airGapStr)
    $errors = 0
    $networkTargets = 0

    foreach ($target in $SelectedTargets) {
        $issues = New-BoabList
        if (-not [string]::IsNullOrEmpty([string]$target.system)) {
            try { [void](Resolve-BoabOptionalSystemId -Workspace $Workspace -Spec ([string]$target.system)) }
            catch { $issues.Add((Get-BoabErrorMessage $_)) }
        }
        $detail = switch -CaseSensitive ([string]$target.kind) {
            'codebase' {
                if (-not [string]::IsNullOrEmpty([string]$target.path)) {
                    $resolved = Resolve-BoabTargetRelativePath -BaseDir $BaseDir -Path ([string]$target.path)
                    if (-not (Test-BoabPathExists (Resolve-BoabFullPath -Path $resolved))) {
                        $issues.Add(("path does not exist: {0}" -f $resolved))
                    }
                    "offline, path $resolved"
                }
                else {
                    $issues.Add('missing path')
                    'offline'
                }
            }
            'certs' {
                if (-not [string]::IsNullOrEmpty([string]$target.path)) {
                    $resolved = Resolve-BoabTargetRelativePath -BaseDir $BaseDir -Path ([string]$target.path)
                    if (-not (Test-BoabPathExists (Resolve-BoabFullPath -Path $resolved))) {
                        $issues.Add(("path does not exist: {0}" -f $resolved))
                    }
                    if (-not [string]::IsNullOrEmpty([string]$target.password_file)) {
                        $pwPath = Resolve-BoabTargetRelativePath -BaseDir $BaseDir -Path ([string]$target.password_file)
                        if (-not (Test-BoabPathExists (Resolve-BoabFullPath -Path $pwPath))) {
                            $issues.Add(("password file does not exist: {0}" -f $pwPath))
                        }
                    }
                    "offline, path $resolved"
                }
                else {
                    $issues.Add('missing path')
                    'offline'
                }
            }
            'host' {
                if (-not [string]::IsNullOrEmpty([string]$target.root)) {
                    $resolved = Resolve-BoabTargetRelativePath -BaseDir $BaseDir -Path ([string]$target.root)
                    if (-not (Test-BoabPathExists (Resolve-BoabFullPath -Path $resolved))) {
                        $issues.Add(("root does not exist: {0}" -f $resolved))
                    }
                    "offline, root $resolved"
                }
                else {
                    $issues.Add('missing root')
                    'offline'
                }
            }
            'kms' {
                if (-not [string]::IsNullOrEmpty([string]$target.provider)) {
                    $prov = (ConvertTo-BoabAsciiLower ([string]$target.provider).Trim())
                    if ($prov -cnotin @('aws', 'azure', 'gcp')) {
                        $issues.Add(("unknown provider: {0} (expected aws, azure or gcp)" -f $target.provider))
                    }
                }
                $filesCount = if ($null -ne $target.files) { @($target.files).Count } else { 0 }
                if ($filesCount -eq 0) {
                    $issues.Add('no KMS export files specified')
                }
                else {
                    foreach ($f in @($target.files)) {
                        $resolved = Resolve-BoabTargetRelativePath -BaseDir $BaseDir -Path ([string]$f)
                        if (-not (Test-BoabPathExists (Resolve-BoabFullPath -Path $resolved))) {
                            $issues.Add(("file does not exist: {0}" -f $resolved))
                        }
                    }
                }
                "offline, $filesCount file(s)"
            }
            'tls' {
                $networkTargets++
                if ([bool]$target.probe_hsts -and [bool]$Config.scanner.air_gapped) {
                    $issues.Add('--probe-hsts is forbidden while scanner.air_gapped = true')
                }
                $rate = if (-not [string]::IsNullOrEmpty([string]$target.rate_limit)) { [string]$target.rate_limit } else { [string]$Config.scanner.default_rate_limit }
                if ($null -eq (ConvertFrom-BoabRateLimit -Value $rate)) {
                    $issues.Add(("invalid rate limit: {0}" -f $rate))
                }
                $timeout = if ($null -ne $target.timeout_seconds) { [long]$target.timeout_seconds } else { [long]$Config.scanner.tls_timeout_seconds }
                if ($timeout -eq 0L -or $timeout -gt 600L) {
                    $issues.Add('timeout_seconds must be between 1 and 600')
                }
                $endpoints = New-BoabList
                if ($null -ne $target.endpoints) {
                    foreach ($ep in @($target.endpoints)) { $endpoints.Add([string]$ep) }
                }
                if (-not [string]::IsNullOrEmpty([string]$target.targets_file)) {
                    $resolved = Resolve-BoabTargetRelativePath -BaseDir $BaseDir -Path ([string]$target.targets_file)
                    try {
                        foreach ($ep in @(Read-BoabTlsTargetsFile -Path $resolved)) { $endpoints.Add([string]$ep) }
                    }
                    catch {
                        $issues.Add((Get-BoabErrorMessage $_))
                    }
                }
                $excluded = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                if ($null -ne $target.exclude) {
                    foreach ($ex in @($target.exclude)) { [void]$excluded.Add((ConvertTo-BoabAsciiLower ([string]$ex).Trim())) }
                }
                $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
                $activeCount = 0
                foreach ($ep in $endpoints) {
                    $t = $ep.Trim()
                    if ($t.Length -eq 0) { continue }
                    $low = ConvertTo-BoabAsciiLower $t
                    if ($excluded.Contains($low)) { continue }
                    if ($seen.Add($low)) { $activeCount++ }
                }
                if ($activeCount -eq 0 -and $issues.Count -eq 0) {
                    $issues.Add('no active TLS endpoints after excludes')
                }
                "network: TLS, $activeCount endpoint(s), rate $rate, timeout ${timeout}s"
            }
        }

        $sysNote = if (-not [string]::IsNullOrEmpty([string]$target.system)) { ", system '$($target.system)'" } else { '' }
        if ($issues.Count -eq 0) {
            Write-BoabStdout $Context ("  [ok] {0} ({1}): {2}{3}" -f $target.name, $target.kind, $detail, $sysNote)
        }
        else {
            $errors++
            Write-BoabStderr $Context ("  [error] {0} ({1}): {2}" -f $target.name, $target.kind, ($issues -join '; '))
        }
    }

    if (-not [string]::IsNullOrEmpty([string]$Values.snapshot)) {
        Write-BoabStdout $Context ("  [plan] would save snapshot '{0}'" -f $Values.snapshot)
    }
    if (-not [string]::IsNullOrEmpty($ReportTheme)) {
        $reportsDir = Get-BoabWorkspacePath -Workspace $Workspace -Kind Reports
        Write-BoabStdout $Context ("  [plan] would write json, cbom, sarif, md and html reports (theme {0}) to {1}" -f $ReportTheme, $reportsDir)
    }
    Write-BoabStdout $Context ("dry run summary: {0} valid, {1} invalid, {2} network target(s) (no scans executed)" -f ($SelectedTargets.Count - $errors), $errors, $networkTargets)
    if ($errors -gt 0) { 1 } else { 0 }
}

function Invoke-BoabRunScanRun {
    param([hashtable]$Context, [hashtable]$Parsed)
    $v = $Parsed.Values
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $reportTheme = if ([bool]$v.report) { Resolve-BoabHtmlTheme -Theme ([string]($v.theme ?? 'auto')) } else { $null }
    if (-not [string]::IsNullOrEmpty([string]$v.snapshot)) {
        Test-BoabSnapshotLabel -Label ([string]$v.snapshot)
    }
    $cfg = Read-BoabConfig -Workspace $ws
    $manifestPath = Resolve-BoabTargetReadPath -Workspace $ws -Explicit $v.file
    if ($null -eq $manifestPath) {
        throw (New-BoabException 'no target manifest found; add targets with `boab target add ...` or create boab.toml')
    }
    $manifestCanon = Resolve-BoabCanonicalPath -Path $manifestPath
    $manifest = Read-BoabTargetManifest -Path $manifestPath
    $baseDir = Resolve-BoabTargetBaseDir -Workspace $ws -ManifestPath $manifestPath

    $selected = New-BoabList
    if (-not [string]::IsNullOrEmpty([string]$v.target)) {
        foreach ($t in @($manifest.targets)) {
            if (Test-BoabAsciiEqualIgnoreCase ([string]$t.name) ([string]$v.target)) { $selected.Add($t) }
        }
        if ($selected.Count -eq 0) {
            throw (New-BoabException ("no target named '{0}' in {1}" -f $v.target, $manifestPath))
        }
    }
    else {
        foreach ($t in @($manifest.targets)) { $selected.Add($t) }
    }

    if ($selected.Count -eq 0) {
        throw (New-BoabException ("no targets configured in {0} (add one with ``boab target add``)" -f $manifestPath))
    }

    if ([bool]$v.dry_run) {
        return (Invoke-BoabDryRunScanTargets -Context $Context -Workspace $ws -Config $cfg -ManifestPath $manifestPath -BaseDir $baseDir -SelectedTargets $selected -Values $v -ReportTheme $reportTheme)
    }

    $startedAtIso = Format-BoabRfc3339 -Value (Get-BoabNow)
    $beforeCount = (Get-BoabStoredInventory -Workspace $ws).Count
    $failedTargets = 0
    $succeededTargets = 0
    $runOutcomes = New-BoabList

    foreach ($target in $selected) {
        $systemId = $null
        $sysFailed = $false
        if (-not [string]::IsNullOrEmpty([string]$target.system)) {
            try {
                $systemId = Resolve-BoabOptionalSystemId -Workspace $ws -Spec ([string]$target.system)
            }
            catch {
                Write-BoabStderr $Context ("target '{0}' failed: {1}" -f $target.name, (Get-BoabErrorMessage $_))
                $failedTargets++
                $runOutcomes.Add(@{ Name = [string]$target.name; Covered = $false })
                $sysFailed = $true
            }
        }
        if ($sysFailed) { continue }

        $recordedFailure = $false
        $ok = $false
        $findings = 0
        $errMsg = ''
        try {
            switch -CaseSensitive ([string]$target.kind) {
                'codebase' {
                    if ([string]::IsNullOrEmpty([string]$target.path)) { throw (New-BoabException 'missing path') }
                    $path = Resolve-BoabTargetRelativePath -BaseDir $baseDir -Path ([string]$target.path)
                    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabCodebaseScan'
                    $splat = @{ Path = $path; Name = [string]$target.name }
                    if ($null -ne $target.include -and @($target.include).Count -gt 0) { $splat.Include = [string[]]@($target.include) }
                    if ($null -ne $target.exclude -and @($target.exclude).Count -gt 0) { $splat.Exclude = [string[]]@($target.exclude) }
                    $scan = & $scanner @splat
                    $findings = @($scan.findings).Count
                    [void](Invoke-BoabPromotion -Workspace $ws -Scan $scan -Local -SystemId $systemId)
                    Write-BoabOmittedNote -Context $Context -Scan $scan
                    if ($null -ne $scan.error_message) {
                        $recordedFailure = $true
                        throw (New-BoabException ([string]$scan.error_message))
                    }
                    $ok = $true
                }
                'certs' {
                    if ([string]::IsNullOrEmpty([string]$target.path)) { throw (New-BoabException 'missing path') }
                    $path = Resolve-BoabTargetRelativePath -BaseDir $baseDir -Path ([string]$target.path)
                    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabCertStoreScan'
                    $splat = @{ Path = $path; Name = [string]$target.name }
                    if (-not [string]::IsNullOrEmpty([string]$target.password_file)) {
                        $splat.PasswordFile = Resolve-BoabTargetRelativePath -BaseDir $baseDir -Path ([string]$target.password_file)
                    }
                    if ($null -ne $target.host) { $splat.HostLabel = [string]$target.host }
                    $scan = & $scanner @splat
                    $findings = @($scan.findings).Count
                    [void](Invoke-BoabPromotion -Workspace $ws -Scan $scan -Local -SystemId $systemId)
                    if ($null -ne $scan.error_message) {
                        $recordedFailure = $true
                        throw (New-BoabException ([string]$scan.error_message))
                    }
                    $ok = $true
                }
                'tls' {
                    $endpoints = New-BoabList
                    if ($null -ne $target.endpoints) {
                        foreach ($ep in @($target.endpoints)) { $endpoints.Add([string]$ep) }
                    }
                    if (-not [string]::IsNullOrEmpty([string]$target.targets_file)) {
                        $tfResolved = Resolve-BoabTargetRelativePath -BaseDir $baseDir -Path ([string]$target.targets_file)
                        foreach ($ep in @(Read-BoabTlsTargetsFile -Path $tfResolved)) { $endpoints.Add([string]$ep) }
                    }
                    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabTlsScan'
                    $splat = @{
                        Targets        = [string[]]$endpoints
                        RateLimit      = if (-not [string]::IsNullOrEmpty([string]$target.rate_limit)) { [string]$target.rate_limit } else { [string]$cfg.scanner.default_rate_limit }
                        TimeoutSeconds = if ($null -ne $target.timeout_seconds) { [UInt64]$target.timeout_seconds } else { [UInt64]$cfg.scanner.tls_timeout_seconds }
                        ProbeHsts      = [bool]$target.probe_hsts
                        ProbePqc       = [bool]$target.probe_pqc -or [bool]$cfg.scanner.probe_pqc
                        Name           = [string]$target.name
                        AirGapped      = [bool]$cfg.scanner.air_gapped
                    }
                    if ($null -ne $target.exclude -and @($target.exclude).Count -gt 0) { $splat.Exclude = [string[]]@($target.exclude) }
                    $scans = @(foreach ($s in (& $scanner @splat)) { $s })
                    if ($scans.Count -eq 0) { throw (New-BoabException 'no endpoints assessed') }
                    $failedEp = 0
                    $sumFindings = 0
                    foreach ($s in $scans) {
                        if ($s.status -cne 'completed') { $failedEp++ }
                        $sumFindings += @($s.findings).Count
                        [void](Invoke-BoabPromotion -Workspace $ws -Scan $s -Local -SystemId $systemId)
                    }
                    if ($failedEp -gt 0) {
                        $recordedFailure = $true
                        throw (New-BoabException ("{0} endpoint(s) failed" -f $failedEp))
                    }
                    $findings = $sumFindings
                    $ok = $true
                }
                'host' {
                    $raw = if ($target.root) { [string]$target.root } elseif ($target.path) { [string]$target.path } else { '/' }
                    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabHostScan'
                    $splat = @{ Root = (Resolve-BoabTargetRelativePath -BaseDir $baseDir -Path $raw); Name = [string]$target.name; SkipUserKeys = [bool]$target.skip_user_keys }
                    if ($null -ne $target.host) { $splat.HostLabel = [string]$target.host }
                    $scan = & $scanner @splat
                    $findings = @($scan.findings).Count
                    [void](Invoke-BoabPromotion -Workspace $ws -Scan $scan -Local -SystemId $systemId)
                    if ($null -ne $scan.error_message) {
                        $recordedFailure = $true
                        throw (New-BoabException ([string]$scan.error_message))
                    }
                    $ok = $true
                }
                'kms' {
                    $files = [string[]]@($target.files | Where-Object { $null -ne $_ } | ForEach-Object { Resolve-BoabTargetRelativePath -BaseDir $baseDir -Path ([string]$_) })
                    if ($files.Count -eq 0) { throw (New-BoabException 'no KMS listing files given') }
                    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabKmsScan'
                    $scan = & $scanner -Files $files -Provider ([string]$target.provider) -Name ([string]$target.name)
                    $findings = @($scan.findings).Count
                    [void](Invoke-BoabPromotion -Workspace $ws -Scan $scan -Local -SystemId $systemId)
                    $ok = $true
                }
            }
        }
        catch {
            $errMsg = Get-BoabErrorMessage $_
            $ok = $false
        }

        $runOutcomes.Add(@{ Name = [string]$target.name; Covered = ($ok -or $recordedFailure) })
        if ($ok) {
            $succeededTargets++
            Write-BoabStdout $Context ("[ok] {0} ({1}): {2} finding(s)" -f $target.name, $target.kind, $findings)
        }
        else {
            $failedTargets++
            Write-BoabStderr $Context ("[fail] {0} ({1}): {2}" -f $target.name, $target.kind, $errMsg)
        }
    }

    $guard = Enter-BoabWorkspaceLock $ws
    try {
        Save-BoabRunOutcomes -Workspace $ws -ManifestCanonPath $manifestCanon -ConfiguredTargets $manifest.targets -StartedAtRfc3339 $startedAtIso -Outcomes $runOutcomes
        $afterCount = (Get-BoabStoredInventory -Workspace $ws).Count
        $added = [Math]::Max(0, $afterCount - $beforeCount)
        Write-BoabStdout $Context ("run complete: {0} succeeded, {1} failed; inventory {2} entries (+{3} new)" -f $succeededTargets, $failedTargets, $afterCount, $added)

        if (-not [string]::IsNullOrEmpty([string]$v.snapshot)) {
            $saved = Save-BoabSnapshot -Workspace $ws -Label ([string]$v.snapshot) -OutputPath $null
            Write-BoabStdout $Context ("saved snapshot '{0}' to {1} (sha256: {2})" -f $saved.Snapshot.label, $saved.Path, $saved.Snapshot.content_sha256.Substring(0, 12))
        }

        if (-not [string]::IsNullOrEmpty($reportTheme)) {
            $reportsDir = Get-BoabWorkspacePath -Workspace $ws -Kind Reports
            Export-BoabJsonReport -Workspace $ws -Path (Join-BoabPath $reportsDir 'report.json')
            Export-BoabCbomReport -Workspace $ws -Path (Join-BoabPath $reportsDir 'bom.cdx.json')
            Export-BoabSarifReport -Workspace $ws -Path (Join-BoabPath $reportsDir 'boab.sarif.json')
            Export-BoabMarkdownReport -Workspace $ws -Path (Join-BoabPath $reportsDir 'readiness.md')
            Export-BoabHtmlReport -Workspace $ws -Path (Join-BoabPath $reportsDir 'readiness.html') -Theme $reportTheme
            Write-BoabStdout $Context ("wrote json, cbom, sarif, md and html reports to {0}" -f $reportsDir)
        }
    }
    finally { $guard.Dispose() }

    if ($failedTargets -gt 0) { 1 } else { 0 }
}

function Invoke-BoabRunScan {
    param([hashtable]$Context, [hashtable]$Parsed, [string]$Sub)
    $v = $Parsed.Values
    switch ($Sub) {
        'codebase' {
            $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
            $systemId = Resolve-BoabOptionalSystemId -Workspace $ws -Spec $v.system
            if ($null -ne $v.path) { $path = $v.path }
            elseif ($null -ne $v.git) {
                Write-BoabStderr $Context 'git cloning is not yet implemented; pass a local path instead'
                return $script:BoabExitNotImplemented
            }
            else { throw (New-BoabException 'missing path or --git URL') }
            $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabCodebaseScan'
            $splat = @{ Path = $path }
            if ($v.include.Count -gt 0) { $splat.Include = [string[]]$v.include }
            if ($v.exclude.Count -gt 0) { $splat.Exclude = [string[]]$v.exclude }
            if ($null -ne $v.name) { $splat.Name = $v.name }
            $scan = & $scanner @splat
            $count = (Invoke-BoabPromotion -Workspace $ws -Scan $scan -Local -SystemId $systemId).Count
            Write-BoabStdout $Context ("scan {0} complete: {1} findings, inventory {2} entries" -f $scan.id, @($scan.findings).Count, $count)
            return (Get-BoabScanExitCode -Context $Context -Scan $scan)
        }
        'tls' {
            $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
            $cfg = Read-BoabConfig -Workspace $ws
            $systemId = Resolve-BoabOptionalSystemId -Workspace $ws -Spec $v.system
            $targets = New-BoabList $v.targets
            if ($null -ne $v.targets_file) {
                foreach ($l in @(Read-BoabTlsTargetsFile -Path ([string]$v.targets_file))) { $targets.Add($l) }
            }
            if ($targets.Count -eq 0) { throw (New-BoabException 'no TLS targets specified; pass host:port or --targets-file') }
            $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabTlsScan'
            $splat = @{
                Targets        = [string[]]$targets
                TimeoutSeconds = $v.timeout_seconds ?? $cfg.scanner.tls_timeout_seconds
                RateLimit      = $v.rate_limit ?? $cfg.scanner.default_rate_limit
                ProbeHsts      = [bool]$v.probe_hsts
                ProbePqc       = [bool]$v.probe_pqc -or [bool]$cfg.scanner.probe_pqc
                AirGapped      = [bool]$cfg.scanner.air_gapped
            }
            if ($v.exclude.Count -gt 0) { $splat.Exclude = [string[]]$v.exclude }
            if ($null -ne $v.name) { $splat.Name = $v.name }
            # Invoke-BoabTlsScan emits its Scan[] as a single (non-unrolled) object; flatten it.
            $scans = @(foreach ($s in (& $scanner @splat)) { $s })
            $count = 0
            $failed=($scans.Count -eq 0)
            foreach ($scan in $scans) {
                if ($scan.status -ne "completed") { $failed=$true }
                $count = (Invoke-BoabPromotion -Workspace $ws -Scan $scan -Local -SystemId $systemId).Count
                Write-BoabStdout $Context ("tls scan {0} target={1} status={2} findings={3}" -f $scan.id, $scan.target, (Get-BoabDebugName $scan.status), @($scan.findings).Count)
            }
            Write-BoabStdout $Context ("inventory now has {0} entries" -f $count)
            return [int]$failed
        }
        'certs' {
            $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
            $systemId = Resolve-BoabOptionalSystemId -Workspace $ws -Spec $v.system
            $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabCertStoreScan'
            $splat = @{ Path = $v.path }
            if ($null -ne $v.password_file) { $splat.PasswordFile = $v.password_file }
            if ($null -ne $v.host) { $splat.HostLabel = [string]$v.host }
            if ($null -ne $v.name) { $splat.Name = $v.name }
            $scan = & $scanner @splat
            $count = (Invoke-BoabPromotion -Workspace $ws -Scan $scan -Local -SystemId $systemId).Count
            Write-BoabStdout $Context ("cert scan {0} complete: {1} findings, inventory {2} entries" -f $scan.id, @($scan.findings).Count, $count)
            return (Get-BoabScanExitCode -Context $Context -Scan $scan)
        }
        'run' {
            return (Invoke-BoabRunScanRun -Context $Context -Parsed $Parsed)
        }
        'import' {
            $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
            $systemId = Resolve-BoabOptionalSystemId -Workspace $ws -Spec $v.system
            $imported = 0
            $totalFindings = 0
            $invCount = (Get-BoabStoredInventory -Workspace $ws).Count
            foreach ($f in @($v.files)) {
                $full = Resolve-BoabFullPath -Path ([string]$f)
                try { $scan = Read-BoabJsonFile -Path $full -Converter 'ConvertTo-BoabScanFromJson' }
                catch { throw (New-BoabException ("import scan record from {0}: {1}" -f $f, (Get-BoabErrorMessage $_))) }
                $totalFindings += @($scan.findings).Count
                $invCount = (Invoke-BoabPromotion -Workspace $ws -Scan $scan -SystemId $systemId).Count
                $imported++
            }
            Write-BoabStdout $Context ("imported {0} scan(s): {1} findings, inventory {2} entries" -f $imported, $totalFindings, $invCount)
            return 0
        }
        'host' {
            $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
            $systemId = Resolve-BoabOptionalSystemId -Workspace $ws -Spec $v.system
            $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabHostScan'
            $splat = @{ Root = [string]$v.root; SkipUserKeys = [bool]$v.skip_user_keys }
            if ($null -ne $v.host) { $splat.HostLabel = [string]$v.host }
            if ($null -ne $v.name) { $splat.Name = [string]$v.name }
            $scan = & $scanner @splat
            $count = (Invoke-BoabPromotion -Workspace $ws -Scan $scan -Local -SystemId $systemId).Count
            Write-BoabStdout $Context ("host scan {0} complete: {1} findings, inventory {2} entries" -f $scan.id, @($scan.findings).Count, $count)
            return (Get-BoabScanExitCode -Context $Context -Scan $scan)
        }
        'kms' {
            $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
            $systemId = Resolve-BoabOptionalSystemId -Workspace $ws -Spec $v.system
            $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabKmsScan'
            $scan = & $scanner -Files ([string[]]@($v.files)) -Provider ([string]$v.provider) -Name ([string]$v.name)
            $count = (Invoke-BoabPromotion -Workspace $ws -Scan $scan -Local -SystemId $systemId).Count
            Write-BoabStdout $Context ("kms scan {0} complete: {1} keys, inventory {2} entries" -f $scan.id, @($scan.findings).Count, $count)
            return 0
        }
    }
}

function Invoke-BoabRunPlan {
    param([hashtable]$Context, [hashtable]$Parsed, [string]$Sub)
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $v = $Parsed.Values
    switch ($Sub) {
        'generate' {
            $milestone = ConvertFrom-BoabMilestone -Value $v.milestone
            if ($null -eq $milestone) { throw (New-BoabException 'milestone must be one of 2026, 2028, 2030') }
            $plan = New-BoabTransitionPlan -Workspace $ws -Milestone $milestone -Name $v.name
            Save-BoabStoredPlan -Workspace $ws -Plan $plan
            Write-BoabStdout $Context ("plan {0} generated for {1}: {2} items" -f $plan.id, (Get-BoabMilestoneYear $milestone), $plan.items.Count)
            return 0
        }
        'list' {
            $plans = Get-BoabStoredPlan -Workspace $ws
            $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'table'))
            if ($fmt -ceq 'json') {
                Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $plans)
                return 0
            }
            if ($fmt -ceq 'csv') {
                Write-BoabStdout $Context 'id,name,milestone,item_count,generated_at'
                foreach ($p in $plans) {
                    $fields = @(
                        [string]$p.id,
                        (Format-BoabCsvCell ([string]$p.name) $true),
                        [string](Get-BoabMilestoneYear $p.milestone),
                        [string]$p.items.Count,
                        [string]$p.generated_at
                    )
                    Write-BoabStdout $Context ($fields -join ',')
                }
                return 0
            }
            if ($fmt -cne 'table') {
                throw (New-BoabException ("unknown list format: {0} (expected table, json, or csv)" -f $v.format))
            }
            if ($plans.Count -eq 0) { Write-BoabStdout $Context '(no plans)'; return 0 }
            $rows = New-BoabList
            foreach ($p in $plans) {
                $rows.Add(@([string]$p.id, $p.name, [string](Get-BoabMilestoneYear $p.milestone), [string]$p.items.Count, $p.generated_at))
            }
            Write-BoabStdout $Context (Format-BoabTable -Header @('ID', 'NAME', 'MILESTONE', 'ITEMS', 'GENERATED') -Rows $rows)
            return 0
        }
        'show' {
            $plan = Get-BoabStoredPlan -Workspace $ws -Id $v.id
            $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'json'))
            if ($fmt -ceq 'json') {
                Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $plan)
                return 0
            }
            if ($fmt -ceq 'table') {
                $complete = @($plan.items | Where-Object { $_.status -ceq 'complete' }).Count
                Write-BoabStdout $Context ("Plan: {0} (milestone {1}, {2}/{3} complete)" -f $plan.name, (Get-BoabMilestoneYear $plan.milestone), $complete, $plan.items.Count)
                if ($plan.items.Count -eq 0) { Write-BoabStdout $Context '(no items)'; return 0 }
                $rows = New-BoabList
                foreach ($item in $plan.items) {
                    $rows.Add(@(
                        [string]$item.id,
                        [string]$item.asset_name,
                        [string]$item.algorithm_name,
                        [string]$item.triage_tier,
                        (Format-BoabFixed ([single]$item.priority) 1),
                        [string]$item.status,
                        (Format-BoabPlanDateShort $item.target_date),
                        $(if ($null -ne $item.assignee) { [string]$item.assignee } else { '-' })
                    ))
                }
                Write-BoabStdout $Context (Format-BoabTable -Header @('ITEM ID', 'ASSET', 'ALGORITHM', 'TIER', 'PRIORITY', 'STATUS', 'TARGET DATE', 'ASSIGNEE') -Rows $rows)
                return 0
            }
            if ($fmt -ceq 'md' -or $fmt -ceq 'markdown') {
                $complete = @($plan.items | Where-Object { $_.status -ceq 'complete' }).Count
                Write-BoabStdout $Context ("# {0} (ASD {1} milestone)" -f $plan.name, (Get-BoabMilestoneYear $plan.milestone))
                Write-BoabStdout $Context ''
                Write-BoabStdout $Context ("- **Plan ID:** ``{0}```n- **Progress:** {1}/{2} complete" -f $plan.id, $complete, $plan.items.Count)
                Write-BoabStdout $Context ''
                if ($plan.items.Count -eq 0) {
                    Write-BoabStdout $Context '_No items in this transition plan._'
                    return 0
                }
                Write-BoabStdout $Context '| Status | Tier | Priority | Asset | Algorithm | Target Date | Assignee | Action |'
                Write-BoabStdout $Context '| --- | ---: | ---: | --- | --- | --- | --- | --- |'
                $esc = { param([string]$s) $s.Replace('|', '\|').Replace("`r", ' ').Replace("`n", ' ') }
                foreach ($item in $plan.items) {
                    $assignee = if ($null -ne $item.assignee) { [string]$item.assignee } else { '-' }
                    Write-BoabStdout $Context ("| ``{0}`` | {1} | {2} | {3} | {4} | {5} | {6} | {7} |" -f `
                        [string]$item.status,
                        [string]$item.triage_tier,
                        (Format-BoabFixed ([single]$item.priority) 1),
                        (& $esc ([string]$item.asset_name)),
                        (& $esc ([string]$item.algorithm_name)),
                        (Format-BoabPlanDateShort $item.target_date),
                        (& $esc $assignee),
                        (& $esc ([string]$item.target_action)))
                }
                return 0
            }
            if ($fmt -ceq 'csv') {
                Write-BoabStdout $Context 'item_id,asset_id,asset_name,algorithm,triage_tier,priority,status,target_date,assignee,target_action,notes'
                foreach ($item in $plan.items) {
                    $date = Format-BoabPlanDateShort $item.target_date
                    if ($date -ceq '-') { $date = '' }
                    $fields = @(
                        [string]$item.id,
                        [string]$item.crypto_asset_id,
                        (Format-BoabCsvCell ([string]$item.asset_name) $true),
                        (Format-BoabCsvCell ([string]$item.algorithm_name) $true),
                        [string]$item.triage_tier,
                        (Format-BoabFixed ([single]$item.priority) 1),
                        [string]$item.status,
                        $date,
                        (Format-BoabCsvCell $(if ($null -ne $item.assignee) { [string]$item.assignee } else { '' }) $true),
                        (Format-BoabCsvCell ([string]$item.target_action) $true),
                        (Format-BoabCsvCell $(if ($null -ne $item.notes) { [string]$item.notes } else { '' }) $true)
                    )
                    Write-BoabStdout $Context ($fields -join ',')
                }
                return 0
            }
            throw (New-BoabException ("unknown plan show format: {0} (expected json, table, md, or csv)" -f $v.format))
        }
        'edit' {
            $res = Edit-BoabTransitionPlanItem -Workspace $ws -PlanId $v.plan_id -ItemOrAssetId $v.item_id `
                -Status $v.status -Assignee $v.assignee -TargetDate $v.target_date -Action $v.action -Notes $v.notes
            Write-BoabStdout $Context ("updated plan item {0} in plan {1}" -f $res.ItemId, $v.plan_id)
            return 0
        }
        'regenerate' {
            $plan = Update-BoabTransitionPlan -Workspace $ws -Id $v.id
            Save-BoabStoredPlan -Workspace $ws -Plan $plan
            Write-BoabStdout $Context ("plan {0} regenerated: {1} items (user edits preserved)" -f $plan.id, $plan.items.Count)
            return 0
        }
    }
}

function Invoke-BoabRunVendor {
    param([hashtable]$Context, [hashtable]$Parsed, [string]$Sub)
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $v = $Parsed.Values
    switch ($Sub) {
        'list' {
            $merged = Get-BoabMergedVendorRegistry -Workspace $ws
            $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'table'))
            if ($fmt -ceq 'json') {
                Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $merged.entries)
                return 0
            }
            if ($fmt -ceq 'csv') {
                Write-BoabStdout $Context 'vendor,product,pqc_status,target_date,source_url,source_note'
                foreach ($e in $merged.entries) {
                    $fields = @(
                        (Format-BoabCsvCell ([string]$e.vendor) $true),
                        (Format-BoabCsvCell ([string]$e.product) $true),
                        [string]$e.pqc_status,
                        (Format-BoabCsvCell $(if ($null -ne $e.target_date) { [string]$e.target_date } else { '' }) $true),
                        (Format-BoabCsvCell $(if ($null -ne $e.source_url) { [string]$e.source_url } else { '' }) $true),
                        (Format-BoabCsvCell $(if ($null -ne $e.source_note) { [string]$e.source_note } else { '' }) $true)
                    )
                    Write-BoabStdout $Context ($fields -join ',')
                }
                return 0
            }
            if ($fmt -cne 'table') {
                throw (New-BoabException ("unknown list format: {0} (expected table, json, or csv)" -f $v.format))
            }
            if ($merged.entries.Count -eq 0) { Write-BoabStdout $Context '(no vendor entries)'; return 0 }
            $rows = New-BoabList
            foreach ($e in $merged.entries) {
                $rows.Add(@($e.vendor, $e.product, $e.pqc_status,
                        $(if ($null -ne $e.target_date) { $e.target_date } else { '-' }),
                        $(if ($null -ne $e.source_url) { $e.source_url } else { '-' })))
            }
            Write-BoabStdout $Context (Format-BoabTable -Header @('VENDOR', 'PRODUCT', 'PQC', 'TARGET', 'SOURCE') -Rows $rows)
            return 0
        }
        'search' {
            $merged = Get-BoabMergedVendorRegistry -Workspace $ws
            $results = Find-BoabVendorEntry -Registry $merged -Term $v.term
            $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'table'))
            if ($fmt -ceq 'json') {
                Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $results)
                return 0
            }
            if ($fmt -ceq 'csv') {
                Write-BoabStdout $Context 'vendor,product,pqc_status,target_date,source_url,source_note'
                foreach ($e in $results) {
                    $fields = @(
                        (Format-BoabCsvCell ([string]$e.vendor) $true),
                        (Format-BoabCsvCell ([string]$e.product) $true),
                        [string]$e.pqc_status,
                        (Format-BoabCsvCell $(if ($null -ne $e.target_date) { [string]$e.target_date } else { '' }) $true),
                        (Format-BoabCsvCell $(if ($null -ne $e.source_url) { [string]$e.source_url } else { '' }) $true),
                        (Format-BoabCsvCell $(if ($null -ne $e.source_note) { [string]$e.source_note } else { '' }) $true)
                    )
                    Write-BoabStdout $Context ($fields -join ',')
                }
                return 0
            }
            if ($fmt -cne 'table') {
                throw (New-BoabException ("unknown list format: {0} (expected table, json, or csv)" -f $v.format))
            }
            if ($results.Count -eq 0) { Write-BoabStdout $Context ("(no matches for {0})" -f $v.term); return 0 }
            $rows = New-BoabList
            foreach ($e in $results) {
                $rows.Add(@($e.vendor, $e.product, $e.pqc_status,
                        $(if ($null -ne $e.target_date) { $e.target_date } else { '-' })))
            }
            Write-BoabStdout $Context (Format-BoabTable -Header @('VENDOR', 'PRODUCT', 'PQC', 'TARGET') -Rows $rows)
            return 0
        }
        'add' {
            $splat = @{ Workspace = $ws; Vendor = $v.vendor; Product = $v.product; PqcStatus = $v.pqc_status }
            if ($null -ne $v.target_date) { $splat.TargetDate = $v.target_date }
            if ($null -ne $v.source_url) { $splat.SourceUrl = $v.source_url }
            if ($null -ne $v.source_note) { $splat.SourceNote = $v.source_note }
            [void](Add-BoabVendorOverrideEntry @splat)
            Write-BoabStdout $Context 'vendor override saved'
            return 0
        }
    }
}

function Get-BoabReportDefaultName {
    param([string]$Format)
    switch -CaseSensitive ($Format) {
        'json' { return 'report.json' }
        'cbom' { return 'bom.cdx.json' }
        'md' { return 'readiness.md' }
        'html' { return 'readiness.html' }
        'pdf' { return 'readiness.pdf' }
        'sarif' { return 'boab.sarif.json' }
    }
    throw (New-BoabException ("unknown report format: {0}" -f $Format))
}

function Export-BoabReportFile {
    # Shared by `boab report` and Export-BoabReport. Returns the display path.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Workspace,
        [Parameter(Mandatory)][string]$Format,
        [AllowNull()][string]$OutputPath,
        [string]$Theme = 'auto',
        [AllowNull()][string]$Title,
        [AllowNull()][string]$Browser
    )
    $fmt = ConvertTo-BoabAsciiLower $Format
    if ($fmt -eq 'html' -or $fmt -eq 'pdf') {
        $resolvedTheme = Resolve-BoabHtmlTheme -Theme $Theme
    } elseif ($Theme -and (ConvertTo-BoabAsciiLower $Theme) -ne 'auto') {
        throw (New-BoabException '--theme is only supported with --format html or --format pdf')
    } else {
        $resolvedTheme = 'auto'
    }
    if ($Title -and $fmt -ne 'pdf') {
        throw (New-BoabException '--title is only supported with --format pdf')
    }
    if ($Browser -and $fmt -ne 'pdf') {
        throw (New-BoabException '--browser is only supported with --format pdf')
    }
    $defaultName = Get-BoabReportDefaultName -Format $fmt
    $display = if ($OutputPath) { $OutputPath } else { Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Reports) $defaultName }
    $target = Resolve-BoabFullPath -Path $display
    switch -CaseSensitive ($fmt) {
        'json' { Export-BoabJsonReport -Workspace $Workspace -Path $target }
        'cbom' { Export-BoabCbomReport -Workspace $Workspace -Path $target }
        'md' { Export-BoabMarkdownReport -Workspace $Workspace -Path $target }
        'html' { Export-BoabHtmlReport -Workspace $Workspace -Path $target -Theme $resolvedTheme }
        'pdf' { Export-BoabPdfReport -Workspace $Workspace -Path $target -Theme $resolvedTheme -Title $Title -Browser $Browser }
        'sarif' { Export-BoabSarifReport -Workspace $Workspace -Path $target }
    }
    @{ Format = $fmt; Display = $display; FullPath = $target }
}

function Invoke-BoabRunReport {
    param([hashtable]$Context, [hashtable]$Parsed)
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $format = $Parsed.Values.format ?? (Read-BoabConfig -Workspace $ws).reporting.default_format
    # Check push settings before writing anything, so a bad flag fails fast.
    $request = $null
    if ($Parsed.Values.push) {
        if ($format -ine 'cbom') { throw (New-BoabException '--push requires --format cbom') }
        $request = Get-BoabCliPushRequest $Parsed.Values
    }
    $theme = if ($Parsed.Values.theme) { $Parsed.Values.theme } else { 'auto' }
    $r = Export-BoabReportFile -Workspace $ws -Format $format -OutputPath $Parsed.Values.output -Theme $theme -Title $Parsed.Values.title -Browser $Parsed.Values.browser
    Write-BoabStdout $Context ("wrote {0} report to {1}" -f $r.Format, $r.Display)
    if ($null -ne $request) { Write-BoabStdout $Context (Send-BoabPush -Request $request -Payload (Read-BoabCbomPayload $r.FullPath)) }
    0
}

function Get-BoabCliPushRequest {
    param([hashtable]$Values)
    $env = { param($Value, [string]$Name) if ($null -ne $Value) { $Value } else { [Environment]::GetEnvironmentVariable($Name) } }
    New-BoabPushRequest -Url (& $env $Values.url 'BOAB_PUSH_URL') -Token (& $env $Values.token 'BOAB_PUSH_TOKEN') -RunId (& $env $Values.run_id 'BOAB_PUSH_RUN_ID') `
        -Header ([string[]]@($Values.header | Where-Object { $null -ne $_ })) -Insecure ([bool]$Values.insecure) -ConnectTimeoutSeconds $Values.connect_timeout_seconds `
        -TimeoutSeconds $Values.push_timeout_seconds -Retries $Values.retries -RetryDelayMs $Values.retry_delay_ms
}

function Invoke-BoabRunPush {
    param([hashtable]$Context, [hashtable]$Parsed)
    $request = Get-BoabCliPushRequest $Parsed.Values
    $source = $Parsed.Values.file
    if ($null -eq $source) {
        $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
        $source = [System.IO.Path]::Combine((Get-BoabWorkspacePath -Workspace $ws -Kind Reports), 'bom.cdx.json')
    }
    Write-BoabStdout $Context (Send-BoabPush -Request $request -Payload (Read-BoabCbomPayload $source))
    0
}

function Invoke-BoabRunConfig {
    param([hashtable]$Context, [hashtable]$Parsed, [string]$Sub)
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $v = $Parsed.Values
    if ($Sub -eq 'get') {
        $cfg = Read-BoabConfig -Workspace $ws
        $value = Get-BoabConfigValue -Config $cfg -Key $v.key
        if ($null -eq $value) { throw (New-BoabException ("unknown config key: {0}" -f $v.key)) }
        Write-BoabStdout $Context $value
        return 0
    }
    $cfg = Read-BoabConfig -Workspace $ws
    Set-BoabConfigValue -Config $cfg -Key $v.key -Value $v.value
    Save-BoabConfig -Workspace $ws -Config $cfg
    Write-BoabStdout $Context ("{0} = {1}" -f $v.key, $v.value)
    0
}

function Get-BoabPostureRank {
    param([string]$Posture)
    switch -CaseSensitive ((ConvertTo-BoabAsciiLower $Posture.Trim())) {
        'low' { return 0 }
        'moderate' { return 1 }
        'high' { return 2 }
        'critical' { return 3 }
        default { return $null }
    }
}

function Invoke-BoabRunStatus {
    param([hashtable]$Context, [hashtable]$Parsed)
    $v = $Parsed.Values
    $failOnLabel = $null
    $failOnRank = $null
    if ($null -ne $v.fail_on) {
        $norm = ConvertTo-BoabAsciiLower ([string]$v.fail_on).Trim()
        $rank = Get-BoabPostureRank -Posture $norm
        if ($null -eq $rank) {
            throw (New-BoabException ("unknown posture threshold: {0} (expected critical, high, moderate, or low)" -f $norm))
        }
        $failOnLabel = $norm
        $failOnRank = [int]$rank
    }

    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $guard = Enter-BoabWorkspaceLock $ws
    try {
        $cfg = Read-BoabConfig -Workspace $ws
        $systems = Get-BoabStoredSystem -Workspace $ws
        $allInventory = Get-BoabStoredInventory -Workspace $ws
        $scans = Get-BoabScanSummaries $ws
        $plans = Get-BoabStoredPlan -Workspace $ws

        $scopedSystem = $null
        $inventory = New-BoabList
        if (-not [string]::IsNullOrEmpty([string]$v.system)) {
            $sid = Resolve-BoabOptionalSystemId -Workspace $ws -Spec ([string]$v.system)
            $scopedSystem = Find-BoabSystemById -Systems $systems -Id $sid
            if ($null -eq $scopedSystem) { throw (New-BoabException ("no system with id {0}" -f $sid)) }
            foreach ($item in $allInventory) {
                if ([string]$item.system_id -ceq [string]$sid) { $inventory.Add($item) }
            }
        }
        else {
            foreach ($item in $allInventory) { $inventory.Add($item) }
        }

        $snapDir = Join-BoabPath (Get-BoabWorkspacePath -Workspace $ws -Kind Dir) 'snapshots'
        $snapshots = if ([System.IO.Directory]::Exists($snapDir)) {
            [System.IO.Directory]::GetFiles($snapDir, '*.json').Length
        } else { 0 }

        $targetCount = 0
        $manifestPath = Join-BoabPath $ws.Root 'boab.toml'
        if (-not [System.IO.File]::Exists($manifestPath)) {
            $manifestPath = Join-BoabPath (Get-BoabWorkspacePath -Workspace $ws -Kind Dir) 'targets.toml'
        }
        if ([System.IO.File]::Exists($manifestPath)) {
            foreach ($line in [System.IO.File]::ReadLines($manifestPath)) {
                if ($line -match '^\s*\[\[target\]\]\s*$') { $targetCount++ }
            }
        }

        $now = Get-BoabNow
        $year = $now.UtcDateTime.Year
        $nowTs = $now.ToUnixTimeSeconds()
        $soonTs = $nowTs + (30L * 86400L)
        $asd2030Ts = 1924992000L

        $vulnerable = 0; $unknown = 0; $hybrid = 0; $resistant = 0; $symmetricOk = 0
        $tier1 = 0; $tier2 = 0; $tier3 = 0; $tier4 = 0
        $classicallyBroken = 0; $unassigned = 0
        $migrated = 0; $inProgress = 0; $planned = 0; $notStarted = 0

        $certTotal = 0; $certExpired = 0; $certExpiring30d = 0; $certPast2030 = 0; $certMissingExpiry = 0

        foreach ($a in $inventory) {
            $sys = Find-BoabSystemById -Systems $systems -Id $a.system_id
            $score = Get-BoabRiskScore -Asset $a -System $sys -CurrentYear $year -Weights $cfg.scoring
            switch -CaseSensitive ([string]$a.pqc_status) {
                'vulnerable' { $vulnerable++ }
                'unknown' { $unknown++ }
                'hybrid' { $hybrid++ }
                'resistant' { $resistant++ }
                'symmetric_ok' { $symmetricOk++ }
            }
            switch ([int]$score.triage_tier) {
                1 { $tier1++ }
                2 { $tier2++ }
                3 { $tier3++ }
                default { $tier4++ }
            }
            if ([int]$score.algorithm_vulnerability -ge 10) { $classicallyBroken++ }
            if ($null -eq $sys) { $unassigned++ }
            switch -CaseSensitive ([string]$a.migration_status) {
                'migrated' { $migrated++ }
                'in_progress' { $inProgress++ }
                'planned' { $planned++ }
                'not_started' { $notStarted++ }
            }
            if ($a.asset_type -ceq 'certificate') {
                $certTotal++
                $notAfterNode = Get-BoabJsonField $a.parameter_set 'not_after_unix'
                if ($null -eq $notAfterNode -or ($notAfterNode -isnot [long] -and $notAfterNode -isnot [int] -and $notAfterNode -isnot [ulong])) {
                    $certMissingExpiry++
                }
                else {
                    $notAfter = [long]$notAfterNode
                    if ($notAfter -lt $nowTs) { $certExpired++ }
                    elseif ($notAfter -le $soonTs) { $certExpiring30d++ }
                    if ($notAfter -ge $asd2030Ts -and $a.pqc_status -cin @('vulnerable', 'unknown')) {
                        $certPast2030++
                    }
                }
            }
        }

        $totalAssets = $inventory.Count
        $exposed = $vulnerable + $unknown
        $exposedPct = if ($totalAssets -eq 0) { [single]0.0 } else { ([single]$exposed) * [single]100.0 / ([single]$totalAssets) }
        $posture = if ($tier1 -gt 0) { 'critical' }
            elseif ($tier2 -gt 0 -or ($totalAssets -gt 0 -and $exposedPct -ge [single]50.0)) { 'high' }
            elseif ($exposed -gt 0) { 'moderate' }
            else { 'low' }

        $coverage = Get-BoabCoverage $ws $scans
        $covLabel = Get-BoabCoverageLabel $coverage
        if ($covLabel -cne 'assessed') { $posture = $covLabel }

        $summary = [ordered]@{
            total_assets       = [long]$totalAssets
            vulnerable         = [long]$vulnerable
            unknown            = [long]$unknown
            hybrid             = [long]$hybrid
            resistant          = [long]$resistant
            symmetric_ok       = [long]$symmetricOk
            tier_1             = [long]$tier1
            tier_2             = [long]$tier2
            tier_3             = [long]$tier3
            tier_4             = [long]$tier4
            classically_broken = [long]$classicallyBroken
            unassigned_assets  = [long]$unassigned
            migrated           = [long]$migrated
            in_progress        = [long]$inProgress
            planned            = [long]$planned
            not_started        = [long]$notStarted
            posture            = $posture
            coverage           = [ordered]@{
                assessed   = [long]$coverage.assessed
                incomplete = [long]$coverage.incomplete
            }
        }

        $certs = [ordered]@{
            total           = [long]$certTotal
            expired         = [long]$certExpired
            expiring_30d    = [long]$certExpiring30d
            valid_past_2030 = [long]$certPast2030
            missing_expiry  = [long]$certMissingExpiry
        }

        $sociCount = @($systems | Where-Object { $_.is_soci }).Count
        $nextSteps = New-BoabList
        if ($null -ne $scopedSystem) {
            if ($totalAssets -eq 0) {
                $nextSteps.Add(("Link assets to '{0}' via ``boab inventory edit <id> --system `"{0}`"`` or scan with ``--system `"{0}`"``" -f $scopedSystem.name))
            }
            else {
                if ($certExpired -gt 0) {
                    $nextSteps.Add(("Replace or retire {0} expired certificate(s) recorded in this inventory" -f $certExpired))
                }
                if ($certPast2030 -gt 0) {
                    $nextSteps.Add(("Plan rotation for {0} quantum-vulnerable certificate(s) valid past ASD's 2030 deadline" -f $certPast2030))
                }
                $has2028 = @($plans | Where-Object { (Get-BoabMilestoneYear $_.milestone) -eq 2028 }).Count -gt 0
                if (-not $has2028 -and ($tier1 + $tier2) -gt 0) {
                    $nextSteps.Add('Generate a 2028 transition plan: boab plan generate --milestone 2028')
                }
                if ($snapshots -eq 0) {
                    $nextSteps.Add('Save a baseline snapshot for tracking progress: boab snapshot save baseline')
                }
                $nextSteps.Add(("Check '{0}' against published PQC guidance: boab check --guidance asd-pqc --system `"{0}`"" -f $scopedSystem.name))
                $nextSteps.Add('Generate executive report: boab report --format html')
            }
        }
        else {
            if ($systems.Count -eq 0) {
                $nextSteps.Add('Register a business system: boab system add --name "Payments" --classification protected --criticality mission_critical')
            }
            if ($totalAssets -eq 0) {
                if ($targetCount -gt 0) {
                    $nextSteps.Add('Run saved scan targets: boab scan run')
                }
                else {
                    $nextSteps.Add('Run a scan (e.g. `boab scan codebase .`) or define targets with `boab target add`')
                }
            }
            else {
                if ($certExpired -gt 0) {
                    $nextSteps.Add(("Replace or retire {0} expired certificate(s) recorded in this inventory" -f $certExpired))
                }
                if ($certPast2030 -gt 0) {
                    $nextSteps.Add(("Plan rotation for {0} quantum-vulnerable certificate(s) valid past ASD's 2030 deadline" -f $certPast2030))
                }
                if ($unassigned -gt 0 -and $systems.Count -gt 0) {
                    $nextSteps.Add(("Inspect {0} unassigned asset(s) with ``boab inventory list --unassigned`` and link them via ``boab inventory edit <id> --system <name>``" -f $unassigned))
                }
                $has2028 = @($plans | Where-Object { (Get-BoabMilestoneYear $_.milestone) -eq 2028 }).Count -gt 0
                if (-not $has2028 -and ($tier1 + $tier2) -gt 0) {
                    $nextSteps.Add('Generate a 2028 transition plan: boab plan generate --milestone 2028')
                }
                if ($snapshots -eq 0) {
                    $nextSteps.Add('Save a baseline snapshot for tracking progress: boab snapshot save baseline')
                }
                $nextSteps.Add('Check high-value assets against published PQC guidance: boab check --guidance asd-pqc (or nsa-pqc-2026 / nist-ir-8547)')
                $nextSteps.Add('Generate executive report: boab report --format html')
            }
        }

        $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'text'))
        $airGap = [bool]$cfg.scanner.air_gapped
        $airGapStr = if ($airGap) { 'true (offline default)' } else { 'false' }

        switch -CaseSensitive ($fmt) {
            'json' {
                $payload = [ordered]@{
                    workspace = $ws.Root
                }
                if ($null -ne $scopedSystem) {
                    $payload['system'] = [string]$scopedSystem.name
                }
                $payload['air_gapped'] = $airGap
                $payload['systems'] = [long]$systems.Count
                $payload['soci_systems'] = [long]$sociCount
                $payload['saved_targets'] = [long]$targetCount
                $payload['scans'] = [long]$scans.Count
                $payload['plans'] = [long]$plans.Count
                $payload['snapshots'] = [long]$snapshots
                $payload['summary'] = $summary
                $payload['certificates'] = $certs
                $payload['next_steps'] = $nextSteps
                Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $payload)
            }
            'text' {
                Write-BoabStdout $Context ("Workspace:  {0}" -f $ws.Root)
                if ($null -ne $scopedSystem) {
                    $sociSuffix = if ([bool]$scopedSystem.is_soci) { ', SOCI' } else { '' }
                    Write-BoabStdout $Context ("System:     {0} ({1}, {2}{3})" -f $scopedSystem.name, $scopedSystem.classification, $scopedSystem.criticality, $sociSuffix)
                }
                Write-BoabStdout $Context ("Security:   air_gapped = {0}" -f $airGapStr)
                Write-BoabStdout $Context ("Posture:    {0}" -f $posture.ToUpperInvariant())
                Write-BoabStdout $Context ("Systems:    {0} ({1} SOCI)" -f $systems.Count, $sociCount)
                Write-BoabStdout $Context ("Assets:     {0} total | {1} vulnerable | {2} unknown | {3} hybrid | {4} resistant | {5} symmetric_ok" -f $totalAssets, $vulnerable, $unknown, $hybrid, $resistant, $symmetricOk)
                Write-BoabStdout $Context ("Triage:     Tier 1: {0} | Tier 2: {1} | Tier 3: {2} | Tier 4: {3} | Broken today: {4}" -f $tier1, $tier2, $tier3, $tier4, $classicallyBroken)
                if ($certTotal -gt 0) {
                    Write-BoabStdout $Context ("Certs:      {0} total | {1} expired | {2} expiring <=30d | {3} quantum-vulnerable valid past 2030" -f $certTotal, $certExpired, $certExpiring30d, $certPast2030)
                }
                Write-BoabStdout $Context ("Progress:   {0} migrated | {1} in_progress | {2} planned | {3} not_started ({4} unassigned)" -f $migrated, $inProgress, $planned, $notStarted, $unassigned)
                Write-BoabStdout $Context ("Artefacts:  {0} target(s) | {1} scan(s) | {2} plan(s) | {3} snapshot(s)" -f $targetCount, $scans.Count, $plans.Count, $snapshots)
                if ($nextSteps.Count -gt 0) {
                    Write-BoabStdout $Context "`nNext steps:"
                    foreach ($step in $nextSteps) {
                        Write-BoabStdout $Context ("  - {0}" -f $step)
                    }
                }
            }
            { $_ -in @('md', 'markdown') } {
                Write-BoabStdout $Context "## Boab PQC Readiness Status`n"
                if ($null -ne $scopedSystem) {
                    Write-BoabStdout $Context ("- **System:** ``{0}``" -f $scopedSystem.name)
                }
                Write-BoabStdout $Context ("- **Posture:** ``{0}``" -f $posture.ToUpperInvariant())
                Write-BoabStdout $Context ("- **Security:** ``air_gapped = {0}``" -f $airGapStr)
                Write-BoabStdout $Context ("- **Systems:** {0} ({1} SOCI)" -f $systems.Count, $sociCount)
                Write-BoabStdout $Context ("- **Artefacts:** {0} target(s), {1} scan(s), {2} plan(s), {3} snapshot(s)`n" -f $targetCount, $scans.Count, $plans.Count, $snapshots)
                Write-BoabStdout $Context '| Metric | Count |'
                Write-BoabStdout $Context '| --- | ---: |'
                Write-BoabStdout $Context ("| Total assets | {0} |" -f $totalAssets)
                Write-BoabStdout $Context ("| Quantum-vulnerable | {0} |" -f $vulnerable)
                Write-BoabStdout $Context ("| Unknown | {0} |" -f $unknown)
                Write-BoabStdout $Context ("| Hybrid PQ/T | {0} |" -f $hybrid)
                Write-BoabStdout $Context ("| Quantum-resistant | {0} |" -f $resistant)
                Write-BoabStdout $Context ("| Symmetric OK | {0} |" -f $symmetricOk)
                Write-BoabStdout $Context ("| Tier 1 (before 2028) | {0} |" -f $tier1)
                Write-BoabStdout $Context ("| Tier 2 (within 2028) | {0} |" -f $tier2)
                Write-BoabStdout $Context ("| Tier 3 (2029-2030) | {0} |" -f $tier3)
                Write-BoabStdout $Context ("| Tier 4 (monitor) | {0} |" -f $tier4)
                Write-BoabStdout $Context ("| Classically broken today | {0} |" -f $classicallyBroken)
                Write-BoabStdout $Context ("| Unassigned assets | {0} |" -f $unassigned)
                if ($certTotal -gt 0) {
                    Write-BoabStdout $Context "`n### Certificate lifecycle`n"
                    Write-BoabStdout $Context '| Metric | Count |'
                    Write-BoabStdout $Context '| --- | ---: |'
                    Write-BoabStdout $Context ("| Total certificates | {0} |" -f $certTotal)
                    Write-BoabStdout $Context ("| Expired | {0} |" -f $certExpired)
                    Write-BoabStdout $Context ("| Expiring within 30 days | {0} |" -f $certExpiring30d)
                    Write-BoabStdout $Context ("| Quantum-vulnerable valid past 2030 | {0} |" -f $certPast2030)
                }
                Write-BoabStdout $Context ("`n**Migration progress:** {0} migrated, {1} in progress, {2} planned, {3} not started" -f $migrated, $inProgress, $planned, $notStarted)
                if ($nextSteps.Count -gt 0) {
                    Write-BoabStdout $Context "`n### Next steps`n"
                    foreach ($step in $nextSteps) {
                        Write-BoabStdout $Context ("- {0}" -f $step)
                    }
                }
            }
            default {
                throw (New-BoabException ("unknown status format: {0} (expected text, json, or md)" -f $fmt))
            }
        }

        if ($null -ne $failOnRank) {
            if ($covLabel -cne 'assessed') {
                Write-BoabStderr $Context ("error: status gate requires complete scan coverage (posture: {0})" -f $posture)
                return 1
            }
            $pRank = Get-BoabPostureRank -Posture $posture
            if ($null -eq $pRank -or [int]$pRank -ge [int]$failOnRank) {
                if ($null -ne $scopedSystem) {
                    Write-BoabStderr $Context ("error: system '{0}' posture '{1}' meets or exceeds --fail-on '{2}'" -f $scopedSystem.name, $posture, $failOnLabel)
                }
                else {
                    Write-BoabStderr $Context ("error: workspace posture '{0}' meets or exceeds --fail-on '{1}'" -f $posture, $failOnLabel)
                }
                return 1
            }
        }
        return 0
    }
    finally { $guard.Dispose() }
}

function Invoke-BoabRunSnapshot {
    param([hashtable]$Context, [hashtable]$Parsed, [string]$Sub)
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $guard = Enter-BoabWorkspaceLock $ws
    try {
        $v = $Parsed.Values
        switch ($Sub) {
            'save' {
                $res = Save-BoabSnapshot -Workspace $ws -Label $v.label -OutputPath $v.output
                $snap = $res.Snapshot
                Write-BoabStdout $Context ("saved snapshot '{0}' to {1} ({2} assets, posture {3}, sha256 {4})" -f `
                    $snap.label, $res.Path, $snap.summary.total_assets, $snap.summary.posture, $snap.content_sha256.Substring(0, 12))
                return 0
            }
            'list' {
                $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'table'))
                if ($fmt -cnotin @('table', 'json', 'csv')) {
                    throw (New-BoabException ("unknown list format: {0} (expected table, json, or csv)" -f $v.format))
                }
                $snaps = Get-BoabStoredSnapshots -Workspace $ws
                if ($fmt -ceq 'json') {
                    $items = New-BoabList
                    foreach ($entry in $snaps) {
                        $s = $entry.Snapshot
                        $ok = try { Test-BoabSnapshotIntegrity -Snapshot $s } catch { $false }
                        $items.Add([ordered]@{
                                label          = $s.label
                                created_at     = $s.created_at
                                summary        = $s.summary
                                integrity_ok   = [bool]$ok
                                content_sha256 = $s.content_sha256
                            })
                    }
                    Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $items)
                    return 0
                }
                if ($fmt -ceq 'csv') {
                    Write-BoabStdout $Context 'label,created_at,total_assets,vulnerable,tier1,classically_broken,posture,integrity_ok,content_sha256'
                    foreach ($entry in $snaps) {
                        $s = $entry.Snapshot
                        $ok = try { Test-BoabSnapshotIntegrity -Snapshot $s } catch { $false }
                        $fields = @(
                            (Format-BoabCsvCell ([string]$s.label) $true),
                            [string]$s.created_at,
                            [string]$s.summary.total_assets,
                            [string]$s.summary.vulnerable,
                            [string]$s.summary.tier_1,
                            [string]$s.summary.classically_broken,
                            (Format-BoabCsvCell ([string]$s.summary.posture) $true),
                            $(if ($ok) { 'true' } else { 'false' }),
                            [string]$s.content_sha256
                        )
                        Write-BoabStdout $Context ($fields -join ',')
                    }
                    return 0
                }
                if ($snaps.Count -eq 0) { Write-BoabStdout $Context '(no snapshots)'; return 0 }
                $rows = New-BoabList
                foreach ($entry in $snaps) {
                    $s = $entry.Snapshot
                    $ok = try { Test-BoabSnapshotIntegrity -Snapshot $s } catch { $false }
                    $rows.Add(@(
                        [string]$s.label,
                        [string]$s.created_at,
                        [string]$s.summary.total_assets,
                        [string]$s.summary.vulnerable,
                        [string]$s.summary.tier_1,
                        [string]$s.summary.classically_broken,
                        [string]$s.summary.posture,
                        $(if ($ok) { 'ok' } else { 'TAMPERED' })
                    ))
                }
                Write-BoabStdout $Context (Format-BoabTable -Header @('LABEL', 'CREATED', 'ASSETS', 'VULN', 'TIER1', 'BROKEN', 'POSTURE', 'INTEGRITY') -Rows $rows)
                return 0
            }
            'verify' {
                $path = Resolve-BoabSnapshotFilePath -Workspace $ws -Spec ([string]$v.target)
                $raw = Read-BoabSnapshotBoundedJson -Path $path
                $snap = ConvertTo-BoabSnapshotRecord $raw
                if (Test-BoabSnapshotIntegrity -Snapshot $snap) {
                    Write-BoabStdout $Context ("snapshot '{0}' integrity OK (sha256: {1})" -f $snap.label, $snap.content_sha256)
                    return 0
                }
                Write-BoabStderr $Context ("error: snapshot '{0}' integrity check FAILED (content does not match sha256)" -f $snap.label)
                return 1
            }
        }
        throw (New-BoabException ("unknown snapshot subcommand: {0}" -f $Sub))
    }
    finally { $guard.Dispose() }
}

function Invoke-BoabRunDiff {
    param([hashtable]$Context, [hashtable]$Parsed)
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $guard = Enter-BoabWorkspaceLock $ws
    try {
        $v = $Parsed.Values
        $from = Read-BoabSnapshotForDiff -Workspace $ws -Spec ([string]$v.from)
        $to = if ($null -ne $v.to) {
            Read-BoabSnapshotForDiff -Workspace $ws -Spec ([string]$v.to)
        }
        else {
            New-BoabLiveSnapshot -Workspace $ws -Label 'workspace (live)'
        }
        $diff = Compare-BoabSnapshots -From $from -To $to
        $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'text'))
        $fmtDelta = { param([long]$n) if ($n -gt 0) { "+$n" } else { [string]$n } }
        # The files and lines behind added and changed code findings. Only the live
        # workspace has the scans to tell.
        $places = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)
        if ($null -eq $v.to) {
            $code = Get-BoabCodePlace -Workspace $ws
            $shown = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($a in @($diff.added) + @($diff.changed)) { [void]$shown.Add([string]$a.dedup_key) }
            foreach ($a in $to.assets) {
                $at = $null
                if ($shown.Contains([string]$a.dedup_key) -and $code.TryGetValue([string]$a.id, [ref]$at)) { $places[[string]$a.dedup_key] = ConvertTo-BoabPlaceText $at }
            }
        }
        $place = { param([string]$Key) $at = $null; if ($places.TryGetValue($Key, [ref]$at)) { Format-BoabPlaceSummary $at } else { Get-BoabFolderOfKey $Key } }
        $line = { param([string]$Key) $p = & $place $Key; if ($p) { "`n      at $p" } else { '' } }

        switch -CaseSensitive ($fmt) {
            'json' {
                if ($places.Count -gt 0) {
                    $diff['locations'] = [ordered]@{}
                    foreach ($entry in $places.GetEnumerator()) { $diff['locations'][$entry.Key] = $entry.Value }
                }
                Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $diff)
            }
            'text' {
                Write-BoabStdout $Context ("Diff: {0} -> {1}" -f $diff.from_label, $diff.to_label)
                Write-BoabStdout $Context ("Posture: {0} -> {1}" -f $diff.from_posture.ToUpperInvariant(), $diff.to_posture.ToUpperInvariant())
                Write-BoabStdout $Context ("Delta:   assets {0} | vulnerable {1} | tier1 {2} | broken {3} | migrated {4}" -f `
                    (& $fmtDelta $diff.summary_delta.total_assets),
                    (& $fmtDelta $diff.summary_delta.vulnerable),
                    (& $fmtDelta $diff.summary_delta.tier_1),
                    (& $fmtDelta $diff.summary_delta.classically_broken),
                    (& $fmtDelta $diff.summary_delta.migrated))
                Write-BoabStdout $Context ("Changes: +{0} added, -{1} removed, ~{2} changed ({3} regression(s))" -f `
                    $diff.added.Count, $diff.removed.Count, $diff.changed.Count, $diff.regression_count)
                if ($diff.added.Count -gt 0) {
                    Write-BoabStdout $Context "`nAdded:"
                    foreach ($a in $diff.added) {
                        Write-BoabStdout $Context ("  + {0} ({1}, pqc={2}, tier={3}, priority={4}){5}" -f `
                            $a.name, $a.algorithm_name, (Get-BoabDebugName $a.pqc_status), $a.triage_tier, (Format-BoabFixed ([single]$a.priority) 1), (& $line $a.dedup_key))
                    }
                }
                if ($diff.removed.Count -gt 0) {
                    Write-BoabStdout $Context "`nRemoved:"
                    foreach ($a in $diff.removed) {
                        Write-BoabStdout $Context ("  - {0} ({1}, pqc={2}, tier={3}){4}" -f `
                            $a.name, $a.algorithm_name, (Get-BoabDebugName $a.pqc_status), $a.triage_tier, (& $line $a.dedup_key))
                    }
                }
                if ($diff.changed.Count -gt 0) {
                    Write-BoabStdout $Context "`nChanged:"
                    foreach ($c in $diff.changed) {
                        $tag = if ($c.regression) { ' [REGRESSION]' } elseif ($c['probe_missing']) { ' [post-quantum probe not repeated]' } else { '' }
                        Write-BoabStdout $Context ("  ~ {0} ({1}): tier {2}->{3}, priority {4}->{5}, pqc {6}->{7}, migration {8}->{9}{10}{11}" -f `
                            $c.name, $c.algorithm_name, $c.from_tier, $c.to_tier,
                            (Format-BoabFixed ([single]$c.from_priority) 1), (Format-BoabFixed ([single]$c.to_priority) 1),
                            (Get-BoabDebugName $c.from_pqc_status), (Get-BoabDebugName $c.to_pqc_status),
                            (Get-BoabDebugName $c.from_migration_status), (Get-BoabDebugName $c.to_migration_status), $tag, (& $line $c.dedup_key))
                    }
                }
            }
            { $_ -in @('md', 'markdown') } {
                $esc = { param([string]$s) $s.Replace('|', '\|').Replace("`r", ' ').Replace("`n", ' ') }
                $named = { param($Item) $p = & $place $Item.dedup_key; & $esc $(if ($p) { "$($Item.name) ($p)" } else { $Item.name }) }
                Write-BoabStdout $Context ("## Boab PQC Diff: ``{0}`` -> ``{1}```n" -f (& $esc $diff.from_label), (& $esc $diff.to_label))
                Write-BoabStdout $Context ("- **Posture:** ``{0}`` -> ``{1}```n- **Changes:** +{2} added, -{3} removed, ~{4} changed (**{5} regression(s)**)`n" -f `
                    $diff.from_posture.ToUpperInvariant(), $diff.to_posture.ToUpperInvariant(),
                    $diff.added.Count, $diff.removed.Count, $diff.changed.Count, $diff.regression_count)
                Write-BoabStdout $Context '| Metric | Delta |'
                Write-BoabStdout $Context '| --- | ---: |'
                Write-BoabStdout $Context ("| Total assets | {0} |" -f (& $fmtDelta $diff.summary_delta.total_assets))
                Write-BoabStdout $Context ("| Quantum-vulnerable | {0} |" -f (& $fmtDelta $diff.summary_delta.vulnerable))
                Write-BoabStdout $Context ("| Tier 1 | {0} |" -f (& $fmtDelta $diff.summary_delta.tier_1))
                Write-BoabStdout $Context ("| Classically broken | {0} |" -f (& $fmtDelta $diff.summary_delta.classically_broken))
                Write-BoabStdout $Context ("| Migrated | {0} |" -f (& $fmtDelta $diff.summary_delta.migrated))
                if ($diff.added.Count -gt 0) {
                    Write-BoabStdout $Context ("`n### Added ({0})`n" -f $diff.added.Count)
                    Write-BoabStdout $Context '| Asset | Algorithm | PQC Status | Tier | Priority |'
                    Write-BoabStdout $Context '| --- | --- | --- | ---: | ---: |'
                    foreach ($a in $diff.added) {
                        Write-BoabStdout $Context ("| {0} | {1} | ``{2}`` | {3} | {4} |" -f `
                            (& $named $a), (& $esc $a.algorithm_name), $a.pqc_status, $a.triage_tier, (Format-BoabFixed ([single]$a.priority) 1))
                    }
                }
                if ($diff.removed.Count -gt 0) {
                    Write-BoabStdout $Context ("`n### Removed ({0})`n" -f $diff.removed.Count)
                    Write-BoabStdout $Context '| Asset | Algorithm | PQC Status | Tier |'
                    Write-BoabStdout $Context '| --- | --- | --- | ---: |'
                    foreach ($a in $diff.removed) {
                        Write-BoabStdout $Context ("| {0} | {1} | ``{2}`` | {3} |" -f `
                            (& $named $a), (& $esc $a.algorithm_name), $a.pqc_status, $a.triage_tier)
                    }
                }
                if ($diff.changed.Count -gt 0) {
                    Write-BoabStdout $Context ("`n### Changed ({0})`n" -f $diff.changed.Count)
                    Write-BoabStdout $Context '| Asset | Algorithm | Tier | Priority | PQC Status | Regression |'
                    Write-BoabStdout $Context '| --- | --- | --- | --- | --- | --- |'
                    foreach ($c in $diff.changed) {
                        Write-BoabStdout $Context ("| {0} | {1} | {2} -> {3} | {4} -> {5} | ``{6}`` -> ``{7}`` | {8} |" -f `
                            (& $named $c), (& $esc $c.algorithm_name), $c.from_tier, $c.to_tier,
                            (Format-BoabFixed ([single]$c.from_priority) 1), (Format-BoabFixed ([single]$c.to_priority) 1),
                            $c.from_pqc_status, $c.to_pqc_status, $(if ($c.regression) { '**YES**' } elseif ($c['probe_missing']) { 'no (post-quantum probe not repeated)' } else { 'no' }))
                    }
                }
            }
            default {
                throw (New-BoabException ("unknown diff format: {0} (expected text, json, or md)" -f $v.format))
            }
        }

        if ([bool]$v.fail_on_regression) {
            $toCov = Get-BoabJsonField $to.summary 'coverage'
            if ($null -eq $toCov -or (Get-BoabCoverageLabel $toCov) -cne 'assessed') {
                throw (New-BoabException 'regression gate requires complete scan coverage')
            }
            if ([long]$from.schema_version -ne [long]$to.schema_version) {
                foreach ($a in $to.assets) {
                    if (([string]$a.dedup_key).StartsWith('codebase:', [System.StringComparison]::Ordinal)) {
                        throw (New-BoabException 'codebase identity changed between baseline schemas; review inventory and capture a new baseline')
                    }
                }
            }
            if ($diff.regression_count -gt 0) {
                Write-BoabStderr $Context ("error: {0} regression(s) detected between '{1}' and '{2}'" -f $diff.regression_count, $diff.from_label, $diff.to_label)
                return 1
            }
        }
        return 0
    }
    finally { $guard.Dispose() }
}

function Invoke-BoabRunCheck {
    param([hashtable]$Context, [hashtable]$Parsed)
    $v = $Parsed.Values
    $profile = ConvertFrom-BoabGuidanceProfile -Name ([string]($v.guidance ?? 'nsa-pqc-2026'))
    $failOnRank = if ($null -ne $v.fail_on) { ConvertFrom-BoabGuidanceSeverity -Value ([string]$v.fail_on) } else { $null }
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $guard = Enter-BoabWorkspaceLock $ws
    try {
        $weights = (Read-BoabConfig -Workspace $ws).scoring
        $allSystems = Get-BoabStoredSystem -Workspace $ws
        $allInventory = Get-BoabStoredInventory -Workspace $ws
        $scans = Get-BoabScanSummaries $ws
        $scopedName = $null
        if ($null -ne $v.system) {
            $sid = Resolve-BoabSystemFilterId -Systems $allSystems -Spec ([string]$v.system)
            $matched = Find-BoabSystemById -Systems $allSystems -Id $sid
            if ($null -eq $matched) { throw (New-BoabException ("no system with id {0}" -f $sid)) }
            $scopedName = [string]$matched.name
            $scopedSystems = New-BoabList; $scopedSystems.Add($matched)
            $scopedInv = New-BoabList
            foreach ($a in $allInventory) { if ($a.system_id -ceq $sid) { $scopedInv.Add($a) } }
        }
        else {
            $scopedSystems = $allSystems
            $scopedInv = $allInventory
        }
        $limit = [long]($v.limit ?? 5L)
        $res = Invoke-BoabGuidanceCheck -Profile $profile -Inventory $scopedInv -Systems $scopedSystems -Scans $scans -Places (Get-BoabCodePlace -Workspace $ws) -Today (Get-BoabNow) -ScopedSystemName $scopedName -Weights $weights
        $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'text'))
        $rendered = switch -CaseSensitive ($fmt) {
            'json' { (ConvertTo-BoabJson -InputObject $res.Report) + "`n" }
            'text' { Format-BoabGuidanceText -Report $res.Report -Meta $res.Meta -Limit $limit }
            { $_ -in @('md', 'markdown') } { Format-BoabGuidanceMarkdown -Report $res.Report -Meta $res.Meta -Limit $limit }
            default { throw (New-BoabException ("unknown check format: {0} (expected text, json, or md)" -f $v.format)) }
        }
        if ($null -ne $v.output) {
            $display = [string]$v.output
            Write-BoabReportFile -Path (Resolve-BoabFullPath -Path $display) -Content $rendered
            Write-BoabStdout $Context ("wrote check report to {0}" -f $display)
        }
        else {
            [void]$Context.Out.Append($rendered)
            if ($Context.Stream) { [Console]::Out.Write($rendered); [Console]::Out.Flush() }
        }
        if ($null -ne $failOnRank -and [int]$res.Worst -ge [int]$failOnRank) { return 1 }
        return 0
    }
    finally { $guard.Dispose() }
}

function Invoke-BoabRunTarget {
    param([hashtable]$Context, [hashtable]$Parsed, [string]$Sub)
    $ws = Open-BoabWorkspace -Root $Parsed.Globals.workspace
    $guard = Enter-BoabWorkspaceLock $ws
    try {
        $v = $Parsed.Values
        switch -CaseSensitive ($Sub) {
            'add' {
                $kind = ConvertFrom-BoabTargetKind -Value ([string]$v.kind)
                $manifestPath = Resolve-BoabTargetWritePath -Workspace $ws -Explicit $v.file
                $manifest = Read-BoabTargetManifestOrEmpty -Path $manifestPath
                $vals = New-BoabList
                if ($null -ne $v.values) { foreach ($x in @($v.values)) { $vals.Add([string]$x) } }
                $inc = New-BoabList
                if ($null -ne $v.include) { foreach ($x in @($v.include)) { $inc.Add([string]$x) } }
                $exc = New-BoabList
                if ($null -ne $v.exclude) { foreach ($x in @($v.exclude)) { $exc.Add([string]$x) } }

                $target = [ordered]@{
                    name            = [string]$v.name
                    kind            = $kind
                    system          = $v.system
                    path            = $null
                    root            = $null
                    endpoints       = (New-BoabList)
                    targets_file    = $v.targets_file
                    files           = (New-BoabList)
                    include         = $inc
                    exclude         = $exc
                    host            = $v.host
                    password_file   = $v.password_file
                    provider        = $v.provider
                    rate_limit      = $v.rate_limit
                    timeout_seconds = $v.timeout_seconds
                    probe_hsts      = [bool]$v.probe_hsts
                    probe_pqc       = [bool]$v.probe_pqc
                    skip_user_keys  = [bool]$v.skip_user_keys
                }
                switch -CaseSensitive ($kind) {
                    { $_ -in @('codebase', 'certs') } {
                        if ($vals.Count -ne 1) {
                            throw (New-BoabException ("{0} target requires exactly one --value <path>" -f $kind))
                        }
                        $target.path = [string]$vals[0]
                    }
                    'host' {
                        if ($vals.Count -gt 1) {
                            throw (New-BoabException 'host target accepts at most one --value <root>')
                        }
                        $target.root = if ($vals.Count -eq 1) { [string]$vals[0] } else { '/' }
                    }
                    'tls' {
                        foreach ($x in $vals) { $target.endpoints.Add([string]$x) }
                    }
                    'kms' {
                        foreach ($x in $vals) { $target.files.Add([string]$x) }
                    }
                }
                $replaced = Set-BoabTargetInManifest -Manifest $manifest -Target $target
                Save-BoabTargetManifest -Path $manifestPath -Manifest $manifest
                $verb = if ($replaced) { 'updated' } else { 'added' }
                Write-BoabStdout $Context ("{0} target '{1}' in {2}" -f $verb, $v.name, $manifestPath)
                return 0
            }
            'list' {
                $fmt = ConvertTo-BoabAsciiLower ([string]($v.format ?? 'table'))
                if ($fmt -cnotin @('table', 'json', 'csv')) {
                    throw (New-BoabException ("unknown list format: {0} (expected table, json, or csv)" -f $v.format))
                }
                $readPath = Resolve-BoabTargetReadPath -Workspace $ws -Explicit $v.file
                $targets = New-BoabList
                if ($null -ne $readPath) {
                    foreach ($t in @((Read-BoabTargetManifest -Path $readPath).targets)) { $targets.Add($t) }
                }
                if ($fmt -ceq 'json') {
                    $jsonList = New-BoabList
                    foreach ($t in $targets) { $jsonList.Add((ConvertTo-BoabTargetJsonObject -Target $t)) }
                    Write-BoabStdout $Context (ConvertTo-BoabJson -InputObject $jsonList)
                    return 0
                }
                if ($fmt -ceq 'csv') {
                    Write-BoabStdout $Context 'name,kind,target,system'
                    foreach ($t in $targets) {
                        $fields = @(
                            (Format-BoabCsvCell ([string]$t.name) $true),
                            [string]$t.kind,
                            (Format-BoabCsvCell (Get-BoabTargetSummary $t) $true),
                            (Format-BoabCsvCell $(if ($null -ne $t.system) { [string]$t.system } else { '' }) $true)
                        )
                        Write-BoabStdout $Context ($fields -join ',')
                    }
                    return 0
                }
                if ($targets.Count -eq 0) {
                    Write-BoabStdout $Context '(no scan targets configured)'
                    return 0
                }
                $rows = New-BoabList
                foreach ($t in $targets) {
                    $rows.Add(@([string]$t.name, [string]$t.kind, (Get-BoabTargetSummary $t), $(if ($null -ne $t.system) { [string]$t.system } else { '-' })))
                }
                Write-BoabStdout $Context (Format-BoabTable -Header @('NAME', 'KIND', 'TARGET', 'SYSTEM') -Rows $rows)
                return 0
            }
            'remove' {
                $manifestPath = Resolve-BoabTargetWritePath -Workspace $ws -Explicit $v.file
                $manifest = Read-BoabTargetManifest -Path $manifestPath
                Remove-BoabTargetFromManifest -Manifest $manifest -Name ([string]$v.name)
                Save-BoabTargetManifest -Path $manifestPath -Manifest $manifest
                Remove-BoabForgottenTargetOutcomes -Workspace $ws -ManifestPath $manifestPath -ConfiguredTargets $manifest.targets
                Write-BoabStdout $Context ("removed target '{0}' from {1}" -f $v.name, $manifestPath)
                return 0
            }
            default {
                throw (New-BoabException ("unknown target subcommand: {0}" -f $Sub))
            }
        }
    }
    finally { $guard.Dispose() }
}

function Get-BoabScanExitCode {
    # 1 for a scan that could not read everything, after saying why.
    param([hashtable]$Context, $Scan)
    Write-BoabOmittedNote -Context $Context -Scan $Scan
    if ($null -eq $Scan.error_message) { return 0 }
    Write-BoabStderr $Context ("warning: {0}: {1}" -f $Scan.target, $Scan.error_message)
    1
}

function Write-BoabOmittedNote {
    # Every algorithm is in the inventory, but not every use of it is listed.
    param([hashtable]$Context, $Scan)
    $n = Get-BoabJsonU64 (Get-BoabJsonField $Scan.config 'omitted_findings')
    if ($null -ne $n) { Write-BoabStderr $Context "note: $($Scan.target): $n more use(s) of the algorithms found are not listed one by one; the inventory is complete" }
}

function Invoke-BoabRunQuickstart {
    param([hashtable]$Context, [hashtable]$Parsed)
    $v = $Parsed.Values
    $profile = ConvertFrom-BoabGuidanceProfile -Name ([string]($v.guidance ?? 'nsa-pqc-2026'))
    $classification = ConvertFrom-BoabClassification -Value ([string]($v.classification ?? 'official'))
    if ($null -eq $classification) {
        throw (New-BoabException ("unknown classification: {0}" -f $v.classification))
    }
    $criticality = ConvertFrom-BoabCriticality -Value ([string]($v.criticality ?? 'standard'))
    if ($null -eq $criticality) {
        throw (New-BoabException ("unknown criticality: {0}" -f $v.criticality))
    }
    if ($null -ne $v.system) { Assert-BoabSystemName ([string]$v.system) }

    $initRes = Initialize-BoabWorkspaceLayout -Root ([string]$Parsed.Globals.workspace)
    $ws = $initRes.Workspace
    $existed = [bool]$initRes.Existed
    $wsDir = Get-BoabWorkspacePath -Workspace $ws -Kind Dir
    Write-BoabStdout $Context ("[1/4] workspace {0} at {1}" -f $(if ($existed) { 'found' } else { 'initialised' }), $wsDir)

    if (-not [string]::IsNullOrEmpty([string]$v.system)) {
        $guard = Enter-BoabWorkspaceLock $ws
        try {
            $systems = Get-BoabStoredSystem -Workspace $ws
            $existing = $null
            foreach ($s in $systems) {
                if (Test-BoabAsciiEqualIgnoreCase ([string]$s.name) ([string]$v.system)) { $existing = $s; break }
            }
            if ($null -ne $existing) {
                Write-BoabStdout $Context ("[2/4] using system {0} ({1})" -f $existing.name, $existing.id)
            }
            else {
                $sys = New-BoabSystemRecord -Name ([string]$v.system) -Description $null -Classification $classification -Criticality $criticality -IsSoci ([bool]$v.soci) -ExpectedDataLifetimeYears $null
                Write-BoabStdout $Context ("[2/4] added system {0} ({1}, {2})" -f $sys.name, $criticality, $sys.id)
                $systems.Add($sys)
                Save-BoabStoredSystem -Workspace $ws -Systems $systems
            }
        }
        finally { $guard.Dispose() }
    }
    else {
        Write-BoabStdout $Context '[2/4] no --system given; findings stay unassigned (high-value ranking uses system criticality)'
    }

    $relPath = {
        param([string]$RawPath)
        try {
            $abs = Resolve-BoabCanonicalPath -Path $RawPath
        }
        catch {
            throw (New-BoabException ("could not resolve {0}: {1}" -f $RawPath, (Get-BoabErrorMessage $_)))
        }
        $rootClean = $ws.Root.TrimEnd('\', '/')
        $absClean = $abs.TrimEnd('\', '/')
        if ($absClean -ceq $rootClean) { return '.' }
        $prefix = $rootClean + [System.IO.Path]::DirectorySeparatorChar
        if ($abs.StartsWith($prefix, [System.StringComparison]::Ordinal)) {
            return $abs.Substring($prefix.Length)
        }
        return $abs
    }

    $rawTargetPath = if (-not [string]::IsNullOrEmpty([string]$v.path)) { [string]$v.path } else { $ws.Root }
    $scanPath = & $relPath $rawTargetPath

    $newTarget = {
        param([string]$TName, [string]$TKind)
        [ordered]@{
            name            = $TName
            kind            = $TKind
            system          = if ([string]::IsNullOrEmpty([string]$v.system)) { $null } else { [string]$v.system }
            path            = $null
            root            = $null
            endpoints       = (New-BoabList)
            targets_file    = $null
            files           = (New-BoabList)
            include         = (New-BoabList)
            exclude         = (New-BoabList)
            host            = $null
            password_file   = $null
            provider        = $null
            rate_limit      = $null
            timeout_seconds = $null
            probe_hsts      = $false
            probe_pqc       = $false
            skip_user_keys  = $false
        }
    }

    $wanted = New-BoabList
    $certsTarget = & $newTarget 'quickstart-certs' 'certs'
    $certsTarget.path = $scanPath
    $wanted.Add($certsTarget)

    if (-not [string]::IsNullOrEmpty([string]$v.host_root)) {
        $hostTarget = & $newTarget 'quickstart-host' 'host'
        $hostTarget.root = & $relPath ([string]$v.host_root)
        $wanted.Add($hostTarget)
    }
    $eps = New-BoabList
    if ($null -ne $v.endpoints) { foreach ($ep in @($v.endpoints)) { $eps.Add([string]$ep) } }
    if ($eps.Count -gt 0) {
        $tlsTarget = & $newTarget 'quickstart-tls' 'tls'
        $tlsTarget.endpoints = $eps
        $wanted.Add($tlsTarget)
    }
    $codeTarget = & $newTarget 'quickstart-code' 'codebase'
    $codeTarget.path = $scanPath
    $wanted.Add($codeTarget)

    $manifestPath = $null
    $guard = Enter-BoabWorkspaceLock $ws
    try {
        $manifestPath = Resolve-BoabTargetWritePath -Workspace $ws -Explicit $null
        $manifest = Read-BoabTargetManifestOrEmpty -Path $manifestPath
        $kept = New-BoabList
        foreach ($existingT in @($manifest.targets)) {
            $dup = $false
            foreach ($w in $wanted) {
                if (Test-BoabAsciiEqualIgnoreCase ([string]$existingT.name) ([string]$w.name)) { $dup = $true; break }
            }
            if (-not $dup) { $kept.Add($existingT) }
        }
        $merged = New-BoabList
        foreach ($w in $wanted) {
            Assert-BoabScanTarget $w
            $merged.Add($w)
        }
        foreach ($k in $kept) { $merged.Add($k) }
        $manifest.targets = $merged
        Save-BoabTargetManifest -Path $manifestPath -Manifest $manifest
    }
    finally { $guard.Dispose() }

    $savedCount = (Read-BoabTargetManifest -Path $manifestPath).targets.Count
    Write-BoabStdout $Context ("[3/4] saved {0} target(s) to {1}; re-run any time with ``boab scan run``" -f $savedCount, $manifestPath)

    $snapDir = Join-BoabPath $wsDir 'snapshots'
    $firstSnapshot = (-not [System.IO.Directory]::Exists($snapDir)) -or ([System.IO.Directory]::GetFiles($snapDir, '*.json').Length -eq 0)
    $scanRunParsed = @{
        Globals = $Parsed.Globals
        Values  = @{
            file     = $manifestPath
            target   = $null
            report   = $true
            theme    = 'auto'
            snapshot = if ($firstSnapshot) { 'baseline' } else { $null }
            dry_run  = $false
        }
    }
    $scanCode = Invoke-BoabRunScanRun -Context $Context -Parsed $scanRunParsed

    $meta = Get-BoabGuidanceProfileMeta $profile
    Write-BoabStdout $Context ("`n[4/4] {0} (top items per action; full list: boab check --guidance {1} --limit 0)`n" -f $meta.Heading, $profile)
    $guard = Enter-BoabWorkspaceLock $ws
    try {
        $weights = (Read-BoabConfig -Workspace $ws).scoring
        $inventory = Get-BoabStoredInventory -Workspace $ws
        $systems = Get-BoabStoredSystem -Workspace $ws
        $scans = Get-BoabScanSummaries $ws
        $res = Invoke-BoabGuidanceCheck -Profile $profile -Inventory $inventory -Systems $systems -Scans $scans -Places (Get-BoabCodePlace -Workspace $ws) -Today (Get-BoabNow) -ScopedSystemName $null -Weights $weights
        $rendered = Format-BoabGuidanceText -Report $res.Report -Meta $res.Meta -Limit 3
        [void]$Context.Out.Append($rendered)
        if ($Context.Stream) { [Console]::Out.Write($rendered); [Console]::Out.Flush() }
    }
    finally { $guard.Dispose() }

    Write-BoabStdout $Context "`nNext steps:"
    if ([string]::IsNullOrEmpty([string]$v.system)) {
        Write-BoabStdout $Context '  - Register your crown-jewel system and re-run: boab quickstart --system "Payments" --criticality mission_critical'
    }
    if ($eps.Count -eq 0) {
        Write-BoabStdout $Context '  - Add internet-facing TLS endpoints: boab quickstart --endpoint api.example.com:443'
    }
    if ([string]::IsNullOrEmpty([string]$v.host_root)) {
        Write-BoabStdout $Context '  - Check SSH and OpenSSL config on a server: boab quickstart --host-root /'
    }
    $htmlReport = Join-BoabPath (Get-BoabWorkspacePath -Workspace $ws -Kind Reports) 'readiness.html'
    Write-BoabStdout $Context ("  - Open the executive report: {0}" -f $htmlReport)
    Write-BoabStdout $Context ("  - Gate CI on guidance gaps: boab check --guidance {0} --fail-on high" -f $profile)
    $scanCode
}

function Invoke-BoabRunner {
    # runner::run for an already-parsed command line.
    param([hashtable]$Context, [hashtable]$Parsed)
    $parts = $Parsed.Path.Split(' ')
    $top = $parts[0]
    $sub = if ($parts.Count -gt 1) { $parts[1] } else { '' }
    $guard=$null
    if ($top -notin @('scan','init','push','status','quickstart','check','target','snapshot','diff')) {
        $ws=Open-BoabWorkspace -Root $Parsed.Globals.workspace
        $guard=Enter-BoabWorkspaceLock $ws
    }
    try {
        switch ($top) {
            'init' { return (Invoke-BoabRunInit -Context $Context -Parsed $Parsed) }
            'status' { return (Invoke-BoabRunStatus -Context $Context -Parsed $Parsed) }
            'system' { return (Invoke-BoabRunSystem -Context $Context -Parsed $Parsed -Sub $sub) }
            'inventory' { return (Invoke-BoabRunInventory -Context $Context -Parsed $Parsed -Sub $sub) }
            'scan' { return (Invoke-BoabRunScan -Context $Context -Parsed $Parsed -Sub $sub) }
            'plan' { return (Invoke-BoabRunPlan -Context $Context -Parsed $Parsed -Sub $sub) }
            'vendor' { return (Invoke-BoabRunVendor -Context $Context -Parsed $Parsed -Sub $sub) }
            'report' { return (Invoke-BoabRunReport -Context $Context -Parsed $Parsed) }
            'push' { return (Invoke-BoabRunPush -Context $Context -Parsed $Parsed) }
            'snapshot' { return (Invoke-BoabRunSnapshot -Context $Context -Parsed $Parsed -Sub $sub) }
            'diff' { return (Invoke-BoabRunDiff -Context $Context -Parsed $Parsed) }
            'check' { return (Invoke-BoabRunCheck -Context $Context -Parsed $Parsed) }
            'target' { return (Invoke-BoabRunTarget -Context $Context -Parsed $Parsed -Sub $sub) }
            'quickstart' { return (Invoke-BoabRunQuickstart -Context $Context -Parsed $Parsed) }
            'config' { return (Invoke-BoabRunConfig -Context $Context -Parsed $Parsed -Sub $sub) }
        }
        throw (New-BoabException ("unknown command: {0}" -f $Parsed.Path))
    } finally { if ($guard) { $guard.Dispose() } }
}

function Invoke-BoabMain {
    # Parse + run. Returns @{ ExitCode; StdOut; StdErr }.
    [CmdletBinding()]
    param([AllowEmptyCollection()][string[]]$Arguments = @(), [switch]$Stream)
    $ctx = New-BoabRunContext -Stream:$Stream
    $parsed = Invoke-BoabCliParse -Arguments $Arguments
    if ($parsed.Action -ne 'run') {
        if ($parsed.Stdout) { [void]$ctx.Out.Append($parsed.Stdout); if ($Stream) { [Console]::Out.Write($parsed.Stdout) } }
        if ($parsed.Stderr) { [void]$ctx.Err.Append($parsed.Stderr); if ($Stream) { [Console]::Error.Write($parsed.Stderr) } }
        return [pscustomobject]@{ ExitCode = [int]$parsed.ExitCode; StdOut = $ctx.Out.ToString(); StdErr = $ctx.Err.ToString() }
    }
    $code = 1
    try {
        $code = [int](Invoke-BoabRunner -Context $ctx -Parsed $parsed | Select-Object -Last 1)
    }
    catch {
        Write-BoabStderr $ctx ("error: {0}" -f (Get-BoabErrorMessage $_))
        $code = 1
    }
    [pscustomobject]@{ ExitCode = $code; StdOut = $ctx.Out.ToString(); StdErr = $ctx.Err.ToString() }
}
