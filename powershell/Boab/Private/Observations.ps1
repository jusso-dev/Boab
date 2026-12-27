# Shared workspace protocol. Keep filenames and record shapes compatible with storage.rs.
class BoabWorkspaceLease : System.IDisposable {
    [System.IO.FileStream] $Stream
    [int] $Depth
    [hashtable] $Registry
    [string] $Path
    [void] Dispose() {
        if (--$this.Depth -eq 0) {
            $this.Registry.Remove($this.Path)
            $this.Stream.Dispose()
        }
    }
}
$lockComparer = if ($IsWindows) { [StringComparer]::OrdinalIgnoreCase } else { [StringComparer]::Ordinal }
$script:BoabWorkspaceLocks = [hashtable]::new($lockComparer)

# Sorted, as the other editions save them, so a rescan does not shuffle the file in Git.
function ConvertTo-BoabSortedId([Collections.Generic.IEnumerable[string]] $Ids) {
    $sorted=[string[]]@($Ids)
    [Array]::Sort($sorted,[StringComparer]::Ordinal)
    ,$sorted
}

function Enter-BoabWorkspaceLock($Workspace) {
    $path = Join-Path $Workspace.Root '.boab.lock'
    $lease=$script:BoabWorkspaceLocks[$path]
    if ($lease -and $lease.Depth -gt 0) { $lease.Depth++; return $lease }
    while ($true) {
        try { $guard=[IO.File]::Open($path,'OpenOrCreate','ReadWrite','None'); break }
        catch [IO.IOException] {
            if (($_.Exception.HResult -band 0xffff) -notin @(11,32,35)) { throw }
            Start-Sleep -Milliseconds 25
        }
    }
    try {
        $journal=Join-Path $Workspace.Root '.boab/pending.json'
        if ([IO.File]::Exists($journal)) {
            Publish-BoabObservation $Workspace (Read-BoabJsonFile $journal)
        }
        $lease=[BoabWorkspaceLease]::new()
        $lease.Stream=$guard
        $lease.Registry=$script:BoabWorkspaceLocks
        $lease.Path=$path
        $lease.Depth=1
        $script:BoabWorkspaceLocks[$path]=$lease
        return $lease
    } catch { $guard.Dispose(); throw }
}

function Get-BoabOccurrenceKey($Target,$LocalKey) {
    'codebase:{0}:{1}:{2}' -f [Text.Encoding]::UTF8.GetByteCount($Target),$Target,$LocalKey
}

function Get-BoabCodebaseTarget($Scan) {
    $id=Get-BoabJsonField $Scan.config 'collector_id'
    if ($id) { return "$id/$($Scan.target)" }
    $Scan.target
}

function Get-BoabObservationScope($Scan) {
    $hostLabel = [string](Get-BoabJsonField $Scan.config 'host')
    $target=if ($Scan.scan_type -ceq 'codebase') { Get-BoabCodebaseTarget $Scan } else { $Scan.target }
    '{0}:{1}:{2}:{3}' -f $Scan.scan_type,[Text.Encoding]::UTF8.GetByteCount($hostLabel),$hostLabel,$target
}

function New-BoabScanSummary($Scan) {
    $full = Get-BoabJsonField $Scan.config 'coverage_complete'
    [ordered]@{
        id=$Scan.id; name=$Scan.name; scan_type=$Scan.scan_type; status=$Scan.status
        target=$Scan.target; started_at=$Scan.started_at; finding_count=[long]$Scan.findings.Count
        scope=Get-BoabObservationScope $Scan; complete=($Scan.status -eq 'completed' -and $null -eq $Scan.error_message -and !($full -is [bool] -and !$full))
    }
}

function Publish-BoabObservation($Workspace,$Journal) {
    $dir=Join-Path $Workspace.Root '.boab'
    $id=ConvertFrom-BoabUuidText $Journal.scan.id
    if (-not $id) { throw 'Invalid journal scan ID' }
    Write-BoabJsonFile (Join-Path $dir "scans/$id.json") $Journal.scan
    Write-BoabJsonFile (Join-Path $dir "scan-summaries/$id.json") (New-BoabScanSummary $Journal.scan)
    Save-BoabStoredInventory $Workspace $Journal.inventory
    Write-BoabJsonFile (Join-Path $dir 'observations.json') $Journal.observations
    [IO.File]::Delete((Join-Path $dir 'pending.json'))
}

function Get-BoabInitialObservations($Workspace,$Inventory) {
    $sources=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    $state=[ordered]@{sources=$sources; archived=@()}
    $targets=@{}
    $dir=Get-BoabWorkspacePath $Workspace Scans
    foreach ($path in (Get-BoabJsonFilesInDirectory $dir)) {
        $s=Read-BoabJsonFile $path
        $scope=Get-BoabObservationScope $s
        $at=$s.completed_at ?? $s.started_at
        if (-not $sources.ContainsKey($scope)) { $sources[$scope]=@{at=$at; id=$s.id;members=@()} }
        $prev=$sources[$scope]
        if ((Get-BoabRfc3339Key $at) -gt (Get-BoabRfc3339Key $prev.at) -or ($at -ceq $prev.at -and $s.id -cgt $prev.id)) { $prev.at=$at; $prev.id=$s.id }
        $ids=[Collections.Generic.HashSet[string]]::new([string[]]$prev.members)
        foreach ($f in $s.findings) {
            if (!$f.crypto_asset_id) { continue }
            [void]$ids.Add($f.crypto_asset_id)
            if ($s.scan_type -ceq 'codebase') {
                if (!$targets.ContainsKey($f.crypto_asset_id)) { $targets[$f.crypto_asset_id]=[Collections.Generic.HashSet[string]]::new() }
                [void]$targets[$f.crypto_asset_id].Add($s.target)
            }
        }
        $prev.members=ConvertTo-BoabSortedId $ids
    }
    foreach ($a in $Inventory) {
        $t=$targets[$a.id]
        if ($null -eq $t) { continue }
        if ($t.Count -eq 1) {
            $target=@($t)[0]
            $key=Get-BoabAssetDedupKey $a
            $a.parameter_set['local_key']=$key
            $a.parameter_set['occurrence_key']=Get-BoabOccurrenceKey $target $key
            $a.parameter_set['scan_target']=$target
        } else {
            $a.parameter_set['ambiguous_legacy_targets']=@($t)
            Write-Warning "Legacy asset $($a.id) spans multiple targets. Review ownership."
        }
    }
    $state
}

function Save-BoabObservation($Workspace,$Scan,[bool]$Local,[AllowNull()][string]$SystemId=$null) {
    $dir=Join-Path $Workspace.Root '.boab'
    $inventory=Get-BoabStoredInventory $Workspace
    $existing=Join-Path $dir "scans/$($Scan.id).json"
    if ([IO.File]::Exists($existing)) {
        $prior=Read-BoabJsonFile $existing -Converter ConvertTo-BoabScanFromJson
        $copy=Copy-BoabJsonValue $Scan
        if ($Local -and $Scan.scan_type -ceq 'codebase' -and !$Scan.config['collector_id'] -and $prior.config['collector_id']) {
            $copy.config['collector_id']=$prior.config['collector_id']
            $Scan.config['collector_id']=$prior.config['collector_id']
        }
        foreach ($f in $copy.findings) { $f.crypto_asset_id=$null }
        for ($i=0; $i -lt $prior.findings.Count; $i++) {
            if ($i -lt $Scan.findings.Count) { $Scan.findings[$i].crypto_asset_id=$prior.findings[$i].crypto_asset_id }
            $prior.findings[$i].crypto_asset_id=$null
        }
        if (!(Test-BoabJsonEqual $copy $prior)) { throw "Conflicting evidence for scan $($Scan.id)" }
        return ,$inventory
    }
    $systems=Get-BoabStoredSystem -Workspace $Workspace
    if (-not [string]::IsNullOrEmpty($SystemId)) {
        if ($null -eq (Find-BoabSystemById -Systems $systems -Id $SystemId)) {
            throw (New-BoabException ("unknown system {0}" -f $SystemId))
        }
    }
    $path=Join-Path $dir 'observations.json'
    $state=if ([IO.File]::Exists($path)) { Read-BoabJsonFile $path } else { Get-BoabInitialObservations $Workspace $inventory }
    $scope=Get-BoabObservationScope $Scan
    if ($Local -and $Scan.scan_type -ceq 'codebase' -and !$Scan.config['collector_id']) {
        $path=Join-Path $dir 'collector-id.json'
        if ([IO.File]::Exists($path)) { $id=Read-BoabJsonFile $path }
        else { $id=New-BoabUuid; Write-BoabJsonFile $path $id }
        $Scan.config['collector_id']=$id
        $oldScope=$scope
        $scope=Get-BoabObservationScope $Scan
        $legacy=if (!$state.sources[$scope]) { $state.sources[$oldScope] }
        if ($legacy) {
            [void]$state.sources.Remove($oldScope)
            foreach ($a in (@($inventory)+@($state.archived))) {
                if ($legacy.members -contains $a.id -and $a.parameter_set['local_key']) {
                    $a.parameter_set['occurrence_key']=Get-BoabOccurrenceKey (Get-BoabCodebaseTarget $Scan) $a.parameter_set['local_key']
                }
            }
        }
        if ($legacy) { $state.sources[$scope]=$legacy }
    }
    $prior=$state.sources[$scope]
    $at=$Scan.completed_at ?? $Scan.started_at
    $newer=$null -eq $prior
    if ($prior) {
        $cmp=(Get-BoabRfc3339Key $at).CompareTo((Get-BoabRfc3339Key $prior.at))
        $newer=$cmp -gt 0 -or ($cmp -eq 0 -and [string]::CompareOrdinal($Scan.id,$prior.id) -gt 0)
    }
    if ($newer -and $Scan.status -ceq 'completed') {
        $inactive=[Collections.Generic.HashSet[string]]::new()
        foreach ($a in $state.archived) { [void]$inactive.Add($a.id); $inventory.Add($a) }
        $updated=Merge-BoabFindingIntoInventory $Scan $inventory
        $members=[Collections.Generic.HashSet[string]]::new()
        foreach ($f in $Scan.findings) { if ($f.crypto_asset_id) { [void]$members.Add($f.crypto_asset_id) } }
        foreach ($a in $updated) {
            $linked = ($null -ne $a.system_id) -and ($null -ne (Find-BoabSystemById -Systems $systems -Id ([string]$a.system_id)))
            if (-not $linked -and $members.Contains([string]$a.id)) {
                $a.system_id = if ([string]::IsNullOrEmpty($SystemId)) { $null } else { $SystemId }
            }
        }
        $complete=(!$Scan.error_message -and $Scan.config['coverage_complete'] -and ($Scan.scan_type -cne 'codebase' -or ($Scan.config['include'] -is [Collections.IList] -and !$Scan.config['include'].Count -and $Scan.config['exclude'] -is [Collections.IList] -and !$Scan.config['exclude'].Count)))
        if ($prior -and (Get-BoabJsonField $Scan.config 'user_keys_skipped') -eq $true) {
            # Not looked for this time, so their absence proves nothing.
            $old=[Collections.Generic.HashSet[string]]::new([string[]]$prior.members)
            foreach ($a in $updated) { if ($old.Contains([string]$a.id) -and (Get-BoabJsonStr (Get-BoabJsonField $a.parameter_set 'kind')) -ceq 'ssh_authorized_key') { [void]$members.Add([string]$a.id) } }
        }
        if ($prior) { if ($complete) { $inactive.UnionWith([string[]]$prior.members) } else { $members.UnionWith([string[]]$prior.members) } }
        $state.sources[$scope]=[ordered]@{at=$at;id=$Scan.id;members=(ConvertTo-BoabSortedId $members);received_at=Get-BoabTimestamp}
        foreach ($source in $state.sources.Values) { $inactive.ExceptWith([string[]]$source.members) }
        $inventory=New-BoabList
        $state.archived=New-BoabList
        foreach ($a in $updated) { if ($inactive.Contains($a.id)) { $state.archived.Add($a) } else { $inventory.Add($a) } }
    } else { foreach ($f in $Scan.findings) { $f.crypto_asset_id=$null } }
    $journal=[ordered]@{scan=$Scan;inventory=$inventory;observations=$state}
    Write-BoabJsonFile (Join-Path $dir 'pending.json') $journal
    Publish-BoabObservation $Workspace $journal
    ,$inventory
}
