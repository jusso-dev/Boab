# Declarative scan targets: boab.toml or .boab/targets.toml.
# Port of src/targets.rs producing byte-identical TOML, JSON, CSV, and table output.

$script:BoabMaxManifestBytes = 4L * 1024L * 1024L

function ConvertFrom-BoabTargetKind {
    param([string]$Value)
    switch -CaseSensitive ((ConvertTo-BoabAsciiLower $Value.Trim())) {
        { $_ -in @('codebase', 'code') } { return 'codebase' }
        'tls' { return 'tls' }
        { $_ -in @('certs', 'cert', 'certificates') } { return 'certs' }
        'host' { return 'host' }
        'kms' { return 'kms' }
        default {
            throw (New-BoabException ("unknown target kind: {0} (expected codebase, tls, certs, host, or kms)" -f (ConvertTo-BoabAsciiLower $Value.Trim())))
        }
    }
}

function Get-BoabTargetKeys {
    # Settings a target of this kind uses.
    param([string]$Kind)
    'name', 'kind', 'system'
    switch ($Kind) {
        'codebase' { 'path', 'include', 'exclude' }
        'tls' { 'endpoints', 'targets_file', 'exclude', 'rate_limit', 'timeout_seconds', 'probe_hsts', 'probe_pqc' }
        'certs' { 'path', 'password_file', 'host' }
        'host' { 'root', 'path', 'host', 'skip_user_keys' }
        'kms' { 'files', 'provider' }
    }
}

function Assert-BoabScanTarget {
    param([System.Collections.IDictionary]$Target)
    $name = ([string]$Target.name).Trim()
    $hasCtrl = $false
    foreach ($ch in $name.ToCharArray()) {
        if ([char]::IsControl($ch)) { $hasCtrl = $true; break }
    }
    if ($name.Length -eq 0 -or $hasCtrl) {
        throw (New-BoabException 'target name must be non-empty printable text')
    }
    switch -CaseSensitive ([string]$Target.kind) {
        'codebase' {
            if ($null -eq $Target.path -or [string]$Target.path -eq '') {
                throw (New-BoabException ("codebase target '{0}' requires ``path``" -f $Target.name))
            }
        }
        'certs' {
            if ($null -eq $Target.path -or [string]$Target.path -eq '') {
                throw (New-BoabException ("certs target '{0}' requires ``path``" -f $Target.name))
            }
        }
        'host' {
            if (($null -eq $Target.root -or [string]$Target.root -eq '') -and ($null -eq $Target.path -or [string]$Target.path -eq '')) {
                throw (New-BoabException ("host target '{0}' requires ``root`` (or ``path``)" -f $Target.name))
            }
        }
        'tls' {
            $eps = if ($null -ne $Target.endpoints) { @($Target.endpoints).Count } else { 0 }
            if ($eps -eq 0 -and ($null -eq $Target.targets_file -or [string]$Target.targets_file -eq '')) {
                throw (New-BoabException ("tls target '{0}' requires ``endpoints`` or ``targets_file``" -f $Target.name))
            }
        }
        'kms' {
            $fls = if ($null -ne $Target.files) { @($Target.files).Count } else { 0 }
            if ($fls -eq 0) {
                throw (New-BoabException ("kms target '{0}' requires at least one entry in ``files``" -f $Target.name))
            }
        }
        default {
            throw (New-BoabException ("unknown target kind: {0}" -f $Target.kind))
        }
    }
}

function Get-BoabTargetSummary {
    param([System.Collections.IDictionary]$Target)
    switch -CaseSensitive ([string]$Target.kind) {
        { $_ -in @('codebase', 'certs') } {
            if ($null -ne $Target.path -and [string]$Target.path -ne '') { return [string]$Target.path }
            return '-'
        }
        'host' {
            if ($null -ne $Target.root -and [string]$Target.root -ne '') { return [string]$Target.root }
            if ($null -ne $Target.path -and [string]$Target.path -ne '') { return [string]$Target.path }
            return '/'
        }
        'tls' {
            $parts = New-BoabList
            if ($null -ne $Target.endpoints) {
                foreach ($ep in $Target.endpoints) { $parts.Add([string]$ep) }
            }
            if ($null -ne $Target.targets_file -and [string]$Target.targets_file -ne '') {
                $parts.Add("file:$($Target.targets_file)")
            }
            if ($parts.Count -eq 0) { return '-' }
            return ($parts -join ', ')
        }
        'kms' {
            if ($null -eq $Target.files -or @($Target.files).Count -eq 0) { return '-' }
            return (@($Target.files | ForEach-Object { [string]$_ }) -join ', ')
        }
        default { return '-' }
    }
}

function Resolve-BoabTargetReadPath {
    param([hashtable]$Workspace, [AllowNull()][string]$Explicit)
    if ($null -ne $Explicit -and $Explicit -ne '') {
        return $Explicit
    }
    $rootManifest = Join-BoabPath $Workspace.Root 'boab.toml'
    if ([System.IO.File]::Exists($rootManifest)) { return $rootManifest }
    $wsTargets = Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Dir) 'targets.toml'
    if ([System.IO.File]::Exists($wsTargets)) { return $wsTargets }
    $null
}

function Resolve-BoabTargetWritePath {
    param([hashtable]$Workspace, [AllowNull()][string]$Explicit)
    $existing = Resolve-BoabTargetReadPath -Workspace $Workspace -Explicit $Explicit
    if ($null -ne $existing) { return $existing }
    Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Dir) 'targets.toml'
}

function New-BoabEmptyTargetManifest {
    [ordered]@{
        schema_version = [long]1
        targets        = (New-BoabList)
    }
}

function ConvertTo-BoabTargetRecord {
    param([System.Collections.IDictionary]$Raw)
    $getStr = {
        param([string]$k)
        if (-not $Raw.Contains($k) -or $null -eq $Raw[$k]) { return $null }
        if ($Raw[$k] -isnot [string]) { throw (New-BoabException ("invalid type for '{0}': expected string" -f $k)) }
        [string]$Raw[$k]
    }
    $getList = {
        param([string]$k)
        $out = New-BoabList
        if (-not $Raw.Contains($k) -or $null -eq $Raw[$k]) { return , $out }
        if ($Raw[$k] -is [string] -or $Raw[$k] -isnot [System.Collections.IEnumerable]) {
            throw (New-BoabException ("invalid type for '{0}': expected array of strings" -f $k))
        }
        foreach ($el in $Raw[$k]) {
            if ($el -isnot [string]) { throw (New-BoabException ("invalid element in '{0}': expected string" -f $k)) }
            $out.Add([string]$el)
        }
        , $out
    }
    if (-not $Raw.Contains('name') -or $Raw['name'] -isnot [string]) {
        throw (New-BoabException "missing field `name` in target")
    }
    if (-not $Raw.Contains('kind') -or $Raw['kind'] -isnot [string]) {
        throw (New-BoabException "missing field `kind` in target")
    }
    $kind = ConvertFrom-BoabTargetKind ([string]$Raw['kind'])
    $timeout = $null
    if ($Raw.Contains('timeout_seconds') -and $null -ne $Raw['timeout_seconds']) {
        if ($Raw['timeout_seconds'] -isnot [long] -or [long]$Raw['timeout_seconds'] -lt 0) {
            throw (New-BoabException 'invalid timeout_seconds: expected u64')
        }
        $timeout = [long]$Raw['timeout_seconds']
    }
    $probeHsts = $false
    if ($Raw.Contains('probe_hsts') -and $null -ne $Raw['probe_hsts']) {
        if ($Raw['probe_hsts'] -isnot [bool]) {
            throw (New-BoabException 'invalid probe_hsts: expected boolean')
        }
        $probeHsts = [bool]$Raw['probe_hsts']
    }
    $probePqc = $false
    if ($Raw.Contains('probe_pqc') -and $null -ne $Raw['probe_pqc']) {
        if ($Raw['probe_pqc'] -isnot [bool]) {
            throw (New-BoabException 'invalid probe_pqc: expected boolean')
        }
        $probePqc = [bool]$Raw['probe_pqc']
    }
    $skipUserKeys = $false
    if ($Raw.Contains('skip_user_keys') -and $null -ne $Raw['skip_user_keys']) {
        if ($Raw['skip_user_keys'] -isnot [bool]) {
            throw (New-BoabException 'invalid skip_user_keys: expected boolean')
        }
        $skipUserKeys = [bool]$Raw['skip_user_keys']
    }
    $rec = [ordered]@{
        name            = [string]$Raw['name']
        kind            = $kind
        system          = (& $getStr 'system')
        path            = (& $getStr 'path')
        root            = (& $getStr 'root')
        endpoints       = (& $getList 'endpoints')
        targets_file    = (& $getStr 'targets_file')
        files           = (& $getList 'files')
        include         = (& $getList 'include')
        exclude         = (& $getList 'exclude')
        host            = (& $getStr 'host')
        password_file   = (& $getStr 'password_file')
        provider        = (& $getStr 'provider')
        rate_limit      = (& $getStr 'rate_limit')
        timeout_seconds = $timeout
        probe_hsts      = $probeHsts
        probe_pqc       = $probePqc
        skip_user_keys  = $skipUserKeys
    }
    Assert-BoabScanTarget $rec
    $rec
}

function Read-BoabTargetManifest {
    param([Parameter(Mandatory)][string]$Path)
    $full = Resolve-BoabFullPath -Path $Path
    if (-not [System.IO.File]::Exists($full)) {
        throw (New-BoabException ("read {0}: No such file or directory" -f $Path))
    }
    $fi = [System.IO.FileInfo]::new($full)
    if ($fi.Length -gt $script:BoabMaxManifestBytes) {
        throw (New-BoabException ("{0} is {1} bytes, exceeding the {2}-byte limit" -f $Path, $fi.Length, $script:BoabMaxManifestBytes))
    }
    $text = Read-BoabTextFile -Path $full
    try {
        $tbl = ConvertFrom-BoabToml -Text $text
    }
    catch {
        throw (New-BoabException ("parse TOML from {0}: {1}" -f $Path, (Get-BoabErrorMessage $_)))
    }
    $schemaVersion = [long]1
    if ($tbl.Contains('schema_version')) {
        if ($tbl['schema_version'] -isnot [long]) {
            throw (New-BoabException ("parse TOML from {0}: invalid schema_version" -f $Path))
        }
        $schemaVersion = [long]$tbl['schema_version']
    }
    if ($schemaVersion -ne 1L) {
        throw (New-BoabException ("unsupported target manifest schema_version {0} in {1} (expected 1)" -f $schemaVersion, $Path))
    }
    $targets = New-BoabList
    Write-BoabIgnoredKey -Path $Path -Table $tbl -Known 'schema_version', 'target'
    if ($tbl.Contains('target') -and $null -ne $tbl['target']) {
        if ($tbl['target'] -isnot [System.Collections.IEnumerable] -or $tbl['target'] -is [string] -or $tbl['target'] -is [System.Collections.IDictionary]) {
            throw (New-BoabException ("parse TOML from {0}: expected [[target]] array of tables" -f $Path))
        }
        foreach ($entry in $tbl['target']) {
            if ($entry -isnot [System.Collections.IDictionary]) {
                throw (New-BoabException ("parse TOML from {0}: expected table in [[target]]" -f $Path))
            }
            $record = ConvertTo-BoabTargetRecord -Raw $entry
            Write-BoabIgnoredKey -Path $Path -Table $entry -Place " in $($record.kind) target '$($record.name)'" -Known (Get-BoabTargetKeys $record.kind)
            $targets.Add($record)
        }
    }
    [ordered]@{
        schema_version = $schemaVersion
        targets        = $targets
    }
}

function Read-BoabTargetManifestOrEmpty {
    param([Parameter(Mandatory)][string]$Path)
    $full = Resolve-BoabFullPath -Path $Path
    if (-not [System.IO.File]::Exists($full)) {
        return (New-BoabEmptyTargetManifest)
    }
    Read-BoabTargetManifest -Path $Path
}

function ConvertTo-BoabTomlStringArray {
    param($Items)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append("[`n")
    foreach ($it in $Items) {
        [void]$sb.Append('    ').Append((ConvertTo-BoabTomlString -Value ([string]$it))).Append(",`n")
    }
    [void]$sb.Append(']')
    $sb.ToString()
}

function ConvertTo-BoabTargetManifestToml {
    param([System.Collections.IDictionary]$Manifest)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.Append('schema_version = ').Append(([long]$Manifest.schema_version).ToString([System.Globalization.CultureInfo]::InvariantCulture)).Append("`n")
    $tList = @($Manifest.targets)
    if ($tList.Count -eq 0) {
        [void]$sb.Append("target = []`n")
        return $sb.ToString()
    }
    foreach ($t in $tList) {
        Assert-BoabScanTarget $t
        [void]$sb.Append("`n[[target]]`n")
        [void]$sb.Append('name = ').Append((ConvertTo-BoabTomlString -Value ([string]$t.name))).Append("`n")
        [void]$sb.Append('kind = ').Append((ConvertTo-BoabTomlString -Value ([string]$t.kind))).Append("`n")
        foreach ($opt in @('system', 'path', 'root')) {
            if ($null -ne $t[$opt] -and [string]$t[$opt] -ne '') {
                [void]$sb.Append($opt).Append(' = ').Append((ConvertTo-BoabTomlString -Value ([string]$t[$opt]))).Append("`n")
            }
        }
        if ($null -ne $t.endpoints -and @($t.endpoints).Count -gt 0) {
            [void]$sb.Append('endpoints = ').Append((ConvertTo-BoabTomlStringArray @($t.endpoints))).Append("`n")
        }
        if ($null -ne $t.targets_file -and [string]$t.targets_file -ne '') {
            [void]$sb.Append('targets_file = ').Append((ConvertTo-BoabTomlString -Value ([string]$t.targets_file))).Append("`n")
        }
        foreach ($arrKey in @('files', 'include', 'exclude')) {
            if ($null -ne $t[$arrKey] -and @($t[$arrKey]).Count -gt 0) {
                [void]$sb.Append($arrKey).Append(' = ').Append((ConvertTo-BoabTomlStringArray @($t[$arrKey]))).Append("`n")
            }
        }
        foreach ($opt in @('host', 'password_file', 'provider', 'rate_limit')) {
            if ($null -ne $t[$opt] -and [string]$t[$opt] -ne '') {
                [void]$sb.Append($opt).Append(' = ').Append((ConvertTo-BoabTomlString -Value ([string]$t[$opt]))).Append("`n")
            }
        }
        if ($null -ne $t.timeout_seconds) {
            [void]$sb.Append('timeout_seconds = ').Append(([long]$t.timeout_seconds).ToString([System.Globalization.CultureInfo]::InvariantCulture)).Append("`n")
        }
        if ([bool]$t.probe_hsts) {
            [void]$sb.Append("probe_hsts = true`n")
        }
        if ([bool]$t.probe_pqc) {
            [void]$sb.Append("probe_pqc = true`n")
        }
        if ([bool]$t.skip_user_keys) {
            [void]$sb.Append("skip_user_keys = true`n")
        }
    }
    $sb.ToString()
}

function ConvertTo-BoabTargetJsonObject {
    param([System.Collections.IDictionary]$Target)
    $o = [ordered]@{
        name = [string]$Target.name
        kind = [string]$Target.kind
    }
    foreach ($opt in @('system', 'path', 'root')) {
        if ($null -ne $Target[$opt] -and [string]$Target[$opt] -ne '') { $o[$opt] = [string]$Target[$opt] }
    }
    if ($null -ne $Target.endpoints -and @($Target.endpoints).Count -gt 0) { $o['endpoints'] = $Target.endpoints }
    if ($null -ne $Target.targets_file -and [string]$Target.targets_file -ne '') { $o['targets_file'] = [string]$Target.targets_file }
    foreach ($arrKey in @('files', 'include', 'exclude')) {
        if ($null -ne $Target[$arrKey] -and @($Target[$arrKey]).Count -gt 0) { $o[$arrKey] = $Target[$arrKey] }
    }
    foreach ($opt in @('host', 'password_file', 'provider', 'rate_limit')) {
        if ($null -ne $Target[$opt] -and [string]$Target[$opt] -ne '') { $o[$opt] = [string]$Target[$opt] }
    }
    if ($null -ne $Target.timeout_seconds) { $o['timeout_seconds'] = [long]$Target.timeout_seconds }
    if ([bool]$Target.probe_hsts) { $o['probe_hsts'] = $true }
    if ([bool]$Target.probe_pqc) { $o['probe_pqc'] = $true }
    if ([bool]$Target.skip_user_keys) { $o['skip_user_keys'] = $true }
    $o
}

function Save-BoabTargetManifest {
    param([Parameter(Mandatory)][string]$Path, [Parameter(Mandatory)][System.Collections.IDictionary]$Manifest)
    $full = Resolve-BoabFullPath -Path $Path
    $toml = ConvertTo-BoabTargetManifestToml -Manifest $Manifest
    Write-BoabTextFile -Path $full -Content $toml
}

function Set-BoabTargetInManifest {
    param([System.Collections.IDictionary]$Manifest, [System.Collections.IDictionary]$Target)
    Assert-BoabScanTarget $Target
    for ($i = 0; $i -lt $Manifest.targets.Count; $i++) {
        if (Test-BoabAsciiEqualIgnoreCase ([string]$Manifest.targets[$i].name) ([string]$Target.name)) {
            $Manifest.targets[$i] = $Target
            return $true
        }
    }
    $Manifest.targets.Add($Target)
    $false
}

function Remove-BoabTargetFromManifest {
    param([System.Collections.IDictionary]$Manifest, [string]$Name)
    $kept = New-BoabList
    $removed = $false
    foreach ($t in $Manifest.targets) {
        if (Test-BoabAsciiEqualIgnoreCase ([string]$t.name) $Name) { $removed = $true }
        else { $kept.Add($t) }
    }
    if (-not $removed) {
        throw (New-BoabException ("no scan target named '{0}'" -f $Name))
    }
    $Manifest.targets = $kept
}

function Resolve-BoabTargetBaseDir {
    param([hashtable]$Workspace, [string]$ManifestPath)
    $targetsPath = Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Dir) 'targets.toml'
    $same = ($ManifestPath -ceq $targetsPath)
    if (-not $same) {
        try {
            $a = Resolve-BoabCanonicalPath -Path $ManifestPath
            $b = Resolve-BoabCanonicalPath -Path $targetsPath
            if ($a -ceq $b) { $same = $true }
        }
        catch { $null = $_ }
    }
    if ($same) { return $Workspace.Root }
    # Mirror Rust std::path::Path::parent() without rewriting '/' to '\' on Windows.
    [char[]]$seps = if ($IsWindows) { @('\', '/') } else { @('/') }
    $trimmed = $ManifestPath.TrimEnd($seps)
    $lastSep = $trimmed.LastIndexOfAny($seps)
    if ($lastSep -gt 0) {
        $parent = $trimmed.Substring(0, $lastSep)
        if ($IsWindows -and $parent.Length -eq 2 -and $parent[1] -eq ':') { return ($parent + $trimmed[$lastSep]) }
        return $parent
    }
    if ($lastSep -eq 0) { return $trimmed.Substring(0, 1) }
    $Workspace.Root
}

function Resolve-BoabTargetRelativePath {
    param([string]$BaseDir, [string]$Path)
    if ([System.IO.Path]::IsPathRooted($Path)) { return $Path }
    if ($IsWindows -and $BaseDir.StartsWith('\\?\', [System.StringComparison]::Ordinal)) {
        # Rust PathBuf::push normalises '.' / '..' and '/' when pushing onto a Windows verbatim path.
        $trimmedBase = $BaseDir.TrimEnd('\')
        $segList = New-BoabList
        foreach ($seg in $Path.Split([char[]]@('\', '/'), [System.StringSplitOptions]::RemoveEmptyEntries)) {
            if ($seg -ceq '.') { continue }
            if ($seg -ceq '..' -and $segList.Count -gt 0 -and $segList[$segList.Count - 1] -cne '..') {
                $segList.RemoveAt($segList.Count - 1)
                continue
            }
            $segList.Add($seg)
        }
        if ($segList.Count -eq 0) { return $trimmedBase }
        return ($trimmedBase + '\' + ($segList -join '\'))
    }
    Join-BoabPath $BaseDir $Path
}

function Save-BoabRunOutcomes {
    param(
        [hashtable]$Workspace,
        [string]$ManifestCanonPath,
        $ConfiguredTargets,
        [string]$StartedAtRfc3339,
        $Outcomes
    )
    $rfPath = Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Dir) 'run-failures.json'
    $stored = [ordered]@{}
    if ([System.IO.File]::Exists($rfPath)) {
        $raw = Read-BoabJsonFile -Path $rfPath
        if ($null -ne $raw -and $raw -is [System.Collections.IDictionary]) {
            foreach ($k in $raw.Keys) { $stored[[string]$k] = $raw[$k] }
        }
    }
    $retained = [ordered]@{}
    foreach ($key in $stored.Keys) {
        $keep = $true
        try {
            $pair = ConvertFrom-BoabJson -Json ([string]$key)
            if ($pair -is [System.Collections.IList] -and $pair.Count -eq 2 -and [string]$pair[0] -ceq $ManifestCanonPath) {
                $tName = [string]$pair[1]
                $found = $false
                foreach ($t in @($ConfiguredTargets)) { if ([string]$t.name -ceq $tName) { $found = $true; break } }
                if (-not $found) { $keep = $false }
            }
        }
        catch { $keep = $true }
        if ($keep) { $retained[$key] = $stored[$key] }
    }
    $newKey = Get-BoabRfc3339Key -Text $StartedAtRfc3339
    foreach ($entry in @($Outcomes)) {
        $key = ConvertTo-BoabJson -InputObject @($ManifestCanonPath, [string]$entry.Name) -Compress
        $shouldWrite = $true
        if ($retained.Contains($key)) {
            $oldAt = Get-BoabJsonStr (Get-BoabJsonField $retained[$key] 'started_at')
            if ($null -ne $oldAt) {
                $oldKey = Get-BoabRfc3339Key -Text $oldAt
                if ($oldKey.CompareTo($newKey) -gt 0) { $shouldWrite = $false }
            }
        }
        if ($shouldWrite) {
            $retained[$key] = [ordered]@{
                started_at = $StartedAtRfc3339
                failed     = (-not [bool]$entry.Covered)
            }
        }
    }
    $sortedKeys = [string[]]@($retained.Keys)
    [Array]::Sort($sortedKeys, [System.StringComparer]::Ordinal)
    $ordered = [ordered]@{}
    foreach ($k in $sortedKeys) { $ordered[$k] = $retained[$k] }
    Write-BoabJsonFile -Path $rfPath -Value $ordered
}

function Remove-BoabForgottenTargetOutcomes {
    param([hashtable]$Workspace, [string]$ManifestPath, $ConfiguredTargets)
    $rfPath = Join-BoabPath (Get-BoabWorkspacePath -Workspace $Workspace -Kind Dir) 'run-failures.json'
    if (-not [System.IO.File]::Exists($rfPath)) { return }
    $canon = Resolve-BoabCanonicalPath -Path $ManifestPath
    $stored = Read-BoabJsonFile -Path $rfPath
    if ($null -eq $stored -or $stored -isnot [System.Collections.IDictionary]) { return }
    $next = [ordered]@{}
    $changed = $false
    foreach ($key in $stored.Keys) {
        $keep = $true
        try {
            $pair = ConvertFrom-BoabJson -Json ([string]$key)
            if ($pair -is [System.Collections.IList] -and $pair.Count -eq 2 -and [string]$pair[0] -ceq $canon) {
                $tName = [string]$pair[1]
                $found = $false
                foreach ($t in @($ConfiguredTargets)) { if ([string]$t.name -ceq $tName) { $found = $true; break } }
                if (-not $found) { $keep = $false; $changed = $true }
            }
        }
        catch { $keep = $true }
        if ($keep) { $next[$key] = $stored[$key] }
    }
    if ($changed) { Write-BoabJsonFile -Path $rfPath -Value $next }
}
