# Versions of cryptographic libraries in lock files and project files. Port of
# src/scanners/codebase/manifests.rs; the data is Data/library-support.json.
#
# An import shows that a library is used. Whether it can do post-quantum cryptography
# depends on the version, so this compares the one a project pins with the first that could.

function Get-BoabLibraryCheck {
    # One check for each library in each kind of file. Read once, then cached.
    $cached = Get-Variable -Name BoabLibraryCheckCache -Scope Script -ValueOnly -ErrorAction Ignore
    if ($null -ne $cached) { return $cached }
    $json = [System.IO.File]::ReadAllText((Join-Path $PSScriptRoot '..' '..' 'Data' 'library-support.json')) | ConvertFrom-Json -AsHashtable
    $script:BoabLockFiles = $json.lock_files
    $script:BoabLibraryCheckCache = @(foreach ($manifest in $json.manifests) {
            foreach ($library in $json.libraries) {
                if ($library.ecosystem -cne $manifest.ecosystem) { continue }
                @{
                    Files   = $manifest.files
                    Library = $library
                    Regex   = [regex]::new($manifest.pattern.Replace('{package}', [regex]::Escape($library.package)), [System.Text.RegularExpressions.RegexOptions]::CultureInvariant)
                }
            }
        })
    $script:BoabLibraryCheckCache
}

function Test-BoabLockFile {
    # Whether a package manager wrote this file. Its hashes check downloads, and say
    # nothing about the cryptography that the project uses.
    param([string]$FileName)
    [void](Get-BoabLibraryCheck)
    $script:BoabLockFiles -ccontains $FileName
}

function Test-BoabManifestName {
    # `requirements*.txt` matches `requirements-dev.txt`. There is at most one star.
    param([string]$Pattern, [string]$Name)
    $start, $end = $Pattern.Split('*')
    if ($null -eq $end) { return $Pattern -ceq $Name }
    $Name.Length -ge $start.Length + $end.Length -and $Name.StartsWith($start, [System.StringComparison]::Ordinal) -and $Name.EndsWith($end, [System.StringComparison]::Ordinal)
}

function Compare-BoabVersionNumber {
    # Compare dotted numbers: 0.9 comes before 0.10, and 1.24 equals 1.24.0.
    param([string]$A, [string]$B)
    $x = $A.Split('.'); $y = $B.Split('.')
    for ($i = 0; $i -lt [Math]::Max($x.Length, $y.Length); $i++) {
        $p = [ulong]0; $q = [ulong]0
        if ($i -lt $x.Length) { [void][ulong]::TryParse($x[$i], [ref]$p) }
        if ($i -lt $y.Length) { [void][ulong]::TryParse($y[$i], [ref]$q) }
        if ($p -ne $q) { return $p.CompareTo($q) }
    }
    0
}

function Find-BoabLibraryVersion {
    # Libraries pinned by one file, each at the offset of its oldest version.
    param([string]$FileName, [string]$Content)
    foreach ($check in (Get-BoabLibraryCheck)) {
        if (-not $check.Files.Where({ Test-BoabManifestName -Pattern $_ -Name $FileName })) { continue }
        $first = [ordered]@{}
        foreach ($m in $check.Regex.Matches($Content)) {
            if (-not $first.Contains($m.Groups[1].Value)) { $first[$m.Groups[1].Value] = $m.Groups[1].Index }
        }
        if (-not $first.get_Count()) { continue }
        $versions = [string[]](Sort-BoabStable -Items @($first.get_Keys()) -Compare {
                param($x, $y)
                $c = Compare-BoabVersionNumber $x $y
                if ($c -ne 0) { return $c }
                [System.StringComparer]::Ordinal.Compare($x, $y)
            })
        $library = $check.Library
        $oldest = $versions[0]
        # Having the algorithms is not the same as using them.
        $old = (Compare-BoabVersionNumber $oldest $library.since) -lt 0
        @{
            Offset   = $first[[object]$oldest]
            Evidence = [ordered]@{
                kind           = 'library_version'
                algorithm_name = $library.library
                asset_name     = "$($library.library) $($versions -join ', ')"
                pqc_status     = $(if ($old) { 'vulnerable' } else { 'unknown' })
                parameter_set  = [ordered]@{
                    ecosystem          = $library.ecosystem
                    package            = $library.package
                    library_version    = $oldest
                    library_versions   = [object[]]$versions
                    post_quantum_since = $library.since
                    pqc_reason         = $(if ($old) { "$($library.library) $oldest does not have $($library.adds), which arrived in $($library.since)" } else { "$($library.library) $oldest has $($library.adds): check that it is used" })
                }
            }
        }
    }
}

function Remove-BoabIrrelevantLibrary {
    # Remove libraries that only matter to code this scan did not find. Every Go project
    # names a version of Go, whether or not it uses cryptography.
    param($Findings)
    foreach ($library in (Get-BoabLibraryCheck).Library) {
        $language = $library['only_with']
        if (-not $language -or $Findings.Exists({ param($f) $f.evidence['language'] -ceq $language })) { continue }
        [void]$Findings.RemoveAll({ param($f) $null -ne $f.evidence['parameter_set'] -and $f.evidence['parameter_set']['package'] -ceq $library.package })
    }
}
