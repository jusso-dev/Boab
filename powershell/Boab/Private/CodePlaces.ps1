# Where in source code each asset was found (src/code_places.rs). Code findings are
# named after their algorithm, so on its own "MD5" tells nobody what to change.

function Get-BoabCodePlace {
    # Every place each asset was found by the newest code scan that saw it, with
    # paths relative to the workspace, which is normally the repository. Paths in a
    # folder outside the workspace stay relative to that folder.
    param([hashtable]$Workspace)
    $places = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $root = $Workspace.Root.Replace('\', '/').TrimEnd('/')
    $scans = Sort-BoabStable -Items @((Get-BoabStoredScan -Workspace $Workspace).Where({ $_.scan_type -ceq 'codebase' })) -Compare {
        param($x, $y)
        $c = (Get-BoabRfc3339Key $x.started_at).CompareTo((Get-BoabRfc3339Key $y.started_at))
        if ($c -ne 0) { return $c }
        [System.StringComparer]::Ordinal.Compare([string]$x.id, [string]$y.id)
    }
    foreach ($scan in $scans) {
        $target = ([string]$scan.target).Replace('\', '/')
        $folder = if ($target -ceq $root) { '' } elseif ($target.StartsWith("$root/", [System.StringComparison]::Ordinal)) { $target.Substring($root.Length + 1) } else { $null }
        $seen = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        foreach ($f in $scan.findings) {
            if (-not $f.crypto_asset_id) { continue }
            $line = Get-BoabJsonU64 (Get-BoabJsonField $f.evidence 'line')
            $file = ([string]$f.source_location).Replace('\', '/')
            if ($null -ne $line -and $file.EndsWith(":$line", [System.StringComparison]::Ordinal)) { $file = $file.Substring(0, $file.LastIndexOf(':')) }
            # An empty path means the target is one file.
            $path = if ($file.Length -gt 0) { if ($folder) { "$folder/$file" } else { $file } }
            elseif ($null -ne $folder) { $folder }
            else { $target.Substring($target.LastIndexOf('/') + 1) }
            if (-not $seen.ContainsKey($f.crypto_asset_id)) { $seen[$f.crypto_asset_id] = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal) }
            # Lines are padded so they sort as numbers; a NUL sorts before any path character.
            $seen[$f.crypto_asset_id]["$path`0$('{0:D20}' -f [ulong]($line ?? 0))"] = @{ Path = $path; Line = $line }
        }
        foreach ($entry in $seen.GetEnumerator()) { $places[$entry.Key] = @($entry.Value.Values) }
    }
    $places
}

function ConvertTo-BoabPlaceText {
    # `src/a.py:2`, or the path alone when there is no line.
    param($Places)
    $texts = New-BoabList
    foreach ($p in $Places) { $texts.Add($(if ($null -ne $p.Line) { "$($p.Path):$($p.Line)" } else { $p.Path })) }
    , $texts
}

function Format-BoabPlaceSummary {
    # The first few places, such as `src/a.py:2, src/b.py:9 (+4 more)`.
    param($Places)
    $text = @($Places | Select-Object -First 3) -join ', '
    if ($Places.Count -gt 3) { $text += " (+$($Places.Count - 3) more)" }
    $text
}

function Get-BoabFolderOfKey {
    # The folder in a code finding's snapshot key, such as `payments/src` from
    # `codebase:10:./payments:algo:md5:_:src`. Used when no scan is at hand to say
    # more, as for an asset that has since been removed.
    param([string]$Key)
    $parts = $Key.Split([char]':', 3)
    $length = 0
    if ($parts.Length -ne 3 -or $parts[0] -cne 'codebase' -or -not [int]::TryParse($parts[1], [System.Globalization.NumberStyles]::None, $script:BoabInvariant, [ref]$length)) { return $null }
    # The length counts UTF-8 bytes.
    $rest = [System.Text.Encoding]::UTF8.GetBytes($parts[2])
    if ($length + 1 -gt $rest.Length) { return $null }
    $target = [System.Text.Encoding]::UTF8.GetString($rest, 0, $length).Replace('\', '/')
    $root = [System.Text.Encoding]::UTF8.GetString($rest, $length + 1, $rest.Length - $length - 1).Split(':')[-1]
    # Outside the workspace only the last part means anything elsewhere.
    $target = if ($target.StartsWith('./', [System.StringComparison]::Ordinal)) { $target.Substring(2).TrimEnd('/') } else { $target.TrimEnd('/').Split('/')[-1] }
    $folder = @($target, $root).Where({ $_ -cnotin '', '_', '.', '/' }) -join '/'
    if ($folder) { $folder } else { $null }
}
