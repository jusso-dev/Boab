# Versions of the installed packages that decide what a host's defaults are. Port of
# src/scanners/host/packages.rs.

function Get-BoabHostPackages {
    # Package name -> sorted versions, such as `openssh-server` -> `9.6`. Only the packages
    # Boab uses are kept.
    param([hashtable]$Files)
    # `libssl3`, `libssl3t64` or `libssl1.1`, but not `libssl-dev`.
    $wanted = '^(libssl[0-9][A-Za-z0-9.]*|openssh-server|postfix|mysql-community-server|mysql-server-[89].*|mariadb|mariadb-server)$'
    # `3.0.13` from `1:3.0.13-0ubuntu3.5`. OpenSSL 1.1.1k has a patch letter; 3.5.0beta1
    # and 9.6p1 do not.
    $upstream = '^(?:[0-9]*:)?([0-9]+(?:\.[0-9]+){1,2}(?![0-9]|\.[0-9.])(?:[a-z](?![A-Za-z0-9]))?)'
    $packages = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)
    # Distroless images have one file for each package.
    $distroless = '/var/lib/dpkg/status.d'
    $databases = [System.Collections.Generic.List[object]]::new()
    $databases.Add(@('/var/lib/dpkg/status', 'Package', 'Version'))
    foreach ($name in (Get-BoabHostDirectory -Files $Files -Path $distroless)) {
        if ($name -cmatch $wanted) { $databases.Add(@("$distroless/$name", 'Package', 'Version')) }
    }
    foreach ($path in '/lib/apk/db/installed', '/usr/lib/apk/db/installed') { $databases.Add(@($path, 'P', 'V')) }
    foreach ($database in $databases) {
        $path, $nameKey, $versionKey = $database
        $text = Read-BoabHostText -Files $Files -Path $path
        if (-not $text) { continue }
        foreach ($stanza in $text.Replace("`r`n", "`n").Split("`n`n")) {
            # Most packages are not wanted, so look before parsing.
            if (-not ($stanza.Contains('libssl', [System.StringComparison]::Ordinal) -or $stanza.Contains('openssh-server', [System.StringComparison]::Ordinal) -or $stanza.Contains('postfix', [System.StringComparison]::Ordinal) -or $stanza.Contains('mysql', [System.StringComparison]::Ordinal) -or $stanza.Contains('mariadb', [System.StringComparison]::Ordinal))) { continue }
            $field = { param($Key) $m = [regex]::Match($stanza, "(?m)^${Key}:(.*)$"); if ($m.Success) { $m.Groups[1].Value.Trim() } }
            # A removed package can leave its record behind.
            $status = & $field 'Status'
            if ($null -ne $status -and -not $status.EndsWith(' installed', [System.StringComparison]::Ordinal)) { continue }
            $name = & $field $nameKey
            if ($name -cnotmatch $wanted -or (& $field $versionKey) -cnotmatch $upstream) { continue }
            $version = [regex]::Match((& $field $versionKey), $upstream).Groups[1].Value
            if (-not $packages.ContainsKey($name)) { $packages[$name] = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal) }
            [void]$packages[$name].Add($version)
        }
    }
    , $packages
}

function Test-BoabVersionAtLeast {
    # Compare the first two numbers: `3.5.4` is at least 3.5, and `10.0` is at least 9.9.
    param([string]$Version, [int]$Major, [int]$Minor)
    $p = $Version.Split('.')
    [int]$p[0] -gt $Major -or ([int]$p[0] -eq $Major -and [int]($p[1] -replace '\D') -ge $Minor)
}
