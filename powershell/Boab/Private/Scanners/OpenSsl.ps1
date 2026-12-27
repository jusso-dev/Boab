# Which key exchange TLS software on a host ends up with. Port of
# src/scanners/host/openssl.rs.
#
# A server with no groups of its own uses those in openssl.cnf, and without those the
# list built into the OpenSSL library. That list has a post-quantum hybrid group from
# version 3.5, so the installed version decides.

function Get-BoabGroupChoice {
    # What a group list leaves enabled: hybrid, classical or default. OpenSSL 3.5 takes
    # `?NAME` (ignore it if not known), `*NAME` (send a key share), `-NAME` (remove),
    # `DEFAULT` and `/` between groups of equal strength.
    param([AllowEmptyCollection()][string[]]$Groups)
    if (-not $Groups) { return 'default' }
    $hybrids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $default = $false
    foreach ($item in ($Groups -split '/')) {
        $name = $item.Trim().ToLowerInvariant()
        if ($name.StartsWith('-')) {
            [void]$hybrids.Remove($name.Substring(1))
            # The one hybrid group in OpenSSL's built-in list.
            if ($name -ceq '-x25519mlkem768') { $default = $false }
            continue
        }
        $name = $name.TrimStart([char[]]'?*')
        if ($name -ceq 'default') { $default = $true }
        elseif ($name -cmatch 'mlkem|ml-kem|kyber') { [void]$hybrids.Add($name) }
    }
    if ($hybrids.Count) { 'hybrid' } elseif ($default) { 'default' } else { 'classical' }
}

function Get-BoabTlsKeyExchange {
    # The status of a TLS configuration, and why.
    param([AllowEmptyCollection()][string[]]$Groups, [bool]$HasTls13, [AllowEmptyCollection()][string[]]$Versions)
    $installed = $Versions -join ', '
    # True when every installed version has post-quantum key exchange, false when none has.
    $has = @($Versions | Where-Object { $_ } | ForEach-Object { $p = $_.Split('.'); [int]$p[0] -gt 3 -or ([int]$p[0] -eq 3 -and [int]($p[1] -replace '\D') -ge 5) } | Select-Object -Unique)
    $builtIn = if ($has.Count -eq 1) { $has[0] } else { $null }
    $choice = Get-BoabGroupChoice $Groups
    if ($choice -ceq 'classical') { return 'vulnerable', 'the configured groups are all classical' }
    if ($choice -ceq 'hybrid') {
        if (-not $HasTls13) { return 'vulnerable', 'a post-quantum hybrid group is configured, but it needs TLS 1.3, which is not enabled' }
        if ($false -eq $builtIn) { return 'unknown', "a post-quantum hybrid group is configured, but the installed OpenSSL ($installed) has none built in: check that a provider such as oqsprovider adds it" }
        return 'hybrid', 'the configured groups include a post-quantum hybrid group'
    }
    if (-not $HasTls13) { return 'vulnerable', 'TLS 1.3 is not enabled, and post-quantum key exchange needs it' }
    if ($null -eq $builtIn) { return 'unknown', "the TLS library's default groups apply: OpenSSL 3.5 and later offer X25519MLKEM768, earlier versions do not" }
    if ($builtIn) { return 'hybrid', "the TLS library's default groups apply, and the installed OpenSSL ($installed) offers X25519MLKEM768 by default" }
    'vulnerable', "the TLS library's default groups apply, and the installed OpenSSL ($installed) has no post-quantum key exchange: version 3.5 is the first that does"
}

function Get-BoabInstalledOpenSsl {
    # Versions of OpenSSL installed by the operating system, sorted.
    param([hashtable]$Files)
    # `libssl3`, `libssl3t64` or `libssl1.1`, but not `libssl-dev`.
    $package = '^libssl[0-9][A-Za-z0-9.]*$'
    # `3.0.13` from `1:3.0.13-0ubuntu3.5`. OpenSSL has a single digit major version;
    # LibreSSL library files start at 40 or so.
    $upstream = '^(?:[0-9]*:)?([0-9](?:\.[0-9]+){1,2}(?![0-9]|\.[0-9.])(?:[a-z](?![A-Za-z0-9]))?)'
    $found = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    # Distroless images have one file for each package.
    $distroless = '/var/lib/dpkg/status.d'
    $databases = [System.Collections.Generic.List[object]]::new()
    $databases.Add(@('/var/lib/dpkg/status', 'Package', 'Version'))
    foreach ($name in (Get-BoabHostDirectory -Files $Files -Path $distroless)) {
        if ($name -cmatch $package) { $databases.Add(@("$distroless/$name", 'Package', 'Version')) }
    }
    foreach ($path in '/lib/apk/db/installed', '/usr/lib/apk/db/installed') { $databases.Add(@($path, 'P', 'V')) }
    foreach ($database in $databases) {
        $path, $nameKey, $versionKey = $database
        $text = Read-BoabHostText -Files $Files -Path $path
        if (-not $text) { continue }
        foreach ($stanza in $text.Replace("`r`n", "`n").Split("`n`n")) {
            if (-not $stanza.Contains('libssl', [System.StringComparison]::Ordinal)) { continue }
            $field = { param($Key) $m = [regex]::Match($stanza, "(?m)^${Key}:(.*)$"); if ($m.Success) { $m.Groups[1].Value.Trim() } }
            # A removed package can leave its record behind.
            $status = & $field 'Status'
            if ($null -ne $status -and -not $status.EndsWith(' installed', [System.StringComparison]::Ordinal)) { continue }
            if ((& $field $nameKey) -cmatch $package -and (& $field $versionKey) -cmatch $upstream) { [void]$found.Add($Matches[1]) }
        }
    }
    # RHEL, Fedora and SUSE name the library file after its full version. Reading that
    # avoids opening the RPM database.
    foreach ($dir in '/usr/lib64', '/usr/lib', '/lib64', '/lib') {
        foreach ($name in (Get-BoabHostDirectory -Files $Files -Path $dir)) {
            if ($name -cmatch '^libssl\.so\.([0-9]\.[0-9]+\.[0-9]+[a-z]?)$') { [void]$found.Add($Matches[1]) }
        }
    }
    , [string[]]@($found)
}
