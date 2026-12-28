# TLS settings of PostgreSQL, Redis, Postfix and Dovecot. Port of src/scanners/host/services.rs.
#
# Databases and mail stores hold data for decades, which makes traffic recorded today worth
# decrypting later. PostgreSQL and older Postfix versions set their own classical groups, so
# a new OpenSSL is not enough to make them hybrid.

function Remove-BoabQuotedComment {
    # Cut a comment that is not inside quotes, and trim.
    param([string]$Line)
    $quote = $null
    for ($i = 0; $i -lt $Line.Length; $i++) {
        $c = $Line[$i]
        if ($null -eq $quote) {
            if ($c -eq '#') { return $Line.Substring(0, $i).Trim() }
            if ($c -eq "'" -or $c -eq '"') { $quote = $c }
        }
        elseif ($c -eq $quote) { $quote = $null }
    }
    $Line.Trim()
}

function Remove-BoabQuotes {
    param([string]$Value)
    $Value = $Value.Trim()
    if ($Value.Length -ge 2 -and ($Value[0] -eq "'" -or $Value[0] -eq '"') -and $Value[-1] -eq $Value[0]) { return $Value.Substring(1, $Value.Length - 2) }
    $Value
}

function New-BoabServiceTls {
    # Versions, ciphers and groups, from settings that can be missing.
    param([AllowNull()][string]$Min, [AllowNull()][string]$Max, $Cipher, [string]$Suites, [string]$Groups)
    $tls = New-BoabOpenSslSettings
    $tls.Min = Get-BoabTlsVersionName $Min
    $tls.Max = Get-BoabTlsVersionName $Max
    $tls.Cipher = $Cipher
    Set-BoabOpenSslSetting -Settings $tls -Key 'Ciphersuites' -Value $Suites
    Set-BoabOpenSslSetting -Settings $tls -Key 'Groups' -Value $Groups
    $tls
}

function Get-BoabPostgreSqlConfig {
    # Debian and Ubuntu keep `postgresql.conf` under `/etc/postgresql/17/main`. Red Hat,
    # SUSE and container images keep it with the data.
    param([hashtable]$Files)
    foreach ($version in (Get-BoabHostDirectory -Files $Files -Path '/etc/postgresql')) {
        $directory = "/etc/postgresql/$version"
        if (-not (Test-BoabHostPath -Files $Files -Path $directory -Type Directory)) { continue }
        foreach ($cluster in (Get-BoabHostDirectory -Files $Files -Path $directory)) { "$directory/$cluster/postgresql.conf" }
    }
    foreach ($place in @('/var/lib/pgsql', 'data'), @('/var/lib/postgresql', 'data'), @('/var/lib/postgresql', 'docker')) {
        $homeDirectory, $data = $place
        "$homeDirectory/$data/postgresql.conf"
        # One directory for each version, such as `/var/lib/pgsql/16/data`.
        foreach ($version in (Get-BoabHostDirectory -Files $Files -Path $homeDirectory)) {
            if ($version -cmatch '^[0-9]') { "$homeDirectory/$version/$data/postgresql.conf" }
        }
    }
}

function Get-BoabPostgreSqlServer {
    param([hashtable]$Files, [string]$Path)
    # A plain hashtable gives $null for settings that are not set.
    $settings = [hashtable]::new([System.StringComparer]::Ordinal)
    Read-BoabPostgreSqlFile -Files $Files -Path $Path -Settings $settings -Visited ([System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)) -Depth 0
    $location = Format-BoabHostPath $Path
    $data = if ("$($settings['data_directory'])".StartsWith('/')) { $settings['data_directory'] } else { $Path.Substring(0, $Path.LastIndexOf('/')) }
    # What `ALTER SYSTEM` sets beats every other file.
    Read-BoabPostgreSqlFile -Files $Files -Path "$data/postgresql.auto.conf" -Settings $settings -Visited ([System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)) -Depth 0
    if ("$($settings['ssl'])".ToLowerInvariant() -cnotin 'on', 'true', 'yes', '1') { return }
    $version, $cluster = $location.Split('/')[-3, -2]
    if (-not $location.StartsWith('/etc/postgresql/', [System.StringComparison]::Ordinal)) {
        $version = Read-BoabHostLines -Files $Files -Path "$data/PG_VERSION" | ForEach-Object { $_ } | Where-Object { $_ } | Select-Object -First 1
    }
    $major = 0
    $reason = if ([int]::TryParse("$version".Split('.')[0], [ref]$major) -and $major -lt 18) {
        "PostgreSQL $version takes one classical curve, whatever OpenSSL offers: 18 is the first version that takes a hybrid group"
    }
    else { "PostgreSQL's own default groups are classical, whatever OpenSSL offers: ssl_groups has to name a hybrid group" }
    # `ssl_ecdh_curve` is the older name, and still works.
    $tls = New-BoabServiceTls -Min $settings['ssl_min_protocol_version'] -Max $settings['ssl_max_protocol_version'] -Cipher $settings['ssl_ciphers'] `
        -Suites $settings['ssl_tls13_ciphers'] -Groups ($settings['ssl_groups'] ?? $settings['ssl_ecdh_curve'])
    @{ Software = 'PostgreSQL'; Location = $location; Name = $(if ($version) { "$version/$cluster" } else { $cluster }); Tls = $tls; Fallback = @{ Status = 'vulnerable'; Reason = $reason } }
}

function Read-BoabPostgreSqlFile {
    # `name = value` or `name value`. The last value wins.
    param([hashtable]$Files, [string]$Path, [hashtable]$Settings, $Visited, [int]$Depth)
    if ($Depth -gt $script:BoabWebMaxDepth) { return }
    $real = Get-BoabHostRealPath -Files $Files -Path $Path
    if ($null -eq $real -or -not $Visited.Add($real)) { return }
    foreach ($raw in (Read-BoabHostLines -Files $Files -Path $Path)) {
        if ((Remove-BoabQuotedComment $raw) -cnotmatch '^([^=\s]+)\s*(?:=(.*)|(.*))$') { continue }
        $name = $Matches[1].ToLowerInvariant()
        $value = Remove-BoabQuotes "$($Matches[2])$($Matches[3])"
        $pattern = switch -CaseSensitive ($name) {
            { $_ -cin 'include', 'include_if_exists' } { $value }
            'include_dir' { $value.TrimEnd('/') + '/*.conf' }
        }
        if ($pattern) {
            foreach ($file in (Expand-BoabVpnInclude -Files $Files -From $Path -Pattern $pattern)) {
                Read-BoabPostgreSqlFile -Files $Files -Path $file -Settings $Settings -Visited $Visited -Depth ($Depth + 1)
            }
        }
        else { $Settings[$name] = $value }
    }
}

function Get-BoabPostfixServer {
    param([hashtable]$Files, [string]$Path, $Packages)
    $settings = [hashtable]::new([System.StringComparer]::Ordinal)
    $current = $null
    foreach ($line in "$(Read-BoabHostText -Files $Files -Path $Path)".Split("`n")) {
        $text = $line.Trim()
        if (-not $text -or $text[0] -eq '#') { continue }
        # A line that starts with a space continues the one before.
        if ($line[0] -eq ' ' -or $line[0] -eq "`t") {
            if ($null -ne $current) { $settings[$current] += " $text" }
            continue
        }
        $eq = $line.IndexOf('=')
        if ($eq -lt 0) { continue }
        $current = $line.Substring(0, $eq).Trim()
        $settings[$current] = $line.Substring($eq + 1).Trim()
    }
    # Settings can name one another: `smtpd_tls_mandatory_protocols = $smtpd_tls_protocols`.
    $get = { param($Key) $value = $settings[$Key]; if ($value -cmatch '^\$\{(.*)\}$' -or $value -cmatch '^\$(.*)$') { $settings[$Matches[1]] } else { $value } }
    $level = "$(& $get 'smtpd_tls_security_level')"
    $mandatory = $level -ceq 'encrypt' -or (-not $level -and (& $get 'smtpd_enforce_tls') -ceq 'yes')
    if (-not ($mandatory -or $level -ceq 'may' -or (-not $level -and (& $get 'smtpd_use_tls') -ceq 'yes'))) { return }
    $prefix = if ($mandatory) { 'smtpd_tls_mandatory' } else { 'smtpd_tls' }
    $curves = & $get 'tls_eecdh_auto_curves'
    $tls = New-BoabServiceTls -Cipher (& $get "${prefix}_ciphers") -Groups (("$curves" -split '[ \t,:]+' | Where-Object { $_ }) -join ':')
    $protocols = & $get "${prefix}_protocols"
    if ($null -ne $protocols) { Set-BoabTlsProtocols -Tls $tls -Versions (Get-BoabPostfixProtocol $protocols) }
    $versions = @(if ($Packages.ContainsKey('postfix')) { $Packages['postfix'] })
    $fallback = if ($null -ne $curves) { $null } # An empty value leaves the choice to OpenSSL.
    elseif (-not $versions.Count) { @{ Status = 'unknown'; Reason = "Postfix's own default curves apply: 3.11 and later offer X25519MLKEM768 with OpenSSL 3.5, earlier versions do not" } }
    elseif (@($versions.Where({ -not (Test-BoabVersionAtLeast $_ 3 11) })).Count) {
        @{ Status = 'vulnerable'; Reason = "the default curves of Postfix $($versions -join ', ') are classical, whatever OpenSSL offers: 3.11 is the first version that offers X25519MLKEM768" }
    }
    else { @{ BuiltIn = $true } }
    @{ Software = 'Postfix'; Location = (Format-BoabHostPath $Path); Name = 'smtpd'; Tls = $tls; Fallback = $fallback }
}

function Get-BoabPostfixProtocol {
    # `>=TLSv1.2`, `!SSLv2, !SSLv3, !TLSv1` or `TLSv1.2 TLSv1.3`.
    param([string]$Value)
    $all = 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'
    $low = 0; $high = 3
    $named = @(); $removed = @()
    foreach ($word in ($Value -split '[ \t,:]+' | Where-Object { $_ })) {
        $sign = if ($word -cmatch '^(>=|<=|!)') { $Matches[1] } else { '' }
        $i = [Array]::IndexOf($all, (Get-BoabTlsVersionName $word.Substring($sign.Length)))
        if ($i -lt 0) { continue }
        switch ($sign) { '>=' { $low = $i } '<=' { $high = $i } '!' { $removed += $i } default { $named += $i } }
    }
    for ($i = $low; $i -le $high; $i++) { if ((-not $named.Count -or $named -contains $i) -and $removed -notcontains $i) { $all[$i] } }
}

function Get-BoabRedisServer {
    # Redis and its fork Valkey. The file can hold passwords, so nothing but the TLS
    # settings is kept.
    param([hashtable]$Files, [string]$Path)
    $settings = [hashtable]::new([System.StringComparer]::Ordinal)
    Read-BoabRedisFile -Files $Files -Path $Path -Settings $settings -Visited ([System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)) -Depth 0
    if ("$($settings['tls-port'])" -cin '', '0') { return }
    $tls = New-BoabServiceTls -Cipher $settings['tls-ciphers'] -Suites $settings['tls-ciphersuites'] -Groups $settings['tls-groups']
    $versions = @("$($settings['tls-protocols'])" -split '\s+' | ForEach-Object { Get-BoabTlsVersionName $_ } | Where-Object { $_ })
    if ($versions.Count) { Set-BoabTlsProtocols -Tls $tls -Versions $versions }
    $location = Format-BoabHostPath $Path
    $software = if ($location.Contains('valkey')) { 'Valkey' } else { 'Redis' }
    @{ Software = $software; Location = $location; Name = $software.ToLowerInvariant(); Tls = $tls }
}

function Read-BoabRedisFile {
    # `name value`. The last value wins.
    param([hashtable]$Files, [string]$Path, [hashtable]$Settings, $Visited, [int]$Depth)
    if ($Depth -gt $script:BoabWebMaxDepth) { return }
    $real = Get-BoabHostRealPath -Files $Files -Path $Path
    if ($null -eq $real -or -not $Visited.Add($real)) { return }
    foreach ($line in (Read-BoabHostLines -Files $Files -Path $Path)) {
        $name, $value = $line.Split([char[]]" `t", 2)
        $name = $name.ToLowerInvariant()
        $value = Remove-BoabQuotes "$value"
        if ($name -ceq 'include') {
            foreach ($file in (Expand-BoabVpnInclude -Files $Files -From $Path -Pattern $value)) {
                Read-BoabRedisFile -Files $Files -Path $file -Settings $Settings -Visited $Visited -Depth ($Depth + 1)
            }
        }
        elseif ($name.StartsWith('tls-', [System.StringComparison]::Ordinal)) { $Settings[$name] = $value }
    }
}

function Get-BoabDovecotServer {
    param([hashtable]$Files, [string]$Path)
    $settings = [hashtable]::new([System.StringComparer]::Ordinal)
    Read-BoabDovecotFile -Files $Files -Path $Path -Settings $settings -Visited ([System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)) -Depth 0
    # TLS is on unless it is turned off, but only works with a certificate.
    if ($settings['ssl'] -ceq 'no' -or -not ($settings['ssl_server_cert_file'] -or $settings['ssl_cert'] -or $settings['ssl_cert_file'])) { return }
    $tls = New-BoabServiceTls -Min $settings['ssl_min_protocol'] -Cipher $settings['ssl_cipher_list'] -Suites $settings['ssl_cipher_suites'] -Groups $settings['ssl_curve_list']
    @{ Software = 'Dovecot'; Location = (Format-BoabHostPath $Path); Name = 'dovecot'; Tls = $tls }
}

function Read-BoabDovecotFile {
    # Settings outside every block. The last value wins.
    param([hashtable]$Files, [string]$Path, [hashtable]$Settings, $Visited, [int]$Depth)
    if ($Depth -gt $script:BoabWebMaxDepth) { return }
    $real = Get-BoabHostRealPath -Files $Files -Path $Path
    if ($null -eq $real -or -not $Visited.Add($real)) { return }
    $blocks = 0
    foreach ($raw in (Read-BoabHostLines -Files $Files -Path $Path)) {
        $line = Remove-BoabQuotedComment $raw
        if ($line -cmatch '^!include(?:_try)?(.*)$') {
            foreach ($file in (Expand-BoabVpnInclude -Files $Files -From $Path -Pattern (Remove-BoabQuotes $Matches[1]))) {
                Read-BoabDovecotFile -Files $Files -Path $file -Settings $Settings -Visited $Visited -Depth ($Depth + 1)
            }
        }
        elseif ($line.EndsWith('{')) { $blocks++ }
        elseif ($line -ceq '}') { $blocks = [Math]::Max(0, $blocks - 1) }
        elseif ($blocks -eq 0 -and $line.Contains('=')) {
            $eq = $line.IndexOf('=')
            $Settings[$line.Substring(0, $eq).Trim()] = Remove-BoabQuotes $line.Substring($eq + 1)
        }
    }
}
