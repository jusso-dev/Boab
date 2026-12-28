# TLS settings of nginx, Apache httpd and HAProxy. Port of src/scanners/host/web.rs.
#
# A web server's own settings override openssl.cnf, and this is where hybrid
# post-quantum key exchange is turned on for most sites. There is one asset for each
# TLS server, with the settings it ends up with after inheritance.

# Includes can nest, and can be circular.
$script:BoabWebMaxDepth = 16
# Hosting servers can have thousands of sites with the same settings.
$script:BoabWebMaxServers = 1000

function Add-BoabHostWebServers {
    param([hashtable]$Ctx)
    $files = $Ctx.Files
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $servers = [System.Collections.Generic.List[object]]::new()
    $readers = [ordered]@{
        'Get-BoabNginxServer'   = '/etc/nginx/nginx.conf', '/usr/local/nginx/conf/nginx.conf', '/usr/local/etc/nginx/nginx.conf', '/opt/homebrew/etc/nginx/nginx.conf'
        'Get-BoabApacheServer'  = '/etc/httpd/conf/httpd.conf', '/etc/apache2/apache2.conf', '/etc/apache2/httpd.conf', '/usr/local/apache2/conf/httpd.conf'
        'Get-BoabHaproxyServer' = '/etc/haproxy/haproxy.cfg', '/usr/local/etc/haproxy/haproxy.cfg'
        'Get-BoabPostfixServer' = , '/etc/postfix/main.cf'
        'Get-BoabDovecotServer' = , '/etc/dovecot/dovecot.conf'
        'Get-BoabRedisServer' = '/etc/redis/redis.conf', '/etc/redis.conf', '/etc/valkey/valkey.conf'
        'Get-BoabMySqlServer' = '/etc/mysql/my.cnf', '/etc/my.cnf'
        'Get-BoabPostgreSqlServer' = @(Get-BoabPostgreSqlConfig -Files $files)
    }
    foreach ($reader in $readers.GetEnumerator()) {
        foreach ($path in $reader.Value) {
            if (-not (Test-BoabHostPath -Files $files -Path $path -Type File)) { continue }
            if (-not $seen.Add((Get-BoabHostRealPath -Files $files -Path $path))) { continue }
            $more = if ($reader.Key -cin 'Get-BoabPostfixServer', 'Get-BoabMySqlServer') { @{ Packages = $Ctx.Packages } } else { @{} }
            foreach ($server in (& $reader.Key -Files $files -Path $path @more)) { $servers.Add(@{ Server = $server; Packaged = $path -cmatch '^/(etc|var)/' }) }
        }
    }
    # A name used twice in one file is one site, such as IPv4 and IPv6.
    $names = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($entry in $servers) {
        $server = $entry.Server
        if ($names.Count -ge $script:BoabWebMaxServers) { break }
        if ($names.Add("$($server.Location)`0$($server.Name)")) { Add-BoabWebFinding -Ctx $Ctx -Server $server -Packaged $entry.Packaged }
    }
}

function Add-BoabWebFinding {
    param([hashtable]$Ctx, [hashtable]$Server, [bool]$Packaged)
    $tls = $Server.Tls
    # Software built under /usr/local can have its own OpenSSL.
    $system = if ($Packaged) { $Ctx.OpenSsl } else { @{ Versions = @(); Config = $null } }
    $versions = [string[]]@($system.Versions)
    # A server with no groups of its own takes those in openssl.cnf.
    $inherited = $null -eq $Server['Fallback'] -and -not $tls.Groups.Count -and $null -ne $system.Config -and $system.Config.Groups.Count
    $groups = if ($inherited) { $system.Config.Groups } else { $tls.Groups }
    # Some servers have default groups of their own, with their status and why.
    $own = if (-not $tls.Groups.Count) { $Server['Fallback'] }
    $hasTls13 = Test-BoabOpenSslTls13 $tls
    if ($own -and $own['BuiltIn']) { $groups = @('DEFAULT') }
    $status, $reason = if ($own -and -not $own['BuiltIn'] -and $hasTls13) { $own.Status, $own.Reason }
    else { Get-BoabTlsKeyExchange -Groups $groups -HasTls13 $hasTls13 -Versions $versions }
    if ($inherited) { $reason += " (groups from $($system.Path))" }
    $extra = [ordered]@{ server_software = $Server.Software; server_name = $Server.Name }
    Add-BoabOpenSslSettings -Settings $tls -Extra $extra
    $extra['installed_openssl'] = [object[]]$versions
    $extra['pqc_reason'] = $reason
    $min = if ($null -ne $tls.Min) { $tls.Min } else { 'default' }
    Add-BoabHostFinding -Ctx $Ctx -Kind 'tls_server_config' -Location $Server.Location -AssetName "$($Ctx.Host):$($Server.Location):$($Server.Name)" `
        -Algorithm "$($Server.Software) MinProtocol $min" -Status $status -Primitive $null -Bits $null -Extra $extra
}

function Get-BoabTlsVersionName {
    # `TLSv1.2` for any spelling of a version that a web server takes.
    param([string]$Text)
    if ($Text -ceq 'TLSv1.0') { return 'TLSv1' }
    foreach ($v in $script:BoabTlsVersions) { if ($v -ieq $Text) { return $v } }
}

function Set-BoabTlsProtocols {
    param([hashtable]$Tls, [string[]]$Versions)
    $allowed = @($script:BoabTlsVersions.Where({ $Versions -ccontains $_ }))
    $Tls.Min = if ($allowed.Count) { $allowed[0] } else { $null }
    $Tls.Max = if ($allowed.Count) { $allowed[-1] } else { $null }
    $Tls.Excluded = @()
    $Tls.Excluded = @((Get-BoabOpenSslAllowed $Tls).Where({ $allowed -cnotcontains $_ }))
}

function Merge-BoabTlsSettings {
    # Take whatever is not set here from the settings around it.
    param([hashtable]$Tls, [hashtable]$From)
    if ($null -eq $Tls.Min -and $null -eq $Tls.Max) { $Tls.Excluded = $From.Excluded; $Tls.Min = $From.Min; $Tls.Max = $From.Max }
    if ($null -eq $Tls.Cipher) { $Tls.Cipher = $From.Cipher }
    if (-not $Tls.Suites.Count) { $Tls.Suites = $From.Suites }
    if (-not $Tls.Groups.Count) { $Tls.Groups = $From.Groups }
}

# --- nginx -----------------------------------------------------------------------

function Get-BoabNginxServer {
    param([hashtable]$Files, [string]$Path)
    $blocks = [System.Collections.Generic.Stack[hashtable]]::new()
    $blocks.Push((New-BoabNginxBlock -IsServer $false -Location ''))
    Read-BoabNginxFile -Files $Files -Path $Path -Base $Path -Blocks $blocks -Depth 0
    while ($blocks.Count -gt 1) { Close-BoabNginxBlock -Blocks $blocks }
    $root = $blocks.Pop()
    foreach ($server in $root.Servers) { Merge-BoabTlsSettings -Tls $server.Tls -From $root.Tls; $server }
}

function New-BoabNginxBlock {
    param([bool]$IsServer, [string]$Location)
    @{
        IsServer = $IsServer; UsesTls = $false; Location = $Location; Listen = $null
        Names = [System.Collections.Generic.List[string]]::new(); Tls = (New-BoabOpenSslSettings)
        Servers = [System.Collections.Generic.List[object]]::new()
    }
}

function Close-BoabNginxBlock {
    # A setting applies to all of its block wherever it is, so what servers inherit
    # is known only when the block ends.
    param($Blocks)
    $block = $Blocks.Pop()
    $outer = $Blocks.Peek().Servers
    foreach ($server in $block.Servers) { Merge-BoabTlsSettings -Tls $server.Tls -From $block.Tls; $outer.Add($server) }
    if (-not $block.IsServer -or -not $block.UsesTls) { return }
    $name = ($block.Names | Where-Object { $_ -cnotin '', '_' } | Select-Object -First 1) ?? $block.Listen ?? 'default'
    $outer.Add(@{ Software = 'nginx'; Location = $block.Location; Name = $name; Tls = $block.Tls })
}

function Read-BoabNginxFile {
    # Relative includes start at the directory of nginx.conf, whichever file they are in.
    param([hashtable]$Files, [string]$Path, [string]$Base, $Blocks, [int]$Depth)
    if ($Depth -gt $script:BoabWebMaxDepth) { return }
    $lines = Read-BoabHostLines -Files $Files -Path $Path
    if ($null -eq $lines) { return }
    $location = Format-BoabHostPath $Path
    $words = [System.Collections.Generic.List[string]]::new()
    foreach ($token in (Split-BoabNginxText ($lines -join "`n"))) {
        $mark = if ($token.Quoted) { '' } else { $token.Text }
        switch -CaseSensitive ($mark) {
            '{' {
                $Blocks.Push((New-BoabNginxBlock -IsServer ($words.Count -gt 0 -and $words[0] -ceq 'server') -Location $location))
                $words.Clear()
            }
            '}' {
                if ($Blocks.Count -gt 1) { Close-BoabNginxBlock -Blocks $Blocks }
                $words.Clear()
            }
            ';' {
                if ($words.Count -gt 1 -and $words[0] -ceq 'include') {
                    foreach ($file in (Expand-BoabVpnInclude -Files $Files -From $Base -Pattern $words[1])) {
                        Read-BoabNginxFile -Files $Files -Path $file -Base $Base -Blocks $Blocks -Depth ($Depth + 1)
                    }
                }
                elseif ($words.Count) { Set-BoabNginxDirective -Block $Blocks.Peek() -Words $words.ToArray() }
                $words.Clear()
            }
            default { $words.Add($token.Text) }
        }
    }
}

function Set-BoabNginxDirective {
    param([hashtable]$Block, [string[]]$Words)
    $values = [string[]]@($Words | Select-Object -Skip 1)
    if (-not $values.Count) { return }
    $first = $values[0]
    switch -CaseSensitive ($Words[0]) {
        'listen' {
            if ($values -ccontains 'ssl' -or $values -ccontains 'quic') { $Block.UsesTls = $true }
            if ($null -eq $Block.Listen) { $Block.Listen = $first }
        }
        'ssl' { if ($first -ceq 'on') { $Block.UsesTls = $true } }
        'server_name' { $Block.Names.AddRange($values) }
        'ssl_protocols' { Set-BoabTlsProtocols -Tls $Block.Tls -Versions @($values | ForEach-Object { Get-BoabTlsVersionName $_ }) }
        'ssl_ciphers' { Set-BoabOpenSslSetting -Settings $Block.Tls -Key 'CipherString' -Value $first }
        'ssl_ecdh_curve' { Set-BoabOpenSslSetting -Settings $Block.Tls -Key 'Groups' -Value $(if ($first -ceq 'auto') { '' } else { $first }) }
        # Passed to OpenSSL, after everything above.
        'ssl_conf_command' { if ($values.Count -gt 1) { Set-BoabOpenSslSetting -Settings $Block.Tls -Key $first -Value $values[1] } }
    }
}

function Split-BoabNginxText {
    # Words, quoted strings and `{`, `}` and `;` as nginx reads them.
    param([string]$Text)
    # A comment, a quoted string, a word (with `\x` and `${name}` in it), or a mark.
    $pattern = '(?<skip>\s+|(?<=^|[\s{};"''])#[^\n]*)|"(?<q>(?:\\[\s\S]|[^"\\])*)"?|''(?<q>(?:\\[\s\S]|[^''\\])*)''?|(?<w>(?:\\[\s\S]|\$\{[^}]*\}?|[^\s{};\\])+)|(?<m>[{};])'
    foreach ($m in [regex]::Matches($Text, $pattern)) {
        if ($m.Groups['skip'].Success) { continue }
        if ($m.Groups['m'].Success) { @{ Text = $m.Value; Quoted = $false }; continue }
        $quoted = $m.Groups['q'].Success
        $raw = if ($quoted) { $m.Groups['q'].Value } else { $m.Groups['w'].Value }
        @{ Text = [regex]::Replace($raw, '\\([\s\S])', '$1'); Quoted = $quoted }
    }
}

# --- Apache httpd -------------------------------------------------------------------

function Get-BoabApacheServer {
    param([hashtable]$Files, [string]$Path)
    # Debian keeps no ServerRoot in apache2.conf: it is built in.
    $directory = $Path.Substring(0, $Path.LastIndexOf('/'))
    $state = @{
        Root = if ($Path.EndsWith('/conf/httpd.conf', [StringComparison]::Ordinal)) { $directory.Substring(0, $directory.LastIndexOf('/')) } else { $directory }
        Main = (New-BoabApacheHost); Hosts = [System.Collections.Generic.List[object]]::new(); Inside = $false
    }
    Read-BoabApacheFile -Files $Files -Path $Path -State $state -Depth 0
    foreach ($h in $state.Hosts) {
        if (-not ($h.Engine ?? $state.Main.Engine ?? $false)) { continue }
        Merge-BoabTlsSettings -Tls $h.Tls -From $state.Main.Tls
        @{ Software = 'Apache httpd'; Location = $h.Location; Name = ($h.Name ?? $h.Address); Tls = $h.Tls }
    }
}

function New-BoabApacheHost { @{ Location = ''; Address = ''; Name = $null; Engine = $null; Tls = (New-BoabOpenSslSettings) } }

function Read-BoabApacheFile {
    param([hashtable]$Files, [string]$Path, [hashtable]$State, [int]$Depth)
    if ($Depth -gt $script:BoabWebMaxDepth) { return }
    $lines = Read-BoabHostLines -Files $Files -Path $Path
    if ($null -eq $lines) { return }
    foreach ($line in ($lines -join "`n").Replace("\`n", ' ').Split("`n")) {
        $line = $line.Trim()
        if ($line.StartsWith('#')) { continue }
        $words = [string[]]@(Split-BoabQuotedWords $line)
        if (-not $words.Count) { continue }
        $values = [string[]]@($words | Select-Object -Skip 1)
        switch ($words[0].ToLowerInvariant()) {
            '<virtualhost' {
                $h = New-BoabApacheHost
                $h.Location = Format-BoabHostPath $Path
                $h.Address = ($values -join ' ').TrimEnd('>')
                $State.Hosts.Add($h)
                $State.Inside = $true
            }
            '</virtualhost>' { $State.Inside = $false }
            'serverroot' { if ($values.Count) { $State.Root = $values[0].TrimEnd('/') } }
            { $_ -in 'include', 'includeoptional' } {
                if ($values.Count) {
                    foreach ($file in (Expand-BoabVpnInclude -Files $Files -From "$($State.Root)/x" -Pattern $values[0])) {
                        Read-BoabApacheFile -Files $Files -Path $file -State $State -Depth ($Depth + 1)
                    }
                }
            }
            default { if ($values.Count) { Set-BoabApacheDirective -Target $(if ($State.Inside) { $State.Hosts[-1] } else { $State.Main }) -Name $_ -Values $values } }
        }
    }
}

function Set-BoabApacheDirective {
    param([hashtable]$Target, [string]$Name, [string[]]$Values)
    $first = $Values[0]
    switch -CaseSensitive ($Name) {
        'servername' { $Target.Name = $first }
        'sslengine' { $Target.Engine = $first -ine 'off' }
        'sslprotocol' {
            # `all -TLSv1 +TLSv1.2`. SSLv3 is not part of `all` since 2.4.
            $allowed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            foreach ($word in $Values) {
                $version = $word.TrimStart('+', '-')
                $versions = [string[]]@(if ($version -ieq 'all') { $script:BoabTlsVersions[1..4] } else { Get-BoabTlsVersionName $version })
                if ($word.StartsWith('-')) { $allowed.ExceptWith($versions) } else { $allowed.UnionWith($versions) }
            }
            Set-BoabTlsProtocols -Tls $Target.Tls -Versions @($allowed)
        }
        'sslciphersuite' {
            if ($Values.Count -gt 1 -and $first -ieq 'TLSv1.3') { Set-BoabOpenSslSetting -Settings $Target.Tls -Key 'Ciphersuites' -Value $Values[1] }
            else { Set-BoabOpenSslSetting -Settings $Target.Tls -Key 'CipherString' -Value $(if ($Values.Count -gt 1 -and $first -ieq 'SSL') { $Values[1] } else { $first }) }
        }
        'sslopensslconfcmd' { if ($Values.Count -gt 1) { Set-BoabOpenSslSetting -Settings $Target.Tls -Key $first -Value $Values[1] } }
    }
}

function Split-BoabQuotedWords {
    # Words split on white space, except inside double or single quotes.
    param([string]$Line)
    foreach ($m in [regex]::Matches($Line, '(?:"[^"]*"?|''[^'']*''?|[^\s"''])+')) {
        [regex]::Replace($m.Value, '"([^"]*)"?|''([^'']*)''?', '$1$2')
    }
}

# --- HAProxy --------------------------------------------------------------------------

function Get-BoabHaproxyServer {
    param([hashtable]$Files, [string]$Path)
    $defaults = New-BoabOpenSslSettings
    $section = ''; $name = ''
    foreach ($line in (Read-BoabHostLines -Files $Files -Path $Path)) {
        $words = [string[]]@(Split-BoabQuotedWords (Remove-BoabHostComment $line))
        if (-not $words.Count) { continue }
        $values = [string[]]@($words | Select-Object -Skip 1)
        $first = $words[0]
        if ($first -cin 'global', 'defaults', 'frontend', 'listen', 'backend', 'userlist', 'peers', 'resolvers', 'program', 'cache') {
            $section = $first; $name = if ($values.Count) { $values[0] } else { '' }
        }
        elseif ($first -ceq 'bind' -and $section -cin 'frontend', 'listen') {
            if ($values -cnotcontains 'ssl') { continue }
            $tls = New-BoabOpenSslSettings
            Merge-BoabTlsSettings -Tls $tls -From $defaults
            Set-BoabHaproxyOptions -Tls $tls -Words @($values | Select-Object -Skip 1)
            @{ Software = 'HAProxy'; Location = (Format-BoabHostPath $Path); Name = $name; Tls = $tls }
        }
        elseif ($section -ceq 'global') {
            $value = $values -join ' '
            switch -CaseSensitive ($first) {
                'ssl-default-bind-ciphers' { Set-BoabOpenSslSetting -Settings $defaults -Key 'CipherString' -Value $value }
                'ssl-default-bind-ciphersuites' { Set-BoabOpenSslSetting -Settings $defaults -Key 'Ciphersuites' -Value $value }
                'ssl-default-bind-curves' { Set-BoabOpenSslSetting -Settings $defaults -Key 'Groups' -Value $value }
                'ssl-default-bind-options' { Set-BoabHaproxyOptions -Tls $defaults -Words $values }
            }
        }
    }
}

function Set-BoabHaproxyOptions {
    # Options of a `bind` line or of `ssl-default-bind-options`.
    param([hashtable]$Tls, [string[]]$Words)
    $names = @{ 'no-sslv3' = 'SSLv3'; 'no-tlsv10' = 'TLSv1'; 'no-tlsv11' = 'TLSv1.1'; 'no-tlsv12' = 'TLSv1.2'; 'no-tlsv13' = 'TLSv1.3' }
    for ($i = 0; $i -lt $Words.Count; $i++) {
        $word = $Words[$i]
        if ($names.ContainsKey($word)) { $Tls.Excluded = @($Tls.Excluded) + $names[$word]; continue }
        if ($word -cnotin 'ssl-min-ver', 'ssl-max-ver', 'ciphers', 'ciphersuites', 'curves', 'ecdhe') { continue }
        $i++
        $value = if ($i -lt $Words.Count) { $Words[$i] } else { '' }
        switch -CaseSensitive ($word) {
            'ssl-min-ver' { $v = Get-BoabTlsVersionName $value; if ($v) { $Tls.Min = $v } }
            'ssl-max-ver' { $v = Get-BoabTlsVersionName $value; if ($v) { $Tls.Max = $v } }
            'ciphers' { $Tls.Cipher = $value }
            'ciphersuites' { Set-BoabOpenSslSetting -Settings $Tls -Key 'Ciphersuites' -Value $value }
            default { Set-BoabOpenSslSetting -Settings $Tls -Key 'Groups' -Value $value }
        }
    }
    # Turning off old versions is another way to set the lowest.
    if ($null -eq $Tls.Min -and $Tls.Excluded.Count) { $Tls.Min = $script:BoabTlsVersions | Where-Object { $Tls.Excluded -cnotcontains $_ } | Select-Object -First 1 }
}
