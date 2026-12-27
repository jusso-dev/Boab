# VPN key exchange: strongSwan (swanctl.conf and ipsec.conf), Libreswan
# (ipsec.conf) and WireGuard. Port of src/scanners/host/vpn.rs.
#
# One asset per connection. The weakest key exchange a connection accepts decides
# its status, because the other end can always pick it. ipsec.secrets and
# WireGuard files are never opened, and only the settings listed here are kept
# from swanctl.conf.

$script:BoabSwanctlSettings = 'version', 'proposals', 'esp_proposals', 'ah_proposals', 'ppk_id', 'ppk_required'
$script:BoabIpsecSettings = 'ike', 'esp', 'phase2alg', 'ah', 'keyexchange', 'ikev2', 'ppk', 'type', 'authby', 'auto'
# Nested includes, sections and references deeper than this are not followed.
$script:BoabVpnMaxDepth = 16

# --- Key exchange methods ------------------------------------------------------
# Family: 0 classical, 1 post-quantum from before the NIST standards, 2 ML-KEM.
# Strength: classical security in bits, or the ML-KEM parameter set.

$script:BoabVpnMethods = @{}
foreach ($row in @(
        @('DH', 0, 768, 60, 'modp768 dh1'), @('DH', 0, 1024, 80, 'modp1024 modp1024s160 dh2 dh22'), @('DH', 0, 1536, 90, 'modp1536 dh5'),
        @('DH', 0, 2048, 112, 'modp2048 modp2048s224 modp2048s256 dh14 dh23 dh24'), @('DH', 0, 3072, 128, 'modp3072 dh15'),
        @('DH', 0, 4096, 152, 'modp4096 dh16'), @('DH', 0, 6144, 176, 'modp6144 dh17'), @('DH', 0, 8192, 200, 'modp8192 dh18'),
        @('ECDH-P192', 0, 192, 96, 'ecp192 dh25'), @('ECDH-P224', 0, 224, 112, 'ecp224 dh26'), @('ECDH-P256', 0, 256, 128, 'ecp256 ecp_256 dh19'),
        @('ECDH-P384', 0, 384, 192, 'ecp384 ecp_384 dh20'), @('ECDH-P521', 0, 521, 256, 'ecp521 ecp_521 dh21'),
        @('ECDH-brainpoolP224r1', 0, 224, 112, 'ecp224bp dh27'), @('ECDH-brainpoolP256r1', 0, 256, 128, 'ecp256bp dh28'),
        @('ECDH-brainpoolP384r1', 0, 384, 192, 'ecp384bp dh29'), @('ECDH-brainpoolP512r1', 0, 512, 256, 'ecp512bp dh30'),
        @('X25519', 0, 256, 128, 'curve25519 x25519 dh31'), @('X448', 0, 448, 224, 'curve448 x448 dh32'),
        @('ML-KEM-512', 2, $null, 512, 'mlkem512 ml_kem_512'), @('ML-KEM-768', 2, $null, 768, 'mlkem768 ml_kem_768'), @('ML-KEM-1024', 2, $null, 1024, 'mlkem1024 ml_kem_1024'))) {
    foreach ($keyword in $row[4].Split(' ')) { $script:BoabVpnMethods[$keyword] = @{ Name = $row[0]; Family = $row[1]; Bits = $row[2]; Strength = $row[3] } }
}

function Get-BoabVpnMethod {
    # A key exchange keyword, or $null for any other algorithm in a proposal.
    param([string]$Keyword)
    if ($script:BoabVpnMethods.ContainsKey($Keyword)) { return $script:BoabVpnMethods[$Keyword] }
    if ($Keyword -cmatch '^(ntru|newhope|kyber|frodo|bike|hqc)') { return @{ Name = $Keyword; Family = 1; Bits = $null; Strength = 0 } }
    $null
}

function ConvertFrom-BoabVpnProposal {
    # strongSwan writes aes256-sha384-ecp384-ke1_mlkem1024, Libreswan
    # aes256-sha2_512-dh20;addke1=ml_kem_1024. `+` separates alternatives.
    # Family is the best one that every way of completing the proposal includes.
    param([string]$Text)
    $initial = [System.Collections.Generic.List[object]]::new()
    # Additional rounds (RFC 9370). A $null method lets the peer skip the round.
    $additional = [System.Collections.Generic.SortedDictionary[int, object]]::new()
    foreach ($raw in $Text.Split([char[]]'-;')) {
        $token = $raw.Trim().ToLowerInvariant()
        if ($token -cmatch '^(?:addke([1-7])=|ke([1-7])_)(.*)$') {
            $round = [int]"$($Matches[1])$($Matches[2])"
            if (-not $additional.ContainsKey($round)) { $additional[$round] = [System.Collections.Generic.List[object]]::new() }
            foreach ($method in $Matches[3].Split('+')) { $additional[$round].Add((Get-BoabVpnMethod $method.Trim())) }
            continue
        }
        foreach ($method in ($token -creplace '^ke=', '').Split('+')) {
            $found = Get-BoabVpnMethod $method.Trim()
            if ($null -ne $found) { $initial.Add($found) }
        }
    }
    $methods = [System.Collections.Generic.List[object]]::new($initial)
    $family = 0
    foreach ($stage in @(, $initial) + @($additional.Values)) {
        if ($stage.Count -eq 0) { continue }
        $weakest = 2
        foreach ($method in $stage) { $weakest = [Math]::Min($weakest, $(if ($null -eq $method) { 0 } else { $method.Family })) }
        $family = [Math]::Max($family, $weakest)
        if (-not [object]::ReferenceEquals($stage, $initial)) { foreach ($method in $stage) { if ($null -ne $method) { $methods.Add($method) } } }
    }
    @{ Family = $family; Methods = $methods }
}

function Get-BoabVpnWeakest {
    # The weakest method of a family in some proposals: the first of equals, or $null.
    param([object[]]$Proposals, [int]$Family)
    $weakest = $null
    foreach ($proposal in $Proposals) {
        foreach ($method in $proposal.Methods) {
            if ($method.Family -eq $Family -and ($null -eq $weakest -or $method.Strength -lt $weakest.Strength)) { $weakest = $method }
        }
    }
    $weakest
}

# --- Assessment ----------------------------------------------------------------

function Add-BoabVpnConnection {
    # Connection: @{ Name; Location; Format; IkeVersion; Ike; Esp; Ppk }.
    param([hashtable]$Ctx, [hashtable]$Connection)
    $usesDefaults = $Connection.Ike.Count -eq 0
    $proposals = [System.Collections.Generic.List[object]]::new()
    $exchanges = [System.Collections.Generic.List[string]]::new()
    $weakestFamily = 2
    foreach ($text in $Connection.Ike) {
        $proposal = ConvertFrom-BoabVpnProposal $text
        # `default`, or a proposal that leaves the key exchange to the software.
        if ($proposal.Methods.Count -eq 0) { $usesDefaults = $true; continue }
        $proposals.Add($proposal)
        $weakestFamily = [Math]::Min($weakestFamily, $proposal.Family)
        foreach ($method in $proposal.Methods) {
            $name = if ($method.Name -ceq 'DH') { "DH-$($method.Bits)" } else { $method.Name }
            if (-not $exchanges.Contains($name)) { $exchanges.Add($name) }
        }
    }
    if ($usesDefaults) { $weakestFamily = 0 }
    $weakest = @($proposals | Where-Object { $_.Family -eq $weakestFamily })
    $method = Get-BoabVpnWeakest -Proposals $weakest -Family $weakestFamily
    $bits = $null
    switch ($weakestFamily) {
        0 {
            $status = 'vulnerable'
            $algorithm = if ($null -eq $method) { 'ECDH' } else { $method.Name }
            if ($null -ne $method) { $bits = $method.Bits }
            $reason = if (@($proposals | Where-Object { $_.Family -eq 2 }).Count) { 'ML-KEM is offered, but a classical key exchange is still accepted' }
            elseif ($null -eq $method) { 'the built-in default proposals have no post-quantum key exchange' }
            else { 'no post-quantum key exchange configured' }
        }
        1 { $status = 'unknown'; $algorithm = $method.Name; $reason = 'uses a post-quantum key exchange from before the NIST standards' }
        2 {
            $weakestProposal = $weakest | Where-Object { $_.Methods.Contains($method) } | Select-Object -First 1
            $partner = Get-BoabVpnWeakest -Proposals $weakestProposal -Family 0
            if ($null -ne $partner) { $status = 'hybrid'; $algorithm = "$($partner.Name)+$($method.Name)"; $reason = 'every proposal combines a classical key exchange with ML-KEM' }
            else { $status = 'resistant'; $algorithm = $method.Name; $reason = 'every proposal uses ML-KEM' }
        }
    }
    if ($Connection.IkeVersion -ceq 'IKEv1') { $reason += '; IKEv1 has no post-quantum key exchange, so move to IKEv2' }
    if ($Connection.Ppk -ceq 'required') { $reason += '; a post-quantum preshared key is required (RFC 8784)' }
    elseif ($null -ne $Connection.Ppk) { $reason += '; a post-quantum preshared key is used if the peer has one' }
    Add-BoabVpnFinding -Ctx $Ctx -Location $Connection.Location -Name $Connection.Name -Algorithm $algorithm -Status $status -Bits $bits -Extra ([ordered]@{
            protocol                   = 'ipsec'
            connection                 = $Connection.Name
            config_format              = $Connection.Format
            ike_version                = $Connection.IkeVersion
            ike_proposals              = [object[]]$Connection.Ike
            esp_proposals              = [object[]]$Connection.Esp
            key_exchanges              = [object[]]$exchanges.ToArray()
            uses_default_proposals     = $usesDefaults
            post_quantum_preshared_key = $Connection.Ppk
            pqc_reason                 = $reason
        })
}

function Add-BoabVpnFinding {
    param([hashtable]$Ctx, [string]$Location, [string]$Name, [string]$Algorithm, [string]$Status, $Bits, [System.Collections.IDictionary]$Extra)
    Add-BoabHostFinding -Ctx $Ctx -Kind 'vpn_connection' -Location $Location -AssetName "$($Ctx.Host):${Location}:$Name" -Algorithm $Algorithm -Status $Status `
        -Primitive $(if ($Status -ceq 'vulnerable') { 'key_agreement' } else { 'kem' }) -Bits $Bits -Extra $Extra
}

function Add-BoabHostVpnConnections {
    param([hashtable]$Ctx)
    $files = $Ctx.Files
    # Several of these can be links to one file.
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($path in '/etc/swanctl/swanctl.conf', '/etc/strongswan/swanctl/swanctl.conf', '/usr/local/etc/swanctl/swanctl.conf', '/etc/ipsec.conf', '/etc/strongswan/ipsec.conf', '/usr/local/etc/ipsec.conf') {
        if (-not (Test-BoabHostPath -Files $files -Path $path -Type File)) { continue }
        if (-not $seen.Add((Get-BoabHostRealPath -Files $files -Path $path))) { continue }
        $connections = if ($path.EndsWith('/swanctl.conf')) { Get-BoabSwanctlConnections -Files $files -Path $path } else { Get-BoabIpsecConnections -Files $files -Path $path }
        foreach ($connection in $connections) { Add-BoabVpnConnection -Ctx $Ctx -Connection $connection }
    }
    foreach ($file in (Get-BoabHostDirectory -Files $files -Path '/etc/wireguard')) {
        if ($file -cnotmatch '^(.+)\.conf\z') { continue }
        $name = $Matches[1]
        Add-BoabVpnFinding -Ctx $Ctx -Location "/etc/wireguard/$file" -Name $name -Algorithm 'X25519' -Status 'vulnerable' -Bits 256 -Extra ([ordered]@{
                protocol      = 'wireguard'
                connection    = $name
                config_format = 'wireguard'
                key_exchanges = [object[]]@('X25519')
                pqc_reason    = 'WireGuard only has X25519 key exchange; the file holds a private key, so it was not opened to look for a preshared key'
            })
    }
}

function Expand-BoabVpnInclude {
    # Files an `include` names. Relative patterns start at the including file's
    # directory. As in a shell, a wildcard does not match a hidden file.
    param([hashtable]$Files, [string]$From, [string]$Pattern)
    if (-not $Pattern) { return }
    $full = if ($Pattern.StartsWith('/')) { $Pattern } else { $From.Substring(0, $From.LastIndexOf('/') + 1) + $Pattern }
    foreach ($file in (Expand-BoabSshInclude -Files $Files -Pattern $full)) {
        if ($file -ceq $full -or -not $file.Substring($file.LastIndexOf('/') + 1).StartsWith('.')) { $file }
    }
}

function Split-BoabVpnProposals {
    # `!` only stops strongSwan adding its defaults.
    param([AllowNull()][string]$Value)
    foreach ($proposal in "$Value".Split(',')) {
        $trimmed = $proposal.Trim().TrimEnd('!').TrimEnd()
        if ($trimmed) { $trimmed }
    }
}

# --- swanctl.conf --------------------------------------------------------------
# A section is @{ File; Parents; Settings; Sections }. File is the one that opened
# it first, and Parents are the sections it inherits from, as dotted paths.

function New-BoabVpnSection {
    param([string]$File)
    @{
        File     = $File
        Parents  = [System.Collections.Generic.List[string]]::new()
        Settings = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::Ordinal)
        Sections = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    }
}

function Merge-BoabVpnSection {
    # Add what Other has and Section does not.
    param([hashtable]$Section, [hashtable]$Other)
    foreach ($entry in $Other.Settings.GetEnumerator()) { [void]$Section.Settings.TryAdd($entry.Key, $entry.Value) }
    foreach ($entry in $Other.Sections.GetEnumerator()) {
        if (-not $Section.Sections.Contains($entry.Key)) { $Section.Sections[$entry.Key] = New-BoabVpnSection -File $entry.Value.File }
        Merge-BoabVpnSection -Section $Section.Sections[$entry.Key] -Other $entry.Value
    }
}

function Resolve-BoabVpnSection {
    # A copy of the section with everything it inherits filled in.
    param([hashtable]$Section, [hashtable]$Top, [int]$Depth = 0)
    $out = New-BoabVpnSection -File $Section.File
    if ($Depth -gt $script:BoabVpnMaxDepth) {
        Merge-BoabVpnSection -Section $out -Other $Section
        return $out
    }
    foreach ($entry in $Section.Settings.GetEnumerator()) { $out.Settings[$entry.Key] = $entry.Value }
    foreach ($entry in $Section.Sections.GetEnumerator()) { $out.Sections[$entry.Key] = Resolve-BoabVpnSection -Section $entry.Value -Top $Top -Depth ($Depth + 1) }
    foreach ($parent in $Section.Parents) {
        $found = $Top
        foreach ($name in $parent.Split('.')) { $found = if ($null -ne $found -and $found.Sections.Contains($name)) { $found.Sections[$name] } else { $null } }
        if ($null -ne $found) { Merge-BoabVpnSection -Section $out -Other (Resolve-BoabVpnSection -Section $found -Top $Top -Depth ($Depth + 1)) }
    }
    $out
}

function Get-BoabSwanctlConnections {
    param([hashtable]$Files, [string]$Path)
    $top = New-BoabVpnSection
    Read-BoabVpnSettings -Files $Files -Path $Path -Section $top -Depth 0
    if (-not $top.Sections.Contains('connections')) { return }
    $connections = Resolve-BoabVpnSection -Section $top.Sections['connections'] -Top $top
    foreach ($entry in $connections.Sections.GetEnumerator()) {
        # A plain hashtable returns $null for settings that are not there.
        $settings = @{}
        foreach ($setting in $entry.Value.Settings.GetEnumerator()) { $settings[$setting.Key] = $setting.Value }
        $esp = [System.Collections.Generic.List[string]]::new()
        if ($entry.Value.Sections.Contains('children')) {
            foreach ($child in $entry.Value.Sections['children'].Sections.get_Values()) {
                foreach ($key in 'esp_proposals', 'ah_proposals') {
                    $value = $null
                    if (-not $child.Settings.TryGetValue($key, [ref]$value)) { continue }
                    foreach ($proposal in (Split-BoabVpnProposals $value)) { if (-not $esp.Contains($proposal)) { $esp.Add($proposal) } }
                }
            }
        }
        @{
            Name       = [string]$entry.Key
            Location   = $entry.Value.File
            Format     = 'swanctl.conf'
            IkeVersion = $(switch -CaseSensitive ($settings['version']) { '1' { 'IKEv1' } '0' { 'IKEv1 or IKEv2' } default { 'IKEv2' } })
            Ike        = @(Split-BoabVpnProposals $settings['proposals'])
            Esp        = $esp.ToArray()
            Ppk        = $(if ($settings['ppk_required'] -cin 'yes', 'true', 'enabled', '1') { 'required' } elseif ($settings['ppk_id']) { 'optional' } else { $null })
        }
    }
}

function Read-BoabVpnSettings {
    param([hashtable]$Files, [string]$Path, [hashtable]$Section, [int]$Depth)
    if ($Depth -gt $script:BoabVpnMaxDepth) { return }
    $lines = Read-BoabHostLines -Files $Files -Path $Path
    if ($null -eq $lines) { return }
    Read-BoabVpnStatements -Reader @{ Files = $Files; Path = $Path; Text = ($lines -join "`n"); At = 0 } -Section $Section -Depth $Depth
}

function Read-BoabVpnToken {
    # Match a pattern at the reader's position and move past it.
    param([hashtable]$Reader, [regex]$Pattern)
    $match = $Pattern.Match($Reader.Text, $Reader.At)
    if (-not $match.Success) { return '' }
    $Reader.At += $match.Length
    $match.Value
}

# Patterns follow strongSwan's settings_lexer.l. \G pins each to the position.
$script:BoabVpnBlanks = [regex]::new('\G(?:\s+|#[^\n]*)+', 'Compiled')
$script:BoabVpnSpaces = [regex]::new('\G[ \t]+', 'Compiled')
$script:BoabVpnName = [regex]::new('\G[^#{}:,="\s]+', 'Compiled')
$script:BoabVpnValue = [regex]::new('\G(?:[^#}"\n]+|"(?:[^"\\]|\\[\s\S])*"?)*', 'Compiled')
$script:BoabVpnValueWord = [regex]::new('"((?:[^"\\]|\\[\s\S])*)"?|[^"\s]+', 'Compiled')

function Read-BoabVpnValue {
    # Words and quoted strings up to the end of the line, `#` or `}`.
    param([hashtable]$Reader)
    $words = foreach ($word in $script:BoabVpnValueWord.Matches((Read-BoabVpnToken $Reader $script:BoabVpnValue))) {
        if (-not $word.Value.StartsWith('"')) { $word.Value; continue }
        [regex]::Replace($word.Groups[1].Value, '\\([\s\S])', { param($m) switch -CaseSensitive ($m.Groups[1].Value) { 'n' { "`n" } 'r' { "`r" } 't' { "`t" } "`n" { '' } default { $_ } } })
    }
    @($words) -join ' '
}

function Read-BoabVpnStatements {
    # Statements up to the `}` that closes the section, or the end of the file.
    param([hashtable]$Reader, [hashtable]$Section, [int]$Depth)
    $take = {
        param([char]$Character)
        if ($Reader.At -ge $Reader.Text.Length -or $Reader.Text[$Reader.At] -cne $Character) { return $false }
        $Reader.At++
        $true
    }
    while ($true) {
        [void](Read-BoabVpnToken $Reader $script:BoabVpnBlanks)
        $name = Read-BoabVpnToken $Reader $script:BoabVpnName
        if (-not $name) {
            if ($Reader.At -ge $Reader.Text.Length) { return }
            $Reader.At++
            if ($Reader.Text[$Reader.At - 1] -ceq [char]'}') { return }
            continue
        }
        $blank = Read-BoabVpnToken $Reader $script:BoabVpnSpaces
        if ($name -ceq 'include' -and $blank -and -not ($Reader.At -lt $Reader.Text.Length -and $Reader.Text[$Reader.At] -ceq [char]'=')) {
            foreach ($file in (Expand-BoabVpnInclude -Files $Reader.Files -From $Reader.Path -Pattern (Read-BoabVpnValue $Reader))) {
                Read-BoabVpnSettings -Files $Reader.Files -Path $file -Section $Section -Depth ($Depth + 1)
            }
            continue
        }
        [void](Read-BoabVpnToken $Reader $script:BoabVpnBlanks)
        if (. $take '=') {
            $value = Read-BoabVpnValue $Reader
            if ($script:BoabSwanctlSettings -ccontains $name) { $Section.Settings[$name] = $value }
            continue
        }
        $parents = [System.Collections.Generic.List[string]]::new()
        if (. $take ':') {
            do {
                [void](Read-BoabVpnToken $Reader $script:BoabVpnBlanks)
                $parents.Add((Read-BoabVpnToken $Reader $script:BoabVpnName))
                [void](Read-BoabVpnToken $Reader $script:BoabVpnBlanks)
            } while (. $take ',')
        }
        if (-not (. $take '{')) { continue }
        if (-not $Section.Sections.Contains($name)) { $Section.Sections[$name] = New-BoabVpnSection -File (Format-BoabHostPath $Reader.Path) }
        $inner = $Section.Sections[$name]
        $inner.Parents.AddRange($parents)
        if ($Depth -ge $script:BoabVpnMaxDepth) { return }
        Read-BoabVpnStatements -Reader $Reader -Section $inner -Depth ($Depth + 1)
    }
}

# --- ipsec.conf ----------------------------------------------------------------

function Get-BoabIpsecConnections {
    param([hashtable]$Files, [string]$Path)
    # Name to @{ File; Also; Settings }, in file order.
    $conns = [System.Collections.Specialized.OrderedDictionary]::new([System.StringComparer]::Ordinal)
    Read-BoabIpsecFile -Files $Files -Path $Path -Conns $conns -Depth 0
    # A conn that others include and that never starts by itself is a template.
    $templates = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($conn in $conns.get_Values()) {
        foreach ($name in $conn.Also) { if ($conns.Contains($name) -and -not $conns[$name].Settings.ContainsKey('auto')) { [void]$templates.Add($name) } }
    }
    foreach ($name in @($conns.get_Keys())) {
        if ($name -ceq '%default' -or $templates.Contains($name)) { continue }
        $settings = @{}
        foreach ($key in $script:BoabIpsecSettings) {
            $value = Get-BoabIpsecSetting -Conns $conns -Name $name -Key $key
            if ($null -eq $value) { $value = Get-BoabIpsecSetting -Conns $conns -Name '%default' -Key $key }
            $settings[$key] = $value
        }
        # These never negotiate keys.
        if ($settings['type'] -cin 'passthrough', 'pass', 'drop', 'reject' -or $settings['authby'] -ceq 'never') { continue }
        @{
            Name       = $name
            Location   = $conns[$name].File
            Format     = 'ipsec.conf'
            IkeVersion = $(if ($settings['keyexchange'] -ceq 'ikev1' -or $settings['ikev2'] -cin 'no', 'never') { 'IKEv1' }
                elseif ($settings['keyexchange'] -ceq 'ikev2' -or $settings['ikev2'] -cin 'insist', 'yes') { 'IKEv2' } else { $null })
            Ike        = @(Split-BoabVpnProposals $settings['ike'])
            Esp        = @(Split-BoabVpnProposals ($settings['esp'] ?? $settings['phase2alg'] ?? $settings['ah']))
            Ppk        = $(if ($settings['ppk'] -ceq 'insist') { 'required' } elseif ($settings['ppk'] -cin 'yes', 'propose', 'permit') { 'optional' } else { $null })
        }
    }
}

function Get-BoabIpsecSetting {
    # A setting of a conn, or of the conns it includes with `also`.
    param([System.Collections.IDictionary]$Conns, [string]$Name, [string]$Key, [int]$Depth = 0)
    if (-not $Conns.Contains($Name)) { return $null }
    $conn = $Conns[$Name]
    if ($conn.Settings.ContainsKey($Key)) { return $conn.Settings[$Key] }
    if ($Depth -gt $script:BoabVpnMaxDepth) { return $null }
    foreach ($other in $conn.Also) {
        $value = Get-BoabIpsecSetting -Conns $Conns -Name $other -Key $Key -Depth ($Depth + 1)
        if ($null -ne $value) { return $value }
    }
    $null
}

function Read-BoabIpsecFile {
    param([hashtable]$Files, [string]$Path, [System.Collections.IDictionary]$Conns, [int]$Depth)
    if ($Depth -gt $script:BoabVpnMaxDepth) { return }
    $lines = Read-BoabHostLines -Files $Files -Path $Path
    if ($null -eq $lines) { return }
    # `config setup` and `ca` sections have no conn.
    $current = $null
    foreach ($raw in $lines) {
        # A comment starts the line or follows a blank.
        $line = ($raw -creplace '(^|[ \t])#.*$', '').Trim()
        $eq = $line.IndexOf('=')
        if ($eq -ge 0) {
            if ($null -eq $current) { continue }
            $key = $line.Substring(0, $eq).Trim().ToLowerInvariant()
            $value = $line.Substring($eq + 1).Trim().Trim('"').Trim()
            if ($key -ceq 'also') { $current.Also.Add($value) }
            elseif ($script:BoabIpsecSettings -ccontains $key) { $current.Settings[$key] = $value }
            continue
        }
        $words = @($line -split '\s+' | Where-Object { $_ })
        if ($words.Count -eq 0) { continue }
        if ($words[0] -cin 'config', 'ca') { $current = $null }
        elseif ($words.Count -lt 2) { continue }
        elseif ($words[0] -ceq 'conn') {
            if (-not $Conns.Contains($words[1])) { $Conns[$words[1]] = @{ File = (Format-BoabHostPath $Path); Also = [System.Collections.Generic.List[string]]::new(); Settings = @{} } }
            $current = $Conns[$words[1]]
        }
        elseif ($words[0] -ceq 'include') {
            foreach ($file in (Expand-BoabVpnInclude -Files $Files -From $Path -Pattern $words[1].Trim('"'))) {
                Read-BoabIpsecFile -Files $Files -Path $file -Conns $Conns -Depth ($Depth + 1)
            }
        }
    }
}
