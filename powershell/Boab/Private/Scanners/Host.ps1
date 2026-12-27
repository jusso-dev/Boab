# Host crypto scanner. Port of src/scanners/host.rs: SSH host keys, user keys
# (authorized_keys), sshd algorithm lists, the RHEL/Fedora crypto policy, OpenSSL
# configuration and VPN connections (Vpn.ps1).
#
# Private SSH host keys are recognised by name and never opened. Key comments and
# authorized_keys options are never recorded.
#
# Files are addressed by their path on the scanned host (`/etc/ssh/sshd_config`).
# Symlinks are resolved inside the root, so a mounted image is never mixed with
# the scanning machine's own files.

$script:BoabMaxHostFileBytes = 33554432

# ----------------------------------------------------------------------------
# Files under the scanned root
# ----------------------------------------------------------------------------

function Split-BoabHostPath {
    param([AllowEmptyString()][string]$Path)
    [char[]]$separators = if ($IsWindows) { @('/', '\') } else { @('/') }
    , [string[]]@($Path.Split($separators, [System.StringSplitOptions]::RemoveEmptyEntries) | Where-Object { $_ -ne '.' })
}

function Format-BoabHostPath {
    # Normalise '.' and '..' for display.
    param([string]$Path)
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($part in (Split-BoabHostPath $Path)) {
        if ($part -ne '..') { $parts.Add($part) }
        elseif ($parts.Count -gt 0) { $parts.RemoveAt($parts.Count - 1) }
    }
    '/' + ($parts -join '/')
}

function Resolve-BoabHostFile {
    # The real path inside the root. Throws when missing or unreachable.
    param([hashtable]$Files, [string]$Path)
    $pending = [System.Collections.Generic.LinkedList[string]]::new([string[]](Split-BoabHostPath $Path))
    $current = [System.Collections.Generic.List[string]]::new()
    $hops = 0
    while ($pending.Count -gt 0) {
        $part = $pending.First.Value
        $pending.RemoveFirst()
        if ($part -eq '..') {
            if ($current.Count -gt 0) { $current.RemoveAt($current.Count - 1) }
            continue
        }
        $candidate = [System.IO.Path]::Combine([string[]](@($Files.Root) + $current.ToArray() + @($part)))
        $attributes = [System.IO.File]::GetAttributes($candidate)
        $target = if ($attributes -band [System.IO.FileAttributes]::ReparsePoint) { [System.IO.FileInfo]::new($candidate).LinkTarget } else { $null }
        if ($null -eq $target) {
            $current.Add($part)
            continue
        }
        $hops++
        if ($hops -gt 40) { throw [System.IO.IOException]::new('too many levels of symbolic links') }
        if ([System.IO.Path]::IsPathRooted($target)) {
            $current.Clear()
            $target = $target.Substring([System.IO.Path]::GetPathRoot($target).Length)
        }
        $parts = Split-BoabHostPath $target
        for ($i = $parts.Count - 1; $i -ge 0; $i--) { [void]$pending.AddFirst($parts[$i]) }
    }
    [System.IO.Path]::Combine([string[]](@($Files.Root) + $current.ToArray()))
}

function Invoke-BoabHostFile {
    # Run a file operation on the resolved path. Missing paths give $null; other
    # failures are recorded in Files.Errors.
    param([hashtable]$Files, [string]$Path, [scriptblock]$Read)
    try {
        $real = Resolve-BoabHostFile -Files $Files -Path $Path
        return (& $Read $real)
    }
    catch {
        $cause = $_.Exception
        while ($cause -is [System.Management.Automation.RuntimeException] -and $null -ne $cause.InnerException) { $cause = $cause.InnerException }
        if ($cause -is [System.IO.FileNotFoundException] -or $cause -is [System.IO.DirectoryNotFoundException]) { return $null }
        $reason = if ($cause -is [System.Text.DecoderFallbackException]) { 'not valid UTF-8' } else { Get-BoabIoErrorText -Exception $cause }
        $message = '{0}: {1}' -f (Format-BoabHostPath $Path), $reason
        if (-not $Files.Errors.Contains($message)) { $Files.Errors.Add($message) }
        return $null
    }
}

function Test-BoabHostPath {
    param([hashtable]$Files, [string]$Path, [ValidateSet('Any', 'File', 'Directory')][string]$Type = 'Any')
    $attributes = Invoke-BoabHostFile -Files $Files -Path $Path -Read { param($real) [System.IO.File]::GetAttributes($real) }
    if ($null -eq $attributes) { return $false }
    $isDirectory = [bool]($attributes -band [System.IO.FileAttributes]::Directory)
    ($Type -eq 'Any') -or ($isDirectory -eq ($Type -eq 'Directory'))
}

function Get-BoabHostRealPath {
    param([hashtable]$Files, [string]$Path)
    Invoke-BoabHostFile -Files $Files -Path $Path -Read { param($real) $real }
}

function Read-BoabHostText {
    # File text, or $null when missing or unreadable. -Lenient accepts any encoding.
    param([hashtable]$Files, [string]$Path, [switch]$Lenient)
    $strict = -not $Lenient
    Invoke-BoabHostFile -Files $Files -Path $Path -Read {
        param($real)
        if ([System.IO.File]::GetAttributes($real) -band [System.IO.FileAttributes]::Directory) { throw [System.IO.IOException]::new('not a regular file') }
        if ([System.IO.FileInfo]::new($real).Length -gt $script:BoabMaxHostFileBytes) {
            throw [System.IO.IOException]::new("file exceeds $script:BoabMaxHostFileBytes byte limit")
        }
        [System.Text.UTF8Encoding]::new($false, $strict).GetString([System.IO.File]::ReadAllBytes($real))
    }
}

function Read-BoabHostLines {
    param([hashtable]$Files, [string]$Path)
    $text = Read-BoabHostText -Files $Files -Path $Path
    if ($null -eq $text) { return $null }
    , [string[]]@($text.Split("`n") | ForEach-Object { $_.Trim() })
}

function Get-BoabHostDirectory {
    # Entry names, sorted. Empty when the directory is missing or unreadable.
    param([hashtable]$Files, [string]$Path)
    $names = Invoke-BoabHostFile -Files $Files -Path $Path -Read {
        param($real)
        $options = [System.IO.EnumerationOptions]::new()
        $options.AttributesToSkip = 0
        $options.IgnoreInaccessible = $false
        $found = [string[]]@([System.IO.Directory]::EnumerateFileSystemEntries($real, '*', $options) | ForEach-Object { [System.IO.Path]::GetFileName($_) })
        [Array]::Sort($found, [System.StringComparer]::Ordinal)
        , $found
    }
    if ($null -eq $names) { return , [string[]]@() }
    , [string[]]@($names)
}

# ----------------------------------------------------------------------------
# sshd_config
# ----------------------------------------------------------------------------

function Remove-BoabHostComment {
    param([AllowEmptyString()][string]$Line)
    $hash = $Line.IndexOf('#')
    if ($hash -ge 0) { $Line = $Line.Substring(0, $hash) }
    $Line.Trim()
}

function Split-BoabSshLine {
    # `Key value` or `Key=value` as @(lower-case key, value), or $null.
    param([AllowEmptyString()][string]$Line)
    if ((Remove-BoabHostComment $Line) -notmatch '^([^\s=]+)[\s=]+(.*)$') { return $null }
    , @($Matches[1].ToLowerInvariant(), $Matches[2].Trim().Trim('"'))
}

function Read-BoabSshConfig {
    # Fills Config.Directives (first value wins, as in sshd), HostKeys and Visited.
    param([hashtable]$Files, [hashtable]$Config, [string]$Path, [int]$Depth = 0)
    if ($Depth -gt 16) { return }
    $real = Get-BoabHostRealPath -Files $Files -Path $Path
    if ($null -eq $real -or -not $Config.Visited.Add($real)) { return }
    $lines = Read-BoabHostLines -Files $Files -Path $Path
    if ($null -eq $lines) { return }
    $inMatch = $false
    foreach ($line in $lines) {
        $entry = Split-BoabSshLine $line
        if ($null -eq $entry) { continue }
        $key, $value = $entry
        if ($key -ceq 'match') {
            # Conditional block: its settings do not apply globally.
            $inMatch = $value -ine 'all'
            continue
        }
        if ($inMatch) { continue }
        if ($key -ceq 'include') {
            foreach ($pattern in ($value -split '\s+' | Where-Object { $_ })) {
                foreach ($included in (Expand-BoabSshInclude -Files $Files -Pattern $pattern)) {
                    Read-BoabSshConfig -Files $Files -Config $Config -Path $included -Depth ($Depth + 1)
                }
            }
        }
        elseif ($key -ceq 'hostkey') { $Config.HostKeys.Add($value) }
        elseif (-not $Config.Directives.ContainsKey($key)) { $Config.Directives[$key] = @($value, (Format-BoabHostPath $Path)) }
    }
}

function Expand-BoabSshInclude {
    # Relative patterns are under /etc/ssh. Wildcards work in the last component.
    param([hashtable]$Files, [string]$Pattern)
    $full = if ($Pattern.StartsWith('/')) { $Pattern } else { "/etc/ssh/$Pattern" }
    $slash = $full.LastIndexOf('/')
    $file = $full.Substring($slash + 1)
    if ($file.IndexOfAny([char[]]'*?') -lt 0) { return $full }
    $directory = $full.Substring(0, $slash + 1)
    $rx = '^' + [regex]::Escape($file).Replace('\*', '.*').Replace('\?', '.') + '\z'
    foreach ($name in (Get-BoabHostDirectory -Files $Files -Path $directory)) {
        if ($name -cmatch $rx) { $directory + $name }
    }
}

# ----------------------------------------------------------------------------
# SSH keys and algorithm names
# ----------------------------------------------------------------------------

function Get-BoabSshPqSignature {
    param([string]$Name)
    if ($Name.Contains('mldsa') -or $Name.Contains('ml-dsa')) {
        foreach ($size in '44', '65', '87') { if ($Name.Contains($size)) { return "ML-DSA-$size" } }
        return 'ML-DSA'
    }
    if ($Name.Contains('slhdsa') -or $Name.Contains('slh-dsa')) { return 'SLH-DSA' }
    $null
}

function Get-BoabSshKeyAlgorithm {
    # Canonical name, then PQC status, for a public key type.
    param([string]$KeyType)
    $type = ($KeyType -creplace '-cert-v01@openssh\.com$', '').ToLowerInvariant()
    $pq = Get-BoabSshPqSignature $type
    if ($null -ne $pq) { return $pq, 'resistant' }
    $name = switch -Regex ($type) {
        '^ssh-rsa$' { 'RSA'; break }
        '^ssh-dss$' { 'DSA'; break }
        '^(sk-)?ssh-ed25519(@openssh\.com)?$' { 'Ed25519'; break }
        '^ssh-ed448$' { 'Ed448'; break }
        'ecdsa-sha2.*nistp256' { 'ECDSA-P256'; break }
        'ecdsa-sha2.*nistp384' { 'ECDSA-P384'; break }
        'ecdsa-sha2.*nistp521' { 'ECDSA-P521'; break }
        'ecdsa-sha2' { 'ECDSA'; break }
    }
    if ($null -eq $name) { return 'unknown', 'unknown' }
    $name, 'vulnerable'
}

function ConvertFrom-BoabSshPublicKey {
    # Parse `type base64 [comment]` as @{ Type; Bits; Fingerprint }, or $null.
    param([string]$Line)
    $parts = @($Line.Trim() -split '\s+')
    if ($parts.Count -lt 2) { return $null }
    try { $blob = [System.Convert]::FromBase64String($parts[1]) } catch { return $null }
    $state = @{ Offset = 0 }
    $next = {
        # The next length-prefixed string, or $null when the blob is cut short.
        if ($blob.Length - $state.Offset -lt 4) { return $null }
        $length = 0L
        for ($i = 0; $i -lt 4; $i++) { $length = ($length -shl 8) -bor $blob[$state.Offset + $i] }
        if ($length -gt $blob.Length - $state.Offset - 4) { return $null }
        $value = [byte[]]::new([int]$length)
        [Array]::Copy($blob, $state.Offset + 4, $value, 0, [int]$length)
        $state.Offset += 4 + [int]$length
        , $value
    }
    $mpintBits = {
        $value = & $next
        if ($null -eq $value) { return $null }
        $first = 0
        while ($first -lt $value.Length -and $value[$first] -eq 0) { $first++ }
        if ($first -eq $value.Length) { return 0L }
        [long](($value.Length - $first - 1) * 8 + [Math]::Floor([Math]::Log2($value[$first])) + 1)
    }
    $type = $parts[0]
    $declared = & $next
    if ($null -eq $declared -or [System.Text.Encoding]::UTF8.GetString($declared) -cne $type) { return $null }
    $base = $type -creplace '-cert-v01@openssh\.com$', ''
    if ($base -cne $type -and $null -eq (& $next)) { return $null } # nonce
    $bits = $null
    switch -Regex -CaseSensitive ($base) {
        '^ssh-rsa$' {
            if ($null -eq (& $next)) { return $null } # e
            $bits = & $mpintBits
            if ($null -eq $bits) { return $null }
            break
        }
        '^ssh-dss$' {
            $bits = & $mpintBits
            if ($null -eq $bits) { return $null }
            break
        }
        '^(sk-)?ssh-ed25519(@openssh\.com)?$' { $bits = 256L; break }
        '^ssh-ed448$' { $bits = 456L; break }
        '^(sk-)?ecdsa-sha2-' {
            $curve = & $next
            if ($null -eq $curve) { return $null }
            $bits = switch -CaseSensitive ([System.Text.Encoding]::UTF8.GetString($curve)) { 'nistp256' { 256L } 'nistp384' { 384L } 'nistp521' { 521L } default { $null } }
            break
        }
    }
    @{
        Type        = $type
        Bits        = $bits
        Fingerprint = 'SHA256:' + [System.Convert]::ToBase64String([System.Security.Cryptography.SHA256]::HashData($blob)).TrimEnd('=')
    }
}

function Split-BoabSshKeyOptions {
    # @(options[], rest of line), or $null. Spaces and commas inside double quotes
    # belong to the option.
    param([string]$Line)
    $options = [System.Collections.Generic.List[string]]::new()
    $start = 0; $quoted = $false; $escaped = $false
    for ($i = 0; $i -lt $Line.Length; $i++) {
        $c = $Line[$i]
        if ($c -eq '"' -and -not $escaped) { $quoted = -not $quoted }
        elseif ($c -eq ',' -and -not $quoted) { $options.Add($Line.Substring($start, $i - $start)); $start = $i + 1 }
        elseif ([char]::IsWhiteSpace($c) -and -not $quoted) {
            $options.Add($Line.Substring($start, $i - $start))
            return , @($options, $Line.Substring($i).TrimStart())
        }
        $escaped = ($c -eq '\') -and -not $escaped
    }
    $null
}

function Get-BoabSshAlgorithm {
    # classify_ssh_algorithm: @(name, status, primitive, bits), or $null for
    # pseudo-algorithms such as ext-info-c and kex-strict-*.
    param([string]$Directive, [string]$Name)
    $n = $Name.ToLowerInvariant()
    $hit = $null
    switch -CaseSensitive ($Directive) {
        'HostKeyAlgorithms' {
            $n = $n -creplace '-cert-v01@openssh\.com$', '' -creplace '^(sk-)+', ''
            $pq = Get-BoabSshPqSignature $n
            if ($null -ne $pq) { return , @($pq, 'resistant', 'signature', $null) }
            $hit = switch -Regex ($n) {
                '^ssh-rsa$' { , @('RSA-SHA-1', $null); break }
                '^rsa-sha2-(256|512)$' { , @('RSA', $null); break }
                '^ssh-dss$' { , @('DSA', 1024L); break }
                '^ssh-ed25519(@openssh\.com)?$' { , @('Ed25519', 256L); break }
                '^ssh-ed448$' { , @('Ed448', 456L); break }
                '^ecdsa-sha2-nistp256' { , @('ECDSA-P256', 256L); break }
                '^ecdsa-sha2-nistp384' { , @('ECDSA-P384', 384L); break }
                '^ecdsa-sha2-nistp521' { , @('ECDSA-P521', 521L); break }
            }
            if ($null -eq $hit) { return , @('unknown', 'unknown', 'signature', $null) }
            return , @($hit[0], 'vulnerable', 'signature', $hit[1])
        }
        'KexAlgorithms' {
            if ($n -cin @('ext-info-c', 'ext-info-s') -or $n.StartsWith('kex-strict-')) { return $null }
            $hit = switch -Regex ($n) {
                '^curve25519-sha256(@libssh\.org)?$' { , @('X25519', 256L); break }
                '^curve448-sha512$' { , @('X448', 448L); break }
                '^ecdh-sha2-nistp256$' { , @('ECDH-P256', 256L); break }
                '^ecdh-sha2-nistp384$' { , @('ECDH-P384', 384L); break }
                '^ecdh-sha2-nistp521$' { , @('ECDH-P521', 521L); break }
                '^diffie-hellman-group1-sha1$' { , @('DH-SHA-1', 1024L); break }
                '^diffie-hellman-group14-sha1$' { , @('DH-SHA-1', 2048L); break }
                '^diffie-hellman-group-exchange-sha1$' { , @('DH-SHA-1', $null); break }
                '^diffie-hellman-group14-sha256$' { , @('DH', 2048L); break }
                '^diffie-hellman-group15-sha512$' { , @('DH', 3072L); break }
                '^diffie-hellman-group16-sha512$' { , @('DH', 4096L); break }
                '^diffie-hellman-group17-sha512$' { , @('DH', 6144L); break }
                '^diffie-hellman-group18-sha512$' { , @('DH', 8192L); break }
                '^diffie-hellman-group-exchange-sha256$' { , @('DH', $null); break }
            }
            if ($null -ne $hit) { return , @($hit[0], 'vulnerable', 'key_agreement', $hit[1]) }
            $hit = switch -Regex ($n) {
                '^sntrup761x25519' { , @('sntrup761x25519', 'hybrid'); break }
                '^mlkem768x25519' { , @('X25519MLKEM768', 'hybrid'); break }
                '^mlkem768nistp256' { , @('SecP256r1MLKEM768', 'hybrid'); break }
                '^mlkem1024nistp384' { , @('SecP384r1MLKEM1024', 'hybrid'); break }
                '^mlkem512' { , @('ML-KEM-512', 'hybrid'); break }
                '^x-?wing' { , @('X-Wing', 'hybrid'); break }
                'ml-kem-1024|mlkem1024' { , @('ML-KEM-1024', 'resistant'); break }
                'ml-kem-768|mlkem768' { , @('ML-KEM-768', 'resistant'); break }
                'ml-kem-512' { , @('ML-KEM-512', 'resistant'); break }
            }
            if ($null -eq $hit) { return , @('unknown', 'unknown', 'key_agreement', $null) }
            return , @($hit[0], $hit[1], 'kem', $null)
        }
        'Ciphers' {
            $hit = switch -Regex ($n) {
                '^aes(128|192|256)-(ctr|cbc)$' { , @(('AES-{0}-{1}' -f $Matches[1], $Matches[2].ToUpperInvariant()), 'symmetric_ok', 'block_cipher', [long]$Matches[1]); break }
                '^aes(128|256)-gcm@openssh\.com$' { , @(('AES-{0}-GCM' -f $Matches[1]), 'symmetric_ok', 'block_cipher', [long]$Matches[1]); break }
                '^rijndael-cbc@lysator\.liu\.se$' { , @('AES-256-CBC', 'symmetric_ok', 'block_cipher', 256L); break }
                '^chacha20-poly1305@openssh\.com$' { , @('ChaCha20-Poly1305', 'symmetric_ok', 'stream_cipher', 256L); break }
                '^3des-cbc$' { , @('3DES', 'vulnerable', 'block_cipher', 168L); break }
                '^blowfish-cbc$' { , @('Blowfish', 'vulnerable', 'block_cipher', 128L); break }
                '^cast128-cbc$' { , @('CAST-128', 'vulnerable', 'block_cipher', 128L); break }
                '^arcfour' { , @('RC4', 'vulnerable', 'stream_cipher', $null); break }
                '^none$' { , @('none', 'vulnerable', 'block_cipher', $null); break }
                default { , @('unknown', 'unknown', 'block_cipher', $null) }
            }
            return , $hit
        }
        'MACs' {
            $hit = switch -Regex ($n -creplace '-etm@openssh\.com$', '') {
                '^hmac-sha2-(256|512)$' { , @("HMAC-SHA$($Matches[1])", 'symmetric_ok', 'mac', [long]$Matches[1]); break }
                '^hmac-sha1(-96)?$' { , @('HMAC-SHA1', 'vulnerable', 'mac', 160L); break }
                '^hmac-md5(-96)?$' { , @('HMAC-MD5', 'vulnerable', 'mac', 128L); break }
                '^umac-128(@openssh\.com)?$' { , @('UMAC-128', 'symmetric_ok', 'mac', 128L); break }
                '^umac-64(@openssh\.com)?$' { , @('UMAC-64', 'unknown', 'mac', 64L); break }
                default { , @('unknown', 'unknown', 'mac', $null) }
            }
            return , $hit
        }
    }
    $null
}

# ----------------------------------------------------------------------------
# Findings
# ----------------------------------------------------------------------------

function New-BoabHostAssetFinding {
    # HostAsset::into_finding.
    param(
        [string]$ScanId, [string]$SourceType, [string]$Kind, [string]$HostLabel, [string]$Location, [string]$AssetName,
        [string]$Algorithm, [string]$Status, $Primitive, $Bits, [System.Collections.IDictionary]$Extra, [string]$Confidence = 'high'
    )
    $params = [ordered]@{ kind = $Kind; host = $HostLabel; location = $Location }
    if ($null -ne $Primitive) { $params['primitive'] = $Primitive }
    if ($null -ne $Bits) { $params['key_size_bits'] = $Bits }
    foreach ($key in $Extra.Keys) { if (-not $params.Contains($key)) { $params[$key] = $Extra[$key] } }
    $params['asset_key'] = Get-BoabHostCryptoDedupKey -Kind $Kind -AlgorithmName $Algorithm -Params $params
    New-BoabFinding -ScanId $ScanId -SourceType $SourceType -SourceLocation "${HostLabel}:$Location" -Confidence $Confidence -Evidence ([ordered]@{
            kind           = $Kind
            asset_name     = $AssetName
            algorithm_name = $Algorithm
            pqc_status     = $Status
            target         = $Location
            parameter_set  = $params
        })
}

function Add-BoabHostFinding {
    param([hashtable]$Ctx, [string]$Kind, [string]$Location, [string]$AssetName, [string]$Algorithm, [string]$Status, $Primitive, $Bits, [System.Collections.IDictionary]$Extra)
    $Ctx.Scan.findings.Add((New-BoabHostAssetFinding -ScanId $Ctx.Scan.id -SourceType 'host' -Kind $Kind -HostLabel $Ctx.Host -Location $Location `
                -AssetName $AssetName -Algorithm $Algorithm -Status $Status -Primitive $Primitive -Bits $Bits -Extra $Extra))
}

function Add-BoabSshHostKey {
    param([hashtable]$Ctx, [string]$Location, [string]$Type, $Bits, $Fingerprint, [bool]$PrivatePresent)
    $algorithm, $status = Get-BoabSshKeyAlgorithm $Type
    $extra = [ordered]@{ ssh_key_type = $Type }
    if ($null -ne $Fingerprint) { $extra['fingerprint_sha256'] = $Fingerprint }
    $extra['public_key_available'] = $null -ne $Fingerprint
    $extra['private_key_present'] = $PrivatePresent
    $extra['certificate'] = $Type.EndsWith('-cert-v01@openssh.com', [System.StringComparison]::Ordinal)
    Add-BoabHostFinding -Ctx $Ctx -Kind 'ssh_host_key' -Location $Location -AssetName "$($Ctx.Host):$Location" -Algorithm $algorithm -Status $status -Primitive 'signature' -Bits $Bits -Extra $extra
}

function Add-BoabSshHostKeys {
    param([hashtable]$Ctx, [hashtable]$Ssh)
    # Private key files are identified by name from the directory listing only.
    $private = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    $public = [System.Collections.Generic.SortedSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($name in (Get-BoabHostDirectory -Files $Ctx.Files -Path '/etc/ssh')) {
        if (-not $name.StartsWith('ssh_host_', [System.StringComparison]::Ordinal)) { continue }
        if ($name -cmatch '_key(-cert)?\.pub$') { [void]$public.Add("/etc/ssh/$name") }
        elseif ($name.EndsWith('_key', [System.StringComparison]::Ordinal)) { [void]$private.Add("/etc/ssh/$name") }
    }
    foreach ($hostKey in $Ssh.HostKeys) {
        $path = Format-BoabHostPath $hostKey
        if (Test-BoabHostPath -Files $Ctx.Files -Path "$path.pub" -Type File) { [void]$public.Add("$path.pub") }
        if (Test-BoabHostPath -Files $Ctx.Files -Path $path) { [void]$private.Add($path) }
    }
    # Only a public key that was read and parsed stands in for its private key file.
    $parsed = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($path in $public) {
        $lines = Read-BoabHostLines -Files $Ctx.Files -Path $path
        if ($null -eq $lines) { continue }
        $line = $lines | Where-Object { $_.Length -gt 0 -and -not $_.StartsWith('#') } | Select-Object -First 1
        $key = if ($line) { ConvertFrom-BoabSshPublicKey $line } else { $null }
        if ($null -eq $key) {
            Write-Warning "$path is not a readable SSH public key"
            continue
        }
        $privatePath = $path.Substring(0, $path.Length - 4)
        $present = -not $privatePath.EndsWith('-cert', [System.StringComparison]::Ordinal) -and (Test-BoabHostPath -Files $Ctx.Files -Path $privatePath)
        Add-BoabSshHostKey -Ctx $Ctx -Location $path -Type $key.Type -Bits $key.Bits -Fingerprint $key.Fingerprint -PrivatePresent $present
        [void]$parsed.Add($path)
    }
    # No readable `.pub`: record the algorithm the file name implies, without opening the file.
    foreach ($path in $private) {
        if ($parsed.Contains("$path.pub") -or $path -cnotmatch '/ssh_host_([^/]*)_key$') { continue }
        $implied = switch -CaseSensitive -Regex ($Matches[1]) {
            '^rsa$' { , @('ssh-rsa', $null); break }
            '^dsa$' { , @('ssh-dss', 1024L); break } # OpenSSH only generates 1024-bit DSA host keys
            '^ecdsa$' { , @('ecdsa-sha2', $null); break }
            '^ed25519$' { , @('ssh-ed25519', 256L); break }
            '^ed448$' { , @('ssh-ed448', 456L); break }
            '^ml-?dsa-?(44|65|87)$' { , @("ssh-mldsa$($Matches[1])", $null); break }
        }
        if ($null -ne $implied) { Add-BoabSshHostKey -Ctx $Ctx -Location $path -Type $implied[0] -Bits $implied[1] -Fingerprint $null -PrivatePresent $true }
    }
}

function Get-BoabHostAccounts {
    # /etc/passwd entries, then home directories on disk for accounts from a
    # directory service.
    param([hashtable]$Files)
    $accounts = [System.Collections.Generic.List[object]]::new()
    foreach ($line in (Read-BoabHostLines -Files $Files -Path '/etc/passwd')) {
        if (-not $line -or $line[0] -in '#', '+', '-') { continue }
        $f = $line.Split(':')
        if ($f.Count -ge 6 -and $f[5].StartsWith('/')) { $accounts.Add(@{ Name = $f[0]; Uid = $f[2]; Home = $f[5] }) }
    }
    $found = [System.Collections.Generic.List[object]]::new()
    $found.Add(@('root', '/root'))
    foreach ($parent in '/home', '/Users') {
        foreach ($name in (Get-BoabHostDirectory -Files $Files -Path $parent)) { $found.Add(@($name, "$parent/$name")) }
    }
    foreach ($entry in $found) {
        $name, $homeDir = $entry
        $known = $false
        foreach ($a in $accounts) { if ($a.Name -ceq $name -or $a.Home.TrimEnd('/') -ceq $homeDir) { $known = $true; break } }
        if (-not $known) { $accounts.Add(@{ Name = $name; Uid = $null; Home = $homeDir }) }
    }
    , $accounts
}

function Expand-BoabAuthorizedKeysPath {
    # Expand the tokens sshd accepts. $null when one has no value for this account.
    param([string]$Pattern, [hashtable]$Account)
    $sb = [System.Text.StringBuilder]::new()
    for ($i = 0; $i -lt $Pattern.Length; $i++) {
        if ($Pattern[$i] -ne '%') { [void]$sb.Append($Pattern[$i]); continue }
        $i++
        if ($i -ge $Pattern.Length) { return $null }
        $value = switch -CaseSensitive ([string]$Pattern[$i]) { '%' { '%' } 'h' { $Account.Home } 'u' { $Account.Name } 'U' { $Account.Uid } default { $null } }
        if ($null -eq $value) { return $null }
        [void]$sb.Append($value)
    }
    $sb.ToString()
}

function Add-BoabSshAuthorizedKeys {
    param([hashtable]$Ctx, [hashtable]$Ssh)
    $files = $Ctx.Files
    $command = $Ssh.Directives['authorizedkeyscommand']
    if ($null -ne $command -and $command[0] -ine 'none') {
        Write-Warning "sshd on $($Ctx.Host) also gets user keys from AuthorizedKeysCommand; those are not inventoried"
    }
    $setting = $Ssh.Directives['authorizedkeysfile']
    $value = if ($null -ne $setting) { $setting[0] } else { '.ssh/authorized_keys .ssh/authorized_keys2' }
    $patterns = @($value -split '\s+' | ForEach-Object { $_.Trim('"') } | Where-Object { $_ -and $_ -ine 'none' })
    # Accounts can share a home directory, so read each file once.
    $visited = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($account in (Get-BoabHostAccounts -Files $files)) {
        foreach ($pattern in $patterns) {
            $path = Expand-BoabAuthorizedKeysPath -Pattern $pattern -Account $account
            if ($null -eq $path) { continue }
            if (-not $path.StartsWith('/')) {
                # No such home, or a placeholder such as /dev/null.
                if (-not (Test-BoabHostPath -Files $files -Path $account.Home -Type Directory)) { continue }
                $path = "$($account.Home)/$path"
            }
            $real = Get-BoabHostRealPath -Files $files -Path $path
            if ($null -eq $real -or -not $visited.Add($real)) { continue }
            # Comments can be in any encoding, and are not used.
            $text = Read-BoabHostText -Files $files -Path $path -Lenient
            if ($null -ne $text) { Add-BoabAuthorizedKeysIn -Ctx $Ctx -Location (Format-BoabHostPath $path) -Text $text -User $account.Name }
        }
    }
}

function Add-BoabAuthorizedKeysIn {
    param([hashtable]$Ctx, [string]$Location, [AllowEmptyString()][string]$Text, [string]$User)
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $unreadable = 0
    foreach ($raw in $Text.Split("`n")) {
        $line = $raw.Trim()
        if ($line.Length -eq 0 -or $line.StartsWith('#')) { continue }
        $authority = $false
        $key = ConvertFrom-BoabSshPublicKey $line
        if ($null -eq $key) {
            $split = Split-BoabSshKeyOptions $line
            if ($null -ne $split) {
                $key = ConvertFrom-BoabSshPublicKey $split[1]
                $authority = @($split[0] | Where-Object { $_ -ieq 'cert-authority' }).Count -gt 0
            }
        }
        if ($null -eq $key) { $unreadable++; continue }
        if (-not $seen.Add($key.Fingerprint)) { continue }
        $algorithm, $status = Get-BoabSshKeyAlgorithm $key.Type
        Add-BoabHostFinding -Ctx $Ctx -Kind 'ssh_authorized_key' -Location $Location -AssetName "$($Ctx.Host):$Location $($key.Fingerprint)" -Algorithm $algorithm -Status $status -Primitive 'signature' -Bits $key.Bits -Extra ([ordered]@{
                ssh_key_type       = $key.Type
                fingerprint_sha256 = $key.Fingerprint
                user               = $User
                cert_authority     = $authority
            })
    }
    if ($unreadable -gt 0) { Write-Warning "${Location}: $unreadable line(s) are not readable SSH public keys" }
}

function Add-BoabSshAlgorithmLists {
    param([hashtable]$Ctx, [hashtable]$Ssh)
    $directives = @{}
    foreach ($key in $Ssh.Directives.Keys) { $directives[$key] = $Ssh.Directives[$key] }
    # On RHEL/Fedora the crypto policy back-end supplies the lists sshd_config does not set.
    $backend = '/etc/crypto-policies/back-ends/opensshserver.config'
    $real = Get-BoabHostRealPath -Files $Ctx.Files -Path $backend
    if ($null -ne $real -and -not $Ssh.Visited.Contains($real)) {
        foreach ($line in (Read-BoabHostLines -Files $Ctx.Files -Path $backend)) {
            if (-not $line) { continue }
            $entries = [System.Collections.Generic.List[object]]::new()
            if ($line.StartsWith('CRYPTO_POLICY=', [System.StringComparison]::Ordinal)) {
                # RHEL 8: CRYPTO_POLICY='-oKey=value ...'
                foreach ($token in ($line.Substring(14).Trim([char[]]@("'", '"')) -split '\s+')) {
                    if ($token -cmatch '^-o([^=]+)=(.*)$') { $entries.Add(@($Matches[1].ToLowerInvariant(), $Matches[2])) }
                }
            }
            else {
                $entry = Split-BoabSshLine $line
                if ($null -ne $entry) { $entries.Add($entry) }
            }
            foreach ($entry in $entries) {
                if (-not $directives.ContainsKey($entry[0])) { $directives[$entry[0]] = @($entry[1], $backend) }
            }
        }
    }
    if (-not $Ssh.Unreadable) { Add-BoabSshDefaultKeyExchange -Ctx $Ctx -Setting $directives['kexalgorithms'] }
    foreach ($directive in 'HostKeyAlgorithms', 'KexAlgorithms', 'Ciphers', 'MACs') {
        $setting = $directives[$directive.ToLowerInvariant()]
        if ($null -eq $setting) { continue }
        $value, $location = $setting
        if ($value.StartsWith('-')) { continue } # removals from the default list: nothing is enabled
        $modifier = if ($value.StartsWith('+')) { 'append' } elseif ($value.StartsWith('^')) { 'prepend' } else { 'replace' }
        if ($modifier -ne 'replace') { $value = $value.Substring(1) }
        foreach ($name in ($value.Split(',') | ForEach-Object { $_.Trim() } | Where-Object { $_ })) {
            $algorithm = Get-BoabSshAlgorithm -Directive $directive -Name $name
            if ($null -eq $algorithm) { continue }
            Add-BoabHostFinding -Ctx $Ctx -Kind 'ssh_config_algorithm' -Location $location -AssetName "$($Ctx.Host) sshd ${directive}: $name" `
                -Algorithm $algorithm[0] -Status $algorithm[1] -Primitive $algorithm[2] -Bits $algorithm[3] -Extra ([ordered]@{ directive = $directive; ssh_name = $name; list_modifier = $modifier })
        }
    }
}

function Add-BoabSshDefaultKeyExchange {
    # What sshd offers when its key exchange list is not set, or is only added to or
    # removed from. The installed OpenSSH version decides.
    param([hashtable]$Ctx, $Setting)
    $value, $location = '', '/etc/ssh/sshd_config'
    if ($null -ne $Setting) { $value, $location = $Setting }
    elseif (-not (Test-BoabHostPath -Files $Ctx.Files -Path $location -Type File)) { return }
    if ($value -cnotmatch '^([-+^]|$)') { return }
    $removed = @(if ($value.StartsWith('-')) { $value.Substring(1).Split(',') | ForEach-Object { '^' + [regex]::Escape($_.Trim()).Replace('\*', '.*').Replace('\?', '.') + '\z' } })
    $versions = [string[]]@($Ctx.Packages['openssh-server'])
    if ($null -eq $Ctx.Packages['openssh-server']) { $versions = [string[]]@() }
    $installed = $versions -join ', '
    # The hybrid methods in the default list, and the release that added each.
    $hybrids = @(foreach ($method in @('mlkem768x25519-sha256', 9, 9), @('sntrup761x25519-sha512', 9, 9), @('sntrup761x25519-sha512@openssh.com', 8, 9)) {
            if ($versions.Count -and -not @($versions | Where-Object { -not (Test-BoabVersionAtLeast $_ $method[1] $method[2]) }).Count) { $method[0] }
        })
    $kept = $hybrids | Where-Object { $name = $_; -not @($removed | Where-Object { $name -cmatch $_ }).Count } | Select-Object -First 1
    $name, $reason =
    if (-not $versions.Count) { $null, "sshd's default key exchange applies: OpenSSH 8.9 and later offer a post-quantum hybrid, earlier versions do not" }
    elseif ($kept) { $kept, "sshd's default key exchange applies, and the installed OpenSSH ($installed) offers $kept" }
    elseif (-not $hybrids.Count) { 'curve25519-sha256', "sshd's default key exchange applies, and the installed OpenSSH ($installed) has no post-quantum method in it: version 8.9 is the first that does" }
    else { 'curve25519-sha256', "the configuration removes post-quantum key exchange from sshd's defaults" }
    $algorithm = if ($name) { Get-BoabSshAlgorithm -Directive 'KexAlgorithms' -Name $name } else { 'unknown', 'unknown', 'key_agreement', $null }
    Add-BoabHostFinding -Ctx $Ctx -Kind 'ssh_config_algorithm' -Location $location -AssetName "$($Ctx.Host) sshd KexAlgorithms: default" `
        -Algorithm $algorithm[0] -Status $algorithm[1] -Primitive $algorithm[2] -Bits $algorithm[3] `
        -Extra ([ordered]@{ directive = 'KexAlgorithms'; ssh_name = 'default'; list_modifier = 'default'; installed_openssh = [object[]]$versions; pqc_reason = $reason })
}

# ----------------------------------------------------------------------------
# Crypto policy and OpenSSL
# ----------------------------------------------------------------------------

$script:BoabTlsVersions = 'SSLv3', 'TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'

# `Excluded` has versions a web server turns off between the lowest and the highest.
function New-BoabOpenSslSettings { @{ Min = $null; Max = $null; Cipher = $null; Suites = @(); Groups = @(); Signatures = @(); Excluded = @() } }

function Set-BoabOpenSslSetting {
    # Later assignments replace earlier ones, as in OpenSSL config sections.
    param([hashtable]$Settings, [string]$Key, [AllowEmptyString()][string]$Value)
    $list = { @($Value -split '[:,]' | ForEach-Object { $_.Trim() } | Where-Object { $_ }) }
    $k = $Key.ToLowerInvariant()
    # crypto-policies writes `TLS.MinProtocol` and `DTLS.MinProtocol`; Boab records TLS.
    if ($k.StartsWith('dtls.')) { return }
    if ($k.StartsWith('tls.')) { $k = $k.Substring(4) }
    switch -CaseSensitive ($k) {
        'minprotocol' { $Settings.Min = $Value }
        'maxprotocol' { $Settings.Max = $Value }
        'cipherstring' { $Settings.Cipher = $Value }
        'ciphersuites' { $Settings.Suites = @(& $list) }
        { $_ -cin 'groups', 'curves' } { $Settings.Groups = @(& $list) }
        'signaturealgorithms' { $Settings.Signatures = @(& $list) }
    }
}

function Test-BoabOpenSslHybrid {
    param([hashtable]$Settings)
    (Get-BoabGroupChoice $Settings.Groups) -ceq 'hybrid'
}

function Test-BoabOpenSslTls13 {
    # Hybrid key exchange needs TLS 1.3. True when the default applies.
    param([hashtable]$Settings)
    $allowed = Get-BoabOpenSslAllowed $Settings
    if ($null -ne $allowed) { return $allowed -ccontains 'TLSv1.3' }
    $Settings.Max -ieq 'TLSv1.3' -or $script:BoabTlsVersions -inotcontains $Settings.Max
}

function Get-BoabOpenSslAllowed {
    # TLS versions allowed, or null when MinProtocol is not set and the library's
    # built-in defaults apply.
    param([hashtable]$Settings)
    $index = { param($v) if ($null -eq $v) { return -1 }; for ($i = 0; $i -lt 5; $i++) { if ($script:BoabTlsVersions[$i] -ieq $v) { return $i } }; -1 }
    $min = & $index $Settings.Min
    if ($min -lt 0) { return $null }
    $max = & $index $Settings.Max
    if ($max -lt 0) { $max = 4 }
    , [string[]]@($script:BoabTlsVersions[$min..[Math]::Max($min, $max)].Where({ $Settings.Excluded -cnotcontains $_ }))
}

function Add-BoabOpenSslSettings {
    param([hashtable]$Settings, [System.Collections.IDictionary]$Extra)
    $Extra['min_protocol'] = $Settings.Min
    $Extra['max_protocol'] = $Settings.Max
    $allowed = Get-BoabOpenSslAllowed $Settings
    $Extra['allowed_protocols'] = $null
    if ($null -ne $allowed) { $Extra['allowed_protocols'] = [object[]]$allowed }
    $Extra['cipher_string'] = $Settings.Cipher
    $Extra['ciphersuites'] = [object[]]@($Settings.Suites)
    $Extra['groups'] = [object[]]@($Settings.Groups)
    $Extra['signature_algorithms'] = [object[]]@($Settings.Signatures)
}

function Add-BoabHostCryptoPolicy {
    param([hashtable]$Ctx)
    $files = $Ctx.Files
    $base = '/etc/crypto-policies/'
    $policy = $null
    foreach ($location in "${base}state/current", "${base}config") {
        $policy = (Read-BoabHostLines -Files $files -Path $location) | Where-Object { $_ } | ForEach-Object { Remove-BoabHostComment $_ } | Where-Object { $_ } | Select-Object -First 1
        if ($policy) { break }
    }
    if (-not $policy) { return }
    $parts = $policy.Split(':')
    $extra = [ordered]@{
        policy      = $policy
        base_policy = $parts[0]
        subpolicies = [object[]]@($parts | Select-Object -Skip 1)
        backends    = [object[]]@(Get-BoabHostDirectory -Files $files -Path "${base}back-ends" | ForEach-Object { $_ } | Where-Object { $_.EndsWith('.config', [System.StringComparison]::Ordinal) })
    }
    # The back-end is the body of the policy's SSL section, a flat list.
    $tls = New-BoabOpenSslSettings
    foreach ($raw in (Read-BoabHostLines -Files $files -Path "${base}back-ends/opensslcnf.config")) {
        if (-not $raw) { continue }
        $line = Remove-BoabHostComment $raw
        $eq = $line.IndexOf('=')
        if ($eq -ge 0) { Set-BoabOpenSslSetting -Settings $tls -Key $line.Substring(0, $eq).Trim() -Value $line.Substring($eq + 1).Trim() }
    }
    Add-BoabOpenSslSettings -Settings $tls -Extra $extra
    # The groups the policy sets are the evidence. Its name is the next best.
    $hybrid = if ($tls.Groups.Count) { Test-BoabOpenSslHybrid $tls } else { @($parts | Where-Object { $_ -match 'PQ' -and $_ -notmatch '^NO-' }).Count -gt 0 }
    $extra['pqc_reason'] = if ($hybrid) { 'policy enables post-quantum hybrid key exchange' } else { 'policy allows classical key exchange only' }
    Add-BoabHostFinding -Ctx $Ctx -Kind 'os_crypto_policy' -Location $location -AssetName "$($Ctx.Host) crypto-policies $policy" -Algorithm "crypto-policies:$policy" `
        -Status $(if ($hybrid) { 'hybrid' } else { 'vulnerable' }) -Primitive $null -Bits $null -Extra $extra
}

function Read-BoabOpenSslFile {
    # Read a config file, splicing `.include` files in where they appear, as OpenSSL does.
    param([hashtable]$Files, [string]$Path, [hashtable]$Config, [int]$Depth = 0)
    if ($Depth -gt 8) { return }
    $real = Get-BoabHostRealPath -Files $Files -Path $Path
    if ($null -eq $real -or -not $Config.Visited.Add($real)) { return }
    $lines = Read-BoabHostLines -Files $Files -Path $Path
    if ($null -eq $lines) { return }
    $Config.Files.Add((Format-BoabHostPath $Path))
    foreach ($raw in $lines) {
        $line = Remove-BoabHostComment $raw
        if ($line.StartsWith('.include', [System.StringComparison]::Ordinal)) {
            $target = $line.Substring(8).TrimStart([char[]]" `t=").Trim().Trim('"')
            if (-not $target.StartsWith('/')) { $target = $Path.Substring(0, $Path.LastIndexOf('/') + 1) + $target }
            if (Test-BoabHostPath -Files $Files -Path $target -Type Directory) {
                foreach ($name in (Get-BoabHostDirectory -Files $Files -Path $target)) {
                    if ($name -cmatch '\.(cnf|conf)$') { Read-BoabOpenSslFile -Files $Files -Path "$($target.TrimEnd('/'))/$name" -Config $Config -Depth ($Depth + 1) }
                }
            }
            else { Read-BoabOpenSslFile -Files $Files -Path $target -Config $Config -Depth ($Depth + 1) }
        }
        elseif ($line -cmatch '^\[(.*)\]$') { $Config.Current = $Matches[1].Trim() }
        else {
            $eq = $line.IndexOf('=')
            if ($eq -lt 0) { continue }
            if (-not $Config.Sections.ContainsKey($Config.Current)) { $Config.Sections[$Config.Current] = [System.Collections.Generic.List[object]]::new() }
            $Config.Sections[$Config.Current].Add(@($line.Substring(0, $eq).Trim().ToLowerInvariant(), $line.Substring($eq + 1).Trim()))
        }
    }
}

function Add-BoabHostOpenSslConfigs {
    # Also records on $Ctx what packaged TLS software on this host uses.
    param([hashtable]$Ctx)
    $files = $Ctx.Files
    $Ctx.OpenSsl = @{ Versions = Get-BoabInstalledOpenSsl -Files $files -Packages $Ctx.Packages; Config = $null; Path = $null }
    # Distro symlinks often point several of these at one file.
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    foreach ($path in '/etc/ssl/openssl.cnf', '/etc/pki/tls/openssl.cnf', '/usr/lib/ssl/openssl.cnf', '/usr/local/ssl/openssl.cnf', '/etc/openssl/openssl.cnf') {
        if (-not (Test-BoabHostPath -Files $files -Path $path -Type File)) { continue }
        if (-not $seen.Add((Get-BoabHostRealPath -Files $files -Path $path))) { continue }
        $config = @{
            Sections = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
            Current  = ''
            Files    = [System.Collections.Generic.List[string]]::new()
            Visited  = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
        }
        Read-BoabOpenSslFile -Files $files -Path $path -Config $config
        # The last value of a key in a section wins.
        $get = {
            param($Section, [string]$Key)
            if ($null -eq $Section -or -not $config.Sections.ContainsKey($Section)) { return $null }
            $found = $null
            foreach ($entry in $config.Sections[$Section]) { if ($entry[0] -ceq $Key) { $found = $entry[1] } }
            $found
        }
        $init = & $get '' 'openssl_conf'
        if ($null -eq $init) { $init = & $get 'default' 'openssl_conf' }
        $section = & $get (& $get $init 'ssl_conf') 'system_default'
        $settings = New-BoabOpenSslSettings
        if ($null -ne $section -and $config.Sections.ContainsKey($section)) {
            foreach ($entry in $config.Sections[$section]) { Set-BoabOpenSslSetting -Settings $settings -Key $entry[0] -Value $entry[1] }
        }
        $extra = [ordered]@{}
        Add-BoabOpenSslSettings -Settings $settings -Extra $extra
        $extra['config_files'] = [object[]]$config.Files.ToArray()
        $extra['ssl_section'] = $section
        # A copy built under /usr/local is not the packaged one.
        $packaged = -not $path.StartsWith('/usr/local/', [System.StringComparison]::Ordinal)
        $versions = [string[]]@(if ($packaged) { $Ctx.OpenSsl.Versions })
        $status, $reason = Get-BoabTlsKeyExchange -Groups $settings.Groups -HasTls13 (Test-BoabOpenSslTls13 $settings) -Versions $versions
        $extra['installed_openssl'] = [object[]]$versions
        $extra['pqc_reason'] = $reason
        $min = if ($null -ne $settings.Min) { $settings.Min } else { 'default' }
        Add-BoabHostFinding -Ctx $Ctx -Kind 'openssl_config' -Location $path -AssetName "$($Ctx.Host):$path" -Algorithm "OpenSSL MinProtocol $min" `
            -Status $status -Primitive $null -Bits $null -Extra $extra
        if ($packaged -and $null -eq $Ctx.OpenSsl.Config) { $Ctx.OpenSsl.Config = $settings; $Ctx.OpenSsl.Path = $path }
    }
}

# ----------------------------------------------------------------------------
# Scan
# ----------------------------------------------------------------------------

function Get-BoabLocalHostLabel {
    # local_host_label: best-effort name of this machine. Reads no network state.
    foreach ($name in 'HOSTNAME', 'COMPUTERNAME') {
        $value = [Environment]::GetEnvironmentVariable($name)
        if (-not [string]::IsNullOrWhiteSpace($value)) { return $value.Trim() }
    }
    foreach ($file in '/etc/hostname', '/proc/sys/kernel/hostname') {
        try {
            foreach ($line in [System.IO.File]::ReadAllLines($file)) {
                if ($line.Trim() -and -not $line.Trim().StartsWith('#')) { return $line.Trim() }
            }
        }
        catch { $null = $_ }
    }
    'localhost'
}

function Invoke-BoabHostScan {
    <#
    .SYNOPSIS
    Scan SSH keys and settings, the crypto policy and OpenSSL config under -Root.
    Port of `boab::scanners::host::scan_root`.
    .PARAMETER Root
    `/` for this machine, or a mounted image or copied /etc tree.
    .PARAMETER HostLabel
    Host name recorded on every asset. Defaults to <root>/etc/hostname, then this
    machine's name for `/`.
    .PARAMETER SkipUserKeys
    Leave authorized_keys files out. Reading other accounts' files needs root.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)][string]$Root = '/',
        [string]$HostLabel,
        [string]$Name,
        [switch]$SkipUserKeys
    )
    try { $full = Resolve-BoabScanCanonicalPath -Path $Root }
    catch { throw "could not resolve host root ${Root}: $($_.Exception.Message)" }
    $files = @{ Root = $full; Errors = [System.Collections.Generic.List[string]]::new() }
    $display = Get-BoabPathDisplay -Path $full
    if ([string]::IsNullOrEmpty($HostLabel)) {
        $HostLabel = (Read-BoabHostLines -Files $files -Path '/etc/hostname') | Where-Object { $_ -and -not $_.StartsWith('#') } | Select-Object -First 1
        if (-not $HostLabel) { $HostLabel = if ($full -eq [System.IO.Path]::GetPathRoot($full)) { Get-BoabLocalHostLabel } else { $display } }
    }
    $scan = New-BoabScan -Name $(if ($Name) { $Name } else { "host:$HostLabel" }) -ScanType 'host_crypto' -Target $display
    $scan.status = 'running'
    $scan.config['host'] = $HostLabel
    $ctx = @{ Files = $files; Host = $HostLabel; Scan = $scan }

    $ssh = @{
        Directives = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::Ordinal)
        HostKeys   = [System.Collections.Generic.List[string]]::new()
        Visited    = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    }
    $errors = $files.Errors.Count
    Read-BoabSshConfig -Files $files -Config $ssh -Path '/etc/ssh/sshd_config'
    # Part of the configuration could not be read, so settings may be missing.
    $ssh.Unreadable = $files.Errors.Count -gt $errors
    # A plain hashtable returns $null for directives that are not set.
    $directives = @{}
    foreach ($key in $ssh.Directives.Keys) { $directives[$key] = $ssh.Directives[$key] }
    $ssh.Directives = $directives
    $ctx.Packages = Get-BoabHostPackages -Files $files
    Add-BoabSshHostKeys -Ctx $ctx -Ssh $ssh
    if ($SkipUserKeys) { $scan.config['user_keys_skipped'] = $true }
    else { Add-BoabSshAuthorizedKeys -Ctx $ctx -Ssh $ssh }
    Add-BoabSshAlgorithmLists -Ctx $ctx -Ssh $ssh
    Add-BoabHostCryptoPolicy -Ctx $ctx
    Add-BoabHostOpenSslConfigs -Ctx $ctx
    Add-BoabHostVpnConnections -Ctx $ctx
    Add-BoabHostWebServers -Ctx $ctx

    if ($files.Errors.Count -gt 0) {
        foreach ($e in $files.Errors) { Write-Warning "host scan could not read $e" }
        $scan.error_message = "$($files.Errors.Count) path(s) under $display could not be read; inventory for this host may be incomplete"
        $scan.config['collection_errors'] = [object[]]$files.Errors.ToArray()
    }
    $scan.config['coverage_complete'] = $null -eq $scan.error_message
    $scan.status = 'completed'
    $scan.completed_at = Get-BoabUtcNow
    $scan
}
