# TLS endpoint scanner. Port of src/scanners/tls.rs.
#
# The Rust scanner connects with rustls 0.23 (ring provider) and webpki-roots.
# .NET's SslStream can't report the negotiated cipher suite reliably on every
# platform, can't report the key-exchange group, and on macOS can't do TLS 1.3.
# So this port runs its own minimal TLS client over TcpClient:
#   * it sends a ClientHello with the cipher suites rustls/ring offers, in the
#     same order (TLS 1.3: AES-256-GCM, AES-128-GCM, CHACHA20; TLS 1.2:
#     ECDHE-ECDSA then ECDHE-RSA with AES-256-GCM, AES-128-GCM, CHACHA20),
#     the same groups (x25519, secp256r1, secp384r1) with an x25519 key share,
#     and the same signature schemes;
#   * it parses the ServerHello (version, cipher suite, key_share group) and
#     follows a HelloRetryRequest;
#   * TLS 1.2: it reads the plaintext Certificate and ServerKeyExchange messages;
#     TLS 1.3: it does the (EC)DHE exchange (pure-PowerShell X25519, or .NET
#     ECDiffieHellman for P-256/P-384 after a retry), derives the handshake
#     keys (HKDF), decrypts EncryptedExtensions/Certificate, and reads the chain;
#   * it validates the chain roughly the way webpki does (see
#     Test-BoabTlsServerCertificate) so that hosts rustls rejects (expired,
#     self-signed, wrong name, SHA-1 or RSA < 2048 in the chain) also fail here.
# Once the certificate chain is in hand the client hangs up. It does not
# verify CertificateVerify or Finished, and it does not finish the handshake.
#
# Evidence and error strings match the Rust output. See the parity notes in
# Invoke-BoabTlsScan.

# ----------------------------------------------------------------------------
# Tables
# ----------------------------------------------------------------------------

function Get-BoabTlsGroupName {
    <# Port of `group_name`: TLS supported-group codepoint -> name. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [int] $Codepoint)
    switch ($Codepoint) {
        0x0017 { return 'secp256r1' }
        0x0018 { return 'secp384r1' }
        0x0019 { return 'secp521r1' }
        0x001D { return 'x25519' }
        0x001E { return 'x448' }
        0x0100 { return 'ffdhe2048' }
        0x0101 { return 'ffdhe3072' }
        0x0102 { return 'ffdhe4096' }
        0x0103 { return 'ffdhe6144' }
        0x0104 { return 'ffdhe8192' }
        0x0200 { return 'MLKEM512' }
        0x0201 { return 'MLKEM768' }
        0x0202 { return 'MLKEM1024' }
        0x11EB { return 'SecP256r1MLKEM768' }
        0x11EC { return 'X25519MLKEM768' }
        0x11ED { return 'SecP384r1MLKEM1024' }
        0x6399 { return 'X25519Kyber768Draft00' }
    }
    return 'unknown'
}

function Test-BoabTlsHybridGroup {
    <# Port of `is_hybrid_group`. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [int] $Codepoint)
    return ($Codepoint -in 0x11EB, 0x11EC, 0x11ED, 0x6399)
}

function Test-BoabTlsPqGroup {
    <# Port of `is_pq_group`. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)] [int] $Codepoint)
    return ($Codepoint -in 0x0200, 0x0201, 0x0202)
}

function Get-BoabTlsCipherSuiteName {
    <# rustls `CipherSuite` Debug names. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)] [int] $Code)
    switch ($Code) {
        0x1301 { return 'TLS13_AES_128_GCM_SHA256' }
        0x1302 { return 'TLS13_AES_256_GCM_SHA384' }
        0x1303 { return 'TLS13_CHACHA20_POLY1305_SHA256' }
        0xC02B { return 'TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256' }
        0xC02C { return 'TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384' }
        0xCCA9 { return 'TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256' }
        0xC02F { return 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' }
        0xC030 { return 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384' }
        0xCCA8 { return 'TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256' }
    }
    return ('Unknown(0x{0:x4})' -f $Code)
}

# rustls 0.23 / ring offer order.
function Get-BoabTls13Suites { return , [int[]]@(0x1302, 0x1301, 0x1303) }
function Get-BoabTls12Suites { return , [int[]]@(0xC02C, 0xC02B, 0xCCA9, 0xC030, 0xC02F, 0xCCA8) }
function Get-BoabTlsOfferedGroups { return , [int[]]@(0x001D, 0x0017, 0x0018) }
function Get-BoabTlsSignatureSchemes { return , [int[]]@(0x0503, 0x0403, 0x0807, 0x0806, 0x0805, 0x0804, 0x0601, 0x0501, 0x0401, 0x0904, 0x0905, 0x0906) }

# ----------------------------------------------------------------------------
# Target parsing
# ----------------------------------------------------------------------------

function ConvertFrom-BoabRateLimit {
    <#
    .SYNOPSIS
    Port of `parse_rate_limit`: "N/second|sec|s" or "N/minute|min" -> TimeSpan
    (integer milliseconds, like Rust), $null otherwise or when N is 0.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Value)
    $idx = $Value.IndexOf([char]'/')
    if ($idx -lt 0) { return $null }
    $nText = $Value.Substring(0, $idx).Trim()
    $unit = $Value.Substring($idx + 1).Trim()
    if ($nText -notmatch '^\+?[0-9]+$') { return $null }
    [System.Numerics.BigInteger]$big = [System.Numerics.BigInteger]::Parse($nText.TrimStart('+'))
    if ($big -gt [System.Numerics.BigInteger][UInt64]::MaxValue) { return $null }
    [UInt64]$n = [UInt64]$big
    if ($n -eq 0) { return $null }
    switch -CaseSensitive ($unit) {
        { $_ -in 'second', 'sec', 's' } { return [TimeSpan]::FromMilliseconds([Math]::Floor(1000 / $n)) }
        { $_ -in 'minute', 'min' } { return [TimeSpan]::FromMilliseconds([Math]::Floor(60000 / $n)) }
    }
    return $null
}

function Split-BoabTlsTarget {
    <#
    .SYNOPSIS
    Port of `parse_target`: split on the last ':' (or after an IPv6 "[...]")
    and parse a u16 port. Returns @(host, port). Throws with the Rust error text.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Target)
    if ($Target.Contains('://')) { throw "unknown prefix in ${Target}: use host:port, https:// or a protocol such as postgres://" }
    if ($Target -match '[\s\p{Cc}]') { throw "target must be host:port, got $Target" }
    $idx = $Target.LastIndexOf([char]':')
    if ($idx -lt 0) { throw "target must be host:port, got $Target" }
    $hostPart = $Target.Substring(0, $idx)
    if ($hostPart.StartsWith('[')) {
        if (-not $hostPart.EndsWith(']')) { throw "target must be host:port, got $Target" }
        $hostPart = $hostPart.Substring(1, $hostPart.Length - 2)
    }
    if ($hostPart.Length -eq 0) { throw "target must be host:port, got $Target" }
    $portText = $Target.Substring($idx + 1)
    if ($portText -notmatch '^\+?[0-9]+$') { throw "invalid port in target $Target" }
    $digits = $portText.TrimStart('+')
    if ($digits.Length -gt 5 -or [int]$digits -lt 1 -or [int]$digits -gt 65535) { throw "invalid port in target $Target" }
    return @($hostPart, [int]$digits)
}

function Test-BoabDnsName {
    <# rustls-pki-types DnsName validation. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()] [string] $Name)
    if ($Name.Length -eq 0 -or $Name.Length -gt 253) { return $false }
    $start = 0
    $state = 'Start'
    $idx = 0
    while ($true) {
        $ch = if ($idx -lt $Name.Length) { [int]$Name[$idx] } else { -1 }
        if (($ch -ge 0x61 -and $ch -le 0x7a) -or ($ch -ge 0x41 -and $ch -le 0x5a) -or $ch -eq 0x5f) {
            $state = 'HasLetter'
        }
        elseif ($ch -ge 0x30 -and $ch -le 0x39) {
            if ($state -eq 'Start' -or $state -eq 'AllNumeric') { $state = 'AllNumeric' } else { $state = 'HasLetter' }
        }
        elseif ($ch -eq 0x2e -or $ch -eq -1) {
            $len = $idx - $start
            if ($len -eq 0 -or $len -gt 63 -or $state -eq 'EndsInHyphen') { return $false }
            if ($idx + 1 -ge $Name.Length) { break }
            $idx++
            $start = $idx
            $state = 'Start'
            continue
        }
        elseif ($ch -eq 0x2d) {
            if ($idx -eq $start) { return $false }
            $state = 'EndsInHyphen'
        }
        else {
            return $false
        }
        $idx++
    }
    return ($state -ne 'AllNumeric')
}

function ConvertFrom-BoabIpLiteral {
    <# Strict IPv4 dotted-quad or IPv6 literal (no brackets, no zone) -> address bytes, else $null. #>
    param([string] $Text)
    if ($Text -match '^(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(\.(25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])){3}$') {
        return , ([System.Net.IPAddress]::Parse($Text).GetAddressBytes())
    }
    if ($Text.Contains(':') -and -not $Text.Contains('%') -and -not $Text.Contains('[')) {
        $addr = $null
        if ([System.Net.IPAddress]::TryParse($Text, [ref]$addr) -and $addr.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
            return , ($addr.GetAddressBytes())
        }
    }
    return $null
}

# ----------------------------------------------------------------------------
# Byte helpers
# ----------------------------------------------------------------------------

function Add-BoabU8 {
    param([System.IO.MemoryStream] $S, [int] $V)
    $S.WriteByte([byte]($V -band 0xff))
}
function Add-BoabU16 {
    param([System.IO.MemoryStream] $S, [int] $V)
    $S.WriteByte([byte](($V -shr 8) -band 0xff)); $S.WriteByte([byte]($V -band 0xff))
}
function Add-BoabU24 {
    param([System.IO.MemoryStream] $S, [int] $V)
    $S.WriteByte([byte](($V -shr 16) -band 0xff)); $S.WriteByte([byte](($V -shr 8) -band 0xff)); $S.WriteByte([byte]($V -band 0xff))
}
function Add-BoabBytes {
    param([System.IO.MemoryStream] $S, [byte[]] $B)
    if ($null -ne $B -and $B.Length -gt 0) { $S.Write($B, 0, $B.Length) }
}

function Get-BoabU16 {
    param([byte[]] $B, [int] $O)
    if ($O + 2 -gt $B.Length) { throw 'TLS: truncated' }
    return ([int]$B[$O] -shl 8) -bor [int]$B[$O + 1]
}
function Get-BoabU24 {
    param([byte[]] $B, [int] $O)
    if ($O + 3 -gt $B.Length) { throw 'TLS: truncated' }
    return ([int]$B[$O] -shl 16) -bor ([int]$B[$O + 1] -shl 8) -bor [int]$B[$O + 2]
}

function Get-BoabSlice {
    param([byte[]] $B, [int] $Offset, [int] $Length)
    if ($Offset -lt 0 -or $Length -lt 0 -or $Offset + $Length -gt $B.Length) { throw 'TLS: truncated' }
    $r = [byte[]]::new($Length)
    if ($Length -gt 0) { [Array]::Copy($B, $Offset, $r, 0, $Length) }
    return , $r
}

function Join-BoabBytes {
    param([object[]] $Parts)
    $ms = [System.IO.MemoryStream]::new()
    foreach ($p in $Parts) { if ($null -ne $p) { Add-BoabBytes -S $ms -B ([byte[]]$p) } }
    return , $ms.ToArray()
}

function Test-BoabBytesEqual {
    param([byte[]] $A, [byte[]] $B)
    if ($null -eq $A -or $null -eq $B -or $A.Length -ne $B.Length) { return $false }
    for ($i = 0; $i -lt $A.Length; $i++) { if ($A[$i] -ne $B[$i]) { return $false } }
    return $true
}

function Get-BoabRandomBytes {
    param([int] $Count)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $b = [byte[]]::new($Count)
        $rng.GetBytes($b)
        return , $b
    }
    finally { $rng.Dispose() }
}

# ----------------------------------------------------------------------------
# Crypto primitives
# ----------------------------------------------------------------------------

function Invoke-BoabX25519 {
    <#
    .SYNOPSIS
    RFC 7748 X25519(k, u) with System.Numerics.BigInteger. Returns 32 bytes.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [byte[]] $Scalar, [Parameter(Mandatory)] [byte[]] $U)
    $P = [System.Numerics.BigInteger]::Pow(2, 255) - 19
    $k = [byte[]]::new(33)
    [Array]::Copy($Scalar, $k, 32)
    $k[0] = $k[0] -band 248
    $k[31] = ($k[31] -band 127) -bor 64
    $kInt = [System.Numerics.BigInteger]::new($k)
    $uBuf = [byte[]]::new(33)
    [Array]::Copy($U, $uBuf, 32)
    $uBuf[31] = $uBuf[31] -band 127
    $x1 = [System.Numerics.BigInteger]::Remainder([System.Numerics.BigInteger]::new($uBuf), $P)
    $x2 = [System.Numerics.BigInteger]::One
    $z2 = [System.Numerics.BigInteger]::Zero
    $x3 = $x1
    $z3 = [System.Numerics.BigInteger]::One
    $swap = 0
    $a24 = [System.Numerics.BigInteger]::new(121665)
    for ($t = 254; $t -ge 0; $t--) {
        $kt = if (([System.Numerics.BigInteger]::op_RightShift($kInt, $t)).IsEven) { 0 } else { 1 }
        $swap = $swap -bxor $kt
        if ($swap -eq 1) {
            $tmp = $x2; $x2 = $x3; $x3 = $tmp
            $tmp = $z2; $z2 = $z3; $z3 = $tmp
        }
        $swap = $kt
        $A = ($x2 + $z2) % $P
        $AA = ($A * $A) % $P
        $B = ($x2 - $z2 + $P) % $P
        $BB = ($B * $B) % $P
        $E = ($AA - $BB + $P) % $P
        $C = ($x3 + $z3) % $P
        $D = ($x3 - $z3 + $P) % $P
        $DA = ($D * $A) % $P
        $CB = ($C * $B) % $P
        $s1 = ($DA + $CB) % $P
        $x3 = ($s1 * $s1) % $P
        $s2 = ($DA - $CB + $P) % $P
        $z3 = ($x1 * (($s2 * $s2) % $P)) % $P
        $x2 = ($AA * $BB) % $P
        $z2 = ($E * (($AA + ($a24 * $E)) % $P)) % $P
    }
    if ($swap -eq 1) {
        $tmp = $x2; $x2 = $x3; $x3 = $tmp
        $tmp = $z2; $z2 = $z3; $z3 = $tmp
    }
    $inv = [System.Numerics.BigInteger]::ModPow($z2, $P - 2, $P)
    $res = ($x2 * $inv) % $P
    $raw = $res.ToByteArray()
    $out = [byte[]]::new(32)
    [Array]::Copy($raw, $out, [Math]::Min(32, $raw.Length))
    return , $out
}

function New-BoabKeyShare {
    <# Create a key pair for a TLS group. Returns @{ Group; Public; Private }. #>
    param([int] $Group)
    switch ($Group) {
        0x001D {
            $priv = Get-BoabRandomBytes 32
            $base = [byte[]]::new(32); $base[0] = 9
            $pub = Invoke-BoabX25519 -Scalar $priv -U $base
            return @{ Group = $Group; Public = $pub; Private = $priv }
        }
        { $_ -in 0x0017, 0x0018 } {
            $curve = if ($Group -eq 0x0017) { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP256 } else { [System.Security.Cryptography.ECCurve+NamedCurves]::nistP384 }
            $ecdh = [System.Security.Cryptography.ECDiffieHellman]::Create($curve)
            $params = $ecdh.ExportParameters($false)
            $pub = Join-BoabBytes @([byte[]]@(4), $params.Q.X, $params.Q.Y)
            return @{ Group = $Group; Public = $pub; Private = $ecdh; Curve = $curve }
        }
    }
    throw "TLS: unsupported group $Group"
}

function Get-BoabSharedSecret {
    param($Share, [byte[]] $PeerPublic)
    if ($Share.Group -eq 0x001D) {
        if ($PeerPublic.Length -ne 32) { throw 'TLS: bad x25519 share' }
        $s = Invoke-BoabX25519 -Scalar $Share.Private -U $PeerPublic
        $allZero = $true
        foreach ($b in $s) { if ($b -ne 0) { $allZero = $false; break } }
        if ($allZero) { throw 'TLS: x25519 produced zero' }
        return , $s
    }
    $coord = ($PeerPublic.Length - 1) / 2
    if ($PeerPublic.Length -lt 3 -or $PeerPublic[0] -ne 4 -or $coord -ne [Math]::Floor($coord)) { throw 'TLS: bad EC share' }
    $p = [System.Security.Cryptography.ECParameters]::new()
    $p.Curve = $Share.Curve
    $q = [System.Security.Cryptography.ECPoint]::new()
    $q.X = Get-BoabSlice $PeerPublic 1 $coord
    $q.Y = Get-BoabSlice $PeerPublic (1 + $coord) $coord
    $p.Q = $q
    $peer = [System.Security.Cryptography.ECDiffieHellman]::Create($p)
    $m = $Share.Private.GetType().GetMethod('DeriveRawSecretAgreement')
    if ($null -eq $m) { throw 'TLS: raw ECDH not available on this .NET' }
    return , ([byte[]]$Share.Private.DeriveRawSecretAgreement($peer.PublicKey))
}

function Get-BoabDigest {
    param([string] $Alg, [byte[]] $Data)
    $h = if ($Alg -eq 'SHA384') { [System.Security.Cryptography.SHA384]::Create() } else { [System.Security.Cryptography.SHA256]::Create() }
    try { return , $h.ComputeHash($Data) } finally { $h.Dispose() }
}

function Get-BoabHmac {
    param([string] $Alg, [byte[]] $Key, [byte[]] $Data)
    $h = if ($Alg -eq 'SHA384') { [System.Security.Cryptography.HMACSHA384]::new($Key) } else { [System.Security.Cryptography.HMACSHA256]::new($Key) }
    try { return , $h.ComputeHash($Data) } finally { $h.Dispose() }
}

function Invoke-BoabHkdfExpandLabel {
    <# RFC 8446 HKDF-Expand-Label. #>
    param([string] $Alg, [byte[]] $Secret, [string] $Label, [byte[]] $Context, [int] $Length)
    $full = [System.Text.Encoding]::ASCII.GetBytes("tls13 $Label")
    $info = [System.IO.MemoryStream]::new()
    Add-BoabU16 $info $Length
    Add-BoabU8 $info $full.Length
    Add-BoabBytes $info $full
    Add-BoabU8 $info $Context.Length
    Add-BoabBytes $info $Context
    $infoBytes = $info.ToArray()
    $out = [System.IO.MemoryStream]::new()
    $t = [byte[]]::new(0)
    $i = 1
    while ($out.Length -lt $Length) {
        $t = Get-BoabHmac $Alg $Secret (Join-BoabBytes @($t, $infoBytes, [byte[]]@($i)))
        Add-BoabBytes $out $t
        $i++
    }
    return , (Get-BoabSlice $out.ToArray() 0 $Length)
}

function Get-BoabChaCha20Block {
    <# Pure PowerShell ChaCha20 block function (RFC 8439); fallback only. #>
    param([byte[]] $Key, [long] $Counter, [byte[]] $Nonce)
    $mask = 0xffffffffL
    $st = [long[]]::new(16)
    $st[0] = 0x61707865L; $st[1] = 0x3320646eL; $st[2] = 0x79622d32L; $st[3] = 0x6b206574L
    for ($i = 0; $i -lt 8; $i++) { $st[4 + $i] = [long][BitConverter]::ToUInt32($Key, $i * 4) }
    $st[12] = $Counter -band $mask
    for ($i = 0; $i -lt 3; $i++) { $st[13 + $i] = [long][BitConverter]::ToUInt32($Nonce, $i * 4) }
    $x = [long[]]$st.Clone()
    $qr = {
        param($a, $b, $c, $d)
        $x[$a] = ($x[$a] + $x[$b]) -band $mask; $v = $x[$d] -bxor $x[$a]; $x[$d] = (($v -shl 16) -bor ($v -shr 16)) -band $mask
        $x[$c] = ($x[$c] + $x[$d]) -band $mask; $v = $x[$b] -bxor $x[$c]; $x[$b] = (($v -shl 12) -bor ($v -shr 20)) -band $mask
        $x[$a] = ($x[$a] + $x[$b]) -band $mask; $v = $x[$d] -bxor $x[$a]; $x[$d] = (($v -shl 8) -bor ($v -shr 24)) -band $mask
        $x[$c] = ($x[$c] + $x[$d]) -band $mask; $v = $x[$b] -bxor $x[$c]; $x[$b] = (($v -shl 7) -bor ($v -shr 25)) -band $mask
    }
    for ($r = 0; $r -lt 10; $r++) {
        & $qr 0 4 8 12; & $qr 1 5 9 13; & $qr 2 6 10 14; & $qr 3 7 11 15
        & $qr 0 5 10 15; & $qr 1 6 11 12; & $qr 2 7 8 13; & $qr 3 4 9 14
    }
    $out = [byte[]]::new(64)
    for ($i = 0; $i -lt 16; $i++) {
        $w = [uint32](($x[$i] + $st[$i]) -band $mask)
        $bytes = [BitConverter]::GetBytes($w)
        if (-not [BitConverter]::IsLittleEndian) { [Array]::Reverse($bytes) }
        [Array]::Copy($bytes, 0, $out, $i * 4, 4)
    }
    return , $out
}

function Unprotect-BoabTlsRecord {
    <#
    .SYNOPSIS
    Decrypt a TLS 1.3 record. Uses .NET AesGcm/ChaCha20Poly1305 when the
    platform supports them (tag checked); otherwise decrypts with AES-CTR or
    pure-PowerShell ChaCha20 without checking the tag.
    Returns @(innerContentType, content).
    #>
    param([int] $Suite, [byte[]] $Key, [byte[]] $Iv, [long] $Seq, [byte[]] $Header, [byte[]] $Payload)
    if ($Payload.Length -lt 17) { throw 'TLS: record too short' }
    $nonce = [byte[]]$Iv.Clone()
    for ($i = 0; $i -lt 8; $i++) {
        $nonce[4 + $i] = $nonce[4 + $i] -bxor [byte](($Seq -shr (56 - 8 * $i)) -band 0xff)
    }
    $ctLen = $Payload.Length - 16
    $ct = Get-BoabSlice $Payload 0 $ctLen
    $tag = Get-BoabSlice $Payload $ctLen 16
    $pt = [byte[]]::new($ctLen)
    if ($Suite -eq 0x1303) {
        $chachaType = 'System.Security.Cryptography.ChaCha20Poly1305' -as [type]
        if ($null -ne $chachaType -and $chachaType::IsSupported) {
            $aead = $chachaType::new($Key)
            try { $aead.Decrypt($nonce, $ct, $tag, $pt, $Header) } finally { $aead.Dispose() }
        }
        else {
            for ($blk = 0; $blk * 64 -lt $ctLen; $blk++) {
                $ks = Get-BoabChaCha20Block -Key $Key -Counter ($blk + 1) -Nonce $nonce
                for ($j = 0; $j -lt 64 -and ($blk * 64 + $j) -lt $ctLen; $j++) {
                    $pt[$blk * 64 + $j] = $ct[$blk * 64 + $j] -bxor $ks[$j]
                }
            }
        }
    }
    else {
        $gcmType = 'System.Security.Cryptography.AesGcm' -as [type]
        if ($null -ne $gcmType -and $gcmType::IsSupported) {
            $aead = $null
            try { $aead = $gcmType::new($Key, 16) } catch { $aead = $gcmType::new($Key) }
            try { $aead.Decrypt($nonce, $ct, $tag, $pt, $Header) } finally { $aead.Dispose() }
        }
        else {
            $aes = [System.Security.Cryptography.Aes]::Create()
            try {
                $aes.Key = $Key
                $counter = [byte[]]::new(16)
                [Array]::Copy($nonce, $counter, 12)
                for ($blk = 0; $blk * 16 -lt $ctLen; $blk++) {
                    $c = $blk + 2
                    $counter[12] = [byte](($c -shr 24) -band 0xff); $counter[13] = [byte](($c -shr 16) -band 0xff)
                    $counter[14] = [byte](($c -shr 8) -band 0xff); $counter[15] = [byte]($c -band 0xff)
                    $ks = $aes.EncryptEcb($counter, [System.Security.Cryptography.PaddingMode]::None)
                    for ($j = 0; $j -lt 16 -and ($blk * 16 + $j) -lt $ctLen; $j++) {
                        $pt[$blk * 16 + $j] = $ct[$blk * 16 + $j] -bxor $ks[$j]
                    }
                }
            }
            finally { $aes.Dispose() }
        }
    }
    $end = $pt.Length - 1
    while ($end -ge 0 -and $pt[$end] -eq 0) { $end-- }
    if ($end -lt 0) { throw 'TLS: record without content type' }
    return @([int]$pt[$end], (Get-BoabSlice $pt 0 $end))
}

# ----------------------------------------------------------------------------
# Messages
# ----------------------------------------------------------------------------

function New-BoabTlsClientHello {
    <#
    .SYNOPSIS
    Build a ClientHello handshake message (with the 4-byte header) offering what
    rustls 0.23/ring offers for -OfferTls13 ($true = TLS 1.3 + 1.2, $false = 1.2 only).
    #>
    [CmdletBinding()]
    param(
        [bool] $OfferTls13,
        [AllowNull()] [string] $ServerName,
        [byte[]] $Random,
        [byte[]] $SessionId,
        [object[]] $KeyShares = @(),
        [AllowNull()] [byte[]] $Cookie
    )
    $suites = [System.Collections.Generic.List[int]]::new()
    if ($OfferTls13) { $suites.AddRange([int[]](Get-BoabTls13Suites)) }
    $suites.AddRange([int[]](Get-BoabTls12Suites))
    $suites.Add(0x00FF) # TLS_EMPTY_RENEGOTIATION_INFO_SCSV

    $ext = [System.IO.MemoryStream]::new()
    if ($OfferTls13) {
        Add-BoabU16 $ext 0x002B; Add-BoabU16 $ext 5; Add-BoabU8 $ext 4; Add-BoabU16 $ext 0x0304; Add-BoabU16 $ext 0x0303
    }
    Add-BoabU16 $ext 0x000B; Add-BoabU16 $ext 2; Add-BoabU8 $ext 1; Add-BoabU8 $ext 0
    if (-not [string]::IsNullOrEmpty($ServerName)) {
        $name = [System.Text.Encoding]::ASCII.GetBytes($ServerName.TrimEnd('.'))
        Add-BoabU16 $ext 0x0000; Add-BoabU16 $ext ($name.Length + 5); Add-BoabU16 $ext ($name.Length + 3)
        Add-BoabU8 $ext 0; Add-BoabU16 $ext $name.Length; Add-BoabBytes $ext $name
    }
    $schemes = Get-BoabTlsSignatureSchemes
    Add-BoabU16 $ext 0x000D; Add-BoabU16 $ext (2 + 2 * $schemes.Count); Add-BoabU16 $ext (2 * $schemes.Count)
    foreach ($s in $schemes) { Add-BoabU16 $ext $s }
    $groups = Get-BoabTlsOfferedGroups
    Add-BoabU16 $ext 0x000A; Add-BoabU16 $ext (2 + 2 * $groups.Count); Add-BoabU16 $ext (2 * $groups.Count)
    foreach ($g in $groups) { Add-BoabU16 $ext $g }
    Add-BoabU16 $ext 0x0017; Add-BoabU16 $ext 0 # extended_master_secret
    Add-BoabU16 $ext 0x0005; Add-BoabU16 $ext 5; Add-BoabU8 $ext 1; Add-BoabU16 $ext 0; Add-BoabU16 $ext 0 # status_request (OCSP)
    Add-BoabU16 $ext 0x0023; Add-BoabU16 $ext 0 # session_ticket
    if ($OfferTls13) {
        $ks = [System.IO.MemoryStream]::new()
        foreach ($share in $KeyShares) {
            Add-BoabU16 $ks $share.Group; Add-BoabU16 $ks $share.Public.Length; Add-BoabBytes $ks $share.Public
        }
        $ksb = $ks.ToArray()
        Add-BoabU16 $ext 0x0033; Add-BoabU16 $ext ($ksb.Length + 2); Add-BoabU16 $ext $ksb.Length; Add-BoabBytes $ext $ksb
        Add-BoabU16 $ext 0x002D; Add-BoabU16 $ext 2; Add-BoabU8 $ext 1; Add-BoabU8 $ext 1 # psk_dhe_ke
        if ($null -ne $Cookie -and $Cookie.Length -gt 0) {
            Add-BoabU16 $ext 0x002C; Add-BoabU16 $ext ($Cookie.Length + 2); Add-BoabU16 $ext $Cookie.Length; Add-BoabBytes $ext $Cookie
        }
    }
    $extBytes = $ext.ToArray()

    $body = [System.IO.MemoryStream]::new()
    Add-BoabU16 $body 0x0303
    Add-BoabBytes $body $Random
    Add-BoabU8 $body $SessionId.Length; Add-BoabBytes $body $SessionId
    Add-BoabU16 $body (2 * $suites.Count)
    foreach ($s in $suites) { Add-BoabU16 $body $s }
    Add-BoabU8 $body 1; Add-BoabU8 $body 0
    Add-BoabU16 $body $extBytes.Length; Add-BoabBytes $body $extBytes
    $b = $body.ToArray()

    $msg = [System.IO.MemoryStream]::new()
    Add-BoabU8 $msg 1; Add-BoabU24 $msg $b.Length; Add-BoabBytes $msg $b
    return , $msg.ToArray()
}

function ConvertFrom-BoabTlsServerHello {
    <#
    .SYNOPSIS
    Parse a ServerHello handshake message (with header). Returns LegacyVersion,
    Random, SessionId, CipherSuite, Extensions (code -> bytes), IsHelloRetry,
    SelectedVersion (supported_versions or legacy), KeyShareGroup and
    KeySharePublic (or $null), and Cookie.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [byte[]] $Message)
    if ($Message.Length -lt 4 -or $Message[0] -ne 2) { throw 'TLS: expected ServerHello' }
    $b = Get-BoabSlice $Message 4 ($Message.Length - 4)
    $o = 0
    $legacy = Get-BoabU16 $b $o; $o += 2
    $random = Get-BoabSlice $b $o 32; $o += 32
    if ($o -ge $b.Length) { throw 'TLS: truncated' }
    $sidLen = [int]$b[$o]; $o++
    $sid = Get-BoabSlice $b $o $sidLen; $o += $sidLen
    $suite = Get-BoabU16 $b $o; $o += 2
    if ($o -ge $b.Length) { throw 'TLS: truncated' }
    $o++ # compression
    $exts = [ordered]@{}
    if ($o + 2 -le $b.Length) {
        $extLen = Get-BoabU16 $b $o; $o += 2
        $end = $o + $extLen
        if ($end -gt $b.Length) { throw 'TLS: truncated' }
        while ($o -lt $end) {
            $type = Get-BoabU16 $b $o; $len = Get-BoabU16 $b ($o + 2); $o += 4
            $exts[[string]$type] = Get-BoabSlice $b $o $len
            $o += $len
        }
    }
    $hrrMagic = [byte[]](0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
        0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C)
    $isHrr = Test-BoabBytesEqual ([byte[]]$random) $hrrMagic
    $selected = $legacy
    if ($exts.Contains('43')) {
        $sv = [byte[]]$exts['43']
        if ($sv.Length -ne 2) { throw 'TLS: bad supported_versions' }
        $selected = Get-BoabU16 $sv 0
    }
    $ksGroup = $null; $ksPub = $null
    if ($exts.Contains('51')) {
        $ks = [byte[]]$exts['51']
        $ksGroup = Get-BoabU16 $ks 0
        if (-not $isHrr) {
            $kl = Get-BoabU16 $ks 2
            $ksPub = Get-BoabSlice $ks 4 $kl
        }
    }
    $cookie = $null
    if ($exts.Contains('44')) {
        $ck = [byte[]]$exts['44']
        $cookie = Get-BoabSlice $ck 2 (Get-BoabU16 $ck 0)
    }
    return [pscustomobject]@{
        LegacyVersion   = $legacy
        Random          = $random
        SessionId       = $sid
        CipherSuite     = $suite
        Extensions      = $exts
        IsHelloRetry    = $isHrr
        SelectedVersion = $selected
        KeyShareGroup   = $ksGroup
        KeySharePublic  = $ksPub
        Cookie          = $cookie
    }
}

function ConvertFrom-BoabTlsCertificateMessage {
    <# Parse a Certificate handshake message (with header) into a list of DER byte arrays. #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [byte[]] $Message, [bool] $Tls13)
    if ($Message[0] -ne 11) { throw 'TLS: expected Certificate' }
    $b = Get-BoabSlice $Message 4 ($Message.Length - 4)
    $o = 0
    if ($Tls13) {
        $ctxLen = [int]$b[0]; $o = 1 + $ctxLen
    }
    $listLen = Get-BoabU24 $b $o; $o += 3
    $end = $o + $listLen
    if ($end -gt $b.Length) { throw 'TLS: truncated' }
    $certs = [System.Collections.Generic.List[object]]::new()
    while ($o -lt $end) {
        $cl = Get-BoabU24 $b $o; $o += 3
        $certs.Add((Get-BoabSlice $b $o $cl)); $o += $cl
        if ($Tls13) {
            $el = Get-BoabU16 $b $o; $o += 2 + $el
        }
    }
    return , $certs
}

# ----------------------------------------------------------------------------
# Record layer
# ----------------------------------------------------------------------------

function Read-BoabExact {
    param([System.IO.Stream] $Stream, [int] $Count, [datetime] $Deadline)
    $buf = [byte[]]::new($Count)
    $got = 0
    while ($got -lt $Count) {
        $remaining = [int]($Deadline - [datetime]::UtcNow).TotalMilliseconds
        if ($remaining -le 0) { throw [System.TimeoutException]::new('TLS handshake timeout') }
        $Stream.ReadTimeout = [Math]::Max($remaining, 1)
        try {
            $n = $Stream.Read($buf, $got, $Count - $got)
        }
        catch {
            if ([datetime]::UtcNow -ge $Deadline) { throw [System.TimeoutException]::new('TLS handshake timeout') }
            $e = $_.Exception
            while ($null -ne $e) {
                if ($e -is [System.Net.Sockets.SocketException] -and $e.SocketErrorCode -eq [System.Net.Sockets.SocketError]::TimedOut) {
                    throw [System.TimeoutException]::new('TLS handshake timeout')
                }
                $e = $e.InnerException
            }
            throw
        }
        if ($n -le 0) { throw 'TLS: connection closed' }
        $got += $n
    }
    return , $buf
}

function Read-BoabTlsRecord {
    param([System.IO.Stream] $Stream, [datetime] $Deadline)
    $hdr = Read-BoabExact -Stream $Stream -Count 5 -Deadline $Deadline
    $len = Get-BoabU16 $hdr 3
    if ($len -gt 18432) { throw 'TLS: record overflow' }
    $data = Read-BoabExact -Stream $Stream -Count $len -Deadline $Deadline
    return [pscustomobject]@{ Type = [int]$hdr[0]; Header = $hdr; Data = $data }
}

function Send-BoabTlsHandshakeRecord {
    param([System.IO.Stream] $Stream, [byte[]] $Message, [int] $RecordVersion = 0x0301)
    $ms = [System.IO.MemoryStream]::new()
    Add-BoabU8 $ms 22; Add-BoabU16 $ms $RecordVersion; Add-BoabU16 $ms $Message.Length; Add-BoabBytes $ms $Message
    $bytes = $ms.ToArray()
    $Stream.Write($bytes, 0, $bytes.Length)
    $Stream.Flush()
}

function Get-BoabNextHandshakeMessage {
    <# Pop one complete handshake message (with header) from the buffer, or $null. #>
    param([System.Collections.Generic.List[byte]] $Buffer)
    if ($Buffer.Count -lt 4) { return $null }
    $len = ([int]$Buffer[1] -shl 16) -bor ([int]$Buffer[2] -shl 8) -bor [int]$Buffer[3]
    if ($Buffer.Count -lt 4 + $len) { return $null }
    $msg = $Buffer.GetRange(0, 4 + $len).ToArray()
    $Buffer.RemoveRange(0, 4 + $len)
    return , $msg
}

# ----------------------------------------------------------------------------
# Certificate validation (webpki approximation)
# ----------------------------------------------------------------------------

function Get-BoabX509SubjectAltNames {
    <# dNSName and iPAddress entries of the subjectAltName extension. #>
    param([byte[]] $Der)
    $dns = [System.Collections.Generic.List[string]]::new()
    $ips = [System.Collections.Generic.List[object]]::new()
    $cert = Read-BoabDerHeader -Bytes $Der -Offset 0
    $top = Get-BoabDerChildren -Bytes $Der -Header $cert
    $tbsFields = Get-BoabDerChildren -Bytes $Der -Header $top[0]
    foreach ($f in $tbsFields) {
        if ($f.Class -ne 2 -or $f.Tag -ne 3) { continue }
        $extsSeq = (Get-BoabDerChildren -Bytes $Der -Header $f)[0]
        foreach ($ext in (Get-BoabDerChildren -Bytes $Der -Header $extsSeq)) {
            $parts = Get-BoabDerChildren -Bytes $Der -Header $ext
            if ((Read-BoabDerOid -Bytes $Der -Header $parts[0]) -ne '2.5.29.17') { continue }
            $os = $parts[$parts.Count - 1]
            $gnSeq = Read-BoabDerHeader -Bytes $Der -Offset $os.ContentStart -Limit $os.End
            foreach ($gn in (Get-BoabDerChildren -Bytes $Der -Header $gnSeq)) {
                if ($gn.Class -ne 2) { continue }
                if ($gn.Tag -eq 2) { $dns.Add([System.Text.Encoding]::ASCII.GetString((Get-BoabDerContent -Bytes $Der -Header $gn))) }
                elseif ($gn.Tag -eq 7) { $ips.Add((Get-BoabDerContent -Bytes $Der -Header $gn)) }
            }
        }
    }
    return [pscustomobject]@{ Dns = $dns; Ip = $ips }
}

function Test-BoabDnsNameMatch {
    <# webpki-style presented-vs-reference DNS name match (SAN only, leftmost-label wildcard). #>
    param([string] $Presented, [string] $Reference)
    $p = $Presented.ToLowerInvariant().TrimEnd('.')
    $r = $Reference.ToLowerInvariant().TrimEnd('.')
    if ($p -ceq $r) { return $true }
    if ($p.StartsWith('*.')) {
        $suffix = $p.Substring(1) # ".example.com"
        if ($suffix.IndexOf([char]'.', 1) -lt 0) { return $false } # no wildcard directly under a TLD
        $dot = $r.IndexOf([char]'.')
        if ($dot -le 0) { return $false }
        return ($r.Substring($dot) -ceq $suffix)
    }
    return $false
}

function Get-BoabCertKeyInfo {
    <# Key type/size of an X509Certificate2: @{ Type = 'RSA'|'EC'|'Ed25519'|'other'; Bits; Curve }. #>
    param([System.Security.Cryptography.X509Certificates.X509Certificate2] $Cert)
    $oid = $Cert.PublicKey.Oid.Value
    if ($oid -eq '1.2.840.113549.1.1.1') {
        $rsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($Cert)
        try { return @{ Type = 'RSA'; Bits = $rsa.KeySize; Curve = $null } } finally { if ($rsa) { $rsa.Dispose() } }
    }
    if ($oid -eq '1.2.840.10045.2.1') {
        $curve = $null
        try {
            $pd = $Cert.PublicKey.EncodedParameters.RawData
            $h = Read-BoabDerHeader -Bytes $pd -Offset 0
            $curve = Read-BoabDerOid -Bytes $pd -Header $h
        }
        catch { $curve = $null }
        return @{ Type = 'EC'; Bits = 0; Curve = $curve }
    }
    if ($oid -eq '1.3.101.112') { return @{ Type = 'Ed25519'; Bits = 255; Curve = $null } }
    return @{ Type = 'other'; Bits = 0; Curve = $null }
}

function Test-BoabWebpkiKeyOk {
    <# Can webpki/ring verify signatures made with this key? RSA 2048-8192, P-256/P-384, Ed25519. #>
    param($KeyInfo)
    switch ($KeyInfo.Type) {
        'RSA' { return ($KeyInfo.Bits -ge 2048 -and $KeyInfo.Bits -le 8192) }
        'EC' { return ($KeyInfo.Curve -in '1.2.840.10045.3.1.7', '1.3.132.0.34') }
        'Ed25519' { return $true }
    }
    return $false
}

function Test-BoabWebpkiSignatureOk {
    <# Is (signature algorithm, issuer key) a combination webpki accepts? #>
    param([string] $SigOid, $IssuerKey)
    switch ($SigOid) {
        { $_ -in '1.2.840.113549.1.1.11', '1.2.840.113549.1.1.12', '1.2.840.113549.1.1.13', '1.2.840.113549.1.1.10' } {
            return ($IssuerKey.Type -eq 'RSA' -and (Test-BoabWebpkiKeyOk $IssuerKey))
        }
        { $_ -in '1.2.840.10045.4.3.2', '1.2.840.10045.4.3.3' } {
            return ($IssuerKey.Type -eq 'EC' -and (Test-BoabWebpkiKeyOk $IssuerKey))
        }
        '1.3.101.112' { return ($IssuerKey.Type -eq 'Ed25519') }
    }
    return $false
}

function Test-BoabTlsServerCertificate {
    <#
    .SYNOPSIS
    Approximates rustls' WebPkiServerVerifier: the chain must build to a root in
    the OS trust store (Rust uses the Mozilla roots from webpki-roots) for
    serverAuth at the current time, no revocation checks; the name must match a
    SAN (the CN is ignored); every signature in the chain must use an algorithm
    webpki supports (no SHA-1, no ecdsa-with-SHA512, RSA keys 2048-8192 bits);
    and the leaf key must be usable for the handshake signature.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [System.Collections.Generic.List[object]] $Chain,
        [Parameter(Mandatory)] [AllowEmptyString()] [string] $ServerName,
        [AllowNull()] [byte[]] $IpBytes
    )
    if ($Chain.Count -eq 0) { return $false }
    $X509 = [System.Security.Cryptography.X509Certificates.X509Certificate2]
    $leaf = $X509::new([byte[]]$Chain[0])
    $chainObj = [System.Security.Cryptography.X509Certificates.X509Chain]::new()
    try {
        $chainObj.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
        [void]$chainObj.ChainPolicy.ApplicationPolicy.Add([System.Security.Cryptography.Oid]::new('1.3.6.1.5.5.7.3.1'))
        for ($i = 1; $i -lt $Chain.Count; $i++) {
            try { [void]$chainObj.ChainPolicy.ExtraStore.Add($X509::new([byte[]]$Chain[$i])) } catch { $null = $_ }
        }
        if (-not $chainObj.Build($leaf)) { return $false }

        $san = Get-BoabX509SubjectAltNames -Der ([byte[]]$Chain[0])
        $nameOk = $false
        if ($null -ne $IpBytes) {
            foreach ($ip in $san.Ip) { if (Test-BoabBytesEqual ([byte[]]$ip) $IpBytes) { $nameOk = $true; break } }
        }
        else {
            foreach ($d in $san.Dns) { if (Test-BoabDnsNameMatch -Presented $d -Reference $ServerName) { $nameOk = $true; break } }
        }
        if (-not $nameOk) { return $false }

        $elements = @($chainObj.ChainElements | ForEach-Object { $_.Certificate })
        if (-not (Test-BoabWebpkiKeyOk (Get-BoabCertKeyInfo $elements[0]))) { return $false }
        for ($i = 0; $i -lt $elements.Count - 1; $i++) {
            $issuerKey = Get-BoabCertKeyInfo $elements[$i + 1]
            if (-not (Test-BoabWebpkiSignatureOk -SigOid $elements[$i].SignatureAlgorithm.Value -IssuerKey $issuerKey)) { return $false }
        }
        return $true
    }
    finally {
        $chainObj.Dispose()
    }
}

# ----------------------------------------------------------------------------
# Handshake
# ----------------------------------------------------------------------------

function Invoke-BoabTlsProtocol {
    <# The TLS part of the handshake over an open stream. Throws on any failure. #>
    param(
        [System.IO.Stream] $Stream,
        [string] $HostName,
        [bool] $IsDns,
        [bool] $OfferTls13,
        [datetime] $Deadline
    )
    $sni = if ($IsDns) { $HostName } else { $null }
    $random = Get-BoabRandomBytes 32
    $sessionId = if ($OfferTls13) { Get-BoabRandomBytes 32 } else { [byte[]]::new(0) }
    $shares = @()
    if ($OfferTls13) { $shares = @(New-BoabKeyShare -Group 0x001D) }
    $ch1 = New-BoabTlsClientHello -OfferTls13 $OfferTls13 -ServerName $sni -Random $random -SessionId $sessionId -KeyShares $shares -Cookie $null
    Send-BoabTlsHandshakeRecord -Stream $Stream -Message $ch1

    $hsBuf = [System.Collections.Generic.List[byte]]::new()
    $readPlainMessage = {
        while ($true) {
            $m = Get-BoabNextHandshakeMessage -Buffer $hsBuf
            if ($null -ne $m) { return , $m }
            $rec = Read-BoabTlsRecord -Stream $Stream -Deadline $Deadline
            if ($rec.Type -eq 22) { $hsBuf.AddRange([byte[]]$rec.Data) }
            elseif ($rec.Type -eq 21) { throw 'TLS: alert received' }
            elseif ($rec.Type -eq 20) { continue }
            else { throw 'TLS: unexpected record' }
        }
    }

    $shMsg = & $readPlainMessage
    $sh = ConvertFrom-BoabTlsServerHello -Message $shMsg
    $tls13Suites = Get-BoabTls13Suites
    $tls12Suites = Get-BoabTls12Suites
    $transcriptParts = [System.Collections.Generic.List[object]]::new()
    $transcriptParts.Add($ch1)
    $share = if ($shares.Count -gt 0) { $shares[0] } else { $null }

    if ($sh.IsHelloRetry) {
        if (-not $OfferTls13 -or $sh.SelectedVersion -ne 0x0304) { throw 'TLS: bad HelloRetryRequest' }
        if ($tls13Suites -notcontains $sh.CipherSuite) { throw 'TLS: bad cipher suite' }
        if ($null -eq $sh.KeyShareGroup -or (Get-BoabTlsOfferedGroups) -notcontains $sh.KeyShareGroup -or $sh.KeyShareGroup -eq $share.Group) {
            throw 'TLS: bad HelloRetryRequest group'
        }
        $hashAlg = if ($sh.CipherSuite -eq 0x1302) { 'SHA384' } else { 'SHA256' }
        $ch1Hash = Get-BoabDigest $hashAlg $ch1
        $synthetic = Join-BoabBytes @([byte[]]@(254, 0, 0, $ch1Hash.Length), $ch1Hash)
        $share = New-BoabKeyShare -Group $sh.KeyShareGroup
        $ch2 = New-BoabTlsClientHello -OfferTls13 $true -ServerName $sni -Random $random -SessionId $sessionId -KeyShares @($share) -Cookie $sh.Cookie
        Send-BoabTlsHandshakeRecord -Stream $Stream -Message $ch2 -RecordVersion 0x0303
        $transcriptParts.Clear()
        $transcriptParts.Add($synthetic); $transcriptParts.Add($shMsg); $transcriptParts.Add($ch2)
        $shMsg = & $readPlainMessage
        $sh = ConvertFrom-BoabTlsServerHello -Message $shMsg
        if ($sh.IsHelloRetry) { throw 'TLS: second HelloRetryRequest' }
    }
    $transcriptParts.Add($shMsg)

    $certs = $null
    $version = $null
    $group = $null
    if ($sh.SelectedVersion -eq 0x0304) {
        if (-not $OfferTls13) { throw 'TLS: unexpected TLS 1.3' }
        if ($tls13Suites -notcontains $sh.CipherSuite) { throw 'TLS: bad cipher suite' }
        if ($null -eq $sh.KeySharePublic -or $sh.KeyShareGroup -ne $share.Group) { throw 'TLS: bad key share' }
        if ($hsBuf.Count -ne 0) { throw 'TLS: data after ServerHello' }
        $version = 'TLSv1.3'
        $hashAlg = if ($sh.CipherSuite -eq 0x1302) { 'SHA384' } else { 'SHA256' }
        $hashLen = if ($hashAlg -eq 'SHA384') { 48 } else { 32 }
        $keyLen = if ($sh.CipherSuite -eq 0x1301) { 16 } else { 32 }
        $shared = Get-BoabSharedSecret -Share $share -PeerPublic $sh.KeySharePublic
        $zeros = [byte[]]::new($hashLen)
        $early = Get-BoabHmac $hashAlg $zeros $zeros
        $derived = Invoke-BoabHkdfExpandLabel $hashAlg $early 'derived' (Get-BoabDigest $hashAlg ([byte[]]::new(0))) $hashLen
        $hsSecret = Get-BoabHmac $hashAlg $derived $shared
        $thash = Get-BoabDigest $hashAlg (Join-BoabBytes $transcriptParts.ToArray())
        $sHs = Invoke-BoabHkdfExpandLabel $hashAlg $hsSecret 's hs traffic' $thash $hashLen
        $key = Invoke-BoabHkdfExpandLabel $hashAlg $sHs 'key' ([byte[]]::new(0)) $keyLen
        $iv = Invoke-BoabHkdfExpandLabel $hashAlg $sHs 'iv' ([byte[]]::new(0)) 12
        [long]$seq = 0
        while ($null -eq $certs) {
            $m = Get-BoabNextHandshakeMessage -Buffer $hsBuf
            if ($null -ne $m) {
                switch ([int]$m[0]) {
                    8 { }  # EncryptedExtensions
                    13 { } # CertificateRequest
                    11 { $certs = ConvertFrom-BoabTlsCertificateMessage -Message $m -Tls13 $true }
                    default { throw 'TLS: unexpected handshake message' }
                }
                continue
            }
            $rec = Read-BoabTlsRecord -Stream $Stream -Deadline $Deadline
            if ($rec.Type -eq 20) { continue }
            if ($rec.Type -eq 21) { throw 'TLS: alert received' }
            if ($rec.Type -ne 23) { throw 'TLS: unexpected record' }
            $inner = Unprotect-BoabTlsRecord -Suite $sh.CipherSuite -Key $key -Iv $iv -Seq $seq -Header $rec.Header -Payload $rec.Data
            $seq++
            if ($inner[0] -eq 22) { $hsBuf.AddRange([byte[]]$inner[1]) }
            elseif ($inner[0] -eq 21) { throw 'TLS: alert received' }
            else { throw 'TLS: unexpected record' }
        }
    }
    elseif ($sh.SelectedVersion -eq 0x0303) {
        if ($sh.Extensions.Contains('43')) { throw 'TLS: supported_versions in TLS 1.2 ServerHello' }
        if ($tls12Suites -notcontains $sh.CipherSuite) { throw 'TLS: bad cipher suite' }
        if ($OfferTls13) {
            $tail = Get-BoabSlice $sh.Random 24 8
            $sentinel = [byte[]](0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01)
            if (Test-BoabBytesEqual ([byte[]]$tail) $sentinel) { throw 'TLS: downgrade detected' }
        }
        $version = 'TLSv1.2'
        while ($null -eq $certs) {
            $m = & $readPlainMessage
            switch ([int]$m[0]) {
                11 { $certs = ConvertFrom-BoabTlsCertificateMessage -Message $m -Tls13 $false }
                default { throw 'TLS: expected Certificate' }
            }
        }
        # ServerKeyExchange names the curve: curve_type 3 (named_curve), then the group.
        $m = & $readPlainMessage
        if ([int]$m[0] -eq 12 -and $m.Length -gt 6 -and $m[4] -eq 3) { $group = Get-BoabU16 $m 5 }
    }
    else {
        throw 'TLS: unsupported protocol version'
    }

    if ($version -eq 'TLSv1.3') { $group = $sh.KeyShareGroup }
    return [pscustomobject]@{
        NegotiatedVersion = $version
        CipherSuiteCode   = $sh.CipherSuite
        CipherSuite       = (Get-BoabTlsCipherSuiteName -Code $sh.CipherSuite)
        CertChain         = $certs
        Alpn              = $null
        KeyExchangeGroup  = $group
    }
}

function Invoke-BoabTlsHandshake {
    <#
    .SYNOPSIS
    Port of tls.rs `handshake`. Returns NegotiatedVersion ('TLSv1.3' or
    'TLSv1.2'), CipherSuite (rustls name), CertChain (DER list as the server
    sent it), Alpn ($null; Boab offers no ALPN) and KeyExchangeGroup
    (group codepoint).
    .DESCRIPTION
    Throws an exception whose message is the outer Rust error text:
    "target must be host:port, got <t>", "invalid port in target <t>",
    "invalid server name: <host>", "TCP connect timeout", "TCP connect",
    "TLS handshake timeout" or "TLS handshake". The real cause is kept in
    InnerException.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $Target,
        [UInt64] $TimeoutSeconds = 10,
        [ValidateSet('PreferTls13', 'Tls12Only')] [string] $Policy = 'PreferTls13',
        [string] $StartTls
    )
    $hp = Split-BoabTlsTarget -Target $Target
    $hostName = [string]$hp[0]
    $port = [int]$hp[1]
    $isDns = Test-BoabDnsName -Name $hostName
    $ipBytes = $null
    if (-not $isDns) {
        $ipBytes = ConvertFrom-BoabIpLiteral -Text $hostName
        if ($null -eq $ipBytes) { throw "invalid server name: $hostName" }
    }
    $timeoutMs = [int][Math]::Min([double]$TimeoutSeconds * 1000, [int]::MaxValue)

    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $done = $false
        try {
            $connect = $client.ConnectAsync($hostName, $port)
            $done = $connect.Wait($timeoutMs)
        }
        catch {
            throw [System.Exception]::new('TCP connect', $_.Exception)
        }
        if (-not $done) { throw [System.Exception]::new('TCP connect timeout') }

        $deadline = [datetime]::UtcNow.AddMilliseconds($timeoutMs)
        if ($StartTls) { Invoke-BoabStartTls -Protocol $StartTls -Stream $client.GetStream() -Deadline $deadline }
        try {
            $result = Invoke-BoabTlsProtocol -Stream $client.GetStream() -HostName $hostName -IsDns $isDns -OfferTls13 ($Policy -eq 'PreferTls13') -Deadline $deadline
            $sn = if ($isDns) { $hostName } else { '' }
            # Recorded, not enforced: Boab inventories what an endpoint presents and
            # sends it no data, so an internal CA or expired certificate is a result.
            $trusted = $false
            try { $trusted = Test-BoabTlsServerCertificate -Chain $result.CertChain -ServerName $sn -IpBytes $ipBytes }
            catch { Write-Debug "certificate trust check failed: $($_.Exception.Message)" }
            $result | Add-Member -NotePropertyName CertificateTrusted -NotePropertyValue ([bool]$trusted)
            return $result
        }
        catch {
            $isTimeout = $false
            $ex = $_.Exception
            while ($null -ne $ex) {
                if ($ex -is [System.TimeoutException]) { $isTimeout = $true; break }
                $ex = $ex.InnerException
            }
            if ($isTimeout -or [datetime]::UtcNow -ge $deadline) {
                throw [System.Exception]::new('TLS handshake timeout', $_.Exception)
            }
            throw [System.Exception]::new('TLS handshake', $_.Exception)
        }
    }
    finally {
        $client.Dispose()
    }
}

# ----------------------------------------------------------------------------
# STARTTLS. Port of src/scanners/tls/starttls.rs.
# ----------------------------------------------------------------------------

# Most plain text read before TLS, from a server that may never stop talking.
$script:BoabStartTlsMaxReply = 16 * 1024

# Name in results and error messages, prefixes, and usual ports.
$script:BoabStartTlsProtocols = @(
    @{ Name = 'SMTP'; Prefixes = @('smtp'); Ports = @(25, 587) }
    @{ Name = 'IMAP'; Prefixes = @('imap'); Ports = @(143) }
    @{ Name = 'POP3'; Prefixes = @('pop3'); Ports = @(110) }
    @{ Name = 'FTP'; Prefixes = @('ftp'); Ports = @(21) }
    @{ Name = 'LDAP'; Prefixes = @('ldap'); Ports = @(389) }
    @{ Name = 'PostgreSQL'; Prefixes = @('postgres', 'postgresql'); Ports = @(5432) }
    @{ Name = 'MySQL'; Prefixes = @('mysql', 'mariadb'); Ports = @(3306) }
)

# Prefixes for TLS from the first byte, and the port each one stands for.
$script:BoabDirectTls = @{ tls = 443; https = 443; ldaps = 636; imaps = 993; pop3s = 995; smtps = 465; ftps = 990 }

function Split-BoabStartTlsTarget {
    <#
    .SYNOPSIS
    Work out Address (host:port) and Protocol, the one to speak before TLS, from a
    host, a host:port or a URL. A prefix such as postgres:// names the protocol, and
    without one the usual port decides. An unknown prefix is left as it is.
    #>
    param([Parameter(Mandatory)] [AllowEmptyString()] [string] $Target)
    $mark = $Target.IndexOf('://', [StringComparison]::Ordinal)
    $rest = if ($mark -lt 0) { $Target } else { $Target.Substring($mark + 3) }
    $rest = $rest.Split([char[]]'/?#')[0]
    $hasPort = if ($rest.StartsWith('[')) { -not $rest.EndsWith(']') } else { $rest.Contains(':') }
    $withPort = { param([int] $Port) if ($hasPort) { $rest } else { "${rest}:$Port" } }
    $row = $null
    if ($mark -lt 0) {
        $address = & $withPort 443
        if ($address -match ':\+?([0-9]{1,5})$') {
            $port = [int]$Matches[1]
            $row = $script:BoabStartTlsProtocols | Where-Object { $_.Ports -contains $port } | Select-Object -First 1
        }
    }
    else {
        $scheme = $Target.Substring(0, $mark).ToLowerInvariant()
        $row = $script:BoabStartTlsProtocols | Where-Object { $_.Prefixes -ccontains $scheme } | Select-Object -First 1
        $address = if ($script:BoabDirectTls.ContainsKey($scheme)) { & $withPort $script:BoabDirectTls[$scheme] }
            elseif ($row) { & $withPort $row.Ports[0] } else { $Target }
    }
    [pscustomobject]@{ Address = $address; Protocol = $(if ($row) { $row.Name }) }
}

function Get-BoabActiveTlsTarget {
    <# Port of `active_targets`: each address once, without excluded ones. #>
    param([AllowEmptyCollection()] [string[]] $Targets, [string[]] $Exclude = @())
    $excluded = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($x in $Exclude) { [void]$excluded.Add((Split-BoabStartTlsTarget -Target $x.Trim()).Address) }
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($raw in $Targets) {
        $target = $raw.Trim()
        if ($target.Length -eq 0) { continue }
        # Someone may paste a database URL. Results and messages must not repeat its password.
        if ($target.Contains('@')) { throw "a TLS target contains '@': give host:port without a user name or password" }
        $split = Split-BoabStartTlsTarget -Target $target
        if (-not $excluded.Contains($split.Address) -and $seen.Add($split.Address)) { $split }
    }
}

function Read-BoabStartTlsLine {
    # One line in upper case, read a byte at a time so that no TLS byte is lost.
    param([System.IO.Stream] $Stream, [datetime] $Deadline)
    $line = [System.Collections.Generic.List[byte]]::new()
    while (($next = (Read-BoabExact -Stream $Stream -Count 1 -Deadline $Deadline)[0]) -ne 10) {
        $line.Add($next)
        if ($line.Count -gt $script:BoabStartTlsMaxReply) { throw 'unexpected reply' }
    }
    return [System.Text.Encoding]::UTF8.GetString($line.ToArray()).TrimEnd().ToUpperInvariant()
}

function Read-BoabNumberedReply {
    # A reply of SMTP or FTP: "220-" starts a longer one, which "220 " ends.
    param([System.IO.Stream] $Stream, [datetime] $Deadline)
    $lines = [System.Collections.Generic.List[string]]::new()
    $size = 0
    while ($true) {
        $line = Read-BoabStartTlsLine -Stream $Stream -Deadline $Deadline
        $numbered = $line -match '^[0-9]{3}'
        if (-not $numbered -and $lines.Count -eq 0) { throw 'unexpected reply' }
        $lines.Add($line)
        if ($numbered -and ($line.Length -eq 3 -or $line[3] -eq ' ')) {
            return [pscustomobject]@{ Code = [int]$line.Substring(0, 3); Lines = $lines }
        }
        $size += $line.Length + 1
        if ($size -gt $script:BoabStartTlsMaxReply) { throw 'unexpected reply' }
    }
}

function Get-BoabLdapResult {
    # Result code of an ExtendedResponse: message ID, then [APPLICATION 24]
    # holding the code as its first value.
    param([byte[]] $Message)
    if ($Message.Length -gt 2 -and $Message[0] -eq 0x02) {
        $at = 2 + $Message[1]
        if ($Message.Length -gt $at + 1 -and $Message[$at] -eq 0x78) {
            $at += 2 + $(if ($Message[$at + 1] -lt 0x80) { 0 } else { $Message[$at + 1] -band 0x7f })
            if ($Message.Length -gt $at + 2 -and $Message[$at] -eq 0x0a -and $Message[$at + 1] -eq 0x01) { return [int]$Message[$at + 2] }
        }
    }
    throw 'unexpected reply'
}

function Request-BoabStartTls {
    <#
    .SYNOPSIS
    Ask a server that starts in plain text to turn to TLS: $true when it agrees,
    and the next byte then belongs to TLS. Says just enough for that: it never
    logs in, and any other answer ends the connection.
    #>
    param([string] $Protocol, [System.IO.Stream] $Stream, [datetime] $Deadline)
    $io = @{ Stream = $Stream; Deadline = $Deadline }
    $send = { param([byte[]] $Data) $Stream.Write($Data, 0, $Data.Length); $Stream.Flush() }
    $say = { param([string] $Text) & $send ([System.Text.Encoding]::ASCII.GetBytes("$Text`r`n")) }
    $expect = { param([bool] $Condition) if (-not $Condition) { throw 'unexpected reply' } }
    switch -CaseSensitive ($Protocol) {
        'SMTP' {
            & $expect ((Read-BoabNumberedReply @io).Code -eq 220)
            & $say 'EHLO boab.invalid'
            $reply = Read-BoabNumberedReply @io
            if ($reply.Code -ne 250 -or -not ($reply.Lines -cmatch '^.{4}STARTTLS$')) { return $false }
            & $say 'STARTTLS'
            return (Read-BoabNumberedReply @io).Code -eq 220
        }
        'FTP' {
            & $expect ((Read-BoabNumberedReply @io).Code -eq 220)
            & $say 'AUTH TLS'
            return (Read-BoabNumberedReply @io).Code -eq 234
        }
        'IMAP' {
            & $expect ((Read-BoabStartTlsLine @io).StartsWith('* OK', [StringComparison]::Ordinal))
            & $say 'a1 STARTTLS'
            while ($true) {
                $line = Read-BoabStartTlsLine @io
                if ($line.StartsWith('A1 ', [StringComparison]::Ordinal)) { return $line.StartsWith('A1 OK', [StringComparison]::Ordinal) }
            }
        }
        'POP3' {
            & $expect ((Read-BoabStartTlsLine @io).StartsWith('+OK', [StringComparison]::Ordinal))
            & $say 'STLS'
            return (Read-BoabStartTlsLine @io).StartsWith('+OK', [StringComparison]::Ordinal)
        }
        'LDAP' {
            # ExtendedRequest for StartTLS (RFC 4511, section 4.14).
            & $send ([byte[]](0x30, 0x1d, 0x02, 0x01, 0x01, 0x77, 0x18, 0x80, 0x16) + [System.Text.Encoding]::ASCII.GetBytes('1.3.6.1.4.1.1466.20037'))
            $header = Read-BoabExact @io -Count 2
            & $expect ($header[0] -eq 0x30 -and ($header[1] -le 0x7f -or ($header[1] -ge 0x81 -and $header[1] -le 0x84)))
            [long]$length = $header[1]
            if ($length -gt 0x7f) {
                $length = 0
                foreach ($b in (Read-BoabExact @io -Count ($header[1] -band 0x7f))) { $length = $length * 256 + $b }
            }
            & $expect ($length -le $script:BoabStartTlsMaxReply)
            return (Get-BoabLdapResult -Message (Read-BoabExact @io -Count $length)) -eq 0
        }
        'PostgreSQL' {
            # SSLRequest: length 8, then the code 1234.5679.
            & $send ([byte[]](0, 0, 0, 8, 4, 210, 22, 47))
            $answer = [char](Read-BoabExact @io -Count 1)[0]
            & $expect ($answer -ceq 'S' -or $answer -ceq 'N')
            return $answer -ceq 'S'
        }
        'MySQL' {
            $header = Read-BoabExact @io -Count 4
            $length = $header[0] + 256 * $header[1]
            & $expect ($header[2] -eq 0 -and $length -le $script:BoabStartTlsMaxReply)
            $greeting = Read-BoabExact @io -Count $length
            & $expect ($length -gt 0 -and $greeting[0] -eq 10)
            # The version text, a connection ID (4), part of the challenge (8) and a
            # filler (1) come before the lower capability flags.
            $versionEnd = [Array]::IndexOf($greeting, [byte]0)
            & $expect ($versionEnd -ge 0 -and $length -ge $versionEnd + 16)
            if (-not ($greeting[$versionEnd + 15] -band 0x08)) { return $false }
            # SSLRequest: protocol 4.1, TLS and secure authentication, 16 MiB
            # packets, UTF-8, then 23 unused bytes.
            & $send ([byte[]](32, 0, 0, 1, 0x00, 0x8a, 0, 0, 0, 0, 0, 1, 33) + [byte[]]::new(23))
            return $true
        }
    }
}

function Invoke-BoabStartTls {
    <# Turn the connection to TLS, or throw "<protocol> STARTTLS" with the reason inside. #>
    param([string] $Protocol, [System.IO.Stream] $Stream, [datetime] $Deadline)
    try {
        if (-not (Request-BoabStartTls -Protocol $Protocol -Stream $Stream -Deadline $Deadline)) { throw 'the server does not offer it' }
    }
    catch {
        if ($_.Exception.GetBaseException() -is [System.TimeoutException]) { throw [System.Exception]::new("$Protocol STARTTLS timeout") }
        $reason = if ($_.Exception.Message -ceq 'TLS: connection closed') { [System.Exception]::new('connection closed') } else { $_.Exception }
        throw [System.Exception]::new("$Protocol STARTTLS", $reason)
    }
}

# ----------------------------------------------------------------------------
# Scanner
# ----------------------------------------------------------------------------

# Finalised post-quantum groups offered by --probe-pqc, strongest hybrid first.
function Get-BoabPqcProbeGroups { return , [int[]]@(0x11ED, 0x11EC, 0x11EB, 0x0202, 0x0201) }

function New-BoabPqcProbeClientHello {
    <# ClientHello message (with header) offering TLS 1.3 with only post-quantum groups and no key share. #>
    param([AllowNull()] [string] $ServerName)
    $ext = [System.IO.MemoryStream]::new()
    if (-not [string]::IsNullOrEmpty($ServerName)) {
        $name = [System.Text.Encoding]::ASCII.GetBytes($ServerName.TrimEnd('.'))
        Add-BoabU16 $ext 0x0000; Add-BoabU16 $ext ($name.Length + 5); Add-BoabU16 $ext ($name.Length + 3)
        Add-BoabU8 $ext 0; Add-BoabU16 $ext $name.Length; Add-BoabBytes $ext $name
    }
    Add-BoabU16 $ext 0x002B; Add-BoabU16 $ext 3; Add-BoabU8 $ext 2; Add-BoabU16 $ext 0x0304
    $groups = Get-BoabPqcProbeGroups
    $schemes = [int[]]@(0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906)
    foreach ($list in @(@(0x000A, $groups), @(0x000D, $schemes))) {
        $values = [int[]]$list[1]
        Add-BoabU16 $ext $list[0]; Add-BoabU16 $ext (2 + 2 * $values.Count); Add-BoabU16 $ext (2 * $values.Count)
        foreach ($v in $values) { Add-BoabU16 $ext $v }
    }
    Add-BoabU16 $ext 0x0033; Add-BoabU16 $ext 2; Add-BoabU16 $ext 0 # key_share: none, please choose a group
    $extBytes = $ext.ToArray()

    $body = [System.IO.MemoryStream]::new()
    Add-BoabU16 $body 0x0303
    Add-BoabBytes $body (Get-BoabRandomBytes 32)
    Add-BoabU8 $body 32; Add-BoabBytes $body (Get-BoabRandomBytes 32)
    $suites = Get-BoabTls13Suites
    Add-BoabU16 $body (2 * $suites.Count)
    foreach ($s in $suites) { Add-BoabU16 $body $s }
    Add-BoabU8 $body 1; Add-BoabU8 $body 0
    Add-BoabU16 $body $extBytes.Length; Add-BoabBytes $body $extBytes
    $b = $body.ToArray()
    $msg = [System.IO.MemoryStream]::new()
    Add-BoabU8 $msg 1; Add-BoabU24 $msg $b.Length; Add-BoabBytes $msg $b
    return , $msg.ToArray()
}

function Get-BoabPqcProbeOutcome {
    <# Port of `classify_pqc_probe_reply`: Outcome plus the selected Group, if any. #>
    param([int] $ContentType, [byte[]] $Body)
    $outcome = 'inconclusive'; $group = $null
    # handshake_failure, protocol_version and insufficient_security all mean the
    # server found nothing acceptable in a post-quantum-only offer.
    if ($ContentType -eq 21 -and $Body.Length -eq 2 -and $Body[1] -in 40, 70, 71) { $outcome = 'not_supported' }
    elseif ($ContentType -eq 22) {
        try {
            $hello = ConvertFrom-BoabTlsServerHello -Message $Body
            if ($hello.IsHelloRetry -and $hello.KeyShareGroup -in (Get-BoabPqcProbeGroups)) {
                $outcome = 'supported'; $group = [int]$hello.KeyShareGroup
            }
        }
        catch { Write-Debug "post-quantum probe reply not understood: $($_.Exception.Message)" }
    }
    [pscustomobject]@{ Outcome = $outcome; Group = $group }
}

function Invoke-BoabPqcProbe {
    <#
    Port of tls.rs `probe_pqc_group`. RFC 8446 (4.2.8) makes a server that
    supports an offered group name it in a HelloRetryRequest when the client
    sends no key share, so support is proven without implementing ML-KEM.
    #>
    param([string] $Target, [UInt64] $TimeoutSeconds, [string] $StartTls)
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $hp = Split-BoabTlsTarget -Target $Target
        $hostName = [string]$hp[0]
        $deadline = [datetime]::UtcNow.AddSeconds($TimeoutSeconds)
        if (-not $client.ConnectAsync($hostName, [int]$hp[1]).Wait([int]($TimeoutSeconds * 1000))) { throw 'TCP connect timeout' }
        $stream = $client.GetStream()
        if ($StartTls) { Invoke-BoabStartTls -Protocol $StartTls -Stream $stream -Deadline $deadline }
        $sni = if (Test-BoabDnsName -Name $hostName) { $hostName } else { $null }
        Send-BoabTlsHandshakeRecord -Stream $stream -Message (New-BoabPqcProbeClientHello -ServerName $sni)
        $record = Read-BoabTlsRecord -Stream $stream -Deadline $deadline
        return (Get-BoabPqcProbeOutcome -ContentType $record.Type -Body $record.Data)
    }
    catch {
        Write-Debug "post-quantum probe of $Target inconclusive: $($_.Exception.Message)"
        return [pscustomobject]@{ Outcome = 'inconclusive'; Group = $null }
    }
    finally { $client.Dispose() }
}

function Get-BoabTlsPopulatedFindings {
    <# Port of `populate_findings` + `cert_finding_from_der`. #>
    param([string] $ScanId, [string] $Target, $Result, $PqcProbe, [string] $StartTls)
    $out = [System.Collections.Generic.List[object]]::new()
    $group = $Result.KeyExchangeGroup
    $classicalGroup = $null
    if ($null -ne $PqcProbe -and $null -ne $PqcProbe.Group) {
        # Record what a post-quantum capable client negotiates.
        if ($null -ne $group) { $classicalGroup = Get-BoabTlsGroupName $group }
        $group = $PqcProbe.Group
    }
    $groupName = if ($null -ne $group) { Get-BoabTlsGroupName $group }
    $endpointPqc = if ($null -eq $group -or $groupName -eq 'unknown') { 'unknown' }
        elseif (Test-BoabTlsPqGroup $group) { 'resistant' }
        elseif (Test-BoabTlsHybridGroup $group) { 'hybrid' } else { 'vulnerable' }
    $endpoint = [ordered]@{
        kind         = 'tls_endpoint'
        target       = $Target
        tls_version  = $Result.NegotiatedVersion
        cipher_suite = $Result.CipherSuite
        negotiated_group = $groupName
        negotiated_group_codepoint = $group
        alpn         = $Result.Alpn
        certificate_trusted = [bool]$Result.CertificateTrusted
        pqc_status   = $endpointPqc
    }
    if ($StartTls) { $endpoint['starttls'] = $StartTls }
    if ($null -ne $PqcProbe) {
        $endpoint['pqc_probe'] = $PqcProbe.Outcome
        $endpoint['classical_group'] = $classicalGroup
    }
    $out.Add((New-BoabFinding -ScanId $ScanId -SourceType 'host' -SourceLocation $Target -Evidence $endpoint -Confidence 'high'))
    foreach ($der in $Result.CertChain) {
        try {
            $out.Add((New-BoabCertificateFinding -ScanId $ScanId -Target $Target -Der ([byte[]]$der)))
        }
        catch {
            Write-Debug "could not parse cert from ${Target}: $($_.Exception.Message)"
        }
    }
    return , $out
}

function Get-BoabTlsErrorText {
    # "stage: cause", like the Rust error chain. The cause wording is .NET's.
    param([System.Exception] $Exception)
    if ($null -eq $Exception.InnerException) { return $Exception.Message }
    return '{0}: {1}' -f $Exception.Message, $Exception.InnerException.GetBaseException().Message
}

function Invoke-BoabTlsScan {
    <#
    .SYNOPSIS
    Scan TLS endpoints one after another. Port of `boab::scanners::tls::scan_targets`.
    .DESCRIPTION
    Returns an object[] (emitted as a single object, not unrolled) with one Scan
    per target that is not in -Exclude. A target whose handshake fails both with
    TLS 1.3+1.2 and with TLS 1.2 only gets status 'failed' and error_message
    "TLS handshake failed: tls13=<err> tls12=<err>"; scanning carries on.
    Between targets it sleeps for the -RateLimit interval, or 1 second when
    -RateLimit is not given. Throws when -RateLimit cannot be read.
    A certificate that does not verify is still recorded, with
    certificate_trusted = $false on the endpoint finding.
    Throws "--probe-hsts is not allowed in air-gapped mode" when -ProbeHsts is
    set while -AirGapped is $true.

    Parity notes: the evidence fields are the same as Rust's. Results can still
    differ where the trust decision differs: the OS trust store vs
    webpki-roots, and .NET chain building vs webpki path building.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)] [AllowEmptyCollection()] [string[]] $Targets,
        [string] $RateLimit,
        [UInt64] $TimeoutSeconds = 10,
        [switch] $ProbeHsts,
        [switch] $ProbePqc,
        [string[]] $Exclude = @(),
        [string] $Name,
        [bool] $AirGapped = $true
    )
    if ($ProbeHsts -and $AirGapped) {
        throw '--probe-hsts is not allowed in air-gapped mode'
    }
    if ($TimeoutSeconds -lt 1 -or $TimeoutSeconds -gt 600) {
        throw "invalid timeout_seconds $TimeoutSeconds (expected 1..=600)"
    }
    $hasName = $PSBoundParameters.ContainsKey('Name') -and $null -ne $Name
    $hasRate = $PSBoundParameters.ContainsKey('RateLimit') -and $null -ne $RateLimit
    $delay = [TimeSpan]::FromSeconds(1)
    if ($hasRate) {
        $delay = ConvertFrom-BoabRateLimit -Value $RateLimit
        if ($null -eq $delay) { throw "invalid rate limit '$RateLimit' (expected N/second or N/minute, N at least 1)" }
    }
    $scans = [System.Collections.Generic.List[object]]::new()
    foreach ($active in @(Get-BoabActiveTlsTarget -Targets $Targets -Exclude $Exclude)) {
        $target = $active.Address
        $startTls = $active.Protocol
        if ($scans.Count -gt 0) { Start-Sleep -Milliseconds ([int]$delay.TotalMilliseconds) }
        $scanName = if ($hasName) { $Name } else { "tls:$target" }
        $scan = New-BoabScan -Name $scanName -ScanType 'tls_endpoint' -Target $target
        $scan.status = 'running'
        $result = $null
        $err13 = $null
        $preTls = $false
        try {
            $result = Invoke-BoabTlsHandshake -Target $target -TimeoutSeconds $TimeoutSeconds -Policy 'PreferTls13' -StartTls $startTls
        }
        catch {
            $err13 = Get-BoabTlsErrorText $_.Exception
            if ($err13.StartsWith('target must be host:port,') -or $err13.StartsWith('unknown prefix in ') -or $err13.StartsWith('invalid port in target ') -or $err13.StartsWith('invalid server name: ') -or $err13.StartsWith('TCP connect') -or $err13 -cmatch '^\w+ STARTTLS') {
                $preTls = $true
            }
        }
        if ($null -eq $result) {
            if ($preTls) {
                $scan.status = 'failed'
                $scan.error_message = "TLS handshake failed: $err13"
            }
            else {
                try {
                    $result = Invoke-BoabTlsHandshake -Target $target -TimeoutSeconds $TimeoutSeconds -Policy 'Tls12Only' -StartTls $startTls
                }
                catch {
                    $scan.status = 'failed'
                    $scan.error_message = "TLS handshake failed: tls13=$err13 tls12=$(Get-BoabTlsErrorText $_.Exception)"
                }
            }
        }
        if ($null -ne $result) {
            $probe = $null
            if ($ProbePqc) {
                # Post-quantum groups exist only in TLS 1.3, which the first handshake offered.
                $probe = if ($result.NegotiatedVersion -ceq 'TLSv1.3') { Invoke-BoabPqcProbe -Target $target -TimeoutSeconds $TimeoutSeconds -StartTls $startTls }
                else { [pscustomobject]@{ Outcome = 'not_supported'; Group = $null } }
            }
            $scan.findings.AddRange((Get-BoabTlsPopulatedFindings -ScanId $scan.id -Target $target -Result $result -PqcProbe $probe -StartTls $startTls))
            $scan.status = 'completed'
        }
        $scan.config=[ordered]@{coverage_complete=($scan.status -ceq "completed")}
        $scan.completed_at = Get-BoabUtcNow
        $scans.Add($scan)
    }
    return , ([object[]]$scans.ToArray())
}
