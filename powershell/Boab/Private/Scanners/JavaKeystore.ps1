# JKS and JCEKS reader. Port of src/scanners/jks.rs. Protected key blobs are
# skipped by length and never decoded. The password only checks the store's
# integrity digest, as `keytool -list` does.

$script:BoabMaxKeystoreEntries = 100000

function Test-BoabJavaKeystore {
    param([byte[]]$Bytes)
    $Bytes.Length -ge 4 -and [System.Convert]::ToHexString($Bytes, 0, 4) -cin 'FEEDFEED', 'CECECECE'
}

# --- Bounded big-endian reader: @{ Bytes; Pos } --------------------------------

function Skip-BoabJksBytes {
    # Advance and return where the skipped bytes start.
    param([hashtable]$Reader, [long]$Count)
    if ($Count -lt 0 -or $Count -gt $Reader.Bytes.Length - $Reader.Pos) { throw 'truncated keystore' }
    $start = $Reader.Pos
    $Reader.Pos += [int]$Count
    $start
}

function Read-BoabJksNumber {
    param([hashtable]$Reader, [int]$Size)
    $start = Skip-BoabJksBytes $Reader $Size
    $value = 0L
    for ($i = 0; $i -lt $Size; $i++) { $value = ($value -shl 8) -bor $Reader.Bytes[$start + $i] }
    $value
}

function Read-BoabJksText {
    # Java's modified UTF-8: NUL is C0 80 and characters outside the BMP are
    # surrogate pairs of three bytes each. Invalid sequences become U+FFFD.
    param([hashtable]$Reader, [long]$Length = -1)
    if ($Length -lt 0) { $Length = Read-BoabJksNumber $Reader 2 }
    $b = $Reader.Bytes
    $i = Skip-BoabJksBytes $Reader $Length
    $end = $i + $Length
    $units = [System.Text.StringBuilder]::new()
    while ($i -lt $end) {
        $next = $i + 1 -lt $end -and ($b[$i + 1] -band 0xC0) -eq 0x80
        if ($b[$i] -lt 0x80) { [void]$units.Append([char]$b[$i]); $i++ }
        elseif (($b[$i] -band 0xE0) -eq 0xC0 -and $next) {
            [void]$units.Append([char]((($b[$i] -band 0x1F) -shl 6) -bor ($b[$i + 1] -band 0x3F)))
            $i += 2
        }
        elseif (($b[$i] -band 0xF0) -eq 0xE0 -and $next -and $i + 2 -lt $end -and ($b[$i + 2] -band 0xC0) -eq 0x80) {
            [void]$units.Append([char]((($b[$i] -band 0x0F) -shl 12) -bor (($b[$i + 1] -band 0x3F) -shl 6) -bor ($b[$i + 2] -band 0x3F)))
            $i += 3
        }
        else { [void]$units.Append([char]0xFFFD); $i++ }
    }
    # Lone surrogates cannot be stored as JSON.
    [System.Text.Encoding]::Unicode.GetString([System.Text.Encoding]::Unicode.GetBytes($units.ToString()))
}

function Read-BoabJksCertificate {
    param([hashtable]$Reader, [long]$Version)
    if ($Version -eq 2) { [void](Read-BoabJksText $Reader) } # certificate type
    $length = Read-BoabJksNumber $Reader 4
    $start = Skip-BoabJksBytes $Reader $length
    $der = [byte[]]::new($length)
    [Array]::Copy($Reader.Bytes, $start, $der, 0, $length)
    , $der
}

function Read-BoabJavaKeystore {
    <#
    .SYNOPSIS
    Entries of a JKS or JCEKS store: @{ StoreType; IntegrityVerified; Entries }.
    Each entry is @{ Alias; Type; Certificates; SealAlgorithm }, certificates leaf
    first. IntegrityVerified is $null when no password was given. Throws when the
    store is damaged.
    #>
    param([Parameter(Mandatory)][byte[]]$Bytes, [AllowNull()]$Password)
    $r = @{ Bytes = $Bytes; Pos = 0 }
    $store = @{
        StoreType         = $(if ((Read-BoabJksNumber $r 4) -eq 0xCECECECEL) { 'JCEKS' } else { 'JKS' })
        IntegrityVerified = $null
        Entries           = [System.Collections.Generic.List[object]]::new()
    }
    $version = Read-BoabJksNumber $r 4
    if ($version -ne 1 -and $version -ne 2) { throw "unsupported keystore version $version" }
    $count = Read-BoabJksNumber $r 4
    if ($count -gt $script:BoabMaxKeystoreEntries) { throw "keystore claims $count entries" }
    for ($n = 0; $n -lt $count; $n++) {
        $tag = Read-BoabJksNumber $r 4
        $entry = @{ Alias = (Read-BoabJksText $r); Type = ''; Certificates = [System.Collections.Generic.List[byte[]]]::new(); SealAlgorithm = $null }
        [void](Skip-BoabJksBytes $r 8) # creation date
        if ($tag -eq 1) {
            $entry.Type = 'private_key'
            [void](Skip-BoabJksBytes $r (Read-BoabJksNumber $r 4)) # encrypted private key, never decoded
            $chain = Read-BoabJksNumber $r 4
            if ($chain -gt $script:BoabMaxKeystoreEntries) { throw 'certificate chain too long' }
            for ($c = 0; $c -lt $chain; $c++) { $entry.Certificates.Add((Read-BoabJksCertificate $r $version)) }
        }
        elseif ($tag -eq 2) {
            $entry.Type = 'trusted_certificate'
            $entry.Certificates.Add((Read-BoabJksCertificate $r $version))
        }
        elseif ($tag -eq 3 -and $store.StoreType -ceq 'JCEKS') {
            $entry.Type = 'secret_key'
            $entry.SealAlgorithm = Read-BoabSealedObject $r
        }
        else { throw "unknown keystore entry tag $tag" }
        $store.Entries.Add($entry)
    }
    if ($null -ne $Password) {
        if ($Bytes.Length -lt $r.Pos + 20) { throw 'keystore integrity digest missing' }
        $sha1 = [System.Security.Cryptography.IncrementalHash]::CreateHash([System.Security.Cryptography.HashAlgorithmName]::SHA1)
        try {
            $sha1.AppendData([System.Text.Encoding]::BigEndianUnicode.GetBytes([string]$Password))
            $sha1.AppendData([System.Text.Encoding]::ASCII.GetBytes('Mighty Aphrodite'))
            $sha1.AppendData($Bytes, 0, $r.Pos)
            $store.IntegrityVerified = [System.Convert]::ToHexString($sha1.GetHashAndReset()) -ceq [System.Convert]::ToHexString($Bytes, $r.Pos, 20)
        }
        finally { $sha1.Dispose() }
    }
    $store
}

# --- Sealed secret keys --------------------------------------------------------
# Walks one Java serialisation stream to find where a sealed key ends. Primitive
# arrays, which hold the sealed bytes, are skipped by length and never copied.

function Read-BoabSealedObject {
    # What the key is sealed with (not the key's own algorithm), or $null.
    param([hashtable]$Reader)
    if ((Read-BoabJksNumber $Reader 4) -ne 0xACED0005L) { throw 'JCEKS secret key entry is not a Java serialisation stream' }
    # Handles holds class descriptors by handle, and $null for every other object.
    $s = @{ Reader = $Reader; Handles = [System.Collections.Generic.List[object]]::new(); Strings = [System.Collections.Generic.List[string]]::new(); Depth = 0 }
    $tag = Read-BoabJksNumber $Reader 1
    if (-not (Skip-BoabJavaBlock $s $tag)) { Read-BoabJavaObject $s $tag }
    for ($i = $s.Strings.Count - 1; $i -ge 0; $i--) { if ($s.Strings[$i] -cmatch '^PBE|With|^AES') { return $s.Strings[$i] } }
}

function Skip-BoabJavaBlock {
    param([hashtable]$S, [long]$Tag)
    if ($Tag -eq 0x77) { [void](Skip-BoabJksBytes $S.Reader (Read-BoabJksNumber $S.Reader 1)); return $true }
    if ($Tag -eq 0x7A) { [void](Skip-BoabJksBytes $S.Reader (Read-BoabJksNumber $S.Reader 4)); return $true }
    $false
}

function Add-BoabJavaHandle {
    param([hashtable]$S)
    if ($S.Handles.Count -ge 10000) { throw 'Java serialisation stream too large' }
    $S.Handles.Add($null)
}

function Get-BoabJavaReference {
    param([hashtable]$S)
    $index = (Read-BoabJksNumber $S.Reader 4) - 0x7E0000
    if ($index -lt 0 -or $index -ge $S.Handles.Count) { throw 'bad Java serialisation handle' }
    $S.Handles[[int]$index]
}

function Get-BoabJavaPrimitiveSize {
    param([char]$Code)
    switch -CaseSensitive ([string]$Code) {
        { $_ -cin 'B', 'Z' } { return 1 }
        { $_ -cin 'C', 'S' } { return 2 }
        { $_ -cin 'I', 'F' } { return 4 }
        { $_ -cin 'J', 'D' } { return 8 }
    }
    throw 'unknown Java field type'
}

function Read-BoabJavaObject {
    param([hashtable]$S, [long]$Tag = -1)
    $r = $S.Reader
    if ($Tag -lt 0) { $Tag = Read-BoabJksNumber $r 1 }
    if (++$S.Depth -gt 64) { throw 'Java serialisation stream nested too deeply' }
    switch ($Tag) {
        0x70 { break } # null
        0x71 { [void](Get-BoabJavaReference $S); break }
        { $_ -in 0x72, 0x7D } { [void](Read-BoabJavaClass $S $Tag); break }
        0x76 { [void](Read-BoabJavaClass $S); Add-BoabJavaHandle $S; break }
        { $_ -in 0x74, 0x7C } {
            $text = Read-BoabJksText $r (Read-BoabJksNumber $r $(if ($Tag -eq 0x74) { 2 } else { 8 }))
            Add-BoabJavaHandle $S
            $S.Strings.Add($text)
            break
        }
        0x7E { # enum
            [void](Read-BoabJavaClass $S)
            Add-BoabJavaHandle $S
            Read-BoabJavaObject $S
            break
        }
        0x75 { # array
            $class = Read-BoabJavaClass $S
            $code = if ($null -ne $class) { $class.ArrayCode } else { [char]0 }
            Add-BoabJavaHandle $S
            $length = Read-BoabJksNumber $r 4
            if ($code -ceq [char]'L' -or $code -ceq [char]'[') { for ($i = 0L; $i -lt $length; $i++) { Read-BoabJavaObject $S } }
            else { [void](Skip-BoabJksBytes $r ($length * (Get-BoabJavaPrimitiveSize $code))) }
            break
        }
        0x73 { # object, superclass data first
            $classes = [System.Collections.Generic.Stack[object]]::new()
            for ($c = Read-BoabJavaClass $S; $null -ne $c; $c = $c.Parent) { $classes.Push($c) }
            Add-BoabJavaHandle $S
            foreach ($class in $classes) {
                if ($class.Flags -band 4) { throw 'externalizable classes are not supported' }
                if (-not ($class.Flags -band 2)) { continue }
                foreach ($field in $class.Fields) {
                    if ($field -ceq [char]'L' -or $field -ceq [char]'[') { Read-BoabJavaObject $S }
                    else { [void](Skip-BoabJksBytes $r (Get-BoabJavaPrimitiveSize $field)) }
                }
                if ($class.Flags -band 1) { Skip-BoabJavaAnnotation $S }
            }
            break
        }
        default { throw ('unexpected Java serialisation tag 0x{0:x}' -f $Tag) }
    }
    $S.Depth--
}

function Skip-BoabJavaAnnotation {
    param([hashtable]$S)
    while (($tag = Read-BoabJksNumber $S.Reader 1) -ne 0x78) {
        if (-not (Skip-BoabJavaBlock $S $tag)) { Read-BoabJavaObject $S $tag }
    }
}

function Read-BoabJavaClass {
    # A class descriptor @{ Flags; Fields; ArrayCode; Parent }, or $null.
    param([hashtable]$S, [long]$Tag = -1)
    $r = $S.Reader
    if ($Tag -lt 0) {
        $Tag = Read-BoabJksNumber $r 1
        if ($Tag -eq 0x70) { return $null }
        if ($Tag -eq 0x71) {
            $class = Get-BoabJavaReference $S
            if ($null -eq $class) { throw 'Java handle is not a class descriptor' }
            return $class
        }
        if ($Tag -ne 0x72 -and $Tag -ne 0x7D) { throw 'expected a Java class descriptor' }
    }
    if (++$S.Depth -gt 64) { throw 'Java serialisation stream nested too deeply' }
    $handle = $S.Handles.Count
    Add-BoabJavaHandle $S
    $class = @{ Flags = 0; Fields = [System.Collections.Generic.List[char]]::new(); ArrayCode = [char]0; Parent = $null }
    if ($Tag -eq 0x7D) { # proxy class
        $interfaces = Read-BoabJksNumber $r 4
        for ($i = 0L; $i -lt $interfaces; $i++) { [void](Read-BoabJksText $r) }
    }
    else {
        $name = Read-BoabJksText $r
        if ($name.Length -gt 1 -and $name[0] -ceq [char]'[') { $class.ArrayCode = $name[1] }
        [void](Skip-BoabJksBytes $r 8) # serialVersionUID
        $class.Flags = Read-BoabJksNumber $r 1
        $fields = Read-BoabJksNumber $r 2
        for ($i = 0; $i -lt $fields; $i++) {
            $code = [char](Read-BoabJksNumber $r 1)
            [void](Read-BoabJksText $r) # field name
            if ($code -ceq [char]'L' -or $code -ceq [char]'[') { Read-BoabJavaObject $S } # its class name
            $class.Fields.Add($code)
        }
    }
    Skip-BoabJavaAnnotation $S
    $class.Parent = Read-BoabJavaClass $S
    $S.Handles[$handle] = $class
    $S.Depth--
    $class
}
