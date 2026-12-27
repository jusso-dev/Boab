# Cloud KMS listing scanner. Port of src/scanners/kms.rs. Reads JSON exported from
# the AWS, Azure or Google Cloud CLIs; no cloud calls are made.
#
# Only metadata is recorded. Azure's public key values give the key size and are
# then dropped. Descriptions, tags and labels are never read.

$script:BoabMaxKmsFileBytes = 67108864

function Get-BoabKmsText {
    # A non-empty string, or a number as text, or $null.
    param($Value, [string]$Name)
    $field = Get-BoabJsonField $Value $Name
    if ($field -is [string]) { if ($field.Length -gt 0) { return $field } else { return $null } }
    if ($field -is [System.ValueType] -and $field -isnot [bool]) { return [System.Convert]::ToString($field, [System.Globalization.CultureInfo]::InvariantCulture) }
    $null
}

function Get-BoabKmsFlag {
    param($Value, [string]$Name)
    $field = Get-BoabJsonField $Value $Name
    if ($field -is [bool]) { return $field }
    $null
}

function Get-BoabKmsTime {
    # ISO 8601 text as given, or epoch seconds as RFC 3339.
    param($Value, [string]$Name)
    $field = Get-BoabJsonField $Value $Name
    if ($field -is [string]) { if ($field.Length -gt 0) { return $field } else { return $null } }
    if ($field -is [System.ValueType] -and $field -isnot [bool]) { return (Format-BoabUnixRfc3339 -Seconds ([long][Math]::Truncate([double]$field))) }
    $null
}

function New-BoabKmsKey {
    param([hashtable]$Fields)
    $key = @{
        Provider = ''; Id = ''; Reference = ''; Scope = ''; Spec = $null; Usage = $null; State = $null; Enabled = $null; Protection = $null
        Manager = $null; Origin = $null; Bits = $null; Curve = $null; Created = $null; Expires = $null; Version = $null; Template = $null
        VersionAlgorithms = @(); Sources = @()
    }
    foreach ($name in $Fields.Keys) { $key[$name] = $Fields[$name] }
    $key
}

function Merge-BoabKmsKey {
    # Fill the gaps from the same key in another export.
    param([hashtable]$Into, [hashtable]$From)
    foreach ($name in 'Template', 'Spec', 'Usage', 'State', 'Enabled', 'Protection', 'Manager', 'Origin', 'Bits', 'Curve', 'Created', 'Expires', 'Version') {
        if ($null -eq $Into[$name]) { $Into[$name] = $From[$name] }
    }
    if ($Into.Scope.Length -eq 0) { $Into.Scope = $From.Scope }
    foreach ($name in 'VersionAlgorithms', 'Sources') {
        foreach ($item in $From[$name]) { if ($Into[$name] -cnotcontains $item) { $Into[$name] = @($Into[$name]) + $item } }
    }
}

function Get-BoabKmsProvider {
    # Which cloud a listing item is from, or $null.
    param($Item)
    foreach ($name in 'KeyMetadata', 'Keys', 'KeyArn') { if (Test-BoabJsonHasField $Item $name) { return 'aws' } }
    if ((Test-BoabJsonHasField $Item 'kid') -or (Test-BoabJsonHasField (Get-BoabJsonField $Item 'key') 'kid')) { return 'azure' }
    $name = Get-BoabJsonField $Item 'name'
    if ($name -is [string] -and $name.StartsWith('projects/', [System.StringComparison]::Ordinal) -and $name.Contains('/cryptoKeys/')) { return 'gcp' }
    $null
}

# --- AWS ---------------------------------------------------------------------

function ConvertFrom-BoabAwsKmsListEntry {
    param($Item)
    $id = Get-BoabKmsText $Item 'KeyId'
    if ($null -eq $id) { return }
    $arn = (Get-BoabKmsText $Item 'KeyArn') ?? $id
    $parts = $arn.Split(':') # arn:aws:kms:<region>:<account>:key/<id>
    New-BoabKmsKey @{ Provider = 'aws'; Id = $id; Reference = $arn; Scope = ('aws:{0}:{1}' -f ($parts.Count -gt 4 ? $parts[4] : ''), ($parts.Count -gt 3 ? $parts[3] : '')); Sources = @('list-keys') }
}

function ConvertFrom-BoabAwsKmsMetadata {
    param($Item)
    $id = Get-BoabKmsText $Item 'KeyId'
    if ($null -eq $id) { return }
    $arn = (Get-BoabKmsText $Item 'Arn') ?? $id
    $parts = $arn.Split(':')
    $origin = Get-BoabKmsText $Item 'Origin'
    New-BoabKmsKey @{
        Provider   = 'aws'
        Id         = $id
        Reference  = $arn
        Scope      = ('aws:{0}:{1}' -f ((Get-BoabKmsText $Item 'AWSAccountId') ?? ($parts.Count -gt 4 ? $parts[4] : '')), ($parts.Count -gt 3 ? $parts[3] : ''))
        Spec       = (Get-BoabKmsText $Item 'KeySpec') ?? (Get-BoabKmsText $Item 'CustomerMasterKeySpec')
        Usage      = Get-BoabKmsText $Item 'KeyUsage'
        State      = Get-BoabKmsText $Item 'KeyState'
        Enabled    = Get-BoabKmsFlag $Item 'Enabled'
        Protection = switch -CaseSensitive ($origin) { $null { $null } 'AWS_CLOUDHSM' { 'HSM (CloudHSM)' } 'EXTERNAL_KEY_STORE' { 'EXTERNAL' } default { 'HSM (AWS KMS)' } }
        Manager    = Get-BoabKmsText $Item 'KeyManager'
        Origin     = $origin
        Created    = Get-BoabKmsTime $Item 'CreationDate'
        Expires    = Get-BoabKmsTime $Item 'ValidTo'
        Sources    = @('describe-key')
    }
}

function ConvertFrom-BoabAwsKms {
    param($Item)
    $keys = Get-BoabJsonField $Item 'Keys'
    if ($keys -is [System.Collections.IList]) {
        foreach ($entry in $keys) { ConvertFrom-BoabAwsKmsListEntry $entry }
        return
    }
    if (Test-BoabJsonHasField $Item 'KeyMetadata') { return (ConvertFrom-BoabAwsKmsMetadata (Get-BoabJsonField $Item 'KeyMetadata')) }
    if ((Test-BoabJsonHasField $Item 'KeySpec') -or (Test-BoabJsonHasField $Item 'KeyUsage')) { return (ConvertFrom-BoabAwsKmsMetadata $Item) }
    ConvertFrom-BoabAwsKmsListEntry $Item
}

# --- Azure -------------------------------------------------------------------

function Get-BoabKmsModulusBits {
    # Size of an RSA modulus in base64 (`az`) or base64url (REST), rounded to the
    # usual sizes when the high bits are zero. The value itself is not kept.
    param($Modulus)
    if ($null -eq $Modulus) { return $null }
    $text = $Modulus.TrimEnd('=').Replace('-', '+').Replace('_', '/')
    try { $bytes = [System.Convert]::FromBase64String($text.PadRight([int][Math]::Ceiling($text.Length / 4) * 4, '=')) } catch { return $null }
    $first = 0
    while ($first -lt $bytes.Length -and $bytes[$first] -eq 0) { $first++ }
    if ($first -eq $bytes.Length) { return $null }
    $bits = [long](($bytes.Length - $first - 1) * 8 + [Math]::Floor([Math]::Log2($bytes[$first])) + 1)
    foreach ($usual in 1024L, 2048L, 3072L, 4096L, 8192L) { if ($bits -le $usual -and $bits + 8 -ge $usual) { return $usual } }
    $bits
}

function Get-BoabKmsCurveBits {
    param($Curve)
    switch -CaseSensitive ($Curve) { 'P-256' { 256L } 'P-256K' { 256L } 'SECP256K1' { 256L } 'P-384' { 384L } 'P-521' { 521L } default { $null } }
}

function ConvertFrom-BoabAzureKms {
    param($Item)
    # `key show` nests the JWK under "key"; `key list` items carry "kid".
    $inner = Get-BoabJsonField $Item 'key'
    $show = Test-BoabJsonHasField $inner 'kid'
    $jwk = if ($show) { $inner } else { $Item }
    $kid = Get-BoabKmsText $jwk 'kid'
    if ($null -eq $kid) { return }
    # Versionless, so `key list` and `key show` name the key the same way.
    $id = $kid.TrimEnd('/')
    $parts = $id.Split('/')
    $at = [Array]::IndexOf($parts, 'keys')
    $version = $null
    if ($at -ge 0 -and $parts.Count -gt $at + 2) {
        $id = $parts[0..($at + 1)] -join '/'
        $version = $parts[$at + 2]
    }
    $hostParts = $kid -split '//'
    $vault = if ($hostParts.Count -gt 1) { $hostParts[1].Split('/')[0].Split('.')[0] } else { '' }
    $type = Get-BoabKmsText $jwk 'kty'
    $curve = Get-BoabKmsText $jwk 'crv'
    $attributes = Get-BoabJsonField $Item 'attributes'
    $enabled = Get-BoabKmsFlag $attributes 'enabled'
    $managed = Get-BoabKmsFlag $Item 'managed'
    $operations = (Get-BoabJsonField $jwk 'keyOps') ?? (Get-BoabJsonField $jwk 'key_ops')
    $usage = if ($operations -is [System.Collections.IList]) { @($operations | Where-Object { $_ -is [string] }) -join ',' } else { '' }
    $bits = $null
    if ($null -ne $type -and $type.StartsWith('RSA', [System.StringComparison]::Ordinal)) { $bits = Get-BoabKmsModulusBits (Get-BoabKmsText $jwk 'n') }
    elseif ($null -ne $type -and $type.StartsWith('EC', [System.StringComparison]::Ordinal)) { $bits = Get-BoabKmsCurveBits $curve }
    else {
        $size = (Get-BoabKmsText $jwk 'keySize') ?? (Get-BoabKmsText $jwk 'key_size')
        if ($size -match '^\d+$') { $bits = [long]$size }
    }
    New-BoabKmsKey @{
        Provider   = 'azure'
        Id         = $id
        Reference  = $id
        Scope      = "azure:$vault"
        Spec       = $type
        Usage      = $(if ($usage) { $usage } else { $null })
        State      = $(if ($null -eq $enabled) { $null } elseif ($enabled) { 'Enabled' } else { 'Disabled' })
        Enabled    = $enabled
        Protection = $(if ($null -eq $type) { $null } elseif ($type.EndsWith('-HSM', [System.StringComparison]::Ordinal)) { 'HSM' } else { 'SOFTWARE' })
        Manager    = $(if ($null -eq $managed) { $null } elseif ($managed) { 'AZURE' } else { 'CUSTOMER' })
        Bits       = $bits
        Curve      = $curve
        Created    = Get-BoabKmsTime $attributes 'created'
        Expires    = Get-BoabKmsTime $attributes 'expires'
        Version    = $version
        Sources    = @($(if ($show) { 'key show' } else { 'key list' }))
    }
}

# --- Google Cloud ------------------------------------------------------------

function Get-BoabGcpKmsScope {
    param([string]$Name)
    $parts = $Name.Split('/')
    $values = foreach ($label in 'projects', 'locations', 'keyRings') {
        $at = [Array]::IndexOf($parts, $label)
        if ($at -ge 0 -and $at + 1 -lt $parts.Count) { $parts[$at + 1] } else { '' }
    }
    'gcp:' + ($values -join '/')
}

function ConvertFrom-BoabGcpKms {
    param($Item)
    $name = Get-BoabKmsText $Item 'name'
    if ($null -eq $name) { return }
    $at = $name.IndexOf('/cryptoKeyVersions/', [System.StringComparison]::Ordinal)
    if ($at -ge 0) {
        # A `versions list` item is evidence for its parent key.
        $parent = $name.Substring(0, $at)
        $algorithm = if ((Get-BoabKmsText $Item 'state') -ceq 'ENABLED') { Get-BoabKmsText $Item 'algorithm' } else { $null }
        return (New-BoabKmsKey @{
                Provider = 'gcp'; Id = $parent; Reference = $parent; Scope = (Get-BoabGcpKmsScope $parent)
                Protection = Get-BoabKmsText $Item 'protectionLevel'
                VersionAlgorithms = @($(if ($null -ne $algorithm) { $algorithm }))
                Sources = @("versions list ($($name.Substring($at + 19)))")
            })
    }
    # Only `primary` describes existing key material. GCP omits it for asymmetric
    # keys; their algorithm needs a versions export.
    $primary = Get-BoabJsonField $Item 'primary'
    $template = Get-BoabJsonField $Item 'versionTemplate'
    $state = Get-BoabKmsText $primary 'state'
    $version = Get-BoabKmsText $primary 'name'
    New-BoabKmsKey @{
        Provider   = 'gcp'
        Id         = $name
        Reference  = $name
        Scope      = Get-BoabGcpKmsScope $name
        Spec       = Get-BoabKmsText $primary 'algorithm'
        Usage      = Get-BoabKmsText $Item 'purpose'
        State      = $state
        Enabled    = $(if ($null -eq $state) { $null } else { $state -ceq 'ENABLED' })
        Protection = (Get-BoabKmsText $primary 'protectionLevel') ?? (Get-BoabKmsText $template 'protectionLevel')
        Created    = Get-BoabKmsText $Item 'createTime'
        Expires    = Get-BoabKmsText $primary 'destroyTime'
        Version    = $(if ($null -eq $version) { $null } else { $version.Split('/')[-1] })
        Template   = Get-BoabKmsText $template 'algorithm'
        Sources    = @('keys list')
    }
}

# --- Classification ------------------------------------------------------------

function Get-BoabKmsAlgorithm {
    # classify: @{ Name; Status; Primitive; Bits; Symmetric }. Without a key spec,
    # enabled GCP versions decide; when they differ the weakest wins.
    param([hashtable]$Key)
    if ($null -ne $Key.Spec -or $Key.VersionAlgorithms.Count -eq 0) { return (Get-BoabKmsSpecAlgorithm -Key $Key -Spec ([string]$Key.Spec)) }
    $weakestFirst = 'vulnerable', 'unknown', 'hybrid', 'resistant', 'symmetric_ok'
    $best = $null
    foreach ($spec in $Key.VersionAlgorithms) {
        $candidate = Get-BoabKmsSpecAlgorithm -Key $Key -Spec $spec
        if ($null -eq $best -or [Array]::IndexOf($weakestFirst, $candidate.Status) -lt [Array]::IndexOf($weakestFirst, $best.Status)) { $best = $candidate }
    }
    $best
}

function Get-BoabKmsSpecAlgorithm {
    param([hashtable]$Key, [AllowEmptyString()][string]$Spec)
    $new = { param($Name, $Status, $Primitive, $Bits, [bool]$Symmetric = $false) @{ Name = $Name; Status = $Status; Primitive = $Primitive; Bits = $Bits; Symmetric = $Symmetric } }
    $up = $Spec.ToUpperInvariant()
    $usage = ([string]$Key.Usage).ToUpperInvariant()
    if ($Spec.Length -eq 0) { return (& $new 'unknown' 'unknown' 'signature' $Key.Bits) }

    # Post-quantum and hybrid first: names such as KEM_XWING contain no RSA or EC hint.
    $post = if ($up.Contains('HYBRID') -or $up.Contains('COMPOSITE')) { 'hybrid' } else { 'resistant' }
    if ($up.Contains('XWING')) { return (& $new 'X-Wing' 'hybrid' 'kem' $null) }
    if ($up -cmatch 'ML_DSA_(44|65|87)') { return (& $new "ML-DSA-$($Matches[1])" $post 'signature' $null) }
    if ($up -cmatch 'ML_KEM_(512|768|1024)') { return (& $new "ML-KEM-$($Matches[1])" $post 'kem' $null) }
    if ($up.Contains('SLH_DSA')) {
        $set = if ($up -cmatch '(256|192|128)([FS])') { '-{0}-{1}{2}' -f $(if ($up.Contains('SHAKE')) { 'SHAKE' } else { 'SHA2' }), $Matches[1], $Matches[2].ToLowerInvariant() } else { '' }
        return (& $new "SLH-DSA$set" $post 'signature' $null)
    }
    if ($up -cmatch '(?:FN_DSA|FALCON)_(512|1024)') { return (& $new "FN-DSA-$($Matches[1])" $post 'signature' $null) }
    if ($up.Contains('XMSS')) { return (& $new 'XMSS' 'resistant' 'signature' $null) }
    if ($up.Contains('HSS')) { return (& $new 'HSS-LMS' 'resistant' 'signature' $null) }
    if ($up.Contains('LMS')) { return (& $new 'LMS' 'resistant' 'signature' $null) }

    if ($up -cin 'SYMMETRIC_DEFAULT', 'GOOGLE_SYMMETRIC_ENCRYPTION') { return (& $new 'AES-256-GCM' 'symmetric_ok' 'block_cipher' 256L $true) }
    if ($up.StartsWith('AES_', [System.StringComparison]::Ordinal)) {
        $size = $up.Substring(4).Split('_')[0]
        if ($size -match '^\d+$') { return (& $new "AES-$size" 'symmetric_ok' 'block_cipher' ([long]$size) $true) }
        return (& $new 'AES' 'symmetric_ok' 'block_cipher' $null $true)
    }
    if ($up.StartsWith('OCT', [System.StringComparison]::Ordinal)) {
        return (& $new $(if ($null -ne $Key.Bits) { "AES-$($Key.Bits)" } else { 'AES' }) 'symmetric_ok' 'block_cipher' $Key.Bits $true)
    }
    if ($up.StartsWith('HMAC', [System.StringComparison]::Ordinal)) {
        # AWS and GCP spell these HMAC_SHA256, HMAC_SHA1 or HMAC_SHA3_256.
        $sha3 = $up.IndexOf('SHA3_', [System.StringComparison]::Ordinal)
        $size = if ($sha3 -ge 0) { $up.Substring($sha3 + 5).Split('_')[0] } else { $up.Split('_')[-1] -creplace '^SHA', '' }
        if ($sha3 -lt 0 -and $up.Split('_')[-1] -ceq 'SHA1') { return (& $new 'HMAC-SHA1' 'vulnerable' 'mac' 160L $true) }
        $label = if ($sha3 -ge 0) { 'HMAC-SHA3' } else { 'HMAC' }
        if ($size -notmatch '^\d+$') { return (& $new $label 'symmetric_ok' 'mac' $null $true) }
        return (& $new $(if ($sha3 -ge 0) { "HMAC-SHA3-$size" } else { "HMAC-SHA$size" }) 'symmetric_ok' 'mac' ([long]$size) $true)
    }
    if ($up.Contains('RSA')) {
        $bits = if ($up -cmatch '(?<!\d)(1024|2048|3072|4096|8192)(?!\d)') { [long]$Matches[1] } else { $Key.Bits }
        # AWS ENCRYPT_DECRYPT, GCP ASYMMETRIC_DECRYPT, Azure encrypt, decrypt, wrapKey
        # and unwrapKey are all RSA encryption.
        $primitive = if ($up.Contains('DECRYPT') -or $usage -cmatch 'ENCRYPT|DECRYPT|WRAPKEY') { 'pke' } else { 'signature' }
        return (& $new 'RSA' 'vulnerable' $primitive $bits)
    }
    if ($up -cmatch 'ED25519|EDWARDS25519') { return (& $new 'Ed25519' 'vulnerable' 'signature' 256L) }
    if ($up -cmatch 'ED448|EDWARDS448') { return (& $new 'Ed448' 'vulnerable' 'signature' 456L) }

    $agreement = $usage.Contains('KEY_AGREEMENT')
    $ecName = if ($agreement) { 'ECDH' } else { 'ECDSA' }
    $ecPrimitive = if ($agreement) { 'key_agreement' } else { 'signature' }
    if ($up -cmatch 'SECP256K1|P256K' -or ([string]$Key.Curve).ToUpperInvariant() -cin 'P-256K', 'SECP256K1') { return (& $new "$ecName-secp256k1" 'vulnerable' $ecPrimitive 256L) }
    if ($up -ceq 'SM2') { return (& $new 'SM2' 'vulnerable' 'signature' 256L) }
    if ($up.StartsWith('EC', [System.StringComparison]::Ordinal)) {
        $bits = if ($up -cmatch 'P_?(256|384|521)') { [long]$Matches[1] } elseif ($null -ne $Key.Bits) { $Key.Bits } else { Get-BoabKmsCurveBits $Key.Curve }
        return (& $new $(if ($null -ne $bits) { "$ecName-P$bits" } else { $ecName }) 'vulnerable' $ecPrimitive $bits)
    }
    & $new $Spec 'unknown' 'signature' $Key.Bits
}

# --- Scan --------------------------------------------------------------------

function Read-BoabKmsListing {
    # A JSON document, an array, or several documents back to back (a shell loop
    # over `describe-key`).
    param([string]$Path, $Provider)
    if ([System.IO.FileInfo]::new($Path).Length -gt $script:BoabMaxKmsFileBytes) { throw (New-BoabException "$Path exceeds maximum size of $script:BoabMaxKmsFileBytes bytes") }
    $text = [System.Text.UTF8Encoding]::new($false, $true).GetString([System.IO.File]::ReadAllBytes($Path)).TrimStart([char]0xFEFF)
    foreach ($document in (Split-BoabJsonDocuments $text)) {
        $parsed = ConvertFrom-BoabJson -Json $document
        $items = if ($parsed -is [System.Collections.IList]) { $parsed } else { , $parsed }
        foreach ($item in $items) {
            $cloud = $Provider ?? (Get-BoabKmsProvider $item)
            switch -CaseSensitive ($cloud) {
                'aws' { ConvertFrom-BoabAwsKms $item }
                'azure' { ConvertFrom-BoabAzureKms $item }
                'gcp' { ConvertFrom-BoabGcpKms $item }
                default { throw (New-BoabException 'could not tell which cloud this listing is from; pass --provider') }
            }
        }
    }
}

function Split-BoabJsonDocuments {
    # Split back-to-back JSON objects and arrays. Text inside strings is skipped.
    param([string]$Text)
    $depth = 0; $start = -1; $inString = $false; $found = $false
    for ($i = 0; $i -lt $Text.Length; $i++) {
        $c = $Text[$i]
        if ($inString) {
            if ($c -eq '\') { $i++ } elseif ($c -eq '"') { $inString = $false }
        }
        elseif ($c -eq '"') { $inString = $true; if ($depth -eq 0) { throw (New-BoabException 'invalid JSON: expected an object or array') } }
        elseif ($c -eq '{' -or $c -eq '[') { if ($depth -eq 0) { $start = $i }; $depth++ }
        elseif ($c -eq '}' -or $c -eq ']') {
            $depth--
            if ($depth -lt 0) { throw (New-BoabException 'invalid JSON: unexpected closing bracket') }
            if ($depth -eq 0) { $found = $true; $Text.Substring($start, $i - $start + 1) }
        }
        elseif ($depth -eq 0 -and -not [char]::IsWhiteSpace($c)) { throw (New-BoabException 'invalid JSON: expected an object or array') }
    }
    if ($depth -ne 0 -or $inString) { throw (New-BoabException 'invalid JSON: unexpected end of file') }
    if (-not $found) { throw (New-BoabException 'file contains no JSON') }
}

function Invoke-BoabKmsScan {
    <#
    .SYNOPSIS
    Import exported AWS, Azure or Google Cloud KMS key listings (metadata only).
    Port of `boab::scanners::kms::scan_files`.
    .PARAMETER Provider
    aws, azure or gcp. Detected from each file when not given.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string[]]$Files, [string]$Provider, [string]$Name)
    $cloud = $null
    if (-not [string]::IsNullOrEmpty($Provider)) {
        $cloud = switch ($Provider) { 'aws' { 'aws' } 'azure' { 'azure' } 'gcp' { 'gcp' } 'google' { 'gcp' } default { throw (New-BoabException "unknown provider: $Provider (expected aws, azure or gcp)") } }
    }
    $target = $Files -join ','
    $scan = New-BoabScan -Name $(if ($Name) { $Name } else { "kms:$target" }) -ScanType 'kms_listing' -Target $target
    $scan.status = 'running'
    # Identity is the full reference: related multi-Region AWS keys share a KeyId but
    # are separate keys. Sorted like Rust's BTreeMap<(provider, key_ref), _>.
    $keys = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $perFile = [System.Collections.Generic.List[object]]::new()
    foreach ($file in $Files) {
        try { $parsed = @(Read-BoabKmsListing -Path (Resolve-BoabFullPath -Path $file) -Provider $cloud) }
        catch { throw (New-BoabException ("parse KMS listing {0}: {1}" -f $file, (Get-BoabErrorMessage $_))) }
        $perFile.Add([ordered]@{ file = $file; keys = [long]$parsed.Count })
        foreach ($key in $parsed) {
            $identity = "$($key.Provider)`0$($key.Reference)"
            if ($keys.ContainsKey($identity)) { Merge-BoabKmsKey -Into $keys[$identity] -From $key }
            else { $keys[$identity] = $key }
        }
    }
    $scan.config = [ordered]@{ provider = $cloud; files = $perFile }
    foreach ($key in $keys.Values) {
        $algorithm = Get-BoabKmsAlgorithm $key
        $extra = [ordered]@{}
        foreach ($pair in @('provider', 'Provider'), @('key_id', 'Id'), @('key_ref', 'Reference'), @('key_spec', 'Spec'), @('key_usage', 'Usage'), @('key_state', 'State'),
            @('protection_level', 'Protection'), @('key_manager', 'Manager'), @('origin', 'Origin'), @('curve', 'Curve'), @('created', 'Created'), @('expires', 'Expires'),
            @('key_version', 'Version'), @('template_algorithm', 'Template')) {
            if ($null -ne $key[$pair[1]]) { $extra[$pair[0]] = $key[$pair[1]] }
        }
        if ($key.VersionAlgorithms.Count -gt 0) { $extra['version_algorithms'] = [object[]]@($key.VersionAlgorithms) }
        if ($null -ne $key.Enabled) { $extra['enabled'] = $key.Enabled }
        $extra['symmetric'] = $algorithm.Symmetric
        $extra['listing_sources'] = [object[]]@($key.Sources)
        $scan.findings.Add((New-BoabHostAssetFinding -ScanId $scan.id -SourceType 'url' -Kind 'kms_key' -HostLabel $key.Scope -Location $key.Reference -AssetName $key.Reference `
                    -Algorithm $algorithm.Name -Status $algorithm.Status -Primitive $algorithm.Primitive -Bits $algorithm.Bits -Extra $extra -Confidence $(if ($null -ne $key.Spec) { 'high' } else { 'medium' })))
    }
    $scan.config['coverage_complete'] = $true
    $scan.status = 'completed'
    $scan.completed_at = Get-BoabUtcNow
    $scan
}
