# Finding -> inventory promotion, port of src/dedup.rs.

function Get-BoabSourceRoot {
    # dedup::source_root_of
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowEmptyString()][string]$SourceLocation)
    $pathOnly = $SourceLocation
    $idx = $SourceLocation.LastIndexOf([char]':')
    if ($idx -ge 0) { $pathOnly = $SourceLocation.Substring(0, $idx) }
    $comp = Get-BoabFirstPathComponent -Path $pathOnly
    if ($null -eq $comp) { return $pathOnly }
    $comp
}

function ConvertFrom-BoabPrimitiveName {
    param($Value)
    if ($Value -is [string] -and $script:BoabEnums.Primitive -ccontains $Value) { return $Value }
    $null
}

function ConvertFrom-BoabPqcStatusValue {
    # dedup::parse_pqc_status
    param($Value)
    if ($Value -is [string] -and @('vulnerable', 'hybrid', 'resistant', 'symmetric_ok') -ccontains $Value) { return $Value }
    'unknown'
}

$script:BoabHostCryptoKinds = @(
    'ssh_host_key', 'ssh_authorized_key', 'ssh_config_algorithm', 'os_crypto_policy',
    'openssl_config', 'keystore_entry', 'kms_key', 'vpn_connection', 'tls_server_config'
)

function Get-BoabHostCryptoAssetType {
    param([string]$Kind)
    switch -CaseSensitive ($Kind) {
        'ssh_host_key' { return 'key' }
        'ssh_authorized_key' { return 'key' }
        'keystore_entry' { return 'key' }
        'kms_key' { return 'key' }
        'ssh_config_algorithm' { return 'algorithm' }
        'vpn_connection' { return 'algorithm' }
        'os_crypto_policy' { return 'protocol_endpoint' }
        'openssl_config' { return 'protocol_endpoint' }
        'tls_server_config' { return 'protocol_endpoint' }
    }
    $null
}

function Get-BoabHostCryptoDedupKey {
    param([string]$Kind, [string]$AlgorithmName, $Params)
    $s = {
        param([string]$k)
        $v = Get-BoabJsonStr (Get-BoabJsonField $Params $k)
        if ($null -eq $v) { '' } else { $v }
    }
    switch -CaseSensitive ($Kind) {
        'ssh_host_key' {
            $fp = & $s 'fingerprint_sha256'
            $id = if ($fp.Length -eq 0) { & $s 'location' } else { $fp }
            return ('ssh_host_key:{0}:{1}' -f (& $s 'host'), $id)
        }
        'ssh_authorized_key' { return ('ssh_authorized_key:{0}:{1}:{2}' -f (& $s 'host'), (& $s 'location'), (& $s 'fingerprint_sha256')) }
        'ssh_config_algorithm' {
            $sshName = & $s 'ssh_name'
            $algKey = if ($sshName.Length -eq 0) { ConvertTo-BoabAsciiLower $AlgorithmName } else { ConvertTo-BoabAsciiLower $sshName }
            return ('ssh_alg:{0}:{1}:{2}' -f (& $s 'host'), (& $s 'directive'), $algKey)
        }
        'os_crypto_policy' { return ('crypto_policy:{0}' -f (& $s 'host')) }
        'openssl_config' { return ('openssl_config:{0}:{1}' -f (& $s 'host'), (& $s 'location')) }
        'tls_server_config' { return ('tls_server_config:{0}:{1}:{2}' -f (& $s 'host'), (& $s 'location'), (& $s 'server_name')) }
        'keystore_entry' { return ('keystore:{0}:{1}:{2}' -f (& $s 'host'), (& $s 'location'), (& $s 'alias')) }
        'kms_key' { return ('kms:{0}:{1}' -f (& $s 'provider'), (& $s 'key_ref')) }
        'vpn_connection' { return ('vpn:{0}:{1}:{2}' -f (& $s 'host'), (& $s 'location'), (& $s 'connection')) }
    }
    $null
}

function Set-BoabOccurrence {
    # What tells a code asset apart from the same one in another scan target.
    param($Asset, [string]$Key, [string]$ScanTarget, [string]$LocalKey)
    $Asset.parameter_set['occurrence_key'] = $Key
    $Asset.parameter_set['scan_target'] = $ScanTarget
    $Asset.parameter_set['local_key'] = $LocalKey
}

function Get-BoabFindingKey {
    # dedup::finding_dedup_key. Returns a hashtable describing the asset to create.
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Finding, [string]$ScanTarget = '')
    $ev = $Finding.evidence
    $kind = Get-BoabJsonStr (Get-BoabJsonField $ev 'kind')
    if ($null -eq $kind) { $kind = '' }
    $sourceRoot = Get-BoabSourceRoot -SourceLocation $Finding.source_location
    $key = @{
        DedupKey = $null; AssetType = 'algorithm'; AlgorithmName = 'unknown'; PqcStatus = 'unknown'
        Primitive = $null; KeySizeBits = $null; SourceRoot = $sourceRoot; LibraryName = $null
        AssetName = $null; ComputedFingerprint = $null
    }
    $hostAssetType = Get-BoabHostCryptoAssetType -Kind $kind
    if ($null -ne $hostAssetType) {
        $params = Get-BoabJsonField $ev 'parameter_set'
        if (-not (Test-BoabJsonHasField $ev 'parameter_set') -or -not (Test-BoabJsonObjectLike $params)) { $params = [ordered]@{} }
        $algo = Get-BoabJsonStr (Get-BoabJsonField $ev 'algorithm_name')
        if ($null -eq $algo) { $algo = 'unknown' }
        $dk = Get-BoabHostCryptoDedupKey -Kind $kind -AlgorithmName $algo -Params $params
        if ($null -eq $dk) { $dk = 'other:' + $Finding.source_location }
        $hostVal = Get-BoabJsonStr (Get-BoabJsonField $params 'host')
        if ($null -eq $hostVal) { $hostVal = '_' }
        $key.DedupKey = $dk
        $key.AssetType = $hostAssetType
        $key.AlgorithmName = $algo
        $key.PqcStatus = ConvertFrom-BoabPqcStatusValue (Get-BoabJsonField $ev 'pqc_status')
        $key.Primitive = ConvertFrom-BoabPrimitiveName (Get-BoabJsonStr (Get-BoabJsonField $params 'primitive'))
        $key.KeySizeBits = Get-BoabJsonU64 (Get-BoabJsonField $params 'key_size_bits')
        $key.SourceRoot = $hostVal
        $key.AssetName = Get-BoabJsonStr (Get-BoabJsonField $ev 'asset_name')
        return $key
    }
    switch -CaseSensitive ($kind) {
        'cert_or_keystore_file' {
            $digest = Get-BoabJsonStr (Get-BoabJsonField $ev 'fingerprint_sha256')
            if ($digest -match '^[0-9a-fA-F]{64}$') { $digest=$digest.ToLowerInvariant(); $key.DedupKey="cert:$digest" }
            else { $digest=$null; $key.DedupKey='cert:unresolved:{0}:{1}' -f $ScanTarget,$Finding.source_location }
            $key.AssetType = 'certificate'
            $key.AlgorithmName = 'x509'
            $key.ComputedFingerprint = $digest
            return $key
        }
        'algorithm_match' {
            $algo = Get-BoabJsonStr (Get-BoabJsonField $ev 'algorithm_name')
            if ($null -eq $algo) { $algo = 'unknown' }
            $pqc = ConvertFrom-BoabPqcStatusValue (Get-BoabJsonField $ev 'pqc_status')
            $params = Get-BoabJsonField $ev 'parameter_set'
            if (-not (Test-BoabJsonHasField $ev 'parameter_set')) { $params = [ordered]@{} }
            $primitive = ConvertFrom-BoabPrimitiveName (Get-BoabJsonStr (Get-BoabJsonField $params 'primitive'))
            $bits = Get-BoabJsonU64 (Get-BoabJsonField $params 'key_size_bits')
            $bitsText = if ($null -ne $bits) { $bits.ToString([System.Globalization.CultureInfo]::InvariantCulture) } else { '_' }
            $key.DedupKey = 'algo:{0}:{1}:{2}' -f (ConvertTo-BoabAsciiLower $algo), $bitsText, $sourceRoot
            $key.AlgorithmName = $algo
            $key.PqcStatus = $pqc
            $key.Primitive = $primitive
            $key.KeySizeBits = $bits
            # A TLS version set in code or configuration, as opposed to one negotiated.
            if ((Get-BoabJsonStr (Get-BoabJsonField $params 'kind')) -ceq 'tls_setting') { $key.AssetType = 'protocol_endpoint'; $key.AssetName = $algo }
            return $key
        }
        'library_version' {
            # Each file has its own entry. The version is left out, so that an upgrade
            # updates the entry instead of replacing it.
            $params = Get-BoabJsonField $ev 'parameter_set'
            $colon = $Finding.source_location.LastIndexOf(':')
            $file = if ($colon -lt 0) { $Finding.source_location } else { $Finding.source_location.Substring(0, $colon) }
            $key.DedupKey = 'dep:{0}:{1}:{2}' -f ((Get-BoabJsonStr (Get-BoabJsonField $params 'ecosystem')) ?? 'unknown'),
                (ConvertTo-BoabAsciiLower ((Get-BoabJsonStr (Get-BoabJsonField $params 'package')) ?? 'unknown')), $file.Replace('\', '/')
            $key.AssetType = 'library_dependency'
            $key.AlgorithmName = (Get-BoabJsonStr (Get-BoabJsonField $ev 'algorithm_name')) ?? 'unknown'
            $key.PqcStatus = ConvertFrom-BoabPqcStatusValue (Get-BoabJsonField $ev 'pqc_status')
            $key.AssetName = (Get-BoabJsonStr (Get-BoabJsonField $ev 'asset_name')) ?? 'unknown'
            return $key
        }
        'library_import' {
            $lib = Get-BoabJsonStr (Get-BoabJsonField $ev 'library_name')
            if ($null -eq $lib) { $lib = 'unknown' }
            $key.DedupKey = 'lib:{0}:{1}' -f (ConvertTo-BoabAsciiLower $lib), $sourceRoot
            $key.AssetType = 'library_dependency'
            $key.AlgorithmName = $lib
            $key.LibraryName = $lib
            return $key
        }
        'tls_certificate' {
            $fp = Get-BoabJsonStr (Get-BoabJsonField $ev 'fingerprint_sha256')
            if ($null -eq $fp) { $fp = '' }
            $sig = Get-BoabJsonStr (Get-BoabJsonField $ev 'signature_algorithm')
            if ($null -eq $sig) { $sig = 'x509' }
            $key.DedupKey = 'cert:' + $fp
            $key.AssetType = 'certificate'
            $key.AlgorithmName = $sig
            $key.PqcStatus = ConvertFrom-BoabPqcStatusValue (Get-BoabJsonField $ev 'pqc_status')
            $key.Primitive = 'signature'
            $key.KeySizeBits = Get-BoabJsonU64 (Get-BoabJsonField $ev 'public_key_bits')
            # A classical key under a post-quantum signature: name the weak half.
            if ($key.PqcStatus -ceq 'vulnerable' -and (Test-BoabPqcName $sig)) {
                $pk = (Get-BoabJsonStr (Get-BoabJsonField $ev 'public_key_algorithm')) ?? 'unknown'
                $key.AlgorithmName = switch ($pk) {
                    'rsa' { 'RSA' }
                    'dsa' { 'DSA' }
                    'ec' { if ($key.KeySizeBits -in 256, 384, 521) { "ECDSA-P$($key.KeySizeBits)" } else { 'ECDSA' } }
                    default { $pk }
                }
            }
            return $key
        }
        'tls_endpoint' {
            $suite = Get-BoabJsonStr (Get-BoabJsonField $ev 'cipher_suite')
            if ($null -eq $suite) { $suite = 'unknown' }
            $key.DedupKey = 'tls_endpoint:{0}:{1}' -f $Finding.source_location, $suite
            $key.AssetType = 'protocol_endpoint'
            $key.AlgorithmName = $suite
            $group=Get-BoabJsonU64 (Get-BoabJsonField $ev 'negotiated_group_codepoint')
            $key.PqcStatus=if ($null -eq $group -or $group -gt 65535) {'unknown'}
                elseif (Test-BoabTlsPqGroup $group) {'resistant'}
                elseif (Test-BoabTlsHybridGroup $group) {'hybrid'}
                elseif ((Get-BoabTlsGroupName $group) -ne 'unknown') {'vulnerable'} else {'unknown'}
            return $key
        }
        'tls_supported_group' {
            $group = Get-BoabJsonStr (Get-BoabJsonField $ev 'group')
            if ($null -eq $group) { $group = 'unknown' }
            $key.DedupKey = 'tls_group:{0}:{1}' -f $Finding.source_location, $group
            $key.AssetType = 'protocol_endpoint'
            $key.AlgorithmName = $group
            $key.PqcStatus = ConvertFrom-BoabPqcStatusValue (Get-BoabJsonField $ev 'pqc_status')
            $key.Primitive = 'kem'
            return $key
        }
    }
    $key.DedupKey = 'other:' + $Finding.source_location
    $key
}

function Get-BoabAssetDedupKey {
    # dedup::asset_dedup_key (no source-root override).
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][System.Collections.IDictionary]$Asset)
    $ps = $Asset.parameter_set
    if ($ps -and $ps['occurrence_key']) { return $ps['occurrence_key'] }
    $psKind = Get-BoabJsonStr (Get-BoabJsonField $ps 'kind')
    if ($null -ne $psKind) {
        $hk = Get-BoabHostCryptoDedupKey -Kind $psKind -AlgorithmName $Asset.algorithm_name -Params $ps
        if ($null -ne $hk) { return $hk }
    }
    $keySize = Get-BoabJsonU64 (Get-BoabJsonField $ps 'key_size_bits')
    $root = Get-BoabJsonStr (Get-BoabJsonField $ps 'source_root')
    if ($null -eq $root) { $root = '_' }
    switch -CaseSensitive ($Asset.asset_type) {
        'algorithm' {
            $ks = if ($null -ne $keySize) { $keySize.ToString([System.Globalization.CultureInfo]::InvariantCulture) } else { '_' }
            return ('algo:{0}:{1}:{2}' -f (ConvertTo-BoabAsciiLower $Asset.algorithm_name), $ks, $root)
        }
        'certificate' {
            $fp = Get-BoabJsonStr (Get-BoabJsonField $ps 'fingerprint_sha256')
            if ($null -ne $fp) { return ('cert:' + $fp) }
            $scanTgt = Get-BoabJsonStr (Get-BoabJsonField $ps 'scan_target')
            if ($null -ne $scanTgt) { return ('cert:unresolved:{0}:{1}' -f $scanTgt, $Asset.name) }
            return ('cert:' + $Asset.name)
        }
        'library_dependency' {
            return ('lib:{0}:{1}' -f (ConvertTo-BoabAsciiLower $Asset.algorithm_name), $root)
        }
        'protocol_endpoint' {
            $kind = if ((Get-BoabJsonStr (Get-BoabJsonField $ps 'kind')) -ceq 'tls_supported_group') { 'tls_group' } else { 'tls_endpoint' }
            $target = Get-BoabJsonStr (Get-BoabJsonField $ps 'target')
            if ($null -eq $target) { $target = $Asset.name }
            return ('{0}:{1}:{2}' -f $kind, $target, $Asset.algorithm_name)
        }
        'key' { return ('key:' + $Asset.name) }
    }
    ''
}

function Get-BoabMigrationDifficultyFor {
    param([string]$AssetType, [string]$PqcStatus)
    switch -CaseSensitive ($AssetType) {
        'certificate' { return 'medium' }
        'key' { return 'medium' }
        'library_dependency' { return 'low' }
        'protocol_endpoint' { return 'medium' }
    }
    if ($PqcStatus -ceq 'symmetric_ok' -or $PqcStatus -ceq 'resistant') { return 'trivial' }
    'medium'
}

function New-BoabAssetFromFinding {
    # dedup::build_asset_from_finding
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Finding,
        [Parameter(Mandatory)][hashtable]$Key
    )
    $quantumVulnerable = @('vulnerable', 'unknown', 'hybrid') -ccontains $Key.PqcStatus
    $mig = Get-BoabMigrationDifficultyFor -AssetType $Key.AssetType -PqcStatus $Key.PqcStatus
    if ($null -ne $Key.AssetName) {
        $display = $Key.AssetName
    }
    else {
        switch -CaseSensitive ($Key.AssetType) {
            'library_dependency' { $display = if ($null -ne $Key.LibraryName) { $Key.LibraryName } else { $Key.AlgorithmName } }
            'certificate' { $display = $Finding.source_location }
            'protocol_endpoint' { $display = '{0}@{1}' -f $Key.AlgorithmName, $Key.SourceRoot }
            default { $display = $Key.AlgorithmName }
        }
    }
    $params = [ordered]@{}
    if ($null -ne $Key.KeySizeBits) { $params['key_size_bits'] = $Key.KeySizeBits }
    if ($null -ne $Key.Primitive -and $null -eq $Key.AssetName) { $params['primitive'] = Get-BoabDebugLower $Key.Primitive }
    $params['source_root'] = $Key.SourceRoot
    $ev = $Finding.evidence
    $extra = Get-BoabJsonField $ev 'parameter_set'
    if ($extra -is [System.Collections.IDictionary]) {
        foreach ($k in @($extra.get_Keys())) {
            if ($k -cnotin @('occurrence_key', 'scan_target', 'local_key') -and -not $params.Contains($k)) { $params[$k] = Copy-BoabJsonValue $extra[$k] }
        }
    }
    $target = Get-BoabJsonStr (Get-BoabJsonField $ev 'target')
    if ($null -ne $target) { $params['target'] = $target }
    $fp = Get-BoabJsonStr (Get-BoabJsonField $ev 'fingerprint_sha256')
    if ((Get-BoabJsonField $ev 'kind') -ceq 'cert_or_keystore_file') { $fp = $Key.ComputedFingerprint }
    if ($null -ne $fp) { $params['fingerprint_sha256'] = $fp }
    $evKind = Get-BoabJsonStr (Get-BoabJsonField $ev 'kind')
    if ($evKind -ceq 'tls_supported_group' -and -not $params.Contains('kind')) {
        $params['kind'] = $evKind
    }
    foreach ($field in @('tls_version', 'negotiated_group', 'negotiated_group_codepoint', 'pqc_probe', 'classical_group', 'hsts_present', 'hsts_header', 'subject', 'issuer', 'not_before_unix', 'not_after_unix', 'public_key_curve')) {
        if (Test-BoabJsonHasField $ev $field) {
            $fv = Get-BoabJsonField $ev $field
            if ($null -ne $fv -and -not $params.Contains($field)) {
                $params[$field] = Copy-BoabJsonValue $fv
            }
        }
    }

    $asset = New-BoabCryptoAssetRecord -AssetType $Key.AssetType -AlgorithmName $Key.AlgorithmName -Name $display `
        -PqcStatus $Key.PqcStatus -QuantumVulnerable $quantumVulnerable -MigrationDifficulty $mig
    $asset.primitive = $Key.Primitive
    $asset.parameter_set = $params
    $now = Get-BoabTimestamp
    $asset.first_seen_at = $now
    $asset.last_seen_at = $now
    $asset
}

function Merge-BoabFindingIntoInventory {
    # dedup::promote_findings. Mutates the findings' crypto_asset_id and returns
    # the merged inventory list.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Scan,
        [Parameter(Mandatory)][AllowEmptyCollection()]$Inventory
    )
    $now = $Scan.completed_at ?? $Scan.started_at
    $inv = New-BoabList $Inventory
    # Case-sensitive, like Rust's BTreeMap<String, usize>.
    $index = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
    for ($i = 0; $i -lt $inv.Count; $i++) { $index[(Get-BoabAssetDedupKey -Asset $inv[$i])] = $i }
    $scanTarget = if ($null -ne $Scan.target) { [string]$Scan.target } else { '' }
    foreach ($finding in $Scan.findings) {
        $keyData = Get-BoabFindingKey -Finding $finding -ScanTarget $scanTarget
        $k = $keyData.DedupKey
        if ($Scan.scan_type -ceq "codebase") { $k = Get-BoabOccurrenceKey (Get-BoabCodebaseTarget $Scan) $k }
        $matchedIdx = $null
        if ($index.ContainsKey($k)) {
            $matchedIdx = $index[$k]
        }
        elseif ($Scan.scan_type -cne 'codebase' -and $k.StartsWith('cert:unresolved:', [System.StringComparison]::Ordinal)) {
            $legacyKey = 'cert:' + [string]$finding.source_location
            if ($index.ContainsKey($legacyKey)) {
                $candIdx = $index[$legacyKey]
                $cand = $inv[$candIdx]
                if ($cand.asset_type -ceq 'certificate' -and $null -eq (Get-BoabJsonStr (Get-BoabJsonField $cand.parameter_set 'fingerprint_sha256')) -and $null -eq (Get-BoabJsonStr (Get-BoabJsonField $cand.parameter_set 'scan_target'))) {
                    $null = $index.Remove($legacyKey)
                    $cand.parameter_set['scan_target'] = $scanTarget
                    $index[$k] = $candIdx
                    $matchedIdx = $candIdx
                }
            }
        }
        if ($null -ne $matchedIdx) {
            $existing = $inv[$matchedIdx]
            $newer=(Get-BoabRfc3339Key $now) -ge (Get-BoabRfc3339Key $existing.last_seen_at)
            if ($newer -and ($null -ne $keyData.AssetName -or $keyData.AssetType -eq "protocol_endpoint")) {
                $fresh = New-BoabAssetFromFinding -Finding $finding -Key $keyData
                if ($Scan.scan_type -ceq 'codebase') { Set-BoabOccurrence -Asset $fresh -Key $k -ScanTarget $scanTarget -LocalKey $keyData.DedupKey }
                $existing.algorithm_name = $fresh.algorithm_name
                $existing.algorithm_oid = $fresh.algorithm_oid
                $existing.primitive = $fresh.primitive
                $existing.parameter_set = $fresh.parameter_set
                $existing.pqc_status = $fresh.pqc_status
                $existing.quantum_vulnerable = $fresh.quantum_vulnerable
                $existing.name = $fresh.name
            }
            elseif ($newer -and (Get-BoabJsonStr (Get-BoabJsonField $finding.evidence 'kind')) -ceq 'tls_certificate') {
                # Port of reclassify_certificate: same bytes, but an older version may
                # not have known the key size or algorithm.
                $fresh = New-BoabAssetFromFinding -Finding $finding -Key $keyData
                $existing.algorithm_name = $fresh.algorithm_name
                $existing.primitive = $fresh.primitive
                $existing.pqc_status = $fresh.pqc_status
                $existing.quantum_vulnerable = $fresh.quantum_vulnerable
                foreach ($name in @($fresh.parameter_set.get_Keys())) {
                    if (-not $existing.parameter_set.Contains($name)) { $existing.parameter_set[$name] = $fresh.parameter_set[$name] }
                }
            }
            if ($newer) { $existing.last_seen_at = $now }
            $finding.crypto_asset_id = $existing.id
            continue
        }
        $asset = New-BoabAssetFromFinding -Finding $finding -Key $keyData
        if ($Scan.scan_type -ceq 'codebase') {
            Set-BoabOccurrence -Asset $asset -Key $k -ScanTarget $scanTarget -LocalKey $keyData.DedupKey
        }
        elseif ($keyData.DedupKey.StartsWith('cert:unresolved:', [System.StringComparison]::Ordinal)) {
            $asset.parameter_set['scan_target']=$scanTarget
        }
        $asset.first_seen_at=$now
        $asset.last_seen_at=$now
        $finding.crypto_asset_id = $asset.id
        $newKey = Get-BoabAssetDedupKey -Asset $asset
        $inv.Add($asset)
        $index[$newKey] = $inv.Count - 1
    }
    , $inv
}

function Invoke-BoabPromotion {
    # dedup::promote_into_workspace: load inventory, merge, persist.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Workspace,
        [Parameter(Mandatory)]$Scan,
        [switch]$Local,
        [AllowNull()][string]$SystemId = $null
    )
    $guard=Enter-BoabWorkspaceLock $Workspace
    try {
        , (Save-BoabObservation $Workspace $Scan ([bool]$Local) $SystemId)
    } finally { $guard.Dispose() }
}
