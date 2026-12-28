# Report writers: native JSON, CycloneDX 1.6 CBOM and Markdown.
# Ports of src/report/json.rs, src/report/cbom.rs and src/report/markdown.rs.

$script:BoabVersion = '0.1.0'

function Write-BoabReportFile {
    param([string]$Path, [string]$Content)
    $parent = [System.IO.Path]::GetDirectoryName($Path)
    if ($parent) {
        try { [void][System.IO.Directory]::CreateDirectory($parent) } catch { Write-Debug "create_dir_all failed: $_" }
    }
    try {
        Write-BoabTextFile -Path $Path -Content $Content
    }
    catch {
        throw (New-BoabException ("write {0}: {1}" -f $Path, (Get-BoabIoErrorText -Exception $_ -Path $Path)))
    }
}

# --- JSON ----------------------------------------------------------------------------

function New-BoabJsonReport {
    # Build the report::json document (ordered structure).
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Workspace)
    $weights = (Read-BoabConfig -Workspace $Workspace).scoring
    $systems = Get-BoabStoredSystem -Workspace $Workspace
    $inventory = Get-BoabStoredInventory -Workspace $Workspace
    $scans = Get-BoabScanSummaries $Workspace
    $plans = Get-BoabStoredPlan -Workspace $Workspace
    $registry = Get-BoabMergedVendorRegistry -Workspace $Workspace
    $now = Get-BoabNow
    $year = $now.UtcDateTime.Year

    $collectorPath = Join-Path $Workspace.Root '.boab/collector-id.json'
    $collector = if ([IO.File]::Exists($collectorPath)) { Read-BoabJsonFile $collectorPath }
    $scored = New-BoabList
    foreach ($a in $inventory) {
        $sys = Find-BoabSystemById -Systems $systems -Id $a.system_id
        $row = [ordered]@{}
        foreach ($k in $a.Keys) { $row[$k] = $a[$k] }
        $row['risk_score'] = Get-BoabRiskScore -Asset $a -System $sys -CurrentYear $year -Weights $weights
        $key=Get-BoabAssetDedupKey $a
        $target=$a.parameter_set['scan_target']
        if ($target -and [IO.Path]::IsPathFullyQualified($target)) {
            $local = $a.parameter_set['local_key']
            $owned = ($key -ceq (Get-BoabOccurrenceKey $target $local)) -or
                ($collector -and $key -ceq (Get-BoabOccurrenceKey "$collector/$target" $local))
            $rel=[IO.Path]::GetRelativePath($Workspace.Root,$target)
            if ($owned -and $rel -ne '..' -and !$rel.StartsWith('..'+[IO.Path]::DirectorySeparatorChar) -and ![IO.Path]::IsPathRooted($rel)) {
                $rel=if ($rel -eq '.') { './' } else { './'+$rel.Replace([IO.Path]::DirectorySeparatorChar,'/') }
                $key=Get-BoabOccurrenceKey $rel $a.parameter_set['local_key']
            }
        }
        $row['snapshot_key']=$key
        $scored.Add($row)
    }
    $byStatus = [ordered]@{}
    foreach ($e in $registry.entries) {
        $k = Get-BoabDebugLower $e.pqc_status
        if (-not $byStatus.Contains($k)) { $byStatus[$k] = [long]0 }
        $byStatus[$k] = [long]$byStatus[$k] + 1
    }
    $doc = [ordered]@{
        metadata = [ordered]@{
            tool         = 'boab'
            version      = $script:BoabVersion
            generated_at = Format-BoabRfc3339 -Value $now.ToUniversalTime()
        }
    }
    if (-not (Test-BoabDefaultScoringConfig $weights)) {
        $doc['scoring_weights'] = [ordered]@{
            algo_vuln_weight = [double]$weights.algo_vuln_weight
            hndl_weight      = [double]$weights.hndl_weight
            data_sens_weight = [double]$weights.data_sens_weight
            sys_crit_weight  = [double]$weights.sys_crit_weight
            mig_diff_weight  = [double]$weights.mig_diff_weight
        }
    }
    $doc['systems'] = $systems
    $doc['inventory'] = $scored
    $doc['scans'] = $scans
    $doc['coverage'] = Get-BoabCoverage $Workspace $scans
    $doc['plans'] = $plans
    $doc['vendor_coverage'] = [ordered]@{
        total     = [long]$registry.entries.Count
        by_status = $byStatus
    }
    $doc['vendor_registry'] = $registry
    $doc
}

function Export-BoabJsonReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Workspace, [Parameter(Mandatory)][string]$Path)
    $doc = New-BoabJsonReport -Workspace $Workspace
    Write-BoabReportFile -Path $Path -Content (ConvertTo-BoabJson -InputObject $doc)
}

# --- CBOM ----------------------------------------------------------------------------

function Get-BoabCbomPrimitive {
    param($Primitive)
    switch -CaseSensitive ([string]$Primitive) {
        'block_cipher' { return 'block-cipher' }
        'stream_cipher' { return 'stream-cipher' }
        'hash' { return 'hash' }
        'signature' { return 'signature' }
        'key_agreement' { return 'key-agree' }
        'kem' { return 'kem' }
        'pke' { return 'pke' }
        'mac' { return 'mac' }
        'drbg' { return 'drbg' }
    }
    'unknown'
}

function Get-BoabCbomFunction {
    # What each kind of algorithm does, in CycloneDX terms.
    param([AllowNull()][string]$Primitive)
    switch -CaseSensitive ($Primitive) {
        { $_ -cin 'block_cipher', 'stream_cipher' } { return @('encrypt', 'decrypt') }
        'hash' { return @('digest') }
        'signature' { return @('keygen', 'sign', 'verify') }
        'key_agreement' { return @('keygen', 'keyderive') }
        'kem' { return @('keygen', 'encapsulate', 'decapsulate') }
        'pke' { return @('keygen', 'encrypt', 'decrypt') }
        'mac' { return @('tag', 'verify') }
        'drbg' { return @('generate') }
        default { return @('unknown') }
    }
}

function Get-BoabSymmetricSecurityLevel {
    # NIST defines its categories by the cost of breaking AES-128, SHA-256,
    # AES-192, SHA-384 and AES-256, so ciphers and hashes have their own level.
    param($Asset, [string]$Algorithm)
    if ($Asset.primitive -ceq 'hash') {
        # SHA-512/256 has a 256-bit digest.
        $digest = $Algorithm.Substring($Algorithm.LastIndexOf('/') + 1)
        if ($digest.Contains('512')) { return [long]5 }
        if ($digest.Contains('384')) { return [long]4 }
        if ($digest.Contains('256')) { return [long]2 }
        return $null
    }
    if ($Asset.primitive -cnotin 'block_cipher', 'stream_cipher') { return $null }
    $bits = Get-BoabJsonU64 (Get-BoabJsonField $Asset.parameter_set 'key_size_bits')
    if ($null -eq $bits) {
        $bits = if ($Algorithm.Contains('256') -or $Algorithm.Contains('chacha20')) { 256 } elseif ($Algorithm.Contains('192')) { 192 } else { 128 }
    }
    if ($bits -eq 256) { return [long]5 }
    if ($bits -eq 192) { return [long]3 }
    [long]1
}

function Get-BoabNistQuantumSecurityLevel {
    # $null when it is not known. A level of 0 says that no category is met.
    param([System.Collections.IDictionary]$Asset)
    if ($Asset.pqc_status -ceq 'vulnerable') { return [long]0 }
    if ($Asset.pqc_status -ceq 'unknown') { return $null }
    $algo = ConvertTo-BoabAsciiLower $Asset.algorithm_name
    $has = { param($s) $algo.Contains($s) }
    if ((& $has 'ml-kem-512') -or (& $has 'mlkem-512') -or (& $has 'mlkem512') -or (& $has 'kyber512')) { return [long]1 }
    if ((& $has 'ml-kem-768') -or (& $has 'mlkem-768') -or (& $has 'mlkem768') -or (& $has 'kyber768') -or (& $has 'x-wing') -or (& $has 'xwing')) { return [long]3 }
    if ((& $has 'ml-kem-1024') -or (& $has 'mlkem-1024') -or (& $has 'mlkem1024') -or (& $has 'kyber1024')) { return [long]5 }
    if ((& $has 'ml-dsa-44') -or (& $has 'mldsa-44') -or (& $has 'mldsa44') -or (& $has 'dilithium2')) { return [long]2 }
    if ((& $has 'ml-dsa-65') -or (& $has 'mldsa-65') -or (& $has 'mldsa65') -or (& $has 'dilithium3')) { return [long]3 }
    if ((& $has 'ml-dsa-87') -or (& $has 'mldsa-87') -or (& $has 'mldsa87') -or (& $has 'dilithium5')) { return [long]5 }
    if ((& $has 'slh-dsa') -or (& $has 'slhdsa') -or (& $has 'sphincs')) {
        if (& $has '256') { return [long]5 }
        if (& $has '192') { return [long]3 }
        if (& $has '128') { return [long]1 }
    }
    if ((& $has 'fn-dsa') -or (& $has 'fndsa') -or (& $has 'falcon')) {
        if (& $has '1024') { return [long]5 }
        if (& $has '512') { return [long]1 }
    }
    if (& $has 'hqc') {
        if (& $has '256') { return [long]5 }
        if (& $has '192') { return [long]3 }
        if (& $has '128') { return [long]1 }
    }
    if ($Asset.pqc_status -ceq 'symmetric_ok') { return (Get-BoabSymmetricSecurityLevel -Asset $Asset -Algorithm $algo) }
    $null
}

$script:BoabCbomPropertyFields = @(
    'provider', 'key_id', 'key_ref', 'key_spec', 'key_usage', 'key_state',
    'protection_level', 'key_manager', 'alias', 'store_type', 'entry_type',
    'subject', 'ssh_key_type', 'fingerprint_sha256', 'directive', 'ssh_name',
    'policy', 'min_protocol', 'max_protocol', 'cipher_string', 'protocol',
    'connection', 'server_software', 'server_name', 'ike_version',
    'negotiated_group', 'pqc_probe', 'ecosystem', 'package', 'library_version', 'post_quantum_since', 'protocol_version'
)

function Get-BoabCbomParamStr {
    param([System.Collections.IDictionary]$Asset, [string]$Key)
    $v = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set $Key)
    if ($null -ne $v -and $v.Length -gt 0) { return $v }
    $null
}

function Get-BoabCbomMaterialType {
    param([System.Collections.IDictionary]$Asset, [string]$Kind)
    switch -CaseSensitive ($Kind) {
        'ssh_host_key' { return 'public-key' }
        'ssh_authorized_key' { return 'public-key' }
        'keystore_entry' {
            switch -CaseSensitive (Get-BoabCbomParamStr $Asset 'entry_type') {
                'private_key' { return 'private-key' }
                'secret_key' { return 'secret-key' }
                default { return 'public-key' }
            }
        }
        'kms_key' {
            $sym = Get-BoabJsonField $Asset.parameter_set 'symmetric'
            if ($sym -is [bool] -and $sym) { return 'secret-key' }
            return 'private-key'
        }
        default { return 'key' }
    }
}

function Get-BoabCbomMaterialState {
    param([System.Collections.IDictionary]$Asset)
    $st = Get-BoabCbomParamStr $Asset 'key_state'
    if ($null -eq $st) { return $null }
    switch -CaseSensitive (ConvertTo-BoabAsciiLower $st) {
        'enabled' { return 'active' }
        'disabled' { return 'suspended' }
        'pendingimport' { return 'pre-activation' }
        'pending_import' { return 'pre-activation' }
        'pending_generation' { return 'pre-activation' }
        'creating' { return 'pre-activation' }
        'pendingdeletion' { return 'deactivated' }
        'pendingreplicadeletion' { return 'deactivated' }
        'destroy_scheduled' { return 'deactivated' }
        'unavailable' { return 'deactivated' }
        'destroyed' { return 'destroyed' }
    }
    $null
}

function Get-BoabCbomProperties {
    # `boab:` properties, in a fixed order. Absent values are left out. For host crypto,
    # keystores and KMS keys this is the list importers map; see docs/cbom.md.
    param([System.Collections.IDictionary]$Asset, $Kind, $HostName, $Location)
    $ps = $Asset.parameter_set
    $propsList = New-BoabList
    $pushProp = { param([string]$n, [string]$v) $propsList.Add([ordered]@{ name = ('boab:' + $n); value = $v }) }
    & $pushProp 'asset_type' ([string]$Asset.asset_type)
    foreach ($entry in @('kind', $Kind), @('host', $HostName), @('location', $Location)) {
        if ($null -ne $entry[1]) { & $pushProp $entry[0] $entry[1] }
    }
    & $pushProp 'algorithm' ([string]$Asset.algorithm_name)
    & $pushProp 'pqc_status' ([string]$Asset.pqc_status)
    & $pushProp 'quantum_vulnerable' $(if ($Asset.quantum_vulnerable) { 'true' } else { 'false' })
    $bits = Get-BoabJsonU64 (Get-BoabJsonField $ps 'key_size_bits')
    if ($null -ne $bits) { & $pushProp 'key_size_bits' ($bits.ToString([System.Globalization.CultureInfo]::InvariantCulture)) }
    $ak = Get-BoabCbomParamStr $Asset 'asset_key'
    if ($null -ne $ak) { & $pushProp 'asset_key' $ak }
    foreach ($f in $script:BoabCbomPropertyFields) {
        $fv = Get-BoabCbomParamStr $Asset $f
        if ($null -ne $fv) { & $pushProp $f $fv }
    }
    foreach ($listName in @('allowed_protocols', 'groups', 'ciphersuites', 'subpolicies', 'key_exchanges')) {
        $arr = Get-BoabJsonField $ps $listName
        if ($null -ne $arr -and $arr -isnot [string] -and $arr -is [System.Collections.IEnumerable]) {
            $strs = New-BoabList
            foreach ($x in $arr) { if ($x -is [string]) { $strs.Add($x) } }
            if ($strs.Count -gt 0) { & $pushProp $listName ($strs -join ',') }
        }
    }
    , $propsList
}

function Get-BoabHostCryptoCbomComponent {
    param([System.Collections.IDictionary]$Asset, [string]$Kind, [scriptblock]$AlgorithmProperties)
    $ps = $Asset.parameter_set
    $crypto = [ordered]@{}
    switch -CaseSensitive ($Asset.asset_type) {
        'key' {
            $crypto['assetType'] = 'related-crypto-material'
            $m = [ordered]@{ type = (Get-BoabCbomMaterialType -Asset $Asset -Kind $Kind) }
            $id = switch -CaseSensitive ($Kind) {
                'kms_key' { Get-BoabCbomParamStr $Asset 'key_ref' }
                'ssh_host_key' { Get-BoabCbomParamStr $Asset 'fingerprint_sha256' }
                'ssh_authorized_key' { Get-BoabCbomParamStr $Asset 'fingerprint_sha256' }
                default { Get-BoabCbomParamStr $Asset 'certificate_sha256' }
            }
            if ($null -ne $id) { $m['id'] = $id }
            $state = Get-BoabCbomMaterialState $Asset
            if ($null -ne $state) { $m['state'] = $state }
            $created = $null; $expires = $null
            if ($Kind -ceq 'kms_key') {
                $cs = Get-BoabCbomParamStr $Asset 'created'
                if ($null -ne $cs) { try { $created = ConvertTo-BoabCanonicalRfc3339 -Text $cs } catch {} }
                $es = Get-BoabCbomParamStr $Asset 'expires'
                if ($null -ne $es) { try { $expires = ConvertTo-BoabCanonicalRfc3339 -Text $es } catch {} }
            }
            else {
                $t = Get-BoabJsonI64 (Get-BoabJsonField $ps 'not_before_unix')
                if ($null -ne $t) { $created = Format-BoabUnixRfc3339 -Seconds $t }
                $t = Get-BoabJsonI64 (Get-BoabJsonField $ps 'not_after_unix')
                if ($null -ne $t) { $expires = Format-BoabUnixRfc3339 -Seconds $t }
            }
            if ($null -ne $created) { $m['creationDate'] = $created }
            if ($null -ne $expires) { $m['expirationDate'] = $expires }
            $size = Get-BoabJsonU64 (Get-BoabJsonField $ps 'key_size_bits')
            if ($null -ne $size) { $m['size'] = $size }
            $fmt = switch -CaseSensitive ($Kind) {
                'ssh_host_key' { 'OpenSSH' }
                'ssh_authorized_key' { 'OpenSSH' }
                'keystore_entry' { Get-BoabCbomParamStr $Asset 'store_type' }
                default { $null }
            }
            if ($null -ne $fmt) { $m['format'] = $fmt }
            $crypto['relatedCryptoMaterialProperties'] = $m
        }
        'protocol_endpoint' {
            $crypto['assetType'] = 'protocol'
            $suites = New-BoabList
            $csList = Get-BoabJsonField $ps 'ciphersuites'
            if ($null -ne $csList -and $csList -isnot [string] -and $csList -is [System.Collections.IEnumerable]) {
                foreach ($item in $csList) {
                    if ($item -is [string]) { $suites.Add([ordered]@{ name = $item }) }
                }
            }
            $csStr = Get-BoabCbomParamStr $Asset 'cipher_string'
            if ($null -ne $csStr) { $suites.Add([ordered]@{ name = $csStr }) }
            $ver = Get-BoabCbomParamStr $Asset 'min_protocol'
            if ($null -eq $ver) { $ver = 'unknown' }
            $crypto['protocolProperties'] = [ordered]@{
                type         = $(if ($Kind -ceq 'os_crypto_policy') { 'other' } else { 'tls' })
                version      = $ver
                cipherSuites = $suites
            }
        }
        default {
            $crypto['assetType'] = 'algorithm'
            $crypto['algorithmProperties'] = & $AlgorithmProperties
        }
    }
    $oid = if ($null -ne $Asset.algorithm_oid) { $Asset.algorithm_oid } else { Get-BoabCbomParamStr $Asset 'public_key_algorithm_oid' }
    if ($null -ne $oid) { $crypto['oid'] = $oid }

    $location = Get-BoabCbomParamStr $Asset 'location'
    if ($null -eq $location) { $location = '' }
    $hostStr = Get-BoabCbomParamStr $Asset 'host'
    if ($null -eq $hostStr) { $hostStr = '' }

    $c = [ordered]@{
        'type'    = 'cryptographic-asset'
        'bom-ref' = 'boab:' + $Asset.id
        'name'    = $Asset.name
    }
    if ($null -ne $Asset.description) { $c['description'] = $Asset.description }
    $c['cryptoProperties'] = $crypto
    $c['evidence'] = [ordered]@{ occurrences = (New-BoabList @([ordered]@{ location = $location })) }
    $c['properties'] = Get-BoabCbomProperties -Asset $Asset -Kind $Kind -HostName $hostStr -Location $location
    $c
}

function Get-BoabCbomLocation {
    # The file or `host:port` an asset was read from, relative to the workspace.
    param([System.Collections.IDictionary]$Asset, [string]$Root)
    $path = (Get-BoabCbomParamStr $Asset 'location') ?? (Get-BoabCbomParamStr $Asset 'target')
    if ($null -eq $path) { return $null }
    $path = $path.Split('|')[0].Trim().Replace('\', '/')
    $prefix = $Root.Replace('\', '/').TrimEnd('/') + '/'
    if ($path.StartsWith($prefix, [System.StringComparison]::Ordinal)) { $path = $path.Substring($prefix.Length) }
    while ($path.StartsWith('./', [System.StringComparison]::Ordinal)) { $path = $path.Substring(2) }
    if ($path.Length) { $path } else { $null }
}

function Get-BoabCbomComponent {
    # $Places says where in source code the asset was found.
    param([System.Collections.IDictionary]$Asset, $Places, [string]$Root)
    $ps = $Asset.parameter_set
    $props = [ordered]@{}
    $algorithmProperties = {
        $paramSet = $Asset.algorithm_name
        if (Test-BoabJsonHasField $ps 'key_size_bits') {
            $paramSet = '{0} bits' -f (ConvertTo-BoabJson -InputObject (Get-BoabJsonField $ps 'key_size_bits') -Compress)
        }
        $properties = [ordered]@{
            primitive              = Get-BoabCbomPrimitive $Asset.primitive
            parameterSetIdentifier = $paramSet
            # Boab sees that an algorithm is used, not where it runs or whether the
            # module is validated. `none` would claim that it is not.
            executionEnvironment   = 'unknown'
            implementationPlatform = 'unknown'
            certificationLevel     = (New-BoabList @('unknown'))
            cryptoFunctions        = (New-BoabList (Get-BoabCbomFunction $Asset.primitive))
        }
        $level = Get-BoabNistQuantumSecurityLevel $Asset
        if ($null -ne $level) { $properties['nistQuantumSecurityLevel'] = $level }
        $properties
    }
    $hcKind = Get-BoabCbomParamStr $Asset 'kind'
    if ($null -ne $hcKind -and $script:BoabHostCryptoKinds -ccontains $hcKind) {
        return Get-BoabHostCryptoCbomComponent -Asset $Asset -Kind $hcKind -AlgorithmProperties $algorithmProperties
    }
    switch -CaseSensitive ($Asset.asset_type) {
        'algorithm' {
            $props['assetType'] = 'algorithm'
            $props['algorithmProperties'] = & $algorithmProperties
        }
        'library_dependency' {
            $props['assetType'] = 'algorithm'
            $props['algorithmProperties'] = & $algorithmProperties
        }
        'certificate' {
            # Unknown values are left out: an empty date is not a valid CycloneDX
            # date, and a code scan records certificates it has only seen by name.
            $subject = Get-BoabJsonStr (Get-BoabJsonField $ps 'subject')
            $c = [ordered]@{ subjectName = $(if ([string]::IsNullOrEmpty($subject)) { $Asset.name } else { $subject }) }
            $issuer = Get-BoabJsonStr (Get-BoabJsonField $ps 'issuer')
            if (-not [string]::IsNullOrEmpty($issuer)) { $c['issuerName'] = $issuer }
            foreach ($date in @(@('notValidBefore', 'not_before_unix'), @('notValidAfter', 'not_after_unix'))) {
                $seconds = Get-BoabJsonI64 (Get-BoabJsonField $ps $date[1])
                $text = if ($null -ne $seconds) { Format-BoabUnixRfc3339 -Seconds $seconds }
                if ($text) { $c[$date[0]] = $text }
            }
            $c['signatureAlgorithmRef'] = $Asset.algorithm_name
            $c['certificateFormat'] = 'X.509'
            $props['assetType'] = 'certificate'
            $props['certificateProperties'] = $c
        }
        'key' {
            $m = [ordered]@{ type = 'key'; format = 'raw' }
            $size = Get-BoabJsonU64 (Get-BoabJsonField $ps 'key_size_bits')
            if ($null -ne $size) { $m['size'] = $size }
            $props['assetType'] = 'related-crypto-material'
            $props['relatedCryptoMaterialProperties'] = $m
        }
        'protocol_endpoint' {
            $version = Get-BoabJsonStr (Get-BoabJsonField $ps 'tls_version')
            if ($null -eq $version) { $version = 'unknown' }
            $props['assetType'] = 'protocol'
            $props['protocolProperties'] = [ordered]@{
                type         = 'tls'
                version      = $version
                cipherSuites = (New-BoabList @([ordered]@{ name = $Asset.algorithm_name }))
            }
            $setting = Get-BoabCbomParamStr $Asset 'protocol_version'
            if ($null -ne $setting) { $props['protocolProperties'] = [ordered]@{ type = 'tls'; version = $setting } }
        }
    }
    if (-not [string]::IsNullOrEmpty($Asset.algorithm_oid)) { $props['oid'] = $Asset.algorithm_oid }
    $comp = [ordered]@{
        'type'    = 'cryptographic-asset'
        'bom-ref' = 'boab:' + $Asset.id
        'name'    = $Asset.name
    }
    if ($null -ne $Asset.description) { $comp['description'] = $Asset.description }
    $comp['cryptoProperties'] = $props
    # Code is listed line by line. A certificate or endpoint has one address.
    $location = if (-not $Places) { Get-BoabCbomLocation -Asset $Asset -Root $Root }
    $occurrences = New-BoabList
    foreach ($place in $Places) {
        $entry = [ordered]@{ location = $place.Path }
        if ($null -ne $place.Line) { $entry['line'] = $place.Line }
        $occurrences.Add($entry)
    }
    if ($null -ne $location) { $occurrences.Add([ordered]@{ location = $location }) }
    if ($occurrences.Count) { $comp['evidence'] = [ordered]@{ occurrences = $occurrences } }
    $comp['properties'] = Get-BoabCbomProperties -Asset $Asset -Location $location
    $comp
}

function New-BoabCbom {
    # report::cbom::build_bom
    [CmdletBinding()]
    param([Parameter(Mandatory)][AllowEmptyCollection()]$Inventory, [Parameter(Mandatory)]$Places, [string]$Root)
    $now = Format-BoabRfc3339 -Value (Get-BoabNow).ToUniversalTime()
    $components = New-BoabList
    foreach ($a in $Inventory) {
        $found = $null
        [void]$Places.TryGetValue([string]$a.id, [ref]$found)
        $components.Add((Get-BoabCbomComponent -Asset $a -Places $found -Root $Root))
    }
    [ordered]@{
        bomFormat    = 'CycloneDX'
        specVersion  = '1.6'
        serialNumber = 'urn:uuid:' + (New-BoabUuid)
        version      = [long]1
        metadata     = [ordered]@{
            timestamp = $now
            tools     = [ordered]@{
                components = (New-BoabList @([ordered]@{
                            type    = 'application'
                            name    = 'boab'
                            version = $script:BoabVersion
                        }))
            }
        }
        components   = $components
    }
}

function Export-BoabCbomReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Workspace, [Parameter(Mandatory)][string]$Path)
    $inventory = Get-BoabStoredInventory -Workspace $Workspace
    $bom = New-BoabCbom -Inventory $inventory -Places (Get-BoabCodePlace -Workspace $Workspace) -Root $Workspace.Root
    $coverage=Get-BoabCoverage $Workspace (Get-BoabScanSummaries $Workspace)
    $bom.metadata['properties']=@([ordered]@{name='boab:coverage';value=Get-BoabCoverageLabel $coverage})
    Write-BoabReportFile -Path $Path -Content (ConvertTo-BoabJson -InputObject $bom)
}

# --- Markdown --------------------------------------------------------------------------

function ConvertTo-BoabMarkdownEscaped {
    param([AllowEmptyString()][string]$Text)
    $Text.Replace('|', '\|').Replace("`n", ' ')
}

function New-BoabMarkdownReport {
    # report::markdown::write (content only).
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][hashtable]$Workspace)
    $weights = (Read-BoabConfig -Workspace $Workspace).scoring
    $systems = Get-BoabStoredSystem -Workspace $Workspace
    $inventory = Get-BoabStoredInventory -Workspace $Workspace
    $plans = Get-BoabStoredPlan -Workspace $Workspace
    $registry = Get-BoabMergedVendorRegistry -Workspace $Workspace
    $now = Get-BoabNow
    $year = $now.UtcDateTime.Year

    $scoredRaw = New-BoabList
    foreach ($a in $inventory) {
        $sys = Find-BoabSystemById -Systems $systems -Id $a.system_id
        $scoredRaw.Add(@{ Asset = $a; Score = (Get-BoabRiskScore -Asset $a -System $sys -CurrentYear $year -Weights $weights) })
    }
    $scored = Sort-BoabStable -Items $scoredRaw -Compare {
        param($x, $y)
        ([double]$y.Score.priority).CompareTo([double]$x.Score.priority)
    }

    $total = $scored.Count
    $vulnerable = 0
    foreach ($e in $scored) { if ($e.Asset.pqc_status -ceq 'vulnerable' -or $e.Asset.pqc_status -ceq 'unknown') { $vulnerable++ } }
    $pct = 0.0
    if ($total -ne 0) {
        $pct = ConvertTo-BoabF32 ((ConvertTo-BoabF32 ([double][single]$vulnerable * 100.0)) / [double][single]$total)
    }

    $tierCounts = [System.Collections.Generic.SortedDictionary[int, int]]::new()
    foreach ($e in $scored) {
        $t = [int]$e.Score.triage_tier
        if ($tierCounts.ContainsKey($t)) { $tierCounts[$t] = $tierCounts[$t] + 1 } else { $tierCounts[$t] = 1 }
    }
    $statusCounts = [System.Collections.Generic.SortedDictionary[string, int]]::new([System.StringComparer]::Ordinal)
    foreach ($e in $scored) {
        $k = [string]$e.Asset.pqc_status
        if ($statusCounts.ContainsKey($k)) { $statusCounts[$k] = $statusCounts[$k] + 1 } else { $statusCounts[$k] = 1 }
    }

    $md = [System.Text.StringBuilder]::new()
    $add = { param([string]$s) [void]$md.Append($s) }
    & $add "# Boab PQC Readiness Report`n`n"
    & $add ("Generated by Boab {0} at {1}.`n`n" -f $script:BoabVersion, (Format-BoabRfc3339 -Value $now.ToUniversalTime()))

    & $add "## Executive summary`n`n"
    $coverage=Get-BoabCoverage $Workspace (Get-BoabScanSummaries $Workspace)
    & $add ("- Scan coverage: **{0}** ({1} assessed, {2} incomplete)" -f (Get-BoabCoverageLabel $coverage),$coverage.assessed,$coverage.incomplete)
    & $add ([string][char]10)
    & $add ("- Total inventory: **{0}** assets`n" -f $total)
    & $add ("- Quantum-vulnerable or unknown: **{0} ({1}%)**`n" -f $vulnerable, (Format-BoabFixed -Value $pct -Decimals 1))
    & $add ("- Systems in scope: **{0}**`n" -f $systems.Count)
    & $add ("- Plans on file: **{0}**`n`n" -f $plans.Count)

    $hasPlan = {
        param([int]$y)
        foreach ($p in $plans) { if ((Get-BoabMilestoneYear $p.milestone) -eq $y) { return 'plan drafted' } }
        'plan outstanding'
    }
    & $add "## ASD LATICE phase status`n`n"
    & $add "| Milestone | Year | Status |`n"
    & $add "|-----------|------|--------|`n"
    & $add ("| Refined transition plan | 2026 | {0} |`n" -f $(if ($plans.Count -gt 0) { 'plan drafted' } else { 'plan outstanding' }))
    & $add ("| Implementation begins | 2028 | {0} |`n" -f (& $hasPlan 2028))
    & $add ("| Implementation complete | 2030 | {0} |`n`n" -f (& $hasPlan 2030))

    & $add "## Top 25 priority assets`n`n"
    & $add "| # | Name | Algorithm | PQC | Priority | Tier | Recommended action |`n"
    & $add "|---|------|-----------|-----|----------|------|--------------------|`n"
    $n = [math]::Min(25, $scored.Count)
    for ($i = 0; $i -lt $n; $i++) {
        $asset = $scored[$i].Asset; $score = $scored[$i].Score
        $place = Get-BoabCodeLocation $asset
        $name = if ($null -ne $place) { "$($asset.name) ($place)" } else { $asset.name }
        & $add ("| {0} | {1} | {2} | {3} | {4} | {5} | {6} |`n" -f ($i + 1),
            (ConvertTo-BoabMarkdownEscaped $name),
            (ConvertTo-BoabMarkdownEscaped (Get-BoabAlgorithmLabel $asset)),
            $asset.pqc_status,
            (Format-BoabFixed -Value ([double]$score.priority) -Decimals 1),
            $score.triage_tier,
            (ConvertTo-BoabMarkdownEscaped $score.recommended_action))
    }
    & $add "`n"

    & $add "## Triage tier distribution`n`n"
    & $add "| Tier | Count |`n|------|-------|`n"
    foreach ($kv in $tierCounts.GetEnumerator()) { & $add ("| {0} | {1} |`n" -f $kv.Key, $kv.Value) }
    & $add "`n"

    & $add "## PQC status distribution`n`n"
    & $add "| Status | Count |`n|--------|-------|`n"
    foreach ($kv in $statusCounts.GetEnumerator()) { & $add ("| {0} | {1} |`n" -f $kv.Key, $kv.Value) }
    & $add "`n"

    & $add "## Vendor PQC dependency summary`n`n"
    & $add "| Vendor | Product | PQC | Target |`n"
    & $add "|--------|---------|-----|--------|`n"
    foreach ($e in $registry.entries) {
        $target = if ($null -ne $e.target_date) { $e.target_date } else { '-' }
        & $add ("| {0} | {1} | {2} | {3} |`n" -f (ConvertTo-BoabMarkdownEscaped $e.vendor), (ConvertTo-BoabMarkdownEscaped $e.product), $e.pqc_status, (ConvertTo-BoabMarkdownEscaped $target))
    }
    & $add "`n"

    & $add "## Plans on file`n`n"
    if ($plans.Count -eq 0) {
        & $add "(no plans generated yet)`n`n"
    }
    else {
        & $add "| Plan | Milestone | Items | Generated |`n"
        & $add "|------|-----------|-------|-----------|`n"
        foreach ($p in $plans) {
            & $add ("| {0} | {1} | {2} | {3} |`n" -f (ConvertTo-BoabMarkdownEscaped $p.name), (Get-BoabMilestoneYear $p.milestone), $p.items.Count, $p.generated_at)
        }
        & $add "`n"
    }

    & $add "## Methodology`n`n"
    & $add "Boab uses the ASD LATICE rubric. The priority score is computed as:`n`n"
    & $add ("priority = round(algo_vuln * {0} + hndl * {1} + data_sens * {2} + sys_crit * {3} + mig_diff * {4}, 1)`n`n" -f `
        (Format-BoabFixed ([double]$weights.algo_vuln_weight) 2),
        (Format-BoabFixed ([double]$weights.hndl_weight) 2),
        (Format-BoabFixed ([double]$weights.data_sens_weight) 2),
        (Format-BoabFixed ([double]$weights.sys_crit_weight) 2),
        (Format-BoabFixed ([double]$weights.mig_diff_weight) 2))
    if (-not (Test-BoabDefaultScoringConfig $weights)) {
        & $add "Custom workspace scoring weights are active (ASD LATICE defaults: 0.30 / 0.30 / 0.15 / 0.15 / 0.10).`n`n"
    }
    & $add "Triage tier 1 indicates an asset that must be migrated within the 2028 milestone window. Tier 2 fits comfortably inside the 2028 milestone, tier 3 within the 2029 to 2030 window, and tier 4 requires monitoring only.`n`n"
    & $add "Run ``boab check --guidance asd-pqc`` for findings mapped to ASD Information Security Manual control IDs.`n`n"
    & $add ("---`n`nGenerated by Boab {0}.`n" -f $script:BoabVersion)
    $md.ToString()
}

function Export-BoabMarkdownReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Workspace, [Parameter(Mandatory)][string]$Path)
    $text = New-BoabMarkdownReport -Workspace $Workspace
    Write-BoabReportFile -Path $Path -Content $text
}

function Get-BoabCodeLocation {
    # Where a finding in source code is: the scanned folder and the top-level folder
    # or file inside it, such as `payments/src`. $null for assets whose name already
    # says where they are.
    param([System.Collections.IDictionary]$Asset)
    $text = { param([string]$Key) Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set $Key) }
    $target = & $text 'scan_target'
    if ($null -eq (& $text 'local_key') -or $null -eq $target) { return $null }
    $folder = $target.TrimEnd('/', '\').Split([char[]]'/\')[-1]
    $place = @($folder, (& $text 'source_root') | Where-Object { $_ -and $_ -cnotin '_', '.', '/' }) -join '/'
    if ($place) { $place } else { $null }
}

# --- SARIF 2.1.0 -----------------------------------------------------------------------

function Get-BoabSarifArtifactUri {
    param([System.Collections.IDictionary]$Asset, [string]$WorkspaceRoot)
    $ps = $Asset.parameter_set
    $raw = Get-BoabJsonStr (Get-BoabJsonField $ps 'location')
    if ($null -eq $raw) { $raw = Get-BoabJsonStr (Get-BoabJsonField $ps 'target') }
    if ($null -eq $raw) { $raw = Get-BoabJsonStr (Get-BoabJsonField $ps 'source_root') }
    if ($null -eq $raw) { $raw = [string]$Asset.name }
    $pipeIdx = $raw.IndexOf([char]'|')
    $withoutSubject = if ($pipeIdx -ge 0) { $raw.Substring(0, $pipeIdx).Trim() } else { $raw.Trim() }
    $norm = $withoutSubject.Replace('\', '/')
    $rootNorm = $WorkspaceRoot.Replace('\', '/')
    $rootPrefix = if ($rootNorm.EndsWith('/')) { $rootNorm } else { $rootNorm + '/' }
    $rel = if ($norm.StartsWith($rootPrefix, [System.StringComparison]::Ordinal)) { $norm.Substring($rootPrefix.Length) } else { $norm }
    while ($rel.StartsWith('./', [System.StringComparison]::Ordinal)) { $rel = $rel.Substring(2) }
    if ($Asset.asset_type -ceq 'protocol_endpoint') {
        if ($rel.Length -eq 0) { return 'tls/unknown-endpoint' }
        if ($rel.Contains('/')) { return $rel }
        return ('tls/' + $rel)
    }
    if ($rel.Length -eq 0) { return 'inventory' }
    if ($rel.Contains(':') -and -not $rel.Contains('/')) { return ('asset/' + $rel) }
    $rel
}

function ConvertTo-BoabUriReference {
    # SARIF locations are URI references, so characters such as spaces are
    # percent-encoded. Fingerprints keep the plain path.
    param([string]$Path)
    $out = [System.Text.StringBuilder]::new($Path.Length)
    foreach ($b in [System.Text.Encoding]::UTF8.GetBytes($Path)) {
        $c = [char]$b
        if ([char]::IsAsciiLetterOrDigit($c) -or "-._~/:@!`$&'()*+,;=".Contains($c)) { [void]$out.Append($c) }
        else { [void]$out.Append('%').Append($b.ToString('X2', $script:BoabInvariant)) }
    }
    $out.ToString()
}

function Get-BoabSarifFingerprintKey {
    param([System.Collections.IDictionary]$Asset, [string]$Uri, [string]$WorkspaceRoot)
    $localKey = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'local_key')
    if ($null -ne $localKey) { return ('codebase:{0}:{1}' -f $Uri, $localKey) }
    $key = (Get-BoabAssetDedupKey $Asset).Replace('\', '/')
    $rootNorm = $WorkspaceRoot.Replace('\', '/')
    $rootPrefix = if ($rootNorm.EndsWith('/')) { $rootNorm } else { $rootNorm + '/' }
    $key.Replace($rootPrefix, './')
}

function New-BoabSarifReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Workspace)
    $weights = (Read-BoabConfig -Workspace $Workspace).scoring
    $systems = Get-BoabStoredSystem -Workspace $Workspace
    $inventory = Get-BoabStoredInventory -Workspace $Workspace
    $scans = Get-BoabScanSummaries $Workspace
    $coverage = Get-BoabCoverage $Workspace $scans
    $now = (Get-BoabNow).ToUniversalTime()
    $year = $now.UtcDateTime.Year
    $nowUnix = $now.ToUnixTimeSeconds()
    $endOf2030 = [long]1924992000

    $candidates = New-BoabList
    foreach ($a in $inventory) {
        if ($a.migration_status -ceq 'migrated' -or $a.migration_status -ceq 'not_applicable') { continue }
        $sys = Find-BoabSystemById -Systems $systems -Id $a.system_id
        $score = Get-BoabRiskScore -Asset $a -System $sys -CurrentYear $year -Weights $weights
        $isTls = Test-BoabTlsEndpoint $a
        $broken = (-not $isTls) -and ([int]$score.algorithm_vulnerability -ge 10)
        if (-not $broken -and ($a.pqc_status -ceq 'symmetric_ok' -or $a.pqc_status -ceq 'resistant')) { continue }

        $notAfter = Get-BoabJsonI64 (Get-BoabJsonField $a.parameter_set 'not_after_unix')
        $certDeadline = ($a.asset_type -ceq 'certificate') -and ($null -ne $notAfter) -and ($notAfter -lt $nowUnix -or ($notAfter -ge $endOf2030 -and $a.pqc_status -cin @('vulnerable', 'unknown')))

        if ($broken) { $ruleId = 'BOAB-PQC-001'; $level = 'error' }
        elseif ($certDeadline) { $ruleId = 'BOAB-PQC-002'; $level = 'error' }
        elseif ($a.pqc_status -ceq 'vulnerable' -and [int]$score.triage_tier -le 2) { $ruleId = 'BOAB-PQC-003'; $level = 'error' }
        elseif ($a.pqc_status -ceq 'vulnerable') { $ruleId = 'BOAB-PQC-004'; $level = 'warning' }
        else { $ruleId = 'BOAB-PQC-005'; $level = 'note' }

        $uri = Get-BoabSarifArtifactUri -Asset $a -WorkspaceRoot $Workspace.Root
        $fpKey = Get-BoabSarifFingerprintKey -Asset $a -Uri $uri -WorkspaceRoot $Workspace.Root
        $candidates.Add(@{
                Asset          = $a
                System         = $sys
                Score          = $score
                Uri            = $uri
                FingerprintKey = $fpKey
                RuleId         = $ruleId
                Level          = $level
                Broken         = $broken
            })
    }

    $sorted = Sort-BoabStable -Items $candidates -Compare {
        param($x, $y)
        $c = ([int]$x.Score.triage_tier).CompareTo([int]$y.Score.triage_tier)
        if ($c -ne 0) { return $c }
        $c = ([double]$y.Score.priority).CompareTo([double]$x.Score.priority)
        if ($c -ne 0) { return $c }
        $c = [System.StringComparer]::Ordinal.Compare([string]$x.FingerprintKey, [string]$y.FingerprintKey)
        if ($c -ne 0) { return $c }
        [System.StringComparer]::Ordinal.Compare([string]$x.Asset.name, [string]$y.Asset.name)
    }

    $places = Get-BoabCodePlace -Workspace $Workspace
    # Overlapping scans, such as `.` and `./src`, see the same line twice.
    $reported = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $digest = { param([string]$Text) [System.Convert]::ToHexString($sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))).ToLowerInvariant() }
    try {
        $results = New-BoabList
        foreach ($c in $sorted) {
            $a = $c.Asset; $s = $c.Score
            $bits = Get-BoabJsonU64 (Get-BoabJsonField $a.parameter_set 'key_size_bits')
            $bitsSuffix = if ($null -ne $bits) { " ($bits-bit)" } else { '' }
            $sysSuffix = if ($null -ne $c.System) { " on system '$($c.System.name)'" } else { '' }
            $brokenNote = if ($c.Broken) { ' [classically broken]' } else { '' }
            # Code findings are named after their algorithm.
            # A library's name has its version, such as `rustls 0.21.12`.
            $uses = if ($a.name -ceq $a.algorithm_name -or $a.asset_type -ceq 'library_dependency') { "Uses $($a.name)" } else { "$($a.name) uses $($a.algorithm_name)" }
            $msg = "{0}{1}{2} (pqc_status={3}, tier {4}, priority {5}){6}. Recommended action: {7}" -f `
                $uses, $bitsSuffix, $brokenNote, $a.pqc_status, $s.triage_tier, `
                (Format-BoabFixed -Value ([double]$s.priority) -Decimals 1), $sysSuffix, $s.recommended_action
            $priority = [Math]::Round(([double]$s.priority) * 10.0, [System.MidpointRounding]::AwayFromZero) / 10.0

            $newResult = {
                param([string]$Uri)
                [ordered]@{
                    ruleId              = $c.RuleId
                    level               = $c.Level
                    message             = [ordered]@{ text = $msg }
                    locations           = (New-BoabList @([ordered]@{
                                physicalLocation = [ordered]@{
                                    artifactLocation = [ordered]@{ uri = (ConvertTo-BoabUriReference $Uri) }
                                }
                                logicalLocations = (New-BoabList @([ordered]@{
                                            name = $a.name
                                            kind = $a.asset_type
                                        }))
                            }))
                    partialFingerprints = [ordered]@{
                        'boab/snapshotKey/v1' = (& $digest $c.FingerprintKey)
                    }
                    properties          = [ordered]@{
                        assetId           = $a.id
                        assetType         = $a.asset_type
                        algorithm         = $a.algorithm_name
                        pqcStatus         = $a.pqc_status
                        triageTier        = $s.triage_tier
                        priority          = $priority
                        system            = if ($null -ne $c.System) { $c.System.name } else { $null }
                        migrationStatus   = $a.migration_status
                        recommendedAction = $s.recommended_action
                        classicallyBroken = [bool]$c.Broken
                        fingerprintKey    = $c.FingerprintKey
                    }
                }
            }
            $found = $null
            if ($null -eq (Get-BoabJsonStr (Get-BoabJsonField $a.parameter_set 'local_key')) -or -not $places.TryGetValue([string]$a.id, [ref]$found)) {
                $results.Add((& $newResult $c.Uri))
                continue
            }
            # One result for each place in the code, so a pull request that adds
            # another use of an algorithm raises an alert on that line. Counted within
            # the file rather than by line, which moves when unrelated code is edited.
            $nth = 0
            $previous = $null
            foreach ($place in $found) {
                $nth = if ($place.Path -ceq $previous) { $nth + 1 } else { 1 }
                $previous = $place.Path
                if (-not $reported.Add("$($a.algorithm_name)`0$($place.Path)`0$($place.Line)")) { continue }
                $r = & $newResult $place.Path
                if ($null -ne $place.Line) { $r.locations[0].physicalLocation['region'] = [ordered]@{ startLine = $place.Line } }
                $r.partialFingerprints['boab/occurrence/v1'] = & $digest ('{0}@{1}#{2}' -f $c.FingerprintKey, $place.Path, $nth)
                $r.properties['occurrences'] = [long]$found.Count
                $results.Add($r)
            }
        }
    }
    finally {
        $sha.Dispose()
    }

    $rules = New-BoabList @(
        [ordered]@{
            id                   = 'BOAB-PQC-001'
            name                 = 'ClassicallyBrokenCryptography'
            shortDescription     = [ordered]@{ text = 'Classically broken or prohibited cryptographic primitive' }
            fullDescription      = [ordered]@{ text = 'Algorithms such as MD5, SHA-1, RC4, 3DES, DES, and RSA or DSA keys of 1024 bits or smaller are broken today and prohibited under the ASD Information Security Manual (ISM) and NIST SP 800-131A.' }
            helpUri              = 'https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism/cyber-security-guidelines/guidelines-cryptography'
            defaultConfiguration = [ordered]@{ level = 'error' }
            properties           = [ordered]@{ 'security-severity' = '9.0'; tags = (New-BoabList @('security', 'cryptography', 'pqc', 'asd-ism', 'ISM-0471', 'NIST-SP-800-131A')) }
        }
        [ordered]@{
            id                   = 'BOAB-PQC-002'
            name                 = 'ExpiredOrPost2030Certificate'
            shortDescription     = [ordered]@{ text = 'Expired or post-2030 quantum-vulnerable certificate' }
            fullDescription      = [ordered]@{ text = 'X.509 certificates that are already expired or use quantum-vulnerable cryptography with validity extending past the end of 2030 violate ASD ISM transition milestones and require remediation or replacement planning.' }
            helpUri              = 'https://www.cyber.gov.au/resources-business-and-government/governance-and-user-education/governance/planning-post-quantum-cryptography'
            defaultConfiguration = [ordered]@{ level = 'error' }
            properties           = [ordered]@{ 'security-severity' = '8.0'; tags = (New-BoabList @('security', 'cryptography', 'pqc', 'certificates', 'asd-ism', 'ISM-1917', 'ISM-1991')) }
        }
        [ordered]@{
            id                   = 'BOAB-PQC-003'
            name                 = 'HighPriorityQuantumVulnerableAsset'
            shortDescription     = [ordered]@{ text = 'High-priority quantum-vulnerable cryptographic asset (Tier 1 or 2)' }
            fullDescription      = [ordered]@{ text = 'Quantum-vulnerable public-key cryptography protecting high-value, long-lived, or mission-critical systems faces harvest-now-decrypt-later risk and should be prioritised for the ASD 2028 implementation milestone using NIST FIPS 203, 204, or 205.' }
            helpUri              = 'https://csrc.nist.gov/pubs/ir/8547/ipd'
            defaultConfiguration = [ordered]@{ level = 'error' }
            properties           = [ordered]@{ 'security-severity' = '7.5'; tags = (New-BoabList @('security', 'cryptography', 'pqc', 'asd-ism', 'ISM-1917', 'ISM-1991', 'ISM-1995', 'nist-ir-8547')) }
        }
        [ordered]@{
            id                   = 'BOAB-PQC-004'
            name                 = 'QuantumVulnerableAsset'
            shortDescription     = [ordered]@{ text = 'Quantum-vulnerable cryptographic asset requiring migration by 2030' }
            fullDescription      = [ordered]@{ text = 'Traditional asymmetric cryptography (RSA, ECDSA, EdDSA, ECDH, DH) is vulnerable to cryptanalytically relevant quantum computers and must be ceased by the end of 2030 under ASD ISM guidance.' }
            helpUri              = 'https://csrc.nist.gov/pubs/ir/8547/ipd'
            defaultConfiguration = [ordered]@{ level = 'warning' }
            properties           = [ordered]@{ 'security-severity' = '5.0'; tags = (New-BoabList @('security', 'cryptography', 'pqc', 'asd-ism', 'ISM-0471', 'ISM-1917', 'nist-ir-8547')) }
        }
        [ordered]@{
            id                   = 'BOAB-PQC-005'
            name                 = 'TransitionalOrUnclassifiedCryptoAsset'
            shortDescription     = [ordered]@{ text = 'Transitional PQ/T hybrid or unclassified cryptographic asset' }
            fullDescription      = [ordered]@{ text = 'Cryptographic libraries, unclassified assets, or transitional post-quantum hybrid configurations require vendor confirmation or ongoing tracking through to finalised FIPS 203, 204, or 205 deployment.' }
            helpUri              = 'https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors'
            defaultConfiguration = [ordered]@{ level = 'note' }
            properties           = [ordered]@{ 'security-severity' = '3.0'; tags = (New-BoabList @('security', 'cryptography', 'pqc', 'asd-ism', 'ISM-1917', 'ISM-1990')) }
        }
    )

    [ordered]@{
        '$schema' = 'https://json.schemastore.org/sarif-2.1.0.json'
        version   = '2.1.0'
        runs      = (New-BoabList @([ordered]@{
                    tool        = [ordered]@{
                        driver = [ordered]@{
                            name            = 'Boab'
                            informationUri  = 'https://github.com/jusso-dev/Boab'
                            semanticVersion = $script:BoabVersion
                            rules           = $rules
                        }
                    }
                    invocations = (New-BoabList @([ordered]@{
                                executionSuccessful = $true
                                endTimeUtc          = (Format-BoabRfc3339 -Value $now)
                            }))
                    properties  = [ordered]@{
                        coverage          = (Get-BoabCoverageLabel $coverage)
                        assessedTargets   = $coverage.assessed
                        incompleteTargets = $coverage.incomplete
                    }
                    results     = $results
                }))
    }
}

function Export-BoabSarifReport {
    [CmdletBinding()]
    param([Parameter(Mandatory)][hashtable]$Workspace, [Parameter(Mandatory)][string]$Path)
    $sarif = New-BoabSarifReport -Workspace $Workspace
    Write-BoabReportFile -Path $Path -Content (ConvertTo-BoabJson -InputObject $sarif)
}
