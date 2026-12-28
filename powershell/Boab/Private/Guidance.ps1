# Guidance profiles: map the workspace inventory onto published government PQC guidance.
# Port of src/guidance.rs producing byte-identical text, JSON, and Markdown output.

$script:BoabGuidanceUrls = @{
    NsaAdvisory        = 'https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF'
    AsdIsmCrypto       = 'https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism/cyber-security-guidelines/guidelines-cryptography'
    AsdPlanningPqc     = 'https://www.cyber.gov.au/resources-business-and-government/governance-and-user-education/governance/planning-post-quantum-cryptography'
    AsdVendorQuestions = 'https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors'
    NistIr8547         = 'https://csrc.nist.gov/pubs/ir/8547/ipd'
    NistFips203        = 'https://csrc.nist.gov/pubs/fips/203/final'
    NistFips204        = 'https://csrc.nist.gov/pubs/fips/204/final'
    NistFips205        = 'https://csrc.nist.gov/pubs/fips/205/final'
    NistSp800208       = 'https://csrc.nist.gov/pubs/sp/800/208/final'
}

$script:BoabEndOf2030Unix = 1924992000L
$script:BoabEndOf2035Unix = 2082758400L

function ConvertFrom-BoabGuidanceProfile {
    param([string]$Name)
    switch -CaseSensitive ((ConvertTo-BoabAsciiLower $Name.Trim())) {
        { $_ -in @('nsa-pqc-2026', 'nsa', 'pp-26-4956') } { return 'nsa-pqc-2026' }
        { $_ -in @('asd-pqc', 'asd', 'asd-ism', 'acsc', 'latice') } { return 'asd-pqc' }
        { $_ -in @('nist-ir-8547', 'nist', 'nist-pqc', 'ir-8547') } { return 'nist-ir-8547' }
        default {
            throw (New-BoabException ("unknown guidance profile: {0} (available: nsa-pqc-2026, asd-pqc, nist-ir-8547)" -f $Name.Trim().ToLowerInvariant()))
        }
    }
}

function ConvertFrom-BoabGuidanceSeverity {
    param([string]$Value)
    switch -CaseSensitive ((ConvertTo-BoabAsciiLower $Value.Trim())) {
        'low' { return 1 }
        'medium' { return 2 }
        'high' { return 3 }
        default {
            throw (New-BoabException ("unknown severity: {0} (expected high, medium, or low)" -f $Value.Trim().ToLowerInvariant()))
        }
    }
}

function Get-BoabSeverityWire {
    param([int]$Rank)
    switch ($Rank) { 0 { 'ok' } 1 { 'low' } 2 { 'medium' } default { 'high' } }
}

function Get-BoabSeverityLabel {
    param([int]$Rank)
    switch ($Rank) { 0 { 'OK' } 1 { 'LOW' } 2 { 'MEDIUM' } default { 'HIGH' } }
}

function Get-BoabGuidanceProfileMeta {
    param([string]$Profile)
    $u = $script:BoabGuidanceUrls
    switch -CaseSensitive ($Profile) {
        'asd-pqc' {
            return @{
                Heading      = 'ASD post-quantum cryptography readiness check'
                Title        = 'ASD ISM Guidelines for Cryptography & LATICE PQC Transition (2026/2028/2030)'
                Target       = 'ASD ISM (ISM-1917 / ISM-1991 / ISM-1995 / ISM-1769): ML-KEM-1024 (ML-KEM-768 interim to 2030), ML-DSA-87 (ML-DSA-65 interim to 2030), SLH-DSA, AES-256, SHA-384/512; cease traditional asymmetric crypto by end of 2030'
                SummaryLabel = 'ASD PQC guidance'
                Sources      = @(
                    [ordered]@{ title = 'ASD Information Security Manual (ISM): Guidelines for Cryptography'; url = $u.AsdIsmCrypto }
                    [ordered]@{ title = 'ASD: Planning for post-quantum cryptography (LATICE framework)'; url = $u.AsdPlanningPqc }
                    [ordered]@{ title = 'ASD, CISA, NSA: Post-quantum questions to ask your vendors'; url = $u.AsdVendorQuestions }
                    [ordered]@{ title = 'NIST FIPS 203 (ML-KEM)'; url = $u.NistFips203 }
                    [ordered]@{ title = 'NIST FIPS 204 (ML-DSA)'; url = $u.NistFips204 }
                    [ordered]@{ title = 'NIST FIPS 205 (SLH-DSA)'; url = $u.NistFips205 }
                )
                Actions      = @(
                    @{ Title = 'Locate: build and maintain the cryptographic inventory'; Guidance = 'Discover TLS endpoints, certificates, SSH/OpenSSL configs, KMS keys and source code across all systems; register mission-critical, essential and SOCI assets to support the 2026 transition plan.' }
                    @{ Title = 'Assess: move TLS services to TLS 1.3 with ASD-approved PQC or hybrid key exchange'; Guidance = 'Adopt TLS 1.3 with ML-KEM-768/1024 or PQ/T hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and AES-256 where supported; retire TLS below 1.2 and weak DH immediately.' }
                    @{ Title = 'Triage: prepare PQC Certificate Authorities and roots of trust for 2030'; Guidance = 'Plan replacement of classical root CAs and trust anchors so no traditional asymmetric root outlives the end of 2030; prepare ML-DSA-65/87 or SLH-DSA issuing hierarchies.' }
                    @{ Title = 'Implement: replace certificates, keystores, SSH host keys and signing keys'; Guidance = 'Eliminate classically broken and expired credentials immediately; schedule migration of RSA, ECDSA and EdDSA keys to FIPS 204 ML-DSA-65/87 or FIPS 205 SLH-DSA by end of 2030.' }
                    @{ Title = 'Implement: upgrade libraries, host policies and application cryptography'; Guidance = 'Enable PQC-capable TLS/SSH/OpenSSL builds and crypto-policies, prioritise internet-facing and harvest-now-decrypt-later workloads, and remove classically broken primitives in code.' }
                    @{ Title = 'Communicate and contain: triage hardware-locked systems and engage vendors'; Guidance = 'Document non-upgradable systems in a risk-managed transition plan, isolate legacy cryptographic paths, and ask vendors for ASD-aligned PQC roadmaps (`boab vendor search`).' }
                )
            }
        }
        'nist-ir-8547' {
            return @{
                Heading      = 'NIST IR 8547 post-quantum transition check'
                Title        = 'NIST IR 8547: Transition to Post-Quantum Cryptography Standards (2030/2035)'
                Target       = 'NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-208 (LMS/XMSS); deprecate quantum-vulnerable public-key crypto after 2030, disallow after 2035'
                SummaryLabel = 'NIST IR 8547'
                Sources      = @(
                    [ordered]@{ title = 'NIST IR 8547: Transition to Post-Quantum Cryptography Standards'; url = $u.NistIr8547 }
                    [ordered]@{ title = 'NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)'; url = $u.NistFips203 }
                    [ordered]@{ title = 'NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)'; url = $u.NistFips204 }
                    [ordered]@{ title = 'NIST FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)'; url = $u.NistFips205 }
                    [ordered]@{ title = 'NIST SP 800-208: Stateful Hash-Based Signature Schemes (LMS/XMSS)'; url = $u.NistSp800208 }
                )
                Actions      = @(
                    @{ Title = 'Inventory cryptographic assets and discovery coverage'; Guidance = 'Catalog all public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH), certificates, protocols, libraries and signing keys to plan migration before 2030 deprecation.' }
                    @{ Title = 'Transition TLS and network protocols to FIPS 203 ML-KEM'; Guidance = 'Enable TLS 1.3 with FIPS 203 ML-KEM or PQ/T hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024); remove TLS below 1.2 and weak DH immediately.' }
                    @{ Title = 'Establish FIPS 204/205 post-quantum Certificate Authorities and roots of trust'; Guidance = 'Prepare ML-DSA or SLH-DSA Certificate Authorities and roots of trust before classical roots expire or cross the 2030 deprecation and 2035 disallowance boundaries.' }
                    @{ Title = 'Replace quantum-vulnerable certificates, keystores and signing keys'; Guidance = 'Retire disallowed algorithms (DSA, RSA below 2048, SHA-1, expired certificates) now; migrate RSA-2048+, ECDSA and EdDSA to FIPS 204 ML-DSA, FIPS 205 SLH-DSA, or SP 800-208 LMS/XMSS.' }
                    @{ Title = 'Upgrade software libraries, SSH, OpenSSL and application code to FIPS 203/204/205'; Guidance = 'Update libraries and host configurations to finalised FIPS 203/204/205 standards (replacing pre-standard drafts) and prioritise long-lived confidential data.' }
                    @{ Title = 'Contain hardware-locked systems and plan refresh before 2035 disallowance'; Guidance = 'Record non-upgradable assets with compensating network controls and hardware refresh schedules so no quantum-vulnerable public-key system remains exposed past 2035.' }
                )
            }
        }
        default {
            return @{
                Heading      = 'NSA post-quantum immediate actions check'
                Title        = 'NSA CSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (December 2026)'
                Target       = 'CNSA 2.0: ML-KEM-1024, ML-DSA-87, LMS/XMSS (firmware), AES-256, SHA-384/512'
                SummaryLabel = 'CNSA 2.0'
                Sources      = @(
                    [ordered]@{ title = 'NSA CSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (December 2026)'; url = $u.NsaAdvisory }
                    [ordered]@{ title = 'ASD, CISA, NSA: Post-quantum questions to ask your vendors'; url = $u.AsdVendorQuestions }
                )
                Actions      = @(
                    @{ Title = 'Inventory where cryptography is currently used'; Guidance = 'Enumerate TLS, IPsec, SSH, PKI/certificates, code signing, Wi-Fi and identity credentials; record key establishment, signature and certificate algorithms; flag long-term-protection systems that are mission critical, internet-facing or widely depended on.' }
                    @{ Title = 'Move TLS services to TLS 1.3 with approved crypto profiles'; Guidance = 'TLS 1.3 with PQC settings where available, otherwise the strongest CNSA 1.0 options; hybrids per RFC 10024; remove weaker curves and deprecated DH. TLS 1.2 under CNSA 1.0 only where 1.3 is not possible.' }
                    @{ Title = 'Stand up PQC Certificate Authorities and roots of trust'; Guidance = 'Build PQC CAs and roots of trust, or engage your provider; verify RSA-3072 or P-384 as the base size for roots when updating infrastructure.' }
                    @{ Title = 'Replace or reconfigure certificates, PKI, and code signing'; Guidance = 'Reissue certificates on deprecated algorithms, re-sign software and firmware, remove old chains and trust anchors, track an owner for each certificate and signing process.' }
                    @{ Title = 'Update and upgrade software and firmware to enable PQC'; Guidance = 'Apply PQC-capable updates (ask vendors where none exist), widely deployed and internet-facing first; then use the approved profile exclusively: do not leave non-PQC defaults in place.' }
                    @{ Title = 'Triage non-upgradable systems and add live detection for residual weak cryptography'; Guidance = 'Put systems that cannot be upgraded in a mitigation plan (product, algorithm, mission criticality, POA&M or hardware refresh; CNSA 1.0 as an interim), isolate them, and deploy live traffic detection for legacy cryptography.' }
                )
            }
        }
    }
}

function Get-BoabGuidanceNorm {
    param([string]$Name)
    (ConvertTo-BoabAsciiLower $Name).Replace('_', '-').Replace(' ', '-').Replace('/', '-')
}

function Test-BoabGuidanceBroken {
    param($Asset)
    (-not (Test-BoabTlsEndpoint $Asset)) -and ((Get-BoabAlgorithmVulnerabilityScore -Asset $Asset) -ge 10)
}

function Get-BoabTlsGroupNameByCodepoint {
    param([long]$Codepoint)
    switch ($Codepoint) {
        0x0017 { 'secp256r1' }
        0x0018 { 'secp384r1' }
        0x0019 { 'secp521r1' }
        0x001D { 'x25519' }
        0x001E { 'x448' }
        0x0100 { 'ffdhe2048' }
        0x0101 { 'ffdhe3072' }
        0x0102 { 'ffdhe4096' }
        0x0103 { 'ffdhe6144' }
        0x0104 { 'ffdhe8192' }
        0x0200 { 'MLKEM512' }
        0x0201 { 'MLKEM768' }
        0x0202 { 'MLKEM1024' }
        0x11EB { 'SecP256r1MLKEM768' }
        0x11EC { 'X25519MLKEM768' }
        0x11ED { 'SecP384r1MLKEM1024' }
        0x6399 { 'X25519Kyber768Draft00' }
        default { $null }
    }
}

function Get-BoabCurveBitsFromNorm {
    param([string]$Norm, $Bits)
    if ($null -ne $Bits) { return [long]$Bits }
    foreach ($b in @(521L, 384L, 256L, 224L, 192L)) {
        if ($Norm.Contains("p$b") -or $Norm.Contains("p-$b")) { return $b }
    }
    $null
}

function Get-BoabGuidanceSignatureRating {
    param([string]$Profile, [string]$Name, $Bits)
    $n = Get-BoabGuidanceNorm $Name
    if ($Profile -ceq 'nsa-pqc-2026') {
        if ($n.Contains('ml-dsa-87') -or $n.Contains('mldsa87')) { return @(0, 'ML-DSA-87 meets CNSA 2.0') }
        if ($n.Contains('ml-dsa') -or $n.Contains('mldsa') -or $n.Contains('dilithium')) {
            if ($n.Contains('dilithium')) { return @(2, ("{0} is pre-standard Dilithium; CNSA 2.0 requires finalised FIPS 204 ML-DSA-87" -f $Name)) }
            if ($n.Contains('44') -or $n.Contains('65')) { return @(2, ("{0} is post-quantum but below the CNSA 2.0 level (ML-DSA-87)" -f $Name)) }
            return @(1, 'ML-DSA parameter set not recorded; CNSA 2.0 requires ML-DSA-87')
        }
        if ($n.StartsWith('lms') -or $n.StartsWith('hss') -or $n.Contains('xmss')) { return @(0, 'LMS/XMSS meets CNSA 2.0 for firmware and software signing') }
        if ($n.Contains('slh-dsa') -or $n.Contains('sphincs') -or $n.Contains('falcon') -or $n.Contains('fn-dsa')) {
            return @(1, ("{0} is post-quantum but not part of CNSA 2.0 (ML-DSA-87, or LMS/XMSS for firmware)" -f $Name))
        }
        if ($n.Contains('bls12') -or $n.Contains('bn254') -or $n.Contains('bn256') -or $n.Contains('pairing')) {
            return @(3, ("{0} is pairing-based cryptography, which CNSA does not approve" -f $Name))
        }
        if ($n.Contains('ed25519') -or $n.Contains('ed448') -or $n.Contains('eddsa')) {
            return @(3, ("{0} (EdDSA) is outside CNSA; only P-384/P-521 curves qualify" -f $Name))
        }
        if ($n.Contains('ecdsa') -or $n -ceq 'ec' -or $n.Contains('secp') -or $n.Contains('sm2') -or $n.Contains('brainpool')) {
            if ($n.Contains('k1') -or $n.Contains('256k') -or $n.Contains('sm2') -or $n.Contains('brainpool')) {
                return @(3, ("{0} uses a curve outside CNSA" -f $Name))
            }
            $curve = Get-BoabCurveBitsFromNorm $n $Bits
            if ($curve -eq 384L -or $curve -eq 521L) { return @(2, ("{0} meets CNSA 1.0 only; quantum-vulnerable" -f $Name)) }
            if ($null -ne $curve) { return @(3, ("{0} uses P-{1}, below the CNSA minimum of P-384" -f $Name, $curve)) }
            return @(2, ("{0}: curve not recorded; CNSA requires P-384 or P-521 in the interim" -f $Name))
        }
        if ($n.Contains('dsa')) { return @(3, ("{0} (DSA) is not CNSA-approved" -f $Name)) }
        if ($n.Contains('rsa')) {
            if ($null -ne $Bits -and [long]$Bits -ge 3072L) { return @(2, ("RSA-{0} meets CNSA 1.0 only; quantum-vulnerable" -f $Bits)) }
            if ($null -ne $Bits) { return @(3, ("RSA-{0} is below the CNSA 1.0 minimum of 3072 bits" -f $Bits)) }
            return @(2, ("{0}: key size not recorded; CNSA 1.0 requires RSA-3072 or larger" -f $Name))
        }
        return @(1, ("{0}: could not classify against CNSA 2.0; review manually" -f $Name))
    }

    if ($Profile -ceq 'asd-pqc') {
        if ($n.Contains('ml-dsa-87') -or $n.Contains('mldsa87')) { return @(0, ("{0} meets ASD ISM-1991 and ISM-1917 post-quantum signature guidance" -f $Name)) }
        if ($n.Contains('ml-dsa-65') -or $n.Contains('mldsa65')) { return @(0, ("{0} is approved under ASD ISM-1991 today (prefer ML-DSA-87 for post-2030 longevity)" -f $Name)) }
        if ($n.Contains('ml-dsa-44') -or $n.Contains('mldsa44')) { return @(1, ("{0} is FIPS 204 Category 2; ASD recommends ML-DSA-65 or ML-DSA-87 for high-value systems" -f $Name)) }
        if ($n.Contains('ml-dsa') -or $n.Contains('mldsa')) { return @(1, 'ML-DSA parameter set not recorded; confirm ML-DSA-65 or ML-DSA-87 under ASD ISM') }
        if ($n.Contains('slh-dsa') -or $n.Contains('slhdsa')) { return @(0, ("{0} (FIPS 205) meets ASD ISM post-quantum guidance" -f $Name)) }
        if ($n.StartsWith('lms') -or $n.StartsWith('hss') -or $n.Contains('xmss')) { return @(0, 'LMS/XMSS (SP 800-208) is approved for stateful software and firmware signing') }
        if ($n.Contains('dilithium') -or $n.Contains('sphincs')) { return @(2, ("{0} is a pre-standard draft; upgrade to finalised FIPS 204 ML-DSA or FIPS 205 SLH-DSA" -f $Name)) }
        if ($n.Contains('falcon') -or $n.Contains('fn-dsa')) { return @(1, ("{0} is not yet finalised as a FIPS standard; prefer FIPS 204 ML-DSA-65/87" -f $Name)) }
        if ($n.Contains('dsa') -and -not $n.Contains('ecdsa') -and -not $n.Contains('eddsa')) { return @(3, ("{0} (DSA) is not an ASD-approved cryptographic algorithm" -f $Name)) }
        if ($n.Contains('ed25519') -or $n.Contains('ed448') -or $n.Contains('eddsa')) { return @(2, ("{0} is quantum-vulnerable; ASD ISM requires ceasing traditional asymmetric crypto by end of 2030" -f $Name)) }
        if ($n.Contains('ecdsa') -or $n -ceq 'ec' -or $n.Contains('secp') -or $n.Contains('sm2') -or $n.Contains('brainpool')) {
            if ($n.Contains('k1') -or $n.Contains('256k') -or $n.Contains('sm2') -or $n.Contains('brainpool')) {
                return @(3, ("{0} uses a curve outside ASD-Approved Cryptographic Algorithms (AACA)" -f $Name))
            }
            $curve = Get-BoabCurveBitsFromNorm $n $Bits
            if ($null -ne $curve -and $curve -lt 256L) { return @(3, ("{0} (P-{1}) is below ASD ISM minimum classical curve strength (P-256)" -f $Name, $curve)) }
            if ($null -ne $curve) { return @(2, ("{0} (P-{1}) is classically approved today but quantum-vulnerable; cease by end of 2030" -f $Name, $curve)) }
            return @(2, ("{0} is quantum-vulnerable; cease traditional asymmetric crypto by end of 2030" -f $Name))
        }
        if ($n.Contains('rsa')) {
            if ($null -ne $Bits -and [long]$Bits -lt 2048L) { return @(3, ("RSA-{0} is below the ASD ISM minimum classical key size of 2048 bits" -f $Bits)) }
            if ($null -ne $Bits) { return @(2, ("RSA-{0} is classically approved today but quantum-vulnerable; cease by end of 2030" -f $Bits)) }
            return @(2, ("{0} is quantum-vulnerable; verify key size >= 2048 now and cease by end of 2030" -f $Name))
        }
        return @(1, ("{0}: could not classify against ASD ISM; review manually" -f $Name))
    }

    # nist-ir-8547
    if ($n.Contains('ml-dsa') -or $n.Contains('mldsa')) { return @(0, ("{0} meets NIST FIPS 204 / IR 8547 post-quantum signature guidance" -f $Name)) }
    if ($n.Contains('slh-dsa') -or $n.Contains('slhdsa')) { return @(0, ("{0} meets NIST FIPS 205 / IR 8547 post-quantum signature guidance" -f $Name)) }
    if ($n.StartsWith('lms') -or $n.StartsWith('hss') -or $n.Contains('xmss')) { return @(0, 'LMS/XMSS meets NIST SP 800-208 for stateful software and firmware signing') }
    if ($n.Contains('dilithium') -or $n.Contains('sphincs')) { return @(2, ("{0} is a pre-standard draft; migrate to finalised FIPS 204 ML-DSA or FIPS 205 SLH-DSA" -f $Name)) }
    if ($n.Contains('falcon') -or $n.Contains('fn-dsa')) { return @(1, ("{0} (draft FIPS 206) is not yet finalised; prefer FIPS 204 ML-DSA or FIPS 205 SLH-DSA" -f $Name)) }
    if ($n.Contains('dsa') -and -not $n.Contains('ecdsa') -and -not $n.Contains('eddsa')) { return @(3, ("{0} (DSA) is disallowed by NIST SP 800-131A / IR 8547" -f $Name)) }
    if ($n.Contains('ed25519') -or $n.Contains('ed448') -or $n.Contains('eddsa')) { return @(2, ("{0} is quantum-vulnerable; NIST IR 8547 deprecates EdDSA after 2030 and disallows it after 2035" -f $Name)) }
    if ($n.Contains('ecdsa') -or $n -ceq 'ec' -or $n.Contains('secp') -or $n.Contains('sm2') -or $n.Contains('brainpool')) {
        if ($n.Contains('k1') -or $n.Contains('256k') -or $n.Contains('sm2') -or $n.Contains('brainpool')) {
            return @(3, ("{0} uses a curve outside NIST FIPS 186-5" -f $Name))
        }
        $curve = Get-BoabCurveBitsFromNorm $n $Bits
        if ($null -ne $curve -and $curve -lt 224L) { return @(3, ("{0} (P-{1}) is disallowed by NIST SP 800-131A" -f $Name, $curve)) }
        if ($null -ne $curve) { return @(2, ("{0} (P-{1}) is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547" -f $Name, $curve)) }
        return @(2, ("{0} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547" -f $Name))
    }
    if ($n.Contains('rsa')) {
        if ($null -ne $Bits -and [long]$Bits -lt 2048L) { return @(3, ("RSA-{0} is disallowed by NIST SP 800-131A (minimum 2048 bits)" -f $Bits)) }
        if ($null -ne $Bits) { return @(2, ("RSA-{0} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547" -f $Bits)) }
        return @(2, ("{0} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547" -f $Name))
    }
    return @(1, ("{0}: could not classify against NIST IR 8547; review manually" -f $Name))
}

function Get-BoabGuidanceKexRating {
    param([string]$Profile, [string]$Name, $Bits)
    $n = (Get-BoabGuidanceNorm $Name).Replace('-', '')
    $parseDhSize = {
        param($b, $str)
        if ($null -ne $b) { return [long]$b }
        $rest = if ($str.StartsWith('ffdhe')) { $str.Substring(5) } else { $str }
        $parsed = 0L
        if ([long]::TryParse($rest, [ref]$parsed)) { return $parsed }
        $null
    }

    if ($Profile -ceq 'nsa-pqc-2026') {
        $isDraft = $n.Contains('kyber') -or $n.Contains('sntrup')
        $isFinal = $n.Contains('mlkem')
        $isHybrid = $n.Contains('x25519') -or $n.Contains('25519') -or $n.Contains('secp') -or $n.Contains('p256') -or $n.Contains('p384') -or $n.Contains('xwing')
        if ($isFinal -or $isDraft -or $n.Contains('xwing')) {
            if ($isDraft) { return @(2, ("{0} uses a pre-standard PQ draft; CNSA 2.0 requires finalised FIPS 203 ML-KEM-1024" -f $Name)) }
            $p384 = $n.Contains('384') -or (-not ($n.Contains('25519') -or $n.Contains('256')))
            if ($n.Contains('1024') -and $p384) { return @(0, ("{0} meets CNSA 2.0" -f $Name)) }
            if ($isHybrid) { return @(2, ("{0} is post-quantum hybrid but not CNSA 2.0 (SecP384r1MLKEM1024 or ML-KEM-1024)" -f $Name)) }
            return @(2, ("{0} is post-quantum but below CNSA 2.0 (ML-KEM-1024)" -f $Name))
        }
        if ($n.Contains('384') -or $n.Contains('521')) { return @(2, ("{0} meets CNSA 1.0 only; quantum-vulnerable" -f $Name)) }
        if ($n.Contains('ffdhe') -or $n.StartsWith('dh') -or $n.Contains('diffiehellman')) {
            $sz = & $parseDhSize $Bits $n
            if ($null -ne $sz -and $sz -ge 3072L -and -not $n.Contains('sha1')) { return @(2, ("{0} ({1}-bit) meets CNSA 1.0 only; quantum-vulnerable" -f $Name, $sz)) }
            if ($null -eq $sz -and $n -notmatch '[0-9]') { return @(2, ("{0}: group size not recorded; CNSA 1.0 requires 3072 bits or more, and it is quantum-vulnerable" -f $Name)) }
            return @(3, ("{0} is a deprecated Diffie-Hellman group (below 3072 bits or SHA-1)" -f $Name))
        }
        if ($n.Contains('rsa')) {
            if ($null -ne $Bits -and [long]$Bits -ge 3072L) { return @(2, ("RSA-{0} key transport meets CNSA 1.0 only" -f $Bits)) }
            return @(3, ("{0} key transport is below CNSA 1.0 (RSA-3072)" -f $Name))
        }
        if ($n.Contains('25519') -or $n.Contains('448') -or $n.Contains('256') -or $n.Contains('ecdh')) {
            return @(3, ("{0} is outside CNSA (P-384 or ML-KEM-1024 required)" -f $Name))
        }
        return @(1, ("{0}: could not classify against CNSA 2.0; review manually" -f $Name))
    }

    if ($Profile -ceq 'asd-pqc') {
        if ($n.Contains('mlkem1024')) { return @(0, ("{0} meets ASD ISM-1995 and ISM-1917 post-quantum key establishment guidance" -f $Name)) }
        if ($n.Contains('mlkem768')) { return @(0, ("{0} is approved under ASD ISM-1995 today (prefer ML-KEM-1024 for post-2030 longevity)" -f $Name)) }
        if ($n.Contains('mlkem512')) { return @(1, ("{0} is FIPS 203 Category 1; ASD recommends ML-KEM-768 or ML-KEM-1024" -f $Name)) }
        if ($n.Contains('mlkem')) { return @(1, 'ML-KEM parameter set not recorded; confirm ML-KEM-768 or ML-KEM-1024 under ASD ISM') }
        if ($n.Contains('xwing')) { return @(0, ("{0} provides ML-KEM-768 hybrid key establishment" -f $Name)) }
        if ($n.Contains('kyber') -or $n.Contains('sntrup')) { return @(2, ("{0} is a pre-standard PQ draft; upgrade to finalised FIPS 203 ML-KEM-768 or ML-KEM-1024" -f $Name)) }
        if ($n.Contains('ffdhe') -or $n.StartsWith('dh') -or $n.Contains('diffiehellman')) {
            $sz = & $parseDhSize $Bits $n
            if ($null -ne $sz -and $sz -ge 2048L -and -not $n.Contains('sha1')) { return @(2, ("{0} ({1}-bit) is quantum-vulnerable; migrate to ML-KEM hybrid by end of 2030" -f $Name, $sz)) }
            if ($null -eq $sz -and $n -notmatch '[0-9]') { return @(2, ("{0}: group size not recorded; ASD ISM requires 2048 bits or more, and it is quantum-vulnerable" -f $Name)) }
            return @(3, ("{0} is a weak Diffie-Hellman group (below 2048 bits or SHA-1)" -f $Name))
        }
        if ($n.Contains('rsa')) {
            if ($null -ne $Bits -and [long]$Bits -lt 2048L) { return @(3, ("RSA-{0} key transport is below ASD ISM minimum 2048 bits" -f $Bits)) }
            return @(2, ("{0} key transport is quantum-vulnerable; migrate to ML-KEM by end of 2030" -f $Name))
        }
        if ($n.Contains('25519') -or $n.Contains('448') -or $n.Contains('256') -or $n.Contains('384') -or $n.Contains('521') -or $n.Contains('ecdh')) {
            return @(2, ("{0} is quantum-vulnerable; transition to ML-KEM-768/1024 hybrid by end of 2030" -f $Name))
        }
        return @(1, ("{0}: could not classify against ASD ISM; review manually" -f $Name))
    }

    # nist-ir-8547
    if ($n.Contains('mlkem') -or $n.Contains('xwing')) { return @(0, ("{0} meets NIST FIPS 203 / IR 8547 post-quantum key establishment guidance" -f $Name)) }
    if ($n.Contains('kyber') -or $n.Contains('sntrup')) { return @(2, ("{0} is a pre-standard PQ draft; migrate to finalised FIPS 203 ML-KEM" -f $Name)) }
    if ($n.Contains('ffdhe') -or $n.StartsWith('dh') -or $n.Contains('diffiehellman')) {
        $sz = & $parseDhSize $Bits $n
        if ($null -ne $sz -and $sz -ge 2048L -and -not $n.Contains('sha1')) { return @(2, ("{0} ({1}-bit) is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547" -f $Name, $sz)) }
        if ($null -eq $sz -and $n -notmatch '[0-9]') { return @(2, ("{0}: group size not recorded; NIST SP 800-131A requires 2048 bits or more, and it is quantum-vulnerable" -f $Name)) }
        return @(3, ("{0} is disallowed by NIST SP 800-131A (below 2048 bits or SHA-1)" -f $Name))
    }
    if ($n.Contains('rsa')) {
        if ($null -ne $Bits -and [long]$Bits -lt 2048L) { return @(3, ("RSA-{0} key transport is disallowed by NIST SP 800-131A" -f $Bits)) }
        return @(2, ("{0} key transport is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547" -f $Name))
    }
    if ($n.Contains('25519') -or $n.Contains('448') -or $n.Contains('256') -or $n.Contains('384') -or $n.Contains('521') -or $n.Contains('ecdh')) {
        return @(2, ("{0} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547" -f $Name))
    }
    return @(1, ("{0}: could not classify against NIST IR 8547; review manually" -f $Name))
}

function Get-BoabGuidanceSymmetricRating {
    param([string]$Profile, [string]$Name)
    $n = Get-BoabGuidanceNorm $Name
    if ($Profile -ceq 'nsa-pqc-2026') {
        if ($n.Contains('sha3-')) {
            return @(1, ("{0}: CNSA 2.0 allows SHA3-384/512 only for internal hardware integrity (e.g. boot checks)" -f $Name))
        }
        foreach ($k in @('aes-256', 'aes256', 'sha-384', 'sha384', 'sha-512', 'sha512')) {
            if ($n.Contains($k)) { return @(0, ("{0} meets CNSA 2.0" -f $Name)) }
        }
        return @(1, ("{0} is below CNSA 2.0 (AES-256, SHA-384/512)" -f $Name))
    }
    if ($Profile -ceq 'asd-pqc') {
        foreach ($k in @('aes-256', 'aes256', 'chacha20', 'sha-256', 'sha256', 'sha-384', 'sha384', 'sha-512', 'sha512', 'sha3-256', 'sha3-384', 'sha3-512')) {
            if ($n.Contains($k)) { return @(0, ("{0} meets ASD ISM symmetric guidance" -f $Name)) }
        }
        if ($n.Contains('aes-128') -or $n.Contains('aes128') -or $n.Contains('aes-192')) {
            return @(1, ("{0} is acceptable today; ASD ISM-1769 does not approve AES-128 or AES-192 beyond 2030 (migrate to AES-256)" -f $Name))
        }
        return @(1, ("{0}: review symmetric strength against ASD ISM (AES-256, SHA-256/384/512)" -f $Name))
    }
    foreach ($k in @('aes-128', 'aes128', 'aes-192', 'aes192', 'aes-256', 'aes256', 'sha-256', 'sha256', 'sha-384', 'sha384', 'sha-512', 'sha512', 'sha3-')) {
        if ($n.Contains($k)) { return @(0, ("{0} meets NIST symmetric guidance" -f $Name)) }
    }
    return @(1, ("{0}: review symmetric algorithm against NIST FIPS 197/180-4/202" -f $Name))
}

function Test-BoabGuidanceKexName {
    param([string]$Name)
    $n = Get-BoabGuidanceNorm $Name
    if ($n.Contains('dsa')) { return $false }
    foreach ($k in @('ecdh', 'x25519', 'x448', 'curve25519', 'dh', 'mlkem', 'ml-kem', 'kyber', 'kem', 'ffdhe', 'x-wing', 'xwing')) {
        if ($n.Contains($k)) { return $true }
    }
    $false
}

function Get-BoabCodeAdvice {
    <# What to use instead of an algorithm found in code, by the job it does. #>
    param([string]$Profile, $Asset, [bool]$KeyExchange, [int]$Rated)
    $name = [string]$Asset.algorithm_name
    if ($Rated -eq 0) { return 'No change is needed.' }
    if ($Asset.primitive -cin @('hash', 'mac')) {
        return "Replace $name with SHA-384 or SHA-512. Where it protects stored passwords, use a password hash such as Argon2id instead."
    }
    if ($Asset.primitive -cin @('block_cipher', 'stream_cipher')) {
        return "Replace $name with AES-256 in an authenticated mode such as GCM, and encrypt again any stored data that has to stay confidential."
    }
    $kem, $signature, $atLeast, $deadline = switch -CaseSensitive ($Profile) {
        'nsa-pqc-2026' { 'ML-KEM-1024', 'ML-DSA-87 (LMS or XMSS for firmware)', 'RSA-3072 or P-384', '' }
        'asd-pqc' { 'ML-KEM-1024 (ML-KEM-768 is approved until 2030)', 'ML-DSA-87 (ML-DSA-65 is approved until 2030)', 'RSA-3072 or P-384', ' by the end of 2030' }
        default { 'ML-KEM (FIPS 203)', 'ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)', 'RSA-3072 or P-256', ' before the 2030 deprecation' }
    }
    $target = if ($KeyExchange) { $kem } else { $signature }
    if ($name -cmatch 'Kyber|Dilithium') { return "Upgrade the library to one with the final standard, then use $target." }
    if ($Asset.pqc_status -cin @('hybrid', 'resistant')) { return "Use $target." }
    # The part that cannot wait comes first: recorded traffic, then long-lived trust.
    $traffic = 'Start with data that has to stay confidential for years, because traffic recorded today can be decrypted later.'
    $trust = 'Start with signatures that are trusted for years, such as those on code and firmware.'
    $now = if (Test-BoabGuidanceBroken $Asset) { "Do not wait for post-quantum support: use at least $atLeast now. " } else { '' }
    if ($name.StartsWith('RSA', [StringComparison]::Ordinal)) {
        $when = if ($deadline) { $deadline } else { ' as soon as your libraries allow' }
        return "${now}Where RSA signs, move to $signature. Where it encrypts or carries keys, move to $kem. Do both$when. $traffic"
    }
    if ($KeyExchange) { return "${now}Move key exchange to $kem$deadline, alone or in a hybrid. $traffic" }
    "${now}Move signatures to $signature$deadline. $trust"
}

function Get-BoabGuidanceControls {
    param([string]$Profile, [int]$Action, $Asset)
    $n = Get-BoabGuidanceNorm ([string]$Asset.algorithm_name)
    $prim = $Asset.primitive
    $isKemOrKa = ($prim -cin @('key_agreement', 'kem')) -or
        $n.Contains('ml-kem') -or $n.Contains('mlkem') -or $n.Contains('kyber') -or
        $n.Contains('x25519') -or $n.Contains('x448') -or $n.Contains('ecdh') -or
        $n.Contains('xwing') -or $n.Contains('x-wing')
    $isDh = $n.Contains('ffdhe') -or $n.StartsWith('dh') -or $n.Contains('diffie')
    $isStateful = $n.StartsWith('lms') -or $n.StartsWith('hss') -or $n.Contains('xmss')
    $k = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'kind')

    $list = New-BoabList
    $addAll = { param([string[]]$arr) foreach ($x in $arr) { $list.Add($x) } }

    if ($Profile -ceq 'asd-pqc') {
        switch ($Action) {
            1 { & $addAll @('ISM-1917', 'ISM-0471') }
            2 { & $addAll @('ISM-1139', 'ISM-0469', 'ISM-1995', 'ISM-1917') }
            3 { & $addAll @('ISM-0471', 'ISM-1991', 'ISM-1917') }
            4 {
                if ($isKemOrKa) { & $addAll @('ISM-0471', 'ISM-0474', 'ISM-1995', 'ISM-1917') }
                else { & $addAll @('ISM-0471', 'ISM-1991', 'ISM-1917') }
            }
            5 {
                # A broken cipher or hash is replaced by an approved one, not by a signature.
                $code = $k -cne 'ssh_config_algorithm'
                if ($n.Contains('aes') -or ($code -and $prim -cin @('block_cipher', 'stream_cipher'))) { & $addAll @('ISM-1769', 'ISM-1917') }
                elseif (($n.Contains('sha') -and -not $n.Contains('rsa') -and -not $n.Contains('dsa')) -or ($code -and $prim -cin @('hash', 'mac'))) { & $addAll @('ISM-1766', 'ISM-1767', 'ISM-1917') }
                elseif ($isDh) { & $addAll @('ISM-0471', 'ISM-0472', 'ISM-1917') }
                elseif ($isKemOrKa) { & $addAll @('ISM-0471', 'ISM-0474', 'ISM-1995', 'ISM-1917') }
                elseif ($k -cin @('ssh_config_algorithm', 'openssl_config', 'os_crypto_policy', 'tls_server_config')) { & $addAll @('ISM-0469', 'ISM-0471', 'ISM-1917') }
                elseif ($Asset.asset_type -ceq 'library_dependency') { & $addAll @('ISM-1917', 'ISM-1990') }
                else { & $addAll @('ISM-0471', 'ISM-1991', 'ISM-1917') }
            }
            default { & $addAll @('ISM-1917', 'ISM-0471') }
        }
        return , $list
    }

    if ($Profile -ceq 'nist-ir-8547') {
        switch ($Action) {
            1 { & $addAll @('NIST IR 8547') }
            2 { & $addAll @('NIST IR 8547', 'FIPS 203', 'SP 800-52r2') }
            3 { & $addAll @('NIST IR 8547', 'FIPS 204', 'FIPS 205') }
            4 {
                if (Test-BoabGuidanceBroken $Asset) { & $addAll @('NIST IR 8547', 'SP 800-131A', 'FIPS 204') }
                elseif ($isStateful) { & $addAll @('NIST IR 8547', 'SP 800-208') }
                elseif ($isKemOrKa) { & $addAll @('NIST IR 8547', 'FIPS 203') }
                else { & $addAll @('NIST IR 8547', 'FIPS 204', 'FIPS 205') }
            }
            5 {
                if (Test-BoabGuidanceBroken $Asset) { & $addAll @('NIST IR 8547', 'SP 800-131A') }
                elseif ($isKemOrKa -or $isDh) { & $addAll @('NIST IR 8547', 'FIPS 203') }
                else { & $addAll @('NIST IR 8547', 'FIPS 203', 'FIPS 204', 'FIPS 205') }
            }
            default { & $addAll @('NIST IR 8547') }
        }
        return , $list
    }

    switch ($Action) {
        2 { & $addAll @('NSA PP-26-4956 Action 2', 'CNSA 2.0', 'CNSA 1.0') }
        6 { & $addAll @('NSA PP-26-4956 Action 6', 'CNSA 1.0') }
        default { & $addAll @("NSA PP-26-4956 Action $Action", 'CNSA 2.0') }
    }
    , $list
}

function Invoke-BoabAssessTls {
    param([string]$Profile, $Asset)
    $ver = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'tls_version')
    if ($null -eq $ver) { $ver = 'unknown' }
    $suite = [string]$Asset.algorithm_name
    $cp = Get-BoabJsonU64 (Get-BoabJsonField $Asset.parameter_set 'negotiated_group_codepoint')
    $group = if ($null -ne $cp) { Get-BoabTlsGroupNameByCodepoint ([long]$cp) } else { $null }
    $sev = 0
    $issues = New-BoabList

    if ($ver -ceq 'TLSv1.3') { }
    elseif ($ver -ceq 'TLSv1.2') {
        $sev = 2
        $msg = switch -CaseSensitive ($Profile) {
            'nsa-pqc-2026' { 'negotiated TLS 1.2: acceptable under CNSA 1.0 only where TLS 1.3 is not possible' }
            'asd-pqc' { 'negotiated TLS 1.2: TLS 1.3 is required to adopt ML-KEM hybrid key exchange under ASD ISM' }
            default { 'negotiated TLS 1.2: upgrade to TLS 1.3 to enable FIPS 203 ML-KEM key establishment' }
        }
        $issues.Add($msg)
    }
    else {
        $sev = 3
        $issues.Add(("negotiated {0}, below TLS 1.2" -f $ver))
    }

    if ($Profile -ceq 'nsa-pqc-2026') {
        if (-not ($suite.Contains('AES_256') -and $suite.Contains('SHA384'))) {
            $sev = [Math]::Max($sev, 2)
            $issues.Add(("suite {0} is not AES-256 with SHA-384" -f $suite))
        }
    }
    elseif ($Profile -ceq 'asd-pqc') {
        $su = $suite.ToUpperInvariant()
        if ($su.Contains('RC4') -or $su.Contains('3DES') -or $su.Contains('CBC_SHA') -or $su.Contains('_NULL_')) {
            $sev = 3
            $issues.Add(("suite {0} uses deprecated or broken cryptography" -f $suite))
        }
        elseif ($su.Contains('AES_128')) {
            $sev = [Math]::Max($sev, 1)
            $issues.Add(("suite {0} uses AES-128; ASD ISM prefers AES-256 post-2030" -f $suite))
        }
    }
    else {
        $su = $suite.ToUpperInvariant()
        if ($su.Contains('RC4') -or $su.Contains('3DES') -or $su.Contains('CBC_SHA') -or $su.Contains('_NULL_')) {
            $sev = 3
            $issues.Add(("suite {0} uses disallowed cryptography" -f $suite))
        }
    }

    $probe = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'pqc_probe')
    $adviseProbe = $true
    if ($null -ne $group) {
        $adviseProbe = $false
        $r = Get-BoabGuidanceKexRating -Profile $Profile -Name $group -Bits $null
        if ([int]$r[0] -ne 0) {
            $pq = (ConvertTo-BoabAsciiLower $group).Contains('mlkem') -or $group.Contains('Kyber')
            $adviseProbe = -not $pq
            $addSev = if ($pq) { [int]$r[0] } else { [Math]::Min([int]$r[0], 2) }
            $sev = [Math]::Max($sev, $addSev)
            $issues.Add($(if ($pq) { [string]$r[1] } else { "key exchange $group is classical" }))
        }
    }
    elseif ($probe -ceq 'not_supported') {
        # The .NET edition cannot see the group, but the probe can rule out the rest.
        $r = Get-BoabGuidanceKexRating -Profile $Profile -Name 'x25519' -Bits $null
        $sev = [Math]::Max($sev, [Math]::Min([int]$r[0], 2))
        $issues.Add('key exchange is classical')
    }
    else {
        $sev = [Math]::Max($sev, 1)
        $issues.Add('key exchange group not recorded')
    }

    $rec = switch -CaseSensitive ($Profile) {
        'nsa-pqc-2026' { 'Move to TLS 1.3 with PQC key establishment (ML-KEM-1024; hybrids such as SecP384r1MLKEM1024 per RFC 10024) and TLS_AES_256_GCM_SHA384; remove weaker curves and deprecated DH; validate and document the change. If neither TLS 1.3 nor TLS 1.2 is possible, add the server to the mitigation plan.' }
        'asd-pqc' { 'Move to TLS 1.3 with ML-KEM-768/1024 or PQ/T hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024) and prefer TLS_AES_256_GCM_SHA384 before end of 2030.' }
        default { 'Move to TLS 1.3 with FIPS 203 ML-KEM or PQ/T hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024) ahead of 2030 deprecation.' }
    }
    if ($adviseProbe) {
        $sample = if ($Profile -ceq 'nsa-pqc-2026') { 'SecP384r1MLKEM1024' } else { 'X25519MLKEM768' }
        $rec = $rec + $(switch -CaseSensitive ($probe) {
                'not_supported' { " Boab's post-quantum probe found no ML-KEM group this server accepts, so the server itself needs the change." }
                'inconclusive' { " Boab's post-quantum probe was inconclusive, so confirm with a PQ-capable client (e.g. OpenSSL 3.5 ``s_client -groups $sample``)." }
                default { ' Run `boab scan tls --probe-pqc` to find out whether the server accepts a post-quantum group.' }
            })
    }
    $okIssue = switch -CaseSensitive ($Profile) {
        'nsa-pqc-2026' { 'TLS 1.3, CNSA suite and CNSA 2.0 key exchange' }
        'asd-pqc' { 'TLS 1.3 with ASD-approved post-quantum key exchange' }
        default { 'TLS 1.3 with FIPS 203 post-quantum key exchange' }
    }
    @{
        Action         = 2
        Severity       = $sev
        Issue          = if ($issues.Count -eq 0) { $okIssue } else { $issues -join '; ' }
        Recommendation = $rec
        Root           = $false
    }
}

function Invoke-BoabAssessTlsConfig {
    param([string]$Profile, $Asset)
    $groupsNode = Get-BoabJsonField $Asset.parameter_set 'groups'
    $groups = New-BoabList
    if ($null -ne $groupsNode -and $groupsNode -isnot [string] -and $groupsNode -is [System.Collections.IEnumerable]) {
        foreach ($g in $groupsNode) { if ($g -is [string]) { $groups.Add($g) } }
    }
    $hasOk = $false
    foreach ($g in $groups) {
        if ([int](Get-BoabGuidanceKexRating -Profile $Profile -Name $g -Bits $null)[0] -eq 0) { $hasOk = $true; break }
    }
    $issues = New-BoabList
    # A group that cannot be used does not count: TLS 1.3 can be off, or the library too old.
    if ($hasOk -and $Asset.pqc_status -ceq 'hybrid') { $sev = 0 }
    elseif ($Asset.pqc_status -ceq 'hybrid') {
        if ($Profile -ceq 'nsa-pqc-2026') {
            $sev = 2
            $issues.Add('post-quantum hybrid enabled but not at CNSA 2.0 level (SecP384r1MLKEM1024)')
        }
        else { $sev = 0 }
    }
    else {
        $sev = if ($Profile -ceq 'nsa-pqc-2026' -and $Asset.pqc_status -ceq 'vulnerable') { 3 } else { 2 }
        # The scanner knows which setting or version decided it.
        $reason = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'pqc_reason')
        $issues.Add($reason ?? 'no post-quantum key exchange group configured')
    }
    $min = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'min_protocol')
    if ($null -ne $min -and (ConvertTo-BoabAsciiLower $min) -cin @('sslv3', 'tlsv1', 'tlsv1.1')) {
        $sev = 3
        $issues.Add(("MinProtocol {0} allows deprecated TLS versions" -f $min))
    }
    $rec = switch -CaseSensitive ($Profile) {
        'nsa-pqc-2026' { "Upgrade to a PQC-capable OpenSSL (3.5+) or enable the distribution's post-quantum crypto-policy, then set Groups to SecP384r1MLKEM1024 first and MinProtocol to TLSv1.2 or higher." }
        'asd-pqc' { 'Upgrade to OpenSSL 3.5+ or enable the OS post-quantum crypto-policy, configure Groups with X25519MLKEM768 or SecP384r1MLKEM1024, and set MinProtocol to TLSv1.2 or TLSv1.3.' }
        default { 'Upgrade to OpenSSL 3.5+ or a FIPS 203 capable crypto-policy, prioritise ML-KEM hybrid Groups, and set MinProtocol to TLSv1.2 or TLSv1.3.' }
    }
    $software = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'server_software')
    if ($null -ne $software) {
        # How to turn on hybrid key exchange in this web server.
        $wanted = if ($Profile -ceq 'nsa-pqc-2026') { 'SecP384r1MLKEM1024:P-384' } else { 'X25519MLKEM768:X25519' }
        $settings = switch -CaseSensitive ($software) {
            'nginx' { "``ssl_ecdh_curve $wanted;`` and ``ssl_protocols TLSv1.2 TLSv1.3;``" }
            'PostgreSQL' { "``ssl_groups = '$wanted'`` and ``ssl_min_protocol_version = 'TLSv1.2'``" }
            'Postfix' { "``tls_eecdh_auto_curves = ?$($wanted.Split(':')[0]):DEFAULT`` and ``smtpd_tls_protocols = >=TLSv1.2``" }
            { $_ -cin 'Redis', 'Valkey' } { "``tls-protocols `"TLSv1.2 TLSv1.3`"`` and, if this version has the setting, ``tls-groups $wanted``" }
            'Dovecot' { "``ssl_curve_list = $wanted`` and ``ssl_min_protocol = TLSv1.2``" }
            'HAProxy' { "``ssl-default-bind-curves $wanted`` and ``ssl-default-bind-options ssl-min-ver TLSv1.2``" }
            default { "``SSLOpenSSLConfCmd Groups $wanted`` and ``SSLProtocol -all +TLSv1.2 +TLSv1.3``" }
        }
        $needs = switch -CaseSensitive ($software) { 'PostgreSQL' { ' 18 or later' } 'Postfix' { ' 3.11 or later' } default { '' } }
        $port = switch -CaseSensitive ($software) { 'PostgreSQL' { ' <host>:5432' } 'MariaDB' { ' <host>:3306' } 'Postfix' { ' <host>:25' } }
        $check = "``boab scan tls --probe-pqc$port``"
        $rec = "Run $software$needs with OpenSSL 3.5 or later, set $settings, and check the result with $check."
        # No setting makes MySQL hybrid.
        if ($software -ceq 'MySQL') { $rec = 'MySQL 9.7 and earlier cannot use hybrid key exchange. Until a release that can, carry its connections inside one that does, such as a TLS 1.3 tunnel or proxy with OpenSSL 3.5, and set `tls_version = TLSv1.2,TLSv1.3`.' }
        elseif ($software -ceq 'MariaDB') { $rec = "Run MariaDB with OpenSSL 3.5 or later, set ``Groups = $wanted`` in ``openssl.cnf`` and ``tls_version = TLSv1.2,TLSv1.3`` for MariaDB, and check the result with $check." }
    }
    $okIssue = switch -CaseSensitive ($Profile) {
        'nsa-pqc-2026' { 'CNSA 2.0 key exchange group configured' }
        'asd-pqc' { 'ASD-approved post-quantum key exchange group configured' }
        default { 'FIPS 203 post-quantum key exchange group configured' }
    }
    @{
        Action         = 5
        Severity       = $sev
        Issue          = if ($issues.Count -eq 0) { $okIssue } else { $issues -join '; ' }
        Recommendation = $rec
        Root           = $false
    }
}

function Invoke-BoabAssessCertificate {
    param([string]$Profile, $Asset, [datetimeoffset]$Today)
    $subject = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'subject')
    if ($null -eq $subject) { $subject = '' }
    $issuer = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'issuer')
    $root = (-not [string]::IsNullOrEmpty($subject)) -and ($issuer -ceq $subject)
    $bits = Get-BoabJsonU64 (Get-BoabJsonField $Asset.parameter_set 'key_size_bits')
    $curve = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'public_key_curve')

    if (Test-BoabGuidanceBroken $Asset) {
        $sev = 3
        $issue = "{0} is classically broken today" -f $Asset.algorithm_name
    }
    elseif ($null -ne $curve) {
        $curveName = if (Test-BoabAsciiEqualIgnoreCase $curve 'sm2') { 'SM2' } else { "ECDSA-$curve" }
        $cr = Get-BoabGuidanceSignatureRating -Profile $Profile -Name $curveName -Bits $bits
        $sr = Get-BoabGuidanceSignatureRating -Profile $Profile -Name ([string]$Asset.algorithm_name) -Bits $bits
        if ([int]$cr[0] -ge [int]$sr[0]) { $sev = [int]$cr[0]; $issue = [string]$cr[1] }
        else { $sev = [int]$sr[0]; $issue = [string]$sr[1] }
    }
    else {
        $sr = Get-BoabGuidanceSignatureRating -Profile $Profile -Name ([string]$Asset.algorithm_name) -Bits $bits
        $sev = [int]$sr[0]; $issue = [string]$sr[1]
    }

    $expNode = Get-BoabJsonField $Asset.parameter_set 'not_after_unix'
    if ($null -ne $expNode -and ($expNode -is [long] -or $expNode -is [int] -or $expNode -is [ulong])) {
        $t = [long]$expNode
        if ($t -lt $Today.ToUnixTimeSeconds()) {
            $sev = 3
            try {
                $dt = [datetimeoffset]::FromUnixTimeSeconds($t).UtcDateTime
                $issue = $issue + ("; certificate expired on {0:D4}-{1:D2}-{2:D2}" -f $dt.Year, $dt.Month, $dt.Day)
            }
            catch { $issue = $issue + '; certificate is expired' }
        }
        elseif ($sev -gt 0) {
            if ($Profile -ceq 'nsa-pqc-2026' -and $t -ge $script:BoabEndOf2030Unix) {
                $dt = [datetimeoffset]::FromUnixTimeSeconds($t).UtcDateTime
                $issue = $issue + ("; valid until {0}, past the ASD 2030 completion milestone" -f $dt.Year)
            }
            elseif ($Profile -ceq 'asd-pqc' -and $t -ge $script:BoabEndOf2030Unix) {
                $sev = 3
                $dt = [datetimeoffset]::FromUnixTimeSeconds($t).UtcDateTime
                $issue = $issue + ("; valid until {0}, past the ASD 2030 cessation deadline" -f $dt.Year)
            }
            elseif ($Profile -ceq 'nist-ir-8547') {
                if ($t -ge $script:BoabEndOf2035Unix) {
                    $sev = 3
                    $dt = [datetimeoffset]::FromUnixTimeSeconds($t).UtcDateTime
                    $issue = $issue + ("; valid until {0}, past the NIST IR 8547 2035 disallowance deadline" -f $dt.Year)
                }
                elseif ($t -ge $script:BoabEndOf2030Unix) {
                    $dt = [datetimeoffset]::FromUnixTimeSeconds($t).UtcDateTime
                    $issue = $issue + ("; valid until {0}, past the NIST IR 8547 2030 deprecation milestone" -f $dt.Year)
                }
            }
        }
    }

    $action = if ($root) { 3 } else { 4 }
    $rec = switch -CaseSensitive ($Profile) {
        'nsa-pqc-2026' {
            if ($root) { 'Root of trust: stand up an ML-DSA-87 CA or root (or contract a provider who runs one); until then keep roots at RSA-3072+ or P-384 and plan the cross-over.' }
            else { 'Reissue on approved algorithms (RSA-3072+/P-384 now, ML-DSA-87 when your CA supports it), retire the old chain and record an owner.' }
        }
        'asd-pqc' {
            if ($root) { 'Root of trust: plan an ML-DSA-65/87 or SLH-DSA issuing hierarchy so classical roots are retired by end of 2030; record an owner.' }
            else { 'Replace expired or weak certificates immediately; plan reissuance on FIPS 204 ML-DSA-65/87 or FIPS 205 SLH-DSA before end of 2030 and record an owner.' }
        }
        default {
            if ($root) { 'Root of trust: stand up FIPS 204 ML-DSA or FIPS 205 SLH-DSA roots ahead of the 2030 deprecation and 2035 disallowance milestones.' }
            else { 'Replace expired or disallowed certificates immediately; transition leaf and intermediate certificates to FIPS 204 ML-DSA or FIPS 205 SLH-DSA before 2030/2035.' }
        }
    }
    @{ Action = $action; Severity = $sev; Issue = $issue; Recommendation = $rec; Root = $root }
}

function Invoke-BoabAssessAsset {
    param([string]$Profile, $Asset, [datetimeoffset]$Today)
    $name = [string]$Asset.algorithm_name
    $bits = Get-BoabJsonU64 (Get-BoabJsonField $Asset.parameter_set 'key_size_bits')
    if (Test-BoabTlsEndpoint $Asset) { return (Invoke-BoabAssessTls -Profile $Profile -Asset $Asset) }

    $kind = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'kind')
    switch -CaseSensitive ($kind) {
        'ssh_config_algorithm' {
            $rec = switch -CaseSensitive ($Profile) {
                'nsa-pqc-2026' { 'Restrict sshd to an approved profile: ML-KEM-1024 key exchange where your SSH implementation supports it (e.g. mlkem1024nistp384-sha384), otherwise ecdh-sha2-nistp384; AES-256 ciphers; HMAC-SHA2-512; remove SHA-1, small DH groups and non-P-384/P-521 curves.' }
                'asd-pqc' { 'Configure sshd for ASD ISM PQC transition: enable ML-KEM hybrid key exchange (mlkem768x25519-sha256 or mlkem1024nistp384-sha384), AES-256 ciphers and SHA-256/512 MACs; remove SHA-1 and weak DH groups.' }
                default { 'Configure sshd to enable FIPS 203 ML-KEM hybrid key exchange (mlkem768x25519-sha256 or mlkem1024nistp384-sha384), AES-256 ciphers and SHA-2 MACs; remove disallowed SHA-1 and weak DH groups.' }
            }
            $dir = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'directive')
            $reason = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'pqc_reason')
            # When nothing is configured, say what decides it.
            $r = if ($dir -ceq 'KexAlgorithms' -and $Asset.pqc_status -ceq 'unknown' -and $null -ne $reason) { @(2, $reason) }
                elseif ($dir -ceq 'KexAlgorithms') { Get-BoabGuidanceKexRating -Profile $Profile -Name $name -Bits $bits }
                elseif ($dir -ceq 'HostKeyAlgorithms') { Get-BoabGuidanceSignatureRating -Profile $Profile -Name $name -Bits $bits }
                elseif (Test-BoabGuidanceBroken $Asset) { @(3, "$name is classically broken") }
                else { Get-BoabGuidanceSymmetricRating -Profile $Profile -Name $name }
            $issue = [string]$r[1]
            if ($null -ne $reason -and $issue -cne $reason) { $issue = "${issue}: $reason" }
            return @{ Action = 5; Severity = [int]$r[0]; Issue = $issue; Recommendation = $rec; Root = $false }
        }
        'tls_setting' {
            if ((Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'protocol_version')) -ceq 'TLSv1.3') {
                $sev, $issue = if ($Asset.pqc_status -ceq 'hybrid') { 0, "$name in use, with hybrid ML-KEM key exchange" } else { 2, "$name in use, with no post-quantum key exchange" }
                return @{ Action = 2; Severity = $sev; Issue = $issue; Recommendation = 'Use a load balancer policy with PQ in its name, such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.'; Root = $false }
            }
            $group = if ($Profile -ceq 'nsa-pqc-2026') { 'SecP384r1MLKEM1024' } else { 'X25519MLKEM768' }
            # The one setting that is not about an old version.
            $sev, $issue = if ((Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'protocol_version')) -ceq 'TLSv1.2') { 2, 'TLS 1.3 is turned off, and post-quantum key exchange needs it' }
            else { 3, "$name is allowed: it is deprecated, and has no post-quantum key exchange" }
            return @{ Action = 2; Severity = $sev; Issue = $issue; Recommendation = "Allow TLS 1.3, refuse anything older than TLS 1.2, and enable a hybrid group such as $group."; Root = $false }
        }
        'vpn_connection' {
            $rec = switch -CaseSensitive ($Profile) {
                'nsa-pqc-2026' { 'Move the connection to IKEv2 with ML-KEM-1024 as an additional key exchange alongside ECP-384 (strongSwan 6 `ecp384-ke1_mlkem1024`, Libreswan 5.4 `dh20;addke1=ml_kem_1024`), then remove the classical proposals once every peer supports it. Until then, require a post-quantum preshared key. WireGuard has no post-quantum key exchange; plan a replacement.' }
                'asd-pqc' { 'Move the connection to IKEv2 with ML-KEM as an additional key exchange (strongSwan 6 `ecp384-ke1_mlkem1024`, Libreswan 5.4 `dh20;addke1=ml_kem_1024`), then remove the classical proposals once every peer supports it, before the end of 2030. WireGuard has no post-quantum key exchange; plan a replacement.' }
                default { 'Move the connection to IKEv2 with FIPS 203 ML-KEM as an additional key exchange (strongSwan 6 `ecp384-ke1_mlkem1024`, Libreswan 5.4 `dh20;addke1=ml_kem_1024`), then remove the classical proposals once every peer supports it, before the 2030 deprecation. WireGuard has no post-quantum key exchange; plan a replacement.' }
            }
            $r = Get-BoabGuidanceKexRating -Profile $Profile -Name $name -Bits $bits
            $issue = [string]$r[1]
            $reason = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'pqc_reason')
            if ($null -ne $reason) { $issue = "${issue}: $reason" }
            return @{ Action = 5; Severity = [int]$r[0]; Issue = $issue; Recommendation = $rec; Root = $false }
        }
        'ssh_host_key' {
            $rec = switch -CaseSensitive ($Profile) {
                'nsa-pqc-2026' { 'Replace SSH host keys with ECDSA P-384 now and post-quantum host keys when your SSH implementation supports them; drop DSA, RSA below 3072 and Ed25519.' }
                'asd-pqc' { 'Retire DSA and weak RSA SSH host keys immediately; plan migration of classical SSH host keys to FIPS 204 ML-DSA when supported by your SSH implementation before end of 2030.' }
                default { 'Retire disallowed DSA and RSA < 2048 SSH host keys now; plan migration of classical SSH host keys to FIPS 204 ML-DSA before 2030 deprecation / 2035 disallowance.' }
            }
            $r = Get-BoabGuidanceSignatureRating -Profile $Profile -Name $name -Bits $bits
            return @{ Action = 4; Severity = [int]$r[0]; Issue = [string]$r[1]; Recommendation = $rec; Root = $false }
        }
        'ssh_authorized_key' {
            $rec = switch -CaseSensitive ($Profile) {
                'nsa-pqc-2026' { 'Replace SSH user keys with ECDSA P-384 now and post-quantum keys when your SSH implementation supports them; remove DSA, RSA below 3072 and Ed25519 entries, and any key without a current owner, from authorized_keys.' }
                'asd-pqc' { 'Remove DSA and weak RSA entries, and any key without a current owner, from authorized_keys immediately; plan migration of SSH user keys to FIPS 204 ML-DSA when supported by your SSH implementation before end of 2030.' }
                default { 'Remove disallowed DSA and RSA < 2048 entries, and any key without a current owner, from authorized_keys now; plan migration of SSH user keys to FIPS 204 ML-DSA before 2030 deprecation / 2035 disallowance.' }
            }
            $r = Get-BoabGuidanceSignatureRating -Profile $Profile -Name $name -Bits $bits
            return @{ Action = 4; Severity = [int]$r[0]; Issue = [string]$r[1]; Recommendation = $rec; Root = $false }
        }
        { $_ -in @('os_crypto_policy', 'openssl_config', 'tls_server_config') } {
            return (Invoke-BoabAssessTlsConfig -Profile $Profile -Asset $Asset)
        }
        'keystore_entry' {
            $rec = switch -CaseSensitive ($Profile) {
                'nsa-pqc-2026' { 'Reissue the keystore credential on approved algorithms (RSA-3072+/P-384 now, ML-DSA-87 when your CA supports it), remove the old alias and record an owner.' }
                'asd-pqc' { 'Retire classically broken keystore credentials immediately and schedule migration to FIPS 204 ML-DSA-65/87 or FIPS 205 SLH-DSA by end of 2030; record an owner.' }
                default { 'Retire disallowed keystore credentials immediately and migrate quantum-vulnerable aliases to FIPS 204 ML-DSA or FIPS 205 SLH-DSA before 2030/2035.' }
            }
            $r = Get-BoabGuidanceSignatureRating -Profile $Profile -Name $name -Bits $bits
            return @{ Action = 4; Severity = [int]$r[0]; Issue = [string]$r[1]; Recommendation = $rec; Root = $false }
        }
        'kms_key' {
            $r = if (Test-BoabGuidanceBroken $Asset) { @(3, "$name is classically broken") }
                elseif ($Asset.primitive -cin @('block_cipher', 'mac', 'hash')) { Get-BoabGuidanceSymmetricRating -Profile $Profile -Name $name }
                elseif ($Asset.primitive -cin @('kem', 'key_agreement', 'pke')) { Get-BoabGuidanceKexRating -Profile $Profile -Name $name -Bits $bits }
                else { Get-BoabGuidanceSignatureRating -Profile $Profile -Name $name -Bits $bits }
            $rec = switch -CaseSensitive ($Profile) {
                'nsa-pqc-2026' { 'KMS signing keys back code, firmware and PKI: create ML-DSA-87 keys (LMS/XMSS for firmware), re-sign, then disable the classical key; give each key an owner.' }
                'asd-pqc' { 'KMS keys back code, PKI and data protection: migrate asymmetric KMS keys to ML-DSA-65/87 or ML-KEM-768/1024 as cloud KMS support becomes available, retiring classical keys by end of 2030.' }
                default { 'Migrate quantum-vulnerable KMS asymmetric keys to FIPS 203 ML-KEM, FIPS 204 ML-DSA, or SP 800-208 LMS/XMSS before 2030 deprecation and 2035 disallowance.' }
            }
            return @{ Action = 4; Severity = [int]$r[0]; Issue = [string]$r[1]; Recommendation = $rec; Root = $false }
        }
    }

    switch -CaseSensitive ([string]$Asset.asset_type) {
        'certificate' {
            if ($name -ceq 'x509') {
                return @{
                    Action         = 1
                    Severity       = 1
                    Issue          = 'file found by the code scan; it is recorded again with its algorithms if a certificate scan covers it'
                    Recommendation = 'Make sure `boab scan certs <dir>` covers this file''s directory so its algorithms and expiry are recorded, then mark this entry `--status not_applicable`.'
                    Root           = $false
                }
            }
            return (Invoke-BoabAssessCertificate -Profile $Profile -Asset $Asset -Today $Today)
        }
        'key' {
            $r = Get-BoabGuidanceSignatureRating -Profile $Profile -Name $name -Bits $bits
            return @{ Action = 4; Severity = [int]$r[0]; Issue = [string]$r[1]; Recommendation = 'Reissue the credential on approved algorithms and record an owner.'; Root = $false }
        }
        'library_dependency' {
            if ($null -ne (Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'library_version'))) {
                $level = switch -CaseSensitive ($Profile) {
                    'nsa-pqc-2026' { 'ML-KEM-1024 and ML-DSA-87' }
                    'asd-pqc' { 'ML-KEM-768 or 1024, and ML-DSA-65 or 87' }
                    default { 'the algorithms in FIPS 203, 204 and 205' }
                }
                $old = $Asset.pqc_status -ceq 'vulnerable'
                $rec = if ($old) { "Upgrade $name to $(Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'post_quantum_since')) or later, then use $level where the library offers them." }
                else { "Use $level where $name offers them, then mark this entry ``--status migrated``." }
                return @{ Action = 5; Severity = $(if ($old) { 2 } else { 1 }); Issue = [string](Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'pqc_reason')); Recommendation = $rec; Root = $false }
            }
            $rec = switch -CaseSensitive ($Profile) {
                'nsa-pqc-2026' { 'Confirm the version in use supports ML-KEM-1024 and ML-DSA-87, upgrade if not, and configure the approved profile rather than defaults. Where no update exists, ask the vendor (ASD''s "Post-quantum questions to ask your vendors"; `boab vendor search`).' }
                'asd-pqc' { 'Confirm the library version supports FIPS 203 ML-KEM-768/1024 and FIPS 204 ML-DSA-65/87, plan upgrades ahead of the 2028 ASD implementation milestone, and consult `boab vendor search`.' }
                default { 'Confirm the library version supports finalised FIPS 203, 204 and 205 algorithms, upgrade from pre-standard drafts, and configure crypto-agility ahead of 2030 deprecation.' }
            }
            return @{ Action = 5; Severity = 1; Issue = "cryptographic library $name in use"; Recommendation = $rec; Root = $false }
        }
        'algorithm' {
            if (Test-BoabGuidanceBroken $Asset) {
                $rec = Get-BoabCodeAdvice -Profile $Profile -Asset $Asset -KeyExchange ($Asset.primitive -cin @('kem', 'key_agreement')) -Rated 3
                return @{ Action = 5; Severity = 3; Issue = "$name is classically broken today"; Recommendation = $rec; Root = $false }
            }
            $asym = ($Asset.primitive -cin @('signature', 'kem', 'key_agreement', 'pke')) -or
                ($Asset.pqc_status -cin @('vulnerable', 'hybrid', 'resistant'))
            if (-not $asym) { return $null }
            $kex = ($Asset.primitive -cin @('kem', 'key_agreement')) -or ($null -eq $Asset.primitive -and (Test-BoabGuidanceKexName $name))
            $r = if ($kex) { Get-BoabGuidanceKexRating -Profile $Profile -Name $name -Bits $bits }
                else { Get-BoabGuidanceSignatureRating -Profile $Profile -Name $name -Bits $bits }
            $rec = Get-BoabCodeAdvice -Profile $Profile -Asset $Asset -KeyExchange $kex -Rated ([int]$r[0])
            return @{ Action = 5; Severity = [Math]::Min([int]$r[0], 2); Issue = [string]$r[1]; Recommendation = $rec; Root = $false }
        }
        default {
            return @{
                Action         = 5
                Severity       = 1
                Issue          = "{0}: protocol endpoint without TLS details" -f $name
                Recommendation = 'Re-scan with `boab scan tls host:port` to record the negotiated version, suite and group.'
                Root           = $false
            }
        }
    }
}

function Get-BoabGuidanceHighValueReasons {
    param($Asset, $System, [bool]$Root, [datetimeoffset]$Today)
    $out = New-BoabList
    if ($null -ne $System) {
        if ($System.criticality -ceq 'mission_critical') { $out.Add('mission-critical system') }
        elseif ($System.criticality -ceq 'essential') { $out.Add('essential system') }
        if ($System.is_soci) { $out.Add('SOCI asset') }
    }
    $lifeEnd = if ($null -ne $System -and $null -ne $System.expected_data_lifetime_years) { $Today.UtcDateTime.Year + [int]$System.expected_data_lifetime_years } else { $null }
    $horizon = if ($null -ne $Asset.data_retention_horizon_year) { [int]$Asset.data_retention_horizon_year } else { $lifeEnd }
    if ($null -ne $horizon -and $horizon -gt 2030) { $out.Add('long-lived data') }
    $cls = if ($null -ne $Asset.data_classification) { $Asset.data_classification } elseif ($null -ne $System) { $System.classification } else { $null }
    if ($cls -cin @('protected', 'secret', 'top_secret')) { $out.Add('classified data') }
    if (Test-BoabTlsEndpoint $Asset) { $out.Add('network-facing endpoint') }
    if ($Root) { $out.Add('root of trust') }
    $k = Get-BoabJsonStr (Get-BoabJsonField $Asset.parameter_set 'kind')
    if ($k -ceq 'kms_key' -and $Asset.primitive -ceq 'signature') { $out.Add('signing key') }
    , $out
}

function Invoke-BoabGuidanceCheck {
    param([string]$Profile, $Inventory, $Systems, $Scans, [datetimeoffset]$Today, [AllowNull()][string]$ScopedSystemName = $null, [AllowNull()]$Weights = $null, [AllowNull()]$Places = $null)
    $meta = Get-BoabGuidanceProfileMeta -Profile $Profile
    $actions = New-BoabList
    for ($i = 0; $i -lt 6; $i++) {
        $actions.Add([ordered]@{
                action   = [long]($i + 1)
                title    = $meta.Actions[$i].Title
                guidance = $meta.Actions[$i].Guidance
                counts   = [ordered]@{ high = 0L; medium = 0L; low = 0L; ok = 0L }
                items    = (New-BoabList)
            })
    }

    $accepted = 0L; $notInScope = 0L
    $year = $Today.UtcDateTime.Year
    foreach ($asset in $Inventory) {
        if ($asset.migration_status -cin @('migrated', 'not_applicable')) { $accepted++; continue }
        $a = Invoke-BoabAssessAsset -Profile $Profile -Asset $asset -Today $Today
        if ($null -eq $a) { $notInScope++; continue }
        if ($asset.migration_difficulty -ceq 'hardware_locked' -and [int]$a.Severity -ge 2) {
            $a.Action = 6
            $a.Recommendation = switch -CaseSensitive ($Profile) {
                'nsa-pqc-2026' { 'Cannot be upgraded now: add it to the mitigation plan (product, algorithm, mission criticality, POA&M or hardware refresh), move to CNSA 1.0 as an interim if possible, segment it or restrict its traffic path, and watch for its legacy crypto with live traffic detection.' }
                'asd-pqc' { 'Cannot be upgraded now: document it in the ASD 2026/2028/2030 transition risk register, isolate or proxy its network path behind a PQC-capable gateway, and record a vendor roadmap or hardware refresh milestone.' }
                default { 'Cannot be upgraded now: add compensating network controls and schedule hardware replacement before the NIST IR 8547 2030 deprecation and 2035 disallowance milestones.' }
            }
        }
        $sys = Find-BoabSystemById -Systems $Systems -Id $asset.system_id
        $score = Get-BoabRiskScore -Asset $asset -System $sys -CurrentYear $year -Weights $Weights
        $hv = Get-BoabGuidanceHighValueReasons -Asset $asset -System $sys -Root ([bool]$a.Root) -Today $Today
        $ctrls = Get-BoabGuidanceControls -Profile $Profile -Action ([int]$a.Action) -Asset $asset
        $sevWire = Get-BoabSeverityWire ([int]$a.Severity)

        $item = [ordered]@{
            severity       = $sevWire
            asset_id       = [string]$asset.id
            asset          = [string]$asset.name
            algorithm      = [string]$asset.algorithm_name
            system         = if ($null -ne $sys) { [string]$sys.name } else { $null }
            issue          = [string]$a.Issue
            recommendation = [string]$a.Recommendation
            high_value     = $hv
        }
        if ($ctrls.Count -gt 0) { $item['controls'] = $ctrls }
        $found = $null
        if ($null -ne $Places -and $Places.TryGetValue([string]$asset.id, [ref]$found)) { $item['locations'] = ConvertTo-BoabPlaceText $found }
        $item['priority'] = [single]$score.priority
        $item['__sev_rank'] = [int]$a.Severity

        $slot = $actions[[int]$a.Action - 1]
        $slot.counts[$sevWire] = [long]$slot.counts[$sevWire] + 1L
        $slot.items.Add($item)
    }

    $totals = [ordered]@{ high = 0L; medium = 0L; low = 0L; ok = 0L }
    $worst = 0
    foreach ($act in $actions) {
        $sorted = Sort-BoabStable -Items $act.items -Compare {
            param($x, $y)
            $c = ([int]$y['__sev_rank']).CompareTo([int]$x['__sev_rank'])
            if ($c -ne 0) { return $c }
            $xHv = if ($x.high_value.Count -gt 0) { 1 } else { 0 }
            $yHv = if ($y.high_value.Count -gt 0) { 1 } else { 0 }
            $c = $yHv.CompareTo($xHv)
            if ($c -ne 0) { return $c }
            $c = ([single]$y.priority).CompareTo([single]$x.priority)
            if ($c -ne 0) { return $c }
            [System.StringComparer]::Ordinal.Compare([string]$x.asset, [string]$y.asset)
        }
        foreach ($it in $sorted) {
            if ([int]$it['__sev_rank'] -gt $worst) { $worst = [int]$it['__sev_rank'] }
            $it.Remove('__sev_rank')
        }
        $act.items = $sorted
        $totals.high += [long]$act.counts.high
        $totals.medium += [long]$act.counts.medium
        $totals.low += [long]$act.counts.low
        $totals.ok += [long]$act.counts.ok
    }

    $countScan = { param($t) [long](@($Scans | Where-Object { $_.scan_type -ceq $t }).Count) }
    $cov = New-BoabList
    $cov.Add([ordered]@{ area = 'TLS endpoints'; scans = (& $countScan 'tls_endpoint'); hint = 'boab scan tls api.example.com:443' })
    $cov.Add([ordered]@{ area = 'Certificates and PKI'; scans = (& $countScan 'certificate_store'); hint = 'boab scan certs /etc/pki' })
    $cov.Add([ordered]@{ area = 'SSH, OpenSSL and VPN config'; scans = (& $countScan 'host_crypto'); hint = 'boab scan host /' })
    $cov.Add([ordered]@{ area = 'KMS and signing keys'; scans = (& $countScan 'kms_listing'); hint = 'boab scan kms aws-describe-key.json' })
    $cov.Add([ordered]@{ area = 'Source code'; scans = (& $countScan 'codebase'); hint = 'boab scan codebase .' })

    $hvSys = [long](@($Systems | Where-Object { $_.is_soci -or $_.criticality -cin @('mission_critical', 'essential') }).Count)
    $sourcesList = New-BoabList
    foreach ($s in $meta.Sources) { $sourcesList.Add($s) }

    $report = [ordered]@{
        guidance       = $Profile
        title          = $meta.Title
        source         = [string]$meta.Sources[0].url
        sources        = $sourcesList
        target_profile = $meta.Target
    }
    if (-not [string]::IsNullOrEmpty($ScopedSystemName)) { $report['system'] = $ScopedSystemName }
    $report['systems'] = [long]$Systems.Count
    $report['high_value_systems'] = $hvSys
    $report['coverage'] = $cov
    $report['actions'] = $actions
    $report['totals'] = $totals
    $report['accepted'] = $accepted
    $report['not_in_scope'] = $notInScope

    @{ Report = $report; Worst = $worst; Meta = $meta }
}

function Format-BoabGuidanceText {
    param($Report, $Meta, [long]$Limit)
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine($Meta.Heading)
    [void]$sb.AppendLine(("Guidance:  {0}" -f $Report.title))
    [void]$sb.AppendLine(("Target:    {0}" -f $Report.target_profile))
    if ($Report.Contains('system') -and -not [string]::IsNullOrEmpty([string]$Report.system)) {
        [void]$sb.AppendLine(("System:    {0}" -f $Report.system))
    }
    [void]$sb.AppendLine(("Systems:   {0} registered, {1} high value (mission-critical, essential or SOCI)" -f $Report.systems, $Report.high_value_systems))

    foreach ($action in $Report.actions) {
        $c = $action.counts
        [void]$sb.AppendLine(("`n{0}. {1}    high {2} | medium {3} | low {4} | ok {5}" -f $action.action, $action.title, $c.high, $c.medium, $c.low, $c.ok))
        [void]$sb.AppendLine(("   {0}" -f $action.guidance))
        if ([long]$action.action -eq 1L) {
            foreach ($cov in $Report.coverage) {
                $pad = $cov.area.PadRight(24)
                if ([long]$cov.scans -gt 0L) {
                    [void]$sb.AppendLine(("   [x] {0} {1} scan(s)" -f $pad, $cov.scans))
                }
                else {
                    [void]$sb.AppendLine(("   [ ] {0} not scanned: {1}" -f $pad, $cov.hint))
                }
            }
            if ([long]$Report.systems -eq 0L) {
                [void]$sb.AppendLine(("   [ ] {0} none registered: boab system add --name `"Payments`" --criticality mission_critical" -f 'Business systems'.PadRight(24)))
            }
        }
        if ([long]$action.action -eq 6L -and $action.items.Count -eq 0) {
            [void]$sb.AppendLine('   Mark assets that cannot be upgraded with `boab inventory edit <id> --difficulty hardware_locked` to build the triage list.')
        }
        $open = @($action.items | Where-Object { $_.severity -cne 'ok' })
        $shown = if ($Limit -eq 0L) { $open.Count } else { [Math]::Min([int]$Limit, $open.Count) }
        for ($idx = 0; $idx -lt $shown; $idx++) {
            $item = $open[$idx]
            $hv = if ($item.high_value.Count -eq 0) { '' } else { " [high value: {0}]" -f ($item.high_value -join ', ') }
            $sevLbl = $item.severity.ToUpperInvariant().PadRight(6)
            [void]$sb.AppendLine(("   {0} {1}{2}" -f $sevLbl, $item.asset, $hv))
            if ($item.Contains('locations')) { [void]$sb.AppendLine(("          at {0}" -f (Format-BoabPlaceSummary $item.locations))) }
            [void]$sb.AppendLine(("          {0}" -f $item.issue))
            [void]$sb.AppendLine(("          -> {0}" -f $item.recommendation))
            if ($item.Contains('controls') -and $item.controls.Count -gt 0) {
                [void]$sb.AppendLine(("          controls: {0}" -f ($item.controls -join ', ')))
            }
            [void]$sb.AppendLine(("          id {0}" -f $item.asset_id))
        }
        if ($open.Count -gt $shown) {
            [void]$sb.AppendLine(("   ... and {0} more (use --limit 0 to show all)" -f ($open.Count - $shown)))
        }
    }

    $t = $Report.totals
    [void]$sb.AppendLine(("`nSummary: {0} high, {1} medium, {2} low; {3} asset(s) meet {4}; {5} migrated or accepted; {6} symmetric asset(s) outside the profile's scope." -f `
        $t.high, $t.medium, $t.low, $t.ok, $Meta.SummaryLabel, $Report.accepted, $Report.not_in_scope))
    [void]$sb.AppendLine(("Source:  {0}" -f $Report.source))
    if ($Report.sources.Count -gt 1) {
        [void]$sb.AppendLine('Sources:')
        foreach ($src in $Report.sources) {
            [void]$sb.AppendLine(("  - {0}: {1}" -f $src.title, $src.url))
        }
    }
    $sb.ToString().Replace("`r`n", "`n")
}

function Format-BoabGuidanceMarkdown {
    param($Report, $Meta, [long]$Limit)
    $esc = { param([string]$s) $s.Replace('|', '\|').Replace("`r", ' ').Replace("`n", ' ') }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine(("# {0}`n" -f $Meta.Heading))
    [void]$sb.AppendLine(("- **Guidance:** {0}" -f $Report.title))
    [void]$sb.AppendLine(("- **Target:** {0}" -f $Report.target_profile))
    if ($Report.Contains('system') -and -not [string]::IsNullOrEmpty([string]$Report.system)) {
        [void]$sb.AppendLine(("- **System:** {0}" -f (& $esc $Report.system)))
    }
    [void]$sb.AppendLine(("- **Systems:** {0} registered, {1} high value (mission-critical, essential, or SOCI)`n" -f $Report.systems, $Report.high_value_systems))

    $t = $Report.totals
    [void]$sb.AppendLine("## Summary`n")
    [void]$sb.AppendLine(("| High | Medium | Low | Meets {0} | Migrated / accepted | Outside scope |" -f (& $esc $Meta.SummaryLabel)))
    [void]$sb.AppendLine('| ---: | ---: | ---: | ---: | ---: | ---: |')
    [void]$sb.AppendLine(("| {0} | {1} | {2} | {3} | {4} | {5} |`n" -f $t.high, $t.medium, $t.low, $t.ok, $Report.accepted, $Report.not_in_scope))

    foreach ($action in $Report.actions) {
        $c = $action.counts
        [void]$sb.AppendLine(("## {0}. {1} (high: {2}, medium: {3}, low: {4}, ok: {5})`n" -f $action.action, $action.title, $c.high, $c.medium, $c.low, $c.ok))
        [void]$sb.AppendLine(("{0}`n" -f $action.guidance))
        if ([long]$action.action -eq 1L) {
            foreach ($cov in $Report.coverage) {
                if ([long]$cov.scans -gt 0L) {
                    [void]$sb.AppendLine(("- [x] **{0}:** {1} scan(s)" -f $cov.area, $cov.scans))
                }
                else {
                    [void]$sb.AppendLine(("- [ ] **{0}:** not scanned (``{1}``)" -f $cov.area, $cov.hint))
                }
            }
            if ([long]$Report.systems -eq 0L) {
                [void]$sb.AppendLine('- [ ] **Business systems:** none registered (`boab system add --name "Payments" --criticality mission_critical`)')
            }
            [void]$sb.AppendLine('')
        }
        if ([long]$action.action -eq 6L -and $action.items.Count -eq 0) {
            [void]$sb.AppendLine("_Mark assets that cannot be upgraded with ``boab inventory edit <id> --difficulty hardware_locked`` to build the triage list._`n")
        }
        $open = @($action.items | Where-Object { $_.severity -cne 'ok' })
        $shown = if ($Limit -eq 0L) { $open.Count } else { [Math]::Min([int]$Limit, $open.Count) }
        if ($shown -gt 0) {
            [void]$sb.AppendLine('| Severity | Asset | Controls | High-value factors | Issue | Recommendation |')
            [void]$sb.AppendLine('| --- | --- | --- | --- | --- | --- |')
            for ($idx = 0; $idx -lt $shown; $idx++) {
                $item = $open[$idx]
                $hv = if ($item.high_value.Count -eq 0) { '-' } else { & $esc ($item.high_value -join ', ') }
                $ctrls = if (-not $item.Contains('controls') -or $item.controls.Count -eq 0) { '-' } else {
                    (@($item.controls | ForEach-Object { "``{0}``" -f (& $esc $_) })) -join ', '
                }
                [void]$sb.AppendLine(("| ``{0}`` | {1} | {2} | {3} | {4} | {5} |" -f `
                    $item.severity.ToUpperInvariant(), (& $esc $(if ($item.Contains('locations')) { "$($item.asset) ($(Format-BoabPlaceSummary $item.locations))" } else { $item.asset })), $ctrls, $hv, (& $esc $item.issue), (& $esc $item.recommendation)))
            }
            if ($open.Count -gt $shown) {
                [void]$sb.AppendLine(("`n_... and {0} more (use ``--limit 0`` to show all)._" -f ($open.Count - $shown)))
            }
            [void]$sb.AppendLine('')
        }
    }

    [void]$sb.AppendLine("## Sources`n")
    if ($Report.sources.Count -eq 0) {
        [void]$sb.AppendLine(("- {0}" -f $Report.source))
    }
    else {
        foreach ($src in $Report.sources) {
            [void]$sb.AppendLine(("- [{0}]({1})" -f $src.title, $src.url))
        }
    }
    $sb.ToString().Replace("`r`n", "`n")
}
