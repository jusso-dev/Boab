# Certificate store scanner. Port of src/scanners/cert_store.rs.
#
# Certificates are decoded with a small DER reader instead of
# X509Certificate2, so the strings match what the Rust scanner gets from
# `x509-parser` 0.16:
#   * subject/issuer use x509-parser's `Display` for X509Name: RDNs in DER
#     order joined with ", ", multi-valued RDNs joined with " + ", the
#     attribute abbreviations CN/C/L/ST/O/OU/DC/Email, otherwise the
#     oid-registry short name (e.g. "serialNumber"), otherwise "OID(1.2.3)";
#     string values are UTF-8/BMP decoded, any other type is upper-case hex.
#   * validity is the Unix timestamp of UTCTime/GeneralizedTime.
#   * the fingerprint is SHA-256 over exactly the bytes handed to the parser:
#     the full PEM block contents, or the whole file for DER fallback.
# PKCS#12 files are read with System.Security.Cryptography.Pkcs.Pkcs12Info (see
# Get-BoabPkcs12Entries). Keys in them are never decrypted.
#
# The DER/X.509 helpers here are also used by Tls.ps1.

# ----------------------------------------------------------------------------
# Minimal DER reader
# ----------------------------------------------------------------------------

function Read-BoabDerHeader {
    <#
    .SYNOPSIS
    Decode one DER TLV header at -Offset. Returns @{ Class; Constructed; Tag;
    Start; ContentStart; Length; End }. Throws on malformed or truncated input.
    #>
    param([byte[]] $Bytes, [int] $Offset, [int] $Limit = -1)
    if ($Limit -lt 0) { $Limit = $Bytes.Length }
    if ($Offset -ge $Limit) { throw 'DER: unexpected end of data' }
    $first = [int]$Bytes[$Offset]
    $class = $first -shr 6
    $constructed = ($first -band 0x20) -ne 0
    $tag = $first -band 0x1f
    $i = $Offset + 1
    if ($tag -eq 0x1f) {
        $tag = 0
        do {
            if ($i -ge $Limit) { throw 'DER: truncated tag' }
            $b = [int]$Bytes[$i]; $i++
            $tag = ($tag * 128) + ($b -band 0x7f)
            if ($tag -gt 0x7fffffff) { throw 'DER: tag too large' }
        } while (($b -band 0x80) -ne 0)
    }
    if ($i -ge $Limit) { throw 'DER: truncated length' }
    $lb = [int]$Bytes[$i]; $i++
    [long]$len = 0
    if ($lb -lt 0x80) {
        $len = $lb
    }
    elseif ($lb -eq 0x80) {
        throw 'DER: indefinite length'
    }
    else {
        $n = $lb -band 0x7f
        if ($n -gt 4) { throw 'DER: length too large' }
        for ($k = 0; $k -lt $n; $k++) {
            if ($i -ge $Limit) { throw 'DER: truncated length' }
            $len = ($len * 256) + [int]$Bytes[$i]; $i++
        }
    }
    if ($i + $len -gt $Limit) { throw 'DER: content exceeds buffer' }
    return @{
        Class        = $class
        Constructed  = $constructed
        Tag          = $tag
        Start        = $Offset
        ContentStart = $i
        Length       = [int]$len
        End          = [int]($i + $len)
    }
}

function Get-BoabDerChildren {
    <# Decode the TLVs inside a constructed element. #>
    param([byte[]] $Bytes, $Header)
    $out = [System.Collections.Generic.List[object]]::new()
    $p = $Header.ContentStart
    while ($p -lt $Header.End) {
        $h = Read-BoabDerHeader -Bytes $Bytes -Offset $p -Limit $Header.End
        $out.Add($h)
        $p = $h.End
    }
    return , $out
}

function Get-BoabDerContent {
    param([byte[]] $Bytes, $Header)
    $c = [byte[]]::new($Header.Length)
    if ($Header.Length -gt 0) { [Array]::Copy($Bytes, $Header.ContentStart, $c, 0, $Header.Length) }
    return , $c
}

function Assert-BoabDerTag {
    param($Header, [int] $Class, [int] $Tag, [string] $What)
    if ($Header.Class -ne $Class -or $Header.Tag -ne $Tag) { throw "DER: expected $What" }
}

function ConvertFrom-BoabDerOid {
    <# Dotted-decimal form of OID content bytes (asn1-rs `to_id_string`). #>
    [CmdletBinding()]
    [OutputType([string])]
    param([byte[]] $Content)
    if ($Content.Length -eq 0) { throw 'DER: empty OID' }
    $arcs = [System.Collections.Generic.List[string]]::new()
    $v = [System.Numerics.BigInteger]::Zero
    $first = $true
    for ($i = 0; $i -lt $Content.Length; $i++) {
        $b = [int]$Content[$i]
        $v = ($v * 128) + ($b -band 0x7f)
        if (($b -band 0x80) -eq 0) {
            if ($first) {
                if ($v -lt 40) { $arcs.Add('0'); $arcs.Add($v.ToString()) }
                elseif ($v -lt 80) { $arcs.Add('1'); $arcs.Add(($v - 40).ToString()) }
                else { $arcs.Add('2'); $arcs.Add(($v - 80).ToString()) }
                $first = $false
            }
            else {
                $arcs.Add($v.ToString())
            }
            $v = [System.Numerics.BigInteger]::Zero
        }
    }
    if (($Content[$Content.Length - 1] -band 0x80) -ne 0) { throw 'DER: truncated OID' }
    return ($arcs -join '.')
}

function Read-BoabDerOid {
    param([byte[]] $Bytes, $Header)
    Assert-BoabDerTag -Header $Header -Class 0 -Tag 6 -What 'OBJECT IDENTIFIER'
    return ConvertFrom-BoabDerOid -Content (Get-BoabDerContent -Bytes $Bytes -Header $Header)
}

# ----------------------------------------------------------------------------
# X.509 names (x509-parser Display)
# ----------------------------------------------------------------------------

function Get-BoabOidShortNameTable {
    <#
    .SYNOPSIS
    The oid-registry 0.7.1 short names that x509-parser 0.16 loads
    (with_all_crypto + with_x509 + id-mgf1).
    #>
    return @{
        '1.2.840.113549.1.1.1' = 'rsaEncryption'
        '1.2.840.113549.1.1.2' = 'md2WithRSAEncryption'
        '1.2.840.113549.1.1.3' = 'md4WithRSAEncryption'
        '1.2.840.113549.1.1.4' = 'md5WithRSAEncryption'
        '1.2.840.113549.1.1.5' = 'sha1WithRSAEncryption'
        '1.2.840.113549.1.1.10' = 'rsassa-pss'
        '1.2.840.113549.1.1.11' = 'sha256WithRSAEncryption'
        '1.2.840.113549.1.1.12' = 'sha384WithRSAEncryption'
        '1.2.840.113549.1.1.13' = 'sha512WithRSAEncryption'
        '1.2.840.113549.1.1.14' = 'sha224WithRSAEncryption'
        '1.2.840.10045.2.1' = 'id-ecPublicKey'
        '1.2.840.10045.4.3.1' = 'ecdsa-with-SHA224'
        '1.2.840.10045.4.3.2' = 'ecdsa-with-SHA256'
        '1.2.840.10045.4.3.3' = 'ecdsa-with-SHA384'
        '1.2.840.10045.4.3.4' = 'ecdsa-with-SHA512'
        '1.2.840.10045.3.1.7' = 'prime256v1'
        '1.3.133.16.840.63.0.2' = 'dhSinglePass-stdDH-sha1kdf-scheme'
        '1.3.132.0.34' = 'secp384r1'
        '1.3.132.0.35' = 'secp521r1'
        '1.3.14.3.2.25' = 'md5WithRSASignature'
        '1.3.14.3.2.26' = 'id-SHA1'
        '1.3.14.3.2.29' = 'sha1WithRSAEncryption'
        '2.16.840.1.101.3.4.1.42' = 'aes-256-cbc'
        '2.16.840.1.101.3.4.2.1' = 'sha256'
        '2.16.840.1.101.3.4.2.2' = 'sha384'
        '2.16.840.1.101.3.4.2.3' = 'sha512'
        '1.2.840.113549.1.7.1' = 'pkcs7-data'
        '1.2.840.113549.1.7.2' = 'pkcs7-signedData'
        '1.2.840.113549.1.7.3' = 'pkcs7-envelopedData'
        '1.2.840.113549.1.7.4' = 'pkcs7-signedAndEnvelopedData'
        '1.2.840.113549.1.7.5' = 'pkcs7-digestedData'
        '1.2.840.113549.1.7.6' = 'pkcs7-encryptedData'
        '1.2.840.113549.1.9.1' = 'emailAddress'
        '1.2.840.113549.1.9.2' = 'unstructuredName'
        '1.2.840.113549.1.9.3' = 'contentType'
        '1.2.840.113549.1.9.4' = 'id-messageDigest'
        '1.2.840.113549.1.9.5' = 'signing-time'
        '1.2.840.113549.1.9.7' = 'challengePassword'
        '1.2.840.113549.1.9.14' = 'extensionRequest'
        '1.2.840.113549.1.9.15' = 'smimeCapabilities'
        '1.2.840.113549.1.9.20' = 'friendlyName'
        '1.2.840.113549.1.12' = 'pkcs-12'
        '1.2.840.113549.1.12.1' = 'pkcs-12PbeIds'
        '1.2.840.113549.1.12.1.1' = 'pbeWithSHAAnd128BitRC4'
        '1.2.840.113549.1.12.1.2' = 'pbeWithSHAAnd40BitRC4'
        '1.2.840.113549.1.12.1.3' = 'pbeWithSHAAnd3-KeyTripleDES-CBC'
        '1.2.840.113549.1.12.1.4' = 'pbeWithSHAAnd2-KeyTripleDES-CBC'
        '1.2.840.113549.1.12.1.5' = 'pbeWithSHAAnd128BitRC2-CBC'
        '1.2.840.113549.1.12.1.6' = 'pbeWithSHAAnd40BitRC2-CBC'
        '0.9.2342.19200300.100.1.1' = 'uid'
        '0.9.2342.19200300.100.1.25' = 'domainComponent'
        '1.2.643.2.2.3' = 'id-GostR3411-94-with-GostR3410-2001'
        '1.2.643.2.2.19' = 'gostR3410-2001'
        '1.2.643.7.1.1.1.1' = 'gost3410-2012-256'
        '1.2.643.7.1.1.1.2' = 'gost3410-2012-512'
        '1.2.643.7.1.1.3.2' = 'id-tc26-signwithdigest-gost3410-12-256'
        '1.2.643.7.1.1.3.3' = 'id-tc26-signwithdigest-gost3410-12-512'
        '1.2.840.10040.4.1' = 'id-dsa'
        '1.2.840.10040.4.3' = 'dsa-with-sha1'
        '1.3.36.3.3.1.2' = 'rsaSignatureWithripemd160'
        '1.3.101.112' = 'ed25519'
        '1.3.101.113' = 'ed448'
        '1.3.6.1.4.1.311.60.2.1.1' = 'msJurisdictionLocality'
        '1.3.6.1.4.1.311.60.2.1.2' = 'msJurisdictionStateOrProvince'
        '1.3.6.1.4.1.311.60.2.1.3' = 'msJurisdictionCountry'
        '1.3.6.1.4.1.11129.2.4.2' = 'ctSCTList'
        '1.3.6.1.5.5.7.1.1' = 'authorityInfoAccess'
        '1.3.6.1.5.5.7.48.1' = 'id-ad-ocsp'
        '1.3.6.1.5.5.7.48.2' = 'id-ad-caIssuers'
        '1.3.6.1.5.5.7.48.3' = 'id-ad-timestamping'
        '1.3.6.1.5.5.7.48.4' = 'id-ad-dvcs'
        '1.3.6.1.5.5.7.48.5' = 'id-ad-caRepository'
        '1.3.6.1.5.5.7.48.6' = 'id-ad-http-certs'
        '1.3.6.1.5.5.7.48.7' = 'id-ad-http-crls'
        '1.3.6.1.5.5.7.48.10' = 'id-ad-rpki-manifest'
        '1.3.6.1.5.5.7.48.11' = 'id-ad-signed-object'
        '1.3.6.1.5.5.7.48.12' = 'id-ad-cmc'
        '1.3.6.1.5.5.7.48.13' = 'id-ad-rpki-notify'
        '1.3.6.1.5.5.7.48.14' = 'id-ad-stirTNList'
        '2.5.4' = 'x509'
        '2.5.4.0' = 'objectClass'
        '2.5.4.1' = 'aliasedEntryName'
        '2.5.4.2' = 'knowledgeInformation'
        '2.5.4.3' = 'commonName'
        '2.5.4.4' = 'surname'
        '2.5.4.5' = 'serialNumber'
        '2.5.4.6' = 'countryName'
        '2.5.4.7' = 'localityName'
        '2.5.4.8' = 'stateOrProvinceName'
        '2.5.4.9' = 'streetAddress'
        '2.5.4.10' = 'organizationName'
        '2.5.4.11' = 'organizationalUnit'
        '2.5.4.12' = 'title'
        '2.5.4.13' = 'description'
        '2.5.4.14' = 'searchGuide'
        '2.5.4.15' = 'businessCategory'
        '2.5.4.16' = 'postalAddress'
        '2.5.4.17' = 'postalCode'
        '2.5.4.41' = 'name'
        '2.5.4.42' = 'givenName'
        '2.5.4.43' = 'initials'
        '2.5.4.44' = 'generationQualifier'
        '2.5.4.45' = 'uniqueIdentifier'
        '2.5.4.46' = 'dnQualifier'
        '2.5.29.1' = 'oldAuthorityKeyIdentifier'
        '2.5.29.2' = 'oldKeyAttributes'
        '2.5.29.3' = 'oldCertificatePolicies'
        '2.5.29.4' = 'oldKeyUsage'
        '2.5.29.5' = 'oldPolicyMapping'
        '2.5.29.6' = 'oldSubtreesConstraint'
        '2.5.29.7' = 'oldSubjectAltNAme'
        '2.5.29.8' = 'oldIssuerAltNAme'
        '2.5.29.14' = 'subjectKeyIdentifier'
        '2.5.29.15' = 'keyUsage'
        '2.5.29.16' = 'privateKeyUsagePeriod'
        '2.5.29.17' = 'subjectAltName'
        '2.5.29.18' = 'issuerAltName'
        '2.5.29.19' = 'basicConstraints'
        '2.5.29.20' = 'crlNumber'
        '2.5.29.21' = 'reasonCode'
        '2.5.29.23' = 'holdInstructionCode'
        '2.5.29.24' = 'invalidityDate'
        '2.5.29.27' = 'deltaCRLIndicator'
        '2.5.29.28' = 'issuerDistributionPoint'
        '2.5.29.29' = 'issuer'
        '2.5.29.30' = 'nameConstraints'
        '2.5.29.31' = 'crlDistributionPoints'
        '2.5.29.32' = 'certificatePolicies'
        '2.5.29.33' = 'policyMappings'
        '2.5.29.35' = 'authorityKeyIdentifier'
        '2.5.29.36' = 'policyConstraints'
        '2.5.29.37' = 'extendedKeyUsage'
        '2.5.29.46' = 'freshestCRL'
        '2.5.29.54' = 'inhibitantAnyPolicy'
        '2.16.840.1.113730.1.1' = 'nsCertType'
        '2.16.840.1.113730.1.2' = 'nsBaseURL'
        '2.16.840.1.113730.1.3' = 'nsRevocationURL'
        '2.16.840.1.113730.1.4' = 'nsCARevocationURL'
        '2.16.840.1.113730.1.5' = 'nsCACRLURL'
        '2.16.840.1.113730.1.6' = 'nsCACertURL'
        '2.16.840.1.113730.1.7' = 'nsRenewalURL'
        '2.16.840.1.113730.1.8' = 'nsCAPolicyURL'
        '2.16.840.1.113730.1.9' = 'nsHomepageURL'
        '2.16.840.1.113730.1.10' = 'nsEntityLogo'
        '2.16.840.1.113730.1.11' = 'nsUserPicture'
        '2.16.840.1.113730.1.12' = 'nsSSLServerName'
        '2.16.840.1.113730.1.13' = 'nsComment'
        '1.2.840.113549.1.1.8' = 'id-mgf1'
    }
}

function Get-BoabX509AttributeAbbrev {
    [CmdletBinding()]
    [OutputType([string])]
    param([string] $Oid)
    switch -CaseSensitive ($Oid) {
        '2.5.4.3' { return 'CN' }
        '2.5.4.6' { return 'C' }
        '2.5.4.7' { return 'L' }
        '2.5.4.8' { return 'ST' }
        '2.5.4.10' { return 'O' }
        '2.5.4.11' { return 'OU' }
        '0.9.2342.19200300.100.1.25' { return 'DC' }
        '1.2.840.113549.1.9.1' { return 'Email' }
    }
    if ($null -eq (Get-Variable -Name BoabOidShortNames -Scope Script -ValueOnly -ErrorAction Ignore)) {
        $script:BoabOidShortNames = Get-BoabOidShortNameTable
    }
    if ($script:BoabOidShortNames.ContainsKey($Oid)) { return $script:BoabOidShortNames[$Oid] }
    return "OID($Oid)"
}

function ConvertFrom-BoabX509AttributeValue {
    <# Port of x509-parser's attribute_value_to_string. Throws when a string value is not decodable. #>
    param([byte[]] $Bytes, $Header)
    $content = Get-BoabDerContent -Bytes $Bytes -Header $Header
    # Only the tag number is consulted (asn1-rs `Any::tag()`), not the class.
    switch ($Header.Tag) {
        { $_ -in 18, 26, 19, 27, 7, 25, 20, 21, 12, 22 } {
            return [System.Text.UTF8Encoding]::new($false, $true).GetString($content)
        }
        30 {
            # BMPString: UTF-16BE; an odd trailing byte is taken as a code unit.
            $units = [System.Text.StringBuilder]::new()
            for ($i = 0; $i -lt $content.Length; $i += 2) {
                if ($i + 1 -lt $content.Length) {
                    [void]$units.Append([char](([int]$content[$i] -shl 8) -bor [int]$content[$i + 1]))
                }
                else {
                    [void]$units.Append([char][int]$content[$i])
                }
            }
            $s = $units.ToString()
            # String::from_utf16 rejects unpaired surrogates.
            for ($i = 0; $i -lt $s.Length; $i++) {
                if ([char]::IsHighSurrogate($s[$i])) {
                    if ($i + 1 -ge $s.Length -or -not [char]::IsLowSurrogate($s[$i + 1])) { throw 'invalid BMPString' }
                    $i++
                }
                elseif ([char]::IsLowSurrogate($s[$i])) { throw 'invalid BMPString' }
            }
            return $s
        }
        default {
            return [System.Convert]::ToHexString($content)
        }
    }
}

function ConvertFrom-BoabX509Name {
    <#
    .SYNOPSIS
    x509-parser `X509Name` Display for the Name SEQUENCE described by -Header.
    Returns "<X509Error: Invalid X.509 name>" when a value can't be decoded,
    like the Rust Display impl. Throws for structurally invalid DER (which
    makes x509-parser reject the whole certificate).
    #>
    param([byte[]] $Bytes, $Header)
    Assert-BoabDerTag -Header $Header -Class 0 -Tag 16 -What 'Name SEQUENCE'
    $rdns = [System.Collections.Generic.List[object]]::new()
    foreach ($rdn in (Get-BoabDerChildren -Bytes $Bytes -Header $Header)) {
        Assert-BoabDerTag -Header $rdn -Class 0 -Tag 17 -What 'RDN SET'
        $atvs = Get-BoabDerChildren -Bytes $Bytes -Header $rdn
        if ($atvs.Count -eq 0) { throw 'DER: empty RDN' }
        $parsed = [System.Collections.Generic.List[object]]::new()
        foreach ($atv in $atvs) {
            Assert-BoabDerTag -Header $atv -Class 0 -Tag 16 -What 'AttributeTypeAndValue'
            $parts = Get-BoabDerChildren -Bytes $Bytes -Header $atv
            if ($parts.Count -lt 2) { throw 'DER: bad AttributeTypeAndValue' }
            $oid = Read-BoabDerOid -Bytes $Bytes -Header $parts[0]
            $parsed.Add(@{ Oid = $oid; Value = $parts[1] })
        }
        $rdns.Add($parsed)
    }
    try {
        $acc = ''
        foreach ($rdn in $rdns) {
            $acc2 = ''
            foreach ($attr in $rdn) {
                $val = ConvertFrom-BoabX509AttributeValue -Bytes $Bytes -Header $attr.Value
                $one = (Get-BoabX509AttributeAbbrev -Oid $attr.Oid) + '=' + $val
                if ($acc2.Length -eq 0) { $acc2 = $one } else { $acc2 = $acc2 + ' + ' + $one }
            }
            if ($acc.Length -eq 0) { $acc = $acc2 } else { $acc = $acc + ', ' + $acc2 }
        }
        return $acc
    }
    catch {
        return '<X509Error: Invalid X.509 name>'
    }
}

# ----------------------------------------------------------------------------
# Time
# ----------------------------------------------------------------------------

function ConvertFrom-BoabAsn1Time {
    <#
    .SYNOPSIS
    UTCTime / GeneralizedTime to a Unix timestamp (x509-parser ASN1Time ->
    OffsetDateTime::unix_timestamp). UTCTime years below 50 are 20xx.
    #>
    [CmdletBinding()]
    [OutputType([long])]
    param([byte[]] $Bytes, $Header)
    if ($Header.Class -ne 0 -or ($Header.Tag -ne 23 -and $Header.Tag -ne 24)) { throw 'invalid date' }
    $s = [System.Text.Encoding]::ASCII.GetString((Get-BoabDerContent -Bytes $Bytes -Header $Header))
    if ($Header.Tag -eq 23) {
        $m = [regex]::Match($s, '^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})$')
        if (-not $m.Success) { throw 'invalid date' }
        $yy = [int]$m.Groups[1].Value
        $year = if ($yy -ge 50) { 1900 + $yy } else { 2000 + $yy }
        $mon = [int]$m.Groups[2].Value; $day = [int]$m.Groups[3].Value
        $hh = [int]$m.Groups[4].Value; $mi = [int]$m.Groups[5].Value
        $ss = if ($m.Groups[6].Success) { [int]$m.Groups[6].Value } else { 0 }
        $tz = $m.Groups[7].Value
    }
    else {
        $m = [regex]::Match($s, '^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})?(\d{2})?(?:[.,]\d+)?(Z|[+-]\d{4})?$')
        if (-not $m.Success) { throw 'invalid date' }
        $year = [int]$m.Groups[1].Value
        $mon = [int]$m.Groups[2].Value; $day = [int]$m.Groups[3].Value
        $hh = [int]$m.Groups[4].Value
        $mi = if ($m.Groups[5].Success) { [int]$m.Groups[5].Value } else { 0 }
        $ss = if ($m.Groups[6].Success) { [int]$m.Groups[6].Value } else { 0 }
        $tz = if ($m.Groups[7].Success) { $m.Groups[7].Value } else { 'Z' }
    }
    $offset = [TimeSpan]::Zero
    if ($tz -ne 'Z') {
        $sign = if ($tz[0] -eq [char]'-') { -1 } else { 1 }
        $offset = [TimeSpan]::new($sign * [int]$tz.Substring(1, 2), $sign * [int]$tz.Substring(3, 2), 0)
    }
    $dto = [DateTimeOffset]::new($year, $mon, $day, $hh, $mi, $ss, $offset)
    return $dto.ToUnixTimeSeconds()
}

# ----------------------------------------------------------------------------
# Certificate decoding
# ----------------------------------------------------------------------------

function ConvertFrom-BoabX509Der {
    <#
    .SYNOPSIS
    Decode the certificate fields Boab needs. Trailing bytes after the
    certificate are ignored (like `X509Certificate::from_der`). Throws if the
    input is not a certificate.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [byte[]] $Der)
    $cert = Read-BoabDerHeader -Bytes $Der -Offset 0
    Assert-BoabDerTag -Header $cert -Class 0 -Tag 16 -What 'Certificate SEQUENCE'
    $top = Get-BoabDerChildren -Bytes $Der -Header $cert
    if ($top.Count -lt 3) { throw 'x509: bad Certificate' }
    $tbs = $top[0]
    Assert-BoabDerTag -Header $tbs -Class 0 -Tag 16 -What 'TBSCertificate'
    $outerAlg = $top[1]
    Assert-BoabDerTag -Header $outerAlg -Class 0 -Tag 16 -What 'AlgorithmIdentifier'
    Assert-BoabDerTag -Header $top[2] -Class 0 -Tag 3 -What 'signature BIT STRING'

    $f = Get-BoabDerChildren -Bytes $Der -Header $tbs
    $i = 0
    if ($f.Count -gt 0 -and $f[0].Class -eq 2 -and $f[0].Tag -eq 0) {
        $verChildren = Get-BoabDerChildren -Bytes $Der -Header $f[0]
        if ($verChildren.Count -ne 1) { throw 'x509: bad version' }
        Assert-BoabDerTag -Header $verChildren[0] -Class 0 -Tag 2 -What 'version INTEGER'
        $vb = Get-BoabDerContent -Bytes $Der -Header $verChildren[0]
        if ($vb.Length -ne 1 -or $vb[0] -ge 3) { throw 'x509: invalid version' }
        $i = 1
    }
    if ($f.Count -lt $i + 6) { throw 'x509: truncated TBSCertificate' }
    Assert-BoabDerTag -Header $f[$i] -Class 0 -Tag 2 -What 'serial INTEGER'
    Assert-BoabDerTag -Header $f[$i + 1] -Class 0 -Tag 16 -What 'signature AlgorithmIdentifier'
    $issuerHdr = $f[$i + 2]
    $validityHdr = $f[$i + 3]
    $subjectHdr = $f[$i + 4]
    $spkiHdr = $f[$i + 5]

    $issuer = ConvertFrom-BoabX509Name -Bytes $Der -Header $issuerHdr
    Assert-BoabDerTag -Header $validityHdr -Class 0 -Tag 16 -What 'Validity'
    $times = Get-BoabDerChildren -Bytes $Der -Header $validityHdr
    if ($times.Count -lt 2) { throw 'x509: bad Validity' }
    $notBefore = ConvertFrom-BoabAsn1Time -Bytes $Der -Header $times[0]
    $notAfter = ConvertFrom-BoabAsn1Time -Bytes $Der -Header $times[1]
    $subject = ConvertFrom-BoabX509Name -Bytes $Der -Header $subjectHdr

    Assert-BoabDerTag -Header $spkiHdr -Class 0 -Tag 16 -What 'SubjectPublicKeyInfo'
    $spki = Get-BoabDerChildren -Bytes $Der -Header $spkiHdr
    if ($spki.Count -lt 2) { throw 'x509: bad SubjectPublicKeyInfo' }
    Assert-BoabDerTag -Header $spki[0] -Class 0 -Tag 16 -What 'SPKI AlgorithmIdentifier'
    $pkAlg = Get-BoabDerChildren -Bytes $Der -Header $spki[0]
    if ($pkAlg.Count -lt 1) { throw 'x509: bad SPKI algorithm' }
    $pkOid = Read-BoabDerOid -Bytes $Der -Header $pkAlg[0]
    $pkParamOid = $null
    if ($pkAlg.Count -ge 2 -and $pkAlg[1].Class -eq 0 -and $pkAlg[1].Tag -eq 6) {
        $pkParamOid = Read-BoabDerOid -Bytes $Der -Header $pkAlg[1]
    }
    Assert-BoabDerTag -Header $spki[1] -Class 0 -Tag 3 -What 'subjectPublicKey BIT STRING'
    $bits = Get-BoabDerContent -Bytes $Der -Header $spki[1]
    if ($bits.Length -lt 1) { throw 'x509: empty BIT STRING' }
    $keyData = [byte[]]::new($bits.Length - 1)
    if ($keyData.Length -gt 0) { [Array]::Copy($bits, 1, $keyData, 0, $keyData.Length) }

    $outerAlgChildren = Get-BoabDerChildren -Bytes $Der -Header $outerAlg
    if ($outerAlgChildren.Count -lt 1) { throw 'x509: bad signatureAlgorithm' }
    $sigOid = Read-BoabDerOid -Bytes $Der -Header $outerAlgChildren[0]

    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { $fp = [System.Convert]::ToHexString($sha.ComputeHash($Der)).ToLowerInvariant() } finally { $sha.Dispose() }

    return [pscustomobject]@{
        Subject              = $subject
        Issuer               = $issuer
        SignatureOid         = $sigOid
        PublicKeyOid         = $pkOid
        PublicKeyParamOid    = $pkParamOid
        PublicKeyData        = $keyData
        NotBeforeUnix        = [long]$notBefore
        NotAfterUnix         = [long]$notAfter
        FingerprintSha256    = $fp
    }
}

function Get-BoabCertificateCurveName {
    <# Port of `ec_curve_name`: the named curve of an EC key, else $null. #>
    param([Parameter(Mandatory)] $Cert)
    switch -CaseSensitive ($Cert.PublicKeyParamOid) {
        '1.2.840.10045.3.1.7' { return 'P-256' }
        '1.3.132.0.34' { return 'P-384' }
        '1.3.132.0.35' { return 'P-521' }
        '1.3.132.0.10' { return 'secp256k1' }
        '1.2.840.10045.3.1.1' { return 'P-192' }
        '1.3.132.0.33' { return 'P-224' }
        '1.3.36.3.3.2.8.1.1.7' { return 'brainpoolP256r1' }
        '1.3.36.3.3.2.8.1.1.11' { return 'brainpoolP384r1' }
        '1.3.36.3.3.2.8.1.1.13' { return 'brainpoolP512r1' }
        '1.2.156.10197.1.301' { return 'SM2' }
    }
    $null
}

function Get-BoabCertificateKeyBits {
    <#
    .SYNOPSIS
    Port of `certificate_key_bits`: public key size, or $null when it is not known.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] $Cert)
    $data = [byte[]]$Cert.PublicKeyData
    $integer = {
        param($header)
        Assert-BoabDerTag -Header $header -Class 0 -Tag 2 -What 'INTEGER'
        , [byte[]](Get-BoabDerContent -Bytes $data -Header $header)
    }
    try {
        switch -CaseSensitive ($Cert.PublicKeyOid) {
            '1.3.101.112' { return 256L }
            '1.3.101.113' { return 456L }
            # The second is an RSA key that is only for PSS signatures.
            { $_ -cin '1.2.840.113549.1.1.1', '1.2.840.113549.1.1.10' } {
                $seq = Read-BoabDerHeader -Bytes $data -Offset 0
                Assert-BoabDerTag -Header $seq -Class 0 -Tag 16 -What 'RSAPublicKey'
                $parts = Get-BoabDerChildren -Bytes $data -Header $seq
                $modulus = & $integer $parts[0]
                [void](& $integer $parts[1])
                # A modulus is written with a leading zero byte.
                if ($modulus.Length -gt 1 -and $modulus[0] -lt 0x80) { return [long](8 * ($modulus.Length - 1)) }
            }
            '1.2.840.10040.4.1' {
                $value = & $integer (Read-BoabDerHeader -Bytes $data -Offset 0)
                $zeros = 0
                while ($zeros -lt $value.Length -and $value[$zeros] -eq 0) { $zeros++ }
                if ($zeros -lt $value.Length) { return [long](8 * ($value.Length - $zeros)) }
            }
            '1.2.840.10045.2.1' {
                # The named curve gives the real size; the point is byte-aligned.
                switch -CaseSensitive (Get-BoabCertificateCurveName $Cert) {
                    { $_ -cin 'P-256', 'secp256k1', 'brainpoolP256r1', 'SM2' } { return 256L }
                    { $_ -cin 'P-384', 'brainpoolP384r1' } { return 384L }
                    'P-521' { return 521L }
                    'brainpoolP512r1' { return 512L }
                    'P-192' { return 192L }
                    'P-224' { return 224L }
                }
                if ($data.Length -gt 1) {
                    if ($data[0] -eq 4) { return [long](($data.Length - 1) * 4) }
                    if ($data[0] -in 2, 3) { return [long](($data.Length - 1) * 8) }
                }
            }
        }
    }
    catch { $null = $_ }
    $null
}

function Get-BoabPublicKeyClass {
    <# Port of `classify_public_key_with_curve`: @{ Name; Status; Primitive }. #>
    param([string] $KeyName, $Bits, $Curve)
    $lower = $KeyName.ToLowerInvariant()
    if ($lower -cin 'rsa', 'dsa', 'sm2') { return @{ Name = $lower.ToUpperInvariant(); Status = 'vulnerable'; Primitive = 'signature' } }
    if ($lower -ceq 'ec') {
        $name = if ($Curve -ceq 'SM2') { 'SM2' }
        elseif ($Curve -cmatch '^P-(\d+)$') { "ECDSA-P$($Matches[1])" }
        elseif ($null -ne $Curve) { "ECDSA-$Curve" }
        elseif ($Bits -in 256, 384, 521) { "ECDSA-P$Bits" }
        else { 'ECDSA' }
        return @{ Name = $name; Status = 'vulnerable'; Primitive = 'signature' }
    }
    if ($lower -cin 'ed25519', 'ed448') { return @{ Name = $KeyName; Status = 'vulnerable'; Primitive = 'signature' } }
    if ($lower -cin 'x25519', 'x448') { return @{ Name = $KeyName; Status = 'vulnerable'; Primitive = 'key_agreement' } }
    if (Test-BoabPqcName $KeyName) { return @{ Name = $KeyName; Status = 'resistant'; Primitive = $(if ($lower -cmatch 'ml-?kem') { 'kem' } else { 'signature' }) } }
    @{ Name = $KeyName; Status = 'unknown'; Primitive = 'signature' }
}

function Get-BoabPqcOidName {
    <# Port of `pqc_oid_name`: NIST FIPS 203/204/205 and SP 800-208 identifiers, else $null. #>
    param([string] $Oid)
    switch -CaseSensitive ($Oid) {
        '2.16.840.1.101.3.4.3.17' { return 'ML-DSA-44' }
        '2.16.840.1.101.3.4.3.18' { return 'ML-DSA-65' }
        '2.16.840.1.101.3.4.3.19' { return 'ML-DSA-87' }
        '2.16.840.1.101.3.4.3.20' { return 'SLH-DSA-SHA2-128s' }
        '2.16.840.1.101.3.4.3.21' { return 'SLH-DSA-SHA2-128f' }
        '2.16.840.1.101.3.4.3.22' { return 'SLH-DSA-SHA2-192s' }
        '2.16.840.1.101.3.4.3.23' { return 'SLH-DSA-SHA2-192f' }
        '2.16.840.1.101.3.4.3.24' { return 'SLH-DSA-SHA2-256s' }
        '2.16.840.1.101.3.4.3.25' { return 'SLH-DSA-SHA2-256f' }
        '2.16.840.1.101.3.4.3.26' { return 'SLH-DSA-SHAKE-128s' }
        '2.16.840.1.101.3.4.3.27' { return 'SLH-DSA-SHAKE-128f' }
        '2.16.840.1.101.3.4.3.28' { return 'SLH-DSA-SHAKE-192s' }
        '2.16.840.1.101.3.4.3.29' { return 'SLH-DSA-SHAKE-192f' }
        '2.16.840.1.101.3.4.3.30' { return 'SLH-DSA-SHAKE-256s' }
        '2.16.840.1.101.3.4.3.31' { return 'SLH-DSA-SHAKE-256f' }
        '2.16.840.1.101.3.4.4.1' { return 'ML-KEM-512' }
        '2.16.840.1.101.3.4.4.2' { return 'ML-KEM-768' }
        '2.16.840.1.101.3.4.4.3' { return 'ML-KEM-1024' }
        # RFC 8708 / NIST SP 800-208 stateful hash-based signatures.
        '1.2.840.113549.1.9.16.3.17' { return 'HSS-LMS' }
        '1.3.6.1.5.5.7.6.34' { return 'XMSS' }
    }
    return $null
}

function Get-BoabFriendlySignatureName {
    [CmdletBinding()]
    [OutputType([string])]
    param([string] $Oid)
    switch -CaseSensitive ($Oid) {
        '1.2.840.113549.1.1.2' { return 'md2WithRSAEncryption' }
        '1.2.840.113549.1.1.4' { return 'md5WithRSAEncryption' }
        '1.2.840.113549.1.1.5' { return 'sha1WithRSAEncryption' }
        '1.2.840.113549.1.1.10' { return 'rsassa-pss' }
        '1.2.840.113549.1.1.11' { return 'sha256WithRSAEncryption' }
        '1.2.840.113549.1.1.12' { return 'sha384WithRSAEncryption' }
        '1.2.840.113549.1.1.13' { return 'sha512WithRSAEncryption' }
        '1.2.840.113549.1.1.14' { return 'sha224WithRSAEncryption' }
        '1.2.840.10040.4.3' { return 'dsa-with-SHA1' }
        '2.16.840.1.101.3.4.3.1' { return 'dsa-with-SHA224' }
        '2.16.840.1.101.3.4.3.2' { return 'dsa-with-SHA256' }
        '2.16.840.1.101.3.4.3.3' { return 'dsa-with-SHA384' }
        '2.16.840.1.101.3.4.3.4' { return 'dsa-with-SHA512' }
        '2.16.840.1.101.3.4.3.9' { return 'ecdsa-with-SHA3-224' }
        '2.16.840.1.101.3.4.3.10' { return 'ecdsa-with-SHA3-256' }
        '2.16.840.1.101.3.4.3.11' { return 'ecdsa-with-SHA3-384' }
        '2.16.840.1.101.3.4.3.12' { return 'ecdsa-with-SHA3-512' }
        '2.16.840.1.101.3.4.3.13' { return 'rsassa-pkcs1-v1_5-with-SHA3-224' }
        '2.16.840.1.101.3.4.3.14' { return 'rsassa-pkcs1-v1_5-with-SHA3-256' }
        '2.16.840.1.101.3.4.3.15' { return 'rsassa-pkcs1-v1_5-with-SHA3-384' }
        '2.16.840.1.101.3.4.3.16' { return 'rsassa-pkcs1-v1_5-with-SHA3-512' }
        '1.2.840.10045.4.1' { return 'ecdsa-with-SHA1' }
        '1.2.840.10045.4.3.1' { return 'ecdsa-with-SHA224' }
        '1.2.840.10045.4.3.2' { return 'ecdsa-with-SHA256' }
        '1.2.840.10045.4.3.3' { return 'ecdsa-with-SHA384' }
        '1.2.840.10045.4.3.4' { return 'ecdsa-with-SHA512' }
        '1.3.101.112' { return 'Ed25519' }
        '1.3.101.113' { return 'Ed448' }
        '1.2.156.10197.1.501' { return 'SM2-with-SM3' }
    }
    return (Get-BoabPqcOidName $Oid) ?? $Oid
}

function Get-BoabFriendlyPublicKeyName {
    [CmdletBinding()]
    [OutputType([string])]
    param([string] $Oid)
    switch -CaseSensitive ($Oid) {
        '1.2.840.113549.1.1.1' { return 'RSA' }
        '1.2.840.113549.1.1.10' { return 'RSA' }
        '1.2.840.10040.4.1' { return 'DSA' }
        '1.2.840.10045.2.1' { return 'EC' }
        '1.2.156.10197.1.301' { return 'SM2' }
        '1.3.101.110' { return 'X25519' }
        '1.3.101.111' { return 'X448' }
        '1.3.101.112' { return 'Ed25519' }
        '1.3.101.113' { return 'Ed448' }
    }
    return (Get-BoabPqcOidName $Oid) ?? $Oid
}

function Test-BoabPqcName {
    <# Port of `is_pqc_name`. #>
    param([string] $Name)
    return $Name.ToLowerInvariant() -cmatch 'ml-dsa|mldsa|slh-dsa|slhdsa|ml-kem|mlkem|fn-dsa|fndsa|hss-lms|xmss'
}

function Get-BoabCertificatePqcStatus {
    <# Port of `certificate_pqc_status`: the key and the signature both count. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([string] $SignatureName, [string] $PublicKeyName)
    $classical = {
        param($n)
        -not (Test-BoabPqcName $n) -and ($n -eq 'ec' -or $n.ToLowerInvariant() -cmatch 'sha1|md5|md2|rsa|dsa|ed25519|ed448|x25519|x448|sm2')
    }
    $sigPqc = Test-BoabPqcName $SignatureName
    if ((& $classical $SignatureName) -or ($sigPqc -and (& $classical $PublicKeyName))) { return 'vulnerable' }
    if ($sigPqc -and (Test-BoabPqcName $PublicKeyName)) { return 'resistant' }
    return 'unknown'
}

# ----------------------------------------------------------------------------
# PEM
# ----------------------------------------------------------------------------

function Test-BoabStrictBase64 {
    <# data_encoding::BASE64 rules: padded, canonical trailing bits, no whitespace. #>
    param([string] $Text)
    if (($Text.Length % 4) -ne 0) { return $false }
    if (-not [regex]::IsMatch($Text, '^[A-Za-z0-9+/]*={0,2}$')) { return $false }
    if ($Text.Length -eq 0) { return $true }
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    if ($Text.EndsWith('==')) {
        $v = $alphabet.IndexOf($Text[$Text.Length - 3])
        return (($v -band 0x0f) -eq 0)
    }
    if ($Text.EndsWith('=')) {
        $v = $alphabet.IndexOf($Text[$Text.Length - 2])
        return (($v -band 0x03) -eq 0)
    }
    return $true
}

function Get-BoabPemBlocks {
    <#
    .SYNOPSIS
    Port of x509-parser's `Pem::iter_from_buffer` as cert_store.rs uses it:
    returns @{ Label; Der } for each PEM block, stopping at the first invalid
    block (bad header, missing END line, invalid base64, invalid UTF-8), which
    is returned as @{ Error }.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)] [byte[]] $Bytes)
    $blocks = [System.Collections.Generic.List[object]]::new()
    $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $n = $Bytes.Length
    $state = @{ Pos = 0 }
    # Returns the next line including its '\n', $null at EOF; throws on invalid UTF-8.
    $readLine = {
        if ($state.Pos -ge $n) { return $null }
        $start = $state.Pos
        $end = [Array]::IndexOf($Bytes, [byte]10, $start)
        if ($end -lt 0) { $end = $n - 1 }
        $state.Pos = $end + 1
        return $utf8.GetString($Bytes, $start, $end - $start + 1)
    }
    while ($state.Pos -lt $n) {
        try {
            # Find the BEGIN line.
            $found = $false
            while ($true) {
                $line = & $readLine
                if ($null -eq $line) { break }
                if ($line.StartsWith('-----BEGIN ', [System.StringComparison]::Ordinal)) { $found = $true; break }
            }
            if (-not $found) { break } # MissingHeader: end of iteration
            $v = $line.Split([string[]]@('-----'), [System.StringSplitOptions]::None)
            if ($v.Length -lt 3 -or $v[0].Length -ne 0) { $blocks.Add(@{ Error = 'invalid header' }); break }
            $label = $v[1].Substring(6).Trim()
            $sb = [System.Text.StringBuilder]::new()
            $complete = $false
            while ($true) {
                $l = & $readLine
                if ($null -eq $l) { break }
                if ($l.StartsWith('-----END ', [System.StringComparison]::Ordinal)) { $complete = $true; break }
                [void]$sb.Append($l.TrimEnd())
            }
            if (-not $complete) { $blocks.Add(@{ Error = 'incomplete PEM' }); break }
            $b64 = $sb.ToString()
            if (-not (Test-BoabStrictBase64 -Text $b64)) { $blocks.Add(@{ Error = 'base64 decode error' }); break }
            $blocks.Add(@{ Label = $label; Der = [System.Convert]::FromBase64String($b64) })
        }
        catch {
            $blocks.Add(@{ Error = 'IO error: stream did not contain valid UTF-8' })
            break
        }
    }
    return , $blocks
}

function Get-BoabPkcs7Certificates {
    <#
    .SYNOPSIS
    Port of `pkcs7_certificates`: DER certificates in a PKCS#7 SignedData bundle,
    or $null when the bytes are not one.
    #>
    param([Parameter(Mandatory)] [byte[]] $Bytes)
    try {
        $info = Get-BoabDerChildren -Bytes $Bytes -Header (Read-BoabDerHeader -Bytes $Bytes -Offset 0)
        if ($info.Count -lt 2 -or $info[0].Class -ne 0 -or $info[0].Tag -ne 6) { return $null }
        if ((Read-BoabDerOid -Bytes $Bytes -Header $info[0]) -cne '1.2.840.113549.1.7.2') { return $null }
        $signed = Get-BoabDerChildren -Bytes $Bytes -Header (Get-BoabDerChildren -Bytes $Bytes -Header $info[1])[0]
        $out = [System.Collections.Generic.List[object]]::new()
        if ($signed.Count -gt 3 -and $signed[3].Class -eq 2 -and $signed[3].Tag -eq 0) {
            foreach ($c in (Get-BoabDerChildren -Bytes $Bytes -Header $signed[3])) {
                $out.Add([byte[]]$Bytes[$c.Start..($c.End - 1)])
            }
        }
        return , $out
    }
    catch { return $null }
}

# ----------------------------------------------------------------------------
# PKCS#12
# ----------------------------------------------------------------------------

function Get-BoabBagAttributeDer {
    <# DER of the first value of a bag attribute, or $null (p12-keystore get_bag_attribute). #>
    param($Bag, [string] $Oid)
    foreach ($attr in $Bag.Attributes) {
        if ($attr.Oid.Value -eq $Oid) {
            foreach ($val in $attr.Values) { return , ([byte[]]$val.RawData) }
            return $null
        }
    }
    return $null
}

function Test-BoabPkcs12Pbmac1 {
    <#
    .SYNOPSIS
    Check the PBMAC1 integrity value (RFC 9579) of a PKCS#12 file, which
    Pkcs12Info does not know. $null when the file uses another kind.
    #>
    param([byte[]] $Bytes, [string] $Password)
    $children = { param($Header) , (Get-BoabDerChildren -Bytes $Bytes -Header $Header) }
    $content = { param($Header) , (Get-BoabDerContent -Bytes $Bytes -Header $Header) }
    try {
        $pfx = & $children (Read-BoabDerHeader -Bytes $Bytes -Offset 0)
        if ($pfx.Count -lt 3) { return $null }
        $digestInfo = & $children (& $children $pfx[2])[0]
        $algorithm = & $children $digestInfo[0]
        if ((Read-BoabDerOid -Bytes $Bytes -Header $algorithm[0]) -cne '1.2.840.113549.1.5.14') { return $null }
    }
    catch { return $null }
    $hashOf = {
        param($Header)
        switch (Read-BoabDerOid -Bytes $Bytes -Header (& $children $Header)[0]) {
            '1.2.840.113549.2.7' { 'SHA1' }
            '1.2.840.113549.2.9' { 'SHA256' }
            '1.2.840.113549.2.10' { 'SHA384' }
            '1.2.840.113549.2.11' { 'SHA512' }
            default { throw 'PKCS12: unsupported MAC algorithm' }
        }
    }
    $number = { param($Header) $n = 0L; foreach ($b in (& $content $Header)) { $n = $n * 256 + $b }; $n }
    $parameters = & $children $algorithm[1]
    # PBKDF2 settings: salt, rounds, the key length, then the hash.
    $kdf = & $children (& $children $parameters[0])[1]
    $rounds = & $number $kdf[1]
    if ($rounds -lt 1 -or $rounds -gt 1000000) { throw 'PKCS12: unreasonable iteration count' }
    $kdfHash = if ($kdf.Count -gt 3) { & $hashOf $kdf[3] } else { 'SHA1' }
    $key = [System.Security.Cryptography.Rfc2898DeriveBytes]::Pbkdf2([System.Text.Encoding]::UTF8.GetBytes($Password), (& $content $kdf[0]), [int]$rounds, [System.Security.Cryptography.HashAlgorithmName]::new($kdfHash), [int](& $number $kdf[2]))
    $safe = & $content (& $children (& $children $pfx[1])[1])[0]
    $mac = [System.Security.Cryptography.IncrementalHash]::CreateHMAC([System.Security.Cryptography.HashAlgorithmName]::new((& $hashOf $parameters[1])), $key)
    try {
        $mac.AppendData($safe)
        return Test-BoabBytesEqual $mac.GetHashAndReset() (& $content $digestInfo[1])
    }
    finally { $mac.Dispose() }
}

function Get-BoabPkcs12Entries {
    <#
    .SYNOPSIS
    Contents of a PKCS#12 file: @{ MacVerified; Certificates; Entries }, each entry
    @{ Alias; Type; Certificates } with the entry's own certificate first. Port of
    src/scanners/pkcs12.rs. MacVerified is $null when the file has no integrity
    check. Throws when that check fails, or on any other problem. A key is told
    apart by its bag and its labels, so its encrypted bytes are never decrypted.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [byte[]] $Bytes,
        [AllowNull()] [string] $Password
    )
    if ($null -eq $Password) { $Password = '' }
    $consumed = 0
    $info = [System.Security.Cryptography.Pkcs.Pkcs12Info]::Decode([System.ReadOnlyMemory[byte]]::new($Bytes), [ref]$consumed, $false)
    $macVerified = $null
    if ($info.IntegrityMode -eq [System.Security.Cryptography.Pkcs.Pkcs12IntegrityMode]::Password) {
        $macVerified = Test-BoabPkcs12Pbmac1 -Bytes $Bytes -Password $Password
        if ($null -eq $macVerified) { $macVerified = $info.VerifyMac($Password) }
        if (-not $macVerified) { throw 'PKCS12 MAC verification failed' }
    }

    $certs = [System.Collections.Generic.List[object]]::new()
    $privateKeys = [System.Collections.Generic.List[object]]::new()
    $secretKeys = [System.Collections.Generic.List[object]]::new()
    $pending = [System.Collections.Generic.Queue[object]]::new()
    foreach ($contents in $info.AuthenticatedSafe) { $pending.Enqueue($contents) }
    while ($pending.Count) {
        $sc = $pending.Dequeue()
        switch ($sc.ConfidentialityMode) {
            ([System.Security.Cryptography.Pkcs.Pkcs12ConfidentialityMode]::None) { }
            ([System.Security.Cryptography.Pkcs.Pkcs12ConfidentialityMode]::Password) { $sc.Decrypt($Password) }
            default { throw 'PKCS12: unsupported content type' }
        }
        foreach ($bag in $sc.GetBags()) {
            $labels = @{ Name = $null; KeyId = $null; Trusted = $false }
            $lk = Get-BoabBagAttributeDer -Bag $bag -Oid '1.2.840.113549.1.9.21'
            if ($null -ne $lk) { $labels.KeyId = [System.Convert]::ToHexString((Get-BoabDerContent -Bytes $lk -Header (Read-BoabDerHeader -Bytes $lk -Offset 0))).ToLowerInvariant() }
            $fn = Get-BoabBagAttributeDer -Bag $bag -Oid '1.2.840.113549.1.9.20'
            if ($null -ne $fn) { $labels.Name = [System.Text.Encoding]::BigEndianUnicode.GetString((Get-BoabDerContent -Bytes $fn -Header (Read-BoabDerHeader -Bytes $fn -Offset 0))) }
            # Java marks the certificates it trusts with this.
            $labels.Trusted = $null -ne (Get-BoabBagAttributeDer -Bag $bag -Oid '2.16.840.1.113894.746875.1.1')

            if ($bag -is [System.Security.Cryptography.Pkcs.Pkcs12CertBag]) {
                if (-not $bag.IsX509Certificate) { continue }
                $labels.Der = [byte[]]$bag.GetCertificate().RawData
                $parsed = ConvertFrom-BoabX509Der -Der $labels.Der
                $labels.Subject = $parsed.Subject
                $labels.Issuer = $parsed.Issuer
                $certs.Add($labels)
            }
            elseif ($bag -is [System.Security.Cryptography.Pkcs.Pkcs12ShroudedKeyBag] -or $bag -is [System.Security.Cryptography.Pkcs.Pkcs12KeyBag]) { $privateKeys.Add($labels) }
            elseif ($bag -is [System.Security.Cryptography.Pkcs.Pkcs12SecretBag]) { $secretKeys.Add($labels) }
            elseif ($bag -is [System.Security.Cryptography.Pkcs.Pkcs12SafeContentsBag]) { $pending.Enqueue($bag.SafeContents) }
        }
    }

    $entries = [System.Collections.Generic.SortedDictionary[string, object]]::new([System.StringComparer]::Ordinal)
    $add = {
        param([string] $Alias, [string] $Type, $Chain)
        # Two entries can have one name.
        $unique = $Alias
        for ($count = 2; $entries.ContainsKey($unique); $count++) { $unique = "$Alias#$count" }
        $ders = [System.Collections.Generic.List[byte[]]]::new()
        foreach ($c in $Chain) { $ders.Add($c.Der) }
        $entries[$unique] = @{ Alias = $unique; Type = $Type; Certificates = $ders }
    }
    # Join each key with its certificate by their shared ID, and that one with its issuers.
    foreach ($key in $privateKeys) {
        $own = $null
        foreach ($c in $certs) { if ($null -ne $c.KeyId -and $c.KeyId -ceq $key.KeyId) { $own = $c; break } }
        $chain = [System.Collections.Generic.List[object]]::new()
        $next = $own
        while ($null -ne $next -and -not $chain.Contains($next)) {
            $chain.Add($next)
            $last = $next
            $next = $null
            if ($last.Subject -cne $last.Issuer) {
                foreach ($c in $certs) { if ($c.Subject -ceq $last.Issuer -and -not $c.Trusted) { $next = $c; break } }
            }
        }
        $alias = if ($null -ne $key.Name) { $key.Name } elseif ($own) { $own.Subject } elseif ($null -ne $key.KeyId) { $key.KeyId } else { 'unnamed' }
        & $add $alias 'private_key' $chain
    }
    foreach ($c in $certs) {
        if ($c.Trusted -and $null -eq $c.KeyId) { & $add $(if ($null -ne $c.Name) { $c.Name } else { $c.Subject }) 'trusted_certificate' @(, $c) }
    }
    foreach ($key in $secretKeys) {
        & $add $(if ($null -ne $key.Name) { $key.Name } elseif ($null -ne $key.KeyId) { $key.KeyId } else { 'unnamed' }) 'secret_key' @()
    }
    $all = [System.Collections.Generic.List[byte[]]]::new()
    foreach ($c in $certs) { $all.Add($c.Der) }
    @{ MacVerified = $macVerified; Certificates = $all; Entries = @($entries.Values) }
}

# ----------------------------------------------------------------------------
# Certificate store scanner
# ----------------------------------------------------------------------------

function New-BoabCertificateFinding {
    <#
    .SYNOPSIS
    Finding for one certificate, shared by the TLS and certificate store scanners.
    -Target is the endpoint or file it came from. Throws if -Der is not a certificate.
    #>
    param([string] $ScanId, [string] $Target, [byte[]] $Der)
    $c = ConvertFrom-BoabX509Der -Der $Der
    $sigName = Get-BoabFriendlySignatureName -Oid $c.SignatureOid
    $pkName = Get-BoabFriendlyPublicKeyName -Oid $c.PublicKeyOid
    $evidence = [ordered]@{
        kind                     = 'tls_certificate'
        target                   = $Target
        subject                  = $c.Subject
        issuer                   = $c.Issuer
        signature_algorithm      = $sigName
        signature_algorithm_oid  = $c.SignatureOid
        public_key_algorithm     = $pkName
        public_key_algorithm_oid = $c.PublicKeyOid
        public_key_bits          = Get-BoabCertificateKeyBits -Cert $c
        not_before_unix          = [long]$c.NotBeforeUnix
        not_after_unix           = [long]$c.NotAfterUnix
        fingerprint_sha256       = $c.FingerprintSha256
        pqc_status               = Get-BoabCertificatePqcStatus -SignatureName $sigName -PublicKeyName $pkName
    }
    $curve = Get-BoabCertificateCurveName -Cert $c
    if ($null -ne $curve -and $curve -cnotin 'P-256', 'P-384', 'P-521') { $evidence['public_key_curve'] = $curve }
    return New-BoabFinding -ScanId $ScanId -SourceType 'cert_subject' -SourceLocation "$Target|$($c.Subject)" -Evidence $evidence -Confidence 'high'
}

function New-BoabKeystorePlaceholder {
    param([string] $ScanId, [string] $FileDisplay, [string] $Kind)
    $evidence = [ordered]@{
        kind       = 'cert_or_keystore_file'
        store_type = $Kind
    }
    return New-BoabFinding -ScanId $ScanId -SourceType 'file' -SourceLocation $FileDisplay -Evidence $evidence -Confidence 'low'
}

function Add-BoabKeystoreFindings {
    <#
    .SYNOPSIS
    Certificates of a keystore, then one `keystore_entry` per alias. Port of
    `keystore_entry_finding`. The leaf certificate gives the algorithm and size. A
    secret key has no certificate and its type is inside the sealed bytes, so its
    algorithm is unknown.
    #>
    param([System.Collections.Generic.List[object]] $Findings, [string] $ScanId, [string] $FileDisplay, [string] $HostLabel, [string] $StoreType, $IntegrityVerified, [object[]] $Entries, [System.Collections.Generic.List[byte[]]] $Certificates)
    # When the store lists its certificates, each is recorded once, before the entries.
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($der in $Certificates) {
        if ($seen.Add([System.Convert]::ToBase64String($der))) { $Findings.Add((New-BoabCertificateFinding -ScanId $ScanId -Target $FileDisplay -Der $der)) }
    }
    foreach ($entry in $Entries) {
        foreach ($der in $entry.Certificates) {
            if ($null -ne $Certificates) { break }
            # An unreadable certificate is still counted by the entry below.
            try { $Findings.Add((New-BoabCertificateFinding -ScanId $ScanId -Target $FileDisplay -Der $der)) } catch { $null = $_ }
        }
        $extra = [ordered]@{
            store_type         = $StoreType
            alias              = $entry.Alias
            entry_type         = $entry.Type
            chain_length       = [long]$entry.Certificates.Count
            integrity_verified = $IntegrityVerified
        }
        if ($null -ne $entry['SealAlgorithm']) { $extra['seal_algorithm'] = $entry.SealAlgorithm }
        $class = @{ Name = 'unknown'; Status = 'unknown'; Primitive = $null }
        $bits = $null
        $leaf = $null
        if ($entry.Certificates.Count -gt 0) { try { $leaf = ConvertFrom-BoabX509Der -Der $entry.Certificates[0] } catch { $null = $_ } }
        if ($null -ne $leaf) {
            $keyName = Get-BoabFriendlyPublicKeyName -Oid $leaf.PublicKeyOid
            $bits = Get-BoabCertificateKeyBits -Cert $leaf
            $curve = Get-BoabCertificateCurveName -Cert $leaf
            $class = Get-BoabPublicKeyClass -KeyName $keyName -Bits $bits -Curve $curve
            $extra['public_key_algorithm'] = $keyName
            $extra['public_key_algorithm_oid'] = $leaf.PublicKeyOid
            if ($null -ne $curve -and $curve -cnotin 'P-256', 'P-384', 'P-521') { $extra['public_key_curve'] = $curve }
            $extra['signature_algorithm'] = Get-BoabFriendlySignatureName -Oid $leaf.SignatureOid
            $extra['subject'] = $leaf.Subject
            $extra['issuer'] = $leaf.Issuer
            $extra['not_before_unix'] = $leaf.NotBeforeUnix
            $extra['not_after_unix'] = $leaf.NotAfterUnix
            $extra['certificate_sha256'] = $leaf.FingerprintSha256
        }
        $asset = New-BoabHostAssetFinding -ScanId $ScanId -SourceType 'file' -Kind 'keystore_entry' -HostLabel $HostLabel -Location $FileDisplay -AssetName "$FileDisplay|$($entry.Alias)" `
            -Algorithm $class.Name -Status $class.Status -Primitive $class.Primitive -Bits $bits -Extra $extra
        $Findings.Add($asset)
    }
}

function Read-BoabBoundedBytes {
    param([string] $Path, [long] $MaxBytes)
    if ([System.IO.FileInfo]::new($Path).Length -gt $MaxBytes) { throw "$Path exceeds maximum size of $MaxBytes bytes" }
    , [System.IO.File]::ReadAllBytes($Path)
}

function Get-BoabCertFileFindings {
    <# Port of `parse_cert_file`. Throws on unreadable or unparseable files (the caller skips them). #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [string] $ScanId,
        [Parameter(Mandatory)] [string] $File,
        [Parameter(Mandatory)] [string] $Extension,
        [AllowNull()] $Password,
        [string] $HostLabel,
        # Set to a reason when the file could only be read in part.
        [ref] $Problem = ([ref]$null)
    )
    $display = Get-BoabPathDisplay -Path $File
    $out = [System.Collections.Generic.List[object]]::new()
    $bytes = Read-BoabBoundedBytes -Path $File -MaxBytes 33554432
    $keystore = @{ Findings = $out; ScanId = $ScanId; FileDisplay = $display; HostLabel = $HostLabel }
    switch -CaseSensitive ($Extension) {
        { $_ -in 'pem', 'crt', 'cer', 'p7b' } {
            # Port of `parse_pem_or_der`. Keys, requests and parameters are ignored.
            $isPem = [System.Text.Encoding]::Latin1.GetString($bytes).Contains('-----BEGIN ', [System.StringComparison]::Ordinal)
            $blocks = if ($isPem) { Get-BoabPemBlocks -Bytes $bytes } else { @() }
            $i = 0
            foreach ($block in $blocks) {
                $i++
                if ($block.Contains('Error')) { $Problem.Value = "PEM block ${i}: $($block.Error)"; break }
                $ders = @()
                if ($block.Label -cin 'CERTIFICATE', 'X509 CERTIFICATE', 'TRUSTED CERTIFICATE') { $ders = @(, $block.Der) }
                elseif ($block.Label -cin 'PKCS7', 'PKCS #7 SIGNED DATA', 'CMS') {
                    $ders = Get-BoabPkcs7Certificates -Bytes $block.Der
                    if ($null -eq $ders) { $Problem.Value = "PEM block $i ($($block.Label)): x509 parse"; continue }
                }
                foreach ($der in $ders) {
                    try { $out.Add((New-BoabCertificateFinding -ScanId $ScanId -Target $display -Der $der)) }
                    catch { $Problem.Value = "PEM block $i ($($block.Label)): x509 parse" }
                }
            }
            if (-not $isPem) {
                $ders = if ($bytes.Length) { Get-BoabPkcs7Certificates -Bytes $bytes }
                if ($null -eq $ders) { $ders = @(, $bytes) }
                foreach ($der in $ders) {
                    try { $out.Add((New-BoabCertificateFinding -ScanId $ScanId -Target $display -Der $der)) }
                    catch { $Problem.Value = 'x509 parse' }
                }
            }
            break
        }
        'der' {
            try { $out.Add((New-BoabCertificateFinding -ScanId $ScanId -Target $display -Der $bytes)) } catch { $Problem.Value = 'x509 parse' }
            break
        }
        { $_ -in 'p12', 'pfx' } {
            try { $store = Get-BoabPkcs12Entries -Bytes $bytes -Password $Password }
            catch {
                $Problem.Value = 'not a readable PKCS#12 store (wrong or missing password, or damaged file)'
                break
            }
            Add-BoabKeystoreFindings @keystore -StoreType 'PKCS12' -IntegrityVerified $store.MacVerified -Entries $store.Entries -Certificates $store.Certificates
            break
        }
        { $_ -in 'jks', 'jceks' } {
            $java = Test-BoabJavaKeystore $bytes
            try {
                # Java 9+ writes PKCS#12 into .jks files.
                $store = if ($java) { Read-BoabJavaKeystore -Bytes $bytes -Password $Password } else { Get-BoabPkcs12Entries -Bytes $bytes -Password $Password }
            }
            catch { $store = $null }
            if ($null -ne $store -and $java) {
                if ($store.IntegrityVerified -eq $false) { Write-Warning "keystore integrity check failed for $display (wrong password or tampered file); entries listed unverified" }
                Add-BoabKeystoreFindings @keystore -StoreType $store.StoreType -IntegrityVerified $store.IntegrityVerified -Entries $store.Entries
            }
            elseif ($null -ne $store) {
                Add-BoabKeystoreFindings @keystore -StoreType 'PKCS12' -IntegrityVerified $store.MacVerified -Entries $store.Entries -Certificates $store.Certificates
            }
            else {
                # Listed, so an unreadable store still shows up in the inventory.
                $out.Add((New-BoabKeystorePlaceholder -ScanId $ScanId -FileDisplay $display -Kind 'JKS (could not be parsed; convert to PKCS12 with keytool)'))
            }
            break
        }
    }
    return , $out
}

# Text files that can hold certificates among other settings: Kubernetes manifests
# and kubeconfigs, Terraform files and state, and OpenVPN profiles.
$script:BoabCertTextExtensions = @('yaml', 'yml', 'json', 'conf', 'kubeconfig', 'tf', 'tfstate', 'ovpn')

# Start of a certificate in PEM, and the same text in base64, which is how
# Kubernetes stores it. Nothing else is decoded, and so no private key is.
$script:BoabPemStart = '-----BEGIN '
$script:BoabPemStartBase64 = 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t'
# JSON escapes a new line, twice in kubectl.kubernetes.io/last-applied-configuration.
$script:BoabPemBlock = [regex]::new('-----BEGIN (?:X509 )?CERTIFICATE-----((?:[A-Za-z0-9+/= \t\r\n]|\\+[nr])*)-----END |(' + $script:BoabPemStartBase64 + '[A-Za-z0-9+/]+=*)', 'CultureInvariant')

function Get-BoabTextCertificateDers {
    <# DER of each PEM certificate in -Text, also inside base64 that starts as one. #>
    param([string] $Text, [switch] $Nested)
    foreach ($found in $script:BoabPemBlock.Matches($Text)) {
        $isPem = $found.Groups[1].Success
        if (-not $isPem -and $Nested) { continue }
        $base64 = if ($isPem) { $found.Groups[1].Value -creplace '\\+[nr]|\s', '' } else { $found.Groups[2].Value }
        try { $decoded = [System.Convert]::FromBase64String($base64) } catch { continue }
        if ($isPem) { , $decoded }
        else { Get-BoabTextCertificateDers -Text ([System.Text.Encoding]::Latin1.GetString($decoded)) -Nested }
    }
}

function Get-BoabTextCertificateFindings {
    <#
    Port of `certificates_in_text`: certificates inside a text file, each once. A
    block that is not a real certificate is likely to be an example, so it is not
    an error.
    #>
    param([string] $ScanId, [string] $File)
    $out = [System.Collections.Generic.List[object]]::new()
    $bytes = Read-BoabBoundedBytes -Path $File -MaxBytes 33554432
    $encoding = if ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { [System.Text.Encoding]::Unicode }
        elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) { [System.Text.Encoding]::BigEndianUnicode }
        else { [System.Text.Encoding]::Latin1 }
    $text = $encoding.GetString($bytes)
    if (-not ($text.Contains($script:BoabPemStart, 'Ordinal') -or $text.Contains($script:BoabPemStartBase64, 'Ordinal'))) { return , $out }
    $seen = [System.Collections.Generic.HashSet[string]]::new()
    foreach ($der in @(Get-BoabTextCertificateDers -Text $text)) {
        if (-not $seen.Add([System.Convert]::ToBase64String($der))) { continue }
        try { $out.Add((New-BoabCertificateFinding -ScanId $ScanId -Target (Get-BoabPathDisplay -Path $File) -Der $der)) }
        catch { Write-Debug "not a certificate in ${File}: $($_.Exception.Message)" }
    }
    return , $out
}

function Invoke-BoabCertStoreScan {
    <#
    .SYNOPSIS
    Scan a directory (or single file) for certificates and keystores. Port of
    `boab::scanners::cert_store::scan_path`.
    .DESCRIPTION
    Returns one Scan. Looks at *.pem, *.crt, *.cer, *.der, *.p7b, *.p12, *.pfx, *.jks and
    *.jceks (case-insensitive extension), and for certificates inside Kubernetes,
    Terraform and OpenVPN text files, skipping hidden entries. `.gitignore` files
    are not honoured; `.ignore` files, `.git/info/exclude` and the global git
    excludes file are (as with the Rust WalkBuilder settings).
    .PARAMETER PasswordFile
    File whose trimmed contents are the keystore password (CertStoreOptions.password_file).
    .PARAMETER HostLabel
    Host recorded on keystore entries. Defaults to this machine's name.
    .PARAMETER Name
    Scan name. Defaults to "certs:<canonical path>".
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)] [string] $Path,
        [string] $PasswordFile,
        [string] $Name,
        [string] $HostLabel
    )
    try {
        $root = Resolve-BoabScanCanonicalPath -Path $Path
    }
    catch {
        throw "could not resolve cert store path ${Path}: $($_.Exception.Message)"
    }
    $display = Get-BoabPathDisplay -Path $root
    $scanName = if ($PSBoundParameters.ContainsKey('Name') -and $null -ne $Name) { $Name } else { "certs:$display" }
    $scan = New-BoabScan -Name $scanName -ScanType 'certificate_store' -Target $display
    $scan.status = 'running'
    $hasPasswordFile = $PSBoundParameters.ContainsKey('PasswordFile') -and -not [string]::IsNullOrEmpty($PasswordFile)
    $scan.config = [ordered]@{
        password_provided = [bool]$hasPasswordFile
    }

    $password = $null
    if ($hasPasswordFile) {
        if (-not $IsWindows -and [System.IO.File]::Exists($PasswordFile)) {
            $mode = [int][System.IO.File]::GetUnixFileMode($PasswordFile)
            if ($mode -band 0x3F) { Write-Warning ('password file {0} has permissive mode 0{1}; recommend `chmod 600`' -f $PasswordFile, [System.Convert]::ToString($mode -band 0x1FF, 8).PadLeft(3, '0')) }
        }
        try {
            if ([System.IO.FileInfo]::new($PasswordFile).Length -gt 65536) { throw "$PasswordFile exceeds maximum size of 65536 bytes" }
            $password = (Read-BoabTextFile -Path $PasswordFile).Trim()
        }
        catch { throw "could not read password file ${PasswordFile}: $(Get-BoabErrorMessage $_)" }
    }

    $options = @{
        Hidden     = $true
        DotIgnore  = $true
        GitIgnore  = $false
        GitExclude = $true
        GitGlobal  = $true
        Parents    = $true
        Overrides  = $null
    }
    $supported = @('pem', 'crt', 'cer', 'der', 'p7b', 'p12', 'pfx', 'jks', 'jceks')
    $files = [System.Collections.Generic.List[string]]::new()
    Invoke-BoabFileWalk -Root $root -Options $options -Visit {
        param($file)
        $ext = "$(Get-BoabScanPathExtension -Path $file)".ToLowerInvariant()
        if ($supported -ccontains $ext -or $script:BoabCertTextExtensions -ccontains $ext -or $file -ceq $root) { $files.Add($file) }
    }
    # Sorted by path component, so the same tree always gives the same scan.
    $keys = [string[]]@($files | ForEach-Object { $_.Replace([System.IO.Path]::DirectorySeparatorChar, [char]0) })
    $ordered = $files.ToArray()
    [Array]::Sort($keys, $ordered, [System.StringComparer]::Ordinal)

    $label = if ([string]::IsNullOrEmpty($HostLabel)) { Get-BoabLocalHostLabel } else { $HostLabel }
    $errors = [System.Collections.Generic.List[string]]::new()
    foreach ($file in $ordered) {
        $problem = $null
        $ext = "$(Get-BoabScanPathExtension -Path $file)".ToLowerInvariant()
        if ($supported -cnotcontains $ext) {
            try { $scan.findings.AddRange((Get-BoabTextCertificateFindings -ScanId $scan.id -File $file)) }
            catch {
                # Most text files hold no certificate, so one that cannot be read says
                # nothing, unless it was named.
                if ($file -ceq $root) { $errors.Add("$(Get-BoabPathDisplay -Path $file): $(Get-BoabErrorMessage $_)") }
            }
            continue
        }
        try { $scan.findings.AddRange((Get-BoabCertFileFindings -ScanId $scan.id -File $file -Extension $ext -Password $password -HostLabel $label -Problem ([ref]$problem))) }
        catch { $problem = Get-BoabErrorMessage $_ }
        if ($problem) { $errors.Add("$(Get-BoabPathDisplay -Path $file): $problem") }
    }
    if ($options['walk_failed']) { $errors.Add('directory walk encountered unreadable entries') }
    if ($errors.Count -gt 0) {
        foreach ($e in $errors) { Write-Warning "certificate collection error: $e" }
        $scan.error_message = if ($errors.Count -eq 1) { "incomplete certificate collection: $($errors[0])" }
        else { "incomplete certificate collection ($($errors.Count) errors; first: $($errors[0]))" }
        $scan.config['collection_errors'] = $errors.ToArray()
    }
    if (-not [string]::IsNullOrEmpty($HostLabel)) { $scan.config['host'] = $HostLabel }
    $scan.status = 'completed'
    $scan.completed_at = Get-BoabUtcNow
    return $scan
}
