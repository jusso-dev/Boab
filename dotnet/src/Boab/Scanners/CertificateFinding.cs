using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>Evidence for one X.509 certificate, shared by the TLS and certificate store scanners.</summary>
internal static class CertificateFinding
{
    /// <summary>What Boab records about a certificate, in the Rust edition's spelling.</summary>
    public sealed record Details(string Subject, string Issuer, string Signature, string SignatureOid, string Key, string KeyOid, int? KeyBits, string? Curve, long NotBefore, long NotAfter, string Sha256)
    {
        /// <summary>The curve, when it is outside the standard P-256, P-384 and P-521.</summary>
        public string? NonNistCurve => Curve is "P-256" or "P-384" or "P-521" ? null : Curve;
    }

    public static (string Subject, string Issuer) Names(X509Certificate2 cert) => (Name(cert.SubjectName.RawData), Name(cert.IssuerName.RawData));

    public static Details Read(X509Certificate2 cert, byte[] der)
    {
        var signatureOid = cert.SignatureAlgorithm.Value ?? "unknown";
        var keyOid = cert.PublicKey.Oid.Value ?? "unknown";
        var curve = Curve(cert);
        return new Details(
            Name(cert.SubjectName.RawData), Name(cert.IssuerName.RawData),
            CertificateAlgorithms.SignatureName(signatureOid), signatureOid,
            CertificateAlgorithms.KeyName(keyOid), keyOid,
            KeyBits(cert, keyOid, curve), curve,
            new DateTimeOffset(cert.NotBefore.ToUniversalTime()).ToUnixTimeSeconds(),
            new DateTimeOffset(cert.NotAfter.ToUniversalTime()).ToUnixTimeSeconds(),
            BoabWorkspace.Sha256Hex(der));
    }

    /// <param name="target">The endpoint or file the certificate came from.</param>
    public static Finding Create(Guid scanId, string target, X509Certificate2 cert, byte[] der)
    {
        var d = Read(cert, der);
        var evidence = new JsonObject
        {
            ["kind"] = "tls_certificate",
            ["target"] = target,
            ["subject"] = d.Subject,
            ["issuer"] = d.Issuer,
            ["signature_algorithm"] = d.Signature,
            ["signature_algorithm_oid"] = d.SignatureOid,
            ["public_key_algorithm"] = d.Key,
            ["public_key_algorithm_oid"] = d.KeyOid,
            ["public_key_bits"] = d.KeyBits,
            ["not_before_unix"] = d.NotBefore,
            ["not_after_unix"] = d.NotAfter,
            ["fingerprint_sha256"] = d.Sha256,
            ["pqc_status"] = CertificateAlgorithms.Status(d.Signature, d.Key).WireName()
        };
        if (d.NonNistCurve is { } curve) evidence["public_key_curve"] = curve;
        return new Finding
        {
            ScanId = scanId,
            SourceType = SourceType.CertSubject,
            SourceLocation = $"{target}|{d.Subject}",
            Evidence = evidence,
            Confidence = Confidence.High
        };
    }

    private static string? Curve(X509Certificate2 cert)
    {
        if (cert.PublicKey.Oid.Value != "1.2.840.10045.2.1" || cert.PublicKey.EncodedParameters is not { } parameters) return null;
        try
        {
            return AsnDecoder.ReadObjectIdentifier(parameters.RawData, AsnEncodingRules.BER, out _) switch
            {
                "1.2.840.10045.3.1.7" => "P-256",
                "1.3.132.0.34" => "P-384",
                "1.3.132.0.35" => "P-521",
                var oid => CertificateAlgorithms.NonNistCurveName(oid)
            };
        }
        catch (AsnContentException) { return null; } // explicit curve parameters
    }

    private static int? KeyBits(X509Certificate2 cert, string keyOid, string? curve)
    {
        try
        {
            return keyOid switch
            {
                "1.3.101.112" => 256,
                "1.3.101.113" => 456,
                "1.2.840.10045.2.1" => curve switch
                {
                    "P-256" or "secp256k1" or "brainpoolP256r1" or "SM2" => 256,
                    "P-384" or "brainpoolP384r1" => 384,
                    "P-521" => 521,
                    "brainpoolP512r1" => 512,
                    "P-192" => 192,
                    "P-224" => 224,
                    // An uncompressed point is 0x04 and two coordinates.
                    _ => cert.PublicKey.EncodedKeyValue?.RawData is [4, ..] point ? (point.Length - 1) / 2 * 8 : null
                },
                // Read directly, because macOS has no DSA support. The public value is as long as the prime.
                "1.2.840.10040.4.1" => AsnDecoder.ReadIntegerBytes(cert.PublicKey.EncodedKeyValue.RawData, AsnEncodingRules.BER, out _).TrimStart((byte)0).Length * 8,
                // An RSA key that is only for PSS signatures. .NET does not read it as RSA.
                "1.2.840.113549.1.1.10" => new AsnReader(cert.PublicKey.EncodedKeyValue.RawData, AsnEncodingRules.BER).ReadSequence().ReadIntegerBytes().Span.TrimStart((byte)0).Length * 8,
                _ => cert.GetRSAPublicKey()?.KeySize
            };
        }
        catch (Exception ex) when (ex is CryptographicException or AsnContentException or PlatformNotSupportedException or NotSupportedException) { return null; }
    }

    /// <summary>
    /// A distinguished name in certificate order: `CN=a, O=b`, with ` + ` inside a multi-valued part.
    /// .NET's own text reverses the order and differs between platforms.
    /// </summary>
    public static string Name(byte[] der)
    {
        try
        {
            var parts = new List<string>();
            var names = new AsnReader(der, AsnEncodingRules.BER).ReadSequence();
            while (names.HasData)
            {
                var set = names.ReadSetOf(skipSortOrderValidation: true);
                var values = new List<string>();
                while (set.HasData)
                {
                    var pair = set.ReadSequence();
                    var type = pair.ReadObjectIdentifier();
                    values.Add($"{AttributeName(type)}={AttributeValue(pair)}");
                }
                parts.Add(string.Join(" + ", values));
            }
            return string.Join(", ", parts);
        }
        catch (Exception ex) when (ex is AsnContentException or System.Text.DecoderFallbackException) { return "<X509Error: Invalid X.509 name>"; }
    }

    private static string AttributeName(string oid) => oid switch
    {
        "2.5.4.3" => "CN",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "0.9.2342.19200300.100.1.25" => "DC",
        "1.2.840.113549.1.9.1" => "Email",
        "1.2.840.113549.1.9.2" => "unstructuredName",
        "2.5.4.4" => "surname",
        "2.5.4.5" => "serialNumber",
        "2.5.4.9" => "streetAddress",
        "2.5.4.12" => "title",
        "2.5.4.13" => "description",
        "2.5.4.15" => "businessCategory",
        "2.5.4.16" => "postalAddress",
        "2.5.4.17" => "postalCode",
        "2.5.4.41" => "name",
        "2.5.4.42" => "givenName",
        "2.5.4.43" => "initials",
        "2.5.4.44" => "generationQualifier",
        "2.5.4.45" => "uniqueIdentifier",
        "2.5.4.46" => "dnQualifier",
        _ => $"OID({oid})"
    };

    private static string AttributeValue(AsnReader pair)
    {
        var tag = pair.PeekTag();
        var content = pair.PeekContentBytes().ToArray();
        return (UniversalTagNumber)tag.TagValue switch
        {
            UniversalTagNumber.BMPString => System.Text.Encoding.BigEndianUnicode.GetString(content),
            UniversalTagNumber.UTF8String or UniversalTagNumber.PrintableString or UniversalTagNumber.IA5String or UniversalTagNumber.T61String
                or UniversalTagNumber.NumericString or UniversalTagNumber.VisibleString or UniversalTagNumber.GeneralString
                or UniversalTagNumber.GraphicString or UniversalTagNumber.VideotexString or UniversalTagNumber.ObjectDescriptor
                => new System.Text.UTF8Encoding(false, throwOnInvalidBytes: true).GetString(content),
            _ => Convert.ToHexString(content)
        };
    }
}
