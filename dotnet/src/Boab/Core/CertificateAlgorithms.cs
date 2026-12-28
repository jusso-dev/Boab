using Boab.Models;

namespace Boab.Core;

/// <summary>
/// Certificate algorithm names and PQC status by OID, matching Rust `src/scanners/mod.rs`. The names
/// .NET supplies differ between platforms ("sha256RSA", raw OIDs), so they are never stored.
/// </summary>
public static class CertificateAlgorithms
{
    private static readonly Dictionary<string, string> Pqc = new(StringComparer.Ordinal)
    {
        ["2.16.840.1.101.3.4.3.17"] = "ML-DSA-44", ["2.16.840.1.101.3.4.3.18"] = "ML-DSA-65", ["2.16.840.1.101.3.4.3.19"] = "ML-DSA-87",
        ["2.16.840.1.101.3.4.3.20"] = "SLH-DSA-SHA2-128s", ["2.16.840.1.101.3.4.3.21"] = "SLH-DSA-SHA2-128f",
        ["2.16.840.1.101.3.4.3.22"] = "SLH-DSA-SHA2-192s", ["2.16.840.1.101.3.4.3.23"] = "SLH-DSA-SHA2-192f",
        ["2.16.840.1.101.3.4.3.24"] = "SLH-DSA-SHA2-256s", ["2.16.840.1.101.3.4.3.25"] = "SLH-DSA-SHA2-256f",
        ["2.16.840.1.101.3.4.3.26"] = "SLH-DSA-SHAKE-128s", ["2.16.840.1.101.3.4.3.27"] = "SLH-DSA-SHAKE-128f",
        ["2.16.840.1.101.3.4.3.28"] = "SLH-DSA-SHAKE-192s", ["2.16.840.1.101.3.4.3.29"] = "SLH-DSA-SHAKE-192f",
        ["2.16.840.1.101.3.4.3.30"] = "SLH-DSA-SHAKE-256s", ["2.16.840.1.101.3.4.3.31"] = "SLH-DSA-SHAKE-256f",
        ["2.16.840.1.101.3.4.4.1"] = "ML-KEM-512", ["2.16.840.1.101.3.4.4.2"] = "ML-KEM-768", ["2.16.840.1.101.3.4.4.3"] = "ML-KEM-1024",
        ["1.2.840.113549.1.9.16.3.17"] = "HSS-LMS", ["1.3.6.1.5.5.7.6.34"] = "XMSS"
    };

    private static readonly Dictionary<string, string> Signatures = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.1.2"] = "md2WithRSAEncryption", ["1.2.840.113549.1.1.4"] = "md5WithRSAEncryption",
        ["1.2.840.113549.1.1.5"] = "sha1WithRSAEncryption", ["1.2.840.113549.1.1.10"] = "rsassa-pss",
        ["1.2.840.113549.1.1.11"] = "sha256WithRSAEncryption", ["1.2.840.113549.1.1.12"] = "sha384WithRSAEncryption",
        ["1.2.840.113549.1.1.13"] = "sha512WithRSAEncryption", ["1.2.840.113549.1.1.14"] = "sha224WithRSAEncryption",
        ["1.2.840.10040.4.3"] = "dsa-with-SHA1",
        ["2.16.840.1.101.3.4.3.1"] = "dsa-with-SHA224", ["2.16.840.1.101.3.4.3.2"] = "dsa-with-SHA256",
        ["2.16.840.1.101.3.4.3.3"] = "dsa-with-SHA384", ["2.16.840.1.101.3.4.3.4"] = "dsa-with-SHA512",
        ["1.2.840.10045.4.1"] = "ecdsa-with-SHA1", ["1.2.840.10045.4.3.1"] = "ecdsa-with-SHA224",
        ["1.2.840.10045.4.3.2"] = "ecdsa-with-SHA256", ["1.2.840.10045.4.3.3"] = "ecdsa-with-SHA384",
        ["1.2.840.10045.4.3.4"] = "ecdsa-with-SHA512",
        ["2.16.840.1.101.3.4.3.9"] = "ecdsa-with-SHA3-224", ["2.16.840.1.101.3.4.3.10"] = "ecdsa-with-SHA3-256",
        ["2.16.840.1.101.3.4.3.11"] = "ecdsa-with-SHA3-384", ["2.16.840.1.101.3.4.3.12"] = "ecdsa-with-SHA3-512",
        ["2.16.840.1.101.3.4.3.13"] = "rsassa-pkcs1-v1_5-with-SHA3-224", ["2.16.840.1.101.3.4.3.14"] = "rsassa-pkcs1-v1_5-with-SHA3-256",
        ["2.16.840.1.101.3.4.3.15"] = "rsassa-pkcs1-v1_5-with-SHA3-384", ["2.16.840.1.101.3.4.3.16"] = "rsassa-pkcs1-v1_5-with-SHA3-512",
        ["1.3.101.112"] = "Ed25519", ["1.3.101.113"] = "Ed448",
        ["1.2.156.10197.1.501"] = "SM2-with-SM3"
    };

    private static readonly Dictionary<string, string> Keys = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.1.1"] = "RSA", ["1.2.840.113549.1.1.10"] = "RSA", ["1.2.840.10040.4.1"] = "DSA",
        ["1.2.840.10045.2.1"] = "EC", ["1.3.101.110"] = "X25519", ["1.3.101.111"] = "X448",
        ["1.3.101.112"] = "Ed25519", ["1.3.101.113"] = "Ed448",
        ["1.2.156.10197.1.301"] = "SM2"
    };

    private static readonly Dictionary<string, string> NonNistCurves = new(StringComparer.Ordinal)
    {
        ["1.3.132.0.10"] = "secp256k1",
        ["1.3.36.3.3.2.8.1.1.7"] = "brainpoolP256r1",
        ["1.3.36.3.3.2.8.1.1.11"] = "brainpoolP384r1",
        ["1.3.36.3.3.2.8.1.1.13"] = "brainpoolP512r1",
        ["1.2.156.10197.1.301"] = "SM2",
        ["1.2.840.10045.3.1.1"] = "P-192",
        ["1.3.132.0.33"] = "P-224"
    };

    public static string SignatureName(string oid) => Signatures.GetValueOrDefault(oid) ?? Pqc.GetValueOrDefault(oid) ?? oid;

    public static string KeyName(string oid) => Keys.GetValueOrDefault(oid) ?? Pqc.GetValueOrDefault(oid) ?? oid;

    public static string? NonNistCurveName(string? oid) =>
        string.IsNullOrWhiteSpace(oid) ? null : NonNistCurves.GetValueOrDefault(oid);

    public static bool IsPqc(string name) =>
        new[] { "ml-dsa", "mldsa", "slh-dsa", "slhdsa", "ml-kem", "mlkem", "hss", "lms", "xmss" }
            .Any(p => name.Contains(p, StringComparison.OrdinalIgnoreCase));

    private static bool IsClassical(string name) =>
        !IsPqc(name) && (name.Equals("ec", StringComparison.OrdinalIgnoreCase) ||
            new[] { "sha1", "md5", "md2", "rsa", "dsa", "ed25519", "ed448", "x25519", "x448", "sm2", "brainpool", "secp" }
                .Any(p => name.Contains(p, StringComparison.OrdinalIgnoreCase)));

    /// <summary>The key and the signature both count: either one being classical leaves the certificate vulnerable.</summary>
    public static PqcStatus Status(string signature, string key)
    {
        if (IsClassical(signature) || (IsPqc(signature) && IsClassical(key))) return PqcStatus.Vulnerable;
        return IsPqc(signature) && IsPqc(key) ? PqcStatus.Resistant : PqcStatus.Unknown;
    }

    /// <summary>Canonical name, status and primitive for a certificate's public key.</summary>
    public static (string Name, PqcStatus Status, string Primitive) ClassifyKey(string key, int? bits, string? curve)
    {
        var lower = key.ToLowerInvariant();
        if (lower == "ec")
        {
            var name = curve switch
            {
                "SM2" => "SM2",
                "P-256" or "P-384" or "P-521" or "P-224" or "P-192" => "ECDSA-" + curve.Replace("-", ""),
                not null => $"ECDSA-{curve}",
                null => bits is 256 or 384 or 521 ? $"ECDSA-P{bits}" : "ECDSA"
            };
            return (name, PqcStatus.Vulnerable, "signature");
        }
        if (lower is "x25519" or "x448") return (key, PqcStatus.Vulnerable, "key_agreement");
        if (lower is "rsa" or "dsa" or "sm2" or "ed25519" or "ed448") return (key, PqcStatus.Vulnerable, "signature");
        if (IsPqc(key)) return (key, PqcStatus.Resistant, lower.Contains("kem") ? "kem" : "signature");
        return (key, PqcStatus.Unknown, "signature");
    }

    public static string KeyAlgorithm(string key, long? bits, string? curve = null) => key.ToLowerInvariant() switch
    {
        "ec" => !string.IsNullOrWhiteSpace(curve)
            ? $"ECDSA-{curve}"
            : bits is 256 or 384 or 521 ? $"ECDSA-P{bits}" : "ECDSA",
        _ => key
    };
}
