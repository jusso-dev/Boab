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
        ["2.16.840.1.101.3.4.4.1"] = "ML-KEM-512", ["2.16.840.1.101.3.4.4.2"] = "ML-KEM-768", ["2.16.840.1.101.3.4.4.3"] = "ML-KEM-1024"
    };

    private static readonly Dictionary<string, string> Signatures = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.1.2"] = "md2WithRSAEncryption", ["1.2.840.113549.1.1.4"] = "md5WithRSAEncryption",
        ["1.2.840.113549.1.1.5"] = "sha1WithRSAEncryption", ["1.2.840.113549.1.1.10"] = "rsassa-pss",
        ["1.2.840.113549.1.1.11"] = "sha256WithRSAEncryption", ["1.2.840.113549.1.1.12"] = "sha384WithRSAEncryption",
        ["1.2.840.113549.1.1.13"] = "sha512WithRSAEncryption", ["1.2.840.113549.1.1.14"] = "sha224WithRSAEncryption",
        ["1.2.840.10040.4.3"] = "dsa-with-SHA1", ["2.16.840.1.101.3.4.3.2"] = "dsa-with-SHA256",
        ["1.2.840.10045.4.1"] = "ecdsa-with-SHA1", ["1.2.840.10045.4.3.1"] = "ecdsa-with-SHA224",
        ["1.2.840.10045.4.3.2"] = "ecdsa-with-SHA256", ["1.2.840.10045.4.3.3"] = "ecdsa-with-SHA384",
        ["1.2.840.10045.4.3.4"] = "ecdsa-with-SHA512", ["1.3.101.112"] = "Ed25519", ["1.3.101.113"] = "Ed448"
    };

    private static readonly Dictionary<string, string> Keys = new(StringComparer.Ordinal)
    {
        ["1.2.840.113549.1.1.1"] = "RSA", ["1.2.840.113549.1.1.10"] = "RSA", ["1.2.840.10040.4.1"] = "DSA",
        ["1.2.840.10045.2.1"] = "EC", ["1.3.101.112"] = "Ed25519", ["1.3.101.113"] = "Ed448"
    };

    public static string SignatureName(string oid) => Signatures.GetValueOrDefault(oid) ?? Pqc.GetValueOrDefault(oid) ?? oid;

    public static string KeyName(string oid) => Keys.GetValueOrDefault(oid) ?? Pqc.GetValueOrDefault(oid) ?? oid;

    public static bool IsPqc(string name) =>
        new[] { "ml-dsa", "mldsa", "slh-dsa", "slhdsa", "ml-kem", "mlkem" }.Any(p => name.Contains(p, StringComparison.OrdinalIgnoreCase));

    private static bool IsClassical(string name) =>
        !IsPqc(name) && (name.Equals("ec", StringComparison.OrdinalIgnoreCase) ||
            new[] { "sha1", "md5", "md2", "rsa", "dsa", "ed25519", "ed448" }.Any(p => name.Contains(p, StringComparison.OrdinalIgnoreCase)));

    /// <summary>The key and the signature both count: either one being classical leaves the certificate vulnerable.</summary>
    public static PqcStatus Status(string signature, string key)
    {
        if (IsClassical(signature) || (IsPqc(signature) && IsClassical(key))) return PqcStatus.Vulnerable;
        return IsPqc(signature) && IsPqc(key) ? PqcStatus.Resistant : PqcStatus.Unknown;
    }

    public static string KeyAlgorithm(string key, long? bits) => key.ToLowerInvariant() switch
    {
        "ec" => bits is 256 or 384 or 521 ? $"ECDSA-P{bits}" : "ECDSA",
        _ => key
    };
}
