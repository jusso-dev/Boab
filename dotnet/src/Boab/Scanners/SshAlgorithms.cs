namespace Boab.Scanners;

/// <summary>Canonical names and PQC status for SSH algorithm and key type names, as in the Rust edition.</summary>
internal static class SshAlgorithms
{
    public sealed record Algorithm(string Name, string Status, string Primitive, int? Bits);

    private const string CertSuffix = "-cert-v01@openssh.com";

    public static string TrimCertSuffix(string type) =>
        type.EndsWith(CertSuffix, StringComparison.OrdinalIgnoreCase) ? type[..^CertSuffix.Length] : type;

    /// <summary>Classify an SSH public key type.</summary>
    public static (string Name, string Status) ClassifyKeyType(string keyType)
    {
        var type = TrimCertSuffix(keyType).ToLowerInvariant();
        if (PostQuantumSignature(type) is { } pq) return (pq, "resistant");
        var name = type switch
        {
            "ssh-rsa" => "RSA",
            "ssh-dss" => "DSA",
            "ssh-ed25519" or "sk-ssh-ed25519" or "sk-ssh-ed25519@openssh.com" => "Ed25519",
            "ssh-ed448" => "Ed448",
            _ when type.Contains("ecdsa-sha2") => type.Contains("nistp256") ? "ECDSA-P256"
                : type.Contains("nistp384") ? "ECDSA-P384"
                : type.Contains("nistp521") ? "ECDSA-P521"
                : "ECDSA",
            _ => null
        };
        return name is null ? ("unknown", "unknown") : (name, "vulnerable");
    }

    private static string? PostQuantumSignature(string name)
    {
        if (name.Contains("mldsa") || name.Contains("ml-dsa"))
            return name.Contains("44") ? "ML-DSA-44" : name.Contains("65") ? "ML-DSA-65" : name.Contains("87") ? "ML-DSA-87" : "ML-DSA";
        return name.Contains("slhdsa") || name.Contains("slh-dsa") ? "SLH-DSA" : null;
    }

    /// <summary>
    /// Classify one entry from an sshd algorithm list. Null for pseudo-algorithms such as
    /// `ext-info-c` and `kex-strict-*`.
    /// </summary>
    public static Algorithm? Classify(string directive, string name)
    {
        var n = name.ToLowerInvariant();
        return directive switch
        {
            "HostKeyAlgorithms" => HostKey(TrimCertSuffix(n)),
            "KexAlgorithms" => n is "ext-info-c" or "ext-info-s" || n.StartsWith("kex-strict-", StringComparison.Ordinal) ? null : KeyExchange(n),
            "Ciphers" => Cipher(n),
            "MACs" => Mac(n.EndsWith("-etm@openssh.com", StringComparison.Ordinal) ? n[..^"-etm@openssh.com".Length] : n),
            _ => null
        };
    }

    private static Algorithm HostKey(string n)
    {
        if (n.StartsWith("sk-", StringComparison.Ordinal)) n = n[3..];
        if (PostQuantumSignature(n) is { } pq) return new(pq, "resistant", "signature", null);
        return n switch
        {
            "ssh-rsa" => new("RSA-SHA-1", "vulnerable", "signature", null),
            "rsa-sha2-256" or "rsa-sha2-512" => new("RSA", "vulnerable", "signature", null),
            "ssh-dss" => new("DSA", "vulnerable", "signature", 1024),
            "ssh-ed25519" or "ssh-ed25519@openssh.com" => new("Ed25519", "vulnerable", "signature", 256),
            "ssh-ed448" => new("Ed448", "vulnerable", "signature", 456),
            _ when Starts(n, "ecdsa-sha2-nistp256") => new("ECDSA-P256", "vulnerable", "signature", 256),
            _ when Starts(n, "ecdsa-sha2-nistp384") => new("ECDSA-P384", "vulnerable", "signature", 384),
            _ when Starts(n, "ecdsa-sha2-nistp521") => new("ECDSA-P521", "vulnerable", "signature", 521),
            _ => new("unknown", "unknown", "signature", null)
        };
    }

    private static Algorithm KeyExchange(string n)
    {
        static Algorithm Classical(string name, int? bits) => new(name, "vulnerable", "key_agreement", bits);
        static Algorithm Kem(string name, string status) => new(name, status, "kem", null);
        return n switch
        {
            "curve25519-sha256" or "curve25519-sha256@libssh.org" => Classical("X25519", 256),
            "curve448-sha512" => Classical("X448", 448),
            "ecdh-sha2-nistp256" => Classical("ECDH-P256", 256),
            "ecdh-sha2-nistp384" => Classical("ECDH-P384", 384),
            "ecdh-sha2-nistp521" => Classical("ECDH-P521", 521),
            "diffie-hellman-group1-sha1" => Classical("DH-SHA-1", 1024),
            "diffie-hellman-group14-sha1" => Classical("DH-SHA-1", 2048),
            "diffie-hellman-group-exchange-sha1" => Classical("DH-SHA-1", null),
            "diffie-hellman-group14-sha256" => Classical("DH", 2048),
            "diffie-hellman-group15-sha512" => Classical("DH", 3072),
            "diffie-hellman-group16-sha512" => Classical("DH", 4096),
            "diffie-hellman-group17-sha512" => Classical("DH", 6144),
            "diffie-hellman-group18-sha512" => Classical("DH", 8192),
            "diffie-hellman-group-exchange-sha256" => Classical("DH", null),
            _ when Starts(n, "sntrup761x25519") => Kem("sntrup761x25519", "hybrid"),
            _ when Starts(n, "mlkem768x25519") => Kem("X25519MLKEM768", "hybrid"),
            _ when Starts(n, "mlkem768nistp256") => Kem("SecP256r1MLKEM768", "hybrid"),
            _ when Starts(n, "mlkem1024nistp384") => Kem("SecP384r1MLKEM1024", "hybrid"),
            _ when Starts(n, "mlkem512") => Kem("ML-KEM-512", "hybrid"),
            _ when Starts(n, "xwing") || Starts(n, "x-wing") => Kem("X-Wing", "hybrid"),
            _ when n.Contains("ml-kem-1024") || n.Contains("mlkem1024") => Kem("ML-KEM-1024", "resistant"),
            _ when n.Contains("ml-kem-768") || n.Contains("mlkem768") => Kem("ML-KEM-768", "resistant"),
            _ when n.Contains("ml-kem-512") => Kem("ML-KEM-512", "resistant"),
            _ => new("unknown", "unknown", "key_agreement", null)
        };
    }

    private static Algorithm Cipher(string n) => n switch
    {
        "aes128-ctr" => new("AES-128-CTR", "symmetric_ok", "block_cipher", 128),
        "aes192-ctr" => new("AES-192-CTR", "symmetric_ok", "block_cipher", 192),
        "aes256-ctr" => new("AES-256-CTR", "symmetric_ok", "block_cipher", 256),
        "aes128-gcm@openssh.com" => new("AES-128-GCM", "symmetric_ok", "block_cipher", 128),
        "aes256-gcm@openssh.com" => new("AES-256-GCM", "symmetric_ok", "block_cipher", 256),
        "aes128-cbc" => new("AES-128-CBC", "symmetric_ok", "block_cipher", 128),
        "aes192-cbc" => new("AES-192-CBC", "symmetric_ok", "block_cipher", 192),
        "aes256-cbc" or "rijndael-cbc@lysator.liu.se" => new("AES-256-CBC", "symmetric_ok", "block_cipher", 256),
        "chacha20-poly1305@openssh.com" => new("ChaCha20-Poly1305", "symmetric_ok", "stream_cipher", 256),
        "3des-cbc" => new("3DES", "vulnerable", "block_cipher", 168),
        "blowfish-cbc" => new("Blowfish", "vulnerable", "block_cipher", 128),
        "cast128-cbc" => new("CAST-128", "vulnerable", "block_cipher", 128),
        _ when Starts(n, "arcfour") => new("RC4", "vulnerable", "stream_cipher", null),
        "none" => new("none", "vulnerable", "block_cipher", null),
        _ => new("unknown", "unknown", "block_cipher", null)
    };

    private static Algorithm Mac(string n) => n switch
    {
        "hmac-sha2-256" => new("HMAC-SHA256", "symmetric_ok", "mac", 256),
        "hmac-sha2-512" => new("HMAC-SHA512", "symmetric_ok", "mac", 512),
        "hmac-sha1" or "hmac-sha1-96" => new("HMAC-SHA1", "vulnerable", "mac", 160),
        "hmac-md5" or "hmac-md5-96" => new("HMAC-MD5", "vulnerable", "mac", 128),
        "umac-128@openssh.com" or "umac-128" => new("UMAC-128", "symmetric_ok", "mac", 128),
        "umac-64@openssh.com" or "umac-64" => new("UMAC-64", "unknown", "mac", 64),
        _ => new("unknown", "unknown", "mac", null)
    };

    private static bool Starts(string value, string prefix) => value.StartsWith(prefix, StringComparison.Ordinal);
}
