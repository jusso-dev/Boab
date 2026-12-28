using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

/// <summary>Pure scoring engine implementing Boab's ASD LATICE risk rubric.</summary>
public static class Scoring
{
    public const int ClassicallyBroken = 10;
    private const int AlgoUnknownDefault = 7;
    private const int HndlNoHorizonDefault = 5;

    private static string NormaliseAlgorithm(string name) =>
        name.ToLowerInvariant().Replace(' ', '-').Replace('_', '-').Replace('/', '-').Replace("--", "-");

    private static bool ContainsSha1(string algo)
    {
        if (algo.Contains("sha-1", StringComparison.Ordinal)) return true;
        int i = 0;
        while (true)
        {
            int pos = algo.IndexOf("sha1", i, StringComparison.Ordinal);
            if (pos < 0) return false;
            int end = pos + 4;
            if (end == algo.Length || !char.IsAsciiDigit(algo[end])) return true;
            i = end;
        }
    }

    public static bool IsTlsEndpoint(CryptoAsset asset) =>
        asset.AssetType == AssetType.ProtocolEndpoint &&
        (asset.ParameterSet.ContainsKey("tls_version") ||
         asset.AlgorithmName.StartsWith("TLS_", StringComparison.Ordinal) ||
         asset.AlgorithmName.StartsWith("TLS13_", StringComparison.Ordinal));

    public static int? KeySizeBits(CryptoAsset asset)
    {
        var node = asset.ParameterSet["key_size_bits"] ?? asset.ParameterSet["bits"];
        if (node is JsonValue v)
        {
            if (v.TryGetValue<int>(out var i)) return i;
            if (v.TryGetValue<long>(out var l)) return (int)l;
            if (v.TryGetValue<uint>(out var u)) return (int)u;
        }
        return null;
    }

    public static int AlgoVulnScore(CryptoAsset asset)
    {
        if (IsTlsEndpoint(asset) && asset.PqcStatus == PqcStatus.SymmetricOk) return AlgoUnknownDefault;
        if (asset.PqcStatus == PqcStatus.Hybrid) return 5;
        if (asset.PqcStatus == PqcStatus.Resistant) return 1;
        if (asset.PqcStatus == PqcStatus.SymmetricOk) return 0;

        if (IsTlsEndpoint(asset))
            return asset.PqcStatus == PqcStatus.Vulnerable ? 9 : AlgoUnknownDefault;

        var algo = NormaliseAlgorithm(asset.AlgorithmName);
        var bits = KeySizeBits(asset);
        // RSA, DSA and DH at 1024 bits or below. 0 means the size could not be read.
        var tooShort = bits is >= 1 and <= 1024;

        if (algo.Contains("md5") || algo.Contains("md4") || algo.Contains("md2") ||
            algo.Contains("sha-0") || algo.Contains("sha0") || ContainsSha1(algo) ||
            ((algo.Contains("rsa") || algo.StartsWith("dh", StringComparison.Ordinal) || algo.Contains("diffie")) && tooShort) ||
            (algo.Contains("dsa") && !algo.Contains("ecdsa") && !algo.Contains("eddsa") && tooShort) ||
            algo.Contains("rc4") || algo.Contains("rc2") || algo.Contains("blowfish") || algo.Contains("3des") || algo.Contains("des-") ||
            algo == "des" || algo is "none" or "ssl-3.0" or "tls-1.0" or "tls-1.1")
            return 10;

        // PQ/T hybrids by name, before the classical checks: `SecP384r1MLKEM1024` contains `p384`.
        if ((algo.Contains("mlkem") || algo.Contains("ml-kem") || algo.Contains("kyber")) &&
            new[] { "x25519", "secp256", "secp384", "p256", "p384" }.Any(algo.Contains))
            return 5;

        if ((algo.Contains("rsa") && bits == 2048) ||
            algo.Contains("ecdsa-p256") || algo.Contains("ecdsa-p-256") || algo == "p-256" ||
            (algo.Contains("ecdsa") && algo.Contains("256")) ||
            (algo.Contains("ecdh") && algo.Contains("256")) ||
            ((algo == "dh" || algo.Contains("dh-")) && bits == 2048))
            return 9;

        if ((algo.Contains("rsa") && bits is 3072 or 4096 or 8192) ||
            algo.Contains("p-384") || algo.Contains("p384") ||
            algo.Contains("p-521") || algo.Contains("p521") ||
            (algo.Contains("ecdsa") && (algo.Contains("384") || algo.Contains("521"))))
            return 8;

        // PQC-ready primitives by name.
        if (new[] { "ml-kem", "mlkem", "kyber", "ml-dsa", "mldsa", "dilithium", "slh-dsa", "slhdsa", "sphincs", "fn-dsa", "fndsa", "lms", "hss", "xmss", "hqc" }
                .Any(prefix => algo.StartsWith(prefix, StringComparison.Ordinal)) || algo.Contains("falcon"))
            return 1;

        if (algo.Contains("rsa") || algo.Contains("ecdsa") || algo.Contains("ecdh") ||
            algo.Contains("dh") || algo.Contains("dsa") ||
            algo.Contains("ed25519") || algo.Contains("ed448") ||
            algo.Contains("x25519") || algo.Contains("x448"))
        {
            if (algo.Contains("ed25519") || algo.Contains("x25519") ||
                algo.Contains("ed448") || algo.Contains("x448"))
                return 8;
            return 9;
        }

        if (algo.Contains("aes-256") || algo == "aes256" ||
            (algo.Contains("aes") && (algo.Contains("gcm") || algo.Contains("ccm")) && bits >= 256) ||
            algo.Contains("sha-256") || algo.Contains("sha256") ||
            algo.Contains("sha-384") || algo.Contains("sha384") ||
            algo.Contains("sha-512") || algo.Contains("sha512") ||
            algo.Contains("sha3-") || algo.Contains("shake") ||
            algo.Contains("chacha20") || algo.Contains("poly1305") ||
            algo.Contains("hmac-sha256") || algo.Contains("hmac-sha384") || algo.Contains("hmac-sha512"))
            return 0;

        return AlgoUnknownDefault;
    }

    public static int DataSensScore(CryptoAsset asset) => asset.DataClassification switch
    {
        Classification.TopSecret => 10,
        Classification.Secret => 8,
        Classification.Protected => 6,
        Classification.OfficialSensitive => 4,
        Classification.Official => 2,
        _ => 0
    };

    public static int HndlScore(CryptoAsset asset, DateTimeOffset today, BoabSystem? system)
    {
        int? years = null;
        if (asset.DataRetentionHorizonYear.HasValue)
            years = Math.Max(0, asset.DataRetentionHorizonYear.Value - today.Year);
        else if (system?.ExpectedDataLifetimeYears != null)
            years = system.ExpectedDataLifetimeYears.Value;

        if (!years.HasValue) return HndlNoHorizonDefault;
        return years.Value switch
        {
            >= 15 => 10,
            >= 10 => 8,
            >= 5 => 6,
            >= 2 => 3,
            _ => 0
        };
    }

    public static int SystemCritScore(BoabSystem? system)
    {
        if (system == null) return 4;
        if (system.Criticality == Criticality.MissionCritical || system.IsSoci) return 10;
        return system.Criticality switch
        {
            Criticality.Essential => 7,
            Criticality.Standard => 4,
            _ => 1
        };
    }

    public static int MigDiffScore(CryptoAsset asset) => asset.MigrationDifficulty switch
    {
        MigrationDifficulty.HardwareLocked => 10,
        MigrationDifficulty.High => 8,
        MigrationDifficulty.Medium => 6,
        MigrationDifficulty.Low => 3,
        MigrationDifficulty.Trivial => 1,
        _ => 6
    };

    public static double Priority(int algoVuln, int hndl, int dataSens, int sysCrit, int migDiff, ScoringWeights? weights = null)
    {
        // 32-bit arithmetic, as in the Rust edition: doubles round ties differently and can change the tier.
        float w1 = weights == null ? 0.30f : (float)weights.AlgoVulnWeight;
        float w2 = weights == null ? 0.30f : (float)weights.HndlWeight;
        float w3 = weights == null ? 0.15f : (float)weights.DataSensWeight;
        float w4 = weights == null ? 0.15f : (float)weights.SysCritWeight;
        float w5 = weights == null ? 0.10f : (float)weights.MigDiffWeight;
        float raw = algoVuln * w1 + hndl * w2 + dataSens * w3 + sysCrit * w4 + migDiff * w5;
        return Math.Round((double)MathF.Round(raw * 10f, MidpointRounding.AwayFromZero)) / 10.0;
    }

    public static int TriageTier(double priority, int migDiff, int algoVuln)
    {
        if ((priority >= 7.0 || algoVuln >= ClassicallyBroken) && migDiff <= 6) return 1;
        if (priority >= 6.0 || (migDiff >= 7 && algoVuln >= 8)) return 2;
        if (algoVuln >= 7) return 3;
        return 4;
    }

    /// <summary>A certificate that has expired is not waiting for a milestone.</summary>
    public const string ExpiredCertificateAction = "Expired: retire it, or reissue it now";
    private const string BrokenHashAction = "Replace now: classically broken; use SHA-384 or SHA-512";
    private const string BrokenCipherAction = "Replace now: classically broken; use AES-256-GCM";
    private const string ShortKeyAction = "Replace now: the key is too short; use RSA-3072 or P-384 until ML-KEM and ML-DSA are in place";

    /// <summary>Every action that depends on more than the tier and the type of asset.</summary>
    public static readonly string[] SpecificActions = [ExpiredCertificateAction, BrokenHashAction, BrokenCipherAction, ShortKeyAction];

    private static string ActionFor(CryptoAsset asset, int tier, int algoVuln, DateTimeOffset today)
    {
        if (asset.AssetType == AssetType.Certificate && asset.ParameterSet["not_after_unix"] is JsonValue v && v.TryGetValue<long>(out var expiry) && expiry < today.ToUnixTimeSeconds())
            return ExpiredCertificateAction;
        if (algoVuln >= ClassicallyBroken && asset.AssetType == AssetType.Algorithm)
        {
            if (asset.Primitive is Primitive.Hash or Primitive.Mac) return BrokenHashAction;
            if (asset.Primitive is Primitive.BlockCipher or Primitive.StreamCipher) return BrokenCipherAction;
            if (asset.Primitive is not null && KeySizeBits(asset) is >= 1 and <= 1024) return ShortKeyAction;
        }
        return RecommendedAction(tier, asset.AssetType, algoVuln);
    }

    /// <summary>The algorithm with its key size, when the name does not say it: `RSA (2048-bit)`.</summary>
    public static string AlgorithmLabel(CryptoAsset asset) =>
        KeySizeBits(asset) is > 0 and var bits && !asset.AlgorithmName.Any(char.IsAsciiDigit) ? $"{asset.AlgorithmName} ({bits}-bit)" : asset.AlgorithmName;

    public static string RecommendedAction(int tier, AssetType assetType, int algoVuln)
    {
        if (algoVuln >= ClassicallyBroken)
        {
            return assetType switch
            {
                AssetType.Certificate => "Reissue now: signature or key is classically broken; use ML-DSA-65, or RSA-3072+ with SHA-256 as an interim",
                AssetType.Key => "Rotate now: key material is classically broken; move to ML-KEM-768 or ML-DSA-65",
                AssetType.ProtocolEndpoint => "Disable the broken cipher or protocol version now; migrate to TLS 1.3 with a PQ hybrid KEM",
                AssetType.LibraryDependency => "Stop using the broken primitive now; upgrade to a PQC-capable build",
                _ => "Replace now: classically broken; use SHA-256+, AES-GCM or a NIST FIPS 203/204/205 algorithm"
            };
        }
        return (tier, assetType) switch
        {
            (1, AssetType.Certificate) => "Reissue with ML-DSA-65 before end of 2028",
            (1, AssetType.Key) => "Rotate to ML-KEM-768 or ML-DSA-65 key material before end of 2028",
            (1, AssetType.Algorithm) => "Replace algorithm with NIST FIPS 203/204/205 equivalent before end of 2028",
            (1, AssetType.ProtocolEndpoint) => "Migrate endpoint to TLS 1.3 with PQ hybrid KEM by end of 2028",
            (1, AssetType.LibraryDependency) => "Upgrade dependency to PQC-capable build immediately and pin version",
            (2, AssetType.Certificate) => "Plan certificate reissuance with ML-DSA before end of 2028",
            (2, AssetType.Key) => "Schedule key rotation to PQC equivalent inside the 2028 milestone",
            (2, AssetType.Algorithm) => "Schedule algorithm replacement inside the 2028 milestone window",
            (2, AssetType.ProtocolEndpoint) => "Plan TLS 1.3 hybrid KEM rollout inside the 2028 milestone window",
            (2, AssetType.LibraryDependency) => "Upgrade to vendor PQC build when GA; verify roadmap",
            (3, AssetType.Certificate) => "Track certificate for replacement during the 2029 to 2030 rollout window",
            (3, AssetType.Key) => "Track key for rotation during the 2029 to 2030 rollout window",
            (3, AssetType.Algorithm) => "Plan replacement during the 2029 to 2030 rollout window",
            (3, AssetType.ProtocolEndpoint) => "Plan TLS 1.3 hybrid KEM rollout for 2029-2030",
            (3, AssetType.LibraryDependency) => "Track vendor PQC roadmap; upgrade before 2030",
            (_, AssetType.Certificate or AssetType.Key) => "Monitor; reassess if classification or retention changes",
            (_, AssetType.LibraryDependency) => "Monitor vendor roadmap; no immediate action required",
            _ => "Monitor; no immediate action required"
        };
    }

    public static RiskScore ScoreAsset(CryptoAsset asset, BoabSystem? system, DateTimeOffset today, ScoringWeights? weights = null)
    {
        int av = AlgoVulnScore(asset);
        int hndl = HndlScore(asset, today, system);
        int ds = DataSensScore(asset);
        int sc = SystemCritScore(system);
        int md = MigDiffScore(asset);
        double p = Priority(av, hndl, ds, sc, md, weights);
        int tier = TriageTier(p, md, av);
        return new RiskScore
        {
            AlgorithmVulnerability = av,
            HndlExposure = hndl,
            DataSensitivity = ds,
            SystemCriticality = sc,
            MigrationDifficulty = md,
            Priority = p,
            TriageTier = tier,
            RecommendedAction = ActionFor(asset, tier, av, today)
        };
    }
}
