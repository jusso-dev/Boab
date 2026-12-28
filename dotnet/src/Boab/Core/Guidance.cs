using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

public enum Profile { Nsa, Asd, Nist }

public enum Severity { Ok, Low, Medium, High }

/// <param name="HighValue">Why the asset is high value; empty when it is not.</param>
/// <param name="Controls">Published control or standard identifiers, such as ISM-1917.</param>
public sealed record CheckItem(Severity Severity, CryptoAsset Asset, string? System, string Issue, string Recommendation, List<string> HighValue, List<string> Controls, List<string> Locations, double Priority);

public sealed record CheckAction(int Number, string Title, string Guidance, List<CheckItem> Items)
{
    public int Count(Severity severity) => Items.Count(i => i.Severity == severity);
}

/// <param name="Accepted">Assets the user marked migrated or not applicable.</param>
/// <param name="NotInScope">Symmetric primitives outside the profile's asymmetric migration scope.</param>
public sealed record CheckReport(Profile Profile, string? System, int Systems, int HighValueSystems, List<(string Area, int Scans, string Hint)> Coverage,
    List<CheckAction> Actions, int Accepted, int NotInScope)
{
    public int Total(Severity severity) => Actions.Sum(a => a.Count(severity));
    public Severity Worst => Actions.SelectMany(a => a.Items).Select(i => i.Severity).DefaultIfEmpty(Severity.Ok).Max();
}

/// <summary>`boab check`. Port of the Rust edition's `src/guidance.rs`; the rating tables are in GuidanceRatings.cs.</summary>
public static partial class Guidance
{
    public const string NsaAdvisoryUrl = "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF";
    public const string AsdIsmCryptoUrl = "https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism/cyber-security-guidelines/guidelines-cryptography";
    public const string AsdPlanningPqcUrl = "https://www.cyber.gov.au/resources-business-and-government/governance-and-user-education/governance/planning-post-quantum-cryptography";
    public const string AsdVendorQuestionsUrl = "https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors";
    public const string NistIr8547Url = "https://csrc.nist.gov/pubs/ir/8547/ipd";
    private const string Fips203Url = "https://csrc.nist.gov/pubs/fips/203/final";
    private const string Fips204Url = "https://csrc.nist.gov/pubs/fips/204/final";
    private const string Fips205Url = "https://csrc.nist.gov/pubs/fips/205/final";
    private const string Sp800208Url = "https://csrc.nist.gov/pubs/sp/800/208/final";

    /// <summary>2031-01-01T00:00:00Z: anything valid past this outlives the 2030 milestone.</summary>
    private const long EndOf2030Unix = 1_924_992_000;
    /// <summary>2036-01-01T00:00:00Z: anything valid past this outlives the NIST 2035 disallowance milestone.</summary>
    private const long EndOf2035Unix = 2_082_758_400;

    // --- Profiles ------------------------------------------------------------

    public static Profile ParseProfile(string name) => name.Trim().ToLowerInvariant() switch
    {
        "nsa-pqc-2026" or "nsa" or "pp-26-4956" => Profile.Nsa,
        "asd-pqc" or "asd" or "asd-ism" or "acsc" or "latice" => Profile.Asd,
        "nist-ir-8547" or "nist" or "nist-pqc" or "ir-8547" => Profile.Nist,
        var other => throw new InvalidOperationException($"unknown guidance profile: {other} (available: nsa-pqc-2026, asd-pqc, nist-ir-8547)")
    };

    public static Severity ParseSeverity(string value) => value.Trim().ToLowerInvariant() switch
    {
        "low" => Severity.Low,
        "medium" => Severity.Medium,
        "high" => Severity.High,
        var other => throw new InvalidOperationException($"unknown severity: {other} (expected high, medium, or low)")
    };

    public static string Name(Profile p) => p switch { Profile.Nsa => "nsa-pqc-2026", Profile.Asd => "asd-pqc", _ => "nist-ir-8547" };

    public static string Heading(Profile p) => p switch
    {
        Profile.Nsa => "NSA post-quantum immediate actions check",
        Profile.Asd => "ASD post-quantum cryptography readiness check",
        _ => "NIST IR 8547 post-quantum transition check"
    };

    private static string Title(Profile p) => p switch
    {
        Profile.Nsa => "NSA CSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (December 2026)",
        Profile.Asd => "ASD ISM Guidelines for Cryptography & LATICE PQC Transition (2026/2028/2030)",
        _ => "NIST IR 8547: Transition to Post-Quantum Cryptography Standards (2030/2035)"
    };

    private static string Target(Profile p) => p switch
    {
        Profile.Nsa => "CNSA 2.0: ML-KEM-1024, ML-DSA-87, LMS/XMSS (firmware), AES-256, SHA-384/512",
        Profile.Asd => "ASD ISM (ISM-1917 / ISM-1991 / ISM-1995 / ISM-1769): ML-KEM-1024 (ML-KEM-768 interim to 2030), ML-DSA-87 (ML-DSA-65 interim to 2030), SLH-DSA, AES-256, SHA-384/512; cease traditional asymmetric crypto by end of 2030",
        _ => "NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-208 (LMS/XMSS); deprecate quantum-vulnerable public-key crypto after 2030, disallow after 2035"
    };

    private static string TargetLabel(Profile p) => p switch { Profile.Nsa => "CNSA 2.0", Profile.Asd => "ASD PQC guidance", _ => "NIST IR 8547" };

    private static (string Title, string Url)[] Sources(Profile p) => p switch
    {
        Profile.Nsa => [(Title(p), NsaAdvisoryUrl), ("ASD, CISA, NSA: Post-quantum questions to ask your vendors", AsdVendorQuestionsUrl)],
        Profile.Asd =>
        [
            ("ASD Information Security Manual (ISM): Guidelines for Cryptography", AsdIsmCryptoUrl),
            ("ASD: Planning for post-quantum cryptography (LATICE framework)", AsdPlanningPqcUrl),
            ("ASD, CISA, NSA: Post-quantum questions to ask your vendors", AsdVendorQuestionsUrl),
            ("NIST FIPS 203 (ML-KEM)", Fips203Url),
            ("NIST FIPS 204 (ML-DSA)", Fips204Url),
            ("NIST FIPS 205 (SLH-DSA)", Fips205Url)
        ],
        _ =>
        [
            ("NIST IR 8547: Transition to Post-Quantum Cryptography Standards", NistIr8547Url),
            ("NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)", Fips203Url),
            ("NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)", Fips204Url),
            ("NIST FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)", Fips205Url),
            ("NIST SP 800-208: Stateful Hash-Based Signature Schemes (LMS/XMSS)", Sp800208Url)
        ]
    };

    // --- Ratings -------------------------------------------------------------

    private static (Severity Severity, string Issue) RateSignature(Profile p, string name, long? bits) =>
        p switch { Profile.Nsa => SignatureNsa(name, bits), Profile.Asd => SignatureAsd(name, bits), _ => SignatureNist(name, bits) };

    private static (Severity Severity, string Issue) RateKeyExchange(Profile p, string name, long? bits) =>
        p switch { Profile.Nsa => KeyExchangeNsa(name, bits), Profile.Asd => KeyExchangeAsd(name, bits), _ => KeyExchangeNist(name, bits) };

    private static (Severity Severity, string Issue) RateSymmetric(Profile p, string name) =>
        p switch { Profile.Nsa => SymmetricNsa(name), Profile.Asd => SymmetricAsd(name), _ => SymmetricNist(name) };

    private static bool IsKeyExchangeName(string name)
    {
        var n = Norm(name);
        return new[] { "ecdh", "x25519", "x448", "curve25519", "dh", "mlkem", "ml-kem", "kyber", "kem", "ffdhe", "x-wing", "xwing" }.Any(n.Contains) && !n.Contains("dsa");
    }

    // --- Assessment ----------------------------------------------------------

    private sealed record Assessment(int Action, Severity Severity, string Issue, string Recommendation, bool Root = false);

    private static string? Text(CryptoAsset a, string key) => a.ParameterSet[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
    private static long? Number(CryptoAsset a, string key) => a.ParameterSet[key] is JsonValue v && v.TryGetValue<long>(out var n) ? n : null;
    private static bool IsBroken(CryptoAsset a) => !Scoring.IsTlsEndpoint(a) && Scoring.AlgoVulnScore(a) >= Scoring.ClassicallyBroken;
    private static Severity Worse(Severity a, Severity b) => a > b ? a : b;
    private static Severity Milder(Severity a, Severity b) => a < b ? a : b;

    /// <summary>Null for symmetric primitives, which these profiles do not ask to migrate.</summary>
    private static Assessment? Assess(Profile p, CryptoAsset asset, DateTimeOffset today)
    {
        Assessment A(int action, (Severity Severity, string Issue) rating, string advice) => new(action, rating.Severity, rating.Issue, advice);
        var name = asset.AlgorithmName;
        var bits = Number(asset, "key_size_bits");
        if (Scoring.IsTlsEndpoint(asset)) return AssessTls(p, asset);

        switch (Text(asset, "kind"))
        {
            case "ssh_config_algorithm":
                var why = Text(asset, "pqc_reason");
                (Severity Severity, string Issue) rated = Text(asset, "directive") switch
                {
                    // Nothing is configured, so say what decides it.
                    "KexAlgorithms" when asset.PqcStatus == PqcStatus.Unknown && why is not null => (Severity.Medium, why),
                    "KexAlgorithms" => RateKeyExchange(p, name, bits),
                    "HostKeyAlgorithms" => RateSignature(p, name, bits),
                    _ when IsBroken(asset) => (Severity.High, $"{name} is classically broken"),
                    _ => RateSymmetric(p, name)
                };
                return A(5, why is null || rated.Issue == why ? rated : (rated.Severity, $"{rated.Issue}: {why}"), SshConfigAdvice(p));
            case "tls_setting" when Text(asset, "protocol_version") == "TLSv1.3":
                return A(2, asset.PqcStatus == PqcStatus.Hybrid
                    ? (Severity.Ok, $"{name} in use, with hybrid ML-KEM key exchange")
                    : (Severity.Medium, $"{name} in use, with no post-quantum key exchange"),
                    "Use a load balancer policy with PQ in its name, such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.");
            case "tls_setting":
                var group = p == Profile.Nsa ? "SecP384r1MLKEM1024" : "X25519MLKEM768";
                // The one setting that is not about an old version.
                return A(2, Text(asset, "protocol_version") == "TLSv1.2"
                    ? (Severity.Medium, "TLS 1.3 is turned off, and post-quantum key exchange needs it")
                    : (Severity.High, $"{name} is allowed: it is deprecated, and has no post-quantum key exchange"),
                    $"Allow TLS 1.3, refuse anything older than TLS 1.2, and enable a hybrid group such as {group}.");
            case "vpn_connection":
            {
                var (severity, issue) = RateKeyExchange(p, name, bits);
                return A(5, (severity, Text(asset, "pqc_reason") is { } reason ? $"{issue}: {reason}" : issue), VpnAdvice(p));
            }
            case "ssh_host_key": return A(4, RateSignature(p, name, bits), SshHostKeyAdvice(p));
            case "ssh_authorized_key": return A(4, RateSignature(p, name, bits), SshUserKeyAdvice(p));
            case "keystore_entry": return A(4, RateSignature(p, name, bits), KeystoreAdvice(p));
            case "os_crypto_policy" or "openssl_config" or "tls_server_config": return AssessTlsConfig(p, asset);
            case "kms_key":
                return A(4, asset.Primitive switch
                {
                    _ when IsBroken(asset) => (Severity.High, $"{name} is classically broken"),
                    Primitive.BlockCipher or Primitive.Mac or Primitive.Hash => RateSymmetric(p, name),
                    Primitive.Kem or Primitive.KeyAgreement or Primitive.Pke => RateKeyExchange(p, name, bits),
                    _ => RateSignature(p, name, bits)
                }, KmsAdvice(p));
        }

        switch (asset.AssetType)
        {
            case AssetType.Certificate when name == "x509":
                return A(1, (Severity.Low, "file found by the code scan; it is recorded again with its algorithms if a certificate scan covers it"),
                    "Make sure `boab scan certs <dir>` covers this file's directory so its algorithms and expiry are recorded, then mark this entry `--status not_applicable`.");
            case AssetType.Certificate:
                return AssessCertificate(p, asset, today);
            case AssetType.Key:
                return A(4, RateSignature(p, name, bits), "Reissue the credential on approved algorithms and record an owner.");
            case AssetType.LibraryDependency when Text(asset, "library_version") is not null:
                var level = p switch
                {
                    Profile.Nsa => "ML-KEM-1024 and ML-DSA-87",
                    Profile.Asd => "ML-KEM-768 or 1024, and ML-DSA-65 or 87",
                    _ => "the algorithms in FIPS 203, 204 and 205"
                };
                var outdated = asset.PqcStatus == PqcStatus.Vulnerable;
                return A(5, (outdated ? Severity.Medium : Severity.Low, Text(asset, "pqc_reason") ?? ""), outdated
                    ? $"Upgrade {name} to {Text(asset, "post_quantum_since")} or later, then use {level} where the library offers them."
                    : $"Use {level} where {name} offers them, then mark this entry `--status migrated`.");
            case AssetType.LibraryDependency:
                return A(5, (Severity.Low, $"cryptographic library {name} in use"), LibraryAdvice(p));
            case AssetType.ProtocolEndpoint:
                return A(5, (Severity.Low, $"{name}: protocol endpoint without TLS details"), "Re-scan with `boab scan tls host:port` to record the negotiated version, suite and group.");
        }
        if (IsBroken(asset)) return A(5, (Severity.High, $"{name} is classically broken today"), CodeAdvice(p, asset, asset.Primitive is Primitive.Kem or Primitive.KeyAgreement, Severity.High));
        var asymmetric = asset.Primitive is Primitive.Signature or Primitive.Kem or Primitive.KeyAgreement or Primitive.Pke
            || asset.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Hybrid or PqcStatus.Resistant;
        if (!asymmetric) return null;
        var exchange = asset.Primitive is Primitive.Kem or Primitive.KeyAgreement || (asset.Primitive is null && IsKeyExchangeName(name));
        var rating = exchange ? RateKeyExchange(p, name, bits) : RateSignature(p, name, bits);
        // Code references are pattern matches, so lower confidence than parsed config.
        return A(5, (Milder(rating.Severity, Severity.Medium), rating.Issue), CodeAdvice(p, asset, exchange, rating.Severity));
    }

    private static Assessment AssessTls(Profile p, CryptoAsset asset)
    {
        var version = Text(asset, "tls_version") ?? "unknown";
        var suite = asset.AlgorithmName;
        var severity = Severity.Ok;
        var issues = new List<string>();
        if (version == "TLSv1.2")
        {
            severity = Severity.Medium;
            issues.Add(p switch
            {
                Profile.Nsa => "negotiated TLS 1.2: acceptable under CNSA 1.0 only where TLS 1.3 is not possible",
                Profile.Asd => "negotiated TLS 1.2: TLS 1.3 is required to adopt ML-KEM hybrid key exchange under ASD ISM",
                _ => "negotiated TLS 1.2: upgrade to TLS 1.3 to enable FIPS 203 ML-KEM key establishment"
            });
        }
        else if (version != "TLSv1.3")
        {
            severity = Severity.High;
            issues.Add($"negotiated {version}, below TLS 1.2");
        }

        var upper = suite.ToUpperInvariant();
        var weak = new[] { "RC4", "3DES", "CBC_SHA", "_NULL_" }.Any(upper.Contains);
        if (p == Profile.Nsa)
        {
            // CNSA 1.0 and 2.0 both require AES-256 and SHA-384.
            if (!(suite.Contains("AES_256") && suite.Contains("SHA384")))
            {
                severity = Worse(severity, Severity.Medium);
                issues.Add($"suite {suite} is not AES-256 with SHA-384");
            }
        }
        else if (weak)
        {
            severity = Severity.High;
            issues.Add(p == Profile.Asd ? $"suite {suite} uses deprecated or broken cryptography" : $"suite {suite} uses disallowed cryptography");
        }
        else if (p == Profile.Asd && upper.Contains("AES_128"))
        {
            severity = Worse(severity, Severity.Low);
            issues.Add($"suite {suite} uses AES-128; ASD ISM prefers AES-256 post-2030");
        }

        var probe = Text(asset, "pqc_probe");
        var advice = probe switch
        {
            "not_supported" => " Boab's post-quantum probe found no ML-KEM group this server accepts, so the server itself needs the change.",
            "inconclusive" => $" Boab's post-quantum probe was inconclusive, so confirm with a PQ-capable client (e.g. OpenSSL 3.5 `s_client -groups {(p == Profile.Nsa ? "SecP384r1MLKEM1024" : "X25519MLKEM768")}`).",
            _ => " Run `boab scan tls --probe-pqc` to find out whether the server accepts a post-quantum group."
        };
        var confirm = "";
        if (Number(asset, "negotiated_group_codepoint") is { } code && TlsGroupName(code) is { } group)
        {
            var (rating, issue) = RateKeyExchange(p, group, null);
            if (rating != Severity.Ok)
            {
                // A plain scan offers only x25519, secp256r1 and secp384r1, so a classical result does not
                // prove the server lacks PQC groups.
                var postQuantum = group.Contains("mlkem", StringComparison.OrdinalIgnoreCase) || group.Contains("Kyber");
                severity = Worse(severity, postQuantum ? rating : Milder(rating, Severity.Medium));
                issues.Add(postQuantum ? issue : $"key exchange {group} is classical");
                if (!postQuantum)
                    confirm = advice;
            }
        }
        else if (probe == "not_supported")
        {
            // This edition cannot see the group, but the probe rules out the rest.
            severity = Worse(severity, Milder(RateKeyExchange(p, "x25519", null).Item1, Severity.Medium));
            issues.Add("key exchange is classical");
            confirm = advice;
        }
        else
        {
            severity = Worse(severity, Severity.Low);
            issues.Add("key exchange group not recorded");
            confirm = advice;
        }
        var clean = p switch
        {
            Profile.Nsa => "TLS 1.3, CNSA suite and CNSA 2.0 key exchange",
            Profile.Asd => "TLS 1.3 with ASD-approved post-quantum key exchange",
            _ => "TLS 1.3 with FIPS 203 post-quantum key exchange"
        };
        return new Assessment(2, severity, issues.Count == 0 ? clean : string.Join("; ", issues), TlsAdvice(p) + confirm);
    }

    private static string? TlsGroupName(long codepoint) =>
        codepoint is >= 0 and <= ushort.MaxValue && Scanners.TlsScanner.GroupName((int)codepoint) is var name && name != "unknown" ? name : null;

    private static Assessment AssessTlsConfig(Profile p, CryptoAsset asset)
    {
        var groups = asset.ParameterSet["groups"] is JsonArray list ? list.OfType<JsonValue>().Select(v => v.TryGetValue<string>(out var s) ? s : null).OfType<string>() : [];
        Severity severity;
        var issues = new List<string>();
        // A group that cannot be used does not count: TLS 1.3 can be off, or the library too old.
        if (asset.PqcStatus == PqcStatus.Hybrid && groups.Any(g => RateKeyExchange(p, g, null).Severity == Severity.Ok)) severity = Severity.Ok;
        else if (asset.PqcStatus == PqcStatus.Hybrid)
        {
            severity = p == Profile.Nsa ? Severity.Medium : Severity.Ok;
            if (p == Profile.Nsa) issues.Add("post-quantum hybrid enabled but not at CNSA 2.0 level (SecP384r1MLKEM1024)");
        }
        else
        {
            severity = p == Profile.Nsa && asset.PqcStatus == PqcStatus.Vulnerable ? Severity.High : Severity.Medium;
            // The scanner knows which setting or version decided it.
            issues.Add(Text(asset, "pqc_reason") ?? "no post-quantum key exchange group configured");
        }
        if (Text(asset, "min_protocol") is { } min && min.ToLowerInvariant() is "sslv3" or "tlsv1" or "tlsv1.1")
        {
            severity = Severity.High;
            issues.Add($"MinProtocol {Text(asset, "min_protocol")} allows deprecated TLS versions");
        }
        var clean = p switch
        {
            Profile.Nsa => "CNSA 2.0 key exchange group configured",
            Profile.Asd => "ASD-approved post-quantum key exchange group configured",
            _ => "FIPS 203 post-quantum key exchange group configured"
        };
        return new Assessment(5, severity, issues.Count == 0 ? clean : string.Join("; ", issues), Text(asset, "server_software") is { } software ? WebServerAdvice(p, software) : TlsConfigAdvice(p));
    }

    /// <summary>How to turn on hybrid key exchange in one web server.</summary>
    private static string WebServerAdvice(Profile p, string software)
    {
        var groups = p == Profile.Nsa ? "SecP384r1MLKEM1024:P-384" : "X25519MLKEM768:X25519";
        var hybrid = groups.Split(':')[0];
        var check = software switch
        {
            "PostgreSQL" => "`boab scan tls --probe-pqc <host>:5432`",
            "MariaDB" => "`boab scan tls --probe-pqc <host>:3306`",
            "Postfix" => "`boab scan tls --probe-pqc <host>:25`",
            _ => "`boab scan tls --probe-pqc`"
        };
        // No setting makes MySQL hybrid.
        if (software == "MySQL") return "MySQL 9.7 and earlier cannot use hybrid key exchange. Until a release that can, carry its connections inside one that does, such as a TLS 1.3 tunnel or proxy with OpenSSL 3.5, and set `tls_version = TLSv1.2,TLSv1.3`.";
        if (software == "MariaDB") return $"Run MariaDB with OpenSSL 3.5 or later, set `Groups = {groups}` in `openssl.cnf` and `tls_version = TLSv1.2,TLSv1.3` for MariaDB, and check the result with {check}.";
        var needs = software switch { "PostgreSQL" => " 18 or later", "Postfix" => " 3.11 or later", _ => "" };
        var settings = software switch
        {
            "PostgreSQL" => $"`ssl_groups = '{groups}'` and `ssl_min_protocol_version = 'TLSv1.2'`",
            "Postfix" => $"`tls_eecdh_auto_curves = ?{hybrid}:DEFAULT` and `smtpd_tls_protocols = >=TLSv1.2`",
            "Redis" or "Valkey" => $"`tls-protocols \"TLSv1.2 TLSv1.3\"` and, if this version has the setting, `tls-groups {groups}`",
            "Dovecot" => $"`ssl_curve_list = {groups}` and `ssl_min_protocol = TLSv1.2`",
            "nginx" => $"`ssl_ecdh_curve {groups};` and `ssl_protocols TLSv1.2 TLSv1.3;`",
            "HAProxy" => $"`ssl-default-bind-curves {groups}` and `ssl-default-bind-options ssl-min-ver TLSv1.2`",
            _ => $"`SSLOpenSSLConfCmd Groups {groups}` and `SSLProtocol -all +TLSv1.2 +TLSv1.3`"
        };
        return $"Run {software}{needs} with OpenSSL 3.5 or later, set {settings}, and check the result with {check}.";
    }

    private static Assessment AssessCertificate(Profile p, CryptoAsset asset, DateTimeOffset today)
    {
        var subject = Text(asset, "subject") ?? "";
        var root = subject.Length > 0 && Text(asset, "issuer") == subject;
        var bits = Number(asset, "key_size_bits");
        var (severity, issue) = RateSignature(p, asset.AlgorithmName, bits);
        if (IsBroken(asset)) (severity, issue) = (Severity.High, $"{asset.AlgorithmName} is classically broken today");
        else if (Text(asset, "public_key_curve") is { } curve)
        {
            var key = RateSignature(p, curve.Equals("sm2", StringComparison.OrdinalIgnoreCase) ? "SM2" : $"ECDSA-{curve}", bits);
            if (key.Severity >= severity) (severity, issue) = key;
        }
        if (Number(asset, "not_after_unix") is { } expiry)
        {
            DateTimeOffset? date = expiry is >= -62_135_596_800 and <= 253_402_300_799 ? DateTimeOffset.FromUnixTimeSeconds(expiry) : null;
            if (expiry < today.ToUnixTimeSeconds())
            {
                severity = Severity.High;
                issue += date is { } d ? $"; certificate expired on {d.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture)}" : "; certificate is expired";
            }
            else if (severity > Severity.Ok && expiry >= EndOf2030Unix)
            {
                if (p == Profile.Asd || (p == Profile.Nist && expiry >= EndOf2035Unix)) severity = Severity.High;
                if (date is { } d)
                    issue += $"; valid until {d.Year}, past the " + p switch
                    {
                        Profile.Nsa => "ASD 2030 completion milestone",
                        Profile.Asd => "ASD 2030 cessation deadline",
                        _ => expiry >= EndOf2035Unix ? "NIST IR 8547 2035 disallowance deadline" : "NIST IR 8547 2030 deprecation milestone"
                    };
            }
        }
        var advice = (p, root) switch
        {
            (Profile.Nsa, true) => "Root of trust: stand up an ML-DSA-87 CA or root (or contract a provider who runs one); until then keep roots at RSA-3072+ or P-384 and plan the cross-over.",
            (Profile.Nsa, false) => "Reissue on approved algorithms (RSA-3072+/P-384 now, ML-DSA-87 when your CA supports it), retire the old chain and record an owner.",
            (Profile.Asd, true) => "Root of trust: plan an ML-DSA-65/87 or SLH-DSA issuing hierarchy so classical roots are retired by end of 2030; record an owner.",
            (Profile.Asd, false) => "Replace expired or weak certificates immediately; plan reissuance on FIPS 204 ML-DSA-65/87 or FIPS 205 SLH-DSA before end of 2030 and record an owner.",
            (_, true) => "Root of trust: stand up FIPS 204 ML-DSA or FIPS 205 SLH-DSA roots ahead of the 2030 deprecation and 2035 disallowance milestones.",
            (_, false) => "Replace expired or disallowed certificates immediately; transition leaf and intermediate certificates to FIPS 204 ML-DSA or FIPS 205 SLH-DSA before 2030/2035."
        };
        return new Assessment(root ? 3 : 4, severity, issue, advice, root);
    }

    private static List<string> HighValueReasons(CryptoAsset asset, BoabSystem? system, bool root, DateTimeOffset today)
    {
        var reasons = new List<string>();
        if (system?.Criticality == Criticality.MissionCritical) reasons.Add("mission-critical system");
        if (system?.Criticality == Criticality.Essential) reasons.Add("essential system");
        if (system?.IsSoci == true) reasons.Add("SOCI asset");
        if ((asset.DataRetentionHorizonYear ?? today.UtcDateTime.Year + system?.ExpectedDataLifetimeYears) > 2030) reasons.Add("long-lived data");
        if ((asset.DataClassification ?? system?.Classification) is Classification.Protected or Classification.Secret or Classification.TopSecret) reasons.Add("classified data");
        if (Scoring.IsTlsEndpoint(asset)) reasons.Add("network-facing endpoint");
        if (root) reasons.Add("root of trust");
        if (Text(asset, "kind") == "kms_key" && asset.Primitive == Primitive.Signature) reasons.Add("signing key");
        return reasons;
    }

    /// <summary>Published identifiers for an item. src/guidance.rs says what each ISM control covers.</summary>
    private static List<string> Controls(Profile p, int action, CryptoAsset asset)
    {
        var n = Norm(asset.AlgorithmName);
        var exchange = asset.Primitive is Primitive.KeyAgreement or Primitive.Kem || new[] { "ml-kem", "mlkem", "kyber", "x25519", "x448", "ecdh", "xwing", "x-wing" }.Any(n.Contains);
        var dh = n.Contains("ffdhe") || n.StartsWith("dh", StringComparison.Ordinal) || n.Contains("diffie");
        var stateful = n.StartsWith("lms", StringComparison.Ordinal) || n.StartsWith("hss", StringComparison.Ordinal) || n.Contains("xmss");
        var code = Text(asset, "kind") != "ssh_config_algorithm";
        var hash = n.Contains("sha") && !n.Contains("rsa") && !n.Contains("dsa");
        if (p == Profile.Nsa)
            return action switch
            {
                2 => ["NSA PP-26-4956 Action 2", "CNSA 2.0", "CNSA 1.0"],
                6 => ["NSA PP-26-4956 Action 6", "CNSA 1.0"],
                _ => [$"NSA PP-26-4956 Action {action}", "CNSA 2.0"]
            };
        if (p == Profile.Asd)
            return action switch
            {
                2 => ["ISM-1139", "ISM-0469", "ISM-1995", "ISM-1917"],
                3 => ["ISM-0471", "ISM-1991", "ISM-1917"],
                4 when exchange => ["ISM-0471", "ISM-0474", "ISM-1995", "ISM-1917"],
                4 => ["ISM-0471", "ISM-1991", "ISM-1917"],
                // A broken cipher or hash is replaced by an approved one, not by a signature.
                5 when n.Contains("aes") || (code && asset.Primitive is Primitive.BlockCipher or Primitive.StreamCipher) => ["ISM-1769", "ISM-1917"],
                5 when hash || (code && asset.Primitive is Primitive.Hash or Primitive.Mac) => ["ISM-1766", "ISM-1767", "ISM-1917"],
                5 when dh => ["ISM-0471", "ISM-0472", "ISM-1917"],
                5 when exchange => ["ISM-0471", "ISM-0474", "ISM-1995", "ISM-1917"],
                5 when Text(asset, "kind") is "ssh_config_algorithm" or "openssl_config" or "os_crypto_policy" or "tls_server_config" => ["ISM-0469", "ISM-0471", "ISM-1917"],
                5 when asset.AssetType == AssetType.LibraryDependency => ["ISM-1917", "ISM-1990"],
                5 => ["ISM-0471", "ISM-1991", "ISM-1917"],
                _ => ["ISM-1917", "ISM-0471"]
            };
        return action switch
        {
            2 => ["NIST IR 8547", "FIPS 203", "SP 800-52r2"],
            3 => ["NIST IR 8547", "FIPS 204", "FIPS 205"],
            4 when IsBroken(asset) => ["NIST IR 8547", "SP 800-131A", "FIPS 204"],
            4 when stateful => ["NIST IR 8547", "SP 800-208"],
            4 when exchange => ["NIST IR 8547", "FIPS 203"],
            4 => ["NIST IR 8547", "FIPS 204", "FIPS 205"],
            5 when IsBroken(asset) => ["NIST IR 8547", "SP 800-131A"],
            5 when exchange || dh => ["NIST IR 8547", "FIPS 203"],
            5 => ["NIST IR 8547", "FIPS 203", "FIPS 204", "FIPS 205"],
            _ => ["NIST IR 8547"]
        };
    }

    // --- Report --------------------------------------------------------------

    public static CheckReport Check(BoabWorkspace ws, string profileName, string? systemFilter = null)
    {
        var p = ParseProfile(profileName);
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var scans = BoabWorkspace.ListScans(ws);
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var today = DateTimeOffset.UtcNow;
        BoabSystem? scoped = null;
        if (!string.IsNullOrWhiteSpace(systemFilter))
        {
            scoped = BoabWorkspace.RequireSystem(systems, systemFilter);
            systems = [scoped];
            inventory = inventory.Where(a => a.SystemId == scoped.Id).ToList();
        }

        var texts = p switch { Profile.Nsa => NsaActions, Profile.Asd => AsdActions, _ => NistActions };
        var actions = texts.Select((t, i) => new CheckAction(i + 1, t.Title, t.Guidance, [])).ToList();
        var places = CodePlaces.Find(ws, scans);
        int accepted = 0, notInScope = 0;
        foreach (var asset in inventory)
        {
            if (asset.MigrationStatus is MigrationStatus.Migrated or MigrationStatus.NotApplicable) { accepted++; continue; }
            if (Assess(p, asset, today) is not { } found) { notInScope++; continue; }
            if (asset.MigrationDifficulty == MigrationDifficulty.HardwareLocked && found.Severity >= Severity.Medium)
                found = found with { Action = 6, Recommendation = HardwareLockedAdvice(p) };
            var system = systems.FirstOrDefault(s => s.Id == asset.SystemId);
            actions[found.Action - 1].Items.Add(new CheckItem(found.Severity, asset, system?.Name, found.Issue, found.Recommendation,
                HighValueReasons(asset, system, found.Root, today), Controls(p, found.Action, asset), places.TryGetValue(asset.Id, out var at) ? CodePlaces.Text(at) : [], Scoring.ScoreAsset(asset, system, today, weights).Priority));
        }
        foreach (var action in actions)
        {
            var sorted = action.Items.OrderByDescending(i => i.Severity).ThenBy(i => i.HighValue.Count == 0).ThenByDescending(i => i.Priority).ThenBy(i => i.Asset.Name, StringComparer.Ordinal).ToList();
            action.Items.Clear();
            action.Items.AddRange(sorted);
        }

        int Scans(ScanType type) => scans.Count(s => s.ScanType == type);
        return new CheckReport(p, scoped?.Name, systems.Count, systems.Count(s => s.IsSoci || s.Criticality is Criticality.MissionCritical or Criticality.Essential),
        [
            ("TLS endpoints", Scans(ScanType.TlsEndpoint), "boab scan tls api.example.com:443"),
            ("Certificates and PKI", Scans(ScanType.CertificateStore), "boab scan certs /etc/pki"),
            ("SSH, OpenSSL and VPN config", Scans(ScanType.HostCrypto), "boab scan host /"),
            ("KMS and signing keys", Scans(ScanType.KmsListing), "boab scan kms aws-describe-key.json"),
            ("Source code", Scans(ScanType.Codebase), "boab scan codebase .")
        ], actions, accepted, notInScope);
    }

    private static JsonArray Strings(IEnumerable<string> values) => new(values.Select(v => (JsonNode?)v).ToArray());

    public static string RenderJson(CheckReport r)
    {
        static JsonObject Counts(Func<Severity, int> count) => new() { ["high"] = count(Severity.High), ["medium"] = count(Severity.Medium), ["low"] = count(Severity.Low), ["ok"] = count(Severity.Ok) };
        static JsonObject Item(CheckItem i)
        {
            var item = new JsonObject
            {
                ["severity"] = i.Severity.ToString().ToLowerInvariant(),
                ["asset_id"] = i.Asset.Id.ToString(),
                ["asset"] = i.Asset.Name,
                ["algorithm"] = i.Asset.AlgorithmName,
                ["system"] = i.System,
                ["issue"] = i.Issue,
                ["recommendation"] = i.Recommendation,
                ["high_value"] = Strings(i.HighValue)
            };
            if (i.Controls.Count > 0) item["controls"] = Strings(i.Controls);
            if (i.Locations.Count > 0) item["locations"] = Strings(i.Locations);
            item["priority"] = CanonicalJson.Score(i.Priority);
            return item;
        }
        var sources = Sources(r.Profile);
        var json = new JsonObject
        {
            ["guidance"] = Name(r.Profile),
            ["title"] = Title(r.Profile),
            ["source"] = sources[0].Url,
            ["sources"] = new JsonArray(sources.Select(s => (JsonNode?)new JsonObject { ["title"] = s.Title, ["url"] = s.Url }).ToArray()),
            ["target_profile"] = Target(r.Profile)
        };
        if (r.System is not null) json["system"] = r.System;
        json["systems"] = r.Systems;
        json["high_value_systems"] = r.HighValueSystems;
        json["coverage"] = new JsonArray(r.Coverage.Select(c => (JsonNode?)new JsonObject { ["area"] = c.Area, ["scans"] = c.Scans, ["hint"] = c.Hint }).ToArray());
        json["actions"] = new JsonArray(r.Actions.Select(a => (JsonNode?)new JsonObject
        {
            ["action"] = a.Number,
            ["title"] = a.Title,
            ["guidance"] = a.Guidance,
            ["counts"] = Counts(a.Count),
            ["items"] = new JsonArray(a.Items.Select(i => (JsonNode?)Item(i)).ToArray())
        }).ToArray());
        json["totals"] = Counts(r.Total);
        json["accepted"] = r.Accepted;
        json["not_in_scope"] = r.NotInScope;
        return CanonicalJson.Pretty(json) + "\n";
    }

    /// <param name="limit">Most items to list per action; 0 for all.</param>
    public static string RenderText(CheckReport r, int limit)
    {
        var sb = new StringBuilder();
        void Line(string text) => sb.Append(text).Append('\n');
        Line(Heading(r.Profile));
        Line($"Guidance:  {Title(r.Profile)}");
        Line($"Target:    {Target(r.Profile)}");
        if (r.System is not null) Line($"System:    {r.System}");
        Line($"Systems:   {r.Systems} registered, {r.HighValueSystems} high value (mission-critical, essential or SOCI)");
        foreach (var a in r.Actions)
        {
            Line($"\n{a.Number}. {a.Title}    high {a.Count(Severity.High)} | medium {a.Count(Severity.Medium)} | low {a.Count(Severity.Low)} | ok {a.Count(Severity.Ok)}");
            Line($"   {a.Guidance}");
            if (a.Number == 1)
            {
                foreach (var c in r.Coverage) Line(c.Scans > 0 ? $"   [x] {c.Area,-24} {c.Scans} scan(s)" : $"   [ ] {c.Area,-24} not scanned: {c.Hint}");
                if (r.Systems == 0) Line($"   [ ] {"Business systems",-24} none registered: boab system add --name \"Payments\" --criticality mission_critical");
            }
            if (a.Number == 6 && a.Items.Count == 0) Line("   Mark assets that cannot be upgraded with `boab inventory edit <id> --difficulty hardware_locked` to build the triage list.");
            var open = a.Items.Where(i => i.Severity > Severity.Ok).ToList();
            var shown = limit == 0 ? open.Count : Math.Min(limit, open.Count);
            foreach (var i in open.Take(shown))
            {
                Line($"   {i.Severity.ToString().ToUpperInvariant(),-6} {i.Asset.Name}{(i.HighValue.Count > 0 ? $" [high value: {string.Join(", ", i.HighValue)}]" : "")}");
                if (i.Locations.Count > 0) Line($"          at {CodePlaces.Summary(i.Locations)}");
                Line($"          {i.Issue}");
                Line($"          -> {i.Recommendation}");
                if (i.Controls.Count > 0) Line($"          controls: {string.Join(", ", i.Controls)}");
                Line($"          id {i.Asset.Id}");
            }
            if (open.Count > shown) Line($"   ... and {open.Count - shown} more (use --limit 0 to show all)");
        }
        Line($"\nSummary: {r.Total(Severity.High)} high, {r.Total(Severity.Medium)} medium, {r.Total(Severity.Low)} low; {r.Total(Severity.Ok)} asset(s) meet {TargetLabel(r.Profile)}; {r.Accepted} migrated or accepted; {r.NotInScope} symmetric asset(s) outside the profile's scope.");
        var sources = Sources(r.Profile);
        Line($"Source:  {sources[0].Url}");
        Line("Sources:");
        foreach (var s in sources) Line($"  - {s.Title}: {s.Url}");
        return sb.ToString();
    }

    /// <param name="limit">Most items to list per action; 0 for all.</param>
    public static string RenderMarkdown(CheckReport r, int limit = 0)
    {
        static string Cell(string text) => text.Replace("|", "\\|").Replace('\r', ' ').Replace('\n', ' ');
        var sb = new StringBuilder();
        void Line(string text = "") => sb.Append(text).Append('\n');
        Line($"# {Heading(r.Profile)}\n");
        Line($"- **Guidance:** {Title(r.Profile)}");
        Line($"- **Target:** {Target(r.Profile)}");
        if (r.System is not null) Line($"- **System:** {Cell(r.System)}");
        Line($"- **Systems:** {r.Systems} registered, {r.HighValueSystems} high value (mission-critical, essential, or SOCI)\n");
        Line("## Summary\n");
        Line($"| High | Medium | Low | Meets {Cell(TargetLabel(r.Profile))} | Migrated / accepted | Outside scope |");
        Line("| ---: | ---: | ---: | ---: | ---: | ---: |");
        Line($"| {r.Total(Severity.High)} | {r.Total(Severity.Medium)} | {r.Total(Severity.Low)} | {r.Total(Severity.Ok)} | {r.Accepted} | {r.NotInScope} |\n");
        foreach (var a in r.Actions)
        {
            Line($"## {a.Number}. {a.Title} (high: {a.Count(Severity.High)}, medium: {a.Count(Severity.Medium)}, low: {a.Count(Severity.Low)}, ok: {a.Count(Severity.Ok)})\n");
            Line($"{a.Guidance}\n");
            if (a.Number == 1)
            {
                foreach (var c in r.Coverage) Line(c.Scans > 0 ? $"- [x] **{c.Area}:** {c.Scans} scan(s)" : $"- [ ] **{c.Area}:** not scanned (`{c.Hint}`)");
                if (r.Systems == 0) Line("- [ ] **Business systems:** none registered (`boab system add --name \"Payments\" --criticality mission_critical`)");
                Line();
            }
            if (a.Number == 6 && a.Items.Count == 0) Line("_Mark assets that cannot be upgraded with `boab inventory edit <id> --difficulty hardware_locked` to build the triage list._\n");
            var open = a.Items.Where(i => i.Severity > Severity.Ok).ToList();
            var shown = limit == 0 ? open.Count : Math.Min(limit, open.Count);
            if (shown == 0) continue;
            Line("| Severity | Asset | Controls | High-value factors | Issue | Recommendation |\n| --- | --- | --- | --- | --- | --- |");
            foreach (var i in open.Take(shown))
                Line($"| `{i.Severity.ToString().ToUpperInvariant()}` | {Cell(i.Locations.Count > 0 ? $"{i.Asset.Name} ({CodePlaces.Summary(i.Locations)})" : i.Asset.Name)} | {(i.Controls.Count > 0 ? string.Join(", ", i.Controls.Select(c => $"`{Cell(c)}`")) : "-")} | {(i.HighValue.Count > 0 ? Cell(string.Join(", ", i.HighValue)) : "-")} | {Cell(i.Issue)} | {Cell(i.Recommendation)} |");
            if (open.Count > shown) Line($"\n_... and {open.Count - shown} more (use `--limit 0` to show all)._");
            Line();
        }
        Line("## Sources\n");
        foreach (var s in Sources(r.Profile)) Line($"- [{s.Title}]({s.Url})");
        return sb.ToString();
    }
}
