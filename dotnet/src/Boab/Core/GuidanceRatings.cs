using System.Globalization;
using Boab.Models;

namespace Boab.Core;

/// <summary>
/// How each published profile rates an algorithm, and what it advises. Port of the rating tables in the
/// Rust edition's `src/guidance.rs`; the wording is the same so results can be compared.
/// </summary>
public static partial class Guidance
{
    private static string Norm(string name) => name.ToLowerInvariant().Replace('_', '-').Replace(' ', '-').Replace('/', '-');

    private static long? CurveInName(string n) => new long[] { 521, 384, 256, 224, 192 }.Where(b => n.Contains($"p{b}") || n.Contains($"p-{b}")).Select(b => (long?)b).FirstOrDefault();

    private static long? GroupSizeInName(string n)
    {
        while (n.StartsWith("ffdhe", StringComparison.Ordinal)) n = n[5..];
        return ulong.TryParse(n, NumberStyles.None, CultureInfo.InvariantCulture, out var size) ? (long)size : null;
    }

    private static (Severity Severity, string Issue) SignatureNsa(string name, long? bits)
    {
        var n = Norm(name);
        if (n.Contains("ml-dsa-87") || n.Contains("mldsa87"))
            return (Severity.Ok, "ML-DSA-87 meets CNSA 2.0");
        if (n.Contains("ml-dsa") || n.Contains("mldsa") || n.Contains("dilithium"))
        {
            if (n.Contains("dilithium"))
                return (Severity.Medium, $"{name} is pre-standard Dilithium; CNSA 2.0 requires finalised FIPS 204 ML-DSA-87");
            return n.Contains("44") || n.Contains("65")
                ? (Severity.Medium, $"{name} is post-quantum but below the CNSA 2.0 level (ML-DSA-87)")
                : (Severity.Low, "ML-DSA parameter set not recorded; CNSA 2.0 requires ML-DSA-87");
        }
        if (n.StartsWith("lms", StringComparison.Ordinal) || n.StartsWith("hss", StringComparison.Ordinal) || n.Contains("xmss"))
            return (Severity.Ok, "LMS/XMSS meets CNSA 2.0 for firmware and software signing");
        if (n.Contains("slh-dsa") || n.Contains("sphincs") || n.Contains("falcon") || n.Contains("fn-dsa"))
            return (Severity.Low, $"{name} is post-quantum but not part of CNSA 2.0 (ML-DSA-87, or LMS/XMSS for firmware)");
        if (n.Contains("bls12") || n.Contains("bn254") || n.Contains("bn256") || n.Contains("pairing"))
            return (Severity.High, $"{name} is pairing-based cryptography, which CNSA does not approve");
        if (n.Contains("ed25519") || n.Contains("ed448") || n.Contains("eddsa"))
            return (Severity.High, $"{name} (EdDSA) is outside CNSA; only P-384/P-521 curves qualify");
        if (n.Contains("ecdsa") || n == "ec" || n.Contains("secp") || n.Contains("sm2") || n.Contains("brainpool"))
        {
            var curve = bits ?? CurveInName(n);
            return curve switch
            {
                _ when n.Contains("k1")
                    || n.Contains("256k")
                    || n.Contains("sm2")
                    || n.Contains("brainpool") => (Severity.High, $"{name} uses a curve outside CNSA"),
                384 or 521 => (Severity.Medium, $"{name} meets CNSA 1.0 only; quantum-vulnerable"),
                { } b => (Severity.High, $"{name} uses P-{b}, below the CNSA minimum of P-384"),
                null => (Severity.Medium, $"{name}: curve not recorded; CNSA requires P-384 or P-521 in the interim"),
            };
        }
        if (n.Contains("dsa"))
            return (Severity.High, $"{name} (DSA) is not CNSA-approved");
        if (n.Contains("rsa"))
        {
            return bits switch
            {
                { } b when b >= 3072 => (Severity.Medium, $"RSA-{b} meets CNSA 1.0 only; quantum-vulnerable"),
                { } b => (Severity.High, $"RSA-{b} is below the CNSA 1.0 minimum of 3072 bits"),
                null => (Severity.Medium, $"{name}: key size not recorded; CNSA 1.0 requires RSA-3072 or larger"),
            };
        }
        return (Severity.Low, $"{name}: could not classify against CNSA 2.0; review manually");
    }

    private static (Severity Severity, string Issue) KeyExchangeNsa(string name, long? bits)
    {
        var n = Norm(name).Replace("-", "");
        var draft = n.Contains("kyber") || n.Contains("sntrup");
        var mlkem = n.Contains("mlkem");
        var hybrid = n.Contains("x25519")
            || n.Contains("25519")
            || n.Contains("secp")
            || n.Contains("p256")
            || n.Contains("p384")
            || n.Contains("xwing");
        if (mlkem || draft || n.Contains("xwing"))
        {
            if (draft)
                return (Severity.Medium, $"{name} uses a pre-standard PQ draft; CNSA 2.0 requires finalised FIPS 203 ML-KEM-1024");
            var p384 = n.Contains("384") || !(n.Contains("25519") || n.Contains("256"));
            return n.Contains("1024") && p384 ? (Severity.Ok, $"{name} meets CNSA 2.0") : hybrid ? (Severity.Medium, $"{name} is post-quantum hybrid but not CNSA 2.0 (SecP384r1MLKEM1024 or ML-KEM-1024)") : (Severity.Medium, $"{name} is post-quantum but below CNSA 2.0 (ML-KEM-1024)");
        }
        if (n.Contains("384") || n.Contains("521"))
            return (Severity.Medium, $"{name} meets CNSA 1.0 only; quantum-vulnerable");
        if (n.Contains("ffdhe") || n.StartsWith("dh", StringComparison.Ordinal) || n.Contains("diffiehellman"))
        {
            var size = bits ?? GroupSizeInName(n);
            return size switch
            {
                { } b when b >= 3072 && !n.Contains("sha1") => (Severity.Medium, $"{name} ({b}-bit) meets CNSA 1.0 only; quantum-vulnerable"),
                null when !n.Any(char.IsAsciiDigit) => (Severity.Medium, $"{name}: group size not recorded; CNSA 1.0 requires 3072 bits or more, and it is quantum-vulnerable"),
                _ => (Severity.High, $"{name} is a deprecated Diffie-Hellman group (below 3072 bits or SHA-1)"),
            };
        }
        if (n.Contains("rsa"))
        {
            return bits switch
            {
                { } b when b >= 3072 => (Severity.Medium, $"RSA-{b} key transport meets CNSA 1.0 only"),
                _ => (Severity.High, $"{name} key transport is below CNSA 1.0 (RSA-3072)"),
            };
        }
        if (n.Contains("25519") || n.Contains("448") || n.Contains("256") || n.Contains("ecdh"))
            return (Severity.High, $"{name} is outside CNSA (P-384 or ML-KEM-1024 required)");
        return (Severity.Low, $"{name}: could not classify against CNSA 2.0; review manually");
    }

    private static (Severity Severity, string Issue) SymmetricNsa(string name)
    {
        var n = Norm(name);
        if (n.Contains("sha3-"))
            return (Severity.Low, $"{name}: CNSA 2.0 allows SHA3-384/512 only for internal hardware integrity (e.g. boot checks)");
        string[] ok = [
        "aes-256", "aes256", "sha-384", "sha384", "sha-512", "sha512",
        ];
        if (ok.Any(n.Contains))
            return (Severity.Ok, $"{name} meets CNSA 2.0");
        return (Severity.Low, $"{name} is below CNSA 2.0 (AES-256, SHA-384/512)");
    }

    private static (Severity Severity, string Issue) SignatureAsd(string name, long? bits)
    {
        var n = Norm(name);
        if (n.Contains("ml-dsa-87") || n.Contains("mldsa87"))
            return (Severity.Ok, $"{name} meets ASD ISM-1991 and ISM-1917 post-quantum signature guidance");
        if (n.Contains("ml-dsa-65") || n.Contains("mldsa65"))
            return (Severity.Ok, $"{name} is approved under ASD ISM-1991 today (prefer ML-DSA-87 for post-2030 longevity)");
        if (n.Contains("ml-dsa-44") || n.Contains("mldsa44"))
            return (Severity.Low, $"{name} is FIPS 204 Category 2; ASD recommends ML-DSA-65 or ML-DSA-87 for high-value systems");
        if (n.Contains("ml-dsa") || n.Contains("mldsa"))
            return (Severity.Low, "ML-DSA parameter set not recorded; confirm ML-DSA-65 or ML-DSA-87 under ASD ISM");
        if (n.Contains("slh-dsa") || n.Contains("slhdsa"))
            return (Severity.Ok, $"{name} (FIPS 205) meets ASD ISM post-quantum guidance");
        if (n.StartsWith("lms", StringComparison.Ordinal) || n.StartsWith("hss", StringComparison.Ordinal) || n.Contains("xmss"))
            return (Severity.Ok, "LMS/XMSS (SP 800-208) is approved for stateful software and firmware signing");
        if (n.Contains("dilithium") || n.Contains("sphincs"))
            return (Severity.Medium, $"{name} is a pre-standard draft; upgrade to finalised FIPS 204 ML-DSA or FIPS 205 SLH-DSA");
        if (n.Contains("falcon") || n.Contains("fn-dsa"))
            return (Severity.Low, $"{name} is not yet finalised as a FIPS standard; prefer FIPS 204 ML-DSA-65/87");
        if (n.Contains("dsa") && !n.Contains("ecdsa") && !n.Contains("eddsa"))
            return (Severity.High, $"{name} (DSA) is not an ASD-approved cryptographic algorithm");
        if (n.Contains("ed25519") || n.Contains("ed448") || n.Contains("eddsa"))
            return (Severity.Medium, $"{name} is quantum-vulnerable; ASD ISM requires ceasing traditional asymmetric crypto by end of 2030");
        if (n.Contains("ecdsa") || n == "ec" || n.Contains("secp") || n.Contains("sm2") || n.Contains("brainpool"))
        {
            if (n.Contains("k1") || n.Contains("256k") || n.Contains("sm2") || n.Contains("brainpool"))
                return (Severity.High, $"{name} uses a curve outside ASD-Approved Cryptographic Algorithms (AACA)");
            var curve = bits ?? CurveInName(n);
            return curve switch
            {
                { } b when b < 256 => (Severity.High, $"{name} (P-{b}) is below ASD ISM minimum classical curve strength (P-256)"),
                { } b => (Severity.Medium, $"{name} (P-{b}) is classically approved today but quantum-vulnerable; cease by end of 2030"),
                null => (Severity.Medium, $"{name} is quantum-vulnerable; cease traditional asymmetric crypto by end of 2030"),
            };
        }
        if (n.Contains("rsa"))
        {
            return bits switch
            {
                { } b when b < 2048 => (Severity.High, $"RSA-{b} is below the ASD ISM minimum classical key size of 2048 bits"),
                { } b => (Severity.Medium, $"RSA-{b} is classically approved today but quantum-vulnerable; cease by end of 2030"),
                null => (Severity.Medium, $"{name} is quantum-vulnerable; verify key size >= 2048 now and cease by end of 2030"),
            };
        }
        return (Severity.Low, $"{name}: could not classify against ASD ISM; review manually");
    }

    private static (Severity Severity, string Issue) KeyExchangeAsd(string name, long? bits)
    {
        var n = Norm(name).Replace("-", "");
        if (n.Contains("mlkem1024"))
            return (Severity.Ok, $"{name} meets ASD ISM-1995 and ISM-1917 post-quantum key establishment guidance");
        if (n.Contains("mlkem768"))
            return (Severity.Ok, $"{name} is approved under ASD ISM-1995 today (prefer ML-KEM-1024 for post-2030 longevity)");
        if (n.Contains("mlkem512"))
            return (Severity.Low, $"{name} is FIPS 203 Category 1; ASD recommends ML-KEM-768 or ML-KEM-1024");
        if (n.Contains("mlkem"))
            return (Severity.Low, "ML-KEM parameter set not recorded; confirm ML-KEM-768 or ML-KEM-1024 under ASD ISM");
        if (n.Contains("xwing"))
            return (Severity.Ok, $"{name} provides ML-KEM-768 hybrid key establishment");
        if (n.Contains("kyber") || n.Contains("sntrup"))
            return (Severity.Medium, $"{name} is a pre-standard PQ draft; upgrade to finalised FIPS 203 ML-KEM-768 or ML-KEM-1024");
        if (n.Contains("ffdhe") || n.StartsWith("dh", StringComparison.Ordinal) || n.Contains("diffiehellman"))
        {
            var size = bits ?? GroupSizeInName(n);
            return size switch
            {
                { } b when b >= 2048 && !n.Contains("sha1") => (Severity.Medium, $"{name} ({b}-bit) is quantum-vulnerable; migrate to ML-KEM hybrid by end of 2030"),
                null when !n.Any(char.IsAsciiDigit) => (Severity.Medium, $"{name}: group size not recorded; ASD ISM requires 2048 bits or more, and it is quantum-vulnerable"),
                _ => (Severity.High, $"{name} is a weak Diffie-Hellman group (below 2048 bits or SHA-1)"),
            };
        }
        if (n.Contains("rsa"))
        {
            return bits switch
            {
                { } b when b < 2048 => (Severity.High, $"RSA-{b} key transport is below ASD ISM minimum 2048 bits"),
                _ => (Severity.Medium, $"{name} key transport is quantum-vulnerable; migrate to ML-KEM by end of 2030"),
            };
        }
        if (n.Contains("25519") || n.Contains("448") || n.Contains("256") || n.Contains("384") || n.Contains("521") || n.Contains("ecdh"))
            return (Severity.Medium, $"{name} is quantum-vulnerable; transition to ML-KEM-768/1024 hybrid by end of 2030");
        return (Severity.Low, $"{name}: could not classify against ASD ISM; review manually");
    }

    private static (Severity Severity, string Issue) SymmetricAsd(string name)
    {
        var n = Norm(name);
        if (new[] { "aes-256", "aes256", "chacha20", "sha-256", "sha256", "sha-384", "sha384", "sha-512", "sha512", "sha3-256", "sha3-384", "sha3-512" }.Any(n.Contains))
            return (Severity.Ok, $"{name} meets ASD ISM symmetric guidance");
        return n.Contains("aes-128") || n.Contains("aes128") || n.Contains("aes-192")
            ? (Severity.Low, $"{name} is acceptable today; ASD ISM-1769 does not approve AES-128 or AES-192 beyond 2030 (migrate to AES-256)")
            : (Severity.Low, $"{name}: review symmetric strength against ASD ISM (AES-256, SHA-256/384/512)");
    }

    private static (Severity Severity, string Issue) SignatureNist(string name, long? bits)
    {
        var n = Norm(name);
        if (n.Contains("ml-dsa") || n.Contains("mldsa"))
            return (Severity.Ok, $"{name} meets NIST FIPS 204 / IR 8547 post-quantum signature guidance");
        if (n.Contains("slh-dsa") || n.Contains("slhdsa"))
            return (Severity.Ok, $"{name} meets NIST FIPS 205 / IR 8547 post-quantum signature guidance");
        if (n.StartsWith("lms", StringComparison.Ordinal) || n.StartsWith("hss", StringComparison.Ordinal) || n.Contains("xmss"))
            return (Severity.Ok, "LMS/XMSS meets NIST SP 800-208 for stateful software and firmware signing");
        if (n.Contains("dilithium") || n.Contains("sphincs"))
            return (Severity.Medium, $"{name} is a pre-standard draft; migrate to finalised FIPS 204 ML-DSA or FIPS 205 SLH-DSA");
        if (n.Contains("falcon") || n.Contains("fn-dsa"))
            return (Severity.Low, $"{name} (draft FIPS 206) is not yet finalised; prefer FIPS 204 ML-DSA or FIPS 205 SLH-DSA");
        if (n.Contains("dsa") && !n.Contains("ecdsa") && !n.Contains("eddsa"))
            return (Severity.High, $"{name} (DSA) is disallowed by NIST SP 800-131A / IR 8547");
        if (n.Contains("ed25519") || n.Contains("ed448") || n.Contains("eddsa"))
            return (Severity.Medium, $"{name} is quantum-vulnerable; NIST IR 8547 deprecates EdDSA after 2030 and disallows it after 2035");
        if (n.Contains("ecdsa") || n == "ec" || n.Contains("secp") || n.Contains("sm2") || n.Contains("brainpool"))
        {
            if (n.Contains("k1") || n.Contains("256k") || n.Contains("sm2") || n.Contains("brainpool"))
                return (Severity.High, $"{name} uses a curve outside NIST FIPS 186-5");
            var curve = bits ?? CurveInName(n);
            return curve switch
            {
                { } b when b < 224 => (Severity.High, $"{name} (P-{b}) is disallowed by NIST SP 800-131A"),
                { } b => (Severity.Medium, $"{name} (P-{b}) is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
                null => (Severity.Medium, $"{name} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
            };
        }
        if (n.Contains("rsa"))
        {
            return bits switch
            {
                { } b when b < 2048 => (Severity.High, $"RSA-{b} is disallowed by NIST SP 800-131A (minimum 2048 bits)"),
                { } b => (Severity.Medium, $"RSA-{b} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
                null => (Severity.Medium, $"{name} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
            };
        }
        return (Severity.Low, $"{name}: could not classify against NIST IR 8547; review manually");
    }

    private static (Severity Severity, string Issue) KeyExchangeNist(string name, long? bits)
    {
        var n = Norm(name).Replace("-", "");
        if (n.Contains("mlkem") || n.Contains("xwing"))
            return (Severity.Ok, $"{name} meets NIST FIPS 203 / IR 8547 post-quantum key establishment guidance");
        if (n.Contains("kyber") || n.Contains("sntrup"))
            return (Severity.Medium, $"{name} is a pre-standard PQ draft; migrate to finalised FIPS 203 ML-KEM");
        if (n.Contains("ffdhe") || n.StartsWith("dh", StringComparison.Ordinal) || n.Contains("diffiehellman"))
        {
            var size = bits ?? GroupSizeInName(n);
            return size switch
            {
                { } b when b >= 2048 && !n.Contains("sha1") => (Severity.Medium, $"{name} ({b}-bit) is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
                null when !n.Any(char.IsAsciiDigit) => (Severity.Medium, $"{name}: group size not recorded; NIST SP 800-131A requires 2048 bits or more, and it is quantum-vulnerable"),
                _ => (Severity.High, $"{name} is disallowed by NIST SP 800-131A (below 2048 bits or SHA-1)"),
            };
        }
        if (n.Contains("rsa"))
        {
            return bits switch
            {
                { } b when b < 2048 => (Severity.High, $"RSA-{b} key transport is disallowed by NIST SP 800-131A"),
                _ => (Severity.Medium, $"{name} key transport is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
            };
        }
        if (n.Contains("25519") || n.Contains("448") || n.Contains("256") || n.Contains("384") || n.Contains("521") || n.Contains("ecdh"))
            return (Severity.Medium, $"{name} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547");
        return (Severity.Low, $"{name}: could not classify against NIST IR 8547; review manually");
    }

    private static (Severity Severity, string Issue) SymmetricNist(string name)
    {
        var n = Norm(name);
        if (new[] { "aes-128", "aes128", "aes-192", "aes192", "aes-256", "aes256", "sha-256", "sha256", "sha-384", "sha384", "sha-512", "sha512", "sha3-" }.Any(n.Contains))
            return (Severity.Ok, $"{name} meets NIST symmetric guidance");
        return (Severity.Low, $"{name}: review symmetric algorithm against NIST FIPS 197/180-4/202");
    }

    private static string SshConfigAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "Restrict sshd to an approved profile: ML-KEM-1024 key exchange where your SSH implementation supports it (e.g. mlkem1024nistp384-sha384), otherwise ecdh-sha2-nistp384; AES-256 ciphers; HMAC-SHA2-512; remove SHA-1, small DH groups and non-P-384/P-521 curves.",
            Profile.Asd => "Configure sshd for ASD ISM PQC transition: enable ML-KEM hybrid key exchange (mlkem768x25519-sha256 or mlkem1024nistp384-sha384), AES-256 ciphers and SHA-256/512 MACs; remove SHA-1 and weak DH groups.",
            _ => "Configure sshd to enable FIPS 203 ML-KEM hybrid key exchange (mlkem768x25519-sha256 or mlkem1024nistp384-sha384), AES-256 ciphers and SHA-2 MACs; remove disallowed SHA-1 and weak DH groups."
        };

    private static string VpnAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "Move the connection to IKEv2 with ML-KEM-1024 as an additional key exchange alongside ECP-384 (strongSwan 6 `ecp384-ke1_mlkem1024`, Libreswan 5.4 `dh20;addke1=ml_kem_1024`), then remove the classical proposals once every peer supports it. Until then, require a post-quantum preshared key. WireGuard has no post-quantum key exchange; plan a replacement.",
            Profile.Asd => "Move the connection to IKEv2 with ML-KEM as an additional key exchange (strongSwan 6 `ecp384-ke1_mlkem1024`, Libreswan 5.4 `dh20;addke1=ml_kem_1024`), then remove the classical proposals once every peer supports it, before the end of 2030. WireGuard has no post-quantum key exchange; plan a replacement.",
            _ => "Move the connection to IKEv2 with FIPS 203 ML-KEM as an additional key exchange (strongSwan 6 `ecp384-ke1_mlkem1024`, Libreswan 5.4 `dh20;addke1=ml_kem_1024`), then remove the classical proposals once every peer supports it, before the 2030 deprecation. WireGuard has no post-quantum key exchange; plan a replacement."
        };

    private static string SshHostKeyAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "Replace SSH host keys with ECDSA P-384 now and post-quantum host keys when your SSH implementation supports them; drop DSA, RSA below 3072 and Ed25519.",
            Profile.Asd => "Retire DSA and weak RSA SSH host keys immediately; plan migration of classical SSH host keys to FIPS 204 ML-DSA when supported by your SSH implementation before end of 2030.",
            _ => "Retire disallowed DSA and RSA < 2048 SSH host keys now; plan migration of classical SSH host keys to FIPS 204 ML-DSA before 2030 deprecation / 2035 disallowance."
        };

    private static string SshUserKeyAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "Replace SSH user keys with ECDSA P-384 now and post-quantum keys when your SSH implementation supports them; remove DSA, RSA below 3072 and Ed25519 entries, and any key without a current owner, from authorized_keys.",
            Profile.Asd => "Remove DSA and weak RSA entries, and any key without a current owner, from authorized_keys immediately; plan migration of SSH user keys to FIPS 204 ML-DSA when supported by your SSH implementation before end of 2030.",
            _ => "Remove disallowed DSA and RSA < 2048 entries, and any key without a current owner, from authorized_keys now; plan migration of SSH user keys to FIPS 204 ML-DSA before 2030 deprecation / 2035 disallowance."
        };

    private static string KeystoreAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "Reissue the keystore credential on approved algorithms (RSA-3072+/P-384 now, ML-DSA-87 when your CA supports it), remove the old alias and record an owner.",
            Profile.Asd => "Retire classically broken keystore credentials immediately and schedule migration to FIPS 204 ML-DSA-65/87 or FIPS 205 SLH-DSA by end of 2030; record an owner.",
            _ => "Retire disallowed keystore credentials immediately and migrate quantum-vulnerable aliases to FIPS 204 ML-DSA or FIPS 205 SLH-DSA before 2030/2035."
        };

    private static string KmsAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "KMS signing keys back code, firmware and PKI: create ML-DSA-87 keys (LMS/XMSS for firmware), re-sign, then disable the classical key; give each key an owner.",
            Profile.Asd => "KMS keys back code, PKI and data protection: migrate asymmetric KMS keys to ML-DSA-65/87 or ML-KEM-768/1024 as cloud KMS support becomes available, retiring classical keys by end of 2030.",
            _ => "Migrate quantum-vulnerable KMS asymmetric keys to FIPS 203 ML-KEM, FIPS 204 ML-DSA, or SP 800-208 LMS/XMSS before 2030 deprecation and 2035 disallowance."
        };

    private static string LibraryAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "Confirm the version in use supports ML-KEM-1024 and ML-DSA-87, upgrade if not, and configure the approved profile rather than defaults. Where no update exists, ask the vendor (ASD's \"Post-quantum questions to ask your vendors\"; `boab vendor search`).",
            Profile.Asd => "Confirm the library version supports FIPS 203 ML-KEM-768/1024 and FIPS 204 ML-DSA-65/87, plan upgrades ahead of the 2028 ASD implementation milestone, and consult `boab vendor search`.",
            _ => "Confirm the library version supports finalised FIPS 203, 204 and 205 algorithms, upgrade from pre-standard drafts, and configure crypto-agility ahead of 2030 deprecation."
        };

    /// <summary>What to use instead of an algorithm found in code, by the job it does.</summary>
    private static string CodeAdvice(Profile profile, CryptoAsset asset, bool exchange, Severity rated)
    {
        var name = asset.AlgorithmName;
        if (rated == Severity.Ok) return "No change is needed.";
        if (asset.Primitive is Primitive.Hash or Primitive.Mac)
            return $"Replace {name} with SHA-384 or SHA-512. Where it protects stored passwords, use a password hash such as Argon2id instead.";
        if (asset.Primitive is Primitive.BlockCipher or Primitive.StreamCipher)
            return $"Replace {name} with AES-256 in an authenticated mode such as GCM, and encrypt again any stored data that has to stay confidential.";
        var (kem, signature, atLeast, deadline) = profile switch
        {
            Profile.Nsa => ("ML-KEM-1024", "ML-DSA-87 (LMS or XMSS for firmware)", "RSA-3072 or P-384", ""),
            Profile.Asd => ("ML-KEM-1024 (ML-KEM-768 is approved until 2030)", "ML-DSA-87 (ML-DSA-65 is approved until 2030)", "RSA-3072 or P-384", " by the end of 2030"),
            _ => ("ML-KEM (FIPS 203)", "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)", "RSA-3072 or P-256", " before the 2030 deprecation")
        };
        var target = exchange ? kem : signature;
        if (name.Contains("Kyber", StringComparison.Ordinal) || name.Contains("Dilithium", StringComparison.Ordinal))
            return $"Upgrade the library to one with the final standard, then use {target}.";
        if (asset.PqcStatus is PqcStatus.Hybrid or PqcStatus.Resistant) return $"Use {target}.";
        // The part that cannot wait comes first: recorded traffic, then long-lived trust.
        const string Traffic = "Start with data that has to stay confidential for years, because traffic recorded today can be decrypted later.";
        const string Trust = "Start with signatures that are trusted for years, such as those on code and firmware.";
        var now = IsBroken(asset) ? $"Do not wait for post-quantum support: use at least {atLeast} now. " : "";
        if (name.StartsWith("RSA", StringComparison.Ordinal))
            return $"{now}Where RSA signs, move to {signature}. Where it encrypts or carries keys, move to {kem}. Do both{(deadline.Length == 0 ? " as soon as your libraries allow" : deadline)}. {Traffic}";
        return exchange
            ? $"{now}Move key exchange to {kem}{deadline}, alone or in a hybrid. {Traffic}"
            : $"{now}Move signatures to {signature}{deadline}. {Trust}";
    }

    private static string TlsAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "Move to TLS 1.3 with PQC key establishment (ML-KEM-1024; hybrids such as SecP384r1MLKEM1024 per RFC 10024) and TLS_AES_256_GCM_SHA384; remove weaker curves and deprecated DH; validate and document the change. If neither TLS 1.3 nor TLS 1.2 is possible, add the server to the mitigation plan.",
            Profile.Asd => "Move to TLS 1.3 with ML-KEM-768/1024 or PQ/T hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024) and prefer TLS_AES_256_GCM_SHA384 before end of 2030.",
            _ => "Move to TLS 1.3 with FIPS 203 ML-KEM or PQ/T hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024) ahead of 2030 deprecation."
        };

    private static string TlsConfigAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "Upgrade to a PQC-capable OpenSSL (3.5+) or enable the distribution's post-quantum crypto-policy, then set Groups to SecP384r1MLKEM1024 first and MinProtocol to TLSv1.2 or higher.",
            Profile.Asd => "Upgrade to OpenSSL 3.5+ or enable the OS post-quantum crypto-policy, configure Groups with X25519MLKEM768 or SecP384r1MLKEM1024, and set MinProtocol to TLSv1.2 or TLSv1.3.",
            _ => "Upgrade to OpenSSL 3.5+ or a FIPS 203 capable crypto-policy, prioritise ML-KEM hybrid Groups, and set MinProtocol to TLSv1.2 or TLSv1.3."
        };

    private static string HardwareLockedAdvice(Profile profile) => profile switch
        {
            Profile.Nsa => "Cannot be upgraded now: add it to the mitigation plan (product, algorithm, mission criticality, POA&M or hardware refresh), move to CNSA 1.0 as an interim if possible, segment it or restrict its traffic path, and watch for its legacy crypto with live traffic detection.",
            Profile.Asd => "Cannot be upgraded now: document it in the ASD 2026/2028/2030 transition risk register, isolate or proxy its network path behind a PQC-capable gateway, and record a vendor roadmap or hardware refresh milestone.",
            _ => "Cannot be upgraded now: add compensating network controls and schedule hardware replacement before the NIST IR 8547 2030 deprecation and 2035 disallowance milestones."
        };

    private static readonly (string Title, string Guidance)[] NsaActions =
    [
        ("Inventory where cryptography is currently used", "Enumerate TLS, IPsec, SSH, PKI/certificates, code signing, Wi-Fi and identity credentials; record key establishment, signature and certificate algorithms; flag long-term-protection systems that are mission critical, internet-facing or widely depended on."),
        ("Move TLS services to TLS 1.3 with approved crypto profiles", "TLS 1.3 with PQC settings where available, otherwise the strongest CNSA 1.0 options; hybrids per RFC 10024; remove weaker curves and deprecated DH. TLS 1.2 under CNSA 1.0 only where 1.3 is not possible."),
        ("Stand up PQC Certificate Authorities and roots of trust", "Build PQC CAs and roots of trust, or engage your provider; verify RSA-3072 or P-384 as the base size for roots when updating infrastructure."),
        ("Replace or reconfigure certificates, PKI, and code signing", "Reissue certificates on deprecated algorithms, re-sign software and firmware, remove old chains and trust anchors, track an owner for each certificate and signing process."),
        ("Update and upgrade software and firmware to enable PQC", "Apply PQC-capable updates (ask vendors where none exist), widely deployed and internet-facing first; then use the approved profile exclusively: do not leave non-PQC defaults in place."),
        ("Triage non-upgradable systems and add live detection for residual weak cryptography", "Put systems that cannot be upgraded in a mitigation plan (product, algorithm, mission criticality, POA&M or hardware refresh; CNSA 1.0 as an interim), isolate them, and deploy live traffic detection for legacy cryptography.")
    ];

    private static readonly (string Title, string Guidance)[] AsdActions =
    [
        ("Locate: build and maintain the cryptographic inventory", "Discover TLS endpoints, certificates, SSH/OpenSSL configs, KMS keys and source code across all systems; register mission-critical, essential and SOCI assets to support the 2026 transition plan."),
        ("Assess: move TLS services to TLS 1.3 with ASD-approved PQC or hybrid key exchange", "Adopt TLS 1.3 with ML-KEM-768/1024 or PQ/T hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and AES-256 where supported; retire TLS below 1.2 and weak DH immediately."),
        ("Triage: prepare PQC Certificate Authorities and roots of trust for 2030", "Plan replacement of classical root CAs and trust anchors so no traditional asymmetric root outlives the end of 2030; prepare ML-DSA-65/87 or SLH-DSA issuing hierarchies."),
        ("Implement: replace certificates, keystores, SSH host keys and signing keys", "Eliminate classically broken and expired credentials immediately; schedule migration of RSA, ECDSA and EdDSA keys to FIPS 204 ML-DSA-65/87 or FIPS 205 SLH-DSA by end of 2030."),
        ("Implement: upgrade libraries, host policies and application cryptography", "Enable PQC-capable TLS/SSH/OpenSSL builds and crypto-policies, prioritise internet-facing and harvest-now-decrypt-later workloads, and remove classically broken primitives in code."),
        ("Communicate and contain: triage hardware-locked systems and engage vendors", "Document non-upgradable systems in a risk-managed transition plan, isolate legacy cryptographic paths, and ask vendors for ASD-aligned PQC roadmaps (`boab vendor search`).")
    ];

    private static readonly (string Title, string Guidance)[] NistActions =
    [
        ("Inventory cryptographic assets and discovery coverage", "Catalog all public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH), certificates, protocols, libraries and signing keys to plan migration before 2030 deprecation."),
        ("Transition TLS and network protocols to FIPS 203 ML-KEM", "Enable TLS 1.3 with FIPS 203 ML-KEM or PQ/T hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024); remove TLS below 1.2 and weak DH immediately."),
        ("Establish FIPS 204/205 post-quantum Certificate Authorities and roots of trust", "Prepare ML-DSA or SLH-DSA Certificate Authorities and roots of trust before classical roots expire or cross the 2030 deprecation and 2035 disallowance boundaries."),
        ("Replace quantum-vulnerable certificates, keystores and signing keys", "Retire disallowed algorithms (DSA, RSA below 2048, SHA-1, expired certificates) now; migrate RSA-2048+, ECDSA and EdDSA to FIPS 204 ML-DSA, FIPS 205 SLH-DSA, or SP 800-208 LMS/XMSS."),
        ("Upgrade software libraries, SSH, OpenSSL and application code to FIPS 203/204/205", "Update libraries and host configurations to finalised FIPS 203/204/205 standards (replacing pre-standard drafts) and prioritise long-lived confidential data."),
        ("Contain hardware-locked systems and plan refresh before 2035 disallowance", "Record non-upgradable assets with compensating network controls and hardware refresh schedules so no quantum-vulnerable public-key system remains exposed past 2035.")
    ];
}
