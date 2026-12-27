using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>Offline KMS JSON listing scanner supporting AWS, Azure Key Vault, and GCP KMS exports.</summary>
public static class KmsScanner
{
    public static Scan ScanFiles(IEnumerable<string> files, string? providerOverride = null, string? name = null)
    {
        var list = files.ToList();
        var scan = new Scan
        {
            Name = name ?? $"kms:{list.Count}-file(s)",
            ScanType = ScanType.KmsListing,
            Status = ScanStatus.Running,
            Target = string.Join(", ", list)
        };

        const long MaxKmsFileBytes = 64 * 1024 * 1024;
        foreach (var path in list)
        {
            if (!File.Exists(path))
                throw new InvalidOperationException($"KMS export file not found: {path}");
            if (new FileInfo(path).Length > MaxKmsFileBytes)
                throw new InvalidOperationException($"KMS export file exceeds the 64 MiB limit: {path}");
            var text = File.ReadAllText(path);
            foreach (var root in ParseDocuments(text))
                ExtractFromElement(scan, root, path, providerOverride);
        }

        // A listing names keys without their spec; drop those also described by another export.
        static string Field(Finding f, string key) => f.Evidence[key]?.GetValue<string>() ?? "";
        var described = scan.Findings.Where(f => Field(f, "key_spec") != "UNKNOWN").Select(f => Field(f, "key_ref")).ToHashSet();
        scan.Findings.RemoveAll(f => Field(f, "key_spec") == "UNKNOWN" && described.Contains(Field(f, "key_ref")));

        scan.Config["coverage_complete"] = true;
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    /// <summary>Read one or more JSON documents, as appended `aws kms describe-key` output has several.</summary>
    private static List<JsonElement> ParseDocuments(string text)
    {
        var reader = new Utf8JsonReader(System.Text.Encoding.UTF8.GetBytes(text), new JsonReaderOptions { AllowMultipleValues = true });
        var documents = new List<JsonElement>();
        while (reader.Read())
            documents.Add(JsonElement.ParseValue(ref reader));
        return documents;
    }

    private static void ExtractFromElement(Scan scan, JsonElement el, string path, string? providerOverride)
    {
        if (el.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in el.EnumerateArray())
                ExtractFromElement(scan, item, path, providerOverride);
            return;
        }
        if (el.ValueKind != JsonValueKind.Object) return;

        // AWS describe-key
        if (el.TryGetProperty("KeyMetadata", out var km) && km.ValueKind == JsonValueKind.Object)
        {
            var arn = km.TryGetProperty("Arn", out var a) ? a.GetString() ?? "" : "";
            var keyId = km.TryGetProperty("KeyId", out var k) ? k.GetString() ?? arn : arn;
            var spec = km.TryGetProperty("KeySpec", out var ks) ? ks.GetString() ?? "SYMMETRIC_DEFAULT" : "SYMMETRIC_DEFAULT";
            AddKeyFinding(scan, "aws", arn, keyId, spec, path);
            return;
        }
        // AWS list-keys
        if (el.TryGetProperty("Keys", out var keys) && keys.ValueKind == JsonValueKind.Array)
        {
            foreach (var item in keys.EnumerateArray())
            {
                var arn = item.TryGetProperty("KeyArn", out var a) ? a.GetString() ?? "" : "";
                var kid = item.TryGetProperty("KeyId", out var k) ? k.GetString() ?? arn : arn;
                AddKeyFinding(scan, "aws", arn, kid, "UNKNOWN", path);
            }
            return;
        }
        // Azure Key Vault key
        if (el.TryGetProperty("kid", out var azKid) || (el.TryGetProperty("key", out var azKey) && azKey.TryGetProperty("kid", out azKid)))
        {
            var kid = azKid.GetString() ?? "";
            var jwk = el.TryGetProperty("key", out var inner) && inner.ValueKind == JsonValueKind.Object ? inner : el;
            AddKeyFinding(scan, providerOverride ?? "azure", kid, kid, AzureSpec(jwk), path);
            return;
        }
        // GCP KMS key
        if (el.TryGetProperty("name", out var gcpName) && (gcpName.GetString() ?? "").Contains("/cryptoKeys/", StringComparison.Ordinal))
        {
            var rname = gcpName.GetString()!;
            var alg = "UNKNOWN";
            if (el.TryGetProperty("primary", out var prim) && prim.TryGetProperty("algorithm", out var pa))
                alg = pa.GetString() ?? "UNKNOWN";
            AddKeyFinding(scan, providerOverride ?? "gcp", rname, rname, alg, path);
        }
    }

    /// <summary>Key type and size from an Azure JWK. Only the modulus length is used; the value is dropped.</summary>
    private static string AzureSpec(JsonElement jwk)
    {
        string? Text(string name) => jwk.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
        var kty = Text("kty") ?? "UNKNOWN";
        if (kty.StartsWith("EC", StringComparison.OrdinalIgnoreCase)) return Text("crv") ?? "EC";
        if (kty.StartsWith("RSA", StringComparison.OrdinalIgnoreCase) && Text("n") is { Length: > 0 } n)
            return $"RSA_{n.TrimEnd('=').Length * 6 / 8 * 8}";
        return kty;
    }

    private static void AddKeyFinding(Scan scan, string provider, string keyRef, string keyId, string spec, string path)
    {
        var (algo, bits, status) = MapSpec(spec);
        var ev = new JsonObject
        {
            ["kind"] = "kms_key",
            ["provider"] = provider,
            ["key_id"] = keyId,
            ["key_ref"] = keyRef,
            ["key_spec"] = spec,
            ["algorithm_name"] = algo,
            ["pqc_status"] = status.WireName(),
            ["name"] = $"{provider.ToUpperInvariant()} KMS {keyId}",
            ["asset_key"] = $"kms:{provider}:{keyRef}"
        };
        if (bits.HasValue) ev["key_size_bits"] = bits.Value;

        scan.Findings.Add(new Finding
        {
            ScanId = scan.Id,
            SourceType = SourceType.File,
            SourceLocation = $"{path}:{keyId}",
            Evidence = ev,
            Confidence = Confidence.High
        });
    }

    public static (string Algo, int? Bits, PqcStatus Status) MapSpec(string spec)
    {
        var u = spec.ToUpperInvariant().Replace('-', '_');
        var isComposite = u.Contains("HYBRID") || u.Contains("COMPOSITE");
        if (u.Contains("XWING")) return ("X-Wing", null, PqcStatus.Hybrid);
        foreach (var (needle, canonical) in new[]
        {
            ("ML_DSA_44", "ML-DSA-44"), ("ML_DSA_65", "ML-DSA-65"), ("ML_DSA_87", "ML-DSA-87"),
            ("ML_KEM_512", "ML-KEM-512"), ("ML_KEM_768", "ML-KEM-768"), ("ML_KEM_1024", "ML-KEM-1024"),
            ("FN_DSA_512", "FN-DSA-512"), ("FN_DSA_1024", "FN-DSA-1024"),
            ("FALCON_512", "FN-DSA-512"), ("FALCON_1024", "FN-DSA-1024")
        })
        {
            if (u.Contains(needle)) return (canonical, null, isComposite ? PqcStatus.Hybrid : PqcStatus.Resistant);
        }
        if (u.Contains("SLH_DSA")) return (SlhDsaCanonicalName(u), null, isComposite ? PqcStatus.Hybrid : PqcStatus.Resistant);
        if (u.Contains("ML_KEM") || u.Contains("ML_DSA"))
            return (spec.Replace('_', '-'), null, isComposite ? PqcStatus.Hybrid : PqcStatus.Resistant);
        if (u.Contains("XMSS")) return ("XMSS", null, PqcStatus.Resistant);
        if (u.Contains("HSS")) return ("HSS-LMS", null, PqcStatus.Resistant);
        if (u.Contains("LMS")) return ("LMS", null, PqcStatus.Resistant);

        if (u is "SYMMETRIC_DEFAULT" or "GOOGLE_SYMMETRIC_ENCRYPTION") return ("AES-256-GCM", 256, PqcStatus.SymmetricOk);
        if (u.StartsWith("AES_", StringComparison.Ordinal))
        {
            var m = System.Text.RegularExpressions.Regex.Match(u, @"^AES_(\d+)");
            if (m.Success && int.TryParse(m.Groups[1].Value, out var aesBits))
                return ($"AES-{aesBits}", aesBits, PqcStatus.SymmetricOk);
            return ("AES", null, PqcStatus.SymmetricOk);
        }
        if (u.Contains("SYMMETRIC")) return ("AES-256-GCM", 256, PqcStatus.SymmetricOk);
        if (u.StartsWith("HMAC", StringComparison.Ordinal))
        {
            if (u.Contains("SHA3_"))
            {
                var m = System.Text.RegularExpressions.Regex.Match(u, @"SHA3_(\d+)");
                if (m.Success && int.TryParse(m.Groups[1].Value, out var hBits))
                    return ($"HMAC-SHA3-{hBits}", hBits, PqcStatus.SymmetricOk);
                return ("HMAC-SHA3", null, PqcStatus.SymmetricOk);
            }
            if (u.EndsWith("_SHA1", StringComparison.Ordinal) || u == "HMAC_SHA1")
                return ("HMAC-SHA1", 160, PqcStatus.Vulnerable);
            var sha = System.Text.RegularExpressions.Regex.Match(u, @"SHA_?(\d+)$");
            if (sha.Success && int.TryParse(sha.Groups[1].Value, out var sBits))
                return ($"HMAC-SHA{sBits}", sBits, PqcStatus.SymmetricOk);
            return ("HMAC", null, PqcStatus.SymmetricOk);
        }
        // RSA_2048 (AWS), RSA_SIGN_PSS_3072_SHA256 (GCP), or RSA with no size recorded.
        if (u.Contains("RSA"))
        {
            var size = System.Text.RegularExpressions.Regex.Match(u, @"(?<!\d)\d{4}(?!\d)");
            return ("RSA", size.Success ? int.Parse(size.Value) : null, PqcStatus.Vulnerable);
        }
        if (u.Contains("ED25519") || u.Contains("EDWARDS25519")) return ("Ed25519", 256, PqcStatus.Vulnerable);
        if (u.Contains("ED448") || u.Contains("EDWARDS448")) return ("Ed448", 456, PqcStatus.Vulnerable);
        if (u.Contains("SECP256K1") || u.Contains("P256K") || u.Contains("P_256K")) return ("ECDSA-secp256k1", 256, PqcStatus.Vulnerable);
        if (u == "SM2") return ("SM2", 256, PqcStatus.Vulnerable);
        if (u.Contains("P256") || u.Contains("P_256")) return ("ECDSA-P256", 256, PqcStatus.Vulnerable);
        if (u.Contains("P384") || u.Contains("P_384")) return ("ECDSA-P384", 384, PqcStatus.Vulnerable);
        if (u.Contains("P521") || u.Contains("P_521")) return ("ECDSA-P521", 521, PqcStatus.Vulnerable);
        if (u.StartsWith("EC", StringComparison.Ordinal)) return ("ECDSA", null, PqcStatus.Vulnerable);
        return ("unknown", null, PqcStatus.Unknown);
    }

    private static string SlhDsaCanonicalName(string upperSpec)
    {
        var hash = upperSpec.Contains("SHAKE") ? "SHAKE" : upperSpec.Contains("SHA2") ? "SHA2" : null;
        var m = System.Text.RegularExpressions.Regex.Match(upperSpec, @"(128|192|256)(S|F)");
        if (hash != null && m.Success)
            return $"SLH-DSA-{hash}-{m.Groups[1].Value}{m.Groups[2].Value.ToLowerInvariant()}";
        return "SLH-DSA";
    }
}
