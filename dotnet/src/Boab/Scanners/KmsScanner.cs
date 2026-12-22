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

        foreach (var path in list)
        {
            if (!File.Exists(path))
                throw new InvalidOperationException($"KMS export file not found: {path}");
            var text = File.ReadAllText(path);
            using var doc = JsonDocument.Parse(text);
            ExtractFromElement(scan, doc.RootElement, path, providerOverride);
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

    private static (string Algo, int? Bits, PqcStatus Status) MapSpec(string spec)
    {
        var u = spec.ToUpperInvariant();
        if (u.Contains("ML_KEM") || u.Contains("ML_DSA")) return (spec, null, PqcStatus.Resistant);
        if (u.Contains("XWING")) return ("X-Wing", null, PqcStatus.Hybrid);
        if (u.Contains("SYMMETRIC")) return ("AES-256-GCM", 256, PqcStatus.SymmetricOk);
        if (u.Contains("HMAC")) return (spec, null, PqcStatus.SymmetricOk);
        // RSA_2048 (AWS), RSA_SIGN_PSS_3072_SHA256 (GCP), or RSA with no size recorded.
        if (u.Contains("RSA"))
        {
            var size = System.Text.RegularExpressions.Regex.Match(u, @"(?<!\d)\d{4}(?!\d)");
            return ("RSA", size.Success ? int.Parse(size.Value) : null, PqcStatus.Vulnerable);
        }
        if (u.Contains("P256") || u.Contains("P-256")) return ("ECDSA-P256", 256, PqcStatus.Vulnerable);
        if (u.Contains("P384") || u.Contains("P-384")) return ("ECDSA-P384", 384, PqcStatus.Vulnerable);
        if (u.Contains("P521") || u.Contains("P-521")) return ("ECDSA-P521", 521, PqcStatus.Vulnerable);
        if (u.Contains("ED25519")) return ("Ed25519", 256, PqcStatus.Vulnerable);
        if (u.StartsWith("EC")) return ("ECDSA", null, PqcStatus.Vulnerable);
        return ("unknown", null, PqcStatus.Unknown);
    }
}
