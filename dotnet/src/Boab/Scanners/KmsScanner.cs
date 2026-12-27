using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>
/// Offline scanner for key listings exported from AWS KMS, Azure Key Vault and Google Cloud KMS. Port of
/// the Rust edition's `src/scanners/kms.rs`. Only metadata is recorded: Azure's public key values give
/// the key size and are then dropped, and descriptions, tags and labels are never read.
/// </summary>
public static class KmsScanner
{
    private const long MaxFileBytes = 64 * 1024 * 1024;

    /// <summary>One key, normalised across providers.</summary>
    private sealed record Key
    {
        public string Provider { get; init; } = "";
        public string Id { get; init; } = "";
        /// <summary>AWS ARN, versionless Azure key URI, or GCP resource name.</summary>
        public string Reference { get; init; } = "";
        /// <summary>Account and region, vault, or project/location/key ring.</summary>
        public string Scope { get; init; } = "";
        public string? Spec { get; init; }
        public string? Usage { get; init; }
        public string? State { get; init; }
        public bool? Enabled { get; init; }
        public string? ProtectionLevel { get; init; }
        public string? Manager { get; init; }
        public string? Origin { get; init; }
        public int? Bits { get; init; }
        public string? Curve { get; init; }
        public string? Created { get; init; }
        public string? Expires { get; init; }
        public string? Version { get; init; }
        /// <summary>GCP: algorithm for new versions. Recorded, never used to classify the key.</summary>
        public string? TemplateAlgorithm { get; init; }
        /// <summary>GCP: algorithms of enabled versions.</summary>
        public string[] VersionAlgorithms { get; init; } = [];
        /// <summary>Exports the key was seen in, such as `describe-key`.</summary>
        public string[] Sources { get; init; } = [];

        /// <summary>Fill the gaps from the same key in another export.</summary>
        public Key Merge(Key other) => this with
        {
            Scope = Scope.Length > 0 ? Scope : other.Scope,
            Spec = Spec ?? other.Spec,
            Usage = Usage ?? other.Usage,
            State = State ?? other.State,
            Enabled = Enabled ?? other.Enabled,
            ProtectionLevel = ProtectionLevel ?? other.ProtectionLevel,
            Manager = Manager ?? other.Manager,
            Origin = Origin ?? other.Origin,
            Bits = Bits ?? other.Bits,
            Curve = Curve ?? other.Curve,
            Created = Created ?? other.Created,
            Expires = Expires ?? other.Expires,
            Version = Version ?? other.Version,
            TemplateAlgorithm = TemplateAlgorithm ?? other.TemplateAlgorithm,
            VersionAlgorithms = [.. VersionAlgorithms.Union(other.VersionAlgorithms)],
            Sources = [.. Sources.Union(other.Sources)]
        };
    }

    public static Scan ScanFiles(IEnumerable<string> files, string? providerOverride = null, string? name = null)
    {
        var list = files.ToList();
        if (list.Count == 0) throw new InvalidOperationException("no KMS listing files given");
        var provider = providerOverride?.ToLowerInvariant() switch
        {
            null => null,
            "aws" => "aws",
            "azure" => "azure",
            "gcp" or "google" => "gcp",
            _ => throw new InvalidOperationException($"unknown provider: {providerOverride} (expected aws, azure or gcp)")
        };
        var target = string.Join(',', list);
        var scan = new Scan
        {
            Name = name ?? $"kms:{target}",
            ScanType = ScanType.KmsListing,
            Status = ScanStatus.Running,
            Target = target
        };

        // Identity is the full reference: related multi-Region AWS keys share a KeyId but are separate keys.
        var keys = new SortedDictionary<(string Provider, string Reference), Key>(
            Comparer<(string Provider, string Reference)>.Create((a, b) =>
                string.CompareOrdinal(a.Provider, b.Provider) is var c && c != 0 ? c : string.CompareOrdinal(a.Reference, b.Reference)));
        var perFile = new JsonArray();
        foreach (var path in list)
        {
            if (!File.Exists(path))
                throw new InvalidOperationException($"KMS export file not found: {path}");
            if (new FileInfo(path).Length > MaxFileBytes)
                throw new InvalidOperationException($"KMS export file exceeds the 64 MiB limit: {path}");
            var parsed = ParseListing(path, provider);
            perFile.Add(new JsonObject { ["file"] = path, ["keys"] = parsed.Count });
            foreach (var key in parsed)
            {
                var identity = (key.Provider, key.Reference);
                keys[identity] = keys.TryGetValue(identity, out var seen) ? seen.Merge(key) : key;
            }
        }
        scan.Config["provider"] = provider;
        scan.Config["files"] = perFile;
        foreach (var key in keys.Values)
            scan.Findings.Add(ToAsset(key).ToFinding(scan.Id, SourceType.Url, key.Spec is null ? Confidence.Medium : Confidence.High));

        scan.Config["coverage_complete"] = true;
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    /// <summary>A JSON document, an array, or several documents back to back (a loop over `describe-key`).</summary>
    private static List<Key> ParseListing(string path, string? provider)
    {
        var documents = new List<JsonElement>();
        try
        {
            var bytes = File.ReadAllBytes(path).AsSpan();
            if (bytes.StartsWith(Encoding.UTF8.Preamble)) bytes = bytes[3..];
            var reader = new Utf8JsonReader(bytes, new JsonReaderOptions { AllowMultipleValues = true });
            while (reader.Read()) documents.Add(JsonElement.ParseValue(ref reader));
        }
        catch (JsonException ex) { throw new InvalidOperationException($"parse KMS listing {path}: invalid JSON: {ex.Message}"); }
        if (documents.Count == 0) throw new InvalidOperationException($"parse KMS listing {path}: file contains no JSON");
        return documents.SelectMany(d => d.ValueKind == JsonValueKind.Array ? d.EnumerateArray().ToArray() : [d])
            .SelectMany(item => (provider ?? Detect(item)) switch
            {
                "aws" => ParseAws(item),
                "azure" => ParseAzure(item),
                "gcp" => ParseGcp(item),
                _ => throw new InvalidOperationException($"parse KMS listing {path}: could not tell which cloud this listing is from; pass --provider")
            }).ToList();
    }

    private static string? Detect(JsonElement v)
    {
        if (Get(v, "KeyMetadata") is not null || Get(v, "Keys") is not null || Get(v, "KeyArn") is not null) return "aws";
        if (Get(v, "kid") is not null || (Get(v, "key") is { } inner && Get(inner, "kid") is not null)) return "azure";
        return Text(v, "name") is { } n && n.StartsWith("projects/", StringComparison.Ordinal) && n.Contains("/cryptoKeys/", StringComparison.Ordinal) ? "gcp" : null;
    }

    private static JsonElement? Get(JsonElement? v, string name) =>
        v is { ValueKind: JsonValueKind.Object } o && o.TryGetProperty(name, out var value) ? value : null;

    private static string? Text(JsonElement? v, string name) => Get(v, name) switch
    {
        { ValueKind: JsonValueKind.String } s when s.GetString() is { Length: > 0 } text => text,
        { ValueKind: JsonValueKind.Number } n => n.GetRawText(),
        _ => null
    };

    private static bool? Flag(JsonElement? v, string name) =>
        Get(v, name) is { ValueKind: JsonValueKind.True or JsonValueKind.False } b ? b.GetBoolean() : null;

    /// <summary>ISO 8601 text, or epoch seconds as RFC 3339.</summary>
    private static string? Time(JsonElement? v, string name) => Get(v, name) switch
    {
        { ValueKind: JsonValueKind.String } s when s.GetString() is { Length: > 0 } text => text,
        { ValueKind: JsonValueKind.Number } n when n.GetDouble() is >= -62_135_596_800 and <= 253_402_300_799 =>
            DateTimeOffset.FromUnixTimeSeconds((long)n.GetDouble()).ToString("yyyy-MM-dd'T'HH:mm:ss'Z'", System.Globalization.CultureInfo.InvariantCulture),
        _ => null
    };

    // --- AWS ---------------------------------------------------------------------

    private static IEnumerable<Key> ParseAws(JsonElement v)
    {
        Key?[] keys;
        if (Get(v, "Keys") is { ValueKind: JsonValueKind.Array } list) keys = list.EnumerateArray().Select(AwsListEntry).ToArray();
        else if (Get(v, "KeyMetadata") is { } metadata) keys = [AwsMetadata(metadata)];
        else if (Get(v, "KeyArn") is null && Get(v, "KeyId") is null) keys = [];
        else keys = [Get(v, "KeySpec") is not null || Get(v, "KeyUsage") is not null ? AwsMetadata(v) : AwsListEntry(v)];
        return keys.OfType<Key>();
    }

    /// <summary>arn:aws:kms:region:account:key/id</summary>
    private static string AwsScope(string arn, string? account)
    {
        var parts = arn.Split(':');
        return $"aws:{account ?? parts.ElementAtOrDefault(4)}:{parts.ElementAtOrDefault(3)}";
    }

    private static Key? AwsListEntry(JsonElement v)
    {
        if (Text(v, "KeyId") is not { } id) return null;
        var arn = Text(v, "KeyArn") ?? id;
        return new Key { Provider = "aws", Id = id, Reference = arn, Scope = AwsScope(arn, null), Sources = ["list-keys"] };
    }

    private static Key? AwsMetadata(JsonElement m)
    {
        if (Text(m, "KeyId") is not { } id) return null;
        var arn = Text(m, "Arn") ?? id;
        var origin = Text(m, "Origin");
        return new Key
        {
            Provider = "aws",
            Id = id,
            Reference = arn,
            Scope = AwsScope(arn, Text(m, "AWSAccountId")),
            Spec = Text(m, "KeySpec") ?? Text(m, "CustomerMasterKeySpec"),
            Usage = Text(m, "KeyUsage"),
            State = Text(m, "KeyState"),
            Enabled = Flag(m, "Enabled"),
            ProtectionLevel = origin switch
            {
                null => null,
                "AWS_CLOUDHSM" => "HSM (CloudHSM)",
                "EXTERNAL_KEY_STORE" => "EXTERNAL",
                _ => "HSM (AWS KMS)"
            },
            Manager = Text(m, "KeyManager"),
            Origin = origin,
            Created = Time(m, "CreationDate"),
            Expires = Time(m, "ValidTo"),
            Sources = ["describe-key"]
        };
    }

    // --- Azure -------------------------------------------------------------------

    private static IEnumerable<Key> ParseAzure(JsonElement v)
    {
        // `key show` nests the JWK under "key"; `key list` items carry "kid".
        var show = Get(v, "key") is { } inner && Get(inner, "kid") is not null;
        var jwk = show ? Get(v, "key")!.Value : v;
        if (Text(jwk, "kid") is not { } kid) return [];
        // Versionless, so `key list` and `key show` name the key the same way.
        var parts = kid.TrimEnd('/').Split('/');
        var at = Array.IndexOf(parts, "keys");
        var versioned = at >= 0 && parts.Length > at + 2;
        var id = versioned ? string.Join('/', parts[..(at + 2)]) : kid.TrimEnd('/');
        var vault = kid.Split("//").ElementAtOrDefault(1)?.Split('/')[0].Split('.')[0] ?? "";

        var type = Text(jwk, "kty");
        var curve = Text(jwk, "crv");
        var attributes = Get(v, "attributes");
        var enabled = Flag(attributes, "enabled");
        var operations = (Get(jwk, "keyOps") ?? Get(jwk, "key_ops")) is { ValueKind: JsonValueKind.Array } ops
            ? string.Join(',', ops.EnumerateArray().Where(o => o.ValueKind == JsonValueKind.String).Select(o => o.GetString()))
            : "";
        return
        [
            new Key
            {
                Provider = "azure",
                Id = id,
                Reference = id,
                Scope = $"azure:{vault}",
                Spec = type,
                Usage = operations.Length > 0 ? operations : null,
                State = enabled switch { true => "Enabled", false => "Disabled", null => null },
                Enabled = enabled,
                ProtectionLevel = type is null ? null : type.EndsWith("-HSM", StringComparison.Ordinal) ? "HSM" : "SOFTWARE",
                Manager = Flag(v, "managed") switch { true => "AZURE", false => "CUSTOMER", null => null },
                Bits = type switch
                {
                    not null when type.StartsWith("RSA", StringComparison.Ordinal) => ModulusBits(Text(jwk, "n")),
                    not null when type.StartsWith("EC", StringComparison.Ordinal) => CurveBits(curve),
                    _ => int.TryParse(Text(jwk, "keySize") ?? Text(jwk, "key_size"), out var size) ? size : null
                },
                Curve = curve,
                Created = Time(attributes, "created"),
                Expires = Time(attributes, "expires"),
                Version = versioned ? parts[at + 2] : null,
                Sources = [show ? "key show" : "key list"]
            }
        ];
    }

    /// <summary>
    /// Size of an RSA modulus in base64 (`az`) or base64url (REST), rounded to the usual sizes when the
    /// high bits are zero. The value itself is not kept.
    /// </summary>
    private static int? ModulusBits(string? modulus)
    {
        if (modulus is null) return null;
        var text = modulus.TrimEnd('=').Replace('-', '+').Replace('_', '/');
        byte[] bytes;
        try { bytes = Convert.FromBase64String(text.PadRight((text.Length + 3) / 4 * 4, '=')); }
        catch (FormatException) { return null; }
        var bits = (int)new System.Numerics.BigInteger(bytes, isUnsigned: true, isBigEndian: true).GetBitLength();
        if (bits == 0) return null;
        foreach (var usual in new[] { 1024, 2048, 3072, 4096, 8192 })
            if (bits <= usual && bits + 8 >= usual) return usual;
        return bits;
    }

    private static int? CurveBits(string? curve) => curve switch
    {
        "P-256" or "P-256K" or "SECP256K1" => 256,
        "P-384" => 384,
        "P-521" => 521,
        _ => null
    };

    // --- Google Cloud --------------------------------------------------------------

    private static IEnumerable<Key> ParseGcp(JsonElement v)
    {
        if (Text(v, "name") is not { } name) return [];
        const string Versions = "/cryptoKeyVersions/";
        var at = name.IndexOf(Versions, StringComparison.Ordinal);
        if (at >= 0)
        {
            // A `versions list` item is evidence for its parent key.
            var parent = name[..at];
            var algorithm = Text(v, "state") == "ENABLED" ? Text(v, "algorithm") : null;
            return
            [
                new Key
                {
                    Provider = "gcp",
                    Id = parent,
                    Reference = parent,
                    Scope = GcpScope(parent),
                    ProtectionLevel = Text(v, "protectionLevel"),
                    VersionAlgorithms = algorithm is null ? [] : [algorithm],
                    Sources = [$"versions list ({name[(at + Versions.Length)..]})"]
                }
            ];
        }
        // Only `primary` describes existing key material. GCP omits it for asymmetric keys; their
        // algorithm needs a versions export.
        var primary = Get(v, "primary");
        var template = Get(v, "versionTemplate");
        var state = Text(primary, "state");
        return
        [
            new Key
            {
                Provider = "gcp",
                Id = name,
                Reference = name,
                Scope = GcpScope(name),
                Spec = Text(primary, "algorithm"),
                Usage = Text(v, "purpose"),
                State = state,
                Enabled = state is null ? null : state == "ENABLED",
                ProtectionLevel = Text(primary, "protectionLevel") ?? Text(template, "protectionLevel"),
                Created = Text(v, "createTime"),
                Expires = Text(primary, "destroyTime"),
                Version = Text(primary, "name")?.Split('/')[^1],
                TemplateAlgorithm = Text(template, "algorithm"),
                Sources = ["keys list"]
            }
        ];
    }

    private static string GcpScope(string name)
    {
        var parts = name.Split('/');
        string Part(string label) => Array.IndexOf(parts, label) is >= 0 and var i ? parts.ElementAtOrDefault(i + 1) ?? "" : "";
        return $"gcp:{Part("projects")}/{Part("locations")}/{Part("keyRings")}";
    }

    // --- Classification --------------------------------------------------------------

    private sealed record Algorithm(string Name, PqcStatus Status, string Primitive, int? Bits, bool Symmetric = false);

    /// <summary>Canonical algorithm, size and status for a provider key spec.</summary>
    public static (string Algo, int? Bits, PqcStatus Status) MapSpec(string spec)
    {
        var a = ClassifySpec(new Key { Spec = spec });
        return (a.Name, a.Bits, a.Status);
    }

    /// <summary>Without a key spec, enabled GCP versions decide; when they differ the weakest wins.</summary>
    private static Algorithm Classify(Key key)
    {
        if (key.Spec is not null || key.VersionAlgorithms.Length == 0) return ClassifySpec(key);
        PqcStatus[] weakestFirst = [PqcStatus.Vulnerable, PqcStatus.Unknown, PqcStatus.Hybrid, PqcStatus.Resistant, PqcStatus.SymmetricOk];
        return key.VersionAlgorithms.Select(a => ClassifySpec(key with { Spec = a })).MinBy(a => Array.IndexOf(weakestFirst, a.Status))!;
    }

    private static Algorithm ClassifySpec(Key key)
    {
        var spec = key.Spec ?? "";
        var up = spec.ToUpperInvariant();
        var usage = (key.Usage ?? "").ToUpperInvariant();
        if (spec.Length == 0) return new("unknown", PqcStatus.Unknown, "signature", key.Bits);

        // Post-quantum and hybrid first: names such as KEM_XWING contain no RSA or EC hint.
        var post = up.Contains("HYBRID") || up.Contains("COMPOSITE") ? PqcStatus.Hybrid : PqcStatus.Resistant;
        if (up.Contains("XWING")) return new("X-Wing", PqcStatus.Hybrid, "kem", null);
        foreach (var (needle, name, primitive) in new[]
        {
            ("ML_DSA_44", "ML-DSA-44", "signature"), ("ML_DSA_65", "ML-DSA-65", "signature"), ("ML_DSA_87", "ML-DSA-87", "signature"),
            ("ML_KEM_512", "ML-KEM-512", "kem"), ("ML_KEM_768", "ML-KEM-768", "kem"), ("ML_KEM_1024", "ML-KEM-1024", "kem"),
            ("FN_DSA_512", "FN-DSA-512", "signature"), ("FN_DSA_1024", "FN-DSA-1024", "signature"),
            ("FALCON_512", "FN-DSA-512", "signature"), ("FALCON_1024", "FN-DSA-1024", "signature")
        })
            if (up.Contains(needle)) return new(name, post, primitive, null);
        if (up.Contains("SLH_DSA"))
        {
            var m = Regex.Match(up, "(256|192|128)([FS])");
            var set = m.Success ? $"-{(up.Contains("SHAKE") ? "SHAKE" : "SHA2")}-{m.Groups[1].Value}{m.Groups[2].Value.ToLowerInvariant()}" : "";
            return new($"SLH-DSA{set}", post, "signature", null);
        }
        if (up.Contains("XMSS")) return new("XMSS", PqcStatus.Resistant, "signature", null);
        if (up.Contains("HSS")) return new("HSS-LMS", PqcStatus.Resistant, "signature", null);
        if (up.Contains("LMS")) return new("LMS", PqcStatus.Resistant, "signature", null);

        if (up is "SYMMETRIC_DEFAULT" or "GOOGLE_SYMMETRIC_ENCRYPTION") return new("AES-256-GCM", PqcStatus.SymmetricOk, "block_cipher", 256, true);
        if (up.StartsWith("AES_", StringComparison.Ordinal))
        {
            int? bits = int.TryParse(up[4..].Split('_')[0], out var b) ? b : null;
            return new(bits is null ? "AES" : $"AES-{bits}", PqcStatus.SymmetricOk, "block_cipher", bits, true);
        }
        if (up.StartsWith("OCT", StringComparison.Ordinal))
            return new(key.Bits is null ? "AES" : $"AES-{key.Bits}", PqcStatus.SymmetricOk, "block_cipher", key.Bits, true);
        if (up.StartsWith("HMAC", StringComparison.Ordinal))
        {
            // AWS and GCP spell these HMAC_SHA256, HMAC_SHA1 or HMAC_SHA3_256.
            var sha3 = up.IndexOf("SHA3_", StringComparison.Ordinal);
            if (sha3 >= 0)
            {
                int? size = int.TryParse(up[(sha3 + 5)..].Split('_')[0], out var b) ? b : null;
                return new(size is null ? "HMAC-SHA3" : $"HMAC-SHA3-{size}", PqcStatus.SymmetricOk, "mac", size, true);
            }
            var tail = up.Split('_')[^1];
            if (tail == "SHA1") return new("HMAC-SHA1", PqcStatus.Vulnerable, "mac", 160, true);
            int? bits = int.TryParse(tail.StartsWith("SHA", StringComparison.Ordinal) ? tail[3..] : tail, out var h) ? h : null;
            return new(bits is null ? "HMAC" : $"HMAC-SHA{bits}", PqcStatus.SymmetricOk, "mac", bits, true);
        }
        if (up.Contains("RSA"))
        {
            var size = Regex.Match(up, @"(?<!\d)(?:1024|2048|3072|4096|8192)(?!\d)");
            // AWS ENCRYPT_DECRYPT, GCP ASYMMETRIC_DECRYPT, Azure encrypt, decrypt, wrapKey and unwrapKey
            // are all RSA encryption.
            var encryption = up.Contains("DECRYPT") || usage.Contains("ENCRYPT") || usage.Contains("DECRYPT") || usage.Contains("WRAPKEY");
            return new("RSA", PqcStatus.Vulnerable, encryption ? "pke" : "signature", size.Success ? int.Parse(size.Value) : key.Bits);
        }
        if (up.Contains("ED25519") || up.Contains("EDWARDS25519")) return new("Ed25519", PqcStatus.Vulnerable, "signature", 256);
        if (up.Contains("ED448") || up.Contains("EDWARDS448")) return new("Ed448", PqcStatus.Vulnerable, "signature", 456);

        var agreement = usage.Contains("KEY_AGREEMENT");
        Algorithm Ec(string? suffix, int? bits) =>
            new((agreement ? "ECDH" : "ECDSA") + (suffix is null ? "" : "-" + suffix), PqcStatus.Vulnerable, agreement ? "key_agreement" : "signature", bits);
        var curve = (key.Curve ?? "").ToUpperInvariant();
        if (up.Contains("SECP256K1") || up.Contains("P256K") || curve is "P-256K" or "SECP256K1") return Ec("secp256k1", 256);
        if (up == "SM2") return new("SM2", PqcStatus.Vulnerable, "signature", 256);
        if (up.StartsWith("EC", StringComparison.Ordinal))
        {
            int? bits = up.Contains("P256") || up.Contains("P_256") ? 256
                : up.Contains("P384") || up.Contains("P_384") ? 384
                : up.Contains("P521") || up.Contains("P_521") ? 521
                : key.Bits ?? CurveBits(key.Curve);
            return Ec(bits is null ? null : $"P{bits}", bits);
        }
        return new(spec, PqcStatus.Unknown, "signature", key.Bits);
    }

    private static HostAsset ToAsset(Key key)
    {
        var algorithm = Classify(key);
        var extra = new JsonObject();
        foreach (var (field, value) in new (string, string?)[]
        {
            ("provider", key.Provider), ("key_id", key.Id), ("key_ref", key.Reference), ("key_spec", key.Spec), ("key_usage", key.Usage),
            ("key_state", key.State), ("protection_level", key.ProtectionLevel), ("key_manager", key.Manager), ("origin", key.Origin),
            ("curve", key.Curve), ("created", key.Created), ("expires", key.Expires), ("key_version", key.Version),
            ("template_algorithm", key.TemplateAlgorithm)
        })
            if (value is not null) extra[field] = value;
        if (key.VersionAlgorithms.Length > 0) extra["version_algorithms"] = HostAsset.Strings(key.VersionAlgorithms);
        if (key.Enabled is { } enabled) extra["enabled"] = enabled;
        extra["symmetric"] = algorithm.Symmetric;
        extra["listing_sources"] = HostAsset.Strings(key.Sources);
        return new HostAsset("kms_key", key.Scope, key.Reference, key.Reference, algorithm.Name, algorithm.Status.WireName(), algorithm.Primitive, algorithm.Bits, extra);
    }
}
