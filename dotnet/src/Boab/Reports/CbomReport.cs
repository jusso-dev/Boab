using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Reports;

/// <summary>
/// CycloneDX 1.6 CBOM. Port of the Rust edition's `src/report/cbom.rs`. docs/cbom.md describes the fields
/// importers rely on; change both together.
/// </summary>
internal static class CbomReport
{
    /// <summary>`parameter_set` text copied into `boab:` properties when present, in this order.</summary>
    private static readonly string[] PropertyFields =
    [
        "provider", "key_id", "key_ref", "key_spec", "key_usage", "key_state", "protection_level", "key_manager", "alias", "store_type", "entry_type", "subject",
        "ssh_key_type", "fingerprint_sha256", "directive", "ssh_name", "policy", "min_protocol", "max_protocol", "cipher_string", "protocol", "connection", "server_software", "server_name", "ike_version",
        "negotiated_group", "pqc_probe", "ecosystem", "package", "library_version", "post_quantum_since", "protocol_version"
    ];
    private static readonly string[] PropertyLists = ["allowed_protocols", "groups", "ciphersuites", "subpolicies", "key_exchanges"];

    /// <param name="places">Where in source code each asset was found.</param>
    /// <param name="root">The workspace. Paths under it are made relative.</param>
    public static JsonObject Build(IEnumerable<CryptoAsset> inventory, string coverage, Dictionary<Guid, List<(string Path, long? Line)>> places, string root) => new()
    {
        ["bomFormat"] = "CycloneDX",
        ["specVersion"] = "1.6",
        ["serialNumber"] = $"urn:uuid:{Guid.NewGuid()}",
        ["version"] = 1,
        ["metadata"] = new JsonObject
        {
            ["timestamp"] = Rfc3339(DateTimeOffset.UtcNow),
            ["tools"] = new JsonObject { ["components"] = new JsonArray(new JsonObject { ["type"] = "application", ["name"] = "boab", ["version"] = ReportWriters.Version }) },
            ["properties"] = new JsonArray(Property("coverage", coverage))
        },
        ["components"] = new JsonArray(inventory.Select(a => (JsonNode?)Component(a, places.GetValueOrDefault(a.Id) ?? [], root)).ToArray())
    };

    private static JsonObject Property(string name, string value) => new() { ["name"] = $"boab:{name}", ["value"] = value };

    private static string Rfc3339(DateTimeOffset at) => at.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture);

    /// <summary>Text from `parameter_set`, or null when it is missing or empty.</summary>
    private static string? Text(CryptoAsset asset, string key) =>
        asset.ParameterSet[key] is JsonValue v && v.TryGetValue<string>(out var text) && text.Length > 0 ? text : null;

    private static long? Number(CryptoAsset asset, string key) =>
        asset.ParameterSet[key] is JsonValue v && v.TryGetValue<long>(out var n) ? n : null;

    private static List<string> TextList(CryptoAsset asset, string key) =>
        asset.ParameterSet[key] is JsonArray list ? list.OfType<JsonValue>().Select(v => v.TryGetValue<string>(out var s) ? s : null).OfType<string>().ToList() : [];

    private static string? UnixTime(CryptoAsset asset, string key)
    {
        try { return Number(asset, key) is { } seconds ? Rfc3339(DateTimeOffset.FromUnixTimeSeconds(seconds)) : null; }
        catch (ArgumentOutOfRangeException) { return null; }
    }

    private static string? Time(string? value) =>
        DateTimeOffset.TryParse(value, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at) && value!.Contains('T')
            ? at.ToString(at.Offset == TimeSpan.Zero ? "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'" : "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz", CultureInfo.InvariantCulture)
            : null;

    private static JsonObject Component(CryptoAsset asset, List<(string Path, long? Line)> places, string root)
    {
        var kind = Text(asset, "kind") is { } k && Dedup.IsHostCryptoKind(k) ? k : null;
        var component = new JsonObject { ["type"] = "cryptographic-asset", ["bom-ref"] = $"boab:{asset.Id}", ["name"] = asset.Name };
        // CycloneDX requires a string; omit rather than write null.
        if (asset.Description is not null) component["description"] = asset.Description;
        component["cryptoProperties"] = CryptoProperties(asset, kind);
        // Code is listed line by line. Anything else has one address.
        var location = kind is not null ? Text(asset, "location") ?? "" : places.Count == 0 ? LocationOf(asset, root) : null;
        var occurrences = location is null
            ? places.Select(p => p.Line is { } line ? new JsonObject { ["location"] = p.Path, ["line"] = line } : new JsonObject { ["location"] = p.Path })
            : [new JsonObject { ["location"] = location }];
        if (occurrences.ToArray<JsonNode?>() is { Length: > 0 } found) component["evidence"] = new JsonObject { ["occurrences"] = new JsonArray(found) };
        component["properties"] = Properties(asset, kind, kind is null ? null : Text(asset, "host") ?? "", location);
        return component;
    }

    /// <summary>The file or `host:port` an asset was read from, relative to the workspace.</summary>
    private static string? LocationOf(CryptoAsset asset, string root)
    {
        var path = (Text(asset, "location") ?? Text(asset, "target"))?.Split('|')[0].Trim().Replace('\\', '/');
        if (path is null) return null;
        var prefix = root.Replace('\\', '/').TrimEnd('/') + "/";
        if (path.StartsWith(prefix, StringComparison.Ordinal)) path = path[prefix.Length..];
        while (path.StartsWith("./", StringComparison.Ordinal)) path = path[2..];
        return path.Length > 0 ? path : null;
    }

    private static JsonObject CryptoProperties(CryptoAsset asset, string? kind)
    {
        var crypto = new JsonObject();
        switch (asset.AssetType)
        {
            case AssetType.Certificate when kind is null:
                crypto["assetType"] = "certificate";
                // Unknown values are left out: an empty date is not a valid CycloneDX date, and a code scan
                // records certificates it has only seen by name.
                var certificate = new JsonObject { ["subjectName"] = Text(asset, "subject") ?? asset.Name };
                if (Text(asset, "issuer") is { } issuer) certificate["issuerName"] = issuer;
                if (UnixTime(asset, "not_before_unix") is { } from) certificate["notValidBefore"] = from;
                if (UnixTime(asset, "not_after_unix") is { } until) certificate["notValidAfter"] = until;
                certificate["signatureAlgorithmRef"] = asset.AlgorithmName;
                certificate["certificateFormat"] = "X.509";
                crypto["certificateProperties"] = certificate;
                break;
            case AssetType.Key:
                crypto["assetType"] = "related-crypto-material";
                var material = kind is null ? new JsonObject { ["type"] = "key", ["format"] = "raw" } : KeyMaterial(asset, kind);
                if (kind is null && Number(asset, "key_size_bits") is { } size) material["size"] = size;
                crypto["relatedCryptoMaterialProperties"] = material;
                break;
            case AssetType.ProtocolEndpoint:
                crypto["assetType"] = "protocol";
                crypto["protocolProperties"] = Text(asset, "protocol_version") is { } setting ? new JsonObject { ["type"] = "tls", ["version"] = setting }
                    : kind is null
                    ? Protocol("tls", Text(asset, "tls_version"), [asset.AlgorithmName])
                    : Protocol(kind == "os_crypto_policy" ? "other" : "tls", Text(asset, "min_protocol"), TextList(asset, "ciphersuites").Append(Text(asset, "cipher_string")).OfType<string>());
                break;
            default:
                crypto["assetType"] = "algorithm";
                crypto["algorithmProperties"] = new JsonObject
                {
                    ["primitive"] = PrimitiveName(asset.Primitive),
                    ["parameterSetIdentifier"] = asset.ParameterSet["key_size_bits"] is { } bits ? $"{bits.ToJsonString()} bits" : asset.AlgorithmName,
                    // Boab sees that an algorithm is used, not where it runs or whether the module is
                    // validated. `none` would claim that it is not.
                    ["executionEnvironment"] = "unknown",
                    ["implementationPlatform"] = "unknown",
                    ["certificationLevel"] = new JsonArray("unknown"),
                    ["cryptoFunctions"] = new JsonArray(Functions(asset.Primitive).Select(f => (JsonNode?)f).ToArray())
                };
                if (ReportWriters.NistQuantumSecurityLevel(asset) is { } level) crypto["algorithmProperties"]!["nistQuantumSecurityLevel"] = level;
                break;
        }
        if ((asset.AlgorithmOid ?? (kind is null ? null : Text(asset, "public_key_algorithm_oid"))) is { Length: > 0 } oid) crypto["oid"] = oid;
        return crypto;
    }

    /// <summary>What each kind of algorithm does, in CycloneDX terms.</summary>
    private static string[] Functions(Primitive? primitive) => primitive switch
    {
        Primitive.BlockCipher or Primitive.StreamCipher => ["encrypt", "decrypt"],
        Primitive.Hash => ["digest"],
        Primitive.Signature => ["keygen", "sign", "verify"],
        Primitive.KeyAgreement => ["keygen", "keyderive"],
        Primitive.Kem => ["keygen", "encapsulate", "decapsulate"],
        Primitive.Pke => ["keygen", "encrypt", "decrypt"],
        Primitive.Mac => ["tag", "verify"],
        Primitive.Drbg => ["generate"],
        _ => ["unknown"]
    };

    private static JsonObject Protocol(string type, string? version, IEnumerable<string> suites) => new()
    {
        ["type"] = type,
        ["version"] = version ?? "unknown",
        ["cipherSuites"] = new JsonArray(suites.Select(s => (JsonNode?)new JsonObject { ["name"] = s }).ToArray())
    };

    private static string PrimitiveName(Primitive? primitive) => primitive switch
    {
        null => "unknown",
        Primitive.KeyAgreement => "key-agree",
        { } p => p.WireName().Replace('_', '-')
    };

    private static JsonObject KeyMaterial(CryptoAsset asset, string kind)
    {
        var ssh = kind is "ssh_host_key" or "ssh_authorized_key";
        var kms = kind == "kms_key";
        var material = new JsonObject
        {
            ["type"] = kind switch
            {
                "kms_key" => asset.ParameterSet["symmetric"] is JsonValue v && v.TryGetValue<bool>(out var symmetric) && symmetric ? "secret-key" : "private-key",
                "keystore_entry" => Text(asset, "entry_type") switch { "private_key" => "private-key", "secret_key" => "secret-key", _ => "public-key" },
                _ => "public-key"
            }
        };
        void Put(string name, JsonNode? value)
        {
            if (value is not null) material[name] = value;
        }
        Put("id", Text(asset, kms ? "key_ref" : ssh ? "fingerprint_sha256" : "certificate_sha256"));
        Put("state", Text(asset, "key_state")?.ToLowerInvariant() switch
        {
            "enabled" => "active",
            "disabled" => "suspended",
            "pendingimport" or "pending_import" or "pending_generation" or "creating" => "pre-activation",
            "pendingdeletion" or "pendingreplicadeletion" or "destroy_scheduled" or "unavailable" => "deactivated",
            "destroyed" => "destroyed",
            _ => null
        });
        Put("creationDate", kms ? Time(Text(asset, "created")) : UnixTime(asset, "not_before_unix"));
        Put("expirationDate", kms ? Time(Text(asset, "expires")) : UnixTime(asset, "not_after_unix"));
        Put("size", Number(asset, "key_size_bits"));
        Put("format", ssh ? "OpenSSH" : kind == "keystore_entry" ? Text(asset, "store_type") : null);
        return material;
    }

    private static JsonArray Properties(CryptoAsset asset, string? kind, string? host, string? location)
    {
        var properties = new JsonArray { Property("asset_type", asset.AssetType.WireName()) };
        foreach (var (name, value) in new[] { ("kind", kind), ("host", host), ("location", location) })
            if (value is not null) properties.Add(Property(name, value));
        properties.Add(Property("algorithm", asset.AlgorithmName));
        properties.Add(Property("pqc_status", asset.PqcStatus.WireName()));
        properties.Add(Property("quantum_vulnerable", asset.QuantumVulnerable ? "true" : "false"));
        if (Number(asset, "key_size_bits") is { } bits) properties.Add(Property("key_size_bits", bits.ToString(CultureInfo.InvariantCulture)));
        foreach (var field in PropertyFields.Prepend("asset_key"))
            if (Text(asset, field) is { } value) properties.Add(Property(field, value));
        foreach (var field in PropertyLists)
            if (TextList(asset, field) is { Count: > 0 } values) properties.Add(Property(field, string.Join(',', values)));
        return properties;
    }
}
