using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

/// <summary>Idempotent dedup pipeline promoting scan findings into canonical inventory assets.</summary>
public static class Dedup
{
    public static int PromoteIntoWorkspace(BoabWorkspace ws, Scan scan, Guid? systemId = null)
    {
        var inventory = BoabWorkspace.LoadInventory(ws);
        var index = new Dictionary<string, CryptoAsset>(StringComparer.Ordinal);
        foreach (var existing in inventory)
        {
            var key = ExistingKey(existing);
            if (!string.IsNullOrEmpty(key)) index[key] = existing;
        }

        int added = 0;
        var now = DateTimeOffset.UtcNow;

        foreach (var finding in scan.Findings)
        {
            var built = BuildAssetFromFinding(scan, finding, systemId, now);
            if (built == null) continue;
            var (dedupKey, candidate) = built.Value;

            if (index.TryGetValue(dedupKey, out var existing))
            {
                existing.LastSeenAt = now;
                existing.AlgorithmName = candidate.AlgorithmName;
                existing.PqcStatus = candidate.PqcStatus;
                existing.QuantumVulnerable = candidate.QuantumVulnerable;
                if (existing.SystemId == null && systemId != null) existing.SystemId = systemId;
                // Merge scanner-owned parameter_set fields while preserving user annotations
                foreach (var kv in candidate.ParameterSet)
                    existing.ParameterSet[kv.Key] = kv.Value?.DeepClone();
                finding.CryptoAssetId = existing.Id;
            }
            else
            {
                inventory.Add(candidate);
                index[dedupKey] = candidate;
                finding.CryptoAssetId = candidate.Id;
                added++;
            }
        }

        BoabWorkspace.SaveScan(ws, scan);
        BoabWorkspace.SaveInventory(ws, inventory);
        return added;
    }

    private static string ExistingKey(CryptoAsset a)
    {
        if (a.ParameterSet["asset_key"] is JsonValue av && av.TryGetValue<string>(out var ak) && !string.IsNullOrEmpty(ak))
            return ak;
        if (a.ParameterSet["fingerprint_sha256"] is JsonValue fv && fv.TryGetValue<string>(out var fp) && !string.IsNullOrEmpty(fp))
            return $"fp:{fp}";
        if (a.ParameterSet["target"] is JsonValue tv && tv.TryGetValue<string>(out var tgt) && !string.IsNullOrEmpty(tgt))
            return $"tls:{tgt}:{a.AlgorithmName}";
        var root = a.ParameterSet["source_root"]?.GetValue<string>() ?? "";
        var bits = a.ParameterSet["key_size_bits"]?.ToJsonString() ?? "_";
        return $"code:{a.AssetType}:{a.AlgorithmName.ToLowerInvariant()}:{bits}:{root}";
    }

    private static (string Key, CryptoAsset Asset)? BuildAssetFromFinding(Scan scan, Finding f, Guid? systemId, DateTimeOffset now)
    {
        var kind = f.Evidence["kind"]?.GetValue<string>() ?? "";
        switch (kind)
        {
            case "tls_endpoint":
            {
                var target = f.Evidence["target"]?.GetValue<string>() ?? scan.Target;
                var suite = f.Evidence["cipher_suite"]?.GetValue<string>() ?? "TLS_UNKNOWN";
                var tlsVer = f.Evidence["tls_version"]?.GetValue<string>() ?? "TLS";
                var group = f.Evidence["negotiated_group"]?.GetValue<string>();
                var status = EnumParsing.ParsePqcStatus(f.Evidence["pqc_status"]?.GetValue<string>() ?? "unknown") ?? PqcStatus.Unknown;
                var hostOnly = target.Contains(':') ? target[..target.LastIndexOf(':')] : target;
                var ps = new JsonObject
                {
                    ["target"] = target,
                    ["tls_version"] = tlsVer,
                    ["cipher_suite"] = suite
                };
                if (group != null) ps["negotiated_group"] = group;
                if (f.Evidence["alpn"] != null) ps["alpn"] = f.Evidence["alpn"]!.DeepClone();
                var key = $"tls:{target}:{suite}";
                ps["asset_key"] = key;
                return (key, new CryptoAsset
                {
                    AssetType = AssetType.ProtocolEndpoint,
                    AlgorithmName = suite,
                    Primitive = Primitive.KeyAgreement,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown,
                    Name = $"{suite}@{hostOnly}",
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Low,
                    FirstSeenAt = now,
                    LastSeenAt = now
                });
            }
            case "tls_certificate":
            case "certificate":
            {
                var fp = f.Evidence["fingerprint_sha256"]?.GetValue<string>() ?? BoabWorkspace.Sha256Hex(f.SourceLocation);
                var pk = f.Evidence["public_key_algorithm"]?.GetValue<string>() ?? "RSA";
                var sig = f.Evidence["signature_algorithm"]?.GetValue<string>() ?? "unknown";
                var subject = f.Evidence["subject"]?.GetValue<string>() ?? f.SourceLocation;
                var issuer = f.Evidence["issuer"]?.GetValue<string>() ?? "";
                var status = EnumParsing.ParsePqcStatus(f.Evidence["pqc_status"]?.GetValue<string>() ?? "vulnerable") ?? PqcStatus.Vulnerable;
                var ps = new JsonObject
                {
                    ["fingerprint_sha256"] = fp,
                    ["subject"] = subject,
                    ["issuer"] = issuer,
                    ["public_key_algorithm"] = pk,
                    ["signature_algorithm"] = sig
                };
                if (f.Evidence["public_key_bits"] != null) ps["key_size_bits"] = f.Evidence["public_key_bits"]!.DeepClone();
                if (f.Evidence["not_after_unix"] != null) ps["not_after_unix"] = f.Evidence["not_after_unix"]!.DeepClone();
                if (f.Evidence["target"] != null) ps["target"] = f.Evidence["target"]!.DeepClone();
                var key = $"fp:{fp}";
                ps["asset_key"] = key;
                return (key, new CryptoAsset
                {
                    AssetType = AssetType.Certificate,
                    AlgorithmName = sig,
                    Primitive = Primitive.Signature,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown,
                    Name = f.SourceLocation,
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Medium,
                    FirstSeenAt = now,
                    LastSeenAt = now
                });
            }
            case "keystore_entry":
            case "ssh_host_key":
            case "kms_key":
            {
                var assetKey = f.Evidence["asset_key"]?.GetValue<string>() ?? $"{kind}:{f.SourceLocation}";
                var algo = f.Evidence["algorithm_name"]?.GetValue<string>() ?? "unknown";
                var status = EnumParsing.ParsePqcStatus(f.Evidence["pqc_status"]?.GetValue<string>() ?? "unknown") ?? PqcStatus.Unknown;
                var ps = (JsonObject)f.Evidence.DeepClone();
                ps["asset_key"] = assetKey;
                return (assetKey, new CryptoAsset
                {
                    AssetType = AssetType.Key,
                    AlgorithmName = algo,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown,
                    Name = f.Evidence["name"]?.GetValue<string>() ?? f.SourceLocation,
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Medium,
                    FirstSeenAt = now,
                    LastSeenAt = now
                });
            }
            case "os_crypto_policy":
            case "openssl_config":
            {
                var assetKey = f.Evidence["asset_key"]?.GetValue<string>() ?? $"{kind}:{f.SourceLocation}";
                var algo = f.Evidence["algorithm_name"]?.GetValue<string>() ?? kind;
                var status = EnumParsing.ParsePqcStatus(f.Evidence["pqc_status"]?.GetValue<string>() ?? "vulnerable") ?? PqcStatus.Vulnerable;
                var ps = (JsonObject)f.Evidence.DeepClone();
                ps["asset_key"] = assetKey;
                return (assetKey, new CryptoAsset
                {
                    AssetType = AssetType.ProtocolEndpoint,
                    AlgorithmName = algo,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown,
                    Name = f.Evidence["name"]?.GetValue<string>() ?? f.SourceLocation,
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Low,
                    FirstSeenAt = now,
                    LastSeenAt = now
                });
            }
            case "library_import":
            {
                var lib = f.Evidence["library"]?.GetValue<string>() ?? f.SourceLocation;
                var root = f.Evidence["source_root"]?.GetValue<string>() ?? "";
                var key = $"code:lib:{lib.ToLowerInvariant()}:{root}";
                var ps = new JsonObject
                {
                    ["library"] = lib,
                    ["source_root"] = root,
                    ["language"] = f.Evidence["language"]?.GetValue<string>() ?? "unknown",
                    ["asset_key"] = key
                };
                return (key, new CryptoAsset
                {
                    AssetType = AssetType.LibraryDependency,
                    AlgorithmName = lib,
                    ParameterSet = ps,
                    PqcStatus = PqcStatus.Unknown,
                    QuantumVulnerable = true,
                    Name = lib,
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Low,
                    FirstSeenAt = now,
                    LastSeenAt = now
                });
            }
            default:
            {
                var algo = f.Evidence["algorithm"]?.GetValue<string>()
                    ?? f.Evidence["algorithm_name"]?.GetValue<string>()
                    ?? "unknown";
                var root = f.Evidence["source_root"]?.GetValue<string>() ?? "";
                var bitsNode = f.Evidence["key_size_bits"];
                var bitsKey = bitsNode?.ToJsonString() ?? "_";
                var status = EnumParsing.ParsePqcStatus(f.Evidence["pqc_status"]?.GetValue<string>() ?? "unknown") ?? PqcStatus.Unknown;
                var assetKey = f.Evidence["asset_key"]?.GetValue<string>()
                    ?? $"code:algo:{algo.ToLowerInvariant()}:{bitsKey}:{root}";
                var ps = new JsonObject
                {
                    ["source_root"] = root,
                    ["sample_location"] = f.SourceLocation,
                    ["asset_key"] = assetKey
                };
                if (bitsNode != null) ps["key_size_bits"] = bitsNode.DeepClone();
                return (assetKey, new CryptoAsset
                {
                    AssetType = AssetType.Algorithm,
                    AlgorithmName = algo,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown,
                    Name = algo,
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Medium,
                    FirstSeenAt = now,
                    LastSeenAt = now
                });
            }
        }
    }
}
