using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

internal sealed class ObservationSource
{
    public DateTimeOffset At { get; set; }
    public Guid Id { get; set; }
    public List<Guid> Members { get; set; } = new();
    public DateTimeOffset? ReceivedAt { get; set; }
}

internal sealed class ObservationsState
{
    public Dictionary<string, ObservationSource> Sources { get; set; } = new(StringComparer.Ordinal);
    public List<CryptoAsset> Archived { get; set; } = new();
}

/// <summary>Idempotent dedup and observation projection pipeline compatible with Rust `src/dedup.rs` + `src/observations.rs` and PowerShell.</summary>
public static class Dedup
{
    private static readonly HashSet<string> HostCryptoKinds = new(StringComparer.Ordinal)
    {
        "ssh_host_key", "ssh_config_algorithm", "os_crypto_policy",
        "openssl_config", "keystore_entry", "kms_key"
    };

    public static int PromoteIntoWorkspace(BoabWorkspace ws, Scan scan, Guid? systemId = null)
    {
        var inventory = BoabWorkspace.LoadInventory(ws);
        var state = LoadObservations(ws, inventory);
        var oldScope = Scope(scan);

        if (scan.ScanType == ScanType.Codebase && string.IsNullOrEmpty(GetStr(scan.Config, "collector_id")))
        {
            var collectorId = LoadOrCreateCollectorId(ws);
            scan.Config["collector_id"] = collectorId.ToString();
            var qualified = Scope(scan);
            if (!state.Sources.ContainsKey(qualified) && state.Sources.TryGetValue(oldScope, out var legacySource))
            {
                state.Sources.Remove(oldScope);
                var memberSet = new HashSet<Guid>(legacySource.Members);
                var ns = CodebaseTarget(scan);
                foreach (var a in inventory.Concat(state.Archived))
                {
                    if (!memberSet.Contains(a.Id)) continue;
                    var localKey = GetStr(a.ParameterSet, "local_key");
                    if (!string.IsNullOrEmpty(localKey))
                        a.ParameterSet["occurrence_key"] = OccurrenceKey(ns, localKey);
                }
                state.Sources[qualified] = legacySource;
            }
        }

        var scopeKey = Scope(scan);
        var observedAt = scan.CompletedAt ?? scan.StartedAt;
        var hasPrevious = state.Sources.TryGetValue(scopeKey, out var previous);
        var newer = !hasPrevious || CompareObservation(observedAt, scan.Id, previous!.At, previous.Id) > 0;
        int added = 0;

        if (newer && scan.Status == ScanStatus.Completed)
        {
            var candidates = new HashSet<Guid>(state.Archived.Select(a => a.Id));
            inventory.AddRange(state.Archived);
            state.Archived.Clear();

            added = PromoteFindings(scan, inventory, systemId);

            var members = new HashSet<Guid>();
            foreach (var f in scan.Findings)
            {
                if (f.CryptoAssetId.HasValue)
                    members.Add(f.CryptoAssetId.Value);
            }

            if (systemId.HasValue)
            {
                foreach (var a in inventory)
                {
                    if (a.SystemId == null && members.Contains(a.Id))
                        a.SystemId = systemId;
                }
            }

            if (hasPrevious)
            {
                if (CompleteScope(scan))
                {
                    foreach (var oldId in previous!.Members)
                        candidates.Add(oldId);
                }
                else
                {
                    foreach (var oldId in previous!.Members)
                        members.Add(oldId);
                }
            }

            state.Sources[scopeKey] = new ObservationSource
            {
                At = observedAt,
                Id = scan.Id,
                Members = members.OrderBy(g => g).ToList(),
                ReceivedAt = DateTimeOffset.UtcNow
            };

            foreach (var src in state.Sources.Values)
            {
                foreach (var id in src.Members)
                    candidates.Remove(id);
            }

            var active = new List<CryptoAsset>(inventory.Count);
            foreach (var asset in inventory)
            {
                if (candidates.Contains(asset.Id))
                    state.Archived.Add(asset);
                else
                    active.Add(asset);
            }
            inventory = active;
        }
        else
        {
            foreach (var f in scan.Findings)
                f.CryptoAssetId = null;
        }

        BoabWorkspace.SaveScan(ws, scan);
        BoabWorkspace.SaveInventory(ws, inventory);
        SaveObservations(ws, state);
        return added;
    }

    private static int PromoteFindings(Scan scan, List<CryptoAsset> inventory, Guid? systemId)
    {
        var now = scan.CompletedAt ?? scan.StartedAt;
        var isCodebase = scan.ScanType == ScanType.Codebase;
        var ns = CodebaseTarget(scan);
        var index = new Dictionary<string, int>(StringComparer.Ordinal);
        for (int i = 0; i < inventory.Count; i++)
        {
            var k = AssetDedupKey(inventory[i]);
            if (!string.IsNullOrEmpty(k))
                index[k] = i;
        }

        int added = 0;
        foreach (var finding in scan.Findings)
        {
            var built = BuildAssetFromFinding(scan, finding, systemId, now);
            if (built == null) continue;
            var (rawKey, candidate, refreshOnRescan) = built.Value;
            var key = isCodebase ? OccurrenceKey(ns, rawKey) : rawKey;

            if (index.TryGetValue(key, out var existingIdx))
            {
                var existing = inventory[existingIdx];
                if (now >= existing.LastSeenAt && refreshOnRescan)
                {
                    existing.AlgorithmName = candidate.AlgorithmName;
                    existing.AlgorithmOid = candidate.AlgorithmOid;
                    existing.Primitive = candidate.Primitive;
                    existing.ParameterSet = candidate.ParameterSet;
                    existing.PqcStatus = candidate.PqcStatus;
                    existing.QuantumVulnerable = candidate.QuantumVulnerable;
                    existing.Name = candidate.Name;
                }
                if (now > existing.LastSeenAt) existing.LastSeenAt = now;
                if (existing.SystemId == null && systemId.HasValue) existing.SystemId = systemId;
                finding.CryptoAssetId = existing.Id;
                continue;
            }

            if (isCodebase)
            {
                candidate.ParameterSet["occurrence_key"] = key;
                candidate.ParameterSet["scan_target"] = scan.Target;
                candidate.ParameterSet["local_key"] = rawKey;
            }
            else if (rawKey.StartsWith("cert:unresolved:", StringComparison.Ordinal))
            {
                candidate.ParameterSet["scan_target"] = scan.Target;
            }

            candidate.FirstSeenAt = now;
            candidate.LastSeenAt = now;
            finding.CryptoAssetId = candidate.Id;
            var newKey = AssetDedupKey(candidate);
            inventory.Add(candidate);
            index[newKey] = inventory.Count - 1;
            added++;
        }

        return added;
    }

    private static Guid LoadOrCreateCollectorId(BoabWorkspace ws)
    {
        if (File.Exists(ws.CollectorIdPath))
        {
            var existing = JsonSerializer.Deserialize<Guid>(File.ReadAllText(ws.CollectorIdPath), BoabJson.Options);
            if (existing != Guid.Empty) return existing;
        }
        var created = Guid.NewGuid();
        BoabWorkspace.WriteTextAtomic(ws.CollectorIdPath, JsonSerializer.Serialize(created, BoabJson.Options) + "\n");
        return created;
    }

    private static ObservationsState LoadObservations(BoabWorkspace ws, List<CryptoAsset> inventory)
    {
        if (File.Exists(ws.ObservationsPath))
        {
            return JsonSerializer.Deserialize<ObservationsState>(File.ReadAllText(ws.ObservationsPath), BoabJson.Options)
                ?? new ObservationsState();
        }

        var result = new ObservationsState();
        var targetsByAsset = new Dictionary<Guid, SortedSet<string>>();
        foreach (var scan in BoabWorkspace.ListScans(ws))
        {
            var members = new HashSet<Guid>();
            foreach (var f in scan.Findings)
            {
                if (f.CryptoAssetId.HasValue) members.Add(f.CryptoAssetId.Value);
            }
            if (scan.ScanType == ScanType.Codebase)
            {
                foreach (var id in members)
                {
                    if (!targetsByAsset.TryGetValue(id, out var set))
                    {
                        set = new SortedSet<string>(StringComparer.Ordinal);
                        targetsByAsset[id] = set;
                    }
                    set.Add(scan.Target);
                }
            }
            var sc = Scope(scan);
            var at = scan.CompletedAt ?? scan.StartedAt;
            if (!result.Sources.TryGetValue(sc, out var source))
            {
                source = new ObservationSource { At = at, Id = scan.Id, Members = new List<Guid>(), ReceivedAt = null };
                result.Sources[sc] = source;
            }
            var merged = new HashSet<Guid>(source.Members);
            merged.UnionWith(members);
            source.Members = merged.OrderBy(g => g).ToList();
            if (CompareObservation(at, scan.Id, source.At, source.Id) > 0)
            {
                source.At = at;
                source.Id = scan.Id;
            }
        }

        foreach (var a in inventory)
        {
            if (targetsByAsset.TryGetValue(a.Id, out var targets) && targets.Count == 1)
            {
                var target = targets.First();
                var key = AssetDedupKey(a);
                a.ParameterSet["occurrence_key"] = OccurrenceKey(target, key);
                a.ParameterSet["scan_target"] = target;
                a.ParameterSet["local_key"] = key;
            }
        }

        return result;
    }

    private static void SaveObservations(BoabWorkspace ws, ObservationsState state) =>
        BoabWorkspace.WriteTextAtomic(ws.ObservationsPath, JsonSerializer.Serialize(state, BoabJson.Options) + "\n");

    private static int CompareObservation(DateTimeOffset atA, Guid idA, DateTimeOffset atB, Guid idB)
    {
        var cmp = atA.UtcDateTime.CompareTo(atB.UtcDateTime);
        if (cmp != 0) return cmp;
        return string.CompareOrdinal(idA.ToString(), idB.ToString());
    }

    private static string CodebaseTarget(Scan scan)
    {
        var collector = GetStr(scan.Config, "collector_id");
        return !string.IsNullOrEmpty(collector) ? $"{collector}/{scan.Target}" : scan.Target;
    }

    private static string Scope(Scan scan)
    {
        var host = GetStr(scan.Config, "host") ?? "";
        var typeWire = scan.ScanType switch
        {
            ScanType.Codebase => "codebase",
            ScanType.TlsEndpoint => "tls_endpoint",
            ScanType.CertificateStore => "certificate_store",
            ScanType.HostCrypto => "host_crypto",
            ScanType.KmsListing => "kms_listing",
            _ => "codebase"
        };
        var target = scan.ScanType == ScanType.Codebase ? CodebaseTarget(scan) : scan.Target;
        return $"{typeWire}:{host.Length}:{host}:{target}";
    }

    private static bool CompleteScope(Scan scan)
    {
        if (scan.Status != ScanStatus.Completed || !string.IsNullOrEmpty(scan.ErrorMessage))
            return false;
        if (scan.Config["coverage_complete"] is not JsonValue cv || !cv.TryGetValue<bool>(out var complete) || !complete)
            return false;
        if (scan.ScanType != ScanType.Codebase)
            return true;
        return scan.Config["include"] is JsonArray inc && inc.Count == 0
            && scan.Config["exclude"] is JsonArray exc && exc.Count == 0;
    }

    internal static string OccurrenceKey(string target, string localKey) =>
        $"codebase:{target.Length}:{target}:{localKey}";

    internal static string AssetDedupKey(CryptoAsset a)
    {
        var occ = GetStr(a.ParameterSet, "occurrence_key");
        if (!string.IsNullOrEmpty(occ)) return occ;

        var psKind = GetStr(a.ParameterSet, "kind");
        if (!string.IsNullOrEmpty(psKind))
        {
            var hostKey = HostCryptoDedupKey(psKind, a.AlgorithmName, a.ParameterSet);
            if (!string.IsNullOrEmpty(hostKey)) return hostKey;
        }

        var root = GetStr(a.ParameterSet, "source_root") ?? "_";
        var bits = GetU64(a.ParameterSet, "key_size_bits");
        var bitsText = bits.HasValue ? bits.Value.ToString() : "_";

        return a.AssetType switch
        {
            AssetType.Algorithm => $"algo:{a.AlgorithmName.ToLowerInvariant()}:{bitsText}:{root}",
            AssetType.Certificate => GetStr(a.ParameterSet, "fingerprint_sha256") is { Length: > 0 } fp
                ? $"cert:{fp}"
                : GetStr(a.ParameterSet, "scan_target") is { Length: > 0 } scanTgt
                    ? $"cert:unresolved:{scanTgt}:{a.Name}"
                    : $"cert:{a.Name}",
            AssetType.LibraryDependency => $"lib:{a.AlgorithmName.ToLowerInvariant()}:{root}",
            AssetType.ProtocolEndpoint =>
                $"{(psKind == "tls_supported_group" ? "tls_group" : "tls_endpoint")}:{GetStr(a.ParameterSet, "target") ?? a.Name}:{a.AlgorithmName}",
            AssetType.Key => $"key:{a.Name}",
            _ => $"other:{a.Name}"
        };
    }

    private static string? HostCryptoDedupKey(string kind, string algorithmName, JsonObject ps) => kind switch
    {
        "ssh_host_key" => $"ssh_host_key:{GetStr(ps, "host") ?? ""}:{(GetStr(ps, "fingerprint_sha256") is { Length: > 0 } fp ? fp : GetStr(ps, "location") ?? "")}",
        "ssh_config_algorithm" => $"ssh_alg:{GetStr(ps, "host") ?? ""}:{GetStr(ps, "directive") ?? ""}:{(GetStr(ps, "ssh_name") is { Length: > 0 } sn ? sn : algorithmName).ToLowerInvariant()}",
        "os_crypto_policy" => $"crypto_policy:{GetStr(ps, "host") ?? ""}",
        "openssl_config" => $"openssl_config:{GetStr(ps, "host") ?? ""}:{GetStr(ps, "location") ?? ""}",
        "keystore_entry" => $"keystore:{GetStr(ps, "host") ?? ""}:{GetStr(ps, "location") ?? ""}:{GetStr(ps, "alias") ?? ""}",
        "kms_key" => $"kms:{GetStr(ps, "provider") ?? ""}:{GetStr(ps, "key_ref") ?? ""}",
        _ => null
    };

    private static string SourceRootOf(string sourceLocation)
    {
        var idx = sourceLocation.LastIndexOf(':');
        var pathOnly = idx >= 0 ? sourceLocation[..idx] : sourceLocation;
        var norm = pathOnly.Replace('\\', '/');
        var slash = norm.IndexOf('/');
        return slash >= 0 ? norm[..slash] : norm;
    }

    private static (string Key, CryptoAsset Asset, bool RefreshOnRescan)? BuildAssetFromFinding(
        Scan scan, Finding f, Guid? systemId, DateTimeOffset now)
    {
        var kind = GetStr(f.Evidence, "kind") ?? "";
        var sourceRoot = GetStr(f.Evidence, "source_root") ?? SourceRootOf(f.SourceLocation);

        if (HostCryptoKinds.Contains(kind))
        {
            var ps = f.Evidence["parameter_set"] is JsonObject pObj
                ? (JsonObject)pObj.DeepClone()
                : (JsonObject)f.Evidence.DeepClone();
            ps["kind"] = kind;
            var algo = GetStr(f.Evidence, "algorithm_name") ?? "unknown";
            var status = EnumParsing.ParsePqcStatus(GetStr(f.Evidence, "pqc_status") ?? "unknown") ?? PqcStatus.Unknown;
            var dedupKey = HostCryptoDedupKey(kind, algo, ps)
                ?? GetStr(f.Evidence, "asset_key")
                ?? $"{kind}:{f.SourceLocation}";
            var assetType = kind is "os_crypto_policy" or "openssl_config"
                ? AssetType.ProtocolEndpoint
                : kind == "ssh_config_algorithm"
                    ? AssetType.Algorithm
                    : AssetType.Key;
            var display = GetStr(f.Evidence, "asset_name") ?? GetStr(f.Evidence, "name") ?? f.SourceLocation;
            return (dedupKey, new CryptoAsset
            {
                AssetType = assetType,
                AlgorithmName = algo,
                ParameterSet = ps,
                PqcStatus = status,
                QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown or PqcStatus.Hybrid,
                Name = display,
                SystemId = systemId,
                MigrationDifficulty = assetType == AssetType.ProtocolEndpoint ? MigrationDifficulty.Medium : MigrationDifficulty.Medium,
                FirstSeenAt = now,
                LastSeenAt = now
            }, true);
        }

        switch (kind)
        {
            case "tls_endpoint":
            {
                var target = GetStr(f.Evidence, "target") ?? f.SourceLocation;
                var suite = GetStr(f.Evidence, "cipher_suite") ?? "TLS_UNKNOWN";
                var tlsVer = GetStr(f.Evidence, "tls_version") ?? "TLS";
                var group = GetStr(f.Evidence, "negotiated_group");
                var status = EnumParsing.ParsePqcStatus(GetStr(f.Evidence, "pqc_status") ?? "unknown") ?? PqcStatus.Unknown;
                var ps = new JsonObject
                {
                    ["source_root"] = sourceRoot,
                    ["target"] = target,
                    ["tls_version"] = tlsVer,
                    ["cipher_suite"] = suite
                };
                if (group != null) ps["negotiated_group"] = group;
                if (f.Evidence["alpn"] != null) ps["alpn"] = f.Evidence["alpn"]!.DeepClone();
                var key = $"tls_endpoint:{f.SourceLocation}:{suite}";
                return (key, new CryptoAsset
                {
                    AssetType = AssetType.ProtocolEndpoint,
                    AlgorithmName = suite,
                    Primitive = Primitive.KeyAgreement,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown or PqcStatus.Hybrid,
                    Name = $"{suite}@{sourceRoot}",
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Medium,
                    FirstSeenAt = now,
                    LastSeenAt = now
                }, true);
            }
            case "tls_certificate":
            case "certificate":
            {
                var fp = GetStr(f.Evidence, "fingerprint_sha256") ?? BoabWorkspace.Sha256Hex(f.SourceLocation);
                var pk = GetStr(f.Evidence, "public_key_algorithm") ?? "RSA";
                var sig = GetStr(f.Evidence, "signature_algorithm") ?? "x509";
                var subject = GetStr(f.Evidence, "subject") ?? f.SourceLocation;
                var issuer = GetStr(f.Evidence, "issuer") ?? "";
                var status = EnumParsing.ParsePqcStatus(GetStr(f.Evidence, "pqc_status") ?? "vulnerable") ?? PqcStatus.Vulnerable;
                var ps = new JsonObject
                {
                    ["source_root"] = sourceRoot,
                    ["fingerprint_sha256"] = fp,
                    ["subject"] = subject,
                    ["issuer"] = issuer,
                    ["public_key_algorithm"] = pk,
                    ["signature_algorithm"] = sig
                };
                if (f.Evidence["public_key_bits"] != null) ps["key_size_bits"] = f.Evidence["public_key_bits"]!.DeepClone();
                if (f.Evidence["not_after_unix"] != null) ps["not_after_unix"] = f.Evidence["not_after_unix"]!.DeepClone();
                if (f.Evidence["target"] != null) ps["target"] = f.Evidence["target"]!.DeepClone();
                var key = $"cert:{fp}";
                return (key, new CryptoAsset
                {
                    AssetType = AssetType.Certificate,
                    AlgorithmName = sig,
                    Primitive = Primitive.Signature,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown or PqcStatus.Hybrid,
                    Name = f.SourceLocation,
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Medium,
                    FirstSeenAt = now,
                    LastSeenAt = now
                }, false);
            }
            case "cert_or_keystore_file":
            {
                var fp = GetStr(f.Evidence, "fingerprint_sha256");
                var validFp = fp != null && fp.Length == 64 && fp.All(Uri.IsHexDigit) ? fp.ToLowerInvariant() : null;
                var key = validFp != null
                    ? $"cert:{validFp}"
                    : $"cert:unresolved:{scan.Target}:{f.SourceLocation}";
                var ps = new JsonObject { ["source_root"] = sourceRoot };
                if (validFp != null) ps["fingerprint_sha256"] = validFp;
                return (key, new CryptoAsset
                {
                    AssetType = AssetType.Certificate,
                    AlgorithmName = "x509",
                    ParameterSet = ps,
                    PqcStatus = PqcStatus.Unknown,
                    QuantumVulnerable = true,
                    Name = f.SourceLocation,
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Medium,
                    FirstSeenAt = now,
                    LastSeenAt = now
                }, false);
            }
            case "library_import":
            {
                var lib = GetStr(f.Evidence, "library_name") ?? GetStr(f.Evidence, "library") ?? f.SourceLocation;
                var key = $"lib:{lib.ToLowerInvariant()}:{sourceRoot}";
                var ps = new JsonObject
                {
                    ["source_root"] = sourceRoot,
                    ["language"] = GetStr(f.Evidence, "language") ?? "unknown"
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
                }, false);
            }
            default:
            {
                var algo = GetStr(f.Evidence, "algorithm_name")
                    ?? GetStr(f.Evidence, "algorithm")
                    ?? "unknown";
                var paramNode = f.Evidence["parameter_set"] as JsonObject;
                var bits = GetU64(paramNode, "key_size_bits") ?? GetU64(f.Evidence, "key_size_bits");
                var bitsKey = bits.HasValue ? bits.Value.ToString() : "_";
                var status = EnumParsing.ParsePqcStatus(GetStr(f.Evidence, "pqc_status") ?? "unknown") ?? PqcStatus.Unknown;
                var key = $"algo:{algo.ToLowerInvariant()}:{bitsKey}:{sourceRoot}";
                var ps = new JsonObject { ["source_root"] = sourceRoot };
                if (bits.HasValue) ps["key_size_bits"] = bits.Value;
                var migDiff = status is PqcStatus.SymmetricOk or PqcStatus.Resistant
                    ? MigrationDifficulty.Trivial
                    : MigrationDifficulty.Medium;
                return (key, new CryptoAsset
                {
                    AssetType = AssetType.Algorithm,
                    AlgorithmName = algo,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown or PqcStatus.Hybrid,
                    Name = algo,
                    SystemId = systemId,
                    MigrationDifficulty = migDiff,
                    FirstSeenAt = now,
                    LastSeenAt = now
                }, false);
            }
        }
    }

    private static string? GetStr(JsonObject? obj, string key) =>
        obj != null && obj[key] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static long? GetU64(JsonObject? obj, string key)
    {
        if (obj == null || obj[key] is not JsonValue v) return null;
        if (v.TryGetValue<long>(out var l) && l >= 0) return l;
        if (v.TryGetValue<int>(out var i) && i >= 0) return i;
        return null;
    }
}
