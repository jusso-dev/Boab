using System.Text;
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
    /// <summary>The fresh values in the order already on file, so a rescan by another edition does not reorder them.</summary>
    private static JsonObject InOrderOf(JsonObject old, JsonObject fresh)
    {
        var ordered = new JsonObject();
        foreach (var (key, _) in old)
            if (fresh.TryGetPropertyValue(key, out var value)) ordered[key] = value?.DeepClone();
        foreach (var (key, value) in fresh)
            if (!ordered.ContainsKey(key)) ordered[key] = value?.DeepClone();
        return ordered;
    }

    private static readonly HashSet<string> HostCryptoKinds = new(StringComparer.Ordinal)
    {
        "ssh_host_key", "ssh_authorized_key", "ssh_config_algorithm", "os_crypto_policy",
        "openssl_config", "keystore_entry", "kms_key", "vpn_connection", "tls_server_config"
    };

    /// <summary>A key, setting or policy in a named place on a host, in a keystore or in a KMS.</summary>
    internal static bool IsHostCryptoKind(string kind) => HostCryptoKinds.Contains(kind);

    private static readonly HashSet<int> HybridTlsGroups = new()
    {
        0x11ec, // X25519MLKEM768
        0x11eb, // SecP256r1MLKEM768
        0x11ed, // SecP384r1MLKEM1024
        0x6399  // X25519Kyber768Draft00
    };

    private static readonly HashSet<int> ClassicalTlsGroups = new()
    {
        23, 24, 25, 29, 30, 256, 257, 258, 259, 260
    };

    /// <param name="local">False for scan records imported from another workspace.</param>
    public static int PromoteIntoWorkspace(BoabWorkspace ws, Scan scan, Guid? systemId = null, bool local = true)
    {
        using var guard = BoabWorkspace.Lock(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);

        // Exact replay check (matching Rust `src/observations.rs:144-166`).
        var existingScanPath = Path.Combine(ws.ScansDir, $"{scan.Id}.json");
        if (File.Exists(existingScanPath))
        {
            var prior = JsonSerializer.Deserialize<Scan>(File.ReadAllText(existingScanPath), BoabJson.Options);
            if (prior != null)
            {
                var incomingJson = NormalizeScanForReplayComparison(scan, prior);
                var priorJson = NormalizeScanForReplayComparison(prior, prior);
                if (!string.Equals(incomingJson, priorJson, StringComparison.Ordinal))
                    throw new InvalidOperationException($"conflicting evidence for scan {scan.Id}");
                // Copy accepted finding links back onto the caller's scan object.
                scan.Config = prior.Config;
                scan.Findings = prior.Findings;
                return 0;
            }
        }

        // A link to a system that was since deleted counts as unassigned.
        var systemIds = BoabWorkspace.LoadSystems(ws).Select(s => s.Id).ToHashSet();
        if (systemId.HasValue)
        {
            foreach (var a in inventory)
            {
                if (a.SystemId is { } linked && !systemIds.Contains(linked)) a.SystemId = null;
            }
        }
        var state = LoadObservations(ws, inventory);
        var oldScope = Scope(scan);

        if (local && scan.ScanType == ScanType.Codebase && string.IsNullOrEmpty(GetStr(scan.Config, "collector_id")))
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
                if (scan.Config["user_keys_skipped"] is JsonValue skipped && skipped.TryGetValue<bool>(out var s) && s)
                {
                    // Not looked for this time, so their absence proves nothing.
                    foreach (var a in inventory)
                        if (previous!.Members.Contains(a.Id) && GetStr(a.ParameterSet, "kind") == "ssh_authorized_key")
                            members.Add(a.Id);
                }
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

        BoabWorkspace.CommitScan(ws, scan, inventory, state);
        return added;
    }

    private static string NormalizeScanForReplayComparison(Scan candidate, Scan prior)
    {
        var clone = JsonSerializer.Deserialize<Scan>(
            JsonSerializer.Serialize(candidate, BoabJson.CompactOptions),
            BoabJson.Options)!;
        if (clone.ScanType == ScanType.Codebase
            && string.IsNullOrEmpty(GetStr(clone.Config, "collector_id"))
            && GetStr(prior.Config, "collector_id") is { Length: > 0 } priorCollector)
        {
            clone.Config["collector_id"] = priorCollector;
        }
        foreach (var f in clone.Findings)
            f.CryptoAssetId = null;
        return JsonSerializer.Serialize(clone, BoabJson.CompactOptions);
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

            int? matchedIdx = null;
            if (index.TryGetValue(key, out var exactIdx))
            {
                matchedIdx = exactIdx;
            }
            else if (!isCodebase && key.StartsWith("cert:unresolved:", StringComparison.Ordinal))
            {
                var legacyKey = $"cert:{finding.SourceLocation}";
                if (index.TryGetValue(legacyKey, out var candIdx))
                {
                    var cand = inventory[candIdx];
                    if (cand.AssetType == AssetType.Certificate
                        && string.IsNullOrEmpty(GetStr(cand.ParameterSet, "fingerprint_sha256"))
                        && string.IsNullOrEmpty(GetStr(cand.ParameterSet, "scan_target")))
                    {
                        index.Remove(legacyKey);
                        cand.ParameterSet["scan_target"] = scan.Target;
                        index[key] = candIdx;
                        matchedIdx = candIdx;
                    }
                }
            }

            if (matchedIdx.HasValue)
            {
                var existing = inventory[matchedIdx.Value];
                if (now >= existing.LastSeenAt && refreshOnRescan)
                {
                    if (isCodebase) SetOccurrence(candidate, key, scan.Target, rawKey);
                    existing.AlgorithmName = candidate.AlgorithmName;
                    existing.AlgorithmOid = candidate.AlgorithmOid;
                    existing.Primitive = candidate.Primitive;
                    existing.ParameterSet = InOrderOf(existing.ParameterSet, candidate.ParameterSet);
                    existing.PqcStatus = candidate.PqcStatus;
                    existing.QuantumVulnerable = candidate.QuantumVulnerable;
                    existing.Name = candidate.Name;
                }
                else if (now >= existing.LastSeenAt && GetStr(finding.Evidence, "kind") is ("tls_certificate" or "certificate"))
                {
                    // Same bytes, but an older version may not have known the key size or algorithm.
                    existing.AlgorithmName = candidate.AlgorithmName;
                    existing.Primitive = candidate.Primitive;
                    existing.PqcStatus = candidate.PqcStatus;
                    existing.QuantumVulnerable = candidate.QuantumVulnerable;
                    foreach (var (k, v) in candidate.ParameterSet)
                    {
                        if (!existing.ParameterSet.ContainsKey(k)) existing.ParameterSet[k] = v?.DeepClone();
                    }
                }
                if (now > existing.LastSeenAt) existing.LastSeenAt = now;
                if (existing.SystemId == null && systemId.HasValue) existing.SystemId = systemId;
                finding.CryptoAssetId = existing.Id;
                continue;
            }

            if (isCodebase)
            {
                SetOccurrence(candidate, key, scan.Target, rawKey);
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

    /// <summary>This workspace's collector id, or null before its first scan.</summary>
    internal static Guid? LocalCollector(BoabWorkspace ws) => File.Exists(ws.CollectorIdPath) ? LoadOrCreateCollectorId(ws) : null;

    private static Guid LoadOrCreateCollectorId(BoabWorkspace ws)
    {
        if (File.Exists(ws.CollectorIdPath))
        {
            var existing = JsonSerializer.Deserialize<Guid>(File.ReadAllText(ws.CollectorIdPath), BoabJson.Options);
            if (existing != Guid.Empty) return existing;
        }
        var created = Guid.NewGuid();
        BoabWorkspace.WriteTextAtomic(ws.CollectorIdPath, CanonicalJson.Of(created));
        return created;
    }

    private static string ReconcileHistoricalTarget(string target) =>
        Directory.Exists(target) ? BoabWorkspace.CanonicalPath(target) : target;

    private static ObservationsState LoadObservations(BoabWorkspace ws, List<CryptoAsset> inventory)
    {
        if (File.Exists(ws.ObservationsPath))
        {
            return JsonSerializer.Deserialize<ObservationsState>(File.ReadAllText(ws.ObservationsPath), BoabJson.Options)
                ?? new ObservationsState();
        }

        var result = new ObservationsState();
        var targetsByAsset = new Dictionary<Guid, SortedSet<(string Target, string Namespace)>>();
        foreach (var scan in BoabWorkspace.ListScans(ws))
        {
            if (scan.Status != ScanStatus.Completed) continue;

            if (scan.ScanType == ScanType.Codebase)
                scan.Target = ReconcileHistoricalTarget(scan.Target);

            var members = new HashSet<Guid>();
            foreach (var f in scan.Findings)
            {
                if (f.CryptoAssetId.HasValue) members.Add(f.CryptoAssetId.Value);
            }
            if (scan.ScanType == ScanType.Codebase)
            {
                var ns = CodebaseTarget(scan);
                foreach (var id in members)
                {
                    if (!targetsByAsset.TryGetValue(id, out var set))
                    {
                        set = new SortedSet<(string, string)>();
                        targetsByAsset[id] = set;
                    }
                    set.Add((scan.Target, ns));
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
            // Keep existing occurrence metadata intact if already present.
            if (!string.IsNullOrEmpty(GetStr(a.ParameterSet, "occurrence_key")))
                continue;
            if (targetsByAsset.TryGetValue(a.Id, out var targets) && targets.Count == 1)
            {
                var (target, ns) = targets.First();
                var localKey = GetStr(a.ParameterSet, "local_key") ?? AssetDedupKey(a);
                a.ParameterSet["occurrence_key"] = OccurrenceKey(ns, localKey);
                a.ParameterSet["scan_target"] = target;
                a.ParameterSet["local_key"] = localKey;
            }
        }

        return result;
    }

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

    internal static string Scope(Scan scan)
    {
        var host = GetStr(scan.Config, "host") ?? "";
        var hostByteLen = Encoding.UTF8.GetByteCount(host);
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
        return $"{typeWire}:{hostByteLen}:{host}:{target}";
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
        $"codebase:{Encoding.UTF8.GetByteCount(target)}:{target}:{localKey}";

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

    internal static string? HostCryptoDedupKey(string kind, string algorithmName, JsonObject ps) => kind switch
    {
        "ssh_host_key" => $"ssh_host_key:{GetStr(ps, "host") ?? ""}:{(GetStr(ps, "fingerprint_sha256") is { Length: > 0 } fp ? fp : GetStr(ps, "location") ?? "")}",
        "ssh_authorized_key" => $"ssh_authorized_key:{GetStr(ps, "host") ?? ""}:{GetStr(ps, "location") ?? ""}:{GetStr(ps, "fingerprint_sha256") ?? ""}",
        "ssh_config_algorithm" => $"ssh_alg:{GetStr(ps, "host") ?? ""}:{GetStr(ps, "directive") ?? ""}:{(GetStr(ps, "ssh_name") is { Length: > 0 } sn ? sn : algorithmName).ToLowerInvariant()}",
        "os_crypto_policy" => $"crypto_policy:{GetStr(ps, "host") ?? ""}",
        "tls_server_config" => $"tls_server_config:{GetStr(ps, "host") ?? ""}:{GetStr(ps, "location") ?? ""}:{GetStr(ps, "server_name") ?? ""}",
        "openssl_config" => $"openssl_config:{GetStr(ps, "host") ?? ""}:{GetStr(ps, "location") ?? ""}",
        "keystore_entry" => $"keystore:{GetStr(ps, "host") ?? ""}:{GetStr(ps, "location") ?? ""}:{GetStr(ps, "alias") ?? ""}",
        "kms_key" => $"kms:{GetStr(ps, "provider") ?? ""}:{GetStr(ps, "key_ref") ?? ""}",
        "vpn_connection" => $"vpn:{GetStr(ps, "host") ?? ""}:{GetStr(ps, "location") ?? ""}:{GetStr(ps, "connection") ?? ""}",
        _ => null
    };

    private static string SourceRootOf(string sourceLocation)
    {
        var idx = sourceLocation.LastIndexOf(':');
        var pathOnly = idx >= 0 ? sourceLocation[..idx] : sourceLocation;
        var norm = pathOnly.Replace('\\', '/');
        var slash = norm.IndexOf('/');
        // The first component of an absolute path is the root itself.
        return slash == 0 ? "/" : slash > 0 ? norm[..slash] : norm;
    }

    private static PqcStatus ClassifyTlsEndpointGroup(JsonObject evidence)
    {
        var codepoint = GetU64(evidence, "negotiated_group_codepoint");
        if (codepoint is >= 0 and <= 65535)
        {
            int cp = (int)codepoint.Value;
            if (cp is >= 0x0200 and <= 0x0202) return PqcStatus.Resistant; // pure ML-KEM
            if (HybridTlsGroups.Contains(cp)) return PqcStatus.Hybrid;
            if (ClassicalTlsGroups.Contains(cp)) return PqcStatus.Vulnerable;
            return PqcStatus.Unknown;
        }
        var groupName = GetStr(evidence, "negotiated_group");
        if (!string.IsNullOrEmpty(groupName))
        {
            var g = groupName.ToLowerInvariant().Replace("-", "").Replace("_", "");
            if (g.Contains("xwing")) return PqcStatus.Hybrid;
            if (g.Contains("mlkem") || g.Contains("kyber") || g.Contains("sntrup"))
            {
                var hybrid = g.Contains("x25519") || g.Contains("25519") || g.Contains("secp") || g.Contains("p256") || g.Contains("p384");
                return hybrid || g.Contains("kyber") || g.Contains("sntrup") ? PqcStatus.Hybrid : PqcStatus.Resistant;
            }
            if (g.Contains("x25519") || g.Contains("secp") || g.Contains("p256") || g.Contains("p384") || g.Contains("p521") || g.Contains("ffdhe") || g.Contains("x448"))
                return PqcStatus.Vulnerable;
        }
        // The server refused every post-quantum group, so whatever it negotiated is classical.
        if (GetStr(evidence, "pqc_probe") == "not_supported") return PqcStatus.Vulnerable;
        return PqcStatus.Unknown;
    }

    /// <summary>What tells a code asset apart from the same one in another scan target.</summary>
    private static void SetOccurrence(CryptoAsset asset, string key, string scanTarget, string localKey)
    {
        asset.ParameterSet["occurrence_key"] = key;
        asset.ParameterSet["scan_target"] = scanTarget;
        asset.ParameterSet["local_key"] = localKey;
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
            ps["source_root"] ??= GetStr(ps, "host") ?? sourceRoot;
            if (GetStr(f.Evidence, "target") is { } location) ps["target"] = location;
            var algo = GetStr(f.Evidence, "algorithm_name") ?? "unknown";
            var status = EnumParsing.ParsePqcStatus(GetStr(f.Evidence, "pqc_status") ?? "unknown") ?? PqcStatus.Unknown;
            var dedupKey = HostCryptoDedupKey(kind, algo, ps)
                ?? GetStr(f.Evidence, "asset_key")
                ?? $"{kind}:{f.SourceLocation}";
            var assetType = kind is "os_crypto_policy" or "openssl_config" or "tls_server_config"
                ? AssetType.ProtocolEndpoint
                : kind is "ssh_config_algorithm" or "vpn_connection"
                    ? AssetType.Algorithm
                    : AssetType.Key;
            var display = GetStr(f.Evidence, "asset_name") ?? GetStr(f.Evidence, "name") ?? f.SourceLocation;
            return (dedupKey, new CryptoAsset
            {
                AssetType = assetType,
                AlgorithmName = algo,
                Primitive = ParsePrimitive(GetStr(ps, "primitive")),
                ParameterSet = ps,
                PqcStatus = status,
                QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown or PqcStatus.Hybrid,
                Name = display,
                SystemId = systemId,
                MigrationDifficulty = assetType == AssetType.Algorithm && status is PqcStatus.SymmetricOk or PqcStatus.Resistant
                    ? MigrationDifficulty.Trivial
                    : MigrationDifficulty.Medium,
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
                var status = ClassifyTlsEndpointGroup(f.Evidence);
                var ps = new JsonObject
                {
                    ["source_root"] = sourceRoot,
                    ["target"] = target,
                    ["tls_version"] = tlsVer,
                    ["cipher_suite"] = suite
                };
                if (group != null) ps["negotiated_group"] = group;
                if (f.Evidence["negotiated_group_codepoint"] != null)
                    ps["negotiated_group_codepoint"] = f.Evidence["negotiated_group_codepoint"]!.DeepClone();
                foreach (var field in new[] { "pqc_probe", "classical_group" })
                    if (f.Evidence[field] != null) ps[field] = f.Evidence[field]!.DeepClone();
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
            case "tls_supported_group":
            {
                var group = GetStr(f.Evidence, "group") ?? "unknown";
                var target = GetStr(f.Evidence, "target") ?? f.SourceLocation;
                var status = EnumParsing.ParsePqcStatus(GetStr(f.Evidence, "pqc_status") ?? "unknown") ?? PqcStatus.Unknown;
                var ps = new JsonObject
                {
                    ["kind"] = "tls_supported_group",
                    ["source_root"] = sourceRoot,
                    ["target"] = target
                };
                var key = $"tls_group:{f.SourceLocation}:{group}";
                return (key, new CryptoAsset
                {
                    AssetType = AssetType.ProtocolEndpoint,
                    AlgorithmName = group,
                    Primitive = Primitive.Kem,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown or PqcStatus.Hybrid,
                    Name = $"{group}@{sourceRoot}",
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
                if (f.Evidence["public_key_curve"] != null) ps["public_key_curve"] = f.Evidence["public_key_curve"]!.DeepClone();
                foreach (var field in new[] { "not_before_unix", "not_after_unix" })
                    if (f.Evidence[field] != null) ps[field] = f.Evidence[field]!.DeepClone();
                ps["primitive"] = "signature";
                if (f.Evidence["target"] != null) ps["target"] = f.Evidence["target"]!.DeepClone();
                var key = $"cert:{fp}";
                return (key, new CryptoAsset
                {
                    AssetType = AssetType.Certificate,
                    // A classical key under a post-quantum signature: name the weak half.
                    AlgorithmName = status == PqcStatus.Vulnerable && CertificateAlgorithms.IsPqc(sig)
                        ? CertificateAlgorithms.KeyAlgorithm(pk, GetU64(f.Evidence, "public_key_bits"), GetStr(f.Evidence, "public_key_curve"))
                        : sig,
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
            case "library_version":
            {
                // Each file has its own entry. The version is left out, so that an upgrade updates the entry
                // instead of replacing it.
                var ps = new JsonObject { ["source_root"] = sourceRoot };
                foreach (var (name, value) in f.Evidence["parameter_set"] as JsonObject ?? []) ps.TryAdd(name, value?.DeepClone());
                var colon = f.SourceLocation.LastIndexOf(':');
                var file = (colon < 0 ? f.SourceLocation : f.SourceLocation[..colon]).Replace('\\', '/');
                var status = EnumParsing.ParsePqcStatus(GetStr(f.Evidence, "pqc_status") ?? "unknown") ?? PqcStatus.Unknown;
                var library = GetStr(f.Evidence, "algorithm_name") ?? "unknown";
                return ($"dep:{GetStr(ps, "ecosystem") ?? "unknown"}:{(GetStr(ps, "package") ?? "unknown").ToLowerInvariant()}:{file}", new CryptoAsset
                {
                    AssetType = AssetType.LibraryDependency,
                    AlgorithmName = library,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown or PqcStatus.Hybrid,
                    Name = GetStr(f.Evidence, "asset_name") ?? library,
                    SystemId = systemId,
                    MigrationDifficulty = MigrationDifficulty.Low,
                    FirstSeenAt = now,
                    LastSeenAt = now
                }, true);
            }
            case "library_import":
            {
                var lib = GetStr(f.Evidence, "library_name") ?? GetStr(f.Evidence, "library") ?? f.SourceLocation;
                var key = $"lib:{lib.ToLowerInvariant()}:{sourceRoot}";
                var ps = new JsonObject { ["source_root"] = sourceRoot };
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
                var kindOfAlgorithm = ParsePrimitive(GetStr(paramNode, "primitive"));
                // One word, as the Rust edition stores it for code findings.
                if (kindOfAlgorithm.HasValue) ps["primitive"] = kindOfAlgorithm.Value.ToString().ToLowerInvariant();
                // A TLS version set in code or configuration, as opposed to one negotiated.
                var setting = GetStr(paramNode, "kind") == "tls_setting";
                if (setting)
                    foreach (var field in new[] { "kind", "protocol_version" }) ps[field] = GetStr(paramNode, field);
                var migDiff = status is PqcStatus.SymmetricOk or PqcStatus.Resistant
                    ? MigrationDifficulty.Trivial
                    : MigrationDifficulty.Medium;
                return (key, new CryptoAsset
                {
                    AssetType = setting ? AssetType.ProtocolEndpoint : AssetType.Algorithm,
                    AlgorithmName = algo,
                    Primitive = kindOfAlgorithm,
                    ParameterSet = ps,
                    PqcStatus = status,
                    QuantumVulnerable = status is PqcStatus.Vulnerable or PqcStatus.Unknown or PqcStatus.Hybrid,
                    Name = algo,
                    SystemId = systemId,
                    MigrationDifficulty = migDiff,
                    FirstSeenAt = now,
                    LastSeenAt = now
                }, setting);
            }
        }
    }

    /// <summary>Parse the snake_case spelling scanners use.</summary>
    private static Primitive? ParsePrimitive(string? value) =>
        value is not null && Enum.TryParse<Primitive>(value.Replace("_", ""), ignoreCase: true, out var primitive) ? primitive : null;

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
