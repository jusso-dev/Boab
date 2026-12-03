using System.Text.Json;
using Boab.Models;

namespace Boab.Core;

public static class Snapshots
{
    public static SnapshotRecord Save(BoabWorkspace ws, string? label, string? extraOutputPath = null)
    {
        var now = DateTimeOffset.UtcNow;
        var resolvedLabel = string.IsNullOrWhiteSpace(label)
            ? now.ToString("yyyyMMddTHHmmssZ")
            : label.Trim();
        var systems = BoabWorkspace.LoadSystems(ws).OrderBy(s => s.Id).ToList();
        var inventory = BoabWorkspace.LoadInventory(ws).OrderBy(a => a.Id).ToList();

        var snap = new SnapshotRecord
        {
            Label = resolvedLabel,
            CreatedAt = now,
            Systems = systems,
            Inventory = inventory
        };
        snap.ContentSha256 = ComputeDigest(snap);

        var path = Path.Combine(ws.SnapshotsDir, $"{resolvedLabel}.json");
        var json = JsonSerializer.Serialize(snap, BoabJson.Options) + "\n";
        BoabWorkspace.WriteTextAtomic(path, json);
        if (!string.IsNullOrWhiteSpace(extraOutputPath))
            BoabWorkspace.WriteTextAtomic(extraOutputPath, json);
        return snap;
    }

    public static List<SnapshotRecord> List(BoabWorkspace ws)
    {
        var list = new List<SnapshotRecord>();
        if (!Directory.Exists(ws.SnapshotsDir)) return list;
        foreach (var file in Directory.GetFiles(ws.SnapshotsDir, "*.json").OrderBy(f => f, StringComparer.Ordinal))
        {
            var s = JsonSerializer.Deserialize<SnapshotRecord>(File.ReadAllText(file), BoabJson.Options);
            if (s != null) list.Add(s);
        }
        return list;
    }

    public static SnapshotRecord Load(BoabWorkspace ws, string labelOrPath)
    {
        var path = File.Exists(labelOrPath)
            ? labelOrPath
            : Path.Combine(ws.SnapshotsDir, labelOrPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? labelOrPath : $"{labelOrPath}.json");
        if (!File.Exists(path))
            throw new InvalidOperationException($"snapshot not found: {labelOrPath}");
        return JsonSerializer.Deserialize<SnapshotRecord>(File.ReadAllText(path), BoabJson.Options)
            ?? throw new InvalidOperationException($"invalid snapshot JSON: {path}");
    }

    public static bool Verify(SnapshotRecord snap) =>
        string.Equals(snap.ContentSha256, ComputeDigest(snap), StringComparison.OrdinalIgnoreCase);

    public static string ComputeDigest(SnapshotRecord snap)
    {
        var payload = new
        {
            systems = snap.Systems.OrderBy(s => s.Id).ToList(),
            inventory = snap.Inventory.OrderBy(a => a.Id).ToList()
        };
        return BoabWorkspace.Sha256Hex(JsonSerializer.Serialize(payload, BoabJson.CompactOptions));
    }

    public static (List<CryptoAsset> Added, List<CryptoAsset> Removed, List<(CryptoAsset Before, CryptoAsset After)> Changed) Diff(
        List<CryptoAsset> from, List<CryptoAsset> to)
    {
        var fMap = from.ToDictionary(a => a.ParameterSet["asset_key"]?.GetValue<string>() ?? a.Id.ToString());
        var tMap = to.ToDictionary(a => a.ParameterSet["asset_key"]?.GetValue<string>() ?? a.Id.ToString());

        var added = tMap.Where(kv => !fMap.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList();
        var removed = fMap.Where(kv => !tMap.ContainsKey(kv.Key)).Select(kv => kv.Value).ToList();
        var changed = new List<(CryptoAsset, CryptoAsset)>();
        foreach (var kv in tMap)
        {
            if (fMap.TryGetValue(kv.Key, out var before) &&
                (before.PqcStatus != kv.Value.PqcStatus || before.AlgorithmName != kv.Value.AlgorithmName || before.MigrationStatus != kv.Value.MigrationStatus))
            {
                changed.Add((before, kv.Value));
            }
        }
        return (added, removed, changed);
    }
}
