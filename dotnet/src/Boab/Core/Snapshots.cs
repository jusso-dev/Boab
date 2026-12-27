using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

public static class Snapshots
{
    public static SnapshotRecord Save(BoabWorkspace ws, string? label, string? extraOutputPath = null)
    {
        var now = DateTimeOffset.UtcNow;
        var resolvedLabel = string.IsNullOrWhiteSpace(label)
            ? now.ToString("yyyyMMddTHHmmssZ")
            : ValidateLabel(label.Trim());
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

    /// <summary>Labels become file names, so they must not be able to leave the snapshots folder.</summary>
    internal static string ValidateLabel(string label)
    {
        if (label.Length > 80 || label.StartsWith('.') || label.Contains("..") ||
            !label.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
            throw new InvalidOperationException("snapshot label must be 1 to 80 ASCII letters, digits, '-', '_' or '.', and must not start with '.' or contain '..'");
        return label;
    }

    private static SnapshotRecord Read(string path)
    {
        var node = JsonNode.Parse(File.ReadAllText(path)) as JsonObject;
        if (node != null && !node.ContainsKey("inventory") && node.ContainsKey("assets"))
            throw new InvalidOperationException($"{path} was saved by the Rust edition, which uses a different snapshot format; use that binary to verify or compare it");
        return node?.Deserialize<SnapshotRecord>(BoabJson.Options)
            ?? throw new InvalidOperationException($"invalid snapshot JSON: {path}");
    }

    public static List<SnapshotRecord> List(BoabWorkspace ws)
    {
        var list = new List<SnapshotRecord>();
        if (!Directory.Exists(ws.SnapshotsDir)) return list;
        foreach (var file in Directory.GetFiles(ws.SnapshotsDir, "*.json").OrderBy(f => f, StringComparer.Ordinal))
        {
            try { list.Add(Read(file)); }
            catch (Exception ex) when (ex is InvalidOperationException or JsonException) { Console.Error.WriteLine($"warning: skipped snapshot: {ex.Message}"); }
        }
        return list;
    }

    public static SnapshotRecord Load(BoabWorkspace ws, string labelOrPath)
    {
        var path = File.Exists(labelOrPath)
            ? labelOrPath
            : Path.Combine(ws.SnapshotsDir, ValidateLabel(labelOrPath.EndsWith(".json", StringComparison.OrdinalIgnoreCase) ? labelOrPath[..^5] : labelOrPath) + ".json");
        if (!File.Exists(path))
            throw new InvalidOperationException($"snapshot not found: {labelOrPath}");
        return Read(path);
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

    public static bool IsExposed(PqcStatus status) => status is PqcStatus.Vulnerable or PqcStatus.Unknown;

    /// <summary>
    /// Post-quantum support was proven before and the newer scan did not check it (no probe, or no
    /// clear answer). Only a refusal shows it was removed.
    /// </summary>
    public static bool ProbeMissing(CryptoAsset before, CryptoAsset after) =>
        ProbeOutcome(before) == "supported" && ProbeOutcome(after) is not ("supported" or "not_supported");

    public static bool IsRegression(CryptoAsset before, CryptoAsset after) =>
        !IsExposed(before.PqcStatus) && IsExposed(after.PqcStatus) && !ProbeMissing(before, after);

    private static string? ProbeOutcome(CryptoAsset asset) => asset.ParameterSet["pqc_probe"]?.GetValue<string>();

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
