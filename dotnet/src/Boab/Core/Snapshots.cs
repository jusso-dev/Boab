using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Models;
using Boab.Reports;

namespace Boab.Core;

/// <summary>What a snapshot keeps about one asset.</summary>
/// <param name="Key">Identity that stays the same between scans and machines.</param>
/// <param name="PqcProbe">Outcome of the post-quantum TLS probe, when the endpoint was probed.</param>
public sealed record SnapshotAsset(string Key, Guid Id, string Name, AssetType Type, string Algorithm, PqcStatus Status, MigrationStatus Migration,
    string? System, double Priority, int Tier, int AlgorithmVulnerability, string? PqcProbe)
{
    public bool Exposed => Status is PqcStatus.Vulnerable or PqcStatus.Unknown;
    public bool Broken => AlgorithmVulnerability >= Scoring.ClassicallyBroken;

    public JsonObject ToJson()
    {
        var json = new JsonObject
        {
            ["dedup_key"] = Key,
            ["id"] = Id.ToString(),
            ["name"] = Name,
            ["asset_type"] = Type.WireName(),
            ["algorithm_name"] = Algorithm,
            ["pqc_status"] = Status.WireName(),
            ["migration_status"] = Migration.WireName(),
            ["system_name"] = System,
            ["priority"] = CanonicalJson.Score(Priority),
            ["triage_tier"] = Tier,
            ["algorithm_vulnerability"] = AlgorithmVulnerability
        };
        if (PqcProbe is not null) json["pqc_probe"] = PqcProbe;
        return json;
    }

    public static SnapshotAsset FromJson(JsonNode node) => new(
        node["dedup_key"]!.GetValue<string>(), node["id"]!.GetValue<Guid>(), node["name"]!.GetValue<string>(),
        node["asset_type"].Deserialize<AssetType>(BoabJson.Options), node["algorithm_name"]!.GetValue<string>(),
        node["pqc_status"].Deserialize<PqcStatus>(BoabJson.Options), node["migration_status"].Deserialize<MigrationStatus>(BoabJson.Options),
        node["system_name"]?.GetValue<string>(), node["priority"]!.GetValue<double>(), node["triage_tier"]!.GetValue<int>(),
        node["algorithm_vulnerability"]!.GetValue<int>(), node["pqc_probe"]?.GetValue<string>());
}

/// <summary>A point-in-time summary of the workspace. Every edition reads and writes the same file.</summary>
/// <param name="Json">The whole document, as saved.</param>
public sealed record Snapshot(JsonObject Json, List<SnapshotAsset> Assets)
{
    public int SchemaVersion => Json["schema_version"]!.GetValue<int>();
    public string Label => Json["label"]!.GetValue<string>();
    public string CreatedAt => Json["created_at"]!.GetValue<string>();
    public string Digest => Json["content_sha256"]!.GetValue<string>();
    public JsonObject Summary => Json["summary"]!.AsObject();
    public string Posture => Summary["posture"]!.GetValue<string>();
    public int Count(string field) => Summary[field]!.GetValue<int>();
    public bool FullyAssessed => Summary["coverage"] is JsonObject c && new ScanCoverage(c["assessed"]!.GetValue<int>(), c["incomplete"]!.GetValue<int>()).Label == "assessed";
}

/// <param name="ProbeMissing">It looks worse only because its post-quantum probe was not repeated.</param>
public sealed record AssetChange(SnapshotAsset From, SnapshotAsset To, bool Regression, bool ProbeMissing);

public sealed record SnapshotDiff(Snapshot From, Snapshot To, List<SnapshotAsset> Added, List<SnapshotAsset> Removed, List<AssetChange> Changed, int Regressions);

/// <summary>Port of the Rust edition's `src/snapshot.rs`.</summary>
public static class Snapshots
{
    private const long MaxSnapshotBytes = 64 * 1024 * 1024;

    /// <summary>Labels become file names, so they must not be able to leave the snapshots folder.</summary>
    public static string ValidateLabel(string label)
    {
        if (label.Length is 0 or > 80 || label.StartsWith('.') || label.Contains("..") || !label.All(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' or '.'))
            throw new InvalidOperationException("snapshot label must be 1 to 80 ASCII letters, digits, '-', '_' or '.', and must not start with '.' or contain '..'");
        return label;
    }

    /// <summary>Identity that does not depend on where the workspace is checked out.</summary>
    public static string Key(CryptoAsset asset, BoabWorkspace ws, Guid? collector)
    {
        string? Text(string name) => asset.ParameterSet[name] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;
        if (Text("scan_target") is { } target && Text("local_key") is { } local)
        {
            var stored = Text("occurrence_key");
            var owned = stored == Dedup.OccurrenceKey(target, local) || (collector is { } id && stored == Dedup.OccurrenceKey($"{id}/{target}", local));
            var root = Path.TrimEndingDirectorySeparator(ws.Root);
            if (owned && (target == root || target.StartsWith(root + Path.DirectorySeparatorChar, StringComparison.Ordinal)))
                return Dedup.OccurrenceKey("./" + target[root.Length..].Trim(Path.DirectorySeparatorChar).Replace('\\', '/'), local);
        }
        return Dedup.AssetDedupKey(asset);
    }

    /// <summary>A snapshot of the workspace as it is now, without saving it.</summary>
    public static Snapshot BuildLive(BoabWorkspace ws, string label)
    {
        var now = DateTimeOffset.UtcNow;
        var systems = BoabWorkspace.LoadSystems(ws);
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var collector = Dedup.LocalCollector(ws);
        var scored = BoabWorkspace.LoadInventory(ws)
            .Select(a => (Asset: a, Score: Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), now, weights), Key: Key(a, ws, collector))).ToList();
        return Build(label, CanonicalJson.Time(now), ReportWriters.Version, 2, systems, scored, ScanCoverage.Of(ws, BoabWorkspace.ListScans(ws)));
    }

    private static Snapshot Build(string label, string createdAt, string toolVersion, int schema, List<BoabSystem> systems,
        List<(CryptoAsset Asset, RiskScore Score, string Key)> scored, ScanCoverage? coverage)
    {
        var assets = scored.Select(x => new SnapshotAsset(x.Key, x.Asset.Id, x.Asset.Name, x.Asset.AssetType, x.Asset.AlgorithmName, x.Asset.PqcStatus, x.Asset.MigrationStatus,
                systems.FirstOrDefault(s => s.Id == x.Asset.SystemId)?.Name, x.Score.Priority, x.Score.TriageTier, x.Score.AlgorithmVulnerability, ProbeOutcome(x.Asset)))
            .OrderBy(a => a.Key, StringComparer.Ordinal).ThenBy(a => a.Id.ToString(), StringComparer.Ordinal).ToList();
        var json = new JsonObject
        {
            ["schema_version"] = schema,
            ["label"] = label,
            ["created_at"] = createdAt,
            ["tool_version"] = toolVersion,
            ["content_sha256"] = "",
            ["summary"] = PostureSummary.Of(scored.Select(x => (x.Asset, x.Score)).ToList(), systems, coverage),
            ["systems"] = new JsonArray(systems.Select(s => (JsonNode?)System(s)).ToArray()),
            ["assets"] = new JsonArray(assets.Select(a => (JsonNode?)a.ToJson()).ToArray())
        };
        json["content_sha256"] = ComputeDigest(json);
        return new Snapshot(json, assets);
    }

    private static JsonObject System(BoabSystem s) => new()
    {
        ["id"] = s.Id.ToString(),
        ["name"] = s.Name,
        ["description"] = s.Description,
        ["classification"] = s.Classification.WireName(),
        ["criticality"] = s.Criticality.WireName(),
        ["is_soci"] = s.IsSoci,
        ["expected_data_lifetime_years"] = s.ExpectedDataLifetimeYears,
        ["created_at"] = CanonicalJson.Time(s.CreatedAt)
    };

    private static string? ProbeOutcome(CryptoAsset asset) => asset.ParameterSet["pqc_probe"] is JsonValue v && v.TryGetValue<string>(out var s) ? s : null;

    private static string ComputeDigest(JsonObject json) =>
        BoabWorkspace.Sha256Hex($"[{CanonicalJson.Compact(json["summary"])},{CanonicalJson.Compact(json["systems"])},{CanonicalJson.Compact(json["assets"])}]");

    public static (Snapshot Snapshot, string Path) Save(BoabWorkspace ws, string? label, string? extraOutputPath = null)
    {
        var name = label is null ? DateTime.UtcNow.ToString("yyyyMMdd-HHmmss'Z'", CultureInfo.InvariantCulture) : ValidateLabel(label);
        var snapshot = BuildLive(ws, name);
        var text = CanonicalJson.Pretty(snapshot.Json);
        var path = Path.Combine(ws.SnapshotsDir, $"{name}.json");
        BoabWorkspace.WriteTextAtomic(path, text);
        if (extraOutputPath is not null) BoabWorkspace.WriteTextAtomic(extraOutputPath, text);
        return (snapshot, path);
    }

    public static bool Verify(Snapshot snapshot)
    {
        if (snapshot.SchemaVersion is not (1 or 2)) throw new InvalidOperationException($"unsupported snapshot schema {snapshot.SchemaVersion}");
        return ComputeDigest(snapshot.Json).Equals(snapshot.Digest, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>All saved snapshots, oldest first.</summary>
    public static List<Snapshot> List(BoabWorkspace ws)
    {
        var found = new List<Snapshot>();
        if (!Directory.Exists(ws.SnapshotsDir)) return found;
        foreach (var file in Directory.GetFiles(ws.SnapshotsDir, "*.json"))
        {
            // One unreadable file must not hide the others.
            try { found.Add(Read(ws, file, reports: false)); }
            catch (InvalidOperationException ex) { Console.Error.WriteLine($"warning: skipped snapshot: {ex.Message}"); }
        }
        return found.OrderBy(s => DateTimeOffset.Parse(s.CreatedAt, CultureInfo.InvariantCulture)).ToList();
    }

    /// <summary>A label, or a path to a snapshot or (with <paramref name="reports"/>) a `boab report --format json` file.</summary>
    public static Snapshot Load(BoabWorkspace ws, string labelOrPath, bool reports = false)
    {
        var path = File.Exists(labelOrPath) ? labelOrPath : Path.Combine(ws.SnapshotsDir, ValidateLabel(labelOrPath) + ".json");
        if (!File.Exists(path)) throw new InvalidOperationException($"no snapshot named '{labelOrPath}' found in {ws.SnapshotsDir}");
        return Read(ws, path, reports);
    }

    /// <summary>Load for comparison. Refuses a snapshot whose content does not match its digest.</summary>
    public static Snapshot LoadForDiff(BoabWorkspace ws, string labelOrPath)
    {
        var snapshot = Load(ws, labelOrPath, reports: true);
        return Verify(snapshot) ? snapshot : throw new InvalidOperationException($"snapshot integrity check FAILED for {labelOrPath}");
    }

    private static Snapshot Read(BoabWorkspace ws, string path, bool reports)
    {
        if (new FileInfo(path).Length > MaxSnapshotBytes) throw new InvalidOperationException($"{path} exceeds maximum size of {MaxSnapshotBytes} bytes");
        try
        {
            var json = JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? throw new InvalidOperationException($"{path} is not a JSON object");
            if (json.ContainsKey("content_sha256") && json["assets"] is JsonArray assets)
                return new Snapshot(json, assets.Select(a => SnapshotAsset.FromJson(a!)).ToList());
            if (json.ContainsKey("content_sha256") && json.ContainsKey("inventory")) return FromOlderDotNet(ws, path, json);
            if (reports && json.ContainsKey("inventory") && json["metadata"] is JsonObject) return FromReport(path, json);
        }
        catch (Exception ex) when (ex is JsonException or NullReferenceException or FormatException or ArgumentException || (ex is InvalidOperationException && !ex.Message.StartsWith(path, StringComparison.Ordinal)))
        {
            throw new InvalidOperationException($"{path} could not be read as a snapshot: {ex.Message}");
        }
        throw new InvalidOperationException($"{path} is not a Boab snapshot{(reports ? " or a native Boab JSON report" : "")}");
    }

    /// <summary>A native JSON report already holds scores and identities.</summary>
    private static Snapshot FromReport(string path, JsonObject report)
    {
        var systems = report["systems"].Deserialize<List<BoabSystem>>(BoabJson.Options) ?? [];
        var scored = report["inventory"]!.AsArray().Select(node =>
        {
            var asset = node.Deserialize<CryptoAsset>(BoabJson.Options)!;
            var score = node!["risk_score"].Deserialize<RiskScore>(BoabJson.Options) ?? throw new InvalidOperationException("the report has no risk scores");
            return (asset, score, node["snapshot_key"]?.GetValue<string>() ?? Dedup.AssetDedupKey(asset));
        }).ToList();
        ScanCoverage? coverage = report["coverage"] is JsonObject c ? new ScanCoverage(c["assessed"]!.GetValue<int>(), c["incomplete"]!.GetValue<int>()) : null;
        return Build(Path.GetFileName(path), report["metadata"]!["generated_at"]!.GetValue<string>(), report["metadata"]!["version"]!.GetValue<string>(), coverage is null ? 1 : 2, systems, scored, coverage);
    }

    /// <summary>Snapshots this edition saved before it shared the format: the whole inventory, without scores or coverage.</summary>
    private static Snapshot FromOlderDotNet(BoabWorkspace ws, string path, JsonObject json)
    {
        var systems = (json["systems"].Deserialize<List<BoabSystem>>(BoabJson.Options) ?? []).OrderBy(s => s.Id).ToList();
        var inventory = json["inventory"].Deserialize<List<CryptoAsset>>(BoabJson.Options)!.OrderBy(a => a.Id).ToList();
        var digest = BoabWorkspace.Sha256Hex(JsonSerializer.Serialize(new { systems, inventory }, BoabJson.CompactOptions));
        if (!digest.Equals(json["content_sha256"]!.GetValue<string>(), StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException($"{path}: snapshot integrity check FAILED");
        var created = json["created_at"].Deserialize<DateTimeOffset>(BoabJson.Options);
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var collector = Dedup.LocalCollector(ws);
        var scored = inventory.Select(a => (a, Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), created, weights), Key(a, ws, collector))).ToList();
        return Build(json["label"]!.GetValue<string>(), CanonicalJson.Time(created), ReportWriters.Version, 2, systems, scored, null);
    }

    /// <summary>
    /// Post-quantum support was proven before and the newer scan did not check it (no probe, or no clear
    /// answer). Only a refusal shows it was removed.
    /// </summary>
    private static bool ProbeMissing(SnapshotAsset from, SnapshotAsset to) => from.PqcProbe == "supported" && to.PqcProbe is not ("supported" or "not_supported");

    /// <summary>Newly broken, a more urgent tier, or newly exposed to quantum attack.</summary>
    private static bool Regressed(SnapshotAsset from, SnapshotAsset to) =>
        (!from.Broken && to.Broken) || (!ProbeMissing(from, to) && (to.Tier < from.Tier || (!from.Exposed && to.Exposed)));

    public static SnapshotDiff Diff(Snapshot from, Snapshot to)
    {
        var before = from.Assets.GroupBy(a => a.Key).ToDictionary(g => g.Key, g => g.Last(), StringComparer.Ordinal);
        var after = to.Assets.GroupBy(a => a.Key).ToDictionary(g => g.Key, g => g.Last(), StringComparer.Ordinal);
        var added = after.Values.Where(a => !before.ContainsKey(a.Key)).OrderBy(a => a.Key, StringComparer.Ordinal).ToList();
        var removed = before.Values.Where(a => !after.ContainsKey(a.Key)).OrderBy(a => a.Key, StringComparer.Ordinal).ToList();
        var changed = after.Values.Where(a => before.ContainsKey(a.Key)).OrderBy(a => a.Key, StringComparer.Ordinal).Select(a => (Old: before[a.Key], New: a))
            .Where(p => p.Old.Status != p.New.Status || p.Old.Tier != p.New.Tier || p.Old.Migration != p.New.Migration || Math.Abs((float)p.Old.Priority - (float)p.New.Priority) >= 0.05f)
            .Select(p => new AssetChange(p.Old, p.New, Regressed(p.Old, p.New), ProbeMissing(p.Old, p.New))).ToList();
        return new SnapshotDiff(from, to, added, removed, changed, added.Count(a => a.Exposed || a.Broken) + changed.Count(c => c.Regression));
    }
}
