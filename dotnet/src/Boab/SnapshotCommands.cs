using System.Globalization;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab;

/// <summary>`boab snapshot` and `boab diff`. JSON, CSV, text and Markdown match the Rust edition.</summary>
public static partial class Program
{
    private static int CmdSnapshot(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab snapshot <save|list|verify>");
        var ws = BoabWorkspace.Open(workspace);
        var rest = args.Skip(1).ToList();
        switch (args[0].ToLowerInvariant())
        {
            case "save":
            {
                var (snapshot, path) = Snapshots.Save(ws, Positionals(rest).FirstOrDefault(), GetOption(rest, "--output", "-o"));
                Console.WriteLine($"saved snapshot '{snapshot.Label}' to {path} ({snapshot.Count("total_assets")} assets, posture {snapshot.Posture}, sha256 {snapshot.Digest[..12]})");
                return 0;
            }
            case "list":
                ListSnapshots(Snapshots.List(ws), (GetOption(rest, "--format") ?? "table").ToLowerInvariant());
                return 0;
            case "verify":
            {
                var snapshot = Snapshots.Load(ws, Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("snapshot label or path required"));
                if (Snapshots.Verify(snapshot))
                {
                    Console.WriteLine($"snapshot '{snapshot.Label}' integrity OK (sha256: {snapshot.Digest})");
                    return 0;
                }
                Console.Error.WriteLine($"error: snapshot '{snapshot.Label}' integrity check FAILED (content does not match sha256)");
                return 1;
            }
            default:
                throw new InvalidOperationException($"unknown snapshot subcommand: {args[0]}");
        }
    }

    private static bool IsIntact(Snapshot snapshot)
    {
        try { return Snapshots.Verify(snapshot); }
        catch (InvalidOperationException) { return false; }
    }

    private static void ListSnapshots(List<Snapshot> snapshots, string format)
    {
        switch (format)
        {
            case "json":
                Console.WriteLine(CanonicalJson.Pretty(new JsonArray(snapshots.Select(s => (JsonNode?)new JsonObject
                {
                    ["label"] = s.Label,
                    ["created_at"] = s.CreatedAt,
                    ["summary"] = s.Summary.DeepClone(),
                    ["integrity_ok"] = IsIntact(s),
                    ["content_sha256"] = s.Digest
                }).ToArray())));
                break;
            case "csv":
                Console.WriteLine("label,created_at,total_assets,vulnerable,tier1,classically_broken,posture,integrity_ok,content_sha256");
                foreach (var s in snapshots)
                    Console.WriteLine(string.Join(',', CsvCell(s.Label), s.CreatedAt, s.Count("total_assets"), s.Count("vulnerable"), s.Count("tier_1"), s.Count("classically_broken"), CsvCell(s.Posture), IsIntact(s) ? "true" : "false", s.Digest));
                break;
            case "table":
                if (snapshots.Count == 0) Console.WriteLine("(no snapshots)");
                else PrintTable(["LABEL", "CREATED", "ASSETS", "VULN", "TIER1", "BROKEN", "POSTURE", "INTEGRITY"], snapshots.Select(s => new[]
                {
                    s.Label, s.CreatedAt, $"{s.Count("total_assets")}", $"{s.Count("vulnerable")}", $"{s.Count("tier_1")}", $"{s.Count("classically_broken")}", s.Posture, IsIntact(s) ? "ok" : "TAMPERED"
                }));
                break;
            default:
                throw new InvalidOperationException($"unknown list format: {format} (expected table, json, or csv)");
        }
    }

    private static int CmdDiff(string workspace, List<string> args)
    {
        var wanted = Positionals(args);
        if (wanted.Count == 0) throw new InvalidOperationException("usage: boab diff <from> [to]");
        var format = (GetOption(args, "--format") ?? "text").ToLowerInvariant();
        if (format is not ("text" or "json" or "md" or "markdown"))
            throw new InvalidOperationException($"unknown diff format: {format} (expected text, json, or md)");
        var ws = BoabWorkspace.Open(workspace);
        var from = Snapshots.LoadForDiff(ws, wanted[0]);
        var to = wanted.Count > 1 ? Snapshots.LoadForDiff(ws, wanted[1]) : Snapshots.BuildLive(ws, "workspace (live)");
        var diff = Snapshots.Diff(from, to);

        // The files and lines behind added and changed code findings. Only the live workspace has the scans to tell.
        var places = new SortedDictionary<string, List<string>>(StringComparer.Ordinal);
        if (wanted.Count == 1)
        {
            var found = CodePlaces.Find(ws, BoabWorkspace.ListScans(ws));
            foreach (var asset in diff.Added.Concat(diff.Changed.Select(c => c.To)))
                if (found.TryGetValue(asset.Id, out var at)) places[asset.Key] = CodePlaces.Text(at);
        }
        string? Place(SnapshotAsset asset) => places.TryGetValue(asset.Key, out var at) ? CodePlaces.Summary(at) : CodePlaces.FolderOfKey(asset.Key);

        if (format == "json")
        {
            var json = DiffJson(diff);
            if (places.Count > 0) json["locations"] = Node(places);
            Console.WriteLine(CanonicalJson.Pretty(json));
        }
        else if (format == "text") PrintDiff(diff, Place);
        else PrintDiffMarkdown(diff, Place);

        if (!HasFlag(args, "--fail-on-regression")) return 0;
        if (!to.FullyAssessed) throw new InvalidOperationException("regression gate requires complete scan coverage");
        if (from.SchemaVersion != to.SchemaVersion && to.Assets.Any(a => a.Key.StartsWith("codebase:", StringComparison.Ordinal)))
            throw new InvalidOperationException("codebase identity changed between baseline schemas; review inventory and capture a new baseline");
        if (diff.Regressions == 0) return 0;
        Console.Error.WriteLine($"error: {diff.Regressions} regression(s) detected between '{from.Label}' and '{to.Label}'");
        return 1;
    }

    private static int Delta(SnapshotDiff diff, string field) => diff.To.Count(field) - diff.From.Count(field);
    private static string Signed(int n) => n > 0 ? $"+{n}" : n.ToString(CultureInfo.InvariantCulture);
    private static string OneDecimal(double n) => CanonicalJson.Fixed(n);

    private static JsonObject DiffJson(SnapshotDiff diff)
    {
        var delta = new JsonObject();
        foreach (var field in new[] { "total_assets", "vulnerable", "unknown", "hybrid", "resistant", "symmetric_ok", "tier_1", "tier_2", "tier_3", "tier_4", "classically_broken", "migrated" })
            delta[field] = Delta(diff, field);
        return new JsonObject
        {
            ["from_label"] = diff.From.Label,
            ["to_label"] = diff.To.Label,
            ["from_posture"] = diff.From.Posture,
            ["to_posture"] = diff.To.Posture,
            ["summary_delta"] = delta,
            ["added"] = new JsonArray(diff.Added.Select(a => (JsonNode?)a.ToJson()).ToArray()),
            ["removed"] = new JsonArray(diff.Removed.Select(a => (JsonNode?)a.ToJson()).ToArray()),
            ["changed"] = new JsonArray(diff.Changed.Select(c =>
            {
                var change = new JsonObject
                {
                    ["dedup_key"] = c.To.Key,
                    ["name"] = c.To.Name,
                    ["algorithm_name"] = c.To.Algorithm,
                    ["from_pqc_status"] = c.From.Status.WireName(),
                    ["to_pqc_status"] = c.To.Status.WireName(),
                    ["from_tier"] = c.From.Tier,
                    ["to_tier"] = c.To.Tier,
                    ["from_migration_status"] = c.From.Migration.WireName(),
                    ["to_migration_status"] = c.To.Migration.WireName(),
                    ["from_priority"] = CanonicalJson.Score(c.From.Priority),
                    ["to_priority"] = CanonicalJson.Score(c.To.Priority),
                    ["regression"] = c.Regression
                };
                if (c.ProbeMissing) change["probe_missing"] = true;
                return (JsonNode?)change;
            }).ToArray()),
            ["regression_count"] = diff.Regressions
        };
    }

    private static void PrintDiff(SnapshotDiff diff, Func<SnapshotAsset, string?> place)
    {
        string At(SnapshotAsset asset) => place(asset) is { } p ? $"\n      at {p}" : "";
        Console.WriteLine($"Diff: {diff.From.Label} -> {diff.To.Label}");
        Console.WriteLine($"Posture: {diff.From.Posture.ToUpperInvariant()} -> {diff.To.Posture.ToUpperInvariant()}");
        Console.WriteLine($"Delta:   assets {Signed(Delta(diff, "total_assets"))} | vulnerable {Signed(Delta(diff, "vulnerable"))} | tier1 {Signed(Delta(diff, "tier_1"))} | broken {Signed(Delta(diff, "classically_broken"))} | migrated {Signed(Delta(diff, "migrated"))}");
        Console.WriteLine($"Changes: +{diff.Added.Count} added, -{diff.Removed.Count} removed, ~{diff.Changed.Count} changed ({diff.Regressions} regression(s))");
        if (diff.Added.Count > 0) Console.WriteLine("\nAdded:");
        foreach (var a in diff.Added) Console.WriteLine($"  + {a.Name} ({a.Algorithm}, pqc={a.Status}, tier={a.Tier}, priority={OneDecimal(a.Priority)}){At(a)}");
        if (diff.Removed.Count > 0) Console.WriteLine("\nRemoved:");
        foreach (var a in diff.Removed) Console.WriteLine($"  - {a.Name} ({a.Algorithm}, pqc={a.Status}, tier={a.Tier}){At(a)}");
        if (diff.Changed.Count > 0) Console.WriteLine("\nChanged:");
        foreach (var (f, t, regression, probeMissing) in diff.Changed)
        {
            var note = regression ? " [REGRESSION]" : probeMissing ? " [post-quantum probe not repeated]" : "";
            Console.WriteLine($"  ~ {t.Name} ({t.Algorithm}): tier {f.Tier}->{t.Tier}, priority {OneDecimal(f.Priority)}->{OneDecimal(t.Priority)}, pqc {f.Status}->{t.Status}, migration {f.Migration}->{t.Migration}{note}{At(t)}");
        }
    }

    private static void PrintDiffMarkdown(SnapshotDiff diff, Func<SnapshotAsset, string?> place)
    {
        string Named(SnapshotAsset asset) => Cell(place(asset) is { } p ? $"{asset.Name} ({p})" : asset.Name);
        static string Cell(string text) => text.Replace("|", "\\|").Replace('\r', ' ').Replace('\n', ' ');
        Console.WriteLine($"## Boab PQC Diff: `{Cell(diff.From.Label)}` -> `{Cell(diff.To.Label)}`\n");
        Console.WriteLine($"- **Posture:** `{diff.From.Posture.ToUpperInvariant()}` -> `{diff.To.Posture.ToUpperInvariant()}`");
        Console.WriteLine($"- **Changes:** +{diff.Added.Count} added, -{diff.Removed.Count} removed, ~{diff.Changed.Count} changed (**{diff.Regressions} regression(s)**)\n");
        Console.WriteLine("| Metric | Delta |\n| --- | ---: |");
        foreach (var (label, field) in new[] { ("Total assets", "total_assets"), ("Quantum-vulnerable", "vulnerable"), ("Tier 1", "tier_1"), ("Classically broken", "classically_broken"), ("Migrated", "migrated") })
            Console.WriteLine($"| {label} | {Signed(Delta(diff, field))} |");
        if (diff.Added.Count > 0) Console.WriteLine($"\n### Added ({diff.Added.Count})\n\n| Asset | Algorithm | PQC Status | Tier | Priority |\n| --- | --- | --- | ---: | ---: |");
        foreach (var a in diff.Added) Console.WriteLine($"| {Named(a)} | {Cell(a.Algorithm)} | `{a.Status.WireName()}` | {a.Tier} | {OneDecimal(a.Priority)} |");
        if (diff.Removed.Count > 0) Console.WriteLine($"\n### Removed ({diff.Removed.Count})\n\n| Asset | Algorithm | PQC Status | Tier |\n| --- | --- | --- | ---: |");
        foreach (var a in diff.Removed) Console.WriteLine($"| {Named(a)} | {Cell(a.Algorithm)} | `{a.Status.WireName()}` | {a.Tier} |");
        if (diff.Changed.Count > 0) Console.WriteLine($"\n### Changed ({diff.Changed.Count})\n\n| Asset | Algorithm | Tier | Priority | PQC Status | Regression |\n| --- | --- | --- | --- | --- | --- |");
        foreach (var (f, t, regression, probeMissing) in diff.Changed)
        {
            var note = regression ? "**YES**" : probeMissing ? "no (post-quantum probe not repeated)" : "no";
            Console.WriteLine($"| {Named(t)} | {Cell(t.Algorithm)} | {f.Tier} -> {t.Tier} | {OneDecimal(f.Priority)} -> {OneDecimal(t.Priority)} | `{f.Status.WireName()}` -> `{t.Status.WireName()}` | {note} |");
        }
    }
}
