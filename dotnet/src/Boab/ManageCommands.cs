using System.Globalization;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Boab.Core;
using Boab.Models;

namespace Boab;

/// <summary>`boab system`, `inventory`, `plan` and `vendor`. JSON, CSV and Markdown match the Rust edition.</summary>
public static partial class Program
{
    /// <summary>`table`, `json` or `csv`, or the one the command names as its default.</summary>
    private static string ListFormat(List<string> args, string what = "list")
    {
        var format = (GetOption(args, "--format") ?? "table").ToLowerInvariant();
        return format is "table" or "json" or "csv" ? format : throw new InvalidOperationException($"unknown {what} format: {format} (expected table, json, or csv)");
    }

    private static string Fixed(double priority) => ((float)priority).ToString("F1", CultureInfo.InvariantCulture);

    /// <summary>Columns padded to line up. Without borders, so long certificate names wrap readably.</summary>
    private static void PrintTable(string[] headers, IEnumerable<string[]> rows)
    {
        var lines = rows.Prepend(headers).Select(r => r.Select(c => c.ReplaceLineEndings(" ")).ToArray()).ToList();
        var widths = headers.Select((_, i) => lines.Max(l => l[i].Length)).ToArray();
        foreach (var line in lines)
            Console.WriteLine(string.Join("  ", line.Select((c, i) => c.PadRight(widths[i]))).TrimEnd());
    }

    private static Guid RequireId(List<string> args, string what, int position = 0)
    {
        var text = Positionals(args).ElementAtOrDefault(position) ?? throw new InvalidOperationException($"{what} required");
        return Guid.TryParse(text, out var id) ? id : throw new InvalidOperationException($"invalid uuid: {text}");
    }

    private static int CmdSystem(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab system <add|list|show|edit|delete>");
        var ws = BoabWorkspace.Open(workspace);
        var systems = BoabWorkspace.LoadSystems(ws);
        var rest = args.Skip(1).ToList();
        switch (args[0].ToLowerInvariant())
        {
            case "add":
            {
                var sys = new BoabSystem { Name = GetOption(rest, "--name") ?? throw new InvalidOperationException("--name is required") };
                Apply(sys, rest);
                sys.IsSoci = HasFlag(rest, "--soci");
                systems.Add(sys);
                BoabWorkspace.SaveSystems(ws, systems);
                Console.WriteLine($"added system {sys.Name} ({sys.Id})");
                return 0;
            }
            case "edit":
            {
                var text = GetOption(rest, "--id") ?? throw new InvalidOperationException("--id is required");
                if (!Guid.TryParse(text, out var id)) throw new InvalidOperationException($"invalid uuid: {text}");
                var sys = systems.FirstOrDefault(s => s.Id == id) ?? throw new InvalidOperationException($"no system with id {id}");
                Apply(sys, rest);
                if (GetOption(rest, "--soci") is { } soci)
                    sys.IsSoci = soci switch { "true" => true, "false" => false, _ => throw new InvalidOperationException($"invalid value '{soci}' for --soci (expected true or false)") };
                BoabWorkspace.SaveSystems(ws, systems);
                Console.WriteLine($"updated system {id}");
                return 0;
            }
            case "list":
                ListSystems(systems, ListFormat(rest));
                return 0;
            case "show":
                return ShowSystem(ws, systems, rest);
            case "delete":
            {
                var target = BoabWorkspace.RequireSystem(systems, Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("system id or name required"));
                systems.Remove(target);
                // Unlink first: a dangling id would stop later scans from assigning the asset elsewhere.
                var inventory = BoabWorkspace.LoadInventory(ws);
                var linked = inventory.Where(a => a.SystemId == target.Id).ToList();
                foreach (var a in linked) a.SystemId = null;
                if (linked.Count > 0) BoabWorkspace.SaveInventory(ws, inventory);
                BoabWorkspace.SaveSystems(ws, systems);
                Console.WriteLine($"deleted system {target.Id}");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown system subcommand: {args[0]}");
        }
    }

    /// <summary>Set whatever options were given, for both `add` and `edit`.</summary>
    private static void Apply(BoabSystem sys, List<string> args)
    {
        if (GetOption(args, "--name") is { } name)
            sys.Name = string.IsNullOrWhiteSpace(name) ? throw new InvalidOperationException("system name must not be empty") : name;
        if (GetOption(args, "--description") is { } description) sys.Description = description;
        if (GetOption(args, "--classification") is { } classification)
            sys.Classification = EnumParsing.ParseClassification(classification) ?? throw new InvalidOperationException($"unknown classification: {classification}");
        if (GetOption(args, "--criticality") is { } criticality)
            sys.Criticality = EnumParsing.ParseCriticality(criticality) ?? throw new InvalidOperationException($"unknown criticality: {criticality}");
        if (GetNumber(args, "--lifetime-years", 0, ushort.MaxValue) is { } years) sys.ExpectedDataLifetimeYears = years;
    }

    private static void ListSystems(List<BoabSystem> systems, string format)
    {
        if (format == "json") { Console.WriteLine(CanonicalJson.Of(systems)); return; }
        if (format == "csv")
        {
            Console.WriteLine("id,name,classification,criticality,is_soci,expected_data_lifetime_years,description");
            foreach (var s in systems)
                Console.WriteLine(string.Join(",", s.Id, CsvCell(s.Name), s.Classification.WireName(), s.Criticality.WireName(), s.IsSoci ? "true" : "false", s.ExpectedDataLifetimeYears, CsvCell(s.Description ?? "")));
            return;
        }
        if (systems.Count == 0) { Console.WriteLine("(no systems)"); return; }
        PrintTable(["ID", "NAME", "CLASS", "CRIT", "SOCI", "LIFETIME"], systems.Select(s => new[]
        {
            s.Id.ToString(), s.Name, s.Classification.WireName(), s.Criticality.WireName(), s.IsSoci ? "yes" : "no", s.ExpectedDataLifetimeYears is { } y ? $"{y}y" : "-"
        }));
    }

    private static int ShowSystem(BoabWorkspace ws, List<BoabSystem> systems, List<string> args)
    {
        var format = (GetOption(args, "--format") ?? "text").ToLowerInvariant();
        if (format is not ("text" or "json")) throw new InvalidOperationException($"unknown system show format: {format} (expected text or json)");
        var sys = BoabWorkspace.RequireSystem(systems, Positionals(args).FirstOrDefault() ?? throw new InvalidOperationException("system id or name required"));
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var today = DateTimeOffset.UtcNow;
        var rows = BoabWorkspace.LoadInventory(ws)
            .Where(a => a.SystemId == sys.Id)
            .Select(a => (Asset: a, Score: Scoring.ScoreAsset(a, sys, today, weights)))
            .OrderByDescending(x => x.Score.Priority)
            .ThenBy(x => x.Asset.Name, StringComparer.Ordinal)
            .ToList();
        var broken = rows.Count(x => !Scoring.IsTlsEndpoint(x.Asset) && x.Score.AlgorithmVulnerability >= Scoring.ClassicallyBroken);
        var top = rows.Count == 0 ? 0 : rows[0].Score.Priority;
        JsonObject Counts<T>(IEnumerable<T> values, Func<T, string> name, Func<(CryptoAsset Asset, RiskScore Score), T> of) where T : struct =>
            new(values.Select(v => KeyValuePair.Create(name(v), (JsonNode?)rows.Count(r => of(r).Equals(v)))));
        var statuses = Counts([PqcStatus.Vulnerable, PqcStatus.Hybrid, PqcStatus.Resistant, PqcStatus.SymmetricOk, PqcStatus.Unknown], s => s.WireName(), r => r.Asset.PqcStatus);
        var tiers = Counts([1, 2, 3, 4], t => $"tier{t}", r => r.Score.TriageTier);
        var migration = Counts([MigrationStatus.NotStarted, MigrationStatus.Planned, MigrationStatus.InProgress, MigrationStatus.Migrated, MigrationStatus.NotApplicable], m => m.WireName(), r => r.Asset.MigrationStatus);
        if (format == "json")
        {
            Console.WriteLine(CanonicalJson.Pretty(new JsonObject
            {
                ["system"] = Node(sys),
                ["summary"] = new JsonObject
                {
                    ["total_assets"] = rows.Count,
                    ["classically_broken"] = broken,
                    ["max_priority"] = CanonicalJson.Score(top),
                    ["by_pqc_status"] = statuses,
                    ["by_tier"] = tiers,
                    ["by_migration_status"] = migration
                },
                ["assets"] = Node(rows.Select(r => new { asset = r.Asset, score = r.Score }))
            }));
            return 0;
        }
        Console.WriteLine($"System: {sys.Name} ({sys.Id})");
        if (!string.IsNullOrWhiteSpace(sys.Description)) Console.WriteLine($"Description: {sys.Description}");
        var lifetime = sys.ExpectedDataLifetimeYears is { } years ? $"{years}y" : "-";
        Console.WriteLine($"Classification: {sys.Classification.WireName()} | Criticality: {sys.Criticality.WireName()} | SOCI: {(sys.IsSoci ? "yes" : "no")} | Data lifetime: {lifetime}");
        Console.WriteLine($"Assets: {rows.Count} (classically broken: {broken}, max priority: {Fixed(top)})");
        Console.WriteLine($"PQC status: {string.Join(", ", statuses.Select(s => $"{s.Key} {s.Value}"))}");
        Console.WriteLine($"Triage tiers: {string.Join(" | ", tiers.Select((t, i) => $"Tier {i + 1}: {t.Value}"))}");
        Console.WriteLine($"Migration: {string.Join(", ", new[] { "migrated", "in_progress", "planned", "not_started", "not_applicable" }.Select(m => $"{m} {migration[m]}"))}");
        if (rows.Count == 0) { Console.WriteLine("(no assets linked to this system)"); return 0; }
        PrintTable(["ID", "NAME", "ALGORITHM", "PQC", "PRIORITY", "TIER", "STATUS"], rows.Select(r => new[]
        {
            r.Asset.Id.ToString(), r.Asset.Name, r.Asset.AlgorithmName, r.Asset.PqcStatus.WireName(), Fixed(r.Score.Priority), $"{r.Score.TriageTier}", r.Asset.MigrationStatus.WireName()
        }));
        return 0;
    }

    private static JsonNode? Node<T>(T value) => JsonSerializer.SerializeToNode(value, BoabJson.Options);

    private static int CmdInventory(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab inventory <list|show|edit>");
        var ws = BoabWorkspace.Open(workspace);
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var systems = BoabWorkspace.LoadSystems(ws);
        var inv = BoabWorkspace.LoadInventory(ws);
        var sub = args[0].ToLowerInvariant();
        var rest = args.Skip(1).ToList();
        var today = DateTimeOffset.UtcNow;

        switch (sub)
        {
            case "list":
            {
                const long Asd2030Unix = 1_924_992_000;
                var fmt = ListFormat(rest, "inventory");
                var tier = GetNumber(rest, "--tier", 1, 4);
                var statusText = GetOption(rest, "--pqc-status");
                var status = statusText == null ? (PqcStatus?)null : EnumParsing.ParsePqcStatus(statusText)
                    ?? throw new InvalidOperationException($"unknown pqc_status: {statusText} (expected vulnerable|hybrid|resistant|symmetric_ok|unknown)");
                var migrationText = GetOption(rest, "--status");
                var migration = migrationText == null ? (MigrationStatus?)null : EnumParsing.ParseMigrationStatus(migrationText)
                    ?? throw new InvalidOperationException($"unknown migration_status: {migrationText}");
                var typeText = GetOption(rest, "--asset-type")?.Trim().ToLowerInvariant().Replace('-', '_');
                AssetType? assetType = typeText switch
                {
                    null => null,
                    "algorithm" => AssetType.Algorithm,
                    "certificate" or "cert" => AssetType.Certificate,
                    "key" => AssetType.Key,
                    "library_dependency" or "library" or "lib" => AssetType.LibraryDependency,
                    "protocol_endpoint" or "endpoint" or "tls" => AssetType.ProtocolEndpoint,
                    _ => throw new InvalidOperationException($"unknown asset_type: {typeText} (expected algorithm, certificate, key, library_dependency, or protocol_endpoint)")
                };
                var sort = GetOption(rest, "--sort")?.Trim().ToLowerInvariant().Replace('-', '_') switch
                {
                    "triage_tier" => "tier",
                    "algo" => "algorithm",
                    "lastseen" => "last_seen",
                    var other => other
                };
                if (sort is not (null or "priority" or "tier" or "name" or "algorithm" or "last_seen"))
                    throw new InvalidOperationException($"unknown sort field: {sort} (expected priority, tier, name, algorithm, or last_seen)");
                var algorithm = GetOption(rest, "--algorithm");
                var tagFilter = GetOption(rest, "--tag")?.Trim();
                var systemText = GetOption(rest, "--system");
                var unassigned = HasFlag(rest, "--unassigned");
                if (unassigned && systemText != null)
                    throw new InvalidOperationException("cannot use --unassigned together with --system");
                var system = systemText == null ? null : BoabWorkspace.RequireSystem(systems, systemText);
                var brokenOnly = HasFlag(rest, "--broken-only");
                var expired = HasFlag(rest, "--expired");
                var expiringWithin = GetNumber(rest, "--expiring-within", 0, 365_000);
                var validPast2030 = HasFlag(rest, "--valid-past-2030");
                if (expired && expiringWithin.HasValue)
                    throw new InvalidOperationException("cannot use --expired together with --expiring-within");
                var nowTs = today.ToUnixTimeSeconds();

                var rows = inv
                    .Where(a => status == null || a.PqcStatus == status)
                    .Where(a => migration == null || a.MigrationStatus == migration)
                    .Where(a => assetType == null || a.AssetType == assetType)
                    .Where(a => unassigned ? a.SystemId == null : (system == null || a.SystemId == system.Id))
                    .Where(a => algorithm == null || a.AlgorithmName.Contains(algorithm, StringComparison.OrdinalIgnoreCase))
                    .Where(a => string.IsNullOrEmpty(tagFilter) || a.Tags.Any(t => t.Equals(tagFilter, StringComparison.OrdinalIgnoreCase)))
                    .Where(a =>
                    {
                        if (!expired && !expiringWithin.HasValue && !validPast2030) return true;
                        if (a.AssetType != AssetType.Certificate) return false;
                        if (a.ParameterSet["not_after_unix"] is not System.Text.Json.Nodes.JsonValue nv || !nv.TryGetValue<long>(out var notAfter))
                            return false;
                        if (expired && notAfter >= nowTs) return false;
                        if (expiringWithin.HasValue)
                        {
                            var horizon = nowTs + (long)expiringWithin.Value * 86_400L;
                            if (notAfter < nowTs || notAfter > horizon) return false;
                        }
                        if (validPast2030 && (notAfter < Asd2030Unix || a.PqcStatus is not (PqcStatus.Vulnerable or PqcStatus.Unknown)))
                            return false;
                        return true;
                    })
                    .Select(a =>
                    {
                        var sys = systems.FirstOrDefault(s => s.Id == a.SystemId);
                        return (Asset: a, System: sys, Score: Scoring.ScoreAsset(a, sys, today, weights));
                    })
                    .Where(row => tier == null || row.Score.TriageTier == tier)
                    .Where(row => !brokenOnly || (!Scoring.IsTlsEndpoint(row.Asset) && row.Score.AlgorithmVulnerability >= Scoring.ClassicallyBroken))
                    .ToList();
                rows = (sort switch
                {
                    "priority" => rows.OrderByDescending(r => r.Score.Priority).ThenBy(r => r.Asset.Name, StringComparer.Ordinal),
                    "tier" => rows.OrderBy(r => r.Score.TriageTier).ThenByDescending(r => r.Score.Priority).ThenBy(r => r.Asset.Name, StringComparer.Ordinal),
                    "name" => rows.OrderBy(r => r.Asset.Name.ToLowerInvariant(), StringComparer.Ordinal).ThenBy(r => r.Asset.Name, StringComparer.Ordinal),
                    "algorithm" => rows.OrderBy(r => r.Asset.AlgorithmName.ToLowerInvariant(), StringComparer.Ordinal).ThenByDescending(r => r.Score.Priority),
                    "last_seen" => rows.OrderByDescending(r => r.Asset.LastSeenAt).ThenBy(r => r.Asset.Name, StringComparer.Ordinal),
                    _ => (IEnumerable<(CryptoAsset Asset, BoabSystem? System, RiskScore Score)>)rows
                }).ToList();

                switch (fmt)
                {
                    case "json":
                        Console.WriteLine(CanonicalJson.Of(rows.Select(r => new { asset = r.Asset, system = r.System?.Name, score = r.Score }).ToList()));
                        return 0;
                    case "csv":
                        Console.WriteLine("id,name,asset_type,algorithm,pqc_status,priority,triage_tier,migration_status,system,last_seen");
                        foreach (var (a, sys, sc) in rows)
                            Console.WriteLine(string.Join(",", a.Id, CsvCell(a.Name), a.AssetType.WireName(), CsvCell(a.AlgorithmName), a.PqcStatus.WireName(), Fixed(sc.Priority), sc.TriageTier, a.MigrationStatus.WireName(), CsvCell(sys?.Name ?? ""), CanonicalJson.Time(a.LastSeenAt)));
                        return 0;
                }
                if (rows.Count == 0) { Console.WriteLine("(no inventory entries)"); return 0; }
                PrintTable(["ID", "NAME", "ALGORITHM", "PQC", "PRIORITY", "TIER", "SYSTEM", "LAST_SEEN"], rows.Select(r => new[]
                {
                    r.Asset.Id.ToString(), r.Asset.Name, r.Asset.AlgorithmName, r.Asset.PqcStatus.WireName(), Fixed(r.Score.Priority), $"{r.Score.TriageTier}", r.System?.Name ?? "-", CanonicalJson.Time(r.Asset.LastSeenAt)
                }));
                return 0;
            }
            case "show":
            {
                var id = RequireId(rest, "asset id");
                var asset = inv.FirstOrDefault(a => a.Id == id) ?? throw new InvalidOperationException($"no inventory entry with id {id}");
                Console.WriteLine(CanonicalJson.Of(new { asset, score = Scoring.ScoreAsset(asset, systems.FirstOrDefault(s => s.Id == asset.SystemId), today, weights) }));
                return 0;
            }
            case "edit":
            {
                var id = RequireId(rest, "asset id");
                var asset = inv.FirstOrDefault(a => a.Id == id) ?? throw new InvalidOperationException($"no inventory entry with id {id}");
                if (GetOption(rest, "--notes") is { } n) asset.Notes = n.Length == 0 ? null : n;
                if ((GetOption(rest, "--status") ?? GetOption(rest, "--migration-status")) is { } ms)
                    asset.MigrationStatus = EnumParsing.ParseMigrationStatus(ms) ?? throw new InvalidOperationException($"unknown migration_status: {ms}");
                if (GetOption(rest, "--difficulty") is { } difficulty)
                    asset.MigrationDifficulty = EnumParsing.ParseDifficulty(difficulty) ?? throw new InvalidOperationException($"unknown migration difficulty: {difficulty} (expected trivial|low|medium|high|hardware_locked)");
                if (GetOption(rest, "--classification") is { } classification)
                    asset.DataClassification = EnumParsing.ParseClassification(classification) ?? throw new InvalidOperationException($"unknown classification: {classification}");
                if (GetOption(rest, "--milestone") is { } milestone)
                    asset.TargetMilestone = EnumParsing.ParseMilestone(milestone) ?? throw new InvalidOperationException("milestone must be one of 2026, 2028, 2030");
                if (GetNumber(rest, "--retention-year", 0, ushort.MaxValue) is { } year) asset.DataRetentionHorizonYear = year;
                if (HasFlag(rest, "--clear-system"))
                    asset.SystemId = null;
                else if (GetOption(rest, "--system") is { } sn)
                    asset.SystemId = BoabWorkspace.RequireSystem(systems, sn).Id;
                foreach (var rm in GetMultiOption(rest, "--remove-tag"))
                {
                    var r = rm.Trim();
                    if (r.Length > 0) asset.Tags.RemoveAll(t => t.Equals(r, StringComparison.OrdinalIgnoreCase));
                }
                foreach (var addTag in GetMultiOption(rest, "--tag"))
                {
                    var t = addTag.Trim();
                    if (t.Length > 0 && !asset.Tags.Contains(t, StringComparer.Ordinal)) asset.Tags.Add(t);
                }
                BoabWorkspace.SaveInventory(ws, inv);
                var score = Scoring.ScoreAsset(asset, systems.FirstOrDefault(s => s.Id == asset.SystemId), today, weights);
                Console.WriteLine($"updated asset {asset.Id} (priority {Fixed(score.Priority)}, tier {score.TriageTier})");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown inventory subcommand: {sub}");
        }
    }

    private static int CmdPlan(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab plan <generate|list|show|edit|regenerate>");
        var ws = BoabWorkspace.Open(workspace);
        var rest = args.Skip(1).ToList();
        switch (args[0].ToLowerInvariant())
        {
            case "generate":
            {
                var text = GetOption(rest, "--milestone") ?? throw new InvalidOperationException("--milestone is required (2026, 2028, or 2030)");
                var milestone = EnumParsing.ParseMilestone(text) ?? throw new InvalidOperationException("milestone must be one of 2026, 2028, 2030");
                var plan = Plans.Generate(ws, milestone, GetOption(rest, "--name"));
                Console.WriteLine($"plan {plan.Id} generated for {milestone.Year()}: {plan.Items.Count} items");
                return 0;
            }
            case "list":
                ListPlans(BoabWorkspace.ListPlans(ws), ListFormat(rest));
                return 0;
            case "show":
                ShowPlan(BoabWorkspace.LoadPlan(ws, RequireId(rest, "plan id")), (GetOption(rest, "--format") ?? "json").ToLowerInvariant());
                return 0;
            case "edit":
            {
                var id = RequireId(rest, "plan id");
                var item = Plans.Edit(ws, id, RequireId(rest, "plan item id or asset id", 1), GetOption(rest, "--status"), GetOption(rest, "--assignee"), GetOption(rest, "--target-date"), GetOption(rest, "--action"), GetOption(rest, "--notes"));
                Console.WriteLine($"updated plan item {item.Id} in plan {id}");
                return 0;
            }
            case "regenerate":
            {
                var plan = Plans.Regenerate(ws, RequireId(rest, "plan id"));
                Console.WriteLine($"plan {plan.Id} regenerated: {plan.Items.Count} items (user edits preserved)");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown plan subcommand: {args[0]}");
        }
    }

    private static void ListPlans(List<TransitionPlan> plans, string format)
    {
        if (format == "json") { Console.WriteLine(CanonicalJson.Of(plans)); return; }
        if (format == "csv")
        {
            Console.WriteLine("id,name,milestone,item_count,generated_at");
            foreach (var p in plans)
                Console.WriteLine(string.Join(",", p.Id, CsvCell(p.Name), p.Milestone.Year(), p.Items.Count, CanonicalJson.Time(p.GeneratedAt)));
            return;
        }
        if (plans.Count == 0) { Console.WriteLine("(no plans)"); return; }
        PrintTable(["ID", "NAME", "MILESTONE", "ITEMS", "GENERATED"], plans.Select(p => new[]
        {
            p.Id.ToString(), p.Name, $"{p.Milestone.Year()}", $"{p.Items.Count}", CanonicalJson.Time(p.GeneratedAt)
        }));
    }

    private static void ShowPlan(TransitionPlan plan, string format)
    {
        static string Date(PlanItem item, string none) => item.TargetDate?.UtcDateTime.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture) ?? none;
        var progress = $"{plan.Items.Count(i => i.Status == PlanItemStatus.Complete)}/{plan.Items.Count} complete";
        switch (format)
        {
            case "json":
                Console.WriteLine(CanonicalJson.Of(plan));
                return;
            case "table":
                Console.WriteLine($"Plan: {plan.Name} (milestone {plan.Milestone.Year()}, {progress})");
                if (plan.Items.Count == 0) { Console.WriteLine("(no items)"); return; }
                PrintTable(["ITEM ID", "ASSET", "ALGORITHM", "TIER", "PRIORITY", "STATUS", "TARGET DATE", "ASSIGNEE"], plan.Items.Select(i => new[]
                {
                    i.Id.ToString(), i.AssetName, i.AlgorithmName, $"{i.TriageTier}", Fixed(i.Priority), i.Status.WireName(), Date(i, "-"), i.Assignee ?? "-"
                }));
                return;
            case "md" or "markdown":
                static string Cell(string s) => s.Replace("|", "\\|").Replace('\r', ' ').Replace('\n', ' ');
                Console.WriteLine($"# {plan.Name} (ASD {plan.Milestone.Year()} milestone)\n\n- **Plan ID:** `{plan.Id}`\n- **Progress:** {progress}\n");
                if (plan.Items.Count == 0) { Console.WriteLine("_No items in this transition plan._"); return; }
                Console.WriteLine("| Status | Tier | Priority | Asset | Algorithm | Target Date | Assignee | Action |\n| --- | ---: | ---: | --- | --- | --- | --- | --- |");
                foreach (var i in plan.Items)
                    Console.WriteLine($"| `{i.Status.WireName()}` | {i.TriageTier} | {Fixed(i.Priority)} | {Cell(i.AssetName)} | {Cell(i.AlgorithmName)} | {Date(i, "-")} | {Cell(i.Assignee ?? "-")} | {Cell(i.TargetAction)} |");
                return;
            case "csv":
                Console.WriteLine("item_id,asset_id,asset_name,algorithm,triage_tier,priority,status,target_date,assignee,target_action,notes");
                foreach (var i in plan.Items)
                    Console.WriteLine(string.Join(",", i.Id, i.CryptoAssetId, CsvCell(i.AssetName), CsvCell(i.AlgorithmName), i.TriageTier, Fixed(i.Priority), i.Status.WireName(), Date(i, ""), CsvCell(i.Assignee ?? ""), CsvCell(i.TargetAction), CsvCell(i.Notes ?? "")));
                return;
            default:
                throw new InvalidOperationException($"unknown plan show format: {format} (expected json, table, md, or csv)");
        }
    }

    private static int CmdVendor(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab vendor <list|add|search>");
        var ws = BoabWorkspace.Open(workspace);
        var rest = args.Skip(1).ToList();
        switch (args[0].ToLowerInvariant())
        {
            case "list":
                ListVendors(VendorRegistry.Sorted(VendorRegistry.LoadMerged(ws)).ToList(), ListFormat(rest), "(no vendor entries)");
                return 0;
            case "search":
            {
                var term = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("search term required");
                var hits = VendorRegistry.Sorted(VendorRegistry.LoadMerged(ws))
                    .Where(e => e.Vendor.Contains(term, StringComparison.OrdinalIgnoreCase) || e.Product.Contains(term, StringComparison.OrdinalIgnoreCase));
                ListVendors(hits.ToList(), ListFormat(rest), $"(no matches for {term})");
                return 0;
            }
            case "add":
            {
                var vendor = GetOption(rest, "--vendor") ?? throw new InvalidOperationException("--vendor is required");
                var product = GetOption(rest, "--product") ?? throw new InvalidOperationException("--product is required");
                var status = GetOption(rest, "--pqc-status") ?? throw new InvalidOperationException("--pqc-status is required");
                VendorRegistry.SaveOverride(ws, new VendorEntry
                {
                    Vendor = vendor,
                    Product = product,
                    PqcStatus = EnumParsing.ParsePqcStatus(status)?.WireName()
                        ?? throw new InvalidOperationException($"unknown pqc_status: {status} (expected vulnerable|hybrid|resistant|symmetric_ok|unknown)"),
                    TargetDate = GetOption(rest, "--target-date"),
                    SourceUrl = GetOption(rest, "--source-url"),
                    SourceNote = GetOption(rest, "--source-note")
                });
                Console.WriteLine("vendor override saved");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown vendor subcommand: {args[0]}");
        }
    }

    private static void ListVendors(List<VendorEntry> entries, string format, string none)
    {
        if (format == "json") { Console.WriteLine(CanonicalJson.Of(entries)); return; }
        if (format == "csv")
        {
            Console.WriteLine("vendor,product,pqc_status,target_date,source_url,source_note");
            foreach (var e in entries)
                Console.WriteLine(string.Join(",", CsvCell(e.Vendor), CsvCell(e.Product), e.PqcStatus, CsvCell(e.TargetDate ?? ""), CsvCell(e.SourceUrl ?? ""), CsvCell(e.SourceNote ?? "")));
            return;
        }
        if (entries.Count == 0) { Console.WriteLine(none); return; }
        PrintTable(["VENDOR", "PRODUCT", "PQC", "TARGET", "SOURCE"], entries.Select(e => new[] { e.Vendor, e.Product, e.PqcStatus, e.TargetDate ?? "-", e.SourceUrl ?? "-" }));
    }
}
