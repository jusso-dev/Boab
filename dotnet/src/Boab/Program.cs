using System.Text.Json;
using Boab.Core;
using Boab.Models;
using Boab.Reports;
using Boab.Scanners;

namespace Boab;

public static partial class Program
{
    public static async Task<int> Main(string[] args)
    {
        try
        {
            return await RunAsync(args);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"error: {ex.Message}");
            return 1;
        }
    }

    public static async Task<int> RunAsync(string[] rawArgs)
    {
        var workspace = ".";
        var rest = new List<string>();
        for (int i = 0; i < rawArgs.Length; i++)
        {
            var a = rawArgs[i];
            if (a == "--workspace" && i + 1 < rawArgs.Length)
            {
                workspace = rawArgs[++i];
            }
            else if (a.StartsWith("--workspace=", StringComparison.Ordinal))
            {
                workspace = a["--workspace=".Length..];
            }
            else if (a is "--verbose" or "--quiet" or "--no-progress")
            {
                // Accepted for CLI parity
            }
            else
            {
                rest.Add(a);
            }
        }

        if (rest.Count == 0 || rest[0] is "-h" or "--help" or "help")
        {
            PrintHelp();
            return 0;
        }
        if (rest[0] is "-V" or "--version")
        {
            Console.WriteLine($"boab {ReportWriters.Version} (.NET {Environment.Version.Major}.{Environment.Version.Minor})");
            return 0;
        }

        var cmd = rest[0].ToLowerInvariant();
        var sub = rest.Skip(1).ToList();
        if (sub.Any(a => a is "-h" or "--help"))
        {
            PrintHelp();
            return 0;
        }
        ValidateOptions(cmd, sub);

        // Scans lock only while committing, and reports only while writing, so slow collection and
        // uploads do not block other commands.
        using var guard = cmd is "init" or "quickstart" or "scan" or "report" or "push" ? null : BoabWorkspace.Lock(BoabWorkspace.Open(workspace));

        return cmd switch
        {
            "init" => CmdInit(workspace, sub),
            "quickstart" => await CmdQuickstartAsync(workspace, sub),
            "status" => CmdStatus(workspace, sub),
            "check" => CmdCheck(workspace, sub),
            "config" => CmdConfig(workspace, sub),
            "system" => CmdSystem(workspace, sub),
            "inventory" => CmdInventory(workspace, sub),
            "target" => CmdTarget(workspace, sub),
            "scan" => await CmdScanAsync(workspace, sub),
            "snapshot" => CmdSnapshot(workspace, sub),
            "diff" => CmdDiff(workspace, sub),
            "plan" => CmdPlan(workspace, sub),
            "vendor" => CmdVendor(workspace, sub),
            "report" => CmdReport(workspace, sub),
            "push" => CmdPush(workspace, sub),
            _ => throw new InvalidOperationException($"unrecognized subcommand '{rest[0]}' (run `boab --help`)")
        };
    }

    private static int CmdInit(string workspace, List<string> args)
    {
        bool force = HasFlag(args, "--force");
        bool yes = HasFlag(args, "--yes");
        if (force && !yes) throw new InvalidOperationException("--force requires --yes");
        var ws = BoabWorkspace.Init(workspace, force);
        Console.WriteLine($"workspace initialised at {ws.BoabDir}");
        return 0;
    }

    private static async Task<int> CmdQuickstartAsync(string workspace, List<string> args)
    {
        var path = Positionals(args).FirstOrDefault() ?? workspace;
        var endpoints = GetMultiOption(args, "--endpoint");
        var sysName = GetOption(args, "--system");
        var critStr = GetOption(args, "--criticality") ?? "standard";

        var ws = BoabWorkspace.Init(workspace, force: false);
        Guid? sysId = null;
        var criticality = EnumParsing.ParseCriticality(critStr)
            ?? throw new InvalidOperationException($"unknown criticality: {critStr}");
        if (!string.IsNullOrWhiteSpace(sysName))
        {
            using var guard = BoabWorkspace.Lock(ws);
            var systems = BoabWorkspace.LoadSystems(ws);
            var sys = BoabWorkspace.ResolveSystem(systems, sysName);
            if (sys == null)
            {
                sys = new BoabSystem
                {
                    Name = sysName,
                    Criticality = criticality
                };
                systems.Add(sys);
                BoabWorkspace.SaveSystems(ws, systems);
            }
            sysId = sys.Id;
        }

        var cs = CodebaseScanner.ScanDirectory(path);
        Dedup.PromoteIntoWorkspace(ws, cs, sysId);
        Console.WriteLine($"codebase scan complete: {cs.Findings.Count} finding(s)");
        var exit = ScanExit(cs);
        if (endpoints.Count > 0)
        {
            var cfg = BoabWorkspace.LoadConfig(ws);
            var scans = await TlsScanner.ScanTargetsAsync(endpoints, new TlsScanOptions
            {
                RateLimit = cfg.DefaultRateLimit,
                TimeoutSeconds = cfg.TlsTimeoutSeconds,
                ProbePqc = cfg.ProbePqc,
                AirGapped = cfg.AirGapped
            });
            foreach (var s in scans)
            {
                Dedup.PromoteIntoWorkspace(ws, s, sysId);
                exit |= ScanExit(s);
            }
        }

        using (BoabWorkspace.Lock(ws))
        {
            var htmlOut = Path.Combine(ws.ReportsDir, "readiness.html");
            HtmlReport.Write(ws, htmlOut, HtmlTheme.Kimberley);
            Console.WriteLine($"wrote html report to {htmlOut}");
            CmdStatus(workspace, new List<string>());
        }
        return exit;
    }

    /// <summary>1 for a scan that failed or could not read everything, after saying why.</summary>
    private static int ScanExit(Scan scan)
    {
        if (scan.ErrorMessage == null && scan.Status == ScanStatus.Completed) return 0;
        Console.Error.WriteLine($"warning: {scan.Target}: {scan.ErrorMessage ?? "scan did not complete"}");
        return 1;
    }

    private static int CmdStatus(string workspace, List<string> args)
    {
        var ws = BoabWorkspace.Open(workspace);
        var cfg = BoabWorkspace.LoadConfig(ws);
        var systems = BoabWorkspace.LoadSystems(ws);
        var allInv = BoabWorkspace.LoadInventory(ws);
        var scans = BoabWorkspace.ListScans(ws);
        var plans = BoabWorkspace.ListPlans(ws);
        var snaps = Snapshots.List(ws);
        var today = DateTimeOffset.UtcNow;

        var systemArg = GetOption(args, "--system");
        BoabSystem? scopedSystem = null;
        List<CryptoAsset> inv = allInv;
        if (!string.IsNullOrWhiteSpace(systemArg))
        {
            var trimmed = systemArg.Trim();
            scopedSystem = Guid.TryParse(trimmed, out var sid)
                ? systems.FirstOrDefault(s => s.Id == sid)
                    ?? throw new InvalidOperationException($"no system with id {sid}")
                : systems.FirstOrDefault(s => s.Name.Equals(trimmed, StringComparison.OrdinalIgnoreCase))
                    ?? throw new InvalidOperationException($"no system named '{trimmed}' (run `boab system list` to view registered systems)");
            inv = allInv.Where(a => a.SystemId == scopedSystem.Id).ToList();
        }

        var scored = inv.Select(a => (a, Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), today, cfg.Scoring))).ToList();
        int vuln = scored.Count(x => x.a.PqcStatus == PqcStatus.Vulnerable);
        int unk = scored.Count(x => x.a.PqcStatus == PqcStatus.Unknown);
        int hyb = scored.Count(x => x.a.PqcStatus == PqcStatus.Hybrid);
        int res = scored.Count(x => x.a.PqcStatus == PqcStatus.Resistant);
        int sym = scored.Count(x => x.a.PqcStatus == PqcStatus.SymmetricOk);
        int t1 = scored.Count(x => x.Item2.TriageTier == 1);
        int t2 = scored.Count(x => x.Item2.TriageTier == 2);
        int t3 = scored.Count(x => x.Item2.TriageTier == 3);
        int t4 = scored.Count(x => x.Item2.TriageTier == 4);
        int broken = scored.Count(x => !Scoring.IsTlsEndpoint(x.a) && x.Item2.AlgorithmVulnerability >= Scoring.ClassicallyBroken);
        string posture = (broken > 0 || t1 > 0) ? "critical" : (t2 > 0 ? "high" : ((vuln > 0 || unk > 0) ? "moderate" : "low"));

        var failOn = GetOption(args, "--fail-on");
        int? failThreshold = null;
        if (!string.IsNullOrWhiteSpace(failOn))
        {
            failThreshold = PostureRank(failOn)
                ?? throw new InvalidOperationException($"unknown posture threshold: {failOn} (expected critical, high, moderate, or low)");
        }

        var format = (GetOption(args, "--format") ?? "text").ToLowerInvariant();
        if (format is not ("text" or "json" or "md" or "markdown"))
            throw new InvalidOperationException($"unknown status format: {format} (expected text, json, or md)");

        if (format == "json")
        {
            if (scopedSystem is not null)
            {
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    workspace = ws.Root,
                    system = scopedSystem.Name,
                    air_gapped = cfg.AirGapped,
                    posture,
                    systems = systems.Count,
                    assets = new { total = inv.Count, vulnerable = vuln, unknown = unk, hybrid = hyb, resistant = res, symmetric_ok = sym },
                    triage = new { tier_1 = t1, tier_2 = t2, tier_3 = t3, tier_4 = t4, broken_today = broken },
                    artefacts = new { scans = scans.Count, plans = plans.Count, snapshots = snaps.Count }
                }, BoabJson.Options));
            }
            else
            {
                Console.WriteLine(JsonSerializer.Serialize(new
                {
                    workspace = ws.Root,
                    air_gapped = cfg.AirGapped,
                    posture,
                    systems = systems.Count,
                    assets = new { total = inv.Count, vulnerable = vuln, unknown = unk, hybrid = hyb, resistant = res, symmetric_ok = sym },
                    triage = new { tier_1 = t1, tier_2 = t2, tier_3 = t3, tier_4 = t4, broken_today = broken },
                    artefacts = new { scans = scans.Count, plans = plans.Count, snapshots = snaps.Count }
                }, BoabJson.Options));
            }
        }
        else if (format is "md" or "markdown")
        {
            Console.WriteLine($"## Boab PQC Posture: `{posture.ToUpperInvariant()}`");
            Console.WriteLine();
            Console.WriteLine($"- **Workspace:** `{ws.Root}`");
            if (scopedSystem is not null)
                Console.WriteLine($"- **System:** `{scopedSystem.Name}`");
            Console.WriteLine($"- **Systems:** {systems.Count} ({systems.Count(s => s.IsSoci)} SOCI)");
            Console.WriteLine($"- **Assets:** {inv.Count} total | {vuln} vulnerable | {unk} unknown | {hyb} hybrid | {res} resistant | {sym} symmetric_ok");
            Console.WriteLine($"- **Triage:** Tier 1: {t1} | Tier 2: {t2} | Tier 3: {t3} | Tier 4: {t4} | Broken today: {broken}");
            Console.WriteLine($"- **Artefacts:** {scans.Count} scan(s) | {plans.Count} plan(s) | {snaps.Count} snapshot(s)");
        }
        else
        {
            Console.WriteLine($"Workspace:  {ws.Root}");
            if (scopedSystem is not null)
                Console.WriteLine($"System:     {scopedSystem.Name} ({scopedSystem.Classification.WireName()}, {scopedSystem.Criticality.WireName()}{(scopedSystem.IsSoci ? ", SOCI" : "")})");
            Console.WriteLine($"Runtime:    .NET {Environment.Version.Major}.{Environment.Version.Minor} (self-contained C#)");
            Console.WriteLine($"Posture:    {posture.ToUpperInvariant()}");
            Console.WriteLine($"Security:   air_gapped = {(cfg.AirGapped ? "true (offline default)" : "false")}");
            Console.WriteLine($"Systems:    {systems.Count} ({systems.Count(s => s.IsSoci)} SOCI)");
            Console.WriteLine($"Assets:     {inv.Count} total | {vuln} vulnerable | {unk} unknown | {hyb} hybrid | {res} resistant | {sym} symmetric_ok");
            Console.WriteLine($"Triage:     Tier 1: {t1} | Tier 2: {t2} | Tier 3: {t3} | Tier 4: {t4} | Broken today: {broken}");
            Console.WriteLine($"Artefacts:  {scans.Count} scan(s) | {plans.Count} plan(s) | {snaps.Count} snapshot(s)");
        }

        if (failThreshold.HasValue && (PostureRank(posture) ?? 0) >= failThreshold.Value)
        {
            Console.Error.WriteLine(scopedSystem is not null
                ? $"system '{scopedSystem.Name}' posture '{posture}' meets or exceeds --fail-on '{failOn}'"
                : $"posture '{posture}' meets or exceeds --fail-on '{failOn}'");
            return 1;
        }
        return 0;
    }

    private static int? PostureRank(string posture) => posture.Trim().ToLowerInvariant() switch
    {
        "low" => 0,
        "moderate" => 1,
        "high" => 2,
        "critical" => 3,
        _ => null
    };

    private static int CmdCheck(string workspace, List<string> args)
    {
        var ws = BoabWorkspace.Open(workspace);
        var guidanceArg = GetOption(args, "--guidance") ?? GetOption(args, "--profile") ?? "nsa-pqc-2026";
        var systemArg = GetOption(args, "--system");
        var report = Guidance.Check(ws, guidanceArg, systemArg);
        var failOn = GetOption(args, "--fail-on");
        var outputPath = GetOption(args, "--output", "-o");
        var fmt = (GetOption(args, "--format") ?? "text").ToLowerInvariant();
        if (fmt is not ("text" or "json" or "md" or "markdown"))
            throw new InvalidOperationException($"unknown check format: {fmt} (expected text, json, or md)");

        string rendered;
        if (fmt == "json")
        {
            rendered = JsonSerializer.Serialize(new
            {
                guidance = report.Profile,
                heading = report.Heading,
                system = report.SystemName,
                sources = report.Sources,
                findings = report.Findings
            }, BoabJson.Options) + "\n";
        }
        else if (fmt is "md" or "markdown")
        {
            rendered = Guidance.RenderMarkdown(report);
        }
        else
        {
            var sb = new System.Text.StringBuilder();
            sb.AppendLine(report.Heading);
            if (!string.IsNullOrWhiteSpace(report.SystemName))
                sb.AppendLine($"System:   {report.SystemName}");
            sb.AppendLine($"Findings: {report.Findings.Count} (high: {report.Findings.Count(f => f.Severity == "high")}, medium: {report.Findings.Count(f => f.Severity == "medium")}, low: {report.Findings.Count(f => f.Severity == "low")})");
            foreach (var f in report.Findings.Take(20))
            {
                var ctrlLine = f.Controls.Count > 0 ? $"\n         controls: {string.Join(", ", f.Controls)}" : "";
                sb.AppendLine($"  [{f.Severity.ToUpperInvariant()}] {f.AssetName}: {f.Reason}\n         -> {f.Recommendation}{ctrlLine}");
            }
            sb.AppendLine("Sources:");
            foreach (var src in report.Sources)
                sb.AppendLine($"  - {src.Title}: {src.Url}");
            rendered = sb.ToString();
        }

        if (!string.IsNullOrWhiteSpace(outputPath))
        {
            BoabWorkspace.WriteTextAtomic(Path.GetFullPath(outputPath), rendered);
            Console.WriteLine($"wrote {fmt} check report to {outputPath}");
        }
        else
        {
            Console.Write(rendered);
        }

        if (!string.IsNullOrWhiteSpace(failOn))
        {
            int threshold = Guidance.SeverityRank(failOn);
            if (threshold == 0) throw new InvalidOperationException($"invalid --fail-on severity: {failOn} (expected high, medium, or low)");
            if (report.Findings.Any(f => Guidance.SeverityRank(f.Severity) >= threshold)) return 1;
        }
        return 0;
    }

    private static int CmdConfig(string workspace, List<string> args)
    {
        if (args.Count < 2) throw new InvalidOperationException("usage: boab config <get|set> <key> [value]");
        var ws = BoabWorkspace.Open(workspace);
        var cfg = BoabWorkspace.LoadConfig(ws);
        switch (args[0].ToLowerInvariant())
        {
            case "get":
                var val = BoabWorkspace.GetConfigValue(cfg, args[1])
                    ?? throw new InvalidOperationException($"unknown config key: {args[1]}");
                Console.WriteLine(val);
                return 0;
            case "set":
                if (args.Count < 3) throw new InvalidOperationException("usage: boab config set <key> <value>");
                BoabWorkspace.SetConfigValue(cfg, args[1], args[2]);
                BoabWorkspace.SaveConfig(ws, cfg);
                Console.WriteLine($"{args[1]} = {args[2]}");
                return 0;
            default:
                throw new InvalidOperationException($"unknown config subcommand: {args[0]}");
        }
    }

    private static int CmdSystem(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab system <add|list|show|delete>");
        var ws = BoabWorkspace.Open(workspace);
        var systems = BoabWorkspace.LoadSystems(ws);
        var sub = args[0].ToLowerInvariant();
        var rest = args.Skip(1).ToList();

        switch (sub)
        {
            case "add":
            {
                var name = GetOption(rest, "--name") ?? throw new InvalidOperationException("--name is required");
                if (string.IsNullOrWhiteSpace(name)) throw new InvalidOperationException("system name must not be empty");
                var classStr = GetOption(rest, "--classification") ?? "official";
                var cls = EnumParsing.ParseClassification(classStr)
                    ?? throw new InvalidOperationException($"unknown classification: {classStr}");
                var critStr = GetOption(rest, "--criticality") ?? "standard";
                var crit = EnumParsing.ParseCriticality(critStr)
                    ?? throw new InvalidOperationException($"unknown criticality: {critStr}");
                int? lifetime = GetNumber(rest, "--lifetime-years", 0, ushort.MaxValue);
                var sys = new BoabSystem
                {
                    Name = name,
                    Description = GetOption(rest, "--description"),
                    Classification = cls,
                    Criticality = crit,
                    IsSoci = HasFlag(rest, "--soci"),
                    ExpectedDataLifetimeYears = lifetime
                };
                systems.Add(sys);
                BoabWorkspace.SaveSystems(ws, systems);
                Console.WriteLine($"added system {sys.Name} ({sys.Id})");
                return 0;
            }
            case "list":
            {
                if (systems.Count == 0) { Console.WriteLine("(no systems registered)"); return 0; }
                foreach (var s in systems)
                    Console.WriteLine($"{s.Id}  {s.Name}  [{s.Classification.WireName()} | {s.Criticality.WireName()}{(s.IsSoci ? " | SOCI" : "")}]");
                return 0;
            }
            case "show":
            {
                var fmt = (GetOption(rest, "--format") ?? "text").ToLowerInvariant();
                if (fmt is not ("text" or "json"))
                    throw new InvalidOperationException($"unknown system show format: {fmt} (expected text or json)");
                var idStr = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("system id or name required");
                var sys = BoabWorkspace.ResolveSystem(systems, idStr) ?? throw new InvalidOperationException($"system not found: {idStr}");
                var weights = BoabWorkspace.LoadConfig(ws).Scoring;
                var inv = BoabWorkspace.LoadInventory(ws);
                var today = DateTimeOffset.UtcNow;
                var linked = inv
                    .Where(a => a.SystemId == sys.Id)
                    .Select(a => (Asset: a, Score: Scoring.ScoreAsset(a, sys, today, weights)))
                    .OrderByDescending(x => x.Score.Priority)
                    .ThenBy(x => x.Asset.Name, StringComparer.Ordinal)
                    .ToList();
                int broken = linked.Count(x => !Scoring.IsTlsEndpoint(x.Asset) && x.Score.AlgorithmVulnerability >= Scoring.ClassicallyBroken);
                double maxPriority = linked.Count == 0 ? 0.0 : linked.Max(x => x.Score.Priority);

                if (fmt == "json")
                {
                    Console.WriteLine(JsonSerializer.Serialize(new
                    {
                        system = sys,
                        summary = new
                        {
                            total_assets = linked.Count,
                            classically_broken = broken,
                            max_priority = maxPriority,
                            by_pqc_status = new
                            {
                                vulnerable = linked.Count(x => x.Asset.PqcStatus == PqcStatus.Vulnerable),
                                hybrid = linked.Count(x => x.Asset.PqcStatus == PqcStatus.Hybrid),
                                resistant = linked.Count(x => x.Asset.PqcStatus == PqcStatus.Resistant),
                                symmetric_ok = linked.Count(x => x.Asset.PqcStatus == PqcStatus.SymmetricOk),
                                unknown = linked.Count(x => x.Asset.PqcStatus == PqcStatus.Unknown)
                            },
                            by_tier = new
                            {
                                tier1 = linked.Count(x => x.Score.TriageTier == 1),
                                tier2 = linked.Count(x => x.Score.TriageTier == 2),
                                tier3 = linked.Count(x => x.Score.TriageTier == 3),
                                tier4 = linked.Count(x => x.Score.TriageTier == 4)
                            }
                        },
                        assets = linked.Select(x => new { asset = x.Asset, score = x.Score }).ToList()
                    }, BoabJson.Options));
                    return 0;
                }

                Console.WriteLine($"System: {sys.Name} ({sys.Id})");
                if (!string.IsNullOrWhiteSpace(sys.Description))
                    Console.WriteLine($"Description: {sys.Description}");
                var life = sys.ExpectedDataLifetimeYears.HasValue ? $"{sys.ExpectedDataLifetimeYears.Value}y" : "-";
                Console.WriteLine($"Classification: {sys.Classification.WireName()} | Criticality: {sys.Criticality.WireName()} | SOCI: {(sys.IsSoci ? "yes" : "no")} | Data lifetime: {life}");
                Console.WriteLine($"Assets: {linked.Count} (classically broken: {broken}, max priority: {maxPriority:F1})");
                if (linked.Count == 0)
                {
                    Console.WriteLine("(no assets linked to this system)");
                    return 0;
                }
                foreach (var (a, sc) in linked)
                    Console.WriteLine($"  {a.Id}  T{sc.TriageTier} ({sc.Priority:F1})  {a.PqcStatus.WireName(),-12}  {a.AlgorithmName,-20}  {a.Name}");
                return 0;
            }
            case "delete":
            {
                var idStr = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("system id or name required");
                var target = BoabWorkspace.ResolveSystem(systems, idStr) ?? throw new InvalidOperationException($"system not found: {idStr}");
                systems.Remove(target);
                // Unlink first: a dangling id would stop later scans from assigning the asset elsewhere.
                var linked = BoabWorkspace.LoadInventory(ws);
                if (linked.Any(a => a.SystemId == target.Id))
                {
                    foreach (var a in linked.Where(a => a.SystemId == target.Id)) a.SystemId = null;
                    BoabWorkspace.SaveInventory(ws, linked);
                }
                BoabWorkspace.SaveSystems(ws, systems);
                Console.WriteLine($"deleted system {target.Name} ({target.Id})");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown system subcommand: {sub}");
        }
    }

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
                var fmt = (GetOption(rest, "--format") ?? "table").ToLowerInvariant();
                if (fmt is not ("table" or "json" or "csv"))
                    throw new InvalidOperationException($"unknown inventory format: {fmt} (expected table, json, or csv)");
                var tier = GetNumber(rest, "--tier", 1, 4);
                var statusText = GetOption(rest, "--pqc-status");
                var status = statusText == null ? (PqcStatus?)null : EnumParsing.ParsePqcStatus(statusText)
                    ?? throw new InvalidOperationException($"unknown pqc_status: {statusText} (expected vulnerable|hybrid|resistant|symmetric_ok|unknown)");
                var algorithm = GetOption(rest, "--algorithm");
                var tagFilter = GetOption(rest, "--tag")?.Trim();
                var systemText = GetOption(rest, "--system");
                var unassigned = HasFlag(rest, "--unassigned");
                if (unassigned && systemText != null)
                    throw new InvalidOperationException("cannot use --unassigned together with --system");
                var system = systemText == null ? null : BoabWorkspace.ResolveSystem(systems, systemText)
                    ?? throw new InvalidOperationException($"system not found: {systemText}");
                var brokenOnly = HasFlag(rest, "--broken-only");
                var expired = HasFlag(rest, "--expired");
                var expiringWithin = GetNumber(rest, "--expiring-within", 0, 365_000);
                var validPast2030 = HasFlag(rest, "--valid-past-2030");
                if (expired && expiringWithin.HasValue)
                    throw new InvalidOperationException("cannot use --expired together with --expiring-within");
                var nowTs = today.ToUnixTimeSeconds();

                var rows = inv
                    .Where(a => status == null || a.PqcStatus == status)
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

                if (fmt == "json")
                {
                    Console.WriteLine(JsonSerializer.Serialize(
                        rows.Select(r => new { asset = r.Asset, system = r.System?.Name, score = r.Score }).ToList(),
                        BoabJson.Options));
                    return 0;
                }
                if (fmt == "csv")
                {
                    Console.WriteLine("id,name,asset_type,algorithm,pqc_status,priority,triage_tier,migration_status,system,last_seen");
                    foreach (var (a, sys, sc) in rows)
                    {
                        var typeWire = a.AssetType switch
                        {
                            AssetType.Algorithm => "algorithm",
                            AssetType.Certificate => "certificate",
                            AssetType.Key => "key",
                            AssetType.LibraryDependency => "library_dependency",
                            AssetType.ProtocolEndpoint => "protocol_endpoint",
                            _ => "algorithm"
                        };
                        var migWire = a.MigrationStatus switch
                        {
                            MigrationStatus.NotStarted => "not_started",
                            MigrationStatus.Planned => "planned",
                            MigrationStatus.InProgress => "in_progress",
                            MigrationStatus.Migrated => "migrated",
                            MigrationStatus.NotApplicable => "not_applicable",
                            _ => "not_started"
                        };
                        Console.WriteLine(string.Join(",",
                            a.Id,
                            CsvCell(a.Name),
                            typeWire,
                            CsvCell(a.AlgorithmName),
                            a.PqcStatus.WireName(),
                            sc.Priority.ToString("F1", System.Globalization.CultureInfo.InvariantCulture),
                            sc.TriageTier,
                            migWire,
                            CsvCell(sys?.Name ?? ""),
                            a.LastSeenAt.ToString("O")));
                    }
                    return 0;
                }
                if (rows.Count == 0) { Console.WriteLine("(no inventory entries)"); return 0; }
                foreach (var (a, _, sc) in rows)
                {
                    Console.WriteLine($"{a.Id}  T{sc.TriageTier} ({sc.Priority:F1})  {a.PqcStatus.WireName(),-12}  {a.AlgorithmName,-20}  {a.Name}");
                }
                return 0;
            }
            case "show":
            {
                var idStr = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("asset id required");
                if (!Guid.TryParse(idStr, out var id)) throw new InvalidOperationException($"invalid uuid: {idStr}");
                var asset = inv.FirstOrDefault(a => a.Id == id) ?? throw new InvalidOperationException($"no inventory entry with id {id}");
                Console.WriteLine(JsonSerializer.Serialize(asset, BoabJson.Options));
                return 0;
            }
            case "edit":
            {
                var idStr = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("asset id required");
                if (!Guid.TryParse(idStr, out var id)) throw new InvalidOperationException($"invalid uuid: {idStr}");
                var asset = inv.FirstOrDefault(a => a.Id == id) ?? throw new InvalidOperationException($"no inventory entry with id {id}");
                if (GetOption(rest, "--notes") is { } n) asset.Notes = n.Length == 0 ? null : n;
                if ((GetOption(rest, "--status") ?? GetOption(rest, "--migration-status")) is { } ms)
                    asset.MigrationStatus = EnumParsing.ParseMigrationStatus(ms) ?? throw new InvalidOperationException($"unknown migration_status: {ms}");
                if (HasFlag(rest, "--clear-system"))
                    asset.SystemId = null;
                else if (GetOption(rest, "--system") is { } sn)
                    asset.SystemId = BoabWorkspace.ResolveSystem(systems, sn)?.Id ?? throw new InvalidOperationException($"system not found: {sn}");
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
                Console.WriteLine($"updated asset {asset.Id}");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown inventory subcommand: {sub}");
        }
    }

    private static async Task<int> CmdScanAsync(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab scan <codebase|tls|certs|host|kms|run|import>");
        var ws = BoabWorkspace.Open(workspace);
        var cfg = BoabWorkspace.LoadConfig(ws);
        var systems = BoabWorkspace.LoadSystems(ws);
        var sub = args[0].ToLowerInvariant();
        var rest = args.Skip(1).ToList();
        if (sub == "run") return await CmdScanRunAsync(ws, cfg, rest);

        var sysName = GetOption(rest, "--system");
        Guid? sysId = null;
        if (!string.IsNullOrWhiteSpace(sysName))
        {
            var sys = BoabWorkspace.ResolveSystem(systems, sysName)
                ?? throw new InvalidOperationException($"unknown system: {sysName}");
            sysId = sys.Id;
        }

        switch (sub)
        {
            case "codebase":
            {
                var path = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("missing path");
                var scan = CodebaseScanner.ScanDirectory(path, GetOption(rest, "--name"), GetMultiOption(rest, "--exclude"), GetMultiOption(rest, "--include"));
                Dedup.PromoteIntoWorkspace(ws, scan, sysId);
                Console.WriteLine($"scan {scan.Id} complete: {scan.Findings.Count} findings, inventory {BoabWorkspace.LoadInventory(ws).Count} entries");
                return ScanExit(scan);
            }
            case "tls":
            {
                var targets = new List<string>(Positionals(rest));
                if (GetOption(rest, "--targets-file") is { } tf) targets.AddRange(TlsScanner.ReadTargetsFile(tf));
                if (targets.Count == 0) throw new InvalidOperationException("no TLS targets specified; pass host:port or --targets-file");
                var opts = new TlsScanOptions
                {
                    RateLimit = GetOption(rest, "--rate-limit") ?? cfg.DefaultRateLimit,
                    TimeoutSeconds = GetNumber(rest, "--timeout-seconds", 1, TlsScanner.MaxTimeoutSeconds) ?? cfg.TlsTimeoutSeconds,
                    ProbeHsts = HasFlag(rest, "--probe-hsts"),
                    ProbePqc = HasFlag(rest, "--probe-pqc") || cfg.ProbePqc,
                    Exclude = new HashSet<string>(GetMultiOption(rest, "--exclude"), StringComparer.OrdinalIgnoreCase),
                    Name = GetOption(rest, "--name"),
                    AirGapped = cfg.AirGapped
                };
                var scans = await TlsScanner.ScanTargetsAsync(targets, opts);
                var exit = scans.Count == 0 ? 1 : 0;
                foreach (var sc in scans)
                {
                    Dedup.PromoteIntoWorkspace(ws, sc, sysId);
                    Console.WriteLine($"tls scan {sc.Id} target={sc.Target} status={sc.Status} findings={sc.Findings.Count}");
                    exit |= ScanExit(sc);
                }
                Console.WriteLine($"inventory now has {BoabWorkspace.LoadInventory(ws).Count} entries");
                return exit;
            }
            case "certs":
            {
                var path = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("missing certificates path");
                var scan = CertStoreScanner.ScanDirectory(path, GetOption(rest, "--password-file"), GetOption(rest, "--host"), GetOption(rest, "--name"));
                Dedup.PromoteIntoWorkspace(ws, scan, sysId);
                Console.WriteLine($"cert scan {scan.Id} complete: {scan.Findings.Count} findings, inventory {BoabWorkspace.LoadInventory(ws).Count} entries");
                return ScanExit(scan);
            }
            case "host":
            {
                var root = Positionals(rest).FirstOrDefault() ?? "/";
                var scan = HostScanner.ScanHost(root, GetOption(rest, "--host"), GetOption(rest, "--name"), HasFlag(rest, "--skip-user-keys"));
                Dedup.PromoteIntoWorkspace(ws, scan, sysId);
                Console.WriteLine($"host scan {scan.Id} complete: {scan.Findings.Count} findings, inventory {BoabWorkspace.LoadInventory(ws).Count} entries");
                return ScanExit(scan);
            }
            case "kms":
            {
                var files = Positionals(rest);
                if (files.Count == 0) throw new InvalidOperationException("missing KMS export JSON file(s)");
                var scan = KmsScanner.ScanFiles(files, GetOption(rest, "--provider"), GetOption(rest, "--name"));
                Dedup.PromoteIntoWorkspace(ws, scan, sysId);
                Console.WriteLine($"kms scan {scan.Id} complete: {scan.Findings.Count} findings, inventory {BoabWorkspace.LoadInventory(ws).Count} entries");
                return ScanExit(scan);
            }
            case "import":
            {
                var files = Positionals(rest);
                if (files.Count == 0) throw new InvalidOperationException("missing scan JSON file(s) to import");
                foreach (var f in files)
                {
                    var scan = JsonSerializer.Deserialize<Scan>(File.ReadAllText(f), BoabJson.Options)
                        ?? throw new InvalidOperationException($"invalid scan JSON: {f}");
                    Dedup.PromoteIntoWorkspace(ws, scan, sysId, local: false);
                    Console.WriteLine($"imported scan {scan.Id} ({scan.Target})");
                }
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown scan subcommand: {sub}");
        }
    }

    private static int CmdSnapshot(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab snapshot <save|list|verify>");
        var ws = BoabWorkspace.Open(workspace);
        var sub = args[0].ToLowerInvariant();
        var rest = args.Skip(1).ToList();

        switch (sub)
        {
            case "save":
            {
                var label = Positionals(rest).FirstOrDefault();
                var snap = Snapshots.Save(ws, label, GetOption(rest, "--output", "-o"));
                Console.WriteLine($"saved snapshot '{snap.Label}' ({snap.Inventory.Count} assets, sha256={snap.ContentSha256[..16]})");
                return 0;
            }
            case "list":
            {
                var snaps = Snapshots.List(ws);
                if (snaps.Count == 0) { Console.WriteLine("(no snapshots)"); return 0; }
                foreach (var s in snaps)
                    Console.WriteLine($"{s.Label}  {s.CreatedAt:O}  {s.Inventory.Count} assets  sha256={s.ContentSha256[..16]}");
                return 0;
            }
            case "verify":
            {
                var target = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("snapshot label or path required");
                var snap = Snapshots.Load(ws, target);
                if (!Snapshots.Verify(snap))
                    throw new InvalidOperationException($"snapshot '{snap.Label}' integrity FAILED");
                Console.WriteLine($"snapshot '{snap.Label}' integrity OK");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown snapshot subcommand: {sub}");
        }
    }

    private static int CmdDiff(string workspace, List<string> args)
    {
        var pos = Positionals(args);
        if (pos.Count == 0) throw new InvalidOperationException("usage: boab diff <from> [to]");
        var ws = BoabWorkspace.Open(workspace);
        var fromSnap = Snapshots.Load(ws, pos[0]);
        var toInv = pos.Count > 1 ? Snapshots.Load(ws, pos[1]).Inventory : BoabWorkspace.LoadInventory(ws);
        var (added, removed, changed) = Snapshots.Diff(fromSnap.Inventory, toInv);

        Console.WriteLine($"Diff against '{fromSnap.Label}': +{added.Count} added, -{removed.Count} removed, ~{changed.Count} changed");
        foreach (var a in added) Console.WriteLine($"  + {a.Name} ({a.AlgorithmName}, {a.PqcStatus.WireName()})");
        foreach (var r in removed) Console.WriteLine($"  - {r.Name} ({r.AlgorithmName})");
        foreach (var (b, a) in changed)
        {
            var note = Snapshots.IsRegression(b, a) ? " [REGRESSION]"
                : Snapshots.ProbeMissing(b, a) ? " [post-quantum probe not repeated]" : "";
            Console.WriteLine($"  ~ {a.Name}: {b.PqcStatus.WireName()} -> {a.PqcStatus.WireName()}{note}");
        }

        if (HasFlag(args, "--fail-on-regression") &&
            (added.Any(a => Snapshots.IsExposed(a.PqcStatus)) || changed.Any(c => Snapshots.IsRegression(c.Before, c.After))))
            return 1;
        return 0;
    }

    private static int CmdPlan(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab plan <generate|list|show|regenerate>");
        var ws = BoabWorkspace.Open(workspace);
        var sub = args[0].ToLowerInvariant();
        var rest = args.Skip(1).ToList();

        switch (sub)
        {
            case "generate":
            {
                var mStr = GetOption(rest, "--milestone") ?? throw new InvalidOperationException("--milestone is required (2026, 2028, or 2030)");
                var m = EnumParsing.ParseMilestone(mStr) ?? throw new InvalidOperationException("milestone must be one of 2026, 2028, 2030");
                var plan = Plans.Generate(ws, m, GetOption(rest, "--name"));
                Console.WriteLine($"plan {plan.Id} generated for {m.Year()}: {plan.Items.Count} items");
                return 0;
            }
            case "list":
            {
                var plans = BoabWorkspace.ListPlans(ws);
                if (plans.Count == 0) { Console.WriteLine("(no transition plans)"); return 0; }
                foreach (var p in plans)
                    Console.WriteLine($"{p.Id}  {p.Milestone.Year()}  {p.Items.Count} items  {p.Name}");
                return 0;
            }
            case "show":
            {
                var idStr = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("plan id required");
                if (!Guid.TryParse(idStr, out var id)) throw new InvalidOperationException($"invalid uuid: {idStr}");
                var plan = BoabWorkspace.LoadPlan(ws, id);
                var fmt = (GetOption(rest, "--format") ?? "json").ToLowerInvariant();
                if (fmt == "json")
                {
                    Console.WriteLine(JsonSerializer.Serialize(plan, BoabJson.Options));
                    return 0;
                }
                if (fmt == "csv")
                {
                    Console.WriteLine("item_id,asset_id,asset_name,algorithm,triage_tier,priority,status,target_date,assignee,target_action,notes");
                    foreach (var item in plan.Items)
                    {
                        var date = item.TargetDate?.ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture) ?? "";
                        var itemStatusWire = item.Status switch
                        {
                            PlanItemStatus.Pending => "pending",
                            PlanItemStatus.InProgress => "in_progress",
                            PlanItemStatus.Complete => "complete",
                            PlanItemStatus.Deferred => "deferred",
                            PlanItemStatus.NotApplicable => "not_applicable",
                            _ => "pending"
                        };
                        Console.WriteLine(string.Join(",",
                            item.Id,
                            item.CryptoAssetId,
                            CsvCell(item.AssetName),
                            CsvCell(item.AlgorithmName),
                            item.TriageTier,
                            item.Priority.ToString("F1", System.Globalization.CultureInfo.InvariantCulture),
                            itemStatusWire,
                            date,
                            CsvCell(item.Assignee ?? ""),
                            CsvCell(item.TargetAction),
                            CsvCell(item.Notes ?? "")));
                    }
                    return 0;
                }
                throw new InvalidOperationException($"unknown plan show format: {fmt} (expected json or csv)");
            }
            case "regenerate":
            {
                var idStr = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("plan id required");
                if (!Guid.TryParse(idStr, out var id)) throw new InvalidOperationException($"invalid uuid: {idStr}");
                var plan = Plans.Regenerate(ws, id);
                Console.WriteLine($"plan {plan.Id} regenerated: {plan.Items.Count} items");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown plan subcommand: {sub}");
        }
    }

    private static int CmdVendor(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab vendor <list|add|search>");
        var ws = BoabWorkspace.Open(workspace);
        var sub = args[0].ToLowerInvariant();
        var rest = args.Skip(1).ToList();

        switch (sub)
        {
            case "list":
            {
                var reg = VendorRegistry.LoadMerged(ws);
                var fmt = (GetOption(rest, "--format") ?? "table").ToLowerInvariant();
                if (fmt == "json")
                {
                    Console.WriteLine(JsonSerializer.Serialize(reg.Entries, BoabJson.Options));
                    return 0;
                }
                if (fmt == "csv")
                {
                    Console.WriteLine("vendor,product,pqc_status,target_date,source_url,source_note");
                    foreach (var e in reg.Entries)
                        Console.WriteLine(string.Join(",", CsvCell(e.Vendor), CsvCell(e.Product), e.PqcStatus, CsvCell(e.TargetDate ?? ""), CsvCell(e.SourceUrl ?? ""), CsvCell(e.SourceNote ?? "")));
                    return 0;
                }
                if (fmt != "table") throw new InvalidOperationException($"unknown list format: {fmt} (expected table, json, or csv)");
                foreach (var e in reg.Entries)
                    Console.WriteLine($"{e.Vendor,-24}  {e.Product,-30}  {e.PqcStatus,-12}  {e.TargetDate ?? "-"}");
                return 0;
            }
            case "search":
            {
                var term = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("search term required");
                var reg = VendorRegistry.LoadMerged(ws);
                var hits = reg.Entries.Where(e =>
                    e.Vendor.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    e.Product.Contains(term, StringComparison.OrdinalIgnoreCase) ||
                    (e.SourceNote?.Contains(term, StringComparison.OrdinalIgnoreCase) ?? false)).ToList();
                var fmt = (GetOption(rest, "--format") ?? "table").ToLowerInvariant();
                if (fmt == "json")
                {
                    Console.WriteLine(JsonSerializer.Serialize(hits, BoabJson.Options));
                    return 0;
                }
                if (fmt == "csv")
                {
                    Console.WriteLine("vendor,product,pqc_status,target_date,source_url,source_note");
                    foreach (var e in hits)
                        Console.WriteLine(string.Join(",", CsvCell(e.Vendor), CsvCell(e.Product), e.PqcStatus, CsvCell(e.TargetDate ?? ""), CsvCell(e.SourceUrl ?? ""), CsvCell(e.SourceNote ?? "")));
                    return 0;
                }
                if (fmt != "table") throw new InvalidOperationException($"unknown list format: {fmt} (expected table, json, or csv)");
                if (hits.Count == 0) { Console.WriteLine($"(no matches for {term})"); return 0; }
                foreach (var e in hits)
                    Console.WriteLine($"{e.Vendor,-24}  {e.Product,-30}  {e.PqcStatus,-12}  {e.TargetDate ?? "-"}");
                return 0;
            }
            case "add":
            {
                var vendor = GetOption(rest, "--vendor") ?? throw new InvalidOperationException("--vendor is required");
                var product = GetOption(rest, "--product") ?? throw new InvalidOperationException("--product is required");
                var status = GetOption(rest, "--pqc-status") ?? throw new InvalidOperationException("--pqc-status is required");
                if (EnumParsing.ParsePqcStatus(status) == null)
                    throw new InvalidOperationException($"unknown pqc_status: {status} (expected vulnerable|hybrid|resistant|symmetric_ok|unknown)");
                VendorRegistry.SaveOverride(ws, new VendorEntry
                {
                    Vendor = vendor,
                    Product = product,
                    PqcStatus = status.ToLowerInvariant(),
                    TargetDate = GetOption(rest, "--target-date"),
                    SourceUrl = GetOption(rest, "--source-url"),
                    SourceNote = GetOption(rest, "--source-note")
                });
                Console.WriteLine("vendor override saved");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown vendor subcommand: {sub}");
        }
    }

    private static int CmdReport(string workspace, List<string> args)
    {
        var ws = BoabWorkspace.Open(workspace);
        var format = (GetOption(args, "--format") ?? BoabWorkspace.LoadConfig(ws).DefaultFormat).ToLowerInvariant();
        var themeStr = GetOption(args, "--theme") ?? "auto";
        var title = GetOption(args, "--title");
        var browser = GetOption(args, "--browser");
        var output = GetOption(args, "--output", "-o");
        // Check push settings before writing anything, so a bad option fails fast.
        CbomPush? push = null;
        if (HasFlag(args, "--push"))
        {
            if (format != "cbom") throw new InvalidOperationException("--push requires --format cbom");
            push = PushRequest(args);
        }

        HtmlTheme theme;
        if (format is "html" or "pdf")
            theme = HtmlThemes.Parse(themeStr);
        else if (!themeStr.Equals("auto", StringComparison.OrdinalIgnoreCase))
            throw new InvalidOperationException("--theme is only supported with --format html or --format pdf");
        else
            theme = HtmlTheme.Auto;

        if (title != null && format != "pdf")
            throw new InvalidOperationException("--title is only supported with --format pdf");
        if (browser != null && format != "pdf")
            throw new InvalidOperationException("--browser is only supported with --format pdf");

        var defaultName = format switch
        {
            "json" => "report.json",
            "cbom" => "bom.cdx.json",
            "md" => "readiness.md",
            "html" => "readiness.html",
            "pdf" => "readiness.pdf",
            "sarif" => "boab.sarif.json",
            _ => throw new InvalidOperationException($"unknown report format: {format}")
        };
        var outPath = string.IsNullOrWhiteSpace(output) ? Path.Combine(ws.ReportsDir, defaultName) : Path.GetFullPath(output);

        using (BoabWorkspace.Lock(ws))
        {
            switch (format)
            {
                case "json": ReportWriters.WriteJson(ws, outPath); break;
                case "cbom": ReportWriters.WriteCbom(ws, outPath); break;
                case "md": ReportWriters.WriteMarkdown(ws, outPath); break;
                case "html": HtmlReport.Write(ws, outPath, theme); break;
                case "pdf": PdfReport.Write(ws, outPath, new PdfOptions { Theme = theme, Title = title, Browser = browser }); break;
                case "sarif": ReportWriters.WriteSarif(ws, outPath); break;
            }
        }
        Console.WriteLine($"wrote {format} report to {outPath}");
        if (push is not null) SendCbom(push, outPath);
        return 0;
    }

    private static int CmdPush(string workspace, List<string> args)
    {
        var push = PushRequest(args);
        SendCbom(push, GetOption(args, "--file", "-f") ?? Path.Combine(BoabWorkspace.Open(workspace).ReportsDir, "bom.cdx.json"));
        return 0;
    }

    private static void SendCbom(CbomPush push, string path)
    {
        var (bytes, specVersion) = CbomPush.LoadCbom(path);
        Console.WriteLine(push.Send(bytes, specVersion));
    }

    private static CbomPush PushRequest(List<string> args)
    {
        string? Setting(string option, string variable) => GetOption(args, option) ?? Environment.GetEnvironmentVariable(variable);
        return new CbomPush(Setting("--url", "BOAB_PUSH_URL"), Setting("--token", "BOAB_PUSH_TOKEN"), GetMultiOption(args, "--header"), Setting("--run-id", "BOAB_PUSH_RUN_ID"), HasFlag(args, "--insecure"))
        {
            ConnectTimeoutSeconds = GetNumber(args, "--connect-timeout-seconds", 1, 3600) ?? 10,
            TimeoutSeconds = GetNumber(args, "--push-timeout-seconds", 1, 86400) ?? 60,
            Retries = GetNumber(args, "--retries", 0, 100) ?? 3,
            RetryDelayMs = GetNumber(args, "--retry-delay-ms", 0, 3_600_000) ?? 1000
        };
    }

    // Argument helpers
    private static bool HasFlag(List<string> args, string flag) => args.Contains(flag);

    private static string? GetOption(List<string> args, string longName, string? shortName = null)
    {
        for (int i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if ((a == longName || (shortName != null && a == shortName)) && i + 1 < args.Count)
                return args[i + 1];
            if (a.StartsWith(longName + "=", StringComparison.Ordinal))
                return a[(longName.Length + 1)..];
        }
        return null;
    }

    private static List<string> GetMultiOption(List<string> args, string longName)
    {
        var list = new List<string>();
        for (int i = 0; i < args.Count; i++)
        {
            if (args[i] == longName && i + 1 < args.Count) list.Add(args[++i]);
            else if (args[i].StartsWith(longName + "=", StringComparison.Ordinal)) list.Add(args[i][(longName.Length + 1)..]);
        }
        return list;
    }

    private static readonly string[] PushOptions = ["--url", "--token", "--header", "--run-id", "--insecure!", "--connect-timeout-seconds", "--push-timeout-seconds", "--retries", "--retry-delay-ms"];

    /// <summary>Options each command accepts. "!" marks a flag that takes no value.</summary>
    private static readonly Dictionary<string, string[]> KnownOptions = new(StringComparer.Ordinal)
    {
        ["init"] = ["--force!", "--yes!"],
        ["quickstart"] = ["--endpoint", "--system", "--criticality"],
        ["status"] = ["--system", "--format", "--fail-on"],
        ["check"] = ["--guidance", "--profile", "--system", "--format", "--output", "-o", "--fail-on"],
        ["system add"] = ["--name", "--description", "--classification", "--criticality", "--lifetime-years", "--soci!"],
        ["system show"] = ["--format"],
        ["inventory list"] = ["--tier", "--pqc-status", "--system", "--unassigned!", "--algorithm", "--tag", "--broken-only!", "--expired!", "--expiring-within", "--valid-past-2030!", "--format"],
        ["inventory edit"] = ["--notes", "--status", "--migration-status", "--system", "--clear-system!", "--tag", "--remove-tag"],
        ["scan codebase"] = ["--name", "--include", "--exclude", "--system"],
        ["scan tls"] = ["--targets-file", "--rate-limit", "--timeout-seconds", "--exclude", "--name", "--system", "--probe-hsts!", "--probe-pqc!"],
        ["scan certs"] = ["--password-file", "--host", "--name", "--system"],
        ["scan host"] = ["--host", "--name", "--system", "--skip-user-keys!"],
        ["scan kms"] = ["--provider", "--name", "--system"],
        ["scan run"] = ["--file", "-f", "--target", "--dry-run!", "--snapshot", "--report!", "--theme"],
        ["scan import"] = ["--system"],
        ["target add"] = ["--name", "--kind", "--value", "--system", "--host", "--provider", "--password-file", "--targets-file", "--include", "--exclude", "--rate-limit", "--timeout-seconds", "--probe-hsts!", "--probe-pqc!", "--skip-user-keys!", "--file", "-f"],
        ["target list"] = ["--file", "-f", "--format"],
        ["target remove"] = ["--file", "-f"],
        ["snapshot save"] = ["--output", "-o"],
        ["diff"] = ["--fail-on-regression!"],
        ["plan generate"] = ["--milestone", "--name"],
        ["plan show"] = ["--format"],
        ["vendor list"] = ["--format"],
        ["vendor search"] = ["--format"],
        ["vendor add"] = ["--vendor", "--product", "--pqc-status", "--target-date", "--source-url", "--source-note"],
        ["report"] = ["--format", "--theme", "--title", "--browser", "--output", "-o", "--push!", .. PushOptions],
        ["push"] = ["--file", "-f", .. PushOptions]
    };

    /// <summary>Reject anything the command does not understand: a mistyped or unsupported option must not be silently ignored.</summary>
    private static void ValidateOptions(string cmd, List<string> args)
    {
        var path = args.Count > 0 && !KnownOptions.ContainsKey(cmd) ? $"{cmd} {args[0].ToLowerInvariant()}" : cmd;
        var known = KnownOptions.GetValueOrDefault(path) ?? [];
        for (int i = 0; i < args.Count; i++)
        {
            if (!args[i].StartsWith('-') || args[i] == "-") continue;
            var name = args[i].Split('=', 2)[0];
            if (known.Contains(name + "!") && name == args[i]) continue;
            if (!known.Contains(name))
                throw new InvalidOperationException($"unexpected option '{args[i]}' for `boab {path}` (run `boab --help`)");
            if (name != args[i]) continue;
            if (++i >= args.Count) throw new InvalidOperationException($"option '{name}' needs a value");
        }
    }

    private static int? GetNumber(List<string> args, string name, int min, int max)
    {
        if (GetOption(args, name) is not { } raw) return null;
        return int.TryParse(raw, out var n) && n >= min && n <= max
            ? n
            : throw new InvalidOperationException($"invalid value '{raw}' for {name} (expected {min} to {max})");
    }

    /// <summary>RFC 4180 CSV cell with formula-injection neutralisation.</summary>
    private static string CsvCell(string raw)
    {
        var value = raw;
        if (value.Length > 0 && value[0] is '=' or '+' or '-' or '@' or '\t' or '\r')
            value = "'" + value;
        return value.IndexOfAny([',', '"', '\n', '\r']) >= 0
            ? "\"" + value.Replace("\"", "\"\"") + "\""
            : value;
    }

    private static List<string> Positionals(List<string> args)
    {
        var result = new List<string>();
        var flagsWithNoValue = new HashSet<string>
        {
            "--force", "--yes", "--soci", "--probe-hsts", "--probe-pqc", "--skip-user-keys", "--dry-run", "--report", "--fail-on-regression",
            "--unassigned", "--broken-only", "--expired", "--valid-past-2030", "--clear-system"
        };
        for (int i = 0; i < args.Count; i++)
        {
            var a = args[i];
            if (a.StartsWith('-'))
            {
                if (!a.Contains('=') && !flagsWithNoValue.Contains(a)) i++;
                continue;
            }
            result.Add(a);
        }
        return result;
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
PQC readiness CLI for ASD-aligned transition planning (.NET 11 self-contained edition)

Usage: boab [OPTIONS] <COMMAND>

Commands:
  init        Initialise a Boab workspace in the current directory
  quickstart  One command to get started: init, scan, report, and status
  status      Show workspace posture summary (--format text|json|md, --fail-on)
  check       Check inventory against PQC guidance (nsa-pqc-2026, asd-pqc, nist-ir-8547)
  system      Manage business systems (add, list, show, delete)
  inventory   Manage deduplicated cryptographic inventory (list, show, edit)
  target      Save, list, or remove scan targets in boab.toml or .boab/targets.toml
  scan        Scan codebase, tls, certs, host, kms, run saved targets, or import scan JSONs
  snapshot    Save, list, and verify SHA-256 inventory snapshots
  diff        Compare a baseline snapshot against another snapshot or workspace
  plan        Generate, list, show, or regenerate ASD 2026/2028/2030 plans
  vendor      List, search, or add vendor PQC registry entries
  report      Export json, cbom, sarif, md, html, or styled pdf (--theme, --title, --browser)
  push        Send the CBOM to an HTTPS endpoint (--url, --token, --header)
  config      Get or set workspace configuration values

Options:
      --workspace <WORKSPACE>  Workspace root directory [default: .]
  -h, --help                   Print help
  -V, --version                Print version
""");
    }
}
