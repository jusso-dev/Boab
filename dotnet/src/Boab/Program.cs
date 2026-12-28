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
        if (force) BoabWorkspace.Init(workspace, force: true);
        else if (BoabWorkspace.InitOrOpen(workspace).Existed)
        {
            Console.WriteLine("workspace already initialised");
            return 0;
        }
        Console.WriteLine($"workspace initialised at {workspace}/.boab");
        return 0;
    }

    private static async Task<int> CmdQuickstartAsync(string workspace, List<string> args)
    {
        var profile = Guidance.ParseProfile(GetOption(args, "--guidance") ?? GetOption(args, "--profile") ?? "nsa-pqc-2026");
        var check = $"boab check --guidance {Guidance.Name(profile)}";
        var name = GetOption(args, "--system");
        // Checked before anything is created.
        if (name is not null && string.IsNullOrWhiteSpace(name)) throw new InvalidOperationException("system name must not be empty");
        TlsScanner.ActiveTargets(GetMultiOption(args, "--endpoint"), []);
        var system = new BoabSystem { Name = name ?? "", IsSoci = HasFlag(args, "--soci") };
        Apply(system, args);

        var (ws, existed) = BoabWorkspace.InitOrOpen(workspace);
        Console.WriteLine($"[1/4] workspace {(existed ? "found" : "initialised")} at {ws.BoabDir}");
        if (name is null) Console.WriteLine("[2/4] no --system given; findings stay unassigned (high-value ranking uses system criticality)");
        else
        {
            using var guard = BoabWorkspace.Lock(ws);
            var systems = BoabWorkspace.LoadSystems(ws);
            if (BoabWorkspace.ResolveSystem(systems, name) is { } known) Console.WriteLine($"[2/4] using system {known.Name} ({known.Id})");
            else
            {
                systems.Add(system);
                BoabWorkspace.SaveSystems(ws, systems);
                Console.WriteLine($"[2/4] added system {system.Name} ({system.Criticality.WireName()}, {system.Id})");
            }
        }

        // Relative to the workspace where possible, so a committed manifest works on other machines.
        string Portable(string path)
        {
            if (!Path.Exists(path)) throw new InvalidOperationException($"could not resolve {path}: not found");
            var full = BoabWorkspace.CanonicalPath(path);
            var relative = Path.GetRelativePath(ws.Root, full);
            return relative == ".." || relative.StartsWith(".." + Path.DirectorySeparatorChar) || Path.IsPathRooted(relative) ? full : relative;
        }
        var endpoints = GetMultiOption(args, "--endpoint");
        var hostRoot = GetOption(args, "--host-root");
        var path = Portable(Positionals(args).FirstOrDefault() ?? ws.Root);
        // Certificates before code: the code scan then reuses parsed certificates instead of recording
        // unparsed placeholders for the same files.
        var wanted = new List<ScanTarget> { new() { Name = "quickstart-certs", Kind = "certs", System = name, Path = path } };
        if (hostRoot is not null) wanted.Add(new ScanTarget { Name = "quickstart-host", Kind = "host", System = name, Root = Portable(hostRoot) });
        if (endpoints.Count > 0) wanted.Add(new ScanTarget { Name = "quickstart-tls", Kind = "tls", System = name, Endpoints = endpoints });
        wanted.Add(new ScanTarget { Name = "quickstart-code", Kind = "codebase", System = name, Path = path });
        foreach (var target in wanted) target.Validate();

        string manifest;
        using (BoabWorkspace.Lock(ws))
        {
            manifest = Targets.ManifestToEdit(ws, null);
            var others = (File.Exists(manifest) ? Targets.Load(manifest) : []).Where(t => !wanted.Any(w => w.Name.Equals(t.Name, StringComparison.OrdinalIgnoreCase)));
            List<ScanTarget> all = [.. wanted, .. others];
            Targets.Save(manifest, all);
            Console.WriteLine($"[3/4] saved {all.Count} target(s) to {manifest}; re-run any time with `boab scan run`");
        }

        var run = new List<string> { "--file", manifest, "--report" };
        if (Snapshots.List(ws).Count == 0) run.AddRange(["--snapshot", "baseline"]);
        var exit = await CmdScanRunAsync(ws, BoabWorkspace.LoadConfig(ws), run);

        Console.WriteLine($"\n[4/4] {Guidance.Heading(profile)} (top items per action; full list: {check} --limit 0)\n");
        using (BoabWorkspace.Lock(ws)) Console.Write(Guidance.RenderText(Guidance.Check(ws, Guidance.Name(profile)), 3));
        Console.WriteLine("\nNext steps:");
        if (name is null) Console.WriteLine("  - Register your crown-jewel system and re-run: boab quickstart --system \"Payments\" --criticality mission_critical");
        if (endpoints.Count == 0) Console.WriteLine("  - Add internet-facing TLS endpoints: boab quickstart --endpoint api.example.com:443");
        if (hostRoot is null) Console.WriteLine("  - Check SSH and OpenSSL config on a server: boab quickstart --host-root /");
        Console.WriteLine($"  - Open the executive report: {Path.Combine(ws.ReportsDir, "readiness.html")}");
        Console.WriteLine($"  - Gate CI on guidance gaps: {check} --fail-on high");
        return exit;
    }

    /// <summary>Every algorithm is in the inventory, but not every use of it is listed.</summary>
    private static void NoteOmitted(Scan scan)
    {
        if (scan.Config["omitted_findings"] is { } n)
            Console.Error.WriteLine($"note: {scan.Target}: {n} more use(s) of the algorithms found are not listed one by one; the inventory is complete");
    }

    /// <summary>1 for a scan that failed or could not read everything, after saying why.</summary>
    private static int ScanExit(Scan scan)
    {
        NoteOmitted(scan);
        if (scan.ErrorMessage == null && scan.Status == ScanStatus.Completed) return 0;
        Console.Error.WriteLine($"warning: {scan.Target}: {scan.ErrorMessage ?? "scan did not complete"}");
        return 1;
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
        var failOn = GetOption(args, "--fail-on") is { } text ? Guidance.ParseSeverity(text) : (Severity?)null;
        var format = (GetOption(args, "--format") ?? "text").ToLowerInvariant();
        var limit = GetNumber(args, "--limit", 0, int.MaxValue) ?? 5;
        var report = Guidance.Check(BoabWorkspace.Open(workspace), GetOption(args, "--guidance") ?? GetOption(args, "--profile") ?? "nsa-pqc-2026", GetOption(args, "--system"));
        var rendered = format switch
        {
            "json" => Guidance.RenderJson(report),
            "text" => Guidance.RenderText(report, limit),
            "md" or "markdown" => Guidance.RenderMarkdown(report, limit),
            _ => throw new InvalidOperationException($"unknown check format: {format} (expected text, json, or md)")
        };
        if (GetOption(args, "--output", "-o") is { Length: > 0 } output)
        {
            BoabWorkspace.WriteTextAtomic(Path.GetFullPath(output), rendered);
            Console.WriteLine($"wrote check report to {output}");
        }
        else Console.Write(rendered);
        return failOn is { } threshold && report.Worst >= threshold ? 1 : 0;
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
            var sys = BoabWorkspace.RequireSystem(systems, sysName);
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
        ["quickstart"] = ["--endpoint", "--host-root", "--system", "--classification", "--criticality", "--soci!", "--guidance", "--profile"],
        ["status"] = ["--system", "--format", "--fail-on"],
        ["check"] = ["--guidance", "--profile", "--system", "--format", "--limit", "--output", "-o", "--fail-on"],
        ["system add"] = ["--name", "--description", "--classification", "--criticality", "--lifetime-years", "--soci!"],
        ["system list"] = ["--format"],
        ["system show"] = ["--format"],
        ["system edit"] = ["--id", "--name", "--description", "--classification", "--criticality", "--lifetime-years", "--soci"],
        ["inventory list"] = ["--tier", "--pqc-status", "--status", "--asset-type", "--sort", "--system", "--unassigned!", "--algorithm", "--tag", "--broken-only!", "--expired!", "--expiring-within", "--valid-past-2030!", "--format"],
        ["inventory edit"] = ["--notes", "--status", "--migration-status", "--difficulty", "--classification", "--milestone", "--retention-year", "--system", "--clear-system!", "--tag", "--remove-tag"],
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
        ["snapshot list"] = ["--format"],
        ["diff"] = ["--format", "--fail-on-regression!"],
        ["plan generate"] = ["--milestone", "--name"],
        ["plan list"] = ["--format"],
        ["plan show"] = ["--format"],
        ["plan edit"] = ["--status", "--assignee", "--target-date", "--action", "--notes"],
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
  system      Manage business systems (add, list, show, edit, delete)
  inventory   Manage deduplicated cryptographic inventory (list, show, edit)
  target      Save, list, or remove scan targets in boab.toml or .boab/targets.toml
  scan        Scan codebase, tls, certs, host, kms, run saved targets, or import scan JSONs
  snapshot    Save, list, and verify SHA-256 inventory snapshots
  diff        Compare a baseline snapshot against another snapshot or workspace
  plan        Generate, list, show, edit, or regenerate ASD 2026/2028/2030 plans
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
