using System.Text.Json;
using Boab.Core;
using Boab.Models;
using Boab.Reports;
using Boab.Scanners;

namespace Boab;

/// <summary>`boab target` and `boab scan run`.</summary>
public static partial class Program
{
    private static int CmdTarget(string workspace, List<string> args)
    {
        if (args.Count == 0) throw new InvalidOperationException("usage: boab target <add|list|remove>");
        var ws = BoabWorkspace.Open(workspace);
        var rest = args.Skip(1).ToList();
        var file = GetOption(rest, "--file", "-f");
        switch (args[0].ToLowerInvariant())
        {
            case "add":
            {
                var name = GetOption(rest, "--name") ?? throw new InvalidOperationException("--name is required");
                var kind = ScanTarget.ParseKind(GetOption(rest, "--kind") ?? throw new InvalidOperationException("--kind is required"));
                var values = GetMultiOption(rest, "--value");
                if (kind is "codebase" or "certs" && values.Count != 1) throw new InvalidOperationException($"{kind} target requires exactly one --value <path>");
                if (kind == "host" && values.Count > 1) throw new InvalidOperationException("host target accepts at most one --value <root>");
                var target = new ScanTarget
                {
                    Name = name,
                    Kind = kind,
                    System = GetOption(rest, "--system"),
                    Path = kind is "codebase" or "certs" ? values[0] : null,
                    Root = kind == "host" ? values.FirstOrDefault() ?? "/" : null,
                    Endpoints = kind == "tls" ? values : [],
                    TargetsFile = GetOption(rest, "--targets-file"),
                    Files = kind == "kms" ? values : [],
                    Include = GetMultiOption(rest, "--include"),
                    Exclude = GetMultiOption(rest, "--exclude"),
                    Host = GetOption(rest, "--host"),
                    PasswordFile = GetOption(rest, "--password-file"),
                    Provider = GetOption(rest, "--provider"),
                    RateLimit = GetOption(rest, "--rate-limit"),
                    TimeoutSeconds = GetNumber(rest, "--timeout-seconds", 1, TlsScanner.MaxTimeoutSeconds),
                    ProbeHsts = HasFlag(rest, "--probe-hsts"),
                    ProbePqc = HasFlag(rest, "--probe-pqc"),
                    SkipUserKeys = HasFlag(rest, "--skip-user-keys")
                };
                target.Validate();
                var manifest = Targets.ManifestToEdit(ws, file);
                var targets = File.Exists(manifest) ? Targets.Load(manifest) : [];
                var at = targets.FindIndex(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase));
                if (at >= 0) targets[at] = target;
                else targets.Add(target);
                Targets.Save(manifest, targets);
                Console.WriteLine($"{(at >= 0 ? "updated" : "added")} target '{name}' in {manifest}");
                return 0;
            }
            case "list":
            {
                var format = (GetOption(rest, "--format") ?? "table").ToLowerInvariant();
                if (format is not ("table" or "json" or "csv")) throw new InvalidOperationException($"unknown list format: {format} (expected table, json, or csv)");
                var targets = Targets.FindManifest(ws, file) is { } manifest ? Targets.Load(manifest) : [];
                if (format == "json") Console.WriteLine(Targets.ToJson(targets).ToJsonString(BoabJson.Options));
                else if (format == "csv")
                {
                    Console.WriteLine("name,kind,target,system");
                    foreach (var t in targets) Console.WriteLine($"{CsvCell(t.Name)},{t.Kind},{CsvCell(t.Summary())},{CsvCell(t.System ?? "")}");
                }
                else if (targets.Count == 0) Console.WriteLine("(no scan targets configured)");
                else foreach (var t in targets) Console.WriteLine($"{t.Name}  ({t.Kind})  {t.Summary()}{(t.System is null ? "" : $"  [{t.System}]")}");
                return 0;
            }
            case "remove":
            {
                var name = Positionals(rest).FirstOrDefault() ?? throw new InvalidOperationException("target name required");
                var manifest = Targets.ManifestToEdit(ws, file);
                var targets = Targets.Load(manifest);
                if (targets.RemoveAll(t => t.Name.Equals(name, StringComparison.OrdinalIgnoreCase)) == 0)
                    throw new InvalidOperationException($"no scan target named '{name}'");
                Targets.Save(manifest, targets);
                Targets.RecordOutcomes(ws, manifest, targets, DateTimeOffset.UtcNow, []);
                Console.WriteLine($"removed target '{name}' from {manifest}");
                return 0;
            }
            default:
                throw new InvalidOperationException($"unknown target subcommand: {args[0]}");
        }
    }

    private static async Task<int> CmdScanRunAsync(BoabWorkspace ws, BoabConfig cfg, List<string> args)
    {
        var themeName = (GetOption(args, "--theme") ?? "auto").Trim().ToLowerInvariant();
        var theme = HtmlThemes.Parse(themeName);
        var report = HasFlag(args, "--report");
        var snapshot = GetOption(args, "--snapshot");
        if (snapshot is not null) Snapshots.ValidateLabel(snapshot);
        var manifest = Targets.FindManifest(ws, GetOption(args, "--file", "-f"))
            ?? throw new InvalidOperationException("no target manifest found; add targets with `boab target add ...` or create boab.toml");
        var configured = Targets.Load(manifest);
        var selected = configured;
        if (GetOption(args, "--target") is { } only)
        {
            selected = configured.Where(t => t.Name.Equals(only, StringComparison.OrdinalIgnoreCase)).ToList();
            if (selected.Count == 0) throw new InvalidOperationException($"no target named '{only}' in {manifest}");
        }
        if (selected.Count == 0) throw new InvalidOperationException($"no targets configured in {manifest} (add one with `boab target add`)");
        if (HasFlag(args, "--dry-run")) return DryRun(ws, cfg, manifest, selected, snapshot, report ? themeName : null);

        var startedAt = DateTimeOffset.UtcNow;
        var before = BoabWorkspace.LoadInventory(ws).Count;
        var outcomes = new List<(string, bool)>();
        var failed = 0;
        foreach (var target in selected)
        {
            // A scan that was stored but incomplete already counts against coverage through its record.
            var stored = false;
            string? problem = null;
            var findings = 0;
            try
            {
                var system = target.System is null ? null : ResolveTargetSystem(ws, target.System);
                var scans = await ScanTargetAsync(ws, cfg, manifest, target);
                if (scans.Count == 0) throw new InvalidOperationException("no endpoints assessed");
                foreach (var scan in scans)
                {
                    findings += scan.Findings.Count;
                    Dedup.PromoteIntoWorkspace(ws, scan, system?.Id);
                }
                stored = true;
                var unreachable = scans.Count(s => s.Status != ScanStatus.Completed);
                problem = unreachable > 0 ? $"{unreachable} endpoint(s) failed" : scans.Select(s => s.ErrorMessage).FirstOrDefault(e => !string.IsNullOrEmpty(e));
            }
            catch (Exception ex) when (ex is InvalidOperationException or IOException or UnauthorizedAccessException) { problem = ex.Message; }
            outcomes.Add((target.Name, stored));
            if (problem is null) Console.WriteLine($"[ok] {target.Name} ({target.Kind}): {findings} finding(s)");
            else
            {
                failed++;
                Console.Error.WriteLine($"[fail] {target.Name} ({target.Kind}): {problem}");
            }
        }

        using var guard = BoabWorkspace.Lock(ws);
        Targets.RecordOutcomes(ws, manifest, configured, startedAt, outcomes);
        var after = BoabWorkspace.LoadInventory(ws).Count;
        Console.WriteLine($"run complete: {selected.Count - failed} succeeded, {failed} failed; inventory {after} entries (+{Math.Max(0, after - before)} new)");
        if (snapshot is not null)
        {
            var saved = Snapshots.Save(ws, snapshot);
            Console.WriteLine($"saved snapshot '{saved.Label}' to {Path.Combine(ws.SnapshotsDir, saved.Label + ".json")} (sha256: {saved.ContentSha256[..12]})");
        }
        if (report)
        {
            ReportWriters.WriteJson(ws, Path.Combine(ws.ReportsDir, "report.json"));
            ReportWriters.WriteCbom(ws, Path.Combine(ws.ReportsDir, "bom.cdx.json"));
            ReportWriters.WriteSarif(ws, Path.Combine(ws.ReportsDir, "boab.sarif.json"));
            ReportWriters.WriteMarkdown(ws, Path.Combine(ws.ReportsDir, "readiness.md"));
            HtmlReport.Write(ws, Path.Combine(ws.ReportsDir, "readiness.html"), theme);
            Console.WriteLine($"wrote json, cbom, sarif, md and html reports to {ws.ReportsDir}");
        }
        return failed > 0 ? 1 : 0;
    }

    private static BoabSystem ResolveTargetSystem(BoabWorkspace ws, string name) =>
        BoabWorkspace.ResolveSystem(BoabWorkspace.LoadSystems(ws), name) ?? throw new InvalidOperationException($"unknown system: {name}");

    private static async Task<List<Scan>> ScanTargetAsync(BoabWorkspace ws, BoabConfig cfg, string manifest, ScanTarget target)
    {
        string Resolve(string path) => Targets.ResolvePath(ws, manifest, path);
        switch (target.Kind)
        {
            case "codebase": return [CodebaseScanner.ScanDirectory(Resolve(target.Path!), target.Name, target.Exclude, target.Include)];
            case "certs": return [CertStoreScanner.ScanDirectory(Resolve(target.Path!), target.PasswordFile is null ? null : Resolve(target.PasswordFile), target.Host, target.Name)];
            case "host": return [HostScanner.ScanHost(Resolve(target.Root ?? target.Path!), target.Host, target.Name, target.SkipUserKeys)];
            case "kms": return [KmsScanner.ScanFiles(target.Files.Select(Resolve), target.Provider, target.Name)];
            default:
                var endpoints = target.TargetsFile is null ? target.Endpoints : [.. target.Endpoints, .. TlsScanner.ReadTargetsFile(Resolve(target.TargetsFile))];
                return await TlsScanner.ScanTargetsAsync(endpoints, new TlsScanOptions
                {
                    RateLimit = target.RateLimit ?? cfg.DefaultRateLimit,
                    TimeoutSeconds = (int)Math.Min(target.TimeoutSeconds ?? cfg.TlsTimeoutSeconds, int.MaxValue),
                    ProbeHsts = target.ProbeHsts,
                    ProbePqc = target.ProbePqc || cfg.ProbePqc,
                    Exclude = new HashSet<string>(target.Exclude, StringComparer.OrdinalIgnoreCase),
                    Name = target.Name,
                    AirGapped = cfg.AirGapped
                });
        }
    }

    /// <summary>Check every target without scanning or touching the network.</summary>
    private static int DryRun(BoabWorkspace ws, BoabConfig cfg, string manifest, List<ScanTarget> selected, string? snapshot, string? reportTheme)
    {
        Console.WriteLine($"dry run: manifest {manifest} ({selected.Count} target(s), air_gapped = {(cfg.AirGapped ? "true" : "false")})");
        int errors = 0, network = 0;
        foreach (var target in selected)
        {
            var issues = new List<string>();
            string Check(string what, string path)
            {
                var resolved = Targets.ResolvePath(ws, manifest, path);
                if (!Path.Exists(resolved)) issues.Add($"{what} does not exist: {resolved}");
                return resolved;
            }
            if (target.System is not null)
            {
                try { ResolveTargetSystem(ws, target.System); }
                catch (InvalidOperationException ex) { issues.Add(ex.Message); }
            }
            string detail;
            switch (target.Kind)
            {
                case "codebase" or "certs":
                    detail = $"offline, path {Check("path", target.Path!)}";
                    if (target.Kind == "certs" && target.PasswordFile is not null) Check("password file", target.PasswordFile);
                    break;
                case "host":
                    detail = $"offline, root {Check("root", target.Root ?? target.Path!)}";
                    break;
                case "kms":
                    if (target.Provider is not null && target.Provider.ToLowerInvariant() is not ("aws" or "azure" or "gcp" or "google"))
                        issues.Add($"unknown provider: {target.Provider} (expected aws, azure or gcp)");
                    foreach (var file in target.Files) Check("file", file);
                    detail = $"offline, {target.Files.Count} file(s)";
                    break;
                default:
                {
                    network++;
                    if (target.ProbeHsts && cfg.AirGapped) issues.Add("--probe-hsts is forbidden while scanner.air_gapped = true");
                    var rate = target.RateLimit ?? cfg.DefaultRateLimit;
                    if (TlsScanner.ParseRateLimit(rate) is null) issues.Add($"invalid rate limit: {rate}");
                    var timeout = target.TimeoutSeconds ?? cfg.TlsTimeoutSeconds;
                    if (timeout is < 1 or > TlsScanner.MaxTimeoutSeconds) issues.Add($"timeout_seconds must be between 1 and {TlsScanner.MaxTimeoutSeconds}");
                    var endpoints = target.Endpoints.ToList();
                    if (target.TargetsFile is not null)
                    {
                        try { endpoints.AddRange(TlsScanner.ReadTargetsFile(Targets.ResolvePath(ws, manifest, target.TargetsFile))); }
                        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException) { issues.Add(ex.Message); }
                    }
                    var active = TlsScanner.ActiveTargets(endpoints, new HashSet<string>(target.Exclude, StringComparer.OrdinalIgnoreCase)).Count;
                    if (active == 0 && issues.Count == 0) issues.Add("no active TLS endpoints after excludes");
                    detail = $"network: TLS, {active} endpoint(s), rate {rate}, timeout {timeout}s";
                    break;
                }
            }
            if (issues.Count == 0) Console.WriteLine($"  [ok] {target.Name} ({target.Kind}): {detail}{(target.System is null ? "" : $", system '{target.System}'")}");
            else
            {
                errors++;
                Console.Error.WriteLine($"  [error] {target.Name} ({target.Kind}): {string.Join("; ", issues)}");
            }
        }
        if (snapshot is not null) Console.WriteLine($"  [plan] would save snapshot '{snapshot}'");
        if (reportTheme is not null) Console.WriteLine($"  [plan] would write json, cbom, sarif, md and html reports (theme {reportTheme}) to {ws.ReportsDir}");
        Console.WriteLine($"dry run summary: {selected.Count - errors} valid, {errors} invalid, {network} network target(s) (no scans executed)");
        return errors > 0 ? 1 : 0;
    }
}
