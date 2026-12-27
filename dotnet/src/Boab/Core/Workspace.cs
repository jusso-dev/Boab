using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Boab.Models;

namespace Boab.Core;

public sealed class BoabWorkspace
{
    public string Root { get; }
    public string BoabDir => Path.Combine(Root, ".boab");
    public string ConfigPath => Path.Combine(BoabDir, "config.toml");
    public string SystemsPath => Path.Combine(BoabDir, "systems.json");
    public string InventoryPath => Path.Combine(BoabDir, "inventory.json");
    public string ObservationsPath => Path.Combine(BoabDir, "observations.json");
    public string PendingPath => Path.Combine(BoabDir, "pending.json");
    public string CollectorIdPath => Path.Combine(BoabDir, "collector-id.json");
    public string LockPath => Path.Combine(Root, ".boab.lock");
    public string VendorOverridesPath => Path.Combine(BoabDir, "vendor-overrides.json");
    public string ScansDir => Path.Combine(BoabDir, "scans");
    public string PlansDir => Path.Combine(BoabDir, "plans");
    public string SnapshotsDir => Path.Combine(BoabDir, "snapshots");
    public string ReportsDir => Path.Combine(BoabDir, "reports");

    private BoabWorkspace(string root) => Root = CanonicalPath(root);

    /// <summary>Resolve full path and recursively follow symlinks in every ancestor component with cycle protection, preserving filesystem roots (including Windows drive roots such as `C:\`).</summary>
    public static string CanonicalPath(string path) => CanonicalPathInternal(path, 0);

    private static string CanonicalPathInternal(string path, int depth)
    {
        const int MaxLinkDepth = 40;
        var full = Path.GetFullPath(path);
        var root = Path.GetPathRoot(full);
        if (string.IsNullOrEmpty(root)) return full;
        var rest = full[root.Length..];
        var parts = rest.Split(new[] { Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar }, StringSplitOptions.RemoveEmptyEntries);
        var current = root;
        foreach (var part in parts)
        {
            current = Path.Combine(current, part);
            if (depth >= MaxLinkDepth) continue;
            try
            {
                FileSystemInfo? target = null;
                if (Directory.Exists(current))
                    target = Directory.ResolveLinkTarget(current, returnFinalTarget: true);
                else if (File.Exists(current))
                    target = File.ResolveLinkTarget(current, returnFinalTarget: true);

                if (target != null)
                {
                    var resolved = target.FullName;
                    if (!string.Equals(resolved, current, StringComparison.Ordinal))
                        current = CanonicalPathInternal(resolved, depth + 1);
                }
            }
            catch
            {
                // Keep best-effort full path if a segment cannot be queried.
            }
        }

        var currentRoot = Path.GetPathRoot(current);
        if (!string.IsNullOrEmpty(currentRoot) && string.Equals(current, currentRoot, StringComparison.Ordinal))
            return current;
        var trimmed = current.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (!string.IsNullOrEmpty(currentRoot) && trimmed.Length < currentRoot.Length)
            return currentRoot;
        return trimmed.Length > 0 ? trimmed : root;
    }

    /// <summary>Create a workspace, or open the one that is there.</summary>
    public static (BoabWorkspace Workspace, bool Existed) InitOrOpen(string root)
    {
        // A mistyped path must not create a folder.
        if (!Directory.Exists(root)) throw new InvalidOperationException($"could not resolve workspace path {root}: not found");
        var ws = new BoabWorkspace(Path.GetFullPath(root));
        var existed = Directory.Exists(ws.BoabDir);
        if (existed && !File.Exists(ws.ConfigPath))
            throw new InvalidOperationException($"{ws.BoabDir} exists but is malformed (no config.toml). Use `boab init --force --yes` to recreate.");
        return (Init(root), existed);
    }

    public static BoabWorkspace Init(string root, bool force = false)
    {
        var full = Path.GetFullPath(root);
        Directory.CreateDirectory(full);
        var ws = new BoabWorkspace(full);
        if (Directory.Exists(ws.BoabDir))
        {
            if (force)
            {
                Directory.Delete(ws.BoabDir, true);
            }
            else
            {
                EnsureDirs(ws);
                return ws;
            }
        }
        EnsureDirs(ws);
        SaveConfig(ws, new BoabConfig());
        SaveSystems(ws, new List<BoabSystem>());
        SaveInventory(ws, new List<CryptoAsset>());
        WriteBytesAtomic(ws.VendorOverridesPath, "{\"entries\":[]}\n"u8.ToArray());
        return ws;
    }

    public static BoabWorkspace Open(string root)
    {
        var full = Path.GetFullPath(root);
        if (!Directory.Exists(full))
            throw new InvalidOperationException($"could not resolve workspace path {root}");
        var ws = new BoabWorkspace(full);
        if (!Directory.Exists(ws.BoabDir))
            throw new InvalidOperationException($"not a Boab workspace: {ws.BoabDir} does not exist (run `boab init` first)");
        EnsureDirs(ws);
        return ws;
    }

    private static void EnsureDirs(BoabWorkspace ws)
    {
        Directory.CreateDirectory(ws.BoabDir);
        Directory.CreateDirectory(ws.ScansDir);
        Directory.CreateDirectory(ws.PlansDir);
        Directory.CreateDirectory(ws.SnapshotsDir);
        Directory.CreateDirectory(ws.ReportsDir);
    }

    public static void WriteBytesAtomic(string path, byte[] bytes)
    {
        var dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        var tmp = $"{path}.boab-tmp-{Guid.NewGuid():N}";
        try
        {
            using (var stream = new FileStream(tmp, PrivateFile(FileMode.CreateNew, FileAccess.Write)))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            if (File.Exists(tmp)) File.Delete(tmp);
            throw;
        }
    }

    /// <summary>Workspace files describe weak spots, so only the owner may read them.</summary>
    private static FileStreamOptions PrivateFile(FileMode mode, FileAccess access)
    {
        var options = new FileStreamOptions { Mode = mode, Access = access, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        return options;
    }

    /// <summary>
    /// Take the lock file shared with the Rust and PowerShell editions, then finish any commit
    /// another process left half done. Not re-entrant: hold at most one per workspace.
    /// </summary>
    public static IDisposable Lock(BoabWorkspace ws)
    {
        var path = ws.LockPath;
        while (true)
        {
            FileStream guard;
            try
            {
                guard = new FileStream(path, PrivateFile(FileMode.OpenOrCreate, FileAccess.ReadWrite));
            }
            catch (IOException ex) when (IsHeldElsewhere(ex))
            {
                Thread.Sleep(25);
                continue;
            }
            try
            {
                Recover(ws);
                return guard;
            }
            catch
            {
                guard.Dispose();
                throw;
            }
        }
    }

    // ERROR_SHARING_VIOLATION on Windows; EWOULDBLOCK from flock on Linux (11) and macOS (35).
    private static bool IsHeldElsewhere(IOException ex) =>
        OperatingSystem.IsWindows() ? (ex.HResult & 0xFFFF) == 32 : ex.HResult is 11 or 35;

    /// <summary>
    /// Commit a scan with its inventory and observations. The journal is written first, so any
    /// edition can replay a commit that was interrupted. Call with the workspace lock held.
    /// </summary>
    internal static void CommitScan(BoabWorkspace ws, Scan scan, List<CryptoAsset> inventory, object observations)
    {
        WriteTextAtomic(ws.PendingPath, CanonicalJson.Of(new { scan, inventory, observations }));
        Recover(ws);
    }

    private static void Recover(BoabWorkspace ws)
    {
        var pending = ws.PendingPath;
        if (!File.Exists(pending)) return;
        var journal = JsonNode.Parse(File.ReadAllText(pending)) as JsonObject;
        if (journal?["scan"] is not JsonObject scan || journal["inventory"] is not JsonArray inventory ||
            journal["observations"] is not JsonObject observations || !Guid.TryParse(scan["id"]?.ToString(), out var id))
            throw new InvalidOperationException($"invalid commit journal: {pending}");
        void Publish(string path, JsonNode node) => WriteTextAtomic(path, CanonicalJson.Pretty(node));
        Publish(Path.Combine(ws.ScansDir, $"{id}.json"), scan);
        // The Rust edition rebuilds a missing summary from the scan.
        var summary = Path.Combine(ws.BoabDir, "scan-summaries", $"{id}.json");
        if (File.Exists(summary)) File.Delete(summary);
        Publish(ws.InventoryPath, inventory);
        Publish(ws.ObservationsPath, observations);
        File.Delete(pending);
    }

    public static void WriteTextAtomic(string path, string text) =>
        WriteBytesAtomic(path, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(text));

    /// <summary>
    /// Text written by a person or another tool: UTF-8, or UTF-16 with a byte order mark, which is what `>`
    /// writes in Windows PowerShell. The mark is removed.
    /// </summary>
    public static string ReadText(string path)
    {
        var bytes = File.ReadAllBytes(path);
        if (bytes is [0xFF, 0xFE, ..]) return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        if (bytes is [0xFE, 0xFF, ..]) return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        try
        {
            var text = new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes);
            return text.StartsWith('\uFEFF') ? text[1..] : text;
        }
        catch (DecoderFallbackException) { throw new InvalidOperationException($"{path} is not valid UTF-8 or UTF-16 text"); }
    }

    public static BoabConfig LoadConfig(BoabWorkspace ws)
    {
        var cfg = new BoabConfig();
        if (!File.Exists(ws.ConfigPath)) return cfg;
        Dictionary<string, object> document;
        var text = ReadText(ws.ConfigPath);
        try { document = Toml.Parse(text); }
        catch (InvalidOperationException ex) { throw new InvalidOperationException($"parse TOML from {ws.ConfigPath}: {ex.Message}"); }

        T Read<T>(string section, string key, T fallback)
        {
            var table = section.Length == 0 ? document : document.GetValueOrDefault(section) switch
            {
                null => [],
                Dictionary<string, object> settings => settings,
                _ => throw new InvalidOperationException($"parse TOML from {ws.ConfigPath}: `{section}` must be a table")
            };
            return table.GetValueOrDefault(key) switch
            {
                null => fallback,
                T value => value,
                long whole when fallback is double => (T)(object)(double)whole,
                _ => throw new InvalidOperationException($"parse TOML from {ws.ConfigPath}: invalid value for `{key}`")
            };
        }
        int Whole(string section, string key, int fallback) => Read(section, key, (long)fallback) is >= 0 and <= int.MaxValue and var n
            ? (int)n
            : throw new InvalidOperationException($"parse TOML from {ws.ConfigPath}: invalid value for `{key}`");

        cfg.SchemaVersion = Whole("", "schema_version", cfg.SchemaVersion);
        cfg.DefaultRateLimit = Read("scanner", "default_rate_limit", cfg.DefaultRateLimit);
        cfg.TlsTimeoutSeconds = Whole("scanner", "tls_timeout_seconds", cfg.TlsTimeoutSeconds);
        cfg.AirGapped = Read("scanner", "air_gapped", cfg.AirGapped);
        cfg.ProbePqc = Read("scanner", "probe_pqc", cfg.ProbePqc);
        cfg.DefaultFormat = Read("reporting", "default_format", cfg.DefaultFormat);
        cfg.Scoring.AlgoVulnWeight = Read("scoring", "algo_vuln_weight", cfg.Scoring.AlgoVulnWeight);
        cfg.Scoring.HndlWeight = Read("scoring", "hndl_weight", cfg.Scoring.HndlWeight);
        cfg.Scoring.DataSensWeight = Read("scoring", "data_sens_weight", cfg.Scoring.DataSensWeight);
        cfg.Scoring.SysCritWeight = Read("scoring", "sys_crit_weight", cfg.Scoring.SysCritWeight);
        cfg.Scoring.MigDiffWeight = Read("scoring", "mig_diff_weight", cfg.Scoring.MigDiffWeight);

        Toml.WarnIgnored(ws.ConfigPath, document, "", ["schema_version", "scanner", "reporting", "scoring"]);
        foreach (var (section, known) in new (string, string[])[]
        {
            ("scanner", ["default_rate_limit", "tls_timeout_seconds", "air_gapped", "probe_pqc"]),
            ("reporting", ["default_format"]),
            ("scoring", ["algo_vuln_weight", "hndl_weight", "data_sens_weight", "sys_crit_weight", "mig_diff_weight"])
        })
            if (document.GetValueOrDefault(section) is Dictionary<string, object> settings)
                Toml.WarnIgnored(ws.ConfigPath, settings, $" in [{section}]", known);
        cfg.Scoring.Validate();
        return cfg;
    }

    private static string FormatTomlFloat(double value)
    {
        var s = value.ToString("G", System.Globalization.CultureInfo.InvariantCulture);
        return s.Contains('.') || s.Contains('e') || s.Contains('E') ? s : s + ".0";
    }

    public static void SaveConfig(BoabWorkspace ws, BoabConfig cfg)
    {
        cfg.Scoring.Validate();
        var sb = new StringBuilder();
        sb.AppendLine($"schema_version = {cfg.SchemaVersion}");
        sb.AppendLine();
        sb.AppendLine("[scanner]");
        sb.AppendLine($"default_rate_limit = \"{cfg.DefaultRateLimit}\"");
        sb.AppendLine($"tls_timeout_seconds = {cfg.TlsTimeoutSeconds}");
        sb.AppendLine($"air_gapped = {(cfg.AirGapped ? "true" : "false")}");
        sb.AppendLine($"probe_pqc = {(cfg.ProbePqc ? "true" : "false")}");
        sb.AppendLine();
        sb.AppendLine("[reporting]");
        sb.AppendLine($"default_format = \"{cfg.DefaultFormat}\"");
        if (!cfg.Scoring.IsDefault)
        {
            sb.AppendLine();
            sb.AppendLine("[scoring]");
            sb.AppendLine($"algo_vuln_weight = {FormatTomlFloat(cfg.Scoring.AlgoVulnWeight)}");
            sb.AppendLine($"hndl_weight = {FormatTomlFloat(cfg.Scoring.HndlWeight)}");
            sb.AppendLine($"data_sens_weight = {FormatTomlFloat(cfg.Scoring.DataSensWeight)}");
            sb.AppendLine($"sys_crit_weight = {FormatTomlFloat(cfg.Scoring.SysCritWeight)}");
            sb.AppendLine($"mig_diff_weight = {FormatTomlFloat(cfg.Scoring.MigDiffWeight)}");
        }
        WriteTextAtomic(ws.ConfigPath, sb.ToString());
    }

    public static string? GetConfigValue(BoabConfig cfg, string key) => key switch
    {
        "schema_version" => cfg.SchemaVersion.ToString(),
        "scanner.default_rate_limit" => cfg.DefaultRateLimit,
        "scanner.tls_timeout_seconds" => cfg.TlsTimeoutSeconds.ToString(),
        "scanner.air_gapped" => cfg.AirGapped ? "true" : "false",
        "scanner.probe_pqc" => cfg.ProbePqc ? "true" : "false",
        "reporting.default_format" => cfg.DefaultFormat,
        "scoring.weights" => cfg.Scoring.FormatCsv(),
        "scoring.algo_vuln_weight" => cfg.Scoring.AlgoVulnWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture),
        "scoring.hndl_weight" => cfg.Scoring.HndlWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture),
        "scoring.data_sens_weight" => cfg.Scoring.DataSensWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture),
        "scoring.sys_crit_weight" => cfg.Scoring.SysCritWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture),
        "scoring.mig_diff_weight" => cfg.Scoring.MigDiffWeight.ToString("G", System.Globalization.CultureInfo.InvariantCulture),
        _ => null
    };

    public static void SetConfigValue(BoabConfig cfg, string key, string value)
    {
        switch (key)
        {
            case "schema_version":
                if (!int.TryParse(value, out var sv) || sv < 1) throw new InvalidOperationException("schema_version must be a positive integer");
                cfg.SchemaVersion = sv;
                break;
            case "scanner.default_rate_limit":
                cfg.DefaultRateLimit = value;
                break;
            case "scanner.tls_timeout_seconds":
                if (!int.TryParse(value, out var to) || to < 1) throw new InvalidOperationException("tls_timeout_seconds must be a positive integer");
                cfg.TlsTimeoutSeconds = to;
                break;
            case "scanner.air_gapped":
                if (!bool.TryParse(value, out var ag)) throw new InvalidOperationException("air_gapped must be true or false");
                cfg.AirGapped = ag;
                break;
            case "scanner.probe_pqc":
                if (!bool.TryParse(value, out var pq)) throw new InvalidOperationException("probe_pqc must be true or false");
                cfg.ProbePqc = pq;
                break;
            case "reporting.default_format":
                if (value is not ("json" or "md" or "cbom" or "html" or "pdf" or "sarif"))
                    throw new InvalidOperationException("default_format must be one of: json, md, cbom, html, pdf, sarif");
                cfg.DefaultFormat = value;
                break;
            case "scoring.weights":
                cfg.Scoring = ScoringWeights.ParseCsv(value);
                break;
            case "scoring.algo_vuln_weight":
            case "scoring.hndl_weight":
            case "scoring.data_sens_weight":
            case "scoring.sys_crit_weight":
            case "scoring.mig_diff_weight":
            {
                if (!double.TryParse(value.Trim(), System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var parsed))
                    throw new InvalidOperationException($"{key} must be a number between 0.0 and 1.0");
                var next = cfg.Scoring.Clone();
                switch (key)
                {
                    case "scoring.algo_vuln_weight": next.AlgoVulnWeight = parsed; break;
                    case "scoring.hndl_weight": next.HndlWeight = parsed; break;
                    case "scoring.data_sens_weight": next.DataSensWeight = parsed; break;
                    case "scoring.sys_crit_weight": next.SysCritWeight = parsed; break;
                    case "scoring.mig_diff_weight": next.MigDiffWeight = parsed; break;
                }
                next.Validate();
                cfg.Scoring = next;
                break;
            }
            default:
                throw new InvalidOperationException($"unknown config key: {key}");
        }
    }

    public static List<BoabSystem> LoadSystems(BoabWorkspace ws)
    {
        if (!File.Exists(ws.SystemsPath)) return new();
        return JsonSerializer.Deserialize<List<BoabSystem>>(File.ReadAllText(ws.SystemsPath), BoabJson.Options) ?? new();
    }

    public static void SaveSystems(BoabWorkspace ws, List<BoabSystem> systems) =>
        WriteTextAtomic(ws.SystemsPath, CanonicalJson.Of(systems));

    public static List<CryptoAsset> LoadInventory(BoabWorkspace ws)
    {
        if (!File.Exists(ws.InventoryPath)) return new();
        return JsonSerializer.Deserialize<List<CryptoAsset>>(File.ReadAllText(ws.InventoryPath), BoabJson.Options) ?? new();
    }

    public static void SaveInventory(BoabWorkspace ws, List<CryptoAsset> inventory) =>
        WriteTextAtomic(ws.InventoryPath, CanonicalJson.Of(inventory));

    public static List<Scan> ListScans(BoabWorkspace ws)
    {
        var list = new List<Scan>();
        if (!Directory.Exists(ws.ScansDir)) return list;
        foreach (var file in Directory.GetFiles(ws.ScansDir, "*.json").OrderBy(f => f, StringComparer.Ordinal))
        {
            var scan = JsonSerializer.Deserialize<Scan>(File.ReadAllText(file), BoabJson.Options);
            if (scan != null) list.Add(scan);
        }
        return list.OrderBy(s => s.StartedAt).ToList();
    }

    public static void SavePlan(BoabWorkspace ws, TransitionPlan plan)
    {
        var path = Path.Combine(ws.PlansDir, $"{plan.Id}.json");
        WriteTextAtomic(path, CanonicalJson.Of(plan));
    }

    public static List<TransitionPlan> ListPlans(BoabWorkspace ws)
    {
        var list = new List<TransitionPlan>();
        if (!Directory.Exists(ws.PlansDir)) return list;
        foreach (var file in Directory.GetFiles(ws.PlansDir, "*.json").OrderBy(f => f, StringComparer.Ordinal))
        {
            var p = JsonSerializer.Deserialize<TransitionPlan>(File.ReadAllText(file), BoabJson.Options);
            if (p != null) list.Add(p);
        }
        return list.OrderBy(p => p.GeneratedAt).ToList();
    }

    public static TransitionPlan LoadPlan(BoabWorkspace ws, Guid id)
    {
        var path = Path.Combine(ws.PlansDir, $"{id}.json");
        if (!File.Exists(path)) throw new InvalidOperationException($"read {path}: not found");
        return JsonSerializer.Deserialize<TransitionPlan>(File.ReadAllText(path), BoabJson.Options)
            ?? throw new InvalidOperationException($"invalid plan JSON: {path}");
    }

    public static BoabSystem? ResolveSystem(List<BoabSystem> systems, string? nameOrId)
    {
        if (string.IsNullOrWhiteSpace(nameOrId)) return null;
        if (Guid.TryParse(nameOrId, out var id))
            return systems.FirstOrDefault(s => s.Id == id);
        var named = systems.Where(s => string.Equals(s.Name, nameOrId.Trim(), StringComparison.OrdinalIgnoreCase)).ToList();
        // Guessing could delete or relabel the wrong system.
        return named.Count > 1 ? throw new InvalidOperationException($"multiple systems match '{nameOrId.Trim()}'; pass the system UUID instead") : named.FirstOrDefault();
    }

    public static BoabSystem RequireSystem(List<BoabSystem> systems, string nameOrId) =>
        ResolveSystem(systems, nameOrId) ?? throw new InvalidOperationException(Guid.TryParse(nameOrId, out var id)
            ? $"no system with id {id}"
            : $"no system named '{nameOrId.Trim()}' (run `boab system list` to view registered systems)");

    public static string Sha256Hex(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    public static string Sha256Hex(string text) => Sha256Hex(Encoding.UTF8.GetBytes(text));
}
