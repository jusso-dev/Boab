using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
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

    /// <summary>Acquire an exclusive cross-process workspace lock (`.boab.lock`, matching Rust and PowerShell).</summary>
    public static IDisposable AcquireLock(BoabWorkspace ws, int timeoutMs = 30_000)
    {
        Directory.CreateDirectory(ws.Root);
        var deadline = Environment.TickCount64 + timeoutMs;
        while (true)
        {
            try
            {
                var fs = new FileStream(ws.LockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                return fs;
            }
            catch (IOException) when (Environment.TickCount64 < deadline)
            {
                Thread.Sleep(25);
            }
        }
    }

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
        WriteBytesAtomic(ws.VendorOverridesPath, Encoding.UTF8.GetBytes("{\n  \"schema_version\": 1,\n  \"entries\": []\n}\n"));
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
        File.WriteAllBytes(tmp, bytes);
        try
        {
            File.Move(tmp, path, overwrite: true);
        }
        catch
        {
            if (File.Exists(tmp)) File.Delete(tmp);
            throw;
        }
    }

    public static void WriteTextAtomic(string path, string text) =>
        WriteBytesAtomic(path, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(text));

    public static BoabConfig LoadConfig(BoabWorkspace ws)
    {
        var cfg = new BoabConfig();
        if (!File.Exists(ws.ConfigPath)) return cfg;
        string section = "";
        foreach (var raw in File.ReadAllLines(ws.ConfigPath))
        {
            var line = raw.Trim();
            if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                section = line[1..^1].Trim().ToLowerInvariant();
                continue;
            }
            var eq = line.IndexOf('=');
            if (eq < 0) continue;
            var key = line[..eq].Trim().ToLowerInvariant();
            var val = line[(eq + 1)..].Trim().Trim('"');
            var dotted = string.IsNullOrEmpty(section) ? key : $"{section}.{key}";
            switch (dotted)
            {
                case "schema_version":
                    if (int.TryParse(val, out var sv)) cfg.SchemaVersion = sv;
                    break;
                case "scanner.default_rate_limit":
                    cfg.DefaultRateLimit = val;
                    break;
                case "scanner.tls_timeout_seconds":
                    if (int.TryParse(val, out var to)) cfg.TlsTimeoutSeconds = to;
                    break;
                case "scanner.air_gapped":
                    if (bool.TryParse(val, out var ag)) cfg.AirGapped = ag;
                    break;
                case "reporting.default_format":
                    cfg.DefaultFormat = val;
                    break;
            }
        }
        return cfg;
    }

    public static void SaveConfig(BoabWorkspace ws, BoabConfig cfg)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"schema_version = {cfg.SchemaVersion}");
        sb.AppendLine();
        sb.AppendLine("[scanner]");
        sb.AppendLine($"default_rate_limit = \"{cfg.DefaultRateLimit}\"");
        sb.AppendLine($"tls_timeout_seconds = {cfg.TlsTimeoutSeconds}");
        sb.AppendLine($"air_gapped = {(cfg.AirGapped ? "true" : "false")}");
        sb.AppendLine();
        sb.AppendLine("[reporting]");
        sb.AppendLine($"default_format = \"{cfg.DefaultFormat}\"");
        WriteTextAtomic(ws.ConfigPath, sb.ToString());
    }

    public static string? GetConfigValue(BoabConfig cfg, string key) => key switch
    {
        "schema_version" => cfg.SchemaVersion.ToString(),
        "scanner.default_rate_limit" => cfg.DefaultRateLimit,
        "scanner.tls_timeout_seconds" => cfg.TlsTimeoutSeconds.ToString(),
        "scanner.air_gapped" => cfg.AirGapped ? "true" : "false",
        "reporting.default_format" => cfg.DefaultFormat,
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
            case "reporting.default_format":
                if (value is not ("json" or "md" or "cbom" or "html" or "pdf"))
                    throw new InvalidOperationException("default_format must be one of: json, md, cbom, html, pdf");
                cfg.DefaultFormat = value;
                break;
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
        WriteTextAtomic(ws.SystemsPath, JsonSerializer.Serialize(systems, BoabJson.Options) + "\n");

    public static void RecoverPending(BoabWorkspace ws)
    {
        if (!File.Exists(ws.PendingPath)) return;
        try
        {
            using var doc = JsonDocument.Parse(File.ReadAllText(ws.PendingPath));
            var root = doc.RootElement;
            if (root.TryGetProperty("scan", out var scanEl))
            {
                var scan = scanEl.Deserialize<Scan>(BoabJson.Options);
                if (scan != null) SaveScan(ws, scan);
            }
            if (root.TryGetProperty("observations", out var obsEl))
                WriteTextAtomic(ws.ObservationsPath, JsonSerializer.Serialize(obsEl, BoabJson.Options) + "\n");
            if (root.TryGetProperty("inventory", out var invEl))
                WriteTextAtomic(ws.InventoryPath, JsonSerializer.Serialize(invEl, BoabJson.Options) + "\n");
        }
        finally
        {
            if (File.Exists(ws.PendingPath)) File.Delete(ws.PendingPath);
        }
    }

    public static List<CryptoAsset> LoadInventory(BoabWorkspace ws)
    {
        RecoverPending(ws);
        if (!File.Exists(ws.InventoryPath)) return new();
        return JsonSerializer.Deserialize<List<CryptoAsset>>(File.ReadAllText(ws.InventoryPath), BoabJson.Options) ?? new();
    }

    public static void SaveInventory(BoabWorkspace ws, List<CryptoAsset> inventory) =>
        WriteTextAtomic(ws.InventoryPath, JsonSerializer.Serialize(inventory, BoabJson.Options) + "\n");

    public static void SaveScan(BoabWorkspace ws, Scan scan)
    {
        var path = Path.Combine(ws.ScansDir, $"{scan.Id}.json");
        WriteTextAtomic(path, JsonSerializer.Serialize(scan, BoabJson.Options) + "\n");
    }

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
        WriteTextAtomic(path, JsonSerializer.Serialize(plan, BoabJson.Options) + "\n");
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
        return systems.FirstOrDefault(s => string.Equals(s.Name, nameOrId.Trim(), StringComparison.OrdinalIgnoreCase));
    }

    public static string Sha256Hex(byte[] bytes) => Convert.ToHexStringLower(SHA256.HashData(bytes));
    public static string Sha256Hex(string text) => Sha256Hex(Encoding.UTF8.GetBytes(text));
}
