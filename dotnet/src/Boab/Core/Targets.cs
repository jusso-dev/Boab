using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

/// <summary>One saved scan target from `boab.toml` or `.boab/targets.toml`.</summary>
public sealed class ScanTarget
{
    public string Name { get; set; } = "";
    public string Kind { get; set; } = "";
    public string? System { get; set; }
    public string? Path { get; set; }
    public string? Root { get; set; }
    public List<string> Endpoints { get; set; } = [];
    public string? TargetsFile { get; set; }
    public List<string> Files { get; set; } = [];
    public List<string> Include { get; set; } = [];
    public List<string> Exclude { get; set; } = [];
    public string? Host { get; set; }
    public string? PasswordFile { get; set; }
    public string? Provider { get; set; }
    public string? RateLimit { get; set; }
    public long? TimeoutSeconds { get; set; }
    public bool ProbeHsts { get; set; }
    public bool ProbePqc { get; set; }
    public bool SkipUserKeys { get; set; }

    public static string ParseKind(string value) => value.Trim().ToLowerInvariant() switch
    {
        "codebase" or "code" => "codebase",
        "tls" => "tls",
        "certs" or "cert" or "certificates" => "certs",
        "host" => "host",
        "kms" => "kms",
        var other => throw new InvalidOperationException($"unknown target kind: {other} (expected codebase, tls, certs, host, or kms)")
    };

    /// <summary>Settings a target of this kind uses.</summary>
    internal string[] Keys => ["name", "kind", "system", .. Kind switch
    {
        "codebase" => new[] { "path", "include", "exclude" },
        "tls" => ["endpoints", "targets_file", "exclude", "rate_limit", "timeout_seconds", "probe_hsts", "probe_pqc"],
        "certs" => ["path", "password_file", "host"],
        "host" => ["root", "path", "host", "skip_user_keys"],
        _ => ["files", "provider"]
    }];

    /// <summary>Check the target has what its kind needs.</summary>
    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(Name) || Name.Trim().Any(char.IsControl))
            throw new InvalidOperationException("target name must be non-empty printable text");
        var missing = Kind switch
        {
            "codebase" or "certs" when Path is null => "`path`",
            "host" when Root is null && Path is null => "`root` (or `path`)",
            "tls" when Endpoints.Count == 0 && TargetsFile is null => "`endpoints` or `targets_file`",
            "kms" when Files.Count == 0 => "at least one entry in `files`",
            _ => null
        };
        if (missing is not null) throw new InvalidOperationException($"{Kind} target '{Name}' requires {missing}");
    }

    /// <summary>Short text for what this target scans.</summary>
    public string Summary()
    {
        IEnumerable<string> parts = Kind switch
        {
            "codebase" or "certs" => Path is null ? [] : [Path],
            "host" => [Root ?? Path ?? "/"],
            "tls" => TargetsFile is null ? Endpoints : Endpoints.Append($"file:{TargetsFile}"),
            _ => Files
        };
        var text = string.Join(", ", parts);
        return text.Length > 0 ? text : "-";
    }

    /// <summary>Every field that is set, in the order the Rust edition writes them.</summary>
    internal IEnumerable<(string Key, object Value)> Fields()
    {
        yield return ("name", Name);
        yield return ("kind", Kind);
        foreach (var (key, value) in new (string, object?)[]
        {
            ("system", System), ("path", Path), ("root", Root), ("endpoints", Endpoints), ("targets_file", TargetsFile), ("files", Files),
            ("include", Include), ("exclude", Exclude), ("host", Host), ("password_file", PasswordFile), ("provider", Provider),
            ("rate_limit", RateLimit), ("timeout_seconds", TimeoutSeconds), ("probe_hsts", ProbeHsts), ("probe_pqc", ProbePqc), ("skip_user_keys", SkipUserKeys)
        })
            if (value is not (null or false or List<string> { Count: 0 })) yield return (key, value);
    }
}

/// <summary>
/// Declarative scan targets, compatible with the Rust and PowerShell editions. Commit `boab.toml` with
/// your code, or keep `.boab/targets.toml`, and run everything with `boab scan run`.
/// </summary>
public static class Targets
{
    private const long MaxManifestBytes = 4 * 1024 * 1024;

    private static string WorkspaceManifest(BoabWorkspace ws) => Path.Combine(ws.BoabDir, "targets.toml");

    /// <summary>`--file`, else `boab.toml`, else `.boab/targets.toml`, else null.</summary>
    public static string? FindManifest(BoabWorkspace ws, string? explicitPath) =>
        explicitPath ?? new[] { Path.Combine(ws.Root, "boab.toml"), WorkspaceManifest(ws) }.FirstOrDefault(File.Exists);

    /// <summary>The manifest `scan run` reads, or a new one. Editing any other file would save a target that is never scanned.</summary>
    public static string ManifestToEdit(BoabWorkspace ws, string? explicitPath) => FindManifest(ws, explicitPath) ?? WorkspaceManifest(ws);

    /// <summary>Resolve a path in a manifest. In `.boab/targets.toml`, `./src` means the workspace's `src`.</summary>
    public static string ResolvePath(BoabWorkspace ws, string manifest, string path)
    {
        if (Path.IsPathRooted(path)) return path;
        var inWorkspace = BoabWorkspace.CanonicalPath(manifest) == BoabWorkspace.CanonicalPath(WorkspaceManifest(ws));
        return Path.GetFullPath(Path.Combine(inWorkspace ? ws.Root : Path.GetDirectoryName(Path.GetFullPath(manifest))!, path));
    }

    public static List<ScanTarget> Load(string manifest)
    {
        if (!File.Exists(manifest)) throw new InvalidOperationException($"target manifest not found: {manifest}");
        if (new FileInfo(manifest).Length > MaxManifestBytes) throw new InvalidOperationException($"{manifest} exceeds the 4 MiB limit");
        try
        {
            var document = Toml.Parse(BoabWorkspace.ReadText(manifest));
            if (document.GetValueOrDefault("schema_version", 1L) is not 1L)
                throw new InvalidOperationException($"unsupported target manifest schema_version {document["schema_version"]} (expected 1)");
            var tables = document.GetValueOrDefault("target") switch
            {
                null => [],
                List<object> list => list,
                _ => throw new InvalidOperationException("`target` must be an array of tables: use [[target]]")
            };
            var targets = new List<ScanTarget>();
            Toml.WarnIgnored(manifest, document, "", ["schema_version", "target"]);
            foreach (var item in tables)
            {
                var table = item as Dictionary<string, object> ?? throw new InvalidOperationException("`target` must be an array of tables: use [[target]]");
                var target = FromTable(table);
                Toml.WarnIgnored(manifest, table, $" in {target.Kind} target '{target.Name}'", target.Keys);
                targets.Add(target);
            }
            return targets;
        }
        catch (InvalidOperationException ex) { throw new InvalidOperationException($"read targets from {manifest}: {ex.Message}"); }
    }

    private static ScanTarget FromTable(Dictionary<string, object> table)
    {
        string? Text(string key) => table.GetValueOrDefault(key) switch
        {
            null => null,
            string s => s,
            _ => throw new InvalidOperationException($"invalid {key}: expected text")
        };
        List<string> List(string key) => table.GetValueOrDefault(key) switch
        {
            null => [],
            List<object> items when items.All(i => i is string) => items.Cast<string>().ToList(),
            _ => throw new InvalidOperationException($"invalid {key}: expected a list of text")
        };
        bool Flag(string key) => table.GetValueOrDefault(key) switch
        {
            null => false,
            bool b => b,
            _ => throw new InvalidOperationException($"invalid {key}: expected true or false")
        };
        var target = new ScanTarget
        {
            Name = Text("name") ?? throw new InvalidOperationException("a target has no `name`"),
            Kind = Text("kind") ?? throw new InvalidOperationException($"target '{Text("name")}' has no `kind`"),
            System = Text("system"),
            Path = Text("path"),
            Root = Text("root"),
            Endpoints = List("endpoints"),
            TargetsFile = Text("targets_file"),
            Files = List("files"),
            Include = List("include"),
            Exclude = List("exclude"),
            Host = Text("host"),
            PasswordFile = Text("password_file"),
            Provider = Text("provider"),
            RateLimit = Text("rate_limit"),
            TimeoutSeconds = table.GetValueOrDefault("timeout_seconds") switch
            {
                null => null,
                long n and >= 0 => n,
                _ => throw new InvalidOperationException("invalid timeout_seconds: expected a whole number")
            },
            ProbeHsts = Flag("probe_hsts"),
            ProbePqc = Flag("probe_pqc"),
            SkipUserKeys = Flag("skip_user_keys")
        };
        if (target.Kind is not ("codebase" or "tls" or "certs" or "host" or "kms"))
            throw new InvalidOperationException($"unknown target kind: {target.Kind} (expected codebase, tls, certs, host, or kms)");
        target.Validate();
        return target;
    }

    public static void Save(string manifest, IReadOnlyCollection<ScanTarget> targets)
    {
        var sb = new StringBuilder("schema_version = 1\n");
        if (targets.Count == 0) sb.Append("target = []\n");
        foreach (var target in targets)
        {
            target.Validate();
            sb.Append("\n[[target]]\n");
            foreach (var (key, value) in target.Fields())
            {
                sb.Append(key).Append(" = ").Append(value switch
                {
                    string s => Toml.Quote(s),
                    bool => "true",
                    List<string> { Count: 1 } one => $"[{Toml.Quote(one[0])}]",
                    List<string> many => "[\n" + string.Concat(many.Select(v => $"    {Toml.Quote(v)},\n")) + "]",
                    _ => Convert.ToString(value, System.Globalization.CultureInfo.InvariantCulture)
                }).Append('\n');
            }
        }
        BoabWorkspace.WriteTextAtomic(manifest, sb.ToString());
    }

    /// <summary>Targets as JSON, leaving out what is not set.</summary>
    public static JsonArray ToJson(IEnumerable<ScanTarget> targets) => new(targets.Select(t =>
        (JsonNode?)new JsonObject(t.Fields().Select(f => KeyValuePair.Create(f.Key, JsonSerializer.SerializeToNode(f.Value))))).ToArray());

    /// <summary>Saved targets whose newest run could not scan them.</summary>
    public static int FailedOutcomes(BoabWorkspace ws)
    {
        var path = Path.Combine(ws.BoabDir, "run-failures.json");
        if (!File.Exists(path)) return 0;
        var stored = JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? throw new InvalidOperationException($"invalid JSON: {path}");
        return stored.Count(p => p.Value?["failed"] is JsonValue v && v.TryGetValue<bool>(out var failed) && failed);
    }

    private static readonly JsonSerializerOptions KeyOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    /// <summary>
    /// Record which targets could not be scanned. The Rust and PowerShell editions read this file to work
    /// out coverage. Outcomes for targets no longer in the manifest are dropped.
    /// </summary>
    public static void RecordOutcomes(BoabWorkspace ws, string manifest, IReadOnlyCollection<ScanTarget> configured, DateTimeOffset startedAt, IEnumerable<(string Name, bool Covered)> outcomes)
    {
        var path = Path.Combine(ws.BoabDir, "run-failures.json");
        var stored = File.Exists(path) ? JsonNode.Parse(File.ReadAllText(path)) as JsonObject ?? new JsonObject() : new JsonObject();
        var before = stored.Count;
        var canonical = BoabWorkspace.CanonicalPath(manifest);
        foreach (var key in stored.Select(p => p.Key).ToList())
        {
            string[]? parts = null;
            try { parts = JsonSerializer.Deserialize<string[]>(key); }
            catch (JsonException) { }
            if (parts is [var file, var name] && file == canonical && configured.All(t => t.Name != name)) stored.Remove(key);
        }
        var changed = stored.Count != before;
        foreach (var (name, covered) in outcomes)
        {
            var key = JsonSerializer.Serialize(new[] { canonical, name }, KeyOptions);
            // An earlier run that finishes late must not replace a newer result.
            if (stored[key]?["started_at"]?.GetValue<string>() is { } at && DateTimeOffset.TryParse(at, System.Globalization.CultureInfo.InvariantCulture, out var old) && old > startedAt) continue;
            stored[key] = new JsonObject { ["started_at"] = startedAt.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", System.Globalization.CultureInfo.InvariantCulture), ["failed"] = !covered };
            changed = true;
        }
        if (changed) BoabWorkspace.WriteTextAtomic(path, stored.ToJsonString(BoabJson.Options) + "\n");
    }
}
