using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Reports;

/// <summary>
/// OASIS SARIF 2.1.0 for code scanning. Port of the Rust edition's `src/report/sarif.rs`, with the same
/// fingerprints, so changing edition does not reopen alerts.
/// </summary>
internal static class SarifReport
{
    /// <summary>2031-01-01T00:00:00Z: classical certificates valid past this outlive the ASD 2030 deadline.</summary>
    private const long EndOf2030Unix = 1_924_992_000;

    private static JsonArray Rules() =>
    [
        Rule("BOAB-PQC-001", "ClassicallyBrokenCryptography", "error", "9.0", Guidance.AsdIsmCryptoUrl,
            "Classically broken or prohibited cryptographic primitive",
            "Algorithms such as MD5, SHA-1, RC4, 3DES, DES, and RSA or DSA keys of 1024 bits or smaller are broken today and prohibited under the ASD Information Security Manual (ISM) and NIST SP 800-131A.",
            "security", "cryptography", "pqc", "asd-ism", "ISM-0471", "NIST-SP-800-131A"),
        Rule("BOAB-PQC-002", "ExpiredOrPost2030Certificate", "error", "8.0", Guidance.AsdPlanningPqcUrl,
            "Expired or post-2030 quantum-vulnerable certificate",
            "X.509 certificates that are already expired or use quantum-vulnerable cryptography with validity extending past the end of 2030 violate ASD ISM transition milestones and require remediation or replacement planning.",
            "security", "cryptography", "pqc", "certificates", "asd-ism", "ISM-1917", "ISM-1991"),
        Rule("BOAB-PQC-003", "HighPriorityQuantumVulnerableAsset", "error", "7.5", Guidance.NistIr8547Url,
            "High-priority quantum-vulnerable cryptographic asset (Tier 1 or 2)",
            "Quantum-vulnerable public-key cryptography protecting high-value, long-lived, or mission-critical systems faces harvest-now-decrypt-later risk and should be prioritised for the ASD 2028 implementation milestone using NIST FIPS 203, 204, or 205.",
            "security", "cryptography", "pqc", "asd-ism", "ISM-1917", "ISM-1991", "ISM-1995", "nist-ir-8547"),
        Rule("BOAB-PQC-004", "QuantumVulnerableAsset", "warning", "5.0", Guidance.NistIr8547Url,
            "Quantum-vulnerable cryptographic asset requiring migration by 2030",
            "Traditional asymmetric cryptography (RSA, ECDSA, EdDSA, ECDH, DH) is vulnerable to cryptanalytically relevant quantum computers and must be ceased by the end of 2030 under ASD ISM guidance.",
            "security", "cryptography", "pqc", "asd-ism", "ISM-0471", "ISM-1917", "nist-ir-8547"),
        Rule("BOAB-PQC-005", "TransitionalOrUnclassifiedCryptoAsset", "note", "3.0", Guidance.AsdVendorQuestionsUrl,
            "Transitional PQ/T hybrid or unclassified cryptographic asset",
            "Cryptographic libraries, unclassified assets, or transitional post-quantum hybrid configurations require vendor confirmation or ongoing tracking through to finalised FIPS 203, 204, or 205 deployment.",
            "security", "cryptography", "pqc", "asd-ism", "ISM-1917", "ISM-1990")
    ];

    private static JsonNode Rule(string id, string name, string level, string severity, string help, string summary, string detail, params string[] tags) => new JsonObject
    {
        ["id"] = id,
        ["name"] = name,
        ["shortDescription"] = new JsonObject { ["text"] = summary },
        ["fullDescription"] = new JsonObject { ["text"] = detail },
        ["helpUri"] = help,
        ["defaultConfiguration"] = new JsonObject { ["level"] = level },
        ["properties"] = new JsonObject { ["security-severity"] = severity, ["tags"] = Tags(tags) }
    };

    private static JsonArray Tags(string[] tags) => new(tags.Select(t => (JsonNode?)t).ToArray());

    /// <summary>The rule an asset breaks, or null when there is nothing to report.</summary>
    private static (string Rule, string Level)? Classify(CryptoAsset asset, RiskScore score, bool broken, DateTimeOffset today)
    {
        if (asset.MigrationStatus is MigrationStatus.Migrated or MigrationStatus.NotApplicable) return null;
        if (broken) return ("BOAB-PQC-001", "error");
        if (asset.PqcStatus is PqcStatus.SymmetricOk or PqcStatus.Resistant) return null;
        var exposed = asset.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown;
        if (asset.AssetType == AssetType.Certificate && asset.ParameterSet["not_after_unix"] is JsonValue v && v.TryGetValue<long>(out var notAfter)
            && (notAfter < today.ToUnixTimeSeconds() || (notAfter >= EndOf2030Unix && exposed)))
            return ("BOAB-PQC-002", "error");
        if (asset.PqcStatus != PqcStatus.Vulnerable) return ("BOAB-PQC-005", "note");
        return score.TriageTier <= 2 ? ("BOAB-PQC-003", "error") : ("BOAB-PQC-004", "warning");
    }

    private static string? Text(CryptoAsset asset, string key) =>
        asset.ParameterSet[key] is JsonValue v && v.TryGetValue<string>(out var text) ? text : null;

    /// <summary>The workspace root with a trailing slash, so paths under it can be made relative.</summary>
    private static string RootPrefix(BoabWorkspace ws) => ws.Root.Replace('\\', '/').TrimEnd('/') + "/";

    private static string ArtifactUri(CryptoAsset asset, string rootPrefix)
    {
        var path = (new[] { "location", "target", "source_root" }.Where(asset.ParameterSet.ContainsKey).Take(1).Select(k => Text(asset, k)).FirstOrDefault() ?? asset.Name)
            .Split('|')[0].Trim().Replace('\\', '/');
        if (path.StartsWith(rootPrefix, StringComparison.Ordinal)) path = path[rootPrefix.Length..];
        while (path.StartsWith("./", StringComparison.Ordinal)) path = path[2..];
        if (asset.AssetType == AssetType.ProtocolEndpoint) return path.Length == 0 ? "tls/unknown-endpoint" : path.Contains('/') ? path : $"tls/{path}";
        if (path.Length == 0) return "inventory";
        return path.Contains(':') && !path.Contains('/') ? $"asset/{path}" : path;
    }

    /// <summary>
    /// SARIF locations are URI references, so characters such as spaces are percent-encoded. Fingerprints
    /// keep the plain path.
    /// </summary>
    private static string UriReference(string path)
    {
        var uri = new StringBuilder(path.Length);
        foreach (var b in Encoding.UTF8.GetBytes(path))
        {
            if (char.IsAsciiLetterOrDigit((char)b) || "-._~/:@!$&'()*+,;=".Contains((char)b)) uri.Append((char)b);
            else uri.Append(CultureInfo.InvariantCulture, $"%{b:X2}");
        }
        return uri.ToString();
    }

    /// <summary>
    /// Every place each asset was found by the newest code scan that saw it, with paths relative to the
    /// workspace, which is normally the repository. Paths in a folder outside the workspace stay relative to
    /// that folder.
    /// </summary>
    private static Dictionary<Guid, List<(string Path, long? Line)>> CodePlaces(BoabWorkspace ws, IEnumerable<Scan> scans)
    {
        var places = new Dictionary<Guid, List<(string Path, long? Line)>>();
        var root = ws.Root.Replace('\\', '/').TrimEnd('/');
        foreach (var scan in scans.Where(s => s.ScanType == ScanType.Codebase).OrderBy(s => s.StartedAt).ThenBy(s => s.Id))
        {
            var target = scan.Target.Replace('\\', '/');
            var folder = target == root ? "" : target.StartsWith(root + "/", StringComparison.Ordinal) ? target[(root.Length + 1)..] : null;
            string PathOf(string file) => file.Length == 0
                ? folder ?? target[(target.LastIndexOf('/') + 1)..] // the target is one file
                : string.IsNullOrEmpty(folder) ? file : $"{folder}/{file}";
            foreach (var found in scan.Findings.Where(f => f.CryptoAssetId is not null).GroupBy(f => f.CryptoAssetId!.Value))
                places[found.Key] = found.Select(f =>
                {
                    var line = f.Evidence["line"] is JsonValue v && v.TryGetValue<long>(out var n) ? n : (long?)null;
                    var file = f.SourceLocation.Replace('\\', '/');
                    return (Path: PathOf(line is not null && file.EndsWith($":{line}", StringComparison.Ordinal) ? file[..file.LastIndexOf(':')] : file), Line: line);
                }).Distinct().OrderBy(p => p.Path, StringComparer.Ordinal).ThenBy(p => p.Line ?? 0).ToList();
        }
        return places;
    }

    public static JsonObject Build(BoabWorkspace ws)
    {
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var systems = BoabWorkspace.LoadSystems(ws);
        var scans = BoabWorkspace.ListScans(ws);
        var coverage = ScanCoverage.Of(ws, scans);
        var places = CodePlaces(ws, scans);
        var today = DateTimeOffset.UtcNow;
        var rootPrefix = RootPrefix(ws);

        var found = new List<(CryptoAsset Asset, BoabSystem? System, RiskScore Score, string Uri, string Key, string Rule, string Level, bool Broken)>();
        foreach (var asset in BoabWorkspace.LoadInventory(ws))
        {
            var system = systems.FirstOrDefault(s => s.Id == asset.SystemId);
            var score = Scoring.ScoreAsset(asset, system, today, weights);
            var broken = !Scoring.IsTlsEndpoint(asset) && score.AlgorithmVulnerability >= Scoring.ClassicallyBroken;
            if (Classify(asset, score, broken, today) is not var (rule, level)) continue;
            var uri = ArtifactUri(asset, rootPrefix);
            var key = Text(asset, "local_key") is { } local
                ? $"codebase:{uri}:{local}"
                : Dedup.AssetDedupKey(asset).Replace('\\', '/').Replace(rootPrefix, "./", StringComparison.Ordinal);
            found.Add((asset, system, score, uri, key, rule, level, broken));
        }

        // Overlapping scans, such as `.` and `./src`, see the same line twice.
        var reported = new HashSet<(string Algorithm, string Path, long? Line)>();
        var results = found
            .OrderBy(f => f.Score.TriageTier).ThenByDescending(f => f.Score.Priority)
            .ThenBy(f => f.Key, StringComparer.Ordinal).ThenBy(f => f.Asset.Name, StringComparer.Ordinal)
            .SelectMany(f => Results(f, places));

        IEnumerable<JsonNode?> Results((CryptoAsset Asset, BoabSystem? System, RiskScore Score, string Uri, string Key, string Rule, string Level, bool Broken) f, Dictionary<Guid, List<(string Path, long? Line)>> places)
        {
            JsonObject Result(string uri) => new()
            {
                ["ruleId"] = f.Rule,
                ["level"] = f.Level,
                ["message"] = new JsonObject { ["text"] = Message(f.Asset, f.System, f.Score, f.Broken) },
                ["locations"] = new JsonArray(new JsonObject
                {
                    ["physicalLocation"] = new JsonObject { ["artifactLocation"] = new JsonObject { ["uri"] = UriReference(uri) } },
                    ["logicalLocations"] = new JsonArray(new JsonObject { ["name"] = f.Asset.Name, ["kind"] = f.Asset.AssetType.WireName() })
                }),
                ["partialFingerprints"] = new JsonObject { ["boab/snapshotKey/v1"] = BoabWorkspace.Sha256Hex(f.Key) },
                ["properties"] = new JsonObject
                {
                    ["assetId"] = f.Asset.Id.ToString(),
                    ["assetType"] = f.Asset.AssetType.WireName(),
                    ["algorithm"] = f.Asset.AlgorithmName,
                    ["pqcStatus"] = f.Asset.PqcStatus.WireName(),
                    ["triageTier"] = f.Score.TriageTier,
                    ["priority"] = f.Score.Priority,
                    ["system"] = f.System?.Name,
                    ["migrationStatus"] = f.Asset.MigrationStatus.WireName(),
                    ["recommendedAction"] = f.Score.RecommendedAction,
                    ["classicallyBroken"] = f.Broken,
                    ["fingerprintKey"] = f.Key
                }
            };
            if (Text(f.Asset, "local_key") is null || !places.TryGetValue(f.Asset.Id, out var found))
            {
                yield return Result(f.Uri);
                yield break;
            }
            // One result for each place in the code, so a pull request that adds another use of an algorithm
            // raises an alert on that line. Counted within the file rather than by line, which moves when
            // unrelated code is edited.
            foreach (var file in found.GroupBy(p => p.Path))
                foreach (var (nth, (path, line)) in file.Index())
                {
                    if (!reported.Add((f.Asset.AlgorithmName, path, line))) continue;
                    var result = Result(path);
                    if (line is not null) result["locations"]![0]!["physicalLocation"]!["region"] = new JsonObject { ["startLine"] = line };
                    result["partialFingerprints"]!["boab/occurrence/v1"] = BoabWorkspace.Sha256Hex($"{f.Key}@{path}#{nth + 1}");
                    result["properties"]!["occurrences"] = found.Count;
                    yield return result;
                }
        }

        return new JsonObject
        {
            ["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json",
            ["version"] = "2.1.0",
            ["runs"] = new JsonArray(new JsonObject
            {
                ["tool"] = new JsonObject
                {
                    ["driver"] = new JsonObject { ["name"] = "Boab", ["informationUri"] = ReportWriters.RepoUrl, ["semanticVersion"] = ReportWriters.Version, ["rules"] = Rules() }
                },
                ["invocations"] = new JsonArray(new JsonObject { ["executionSuccessful"] = true, ["endTimeUtc"] = today.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", CultureInfo.InvariantCulture) }),
                ["properties"] = new JsonObject { ["coverage"] = coverage.Label, ["assessedTargets"] = coverage.Assessed, ["incompleteTargets"] = coverage.Incomplete },
                ["results"] = new JsonArray(results.ToArray())
            })
        };
    }

    private static string Message(CryptoAsset asset, BoabSystem? system, RiskScore score, bool broken)
    {
        // Code findings are named after their algorithm.
        var text = new StringBuilder(asset.Name == asset.AlgorithmName ? $"Uses {asset.AlgorithmName}" : $"{asset.Name} uses {asset.AlgorithmName}");
        if (asset.ParameterSet["key_size_bits"] is JsonValue v && v.TryGetValue<long>(out var bits)) text.Append(CultureInfo.InvariantCulture, $" ({bits}-bit)");
        if (broken) text.Append(" [classically broken]");
        text.Append(CultureInfo.InvariantCulture, $" (pqc_status={asset.PqcStatus.WireName()}, tier {score.TriageTier}, priority {CanonicalJson.Fixed(score.Priority)})");
        if (system is not null) text.Append($" on system '{system.Name}'");
        return text.Append($". Recommended action: {score.RecommendedAction}").ToString();
    }
}
