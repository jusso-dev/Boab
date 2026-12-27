using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab;

/// <summary>`boab status`. Prints the same text, JSON and Markdown as the Rust edition.</summary>
public static partial class Program
{
    /// <summary>2031-01-01T00:00:00Z, immediately after ASD's end-of-2030 deadline.</summary>
    private const long Asd2030DeadlineUnix = 1_924_992_000;

    private sealed record CertificateHealth(int Total, int Expired, int ExpiringSoon, int ValidPast2030, int MissingExpiry);

    private static CertificateHealth SummariseCertificates(IEnumerable<CryptoAsset> assets, DateTimeOffset today)
    {
        var now = today.ToUnixTimeSeconds();
        int total = 0, expired = 0, soon = 0, past = 0, missing = 0;
        foreach (var asset in assets.Where(a => a.AssetType == AssetType.Certificate))
        {
            total++;
            if (asset.ParameterSet["not_after_unix"] is not JsonValue value || !value.TryGetValue<long>(out var notAfter)) { missing++; continue; }
            if (notAfter < now) expired++;
            else if (notAfter <= now + 30 * 86_400) soon++;
            if (notAfter >= Asd2030DeadlineUnix && asset.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown) past++;
        }
        return new CertificateHealth(total, expired, soon, past, missing);
    }

    /// <summary>
    /// How many scopes the newest scan covered fully, and how many it did not. A saved target that could
    /// not be scanned counts as incomplete until it is.
    /// </summary>
    private static (int Assessed, int Incomplete) Coverage(BoabWorkspace ws, IEnumerable<Scan> scans)
    {
        var latest = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (var scan in scans.OrderBy(s => s.StartedAt).ThenBy(s => s.Id))
            latest[Dedup.Scope(scan)] = scan.Status == ScanStatus.Completed && scan.ErrorMessage is null
                && !(scan.Config["coverage_complete"] is JsonValue v && v.TryGetValue<bool>(out var covered) && !covered);
        var incomplete = latest.Values.Count(complete => !complete);
        return (latest.Count - incomplete, incomplete + Targets.FailedOutcomes(ws));
    }

    private static string Posture(int total, int exposed, int tier1, int tier2) =>
        tier1 > 0 ? "critical"
        : tier2 > 0 || (total > 0 && exposed * 100f / total >= 50f) ? "high"
        : exposed > 0 ? "moderate"
        : "low";

    private static int CmdStatus(string workspace, List<string> args)
    {
        var failOn = GetOption(args, "--fail-on")?.Trim().ToLowerInvariant();
        if (failOn is not null && PostureRank(failOn) is null)
            throw new InvalidOperationException($"unknown posture threshold: {failOn} (expected critical, high, moderate, or low)");
        var format = (GetOption(args, "--format") ?? "text").ToLowerInvariant();
        if (format is not ("text" or "json" or "md" or "markdown"))
            throw new InvalidOperationException($"unknown status format: {format} (expected text, json, or md)");

        var ws = BoabWorkspace.Open(workspace);
        var cfg = BoabWorkspace.LoadConfig(ws);
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var scans = BoabWorkspace.ListScans(ws);
        var plans = BoabWorkspace.ListPlans(ws);
        var snapshots = Directory.Exists(ws.SnapshotsDir) ? Directory.GetFiles(ws.SnapshotsDir, "*.json").Length : 0;
        var targets = 0;
        if (Targets.FindManifest(ws, null) is { } manifest)
        {
            try { targets = Targets.Load(manifest).Count; }
            catch (InvalidOperationException) { /* `boab scan run` reports what is wrong with it */ }
        }
        var today = DateTimeOffset.UtcNow;

        BoabSystem? scoped = null;
        if (GetOption(args, "--system")?.Trim() is { Length: > 0 } wanted)
        {
            scoped = Guid.TryParse(wanted, out var id)
                ? systems.FirstOrDefault(s => s.Id == id) ?? throw new InvalidOperationException($"no system with id {id}")
                : systems.FirstOrDefault(s => s.Name.Equals(wanted, StringComparison.OrdinalIgnoreCase))
                    ?? throw new InvalidOperationException($"no system named '{wanted}' (run `boab system list` to view registered systems)");
            inventory = inventory.Where(a => a.SystemId == scoped.Id).ToList();
        }

        var scores = inventory.Select(a => Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), today, cfg.Scoring)).ToList();
        int Status(PqcStatus status) => inventory.Count(a => a.PqcStatus == status);
        int Tier(int tier) => scores.Count(s => s.TriageTier == tier);
        int Migration(MigrationStatus status) => inventory.Count(a => a.MigrationStatus == status);
        var (assessed, incomplete) = Coverage(ws, scans);
        // A scan that is missing or incomplete can hide anything, so it outranks what was found.
        var posture = assessed == 0 ? "unassessed"
            : incomplete > 0 ? "incomplete"
            : Posture(inventory.Count, Status(PqcStatus.Vulnerable) + Status(PqcStatus.Unknown), Tier(1), Tier(2));
        var summary = new JsonObject
        {
            ["total_assets"] = inventory.Count,
            ["vulnerable"] = Status(PqcStatus.Vulnerable),
            ["unknown"] = Status(PqcStatus.Unknown),
            ["hybrid"] = Status(PqcStatus.Hybrid),
            ["resistant"] = Status(PqcStatus.Resistant),
            ["symmetric_ok"] = Status(PqcStatus.SymmetricOk),
            ["tier_1"] = Tier(1),
            ["tier_2"] = Tier(2),
            ["tier_3"] = Tier(3),
            ["tier_4"] = Tier(4),
            ["classically_broken"] = scores.Count(s => s.AlgorithmVulnerability >= Scoring.ClassicallyBroken),
            ["unassigned_assets"] = inventory.Count(a => systems.All(s => s.Id != a.SystemId)),
            ["migrated"] = Migration(MigrationStatus.Migrated),
            ["in_progress"] = Migration(MigrationStatus.InProgress),
            ["planned"] = Migration(MigrationStatus.Planned),
            ["not_started"] = Migration(MigrationStatus.NotStarted),
            ["posture"] = posture,
            ["coverage"] = new JsonObject { ["assessed"] = assessed, ["incomplete"] = incomplete }
        };
        var certificates = SummariseCertificates(inventory, today);
        var steps = NextSteps(scoped, systems.Count, summary, certificates, targets, snapshots, plans.Any(p => p.Milestone == TargetMilestone.Y2028));

        var soci = systems.Count(s => s.IsSoci);
        var airGapped = cfg.AirGapped ? "true (offline default)" : "false";
        if (format == "json")
        {
            var payload = new JsonObject { ["workspace"] = ws.Root };
            if (scoped is not null) payload["system"] = scoped.Name;
            payload["air_gapped"] = cfg.AirGapped;
            payload["systems"] = systems.Count;
            payload["soci_systems"] = soci;
            payload["saved_targets"] = targets;
            payload["scans"] = scans.Count;
            payload["plans"] = plans.Count;
            payload["snapshots"] = snapshots;
            payload["summary"] = summary;
            payload["certificates"] = new JsonObject
            {
                ["total"] = certificates.Total,
                ["expired"] = certificates.Expired,
                ["expiring_30d"] = certificates.ExpiringSoon,
                ["valid_past_2030"] = certificates.ValidPast2030,
                ["missing_expiry"] = certificates.MissingExpiry
            };
            payload["next_steps"] = new JsonArray(steps.Select(s => (JsonNode?)s).ToArray());
            // Quotes and backticks as they are, so the commands can be copied.
            Console.WriteLine(payload.ToJsonString(new JsonSerializerOptions(BoabJson.Options) { Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping }));
        }
        else if (format == "text")
        {
            Console.WriteLine($"Workspace:  {ws.Root}");
            if (scoped is not null)
                Console.WriteLine($"System:     {scoped.Name} ({scoped.Classification.WireName()}, {scoped.Criticality.WireName()}{(scoped.IsSoci ? ", SOCI" : "")})");
            Console.WriteLine($"Security:   air_gapped = {airGapped}");
            Console.WriteLine($"Posture:    {posture.ToUpperInvariant()}");
            Console.WriteLine($"Systems:    {systems.Count} ({soci} SOCI)");
            Console.WriteLine($"Assets:     {summary["total_assets"]} total | {summary["vulnerable"]} vulnerable | {summary["unknown"]} unknown | {summary["hybrid"]} hybrid | {summary["resistant"]} resistant | {summary["symmetric_ok"]} symmetric_ok");
            Console.WriteLine($"Triage:     Tier 1: {summary["tier_1"]} | Tier 2: {summary["tier_2"]} | Tier 3: {summary["tier_3"]} | Tier 4: {summary["tier_4"]} | Broken today: {summary["classically_broken"]}");
            if (certificates.Total > 0)
                Console.WriteLine($"Certs:      {certificates.Total} total | {certificates.Expired} expired | {certificates.ExpiringSoon} expiring <=30d | {certificates.ValidPast2030} quantum-vulnerable valid past 2030");
            Console.WriteLine($"Progress:   {summary["migrated"]} migrated | {summary["in_progress"]} in_progress | {summary["planned"]} planned | {summary["not_started"]} not_started ({summary["unassigned_assets"]} unassigned)");
            Console.WriteLine($"Artefacts:  {targets} target(s) | {scans.Count} scan(s) | {plans.Count} plan(s) | {snapshots} snapshot(s)");
            if (steps.Count > 0) Console.WriteLine("\nNext steps:");
            foreach (var step in steps) Console.WriteLine($"  - {step}");
        }
        else
        {
            Console.WriteLine("## Boab PQC Readiness Status\n");
            if (scoped is not null) Console.WriteLine($"- **System:** `{scoped.Name}`");
            Console.WriteLine($"- **Posture:** `{posture.ToUpperInvariant()}`");
            Console.WriteLine($"- **Security:** `air_gapped = {airGapped}`");
            Console.WriteLine($"- **Systems:** {systems.Count} ({soci} SOCI)");
            Console.WriteLine($"- **Artefacts:** {targets} target(s), {scans.Count} scan(s), {plans.Count} plan(s), {snapshots} snapshot(s)\n");
            Console.WriteLine("| Metric | Count |\n| --- | ---: |");
            foreach (var (label, key) in new[]
            {
                ("Total assets", "total_assets"), ("Quantum-vulnerable", "vulnerable"), ("Unknown", "unknown"), ("Hybrid PQ/T", "hybrid"),
                ("Quantum-resistant", "resistant"), ("Symmetric OK", "symmetric_ok"), ("Tier 1 (before 2028)", "tier_1"), ("Tier 2 (within 2028)", "tier_2"),
                ("Tier 3 (2029-2030)", "tier_3"), ("Tier 4 (monitor)", "tier_4"), ("Classically broken today", "classically_broken"), ("Unassigned assets", "unassigned_assets")
            })
                Console.WriteLine($"| {label} | {summary[key]} |");
            if (certificates.Total > 0)
            {
                Console.WriteLine("\n### Certificate lifecycle\n\n| Metric | Count |\n| --- | ---: |");
                Console.WriteLine($"| Total certificates | {certificates.Total} |");
                Console.WriteLine($"| Expired | {certificates.Expired} |");
                Console.WriteLine($"| Expiring within 30 days | {certificates.ExpiringSoon} |");
                Console.WriteLine($"| Quantum-vulnerable valid past 2030 | {certificates.ValidPast2030} |");
            }
            Console.WriteLine($"\n**Migration progress:** {summary["migrated"]} migrated, {summary["in_progress"]} in progress, {summary["planned"]} planned, {summary["not_started"]} not started");
            if (steps.Count > 0) Console.WriteLine("\n### Next steps\n");
            foreach (var step in steps) Console.WriteLine($"- {step}");
        }

        if (failOn is null) return 0;
        if (assessed == 0 || incomplete > 0)
        {
            Console.Error.WriteLine($"error: status gate requires complete scan coverage (posture: {posture})");
            return 1;
        }
        if (PostureRank(posture) < PostureRank(failOn)) return 0;
        Console.Error.WriteLine(scoped is not null
            ? $"error: system '{scoped.Name}' posture '{posture}' meets or exceeds --fail-on '{failOn}'"
            : $"error: workspace posture '{posture}' meets or exceeds --fail-on '{failOn}'");
        return 1;
    }

    private static List<string> NextSteps(BoabSystem? scoped, int systems, JsonObject summary, CertificateHealth certificates, int targets, int snapshots, bool has2028Plan)
    {
        int Count(string key) => summary[key]!.GetValue<int>();
        var steps = new List<string>();
        if (scoped is null && systems == 0)
            steps.Add("Register a business system: boab system add --name \"Payments\" --classification protected --criticality mission_critical");
        if (Count("total_assets") == 0)
        {
            steps.Add(scoped is not null
                ? $"Link assets to '{scoped.Name}' via `boab inventory edit <id> --system \"{scoped.Name}\"` or scan with `--system \"{scoped.Name}\"`"
                : targets > 0
                    ? "Run saved scan targets: boab scan run"
                    : "Run a scan (e.g. `boab scan codebase .`) or define targets with `boab target add`");
            return steps;
        }
        if (certificates.Expired > 0) steps.Add($"Replace or retire {certificates.Expired} expired certificate(s) recorded in this inventory");
        if (certificates.ValidPast2030 > 0) steps.Add($"Plan rotation for {certificates.ValidPast2030} quantum-vulnerable certificate(s) valid past ASD's 2030 deadline");
        if (scoped is null && systems > 0 && Count("unassigned_assets") > 0)
            steps.Add($"Inspect {Count("unassigned_assets")} unassigned asset(s) with `boab inventory list --unassigned` and link them via `boab inventory edit <id> --system <name>`");
        if (!has2028Plan && Count("tier_1") + Count("tier_2") > 0) steps.Add("Generate a 2028 transition plan: boab plan generate --milestone 2028");
        if (snapshots == 0) steps.Add("Save a baseline snapshot for tracking progress: boab snapshot save baseline");
        steps.Add(scoped is not null
            ? $"Check '{scoped.Name}' against published PQC guidance: boab check --guidance asd-pqc --system \"{scoped.Name}\""
            : "Check high-value assets against published PQC guidance: boab check --guidance asd-pqc (or nsa-pqc-2026 / nist-ir-8547)");
        steps.Add("Generate executive report: boab report --format html");
        return steps;
    }
}
