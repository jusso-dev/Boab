using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Reports;

/// <summary>Native JSON, CycloneDX 1.6 CBOM, OASIS SARIF 2.1.0, and board-ready Markdown report writers.</summary>
public static class ReportWriters
{
    public const string Version = "0.1.0";
    public const string RepoUrl = "https://github.com/jusso-dev/Boab";

    /// <summary>The whole workspace with scores. `boab diff` in any edition reads it.</summary>
    public static void WriteJson(BoabWorkspace ws, string outPath)
    {
        static JsonNode? Node<T>(T value) => JsonSerializer.SerializeToNode(value, BoabJson.Options);
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var systems = BoabWorkspace.LoadSystems(ws);
        var scans = BoabWorkspace.ListScans(ws);
        var registry = VendorRegistry.LoadMerged(ws);
        var coverage = ScanCoverage.Of(ws, scans);
        var today = DateTimeOffset.UtcNow;
        var collector = Dedup.LocalCollector(ws);

        var report = new JsonObject
        {
            ["metadata"] = new JsonObject { ["tool"] = "boab", ["version"] = Version, ["generated_at"] = CanonicalJson.Time(today) }
        };
        if (!weights.IsDefault)
        {
            report["scoring_weights"] = new JsonObject
            {
                ["algo_vuln_weight"] = weights.AlgoVulnWeight,
                ["hndl_weight"] = weights.HndlWeight,
                ["data_sens_weight"] = weights.DataSensWeight,
                ["sys_crit_weight"] = weights.SysCritWeight,
                ["mig_diff_weight"] = weights.MigDiffWeight
            };
        }
        report["systems"] = Node(systems);
        report["inventory"] = new JsonArray(BoabWorkspace.LoadInventory(ws).Select(a =>
        {
            var asset = Node(a)!;
            var score = Node(Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), today, weights))!;
            score["priority"] = CanonicalJson.Score(score["priority"]!.GetValue<double>());
            asset["risk_score"] = score;
            asset["snapshot_key"] = Snapshots.Key(a, ws, collector);
            return asset;
        }).ToArray());
        report["scans"] = new JsonArray(scans.OrderBy(s => s.StartedAt).ThenBy(s => s.Id).Select(s => (JsonNode?)new JsonObject
        {
            ["id"] = s.Id.ToString(),
            ["name"] = s.Name,
            ["scan_type"] = Node(s.ScanType),
            ["status"] = Node(s.Status),
            ["target"] = s.Target,
            ["started_at"] = CanonicalJson.Time(s.StartedAt),
            ["finding_count"] = s.Findings.Count,
            ["scope"] = Dedup.Scope(s),
            ["complete"] = ScanCoverage.IsComplete(s)
        }).ToArray());
        report["coverage"] = new JsonObject { ["assessed"] = coverage.Assessed, ["incomplete"] = coverage.Incomplete };
        report["plans"] = Node(BoabWorkspace.ListPlans(ws).OrderBy(p => p.GeneratedAt));
        report["vendor_coverage"] = new JsonObject
        {
            ["total"] = registry.Entries.Count,
            ["by_status"] = new JsonObject(registry.Entries.GroupBy(e => e.PqcStatus.Replace("_", "")).Select(g => KeyValuePair.Create(g.Key, (JsonNode?)g.Count())))
        };
        report["vendor_registry"] = new JsonObject { ["entries"] = Node(registry.Entries.OrderBy(e => e.Vendor.ToLowerInvariant(), StringComparer.Ordinal).ThenBy(e => e.Product.ToLowerInvariant(), StringComparer.Ordinal)) };
        BoabWorkspace.WriteTextAtomic(outPath, CanonicalJson.Pretty(report) + "\n");
    }

    public static int NistQuantumSecurityLevel(CryptoAsset asset)
    {
        if (asset.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown) return 0;
        var algo = asset.AlgorithmName.ToLowerInvariant();
        if (algo.Contains("ml-kem-512") || algo.Contains("mlkem-512") || algo.Contains("mlkem512") || algo.Contains("kyber512")) return 1;
        if (algo.Contains("ml-kem-768") || algo.Contains("mlkem-768") || algo.Contains("mlkem768") || algo.Contains("kyber768") || algo.Contains("x-wing") || algo.Contains("xwing")) return 3;
        if (algo.Contains("ml-kem-1024") || algo.Contains("mlkem-1024") || algo.Contains("mlkem1024") || algo.Contains("kyber1024")) return 5;
        if (algo.Contains("ml-dsa-44") || algo.Contains("mldsa-44") || algo.Contains("mldsa44") || algo.Contains("dilithium2")) return 2;
        if (algo.Contains("ml-dsa-65") || algo.Contains("mldsa-65") || algo.Contains("mldsa65") || algo.Contains("dilithium3")) return 3;
        if (algo.Contains("ml-dsa-87") || algo.Contains("mldsa-87") || algo.Contains("mldsa87") || algo.Contains("dilithium5")) return 5;
        if (algo.Contains("slh-dsa") || algo.Contains("slhdsa") || algo.Contains("sphincs"))
        {
            if (algo.Contains("256")) return 5;
            if (algo.Contains("192")) return 3;
            if (algo.Contains("128")) return 1;
        }
        if (algo.Contains("fn-dsa") || algo.Contains("fndsa") || algo.Contains("falcon"))
        {
            if (algo.Contains("1024")) return 5;
            if (algo.Contains("512")) return 1;
        }
        if (algo.Contains("hqc"))
        {
            if (algo.Contains("256")) return 5;
            if (algo.Contains("192")) return 3;
            if (algo.Contains("128")) return 1;
        }
        if (asset.PqcStatus is PqcStatus.SymmetricOk or PqcStatus.Resistant) return 1;
        return 0;
    }

    public static void WriteCbom(BoabWorkspace ws, string outPath)
    {
        var bom = CbomReport.Build(BoabWorkspace.LoadInventory(ws), ScanCoverage.Of(ws, BoabWorkspace.ListScans(ws)).Label);
        BoabWorkspace.WriteTextAtomic(outPath, bom.ToJsonString(BoabJson.Options) + "\n");
    }

    public static void WriteMarkdown(BoabWorkspace ws, string outPath)
    {
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var plans = BoabWorkspace.ListPlans(ws);
        var today = DateTimeOffset.UtcNow;

        var scored = inventory
            .Select(a => (Asset: a, Score: Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), today, weights)))
            .OrderByDescending(x => x.Score.Priority)
            .ToList();

        int total = scored.Count;
        int exposed = scored.Count(x => x.Asset.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown);
        int t1 = scored.Count(x => x.Score.TriageTier == 1);
        int t2 = scored.Count(x => x.Score.TriageTier == 2);
        int broken = scored.Count(x => x.Score.AlgorithmVulnerability >= Scoring.ClassicallyBroken);

        var sb = new StringBuilder();
        sb.AppendLine("# Boab PQC Readiness Report");
        sb.AppendLine();
        sb.AppendLine($"Generated {today:d MMMM yyyy} by Boab {Version} (.NET) | {RepoUrl}");
        sb.AppendLine();
        sb.AppendLine("## Executive summary");
        sb.AppendLine();
        sb.AppendLine($"- **Assets inventoried:** {total} across {systems.Count} system(s)");
        sb.AppendLine($"- **Quantum-vulnerable / unclassified:** {exposed} ({(total == 0 ? 0.0 : exposed * 100.0 / total):F1}%)");
        sb.AppendLine($"- **ASD 2028 window (Tier 1 & Tier 2):** {t1 + t2} (Tier 1: {t1}, Tier 2: {t2})");
        sb.AppendLine($"- **Classically broken today:** {broken}");
        sb.AppendLine($"- **Transition plans on file:** {plans.Count}");
        sb.AppendLine();
        sb.AppendLine("## ASD LATICE phase status");
        sb.AppendLine();
        sb.AppendLine("| Milestone | Focus | Plan on file |");
        sb.AppendLine("| --- | --- | --- |");
        sb.AppendLine($"| 2026 | Refined transition plan & baseline inventory | {(plans.Count > 0 ? "Yes" : "In progress")} |");
        sb.AppendLine($"| 2028 | High-priority migration (Tier 1 & 2) | {(plans.Any(p => p.Milestone == TargetMilestone.Y2028) ? "Yes" : "Pending")} |");
        sb.AppendLine($"| 2030 | Classical asymmetric retirement | {(plans.Any(p => p.Milestone == TargetMilestone.Y2030) ? "Yes" : "Pending")} |");
        sb.AppendLine();
        sb.AppendLine("## Top 25 highest-priority assets");
        sb.AppendLine();
        sb.AppendLine("| # | Asset | Algorithm | Status | Score | Tier | Recommended action |");
        sb.AppendLine("| ---: | --- | --- | --- | ---: | --- | --- |");
        for (int i = 0; i < Math.Min(25, scored.Count); i++)
        {
            var (a, s) = scored[i];
            sb.AppendLine($"| {i + 1} | `{a.Name}` | `{a.AlgorithmName}` | {a.PqcStatus.WireName()} | {s.Priority:F1} | Tier {s.TriageTier} | {s.RecommendedAction} |");
        }
        sb.AppendLine();
        sb.AppendLine("## Methodology");
        sb.AppendLine();
        sb.AppendLine($"Assets are scored 0–10 against the ASD LATICE rubric ({weights.AlgoVulnWeight * 100:F0}% algorithm vulnerability, {weights.HndlWeight * 100:F0}% HNDL retention exposure, {weights.DataSensWeight * 100:F0}% data sensitivity, {weights.SysCritWeight * 100:F0}% system criticality, {weights.MigDiffWeight * 100:F0}% migration difficulty).");
        if (!weights.IsDefault)
            sb.AppendLine("\nCustom workspace scoring weights are active (ASD LATICE defaults: 30% / 30% / 15% / 15% / 10%).");
        BoabWorkspace.WriteTextAtomic(outPath, sb.ToString());
    }

    public static void WriteSarif(BoabWorkspace ws, string outPath) =>
        BoabWorkspace.WriteTextAtomic(outPath, SarifReport.Build(ws).ToJsonString(BoabJson.Options) + "\n");
}
