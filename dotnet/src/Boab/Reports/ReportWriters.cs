using System.Text;
using System.Text.Json;
using Boab.Core;
using Boab.Models;

namespace Boab.Reports;

/// <summary>Native JSON, CycloneDX 1.6 CBOM, and board-ready Markdown report writers.</summary>
public static class ReportWriters
{
    public const string Version = "0.1.0";
    public const string RepoUrl = "https://github.com/jusso-dev/Boab";

    public static void WriteJson(BoabWorkspace ws, string outPath)
    {
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var scans = BoabWorkspace.ListScans(ws);
        var plans = BoabWorkspace.ListPlans(ws);
        var registry = VendorRegistry.LoadMerged(ws);
        var today = DateTimeOffset.UtcNow;

        var scored = inventory
            .Select(a =>
            {
                var sys = systems.FirstOrDefault(s => s.Id == a.SystemId);
                return new { asset = a, score = Scoring.ScoreAsset(a, sys, today) };
            })
            .OrderByDescending(x => x.score.Priority)
            .ToList();

        var doc = new
        {
            metadata = new
            {
                tool = "boab",
                runtime = "dotnet",
                version = Version,
                generated_at = today,
                repository = RepoUrl
            },
            systems,
            inventory,
            scored_inventory = scored,
            scans = scans.Select(s => new
            {
                s.Id,
                s.Name,
                s.ScanType,
                s.Status,
                s.Target,
                s.StartedAt,
                s.CompletedAt,
                finding_count = s.Findings.Count,
                s.ErrorMessage
            }).ToList(),
            plans,
            vendor_registry = registry
        };

        BoabWorkspace.WriteTextAtomic(outPath, JsonSerializer.Serialize(doc, BoabJson.Options) + "\n");
    }

    public static void WriteCbom(BoabWorkspace ws, string outPath)
    {
        var inventory = BoabWorkspace.LoadInventory(ws);
        var today = DateTimeOffset.UtcNow;

        var components = inventory.Select(a =>
        {
            var nistLevel = a.PqcStatus switch
            {
                PqcStatus.Resistant => 3,
                PqcStatus.SymmetricOk => 5,
                PqcStatus.Hybrid => 3,
                _ => 0
            };
            return new Dictionary<string, object?>
            {
                ["type"] = "cryptographic-asset",
                ["bom-ref"] = $"boab:{a.Id}",
                ["name"] = a.Name,
                ["cryptoProperties"] = new Dictionary<string, object?>
                {
                    ["assetType"] = a.AssetType switch
                    {
                        AssetType.Certificate => "certificate",
                        AssetType.ProtocolEndpoint => "protocol",
                        AssetType.Key => "related-crypto-material",
                        _ => "algorithm"
                    },
                    ["algorithmProperties"] = new Dictionary<string, object?>
                    {
                        ["primitive"] = a.Primitive?.ToString().ToLowerInvariant() ?? "other",
                        ["nistQuantumSecurityLevel"] = nistLevel
                    }
                },
                ["properties"] = new[]
                {
                    new { name = "boab:algorithm", value = a.AlgorithmName },
                    new { name = "boab:pqc_status", value = a.PqcStatus.WireName() }
                }
            };
        }).ToList();

        var bom = new Dictionary<string, object?>
        {
            ["bomFormat"] = "CycloneDX",
            ["specVersion"] = "1.6",
            ["serialNumber"] = $"urn:uuid:{Guid.NewGuid()}",
            ["version"] = 1,
            ["metadata"] = new Dictionary<string, object?>
            {
                ["timestamp"] = today.ToString("O"),
                ["tools"] = new Dictionary<string, object?>
                {
                    ["components"] = new[]
                    {
                        new { type = "application", name = "boab", version = Version }
                    }
                }
            },
            ["components"] = components
        };

        BoabWorkspace.WriteTextAtomic(outPath, JsonSerializer.Serialize(bom, BoabJson.Options) + "\n");
    }

    public static void WriteMarkdown(BoabWorkspace ws, string outPath)
    {
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var plans = BoabWorkspace.ListPlans(ws);
        var today = DateTimeOffset.UtcNow;

        var scored = inventory
            .Select(a => (Asset: a, Score: Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), today)))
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
        sb.AppendLine($"Generated {today:d MMMM yyyy} by Boab {Version} (.NET) — {RepoUrl}");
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
        sb.AppendLine("Assets are scored 0–10 against the ASD LATICE rubric (30% algorithm vulnerability, 30% HNDL retention exposure, 15% data sensitivity, 15% system criticality, 10% migration difficulty).");
        BoabWorkspace.WriteTextAtomic(outPath, sb.ToString());
    }
}
