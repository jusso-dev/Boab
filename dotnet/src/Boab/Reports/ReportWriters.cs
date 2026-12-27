using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Boab.Core;
using Boab.Models;

namespace Boab.Reports;

/// <summary>Native JSON, CycloneDX 1.6 CBOM, OASIS SARIF 2.1.0, and board-ready Markdown report writers.</summary>
public static class ReportWriters
{
    public const string Version = "0.1.0";
    public const string RepoUrl = "https://github.com/jusso-dev/Boab";

    public static void WriteJson(BoabWorkspace ws, string outPath)
    {
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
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
                return new { asset = a, score = Scoring.ScoreAsset(a, sys, today, weights) };
            })
            .OrderByDescending(x => x.score.Priority)
            .ToList();

        var doc = new Dictionary<string, object?>
        {
            ["metadata"] = new
            {
                tool = "boab",
                runtime = "dotnet",
                version = Version,
                generated_at = today,
                repository = RepoUrl
            }
        };
        if (!weights.IsDefault)
        {
            doc["scoring_weights"] = new
            {
                algo_vuln_weight = weights.AlgoVulnWeight,
                hndl_weight = weights.HndlWeight,
                data_sens_weight = weights.DataSensWeight,
                sys_crit_weight = weights.SysCritWeight,
                mig_diff_weight = weights.MigDiffWeight
            };
        }
        doc["systems"] = systems;
        doc["inventory"] = inventory;
        doc["scored_inventory"] = scored;
        doc["scans"] = scans.Select(s => new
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
        }).ToList();
        doc["plans"] = plans;
        doc["vendor_registry"] = registry;

        BoabWorkspace.WriteTextAtomic(outPath, JsonSerializer.Serialize(doc, BoabJson.Options) + "\n");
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
        var inventory = BoabWorkspace.LoadInventory(ws);
        var today = DateTimeOffset.UtcNow;

        var components = inventory.Select(a =>
        {
            var nistLevel = NistQuantumSecurityLevel(a);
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

    public static void WriteSarif(BoabWorkspace ws, string outPath)
    {
        const long EndOf2030Unix = 1_924_992_000;
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var today = DateTimeOffset.UtcNow;

        var rules = new object[]
        {
            new Dictionary<string, object?>
            {
                ["id"] = "BOAB-PQC-001",
                ["name"] = "ClassicallyBrokenCryptography",
                ["shortDescription"] = new { text = "Classically broken or prohibited cryptographic primitive" },
                ["helpUri"] = Guidance.AsdIsmCryptoUrl,
                ["defaultConfiguration"] = new { level = "error" },
                ["properties"] = new Dictionary<string, object?> { ["security-severity"] = "9.0", ["tags"] = new[] { "security", "cryptography", "pqc", "asd-ism", "ISM-0471", "NIST-SP-800-131A" } }
            },
            new Dictionary<string, object?>
            {
                ["id"] = "BOAB-PQC-002",
                ["name"] = "ExpiredOrPost2030Certificate",
                ["shortDescription"] = new { text = "Expired or post-2030 quantum-vulnerable certificate" },
                ["helpUri"] = Guidance.AsdPlanningPqcUrl,
                ["defaultConfiguration"] = new { level = "error" },
                ["properties"] = new Dictionary<string, object?> { ["security-severity"] = "8.0", ["tags"] = new[] { "security", "cryptography", "pqc", "certificates", "asd-ism", "ISM-1917", "ISM-1991" } }
            },
            new Dictionary<string, object?>
            {
                ["id"] = "BOAB-PQC-003",
                ["name"] = "HighPriorityQuantumVulnerableAsset",
                ["shortDescription"] = new { text = "High-priority quantum-vulnerable cryptographic asset (Tier 1 or 2)" },
                ["helpUri"] = Guidance.NistIr8547Url,
                ["defaultConfiguration"] = new { level = "error" },
                ["properties"] = new Dictionary<string, object?> { ["security-severity"] = "7.5", ["tags"] = new[] { "security", "cryptography", "pqc", "asd-ism", "ISM-1917", "ISM-1991", "ISM-1995", "nist-ir-8547" } }
            },
            new Dictionary<string, object?>
            {
                ["id"] = "BOAB-PQC-004",
                ["name"] = "QuantumVulnerableAsset",
                ["shortDescription"] = new { text = "Quantum-vulnerable cryptographic asset requiring migration by 2030" },
                ["helpUri"] = Guidance.NistIr8547Url,
                ["defaultConfiguration"] = new { level = "warning" },
                ["properties"] = new Dictionary<string, object?> { ["security-severity"] = "5.0", ["tags"] = new[] { "security", "cryptography", "pqc", "asd-ism", "ISM-0471", "ISM-1917", "nist-ir-8547" } }
            },
            new Dictionary<string, object?>
            {
                ["id"] = "BOAB-PQC-005",
                ["name"] = "TransitionalOrUnclassifiedCryptoAsset",
                ["shortDescription"] = new { text = "Transitional PQ/T hybrid or unclassified cryptographic asset" },
                ["helpUri"] = Guidance.AsdVendorQuestionsUrl,
                ["defaultConfiguration"] = new { level = "note" },
                ["properties"] = new Dictionary<string, object?> { ["security-severity"] = "3.0", ["tags"] = new[] { "security", "cryptography", "pqc", "asd-ism", "ISM-1917", "ISM-1990" } }
            }
        };

        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var scored = inventory
            .Select(a =>
            {
                var sys = systems.FirstOrDefault(s => s.Id == a.SystemId);
                return (Asset: a, System: sys, Score: Scoring.ScoreAsset(a, sys, today, weights));
            })
            .OrderByDescending(x => x.Score.Priority)
            .ThenBy(x => x.Asset.Name, StringComparer.Ordinal)
            .ToList();

        var results = new List<object>();
        foreach (var (a, sys, sc) in scored)
        {
            if (a.MigrationStatus is MigrationStatus.Migrated or MigrationStatus.NotApplicable)
                continue;

            bool broken = !Scoring.IsTlsEndpoint(a) && sc.AlgorithmVulnerability >= Scoring.ClassicallyBroken;
            if (!broken && a.PqcStatus is PqcStatus.Resistant or PqcStatus.SymmetricOk)
                continue;

            long? notAfter = a.ParameterSet["not_after_unix"] is System.Text.Json.Nodes.JsonValue nv && nv.TryGetValue<long>(out var ts)
                ? ts
                : null;
            bool certIssue = a.AssetType == AssetType.Certificate && notAfter.HasValue &&
                (notAfter.Value < today.ToUnixTimeSeconds() ||
                 (a.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown && notAfter.Value >= EndOf2030Unix));

            string ruleId, level;
            if (broken) { ruleId = "BOAB-PQC-001"; level = "error"; }
            else if (certIssue) { ruleId = "BOAB-PQC-002"; level = "error"; }
            else if (a.PqcStatus == PqcStatus.Vulnerable && sc.TriageTier <= 2) { ruleId = "BOAB-PQC-003"; level = "error"; }
            else if (a.PqcStatus == PqcStatus.Vulnerable) { ruleId = "BOAB-PQC-004"; level = "warning"; }
            else { ruleId = "BOAB-PQC-005"; level = "note"; }

            var rawLoc = a.ParameterSet["location"]?.GetValue<string>()
                ?? a.ParameterSet["target"]?.GetValue<string>()
                ?? a.Name;
            var uri = SafeSarifUri(rawLoc);
            var assetTypeWire = a.AssetType switch
            {
                AssetType.Algorithm => "algorithm",
                AssetType.Certificate => "certificate",
                AssetType.Key => "key",
                AssetType.LibraryDependency => "library_dependency",
                AssetType.ProtocolEndpoint => "protocol_endpoint",
                _ => "algorithm"
            };
            var key = $"{assetTypeWire}|{a.AlgorithmName}|{rawLoc}|{a.Name}";
            var fp = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(key)));

            results.Add(new Dictionary<string, object?>
            {
                ["ruleId"] = ruleId,
                ["level"] = level,
                ["message"] = new { text = $"{a.AlgorithmName} ({a.PqcStatus.WireName()}, Tier {sc.TriageTier}, score {sc.Priority:F1}): {sc.RecommendedAction}" },
                ["locations"] = new[]
                {
                    new Dictionary<string, object?>
                    {
                        ["physicalLocation"] = new Dictionary<string, object?>
                        {
                            ["artifactLocation"] = new Dictionary<string, object?> { ["uri"] = uri }
                        }
                    }
                },
                ["partialFingerprints"] = new Dictionary<string, string>
                {
                    ["boab/snapshotKey/v1"] = fp
                },
                ["properties"] = new Dictionary<string, object?>
                {
                    ["assetId"] = a.Id.ToString(),
                    ["algorithm"] = a.AlgorithmName,
                    ["pqcStatus"] = a.PqcStatus.WireName(),
                    ["triageTier"] = sc.TriageTier,
                    ["priority"] = sc.Priority,
                    ["system"] = sys?.Name
                }
            });
        }

        var sarif = new Dictionary<string, object?>
        {
            ["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json",
            ["version"] = "2.1.0",
            ["runs"] = new[]
            {
                new Dictionary<string, object?>
                {
                    ["tool"] = new Dictionary<string, object?>
                    {
                        ["driver"] = new Dictionary<string, object?>
                        {
                            ["name"] = "Boab",
                            ["version"] = Version,
                            ["informationUri"] = RepoUrl,
                            ["rules"] = rules
                        }
                    },
                    ["results"] = results
                }
            }
        };

        BoabWorkspace.WriteTextAtomic(outPath, JsonSerializer.Serialize(sarif, BoabJson.Options) + "\n");
    }

    private static string SafeSarifUri(string raw)
    {
        var cleaned = raw.Replace('\\', '/').Trim().TrimStart('/');
        if (string.IsNullOrEmpty(cleaned)) return "boab-inventory";
        // Avoid host:port or drive-letter scheme confusion in relative SARIF URIs.
        var firstSeg = cleaned.Split('/')[0];
        if (firstSeg.Contains(':')) cleaned = "endpoint/" + cleaned.Replace(':', '_');
        return Uri.EscapeDataString(cleaned).Replace("%2F", "/");
    }
}
