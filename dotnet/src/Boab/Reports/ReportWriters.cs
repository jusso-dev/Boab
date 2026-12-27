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
            asset["risk_score"] = Node(Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), today, weights));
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
        report["vendor_registry"] = new JsonObject { ["entries"] = Node(VendorRegistry.Sorted(registry)) };
        BoabWorkspace.WriteTextAtomic(outPath, CanonicalJson.Pretty(report) + "\n");
    }

    /// <summary>Null when it is not known. A level of 0 says that no category is met.</summary>
    public static int? NistQuantumSecurityLevel(CryptoAsset asset)
    {
        if (asset.PqcStatus == PqcStatus.Vulnerable) return 0;
        if (asset.PqcStatus == PqcStatus.Unknown) return null;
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
        return asset.PqcStatus == PqcStatus.SymmetricOk ? SymmetricLevel(asset, algo) : null;
    }

    /// <summary>
    /// NIST defines its categories by the cost of breaking AES-128, SHA-256, AES-192, SHA-384 and AES-256, so
    /// ciphers and hashes have a level of their own.
    /// </summary>
    private static int? SymmetricLevel(CryptoAsset asset, string algo)
    {
        if (asset.Primitive == Primitive.Hash)
        {
            var digest = algo[(algo.LastIndexOf('/') + 1)..]; // SHA-512/256 has a 256-bit digest
            return digest.Contains("512") ? 5 : digest.Contains("384") ? 4 : digest.Contains("256") ? 2 : null;
        }
        if (asset.Primitive is not (Primitive.BlockCipher or Primitive.StreamCipher)) return null;
        var bits = asset.ParameterSet["key_size_bits"] is JsonValue v && v.TryGetValue<long>(out var n) ? n
            : algo.Contains("256") || algo.Contains("chacha20") ? 256 : algo.Contains("192") ? 192 : 128;
        return bits switch { 256 => 5, 192 => 3, _ => 1 };
    }

    public static void WriteCbom(BoabWorkspace ws, string outPath)
    {
        var scans = BoabWorkspace.ListScans(ws);
        var bom = CbomReport.Build(BoabWorkspace.LoadInventory(ws), ScanCoverage.Of(ws, scans).Label, CodePlaces.Find(ws, scans), ws.Root);
        BoabWorkspace.WriteTextAtomic(outPath, CanonicalJson.Pretty(bom) + "\n");
    }

    public static void WriteMarkdown(BoabWorkspace ws, string outPath) => BoabWorkspace.WriteTextAtomic(outPath, MarkdownReport.Build(ws));

    public static void WriteSarif(BoabWorkspace ws, string outPath) =>
        BoabWorkspace.WriteTextAtomic(outPath, CanonicalJson.Pretty(SarifReport.Build(ws)) + "\n");
}
