using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

/// <summary>Inventory counts and overall posture, in the field order the other editions write.</summary>
internal static class PostureSummary
{
    public static JsonObject Of(IReadOnlyCollection<(CryptoAsset Asset, RiskScore Score)> scored, IReadOnlyCollection<BoabSystem> systems, ScanCoverage? coverage)
    {
        int Status(PqcStatus status) => scored.Count(x => x.Asset.PqcStatus == status);
        int Tier(int tier) => scored.Count(x => x.Score.TriageTier == tier);
        int Migration(MigrationStatus status) => scored.Count(x => x.Asset.MigrationStatus == status);
        var ids = systems.Select(s => s.Id).ToHashSet();
        var summary = new JsonObject
        {
            ["total_assets"] = scored.Count,
            ["vulnerable"] = Status(PqcStatus.Vulnerable),
            ["unknown"] = Status(PqcStatus.Unknown),
            ["hybrid"] = Status(PqcStatus.Hybrid),
            ["resistant"] = Status(PqcStatus.Resistant),
            ["symmetric_ok"] = Status(PqcStatus.SymmetricOk),
            ["tier_1"] = Tier(1),
            ["tier_2"] = Tier(2),
            ["tier_3"] = Tier(3),
            ["tier_4"] = Tier(4),
            ["classically_broken"] = scored.Count(x => x.Score.AlgorithmVulnerability >= Scoring.ClassicallyBroken),
            ["unassigned_assets"] = scored.Count(x => x.Asset.SystemId is not { } id || !ids.Contains(id)),
            ["migrated"] = Migration(MigrationStatus.Migrated),
            ["in_progress"] = Migration(MigrationStatus.InProgress),
            ["planned"] = Migration(MigrationStatus.Planned),
            ["not_started"] = Migration(MigrationStatus.NotStarted),
            // A scan that is missing or incomplete can hide anything, so it outranks what was found.
            ["posture"] = coverage is { Label: not "assessed" } gap ? gap.Label
                : Posture(scored.Count, Status(PqcStatus.Vulnerable) + Status(PqcStatus.Unknown), Tier(1), Tier(2))
        };
        if (coverage is { } c) summary["coverage"] = new JsonObject { ["assessed"] = c.Assessed, ["incomplete"] = c.Incomplete };
        return summary;
    }

    private static string Posture(int total, int exposed, int tier1, int tier2) =>
        tier1 > 0 ? "critical"
        : tier2 > 0 || (total > 0 && exposed * 100f / total >= 50f) ? "high"
        : exposed > 0 ? "moderate"
        : "low";
}
