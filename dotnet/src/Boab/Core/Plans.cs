using Boab.Models;

namespace Boab.Core;

public static class Plans
{
    public static TransitionPlan Generate(BoabWorkspace ws, TargetMilestone milestone, string? name = null)
    {
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var today = DateTimeOffset.UtcNow;

        var plan = new TransitionPlan
        {
            Name = string.IsNullOrWhiteSpace(name) ? $"PQC transition plan {milestone.Year()}" : name.Trim(),
            Milestone = milestone,
            GeneratedAt = today
        };

        var maxTier = milestone switch
        {
            TargetMilestone.Y2026 => 1,
            TargetMilestone.Y2028 => 2,
            _ => 3
        };

        var scored = inventory
            .Select(a => (Asset: a, Score: Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), today)))
            .Where(x => x.Score.TriageTier <= maxTier && x.Asset.MigrationStatus != MigrationStatus.Migrated)
            .OrderByDescending(x => x.Score.Priority)
            .ThenBy(x => x.Asset.Name, StringComparer.Ordinal)
            .ToList();

        foreach (var (asset, score) in scored)
        {
            plan.Items.Add(new PlanItem
            {
                CryptoAssetId = asset.Id,
                AssetName = asset.Name,
                AlgorithmName = asset.AlgorithmName,
                TriageTier = score.TriageTier,
                Priority = score.Priority,
                TargetAction = score.RecommendedAction,
                TargetDate = FrontLoadedDate(milestone, score.TriageTier),
                Status = PlanItemStatus.Pending
            });
        }

        BoabWorkspace.SavePlan(ws, plan);
        return plan;
    }

    public static TransitionPlan Regenerate(BoabWorkspace ws, Guid id)
    {
        var existing = BoabWorkspace.LoadPlan(ws, id);
        var byAsset = existing.Items.ToDictionary(i => i.CryptoAssetId);
        var fresh = Generate(ws, existing.Milestone, existing.Name);
        fresh.Id = existing.Id;
        foreach (var item in fresh.Items)
        {
            if (byAsset.TryGetValue(item.CryptoAssetId, out var old))
            {
                item.Id = old.Id;
                item.Assignee = old.Assignee;
                item.Notes = old.Notes;
                item.Status = old.Status;
            }
        }
        BoabWorkspace.SavePlan(ws, fresh);
        return fresh;
    }

    private static DateTimeOffset FrontLoadedDate(TargetMilestone m, int tier)
    {
        int month = tier switch { 1 => 3, 2 => 6, 3 => 9, _ => 12 };
        return new DateTimeOffset(m.Year(), month, 1, 0, 0, 0, TimeSpan.Zero);
    }
}
