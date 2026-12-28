using System.Globalization;
using Boab.Models;

namespace Boab.Core;

public static class Plans
{
    private static TargetMilestone MilestoneForTier(int tier) =>
        tier <= 2 ? TargetMilestone.Y2028 : TargetMilestone.Y2030;

    private static TransitionPlan Build(BoabWorkspace ws, TargetMilestone milestone, string? name = null)
    {
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var today = DateTimeOffset.UtcNow;

        var plan = new TransitionPlan
        {
            Name = string.IsNullOrWhiteSpace(name) ? $"PQC transition plan {milestone.Year()}" : name.Trim(),
            Milestone = milestone,
            GeneratedAt = today
        };

        var scored = inventory
            .Select(a =>
            {
                var sc = Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), today, weights);
                var ms = a.TargetMilestone ?? MilestoneForTier(sc.TriageTier);
                return (Asset: a, Score: sc, Milestone: ms);
            })
            .Where(x => x.Milestone.Year() <= milestone.Year())
            .OrderByDescending(x => x.Score.Priority)
            .ThenBy(x => x.Score.MigrationDifficulty)
            .ThenBy(x => x.Asset.Name, StringComparer.Ordinal)
            .ToList();

        foreach (var (asset, score, _) in scored)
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

        return plan;
    }

    public static TransitionPlan Generate(BoabWorkspace ws, TargetMilestone milestone, string? name = null)
    {
        var plan = Build(ws, milestone, name);
        BoabWorkspace.SavePlan(ws, plan);
        return plan;
    }

    public static TransitionPlan Regenerate(BoabWorkspace ws, Guid id)
    {
        var existing = BoabWorkspace.LoadPlan(ws, id);
        var byAsset = existing.Items.ToDictionary(i => i.CryptoAssetId);
        var assetTypes = BoabWorkspace.LoadInventory(ws).ToDictionary(a => a.Id, a => a.AssetType);
        var fresh = Build(ws, existing.Milestone, existing.Name);
        fresh.Id = existing.Id;

        foreach (var item in fresh.Items)
        {
            if (!byAsset.TryGetValue(item.CryptoAssetId, out var old)) continue;
            item.Id = old.Id;
            bool tierChanged = old.TriageTier != item.TriageTier;
            var prevDefaultDate = FrontLoadedDate(existing.Milestone, old.TriageTier);
            bool hasAssetType = assetTypes.TryGetValue(item.CryptoAssetId, out var assetType);

            if (!string.Equals(old.TargetAction, item.TargetAction, StringComparison.Ordinal)
                && (!tierChanged || !hasAssetType || !IsDefaultAction(old.TriageTier, assetType, old.TargetAction)))
            {
                item.TargetAction = old.TargetAction;
            }

            if (old.TargetDate != item.TargetDate
                && (!tierChanged || old.TargetDate != prevDefaultDate))
            {
                item.TargetDate = old.TargetDate;
            }

            if (old.Assignee != null) item.Assignee = old.Assignee;
            if (old.Notes != null) item.Notes = old.Notes;
            if (old.Status != PlanItemStatus.Pending) item.Status = old.Status;
        }

        BoabWorkspace.SavePlan(ws, fresh);
        return fresh;
    }

    /// <summary>Change one item, found by its own id or its asset's. An empty assignee, date or note clears it.</summary>
    public static PlanItem Edit(BoabWorkspace ws, Guid planId, Guid itemOrAsset, string? status, string? assignee, string? targetDate, string? action, string? notes)
    {
        if ((status ?? assignee ?? targetDate ?? action ?? notes) is null)
            throw new InvalidOperationException("no changes specified; pass at least one of --status, --assignee, --target-date, --action, or --notes");
        var plan = BoabWorkspace.LoadPlan(ws, planId);
        var item = plan.Items.FirstOrDefault(i => i.Id == itemOrAsset || i.CryptoAssetId == itemOrAsset)
            ?? throw new InvalidOperationException($"no item or asset {itemOrAsset} found in plan {planId}");
        if (status is not null)
            item.Status = EnumParsing.ParsePlanItemStatus(status)
                ?? throw new InvalidOperationException($"unknown plan item status: {status} (expected pending|in_progress|complete|deferred|not_applicable)");
        if (assignee is not null) item.Assignee = assignee.Length == 0 ? null : assignee;
        if (targetDate is not null) item.TargetDate = string.IsNullOrWhiteSpace(targetDate) ? null : ParseDate(targetDate);
        if (action is not null)
            item.TargetAction = string.IsNullOrWhiteSpace(action) ? throw new InvalidOperationException("--action cannot be empty") : action.Trim();
        if (notes is not null) item.Notes = notes.Length == 0 ? null : notes;
        BoabWorkspace.SavePlan(ws, plan);
        return item;
    }

    private static DateTimeOffset ParseDate(string text) =>
        DateTimeOffset.TryParseExact(text.Trim(), "yyyy-MM-dd", CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var date)
            ? date
            : throw new InvalidOperationException($"invalid target_date '{text}': expected a calendar date as YYYY-MM-DD");

    private static bool IsDefaultAction(int tier, AssetType assetType, string action) =>
        Scoring.SpecificActions.Contains(action)
        || string.Equals(Scoring.RecommendedAction(tier, assetType, 0), action, StringComparison.Ordinal)
        || string.Equals(Scoring.RecommendedAction(tier, assetType, Scoring.ClassicallyBroken), action, StringComparison.Ordinal);

    private static DateTimeOffset FrontLoadedDate(TargetMilestone m, int tier)
    {
        int month = tier switch { 1 => 3, 2 => 6, 3 => 9, _ => 12 };
        return new DateTimeOffset(m.Year(), month, 1, 0, 0, 0, TimeSpan.Zero);
    }
}
