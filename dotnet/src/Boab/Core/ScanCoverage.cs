using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

/// <summary>
/// How many scopes the newest scan covered fully, and how many it did not. A saved target that could not
/// be scanned counts as incomplete until it is.
/// </summary>
internal readonly record struct ScanCoverage(int Assessed, int Incomplete)
{
    /// <summary>`unassessed`, `incomplete` or `assessed`.</summary>
    public string Label => Assessed == 0 ? "unassessed" : Incomplete > 0 ? "incomplete" : "assessed";

    public static ScanCoverage Of(BoabWorkspace ws, IEnumerable<Scan> scans)
    {
        var latest = new Dictionary<string, bool>(StringComparer.Ordinal);
        foreach (var scan in scans.OrderBy(s => s.StartedAt).ThenBy(s => s.Id)) latest[Dedup.Scope(scan)] = IsComplete(scan);
        var incomplete = latest.Values.Count(complete => !complete);
        return new ScanCoverage(latest.Count - incomplete, incomplete + Targets.FailedOutcomes(ws));
    }

    public static bool IsComplete(Scan scan) =>
        scan.Status == ScanStatus.Completed && scan.ErrorMessage is null
        && !(scan.Config["coverage_complete"] is JsonValue v && v.TryGetValue<bool>(out var covered) && !covered);
}
