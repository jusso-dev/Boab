using System.Net;
using System.Text;
using Boab.Core;
using Boab.Models;

namespace Boab.Reports;

public enum HtmlTheme { Auto, Light, Dark, Kimberley, Ocean, HighContrast }

public static class HtmlThemes
{
    public static HtmlTheme Parse(string raw) => raw.Trim().ToLowerInvariant().Replace('_', '-') switch
    {
        "auto" or "default" => HtmlTheme.Auto,
        "light" => HtmlTheme.Light,
        "dark" => HtmlTheme.Dark,
        "kimberley" or "warm" or "sunset" => HtmlTheme.Kimberley,
        "ocean" or "navy" or "gov" => HtmlTheme.Ocean,
        "high-contrast" or "highcontrast" or "accessible" => HtmlTheme.HighContrast,
        var other => throw new InvalidOperationException(
            $"unknown HTML theme: {other} (expected auto, light, dark, kimberley, ocean, or high-contrast)")
    };
}

/// <summary>Self-contained executive HTML readiness report supporting all 6 Boab themes.</summary>
public static class HtmlReport
{
    public static void Write(BoabWorkspace ws, string outPath, HtmlTheme theme = HtmlTheme.Auto) =>
        BoabWorkspace.WriteTextAtomic(outPath, Render(ws, theme));

    public static string Render(BoabWorkspace ws, HtmlTheme theme = HtmlTheme.Auto)
    {
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var plans = BoabWorkspace.ListPlans(ws);
        var scans = BoabWorkspace.ListScans(ws);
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
        double exposedPct = total == 0 ? 0.0 : exposed * 100.0 / total;

        string? marking = systems.Count == 0
            ? null
            : systems.Max(s => s.Classification).ProtectiveLabel();

        var colorScheme = theme switch
        {
            HtmlTheme.Auto => "light dark",
            HtmlTheme.Dark => "dark",
            _ => "light"
        };

        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("<meta charset=\"utf-8\">");
        sb.AppendLine("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">");
        sb.AppendLine("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'\">");
        sb.AppendLine($"<meta name=\"color-scheme\" content=\"{colorScheme}\">");
        sb.AppendLine($"<meta name=\"generator\" content=\"Boab {ReportWriters.Version} (.NET)\">");
        sb.AppendLine("<title>Post-Quantum Cryptography Readiness Report</title>");
        sb.AppendLine("<style>");
        sb.AppendLine(PdfReport.BaseCss);
        sb.AppendLine(PdfReport.ThemeOverrideCss(theme == HtmlTheme.Auto ? HtmlTheme.Light : theme));
        if (theme == HtmlTheme.Dark)
            sb.AppendLine(":root{color-scheme:dark;--page:#0b1017;--surface:#131b26;--ink:#f1f5f9;--ink-2:#cbd5e1;--muted:#8b9ab0;--line:#243144;--track:#1c2738;--brand:#0c1729;--brand-2:#162d4d;--accent:#f97316}body{background:var(--page)}");
        if (marking != null)
            sb.AppendLine($".marking{{text-align:center;font-weight:700;font-size:12px;letter-spacing:.08em;padding:6px 12px;background:var(--surface);color:var(--ink);border-bottom:1px solid var(--line)}}@media print{{@page{{@top-center{{content:\"{marking}\"}}@bottom-center{{content:\"{marking}\"}}}}}}");
        sb.AppendLine("</style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");
        if (marking != null) sb.AppendLine($"<div class=\"marking\">{WebUtility.HtmlEncode(marking)}</div>");

        sb.AppendLine("<div style=\"max-width:1080px;margin:0 auto;padding:18px 22px\">");
        sb.AppendLine("<header class=\"masthead\" style=\"border-radius:10px;margin-bottom:14px\">");
        sb.AppendLine("<h1>Post-Quantum Cryptography Readiness Report</h1>");
        sb.AppendLine($"<p class=\"meta\">Prepared {today:d MMMM yyyy} &middot; Boab {ReportWriters.Version} (.NET) &middot; {scans.Count} scan(s) &middot; {total} asset(s)</p>");
        sb.AppendLine("</header>");

        string tone = total == 0 ? "tone-neutral" : (t1 > 0 ? "tone-critical" : (t2 > 0 ? "tone-serious" : (exposed > 0 ? "tone-warning" : "tone-good")));
        string posture = total == 0 ? "Not yet assessed" : (t1 > 0 ? "Critical exposure" : (t2 > 0 ? "High exposure" : (exposed > 0 ? "Moderate exposure" : "Low exposure")));
        sb.AppendLine($"<section class=\"hero {tone}\"><div><p class=\"eyebrow\">Overall posture</p><p class=\"posture\"><span class=\"pip\"></span>{posture}</p><p class=\"headline\">{exposed} of {total} ({exposedPct:F1}%) inventoried assets rely on quantum-vulnerable or unclassified cryptography.</p></div><div class=\"hero-figure\"><span class=\"big\">{exposedPct:F1}%</span><span class=\"cap\">exposed or unclassified</span></div></section>");

        sb.AppendLine("<section class=\"kpis\">");
        sb.AppendLine($"<div class=\"kpi\"><span class=\"kl\">Assets inventoried</span><span class=\"kv\">{total}</span><span class=\"ks\">across {systems.Count} system(s)</span></div>");
        sb.AppendLine($"<div class=\"kpi\"><span class=\"kl\">Quantum-vulnerable</span><span class=\"kv\">{exposed}</span><span class=\"ks\">{exposedPct:F1}% of inventory</span></div>");
        sb.AppendLine($"<div class=\"kpi\"><span class=\"kl\">Migrate by 2028</span><span class=\"kv\">{t1 + t2}</span><span class=\"ks\">Tier 1: {t1} &middot; Tier 2: {t2}</span></div>");
        sb.AppendLine($"<div class=\"kpi\"><span class=\"kl\">Classically broken</span><span class=\"kv\">{broken}</span><span class=\"ks\">weak today</span></div>");
        sb.AppendLine($"<div class=\"kpi\"><span class=\"kl\">Plans on file</span><span class=\"kv\">{plans.Count}</span><span class=\"ks\">ASD milestones</span></div>");
        sb.AppendLine("</section>");

        sb.AppendLine("<section class=\"card\"><h2>Highest-priority assets</h2><p class=\"sub\">Top 15 assets by Boab priority score</p>");
        if (scored.Count == 0)
        {
            sb.AppendLine("<p class=\"sub\">No assets inventoried yet.</p>");
        }
        else
        {
            sb.AppendLine("<table><thead><tr><th class=\"num\">#</th><th>Asset</th><th>Algorithm</th><th>Status</th><th class=\"num\">Score</th><th>Tier</th><th>Action</th></tr></thead><tbody>");
            for (int i = 0; i < Math.Min(15, scored.Count); i++)
            {
                var (a, s) = scored[i];
                sb.AppendLine($"<tr><td class=\"num\">{i + 1}</td><td><span class=\"an-host\">{WebUtility.HtmlEncode(MarkdownReport.CodeLocation(a) is { } place ? $"{a.Name} ({place})" : a.Name)}</span></td><td>{WebUtility.HtmlEncode(a.AlgorithmName)}</td><td>{WebUtility.HtmlEncode(a.PqcStatus.WireName())}</td><td class=\"num\"><strong>{s.Priority:F1}</strong></td><td>Tier {s.TriageTier}</td><td>{WebUtility.HtmlEncode(s.RecommendedAction)}</td></tr>");
            }
            sb.AppendLine("</tbody></table>");
        }
        sb.AppendLine("</section>");

        sb.AppendLine($"<footer style=\"color:var(--muted);font-size:11px;text-align:center;padding:8px 0\">Generated by Boab {ReportWriters.Version} (.NET) &middot; <a href=\"{ReportWriters.RepoUrl}\">{ReportWriters.RepoUrl}</a></footer>");
        sb.AppendLine("</div>");
        if (marking != null) sb.AppendLine($"<div class=\"marking\">{WebUtility.HtmlEncode(marking)}</div>");
        sb.AppendLine("</body>");
        sb.AppendLine("</html>");
        return sb.ToString();
    }
}
