using System.Diagnostics;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using Boab.Core;
using Boab.Models;

namespace Boab.Reports;

public sealed class PdfOptions
{
    public HtmlTheme Theme { get; set; } = HtmlTheme.Kimberley;
    public string? Title { get; set; }
    public string? Browser { get; set; }
}

/// <summary>
/// Public-styled Boab A4 PDF report generator. Embeds the official Boab tree
/// banner PNG, uses the Kimberley aesthetic by default, omits protective
/// markings, includes clickable links to https://github.com/jusso-dev/Boab,
/// and renders offline via headless Chrome/Edge/Chromium/Brave or WeasyPrint.
/// </summary>
public static class PdfReport
{
    private static readonly Lazy<string> LogoDataUri = new(() =>
        "data:image/png;base64," + Convert.ToBase64String(VendorRegistry.LoadBannerLogoBytes()));

    public static HtmlTheme EffectiveTheme(HtmlTheme theme) => theme switch
    {
        HtmlTheme.Auto or HtmlTheme.Kimberley => HtmlTheme.Kimberley,
        HtmlTheme.Ocean => HtmlTheme.Ocean,
        HtmlTheme.Light or HtmlTheme.Dark => HtmlTheme.Light,
        HtmlTheme.HighContrast => HtmlTheme.HighContrast,
        _ => HtmlTheme.Kimberley
    };

    public static void Write(BoabWorkspace ws, string outPath, PdfOptions options)
    {
        var html = RenderHtml(ws, options);
        RenderHtmlToPdf(html, outPath, options.Browser);
    }

    public static string RenderHtml(BoabWorkspace ws, PdfOptions options)
    {
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var systems = BoabWorkspace.LoadSystems(ws);
        var inventory = BoabWorkspace.LoadInventory(ws);
        var plans = BoabWorkspace.ListPlans(ws);
        var scans = BoabWorkspace.ListScans(ws);
        var registry = VendorRegistry.LoadMerged(ws);
        var today = DateTimeOffset.UtcNow;
        var theme = EffectiveTheme(options.Theme);

        var scored = inventory
            .Select(a => (Asset: a, Score: Scoring.ScoreAsset(a, systems.FirstOrDefault(s => s.Id == a.SystemId), today, weights)))
            .OrderByDescending(x => x.Score.Priority)
            .ToList();

        var tlsScans = scans.Where(s => s.ScanType == ScanType.TlsEndpoint)
            .GroupBy(s => s.Target)
            .Select(g => g.OrderByDescending(s => s.StartedAt).First())
            .OrderBy(s => s.Target, StringComparer.Ordinal)
            .ToList();
        bool isTlsFocused = tlsScans.Count > 0 && scans.All(s => s.ScanType == ScanType.TlsEndpoint);

        int total = scored.Count;
        int exposed = scored.Count(x => x.Asset.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown);
        int t1 = scored.Count(x => x.Score.TriageTier == 1);
        int t2 = scored.Count(x => x.Score.TriageTier == 2);
        int t3 = scored.Count(x => x.Score.TriageTier == 3);
        int t4 = scored.Count(x => x.Score.TriageTier == 4);
        int broken = scored.Count(x => x.Score.AlgorithmVulnerability >= Scoring.ClassicallyBroken);
        double exposedPct = total == 0 ? 0.0 : exposed * 100.0 / total;

        var dateStr = today.ToString("d MMMM yyyy", System.Globalization.CultureInfo.InvariantCulture);
        var titlePrefix = string.IsNullOrWhiteSpace(options.Title) ? null : options.Title.Trim();
        var docTitle = titlePrefix != null
            ? $"{titlePrefix} - Post-Quantum Cryptography Readiness Report"
            : "Post-Quantum Cryptography Readiness Report";

        var sb = new StringBuilder(32 * 1024);
        sb.AppendLine("<!DOCTYPE html>");
        sb.AppendLine("<html lang=\"en\">");
        sb.AppendLine("<head>");
        sb.AppendLine("<meta charset=\"utf-8\">");
        sb.AppendLine("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">");
        sb.AppendLine($"<meta name=\"generator\" content=\"Boab {ReportWriters.Version} (.NET)\">");
        sb.AppendLine($"<title>{Esc(docTitle)}</title>");
        sb.AppendLine("<style>");
        sb.AppendLine(BaseCss);
        sb.AppendLine(ThemeOverrideCss(theme));
        sb.AppendLine($"@page{{@bottom-left{{content:\"Generated with Boab {ReportWriters.Version} ({ReportWriters.RepoUrl}) \\00b7 {dateStr}\";font:8pt system-ui,-apple-system,\"Segoe UI\",sans-serif;color:var(--muted)}}@bottom-right{{content:\"Page \" counter(page) \" of \" counter(pages);font:600 8pt system-ui,-apple-system,\"Segoe UI\",sans-serif;color:var(--ink-2)}}}}");
        sb.AppendLine("</style>");
        sb.AppendLine("</head>");
        sb.AppendLine("<body>");

        // Header shell with official Boab tree banner + clickable repo link
        sb.AppendLine("<div class=\"header-shell\">");
        sb.AppendLine("  <div class=\"brand-bar\">");
        sb.AppendLine($"    <a href=\"{ReportWriters.RepoUrl}\"><img class=\"brand-logo\" src=\"{LogoDataUri.Value}\" alt=\"Boab - Transitioning to Post-Quantum Security\"></a>");
        sb.AppendLine("    <div class=\"brand-meta\">");
        sb.AppendLine($"      <strong>{(isTlsFocused ? "External TLS &amp; PQC Assessment" : "Post-Quantum Readiness Assessment")}</strong>");
        sb.AppendLine($"      Prepared {dateStr} &middot; Aligned to ASD 2026, 2028 &amp; 2030<br>");
        sb.AppendLine($"      Generated with Boab {ReportWriters.Version} (.NET) &middot; <a href=\"{ReportWriters.RepoUrl}\">github.com/jusso-dev/Boab</a>");
        sb.AppendLine("    </div>");
        sb.AppendLine("  </div>");
        sb.AppendLine("  <header class=\"masthead\">");
        sb.AppendLine($"    <h1>{Esc(docTitle)}</h1>");
        sb.AppendLine($"    <p class=\"meta\">Assessment scope: {scans.Count} scan(s) &middot; {total} canonical cryptographic asset(s) &middot; {systems.Count} system(s)</p>");
        sb.AppendLine("  </header>");
        sb.AppendLine("</div>");
        sb.AppendLine("<main>");

        // Hero Posture
        string tone = total == 0 ? "tone-neutral" : (t1 > 0 ? "tone-critical" : (t2 > 0 ? "tone-serious" : (exposed > 0 ? "tone-warning" : "tone-good")));
        string posture = total == 0 ? "Not yet assessed" : (t1 > 0 ? "Critical exposure" : (t2 > 0 ? "High exposure" : (exposed > 0 ? "Moderate exposure" : "Low exposure")));
        string eyebrow = titlePrefix != null ? $"Overall posture &middot; {Esc(titlePrefix)}" : "Overall posture";
        string headline = total == 0
            ? "No cryptographic assets have been inventoried yet. Run Boab scanners to establish an ASD 2026 baseline."
            : $"<strong>{exposed} of {total} ({exposedPct:F1}%)</strong> inventoried cryptographic assets rely on quantum-vulnerable or unclassified cryptography. <strong>{t1 + t2}</strong> require migration inside the ASD 2028 window and <strong>{broken}</strong> use classically broken algorithms.";

        sb.AppendLine($"<section class=\"hero {tone}\"><div><p class=\"eyebrow\">{eyebrow}</p><p class=\"posture\"><span class=\"pip\"></span>{Esc(posture)}</p><p class=\"headline\">{headline}</p></div><div class=\"hero-figure\"><span class=\"big\">{exposedPct:F1}%</span><span class=\"cap\">of inventoried assets are quantum-vulnerable or unclassified</span></div></section>");

        // KPIs
        sb.AppendLine("<section class=\"kpis\">");
        sb.AppendLine($"  <div class=\"kpi\"><span class=\"kl\">Assets inventoried</span><span class=\"kv\">{total}</span><span class=\"ks\">across {systems.Count} system(s)</span></div>");
        sb.AppendLine($"  <div class=\"kpi\"><span class=\"kl\">Quantum-vulnerable</span><span class=\"kv\">{exposed}</span><span class=\"ks\">{exposedPct:F1}% of inventory</span></div>");
        sb.AppendLine($"  <div class=\"kpi\"><span class=\"kl\">Migrate by 2028</span><span class=\"kv\">{t1 + t2}</span><span class=\"ks\">Tier 1: {t1} &middot; Tier 2: {t2}</span></div>");
        sb.AppendLine($"  <div class=\"kpi\"><span class=\"kl\">Classically broken</span><span class=\"kv\">{broken}</span><span class=\"ks\">weak even without a quantum computer</span></div>");
        sb.AppendLine($"  <div class=\"kpi\"><span class=\"kl\">Plans on file</span><span class=\"kv\">{plans.Count}</span><span class=\"ks\">ASD transition milestones</span></div>");
        sb.AppendLine("</section>");

        // Recommended Actions
        sb.AppendLine("<section class=\"card card-avoid\"><h2>Recommended actions</h2><p class=\"sub\">Prioritised next steps aligned to ASD post-quantum transition milestones</p><ol class=\"actions\">");
        if (t1 > 0) sb.AppendLine($"  <li><strong>Migrate {t1} Tier 1 asset(s) first.</strong> These combine high exposure with a practical path ahead of the 2028 milestone.</li>");
        if (broken > 0) sb.AppendLine($"  <li><strong>Replace {broken} classically broken asset(s) immediately</strong> (MD5, SHA-1, RSA-1024, 3DES, RC4).</li>");
        if (t2 > 0) sb.AppendLine($"  <li><strong>Schedule {t2} Tier 2 asset(s) inside the 2028 window,</strong> starting with long-lived and partner-managed systems.</li>");
        if (plans.Count == 0 && total > 0) sb.AppendLine("  <li><strong>Generate ASD transition plans</strong> with <code>boab plan generate --milestone 2028</code> and <code>--milestone 2030</code>.</li>");
        sb.AppendLine("  <li><strong>Verify PQ hybrid TLS support</strong> with OpenSSL 3.5+ (<code>X25519MLKEM768</code>) and track progress via <code>boab snapshot save</code> and <code>boab diff</code>.</li>");
        sb.AppendLine("</ol></section>");

        // ASD Milestones
        sb.AppendLine("<section class=\"card card-avoid\"><h2>ASD transition milestones</h2><p class=\"sub\">Australian Signals Directorate (ASD) guidance for post-quantum migration</p><ul class=\"milestones\">");
        sb.AppendLine($"  <li><span class=\"year\">2026</span><span class=\"mt\">Refined transition plan</span><span class=\"md\">Complete cryptographic inventory across external and internal estates and agree a funded transition plan.</span><span class=\"badge {(plans.Count > 0 ? "b-good" : "b-warning")}\"><span class=\"pip\"></span>{(plans.Count > 0 ? "Plan on file" : "Baseline established")}</span></li>");
        sb.AppendLine($"  <li><span class=\"year\">2028</span><span class=\"mt\">Implementation begins</span><span class=\"md\">Migrate Tier 1 and Tier 2 systems, enforce hybrid PQ key exchange on public TLS, and build certificate agility.</span><span class=\"badge {(plans.Any(p => p.Milestone == TargetMilestone.Y2028) ? "b-hybrid" : "b-warning")}\"><span class=\"pip\"></span>{(t1 + t2)} asset(s) in scope</span></li>");
        sb.AppendLine("  <li><span class=\"year\">2030</span><span class=\"mt\">Implementation complete</span><span class=\"md\">Retire legacy classical asymmetric cryptography across in-scope systems as FIPS 203/204/205 adoption completes.</span><span class=\"badge b-neutral\"><span class=\"pip\"></span>Dependent on WebPKI CAs</span></li>");
        sb.AppendLine("</ul></section>");

        // System Exposure
        if (systems.Count > 0)
        {
            sb.AppendLine("<section class=\"card card-avoid\"><h2>System exposure</h2><p class=\"sub\">Registered business systems and observed cryptographic posture</p>");
            sb.AppendLine("<table><thead><tr><th style=\"width:30%\">System</th><th style=\"width:14%\">Criticality</th><th class=\"num\" style=\"width:10%\">Assets</th><th class=\"num\" style=\"width:11%\">Exposed</th><th class=\"num\" style=\"width:11%\">Tier 1/2</th><th class=\"num\" style=\"width:10%\">Peak</th><th style=\"width:14%\">Status</th></tr></thead><tbody>");
            foreach (var sys in systems)
            {
                var sa = scored.Where(x => x.Asset.SystemId == sys.Id).ToList();
                var se = sa.Count(x => x.Asset.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown);
                var st12 = sa.Count(x => x.Score.TriageTier <= 2);
                var peak = sa.Count == 0 ? 0.0 : sa.Max(x => x.Score.Priority);
                var soci = sys.IsSoci ? "<span class=\"tag\">SOCI</span>" : "";
                var stBadge = sa.Count == 0 ? "<span class=\"badge b-neutral\"><span class=\"pip\"></span>No assets</span>"
                    : (st12 > 0 ? "<span class=\"badge b-vulnerable\"><span class=\"pip\"></span>Action needed</span>"
                    : (se > 0 ? "<span class=\"badge b-warning\"><span class=\"pip\"></span>Track to 2030</span>"
                    : "<span class=\"badge b-good\"><span class=\"pip\"></span>Protected</span>"));
                sb.AppendLine($"  <tr><td><span class=\"an\">{Esc(sys.Name)}{soci}</span>{(string.IsNullOrWhiteSpace(sys.Description) ? "" : $"<span class=\"aa\">{Esc(sys.Description)}</span>")}</td><td>{Esc(sys.Criticality.ToString())}</td><td class=\"num\">{sa.Count}</td><td class=\"num\">{se}</td><td class=\"num\">{st12}</td><td class=\"num\">{peak:F1}</td><td>{stBadge}</td></tr>");
            }
            sb.AppendLine("</tbody></table></section>");
        }

        // 2-column grid: Quantum Exposure + Migration Priority
        int vulnCnt = scored.Count(x => x.Asset.PqcStatus == PqcStatus.Vulnerable);
        int unkCnt = scored.Count(x => x.Asset.PqcStatus == PqcStatus.Unknown);
        int hybCnt = scored.Count(x => x.Asset.PqcStatus == PqcStatus.Hybrid);
        int resCnt = scored.Count(x => x.Asset.PqcStatus == PqcStatus.Resistant);
        int symCnt = scored.Count(x => x.Asset.PqcStatus == PqcStatus.SymmetricOk);

        sb.AppendLine("<div class=\"grid2\">");
        sb.AppendLine("  <section class=\"card\"><h2>Quantum exposure</h2><p class=\"sub\">Inventoried assets by post-quantum cryptographic status</p><div class=\"stack\">");
        if (total > 0)
        {
            if (vulnCnt > 0) sb.AppendLine($"    <span class=\"seg s-vulnerable\" style=\"width:{vulnCnt * 100.0 / total:F1}%\"></span>");
            if (unkCnt > 0) sb.AppendLine($"    <span class=\"seg s-unknown\" style=\"width:{unkCnt * 100.0 / total:F1}%\"></span>");
            if (hybCnt > 0) sb.AppendLine($"    <span class=\"seg s-hybrid\" style=\"width:{hybCnt * 100.0 / total:F1}%\"></span>");
            if (resCnt > 0) sb.AppendLine($"    <span class=\"seg s-resistant\" style=\"width:{resCnt * 100.0 / total:F1}%\"></span>");
            if (symCnt > 0) sb.AppendLine($"    <span class=\"seg s-symmetric\" style=\"width:{symCnt * 100.0 / total:F1}%\"></span>");
        }
        sb.AppendLine("  </div><ul class=\"legend\">");
        sb.AppendLine($"    <li><span class=\"key s-vulnerable\"></span><span class=\"lk\">Vulnerable</span><span class=\"lv\">{vulnCnt}</span><span class=\"ld\">Breakable by a future quantum computer</span></li>");
        sb.AppendLine($"    <li><span class=\"key s-unknown\"></span><span class=\"lk\">Unknown</span><span class=\"lv\">{unkCnt}</span><span class=\"ld\">Not yet classified; scored conservatively</span></li>");
        sb.AppendLine($"    <li><span class=\"key s-hybrid\"></span><span class=\"lk\">Hybrid PQ/T</span><span class=\"lv\">{hybCnt}</span><span class=\"ld\">Classical plus post-quantum hybrid</span></li>");
        sb.AppendLine($"    <li><span class=\"key s-resistant\"></span><span class=\"lk\">Quantum-resistant</span><span class=\"lv\">{resCnt}</span><span class=\"ld\">NIST FIPS 203 / 204 / 205 standard</span></li>");
        sb.AppendLine($"    <li><span class=\"key s-symmetric\"></span><span class=\"lk\">Symmetric OK</span><span class=\"lv\">{symCnt}</span><span class=\"ld\">Strong symmetric cipher or hash</span></li>");
        sb.AppendLine("  </ul></section>");

        int maxT = Math.Max(1, new[] { t1, t2, t3, t4 }.Max());
        sb.AppendLine("  <section class=\"card\"><h2>Migration priority</h2><p class=\"sub\">Inventoried assets by ASD triage tier</p><ul class=\"bars\">");
        sb.AppendLine($"    <li><div class=\"bl\"><strong>Tier 1</strong><span>Migrate before 2028</span></div><span class=\"track\"><span class=\"fill t-1\" style=\"width:{t1 * 100.0 / maxT:F1}%\"></span></span><span class=\"bv\">{t1}</span></li>");
        sb.AppendLine($"    <li><div class=\"bl\"><strong>Tier 2</strong><span>Inside the 2028 window</span></div><span class=\"track\"><span class=\"fill t-2\" style=\"width:{t2 * 100.0 / maxT:F1}%\"></span></span><span class=\"bv\">{t2}</span></li>");
        sb.AppendLine($"    <li><div class=\"bl\"><strong>Tier 3</strong><span>Replace 2029–2030</span></div><span class=\"track\"><span class=\"fill t-3\" style=\"width:{t3 * 100.0 / maxT:F1}%\"></span></span><span class=\"bv\">{t3}</span></li>");
        sb.AppendLine($"    <li><div class=\"bl\"><strong>Tier 4</strong><span>Monitor</span></div><span class=\"track\"><span class=\"fill t-4\" style=\"width:{t4 * 100.0 / maxT:F1}%\"></span></span><span class=\"bv\">{t4}</span></li>");
        sb.AppendLine("  </ul></section>");
        sb.AppendLine("</div>");

        // TLS Endpoint table (when TLS scans exist)
        if (tlsScans.Count > 0)
        {
            if (tlsScans.Count >= 10) sb.AppendLine("<div class=\"page-break\"></div>");
            sb.AppendLine($"<section class=\"card\"><h2>TLS endpoint inventory ({tlsScans.Count} endpoint(s))</h2><p class=\"sub\">Scanned TLS endpoints with negotiated version, cipher suite, key exchange, and leaf certificate</p>");
            sb.AppendLine("<table><thead><tr><th class=\"num\" style=\"width:4%\">#</th><th style=\"width:28%\">Endpoint</th><th style=\"width:20%\">TLS &amp; cipher</th><th style=\"width:16%\">Key exchange</th><th style=\"width:22%\">Leaf certificate</th><th style=\"width:10%\">Expires</th></tr></thead><tbody>");
            for (int i = 0; i < tlsScans.Count; i++)
            {
                var sc = tlsScans[i];
                var ep = sc.Findings.FirstOrDefault(f => f.Evidence["kind"]?.GetValue<string>() == "tls_endpoint");
                var leaf = sc.Findings.FirstOrDefault(f => f.Evidence["kind"]?.GetValue<string>() == "tls_certificate");
                if (sc.Status == ScanStatus.Completed && ep != null)
                {
                    var ver = ep.Evidence["tls_version"]?.GetValue<string>() ?? "TLS";
                    var suite = ep.Evidence["cipher_suite"]?.GetValue<string>() ?? "-";
                    var grp = ep.Evidence["negotiated_group"]?.GetValue<string>() ?? "classical";
                    var pqc = ep.Evidence["pqc_status"]?.GetValue<string>() ?? "vulnerable";
                    var kexBadge = pqc == "hybrid"
                        ? $"<span class=\"badge b-hybrid\"><span class=\"pip\"></span>{Esc(grp)}</span>"
                        : $"<span class=\"badge b-vulnerable\"><span class=\"pip\"></span>Classical ({Esc(grp)})</span>";
                    var pk = leaf?.Evidence["public_key_algorithm"]?.GetValue<string>() ?? "-";
                    var bits = leaf?.Evidence["public_key_bits"]?.ToJsonString();
                    var iss = leaf?.Evidence["issuer"]?.GetValue<string>() ?? "";
                    var expTs = leaf?.Evidence["not_after_unix"]?.GetValue<long>();
                    var exp = expTs.HasValue ? DateTimeOffset.FromUnixTimeSeconds(expTs.Value).ToString("dd MMM yyyy", System.Globalization.CultureInfo.InvariantCulture) : "-";
                    sb.AppendLine($"  <tr><td class=\"num\">{i + 1}</td><td><span class=\"an-host\">{Esc(sc.Target)}</span></td><td><span class=\"an\">{Esc(ver)}</span><span class=\"aa\">{Esc(suite)}</span></td><td>{kexBadge}</td><td><span class=\"an\">{Esc(bits != null ? $"{pk}-{bits}" : pk)}</span><span class=\"aa\">{Esc(iss)}</span></td><td class=\"nowrap\">{Esc(exp)}</td></tr>");
                }
                else
                {
                    sb.AppendLine($"  <tr><td class=\"num\">{i + 1}</td><td><span class=\"an-host\">{Esc(sc.Target)}</span></td><td><span class=\"aa\">Failed</span></td><td><span class=\"badge b-neutral\"><span class=\"pip\"></span>Handshake failed</span></td><td colspan=\"2\"><span class=\"aa\">{Esc(sc.ErrorMessage ?? "No TLS response")}</span></td></tr>");
                }
            }
            sb.AppendLine("</tbody></table></section>");
        }

        // Highest-priority assets (for general / mixed workspaces)
        if (!isTlsFocused && scored.Count > 0)
        {
            sb.AppendLine("<section class=\"card\"><h2>Highest-priority cryptographic assets</h2><p class=\"sub\">Top 15 assets ranked by Boab priority score (0–10)</p>");
            sb.AppendLine("<table><thead><tr><th class=\"num\" style=\"width:4%\">#</th><th style=\"width:28%\">Asset</th><th style=\"width:14%\">System</th><th style=\"width:13%\">Status</th><th class=\"num\" style=\"width:8%\">Score</th><th style=\"width:9%\">Tier</th><th style=\"width:24%\">Recommended action</th></tr></thead><tbody>");
            for (int i = 0; i < Math.Min(15, scored.Count); i++)
            {
                var (a, s) = scored[i];
                var sysName = systems.FirstOrDefault(x => x.Id == a.SystemId)?.Name ?? "Unassigned";
                var brokenTag = s.AlgorithmVulnerability >= Scoring.ClassicallyBroken ? "<span class=\"tag tag-broken\">Broken today</span>" : "";
                var stClass = a.PqcStatus switch { PqcStatus.Vulnerable => "b-vulnerable", PqcStatus.Hybrid => "b-hybrid", PqcStatus.Resistant => "b-resistant", PqcStatus.SymmetricOk => "b-symmetric", _ => "b-unknown" };
                sb.AppendLine($"  <tr><td class=\"num\">{i + 1}</td><td><span class=\"an-host\">{Esc(a.Name)}{brokenTag}</span><span class=\"aa\">{Esc(a.AssetType.ToString())} &middot; {Esc(a.AlgorithmName)}</span></td><td>{Esc(sysName)}</td><td><span class=\"badge {stClass}\"><span class=\"pip\"></span>{Esc(a.PqcStatus.WireName())}</span></td><td class=\"num\"><strong>{s.Priority:F1}</strong></td><td><span class=\"badge b-t{s.TriageTier}\"><span class=\"pip\"></span>Tier {s.TriageTier}</span></td><td style=\"color:var(--ink-2)\">{Esc(s.RecommendedAction)}</td></tr>");
            }
            sb.AppendLine("</tbody></table></section>");
        }

        // Methodology & Repository Attribution
        sb.AppendLine("<section class=\"card card-avoid method\" style=\"margin-bottom:0\"><h2>Methodology &amp; scope notes</h2><p class=\"sub\">Offline-first assessment controls and Boab risk scoring model</p><div class=\"method-grid\">");
        sb.AppendLine($"  <div><h3>1. Non-intrusive collection</h3><p>Boab operates air-gapped by default. Only <code>boab scan tls</code> opens network sockets, performing standard sequential TLS 1.3/1.2 handshakes (rate-limited, zero HTTP payloads). Codebase, certificate store, host, and KMS scanners read local files only and never record private key bytes.</p><h3>2. Risk scoring &amp; triage</h3><p>Assets are scored 0&ndash;10 across algorithm vulnerability ({weights.AlgoVulnWeight * 100:F0}%), HNDL exposure ({weights.HndlWeight * 100:F0}%), data sensitivity ({weights.DataSensWeight * 100:F0}%), system criticality ({weights.SysCritWeight * 100:F0}%), and migration difficulty ({weights.MigDiffWeight * 100:F0}%).</p></div>");
        sb.AppendLine($"  <div><h3>3. Vendor &amp; PQ verification notes</h3><p>This build embeds {registry.Entries.Count} vendor PQC registry entries directly inside the self-contained .NET binary. Confirm hybrid ML-KEM support (such as <code>X25519MLKEM768</code>) with OpenSSL 3.5+ where OS TLS stacks differ.</p><h3>4. Point-in-time snapshot</h3><p>Findings reflect observations recorded in the Boab workspace on <strong>{dateStr}</strong>.</p></div>");
        sb.AppendLine("</div>");
        sb.AppendLine($"<div class=\"repo-footer\"><span>Generated with <strong>Boab {ReportWriters.Version} (.NET)</strong> &middot; Open-source PQC readiness &amp; CBOM CLI for ASD-aligned transition planning</span><a href=\"{ReportWriters.RepoUrl}\">{ReportWriters.RepoUrl}</a></div>");
        sb.AppendLine("</section></main></body></html>");

        return sb.ToString();
    }

    public static void RenderHtmlToPdf(string html, string outPath, string? explicitBrowser)
    {
        var (enginePath, isWeasy) = ResolvePdfEngine(explicitBrowser);
        var tmpDir = Path.Combine(Path.GetTempPath(), $"boab-pdf-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var htmlPath = Path.Combine(tmpDir, "report.html");
            var pdfPath = Path.Combine(tmpDir, "report.pdf");
            var profileDir = Path.Combine(tmpDir, "chrome-profile");
            File.WriteAllText(htmlPath, html, new UTF8Encoding(false));

            if (isWeasy)
            {
                var psi = new ProcessStartInfo(enginePath) { RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false };
                psi.ArgumentList.Add(htmlPath);
                psi.ArgumentList.Add(pdfPath);
                using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"failed to launch {enginePath}");
                proc.WaitForExit();
                if (proc.ExitCode != 0 || !File.Exists(pdfPath))
                    throw new InvalidOperationException($"weasyprint failed: {proc.StandardError.ReadToEnd().Trim()}");
            }
            else
            {
                var fileUri = new Uri(htmlPath).AbsoluteUri;
                bool ok = false;
                string lastErr = "";
                int attempt = 0;
                foreach (var flag in new[] { "--headless=new", "--headless" })
                {
                    var attemptProfile = Path.Combine(profileDir, $"attempt-{attempt++}");
                    var psi = new ProcessStartInfo(enginePath) { RedirectStandardError = true, RedirectStandardOutput = true, UseShellExecute = false };
                    psi.ArgumentList.Add(flag);
                    psi.ArgumentList.Add("--disable-gpu");
                    psi.ArgumentList.Add("--no-first-run");
                    psi.ArgumentList.Add("--no-default-browser-check");
                    psi.ArgumentList.Add("--disable-background-networking");
                    psi.ArgumentList.Add("--disable-component-update");
                    psi.ArgumentList.Add("--disable-crash-reporter");
                    psi.ArgumentList.Add("--disable-extensions");
                    psi.ArgumentList.Add("--disable-sync");
                    psi.ArgumentList.Add("--no-pdf-header-footer");
                    if (RuntimeInformation.IsOSPlatform(OSPlatform.Linux)) psi.ArgumentList.Add("--no-sandbox");
                    psi.ArgumentList.Add($"--user-data-dir={attemptProfile}");
                    psi.ArgumentList.Add($"--print-to-pdf={pdfPath}");
                    psi.ArgumentList.Add(fileUri);

                    using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"failed to launch {enginePath}");
                    lastErr = proc.StandardError.ReadToEnd();
                    proc.WaitForExit();
                    if (File.Exists(pdfPath) && IsCompletePdf(File.ReadAllBytes(pdfPath))) { ok = true; break; }
                }
                if (!ok) throw new InvalidOperationException($"headless browser PDF render failed ({enginePath}): {lastErr.Trim()}");
            }

            var bytes = File.ReadAllBytes(pdfPath);
            if (!IsCompletePdf(bytes))
                throw new InvalidOperationException($"PDF renderer at {enginePath} did not produce a valid, complete PDF");
            BoabWorkspace.WriteBytesAtomic(outPath, bytes);
        }
        finally
        {
            try { Directory.Delete(tmpDir, true); } catch { }
        }
    }

    private static bool IsCompletePdf(byte[] bytes)
    {
        if (bytes.Length < 16 || Encoding.ASCII.GetString(bytes, 0, 5) != "%PDF-") return false;
        int tailStart = Math.Max(0, bytes.Length - 1024);
        return Encoding.ASCII.GetString(bytes, tailStart, bytes.Length - tailStart).Contains("%%EOF", StringComparison.Ordinal);
    }

    private static (string Path, bool IsWeasyPrint) ResolvePdfEngine(string? explicitBrowser)
    {
        var candidates = new List<string>();
        if (!string.IsNullOrWhiteSpace(explicitBrowser))
        {
            candidates.Add(explicitBrowser);
        }
        else if (!string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("BOAB_PDF_BROWSER")))
        {
            candidates.Add(Environment.GetEnvironmentVariable("BOAB_PDF_BROWSER")!.Trim());
        }
        else
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.OSX))
            {
                candidates.AddRange([
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                    "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
                    "/Applications/Chromium.app/Contents/MacOS/Chromium"
                ]);
            }
            else if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                foreach (var envKey in new[] { "PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA" })
                {
                    var b = Environment.GetEnvironmentVariable(envKey);
                    if (string.IsNullOrEmpty(b)) continue;
                    candidates.Add(Path.Combine(b, @"Google\Chrome\Application\chrome.exe"));
                    candidates.Add(Path.Combine(b, @"Microsoft\Edge\Application\msedge.exe"));
                    candidates.Add(Path.Combine(b, @"BraveSoftware\Brave-Browser\Application\brave.exe"));
                }
            }
            candidates.AddRange(["google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge", "msedge", "brave-browser", "chrome", "weasyprint"]);
        }

        foreach (var c in candidates)
        {
            var found = FindExecutable(c);
            if (found != null)
                return (found, Path.GetFileName(found).Contains("weasyprint", StringComparison.OrdinalIgnoreCase));
        }

        if (!string.IsNullOrWhiteSpace(explicitBrowser))
            throw new InvalidOperationException($"specified PDF browser/renderer not found or not executable: {explicitBrowser}");
        throw new InvalidOperationException("no supported PDF renderer found. Install Google Chrome, Microsoft Edge, Chromium, Brave, or WeasyPrint, or pass --browser <path> (or set BOAB_PDF_BROWSER).");
    }

    private static string? FindExecutable(string candidate)
    {
        if (Path.IsPathRooted(candidate) || candidate.Contains('/') || candidate.Contains('\\'))
            return File.Exists(candidate) ? candidate : null;
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var full = Path.Combine(dir, candidate);
            if (File.Exists(full)) return full;
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows) && File.Exists(full + ".exe"))
                return full + ".exe";
        }
        return null;
    }

    private static string Esc(string s) => WebUtility.HtmlEncode(s);

    internal static string ThemeOverrideCss(HtmlTheme theme) => theme switch
    {
        HtmlTheme.Ocean => ":root{--page:#f0f6fb;--surface:#ffffff;--ink:#0b1f33;--ink-2:#334e68;--muted:#627d98;--line:#d6e4f0;--track:#e6f0f8;--brand:#08203e;--brand-2:#144675;--accent:#0ea5e9;--critical:#dc2626;--serious:#ea580c;--warning:#d97706;--good:#059669;--neutral:#64748b;--hybrid:#0284c7;--symmetric:#1d4ed8}.masthead{background:radial-gradient(circle at 86% 18%,rgba(14,165,233,.28),transparent 44%),linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%)}.masthead .meta{color:#cfe3f7}",
        HtmlTheme.Light or HtmlTheme.Dark => ":root{--page:#f4f6f9;--surface:#ffffff;--ink:#0f172a;--ink-2:#334155;--muted:#64748b;--line:#e2e8f0;--track:#eef2f6;--brand:#10233d;--brand-2:#1d3b66;--accent:#d9622b;--critical:#d03b3b;--serious:#ec835a;--warning:#fab219;--good:#0ca30c;--neutral:#8a94a6;--hybrid:#2563eb;--symmetric:#1d4ed8}.masthead{background:linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%)}.masthead .meta{color:#c8d3e1}",
        HtmlTheme.HighContrast => ":root{--page:#ffffff;--surface:#ffffff;--ink:#000000;--ink-2:#111111;--muted:#222222;--line:#000000;--track:#e5e5e5;--brand:#000000;--brand-2:#111111;--accent:#ffbf00;--critical:#b00020;--serious:#b84300;--warning:#8a5a00;--good:#006400;--neutral:#404040;--hybrid:#0044cc;--symmetric:#003380}.masthead{background:#000000}.masthead .meta{color:#ffffff}.card,.hero,.kpi,.badge,.milestones li,.header-shell{border:2px solid #000000}",
        _ => ""
    };

    internal const string BaseCss = """
:root{color-scheme:light;--page:#faf5ee;--surface:#fffdf9;--ink:#231812;--ink-2:#544035;--muted:#7e6759;--line:#e7dacb;--track:#f2e7d9;--brand:#3d1b10;--brand-2:#8c3817;--accent:#e88d2a;--critical:#c9332b;--serious:#dd6b20;--warning:#d69e2e;--good:#1a7f5a;--neutral:#8d7b70;--hybrid:#147a74;--symmetric:#1e6091}
*{box-sizing:border-box}
body{margin:0;background:#ffffff;color:var(--ink);font:11px/1.46 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;-webkit-print-color-adjust:exact;print-color-adjust:exact}
@page{size:A4 portrait;margin:13mm 12mm 14mm 12mm}
@page :first{margin-top:9mm}
a{color:var(--brand-2);text-decoration:none;font-weight:600}
code{font:0.87em/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:break-word}
.header-shell{border:1px solid var(--line);border-radius:10px;overflow:hidden;margin-bottom:11px;break-inside:avoid}
.brand-bar{background:#ffffff;padding:10px 18px 8px;display:flex;align-items:center;justify-content:space-between;gap:16px}
.brand-logo{height:56px;width:auto;display:block}
.brand-meta{text-align:right;color:var(--muted);font-size:9.3px;line-height:1.45}
.brand-meta strong{display:block;color:var(--brand);font-size:11px}
.masthead{background:radial-gradient(circle at 84% 20%,rgba(232,141,42,.32),transparent 46%),linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%);color:#ffffff;padding:14px 20px 15px;border-top:3px solid var(--accent)}
.masthead h1{margin:0 0 4px;font-size:20px;line-height:1.18;font-weight:700}
.masthead .meta{margin:2px 0 0;color:#f3dfd0;font-size:10px}
.card,.hero,.kpi{background:var(--surface);border:1px solid var(--line);border-radius:10px}
.card{padding:11px 15px;margin:0 0 9px}
.card-avoid{break-inside:avoid}
.card h2{margin:0 0 2px;font-size:13.2px;color:var(--brand);break-after:avoid}
.sub{margin:0 0 9px;color:var(--muted);font-size:9.8px;break-after:avoid}
.hero{display:flex;gap:18px;align-items:center;justify-content:space-between;padding:13px 17px;margin:0 0 10px;border-left:7px solid var(--tone);break-inside:avoid}
.tone-critical{--tone:var(--critical)}.tone-serious{--tone:var(--serious)}.tone-warning{--tone:var(--warning)}.tone-good{--tone:var(--good)}.tone-hybrid{--tone:var(--hybrid)}.tone-neutral{--tone:var(--neutral)}
.eyebrow{margin:0;color:var(--muted);font-size:9px;text-transform:uppercase;letter-spacing:0.1em;font-weight:700}
.posture{margin:2px 0 5px;font-size:17.5px;font-weight:700;display:flex;align-items:center;gap:8px;color:var(--ink)}
.posture .pip{width:10px;height:10px;border-radius:50%;background:var(--tone);flex:none}
.headline{margin:0;color:var(--ink-2);font-size:10.4px;line-height:1.46;max-width:485px}
.hero-figure{flex:none;text-align:right;max-width:162px}
.hero-figure .big{display:block;font-size:36px;line-height:1;font-weight:700;color:var(--brand);font-variant-numeric:tabular-nums}
.hero-figure .cap{display:block;margin-top:5px;color:var(--muted);font-size:9.3px;line-height:1.3}
.kpis{display:grid;grid-template-columns:repeat(5,minmax(0,1fr));gap:9px;margin:0 0 10px;break-inside:avoid}
.kpi{padding:9px 11px;display:flex;flex-direction:column;gap:2px;border-top:3px solid var(--accent)}
.kl{color:var(--muted);font-size:8.4px;text-transform:uppercase;letter-spacing:0.06em;font-weight:700}
.kv{font-size:20px;font-weight:700;line-height:1.12;color:var(--ink);font-variant-numeric:tabular-nums}
.ks{color:var(--ink-2);font-size:9px;line-height:1.28}
.actions{margin:4px 0 0;padding-left:17px}
.actions li{margin:0 0 5px;padding-left:3px;color:var(--ink-2);font-size:10.1px;line-height:1.4}
.actions li::marker{color:var(--accent);font-weight:700}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:11px;margin:0 0 10px;break-inside:avoid}
.grid2 .card{margin:0}
.stack{display:flex;gap:2px;height:15px;border-radius:5px;overflow:hidden;margin:0 0 10px;background:var(--track)}
.seg{display:block;min-width:4px}
.s-vulnerable{background:var(--critical)}.s-unknown{background:var(--warning)}.s-hybrid{background:var(--hybrid)}.s-resistant{background:var(--good)}.s-symmetric{background:var(--symmetric)}
.legend,.bars,.milestones{list-style:none;margin:0;padding:0}
.legend li{display:grid;grid-template-columns:11px 1fr auto;column-gap:8px;align-items:center;padding:4px 0;border-top:1px solid var(--line)}
.legend li:first-child{border-top:0}
.key{display:inline-block;width:10px;height:10px;border-radius:3px}
.lk{font-weight:600;font-size:9.8px}.lv{font-weight:700;text-align:right;font-variant-numeric:tabular-nums;font-size:9.8px}.ld{grid-column:2/4;color:var(--muted);font-size:8.8px}
.bars li{display:grid;grid-template-columns:138px 1fr 26px;gap:9px;align-items:center;padding:4px 0;border-top:1px solid var(--line)}
.bars li:first-child{border-top:0}
.bl{display:flex;flex-direction:column;line-height:1.22;font-size:9.6px}.bl span{color:var(--muted);font-size:8.5px}
.track{display:block;height:12px;background:var(--track);border-radius:4px;overflow:hidden}
.fill{display:block;height:100%;border-radius:0 4px 4px 0;min-width:2px}
.t-1{background:var(--critical)}.t-2{background:var(--serious)}.t-3{background:var(--warning)}.t-4{background:var(--neutral)}.t-hybrid{background:var(--hybrid)}
.bv{text-align:right;font-weight:700;font-variant-numeric:tabular-nums;font-size:9.8px}
.milestones{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.milestones li{border:1px solid var(--line);border-top:4px solid var(--hybrid);border-radius:8px;padding:9px 11px;display:flex;flex-direction:column;gap:4px;align-items:flex-start;break-inside:avoid}
.year{font-size:18px;font-weight:700;line-height:1;color:var(--brand)}.mt{font-weight:600;font-size:10.3px}.md{color:var(--ink-2);font-size:9.2px;line-height:1.38;flex:1}
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 7px 2px 6px;border:1px solid var(--line);border-radius:999px;font-size:8.6px;font-weight:600;white-space:nowrap;background:#ffffff;color:var(--ink)}
.badge .pip{width:6.5px;height:6.5px;border-radius:50%;flex:none}
.b-vulnerable .pip,.b-t1 .pip{background:var(--critical)}.b-unknown .pip,.b-warning .pip,.b-t3 .pip{background:var(--warning)}.b-hybrid .pip{background:var(--hybrid)}.b-resistant .pip,.b-good .pip{background:var(--good)}.b-symmetric .pip{background:var(--symmetric)}.b-t2 .pip{background:var(--serious)}.b-t4 .pip,.b-neutral .pip{background:var(--neutral)}
.tag{display:inline-block;margin-left:4px;padding:0 5px;border-radius:4px;background:var(--brand-2);color:#ffffff;font-size:7.8px;font-weight:700;vertical-align:1px}
.tag-broken{background:var(--critical)}
table{width:100%;border-collapse:collapse;font-size:9.4px}
thead{display:table-header-group}
th{text-align:left;color:var(--muted);font-size:8.2px;text-transform:uppercase;letter-spacing:0.05em;font-weight:700;padding:5px 6px;border-bottom:2px solid var(--line);white-space:nowrap}
td{padding:4.5px 6px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr{break-inside:avoid}
tbody tr:last-child td{border-bottom:0}
.num{text-align:right;font-variant-numeric:tabular-nums}.nowrap{white-space:nowrap}
.an{display:block;font-weight:600;color:var(--ink);font-size:9.4px}
.an-host{display:block;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:600;font-size:8.5px;color:var(--brand);overflow-wrap:break-word}
.aa{display:block;color:var(--muted);font-size:8.2px;margin-top:1px;overflow-wrap:anywhere}
.method p{color:var(--ink-2);font-size:9.2px;line-height:1.38;margin:0 0 5px}
.method h3{margin:0 0 3px;font-size:10.3px;color:var(--brand)}
.method-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.repo-footer{margin-top:8px;padding-top:6px;border-top:1px solid var(--line);font-size:8.8px;color:var(--muted);display:flex;justify-content:space-between;align-items:center}
.page-break{page-break-before:always;break-before:page}
""";
}
