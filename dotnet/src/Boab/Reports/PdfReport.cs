using System.Diagnostics;
using System.Globalization;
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

    /// <summary>The page the PDF is printed from: the same bytes as the Rust edition's (`src/report/pdf.rs`).</summary>
    public static string RenderHtml(BoabWorkspace ws, PdfOptions options)
    {
        var weights = BoabWorkspace.LoadConfig(ws).Scoring;
        var systems = BoabWorkspace.LoadSystems(ws);
        var byId = systems.ToDictionary(s => s.Id);
        var plans = BoabWorkspace.ListPlans(ws);
        var scans = BoabWorkspace.ListScans(ws);
        var vendors = VendorRegistry.LoadMerged(ws).Entries.Count;
        var today = DateTimeOffset.UtcNow;
        var scored = BoabWorkspace.LoadInventory(ws)
            .Select(a =>
            {
                var system = a.SystemId is { } id ? byId.GetValueOrDefault(id) : null;
                return new Row(a, system, Scoring.ScoreAsset(a, system, today, weights));
            })
            .OrderByDescending(r => r.Score.Priority)
            .ToList();
        var tls = TlsSummary.Of(scans, scored.Select(r => (r.Asset, r.System)));
        var tlsOnly = tls.Endpoints.Count > 0 && scans.All(s => s.ScanType == ScanType.TlsEndpoint);
        var figures = new Figures(scored, scans, ScanCoverage.Of(ws, scans));
        var date = HtmlReport.HumanDate(today);
        var subject = string.IsNullOrWhiteSpace(options.Title) ? null : options.Title.Trim();
        var title = Esc((subject is null ? "" : $"{subject} - ") + "Post-Quantum Cryptography Readiness Report");
        var theme = EffectiveTheme(options.Theme);

        var h = new StringBuilder();
        h.Append("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n");
        h.Append($"<meta name=\"generator\" content=\"Boab {ReportWriters.Version}\">\n<title>{title}</title>\n<style>\n");
        h.Append(HtmlReport.Css("pdf-base"));
        if (theme != HtmlTheme.Kimberley) h.Append(HtmlReport.Css(theme == HtmlTheme.HighContrast ? "pdf-high-contrast" : $"pdf-{theme.ToString().ToLowerInvariant()}"));
        const string font = "system-ui,-apple-system,\"Segoe UI\",sans-serif";
        h.Append($"@page{{@bottom-left{{content:\"Generated with Boab {ReportWriters.Version} ({ReportWriters.RepoUrl}) \\00b7 {date}\";font:8pt {font};color:var(--muted)}}@bottom-right{{content:\"Page \" counter(page) \" of \" counter(pages);font:600 8pt {font};color:var(--ink-2)}}}}\n</style>\n</head>\n<body>\n");

        h.Append($"<div class=\"header-shell\">\n  <div class=\"brand-bar\">\n    <a href=\"{ReportWriters.RepoUrl}\"><img class=\"brand-logo\" src=\"{LogoDataUri.Value}\" alt=\"Boab - Transitioning to Post-Quantum Security\"></a>\n    <div class=\"brand-meta\">\n");
        h.Append($"      <strong>{(tlsOnly ? "External TLS &amp; PQC Assessment" : "Post-Quantum Readiness Assessment")}</strong>\n      Prepared {date} &middot; Aligned to ASD 2026, 2028 &amp; 2030<br>\n      Generated with Boab {ReportWriters.Version} &middot; <a href=\"{ReportWriters.RepoUrl}\">{ReportWriters.RepoUrl["https://".Length..]}</a>\n    </div>\n  </div>\n");
        h.Append($"  <header class=\"masthead\">\n    <h1>{title}</h1>\n    <p class=\"meta\">Assessment scope: {figures.Scope}</p>\n  </header>\n</div>\n\n<main>\n");

        Hero(h, figures, tlsOnly ? tls : null, subject);
        KeyFigures(h, figures, tlsOnly ? tls : null, systems, plans);
        h.Append("<section class=\"card card-avoid\">\n  <h2>Recommended actions</h2>\n  <p class=\"sub\">Prioritised next steps aligned to ASD post-quantum transition milestones</p>\n  <ol class=\"actions\">\n");
        foreach (var action in tlsOnly ? tls.Actions(today) : figures.Actions(plans, systems)) h.Append($"    <li>{action}</li>\n");
        h.Append("  </ol>\n</section>\n");
        MilestoneList(h, figures, plans);
        SystemTable(h, scored, systems);
        Charts(h, figures, tlsOnly ? tls : null);
        if (tls.Endpoints.Count > 0) TlsInventory(h, tls, today);
        if (!tlsOnly && scored.Count > 0) AssetTable(h, scored);
        PlanTable(h, plans);
        Methodology(h, weights, vendors, date);
        return h.ToString();
    }

    private sealed record Row(CryptoAsset Asset, BoabSystem? System, RiskScore Score)
    {
        public bool Exposed => Asset.PqcStatus is PqcStatus.Vulnerable or PqcStatus.Unknown;
        public bool Broken => Score.AlgorithmVulnerability >= Scoring.ClassicallyBroken;
    }

    /// <summary>Headline inventory counts.</summary>
    private sealed class Figures(List<Row> scored, List<Scan> scans, ScanCoverage coverage)
    {
        public int Total => scored.Count;
        public int Exposed { get; } = scored.Count(r => r.Exposed);
        public int Broken { get; } = scored.Count(r => r.Broken);
        public bool Incomplete => coverage.Incomplete > 0;
        public string Share => Percent(Exposed, Total);
        public int Urgent => Tier(1) + Tier(2);
        public int Tier(int tier) => scored.Count(r => Math.Clamp(r.Score.TriageTier, 1, 4) == tier);
        public int Status(PqcStatus status) => scored.Count(r => r.Asset.PqcStatus == status);

        public string Scope
        {
            get
            {
                var parts = new[]
                {
                    (ScanType.TlsEndpoint, "TLS endpoint scan"), (ScanType.Codebase, "codebase scan"), (ScanType.CertificateStore, "certificate store scan"),
                    (ScanType.HostCrypto, "host crypto scan"), (ScanType.KmsListing, "KMS listing import")
                }.Select(t => (Count: scans.Count(s => s.ScanType == t.Item1), Name: t.Item2)).Where(t => t.Count > 0).Select(t => HtmlReport.Plural(t.Count, t.Name, t.Name + "s"));
                return string.Join(" &middot; ", parts.Append(HtmlReport.Plural(Total, "canonical cryptographic asset", "canonical cryptographic assets")));
            }
        }

        public List<string> Actions(List<TransitionPlan> plans, List<BoabSystem> systems)
        {
            var actions = new List<string>();
            var (t1, t2, unknown, unassigned) = (Tier(1), Tier(2), Status(PqcStatus.Unknown), scored.Count(r => r.System is null));
            if (t1 > 0) actions.Add($"<strong>Migrate {t1} Tier 1 asset(s) first.</strong> These combine high quantum or classical exposure with an actionable path ahead of the 2028 ASD milestone.");
            if (Broken > 0) actions.Add($"<strong>Replace {Broken} classically broken asset(s) immediately</strong> (such as MD5, SHA-1, RSA-1024, 3DES, or RC4), which are weak even without a quantum computer.");
            if (t2 > 0) actions.Add($"<strong>Schedule {t2} Tier 2 asset(s) inside the 2028 window,</strong> starting with hardware-locked and long-lived systems that take longest to migrate.");
            if (unknown > 0) actions.Add($"<strong>Classify {unknown} asset(s) with unknown quantum status.</strong> Unknowns are scored conservatively until reviewed.");
            if (unassigned > 0 && systems.Count > 0) actions.Add($"<strong>Link {unassigned} unassigned asset(s) to business systems</strong> so criticality and retention horizons refine priority scores.");
            if (plans.Count == 0 && Total > 0) actions.Add("<strong>Generate ASD transition plans</strong> with <code>boab plan generate --milestone 2028</code> and <code>--milestone 2030</code> to formalise ownership and track migration progress.");
            if (actions.Count == 0) actions.Add("<strong>Establish your cryptographic baseline</strong> by running <code>boab scan tls</code>, <code>boab scan codebase</code>, <code>boab scan host</code>, or <code>boab scan certs</code>.");
            return actions;
        }
    }

    private static void Hero(StringBuilder h, Figures f, TlsSummary? tls, string? subject)
    {
        var (tone, posture, headline, big, caption) = tls?.Hero(f.Broken, f.Tier(1)) ?? Inventory();
        (string, string, string, string, string) Inventory()
        {
            var (t, p) = f.Incomplete ? ("warning", "Assessment incomplete")
                : f.Total == 0 ? ("neutral", "Not yet assessed")
                : f.Tier(1) > 0 ? ("critical", "Critical exposure")
                : f.Tier(2) > 0 || f.Exposed * 2 >= f.Total ? ("serious", "High exposure")
                : f.Exposed > 0 ? ("warning", "Moderate exposure")
                : ("good", "Low exposure");
            var text = "No cryptographic assets have been inventoried yet. Run Boab scanners to establish an ASD 2026 baseline.";
            if (f.Total > 0)
            {
                text = f.Incomplete ? "Collection was incomplete, so these figures cover observed assets only. " : "";
                text += $"<strong>{HtmlReport.Group(f.Exposed)} of {HtmlReport.Group(f.Total)} ({f.Share}%)</strong> inventoried cryptographic assets rely on quantum-vulnerable or unclassified cryptography.";
                if (f.Urgent > 0) text += $" <strong>{HtmlReport.Plural(f.Urgent, "asset", "assets")}</strong> require migration inside the ASD 2028 implementation window.";
                if (f.Broken > 0) text += $" <strong>{HtmlReport.Plural(f.Broken, "asset", "assets")}</strong> use classically broken algorithms and should be replaced immediately.";
            }
            return (t, p, text, f.Share + "%", "of inventoried assets are quantum-vulnerable or unclassified");
        }
        h.Append($"<section class=\"hero tone-{tone}\">\n  <div>\n    <p class=\"eyebrow\">Overall posture{(subject is null ? "" : $" &middot; {Esc(subject)}")}</p>\n    <p class=\"posture\"><span class=\"pip\"></span>{Esc(posture)}</p>\n    <p class=\"headline\">{headline}</p>\n  </div>\n");
        h.Append($"  <div class=\"hero-figure\">\n    <span class=\"big\">{big}</span>\n    <span class=\"cap\">{Esc(caption)}</span>\n  </div>\n</section>\n");
    }

    private static void KeyFigures(StringBuilder h, Figures f, TlsSummary? tls, List<BoabSystem> systems, List<TransitionPlan> plans)
    {
        void Figure(string label, int value, string sub) =>
            h.Append($"  <div class=\"kpi\"><span class=\"kl\">{label}</span><span class=\"kv\">{HtmlReport.Group(value)}</span><span class=\"ks\">{sub}</span></div>\n");
        h.Append("<section class=\"kpis\">\n");
        if (tls is not null)
        {
            Figure("Endpoints scanned", tls.Endpoints.Count, $"{tls.Verified} verified &middot; {tls.Failed} failed/closed");
            Figure("TLS 1.3 endpoints", tls.Tls13, $"of {tls.Verified} verified ({tls.Verified - tls.Tls13} TLS 1.2)");
            Figure("PQ hybrid KEX", tls.Hybrid, tls.Hybrid > 0 ? "ML-KEM / hybrid negotiated" : tls.AllProbed && tls.Verified > 0 ? "no ML-KEM group accepted" : "not tested (use --probe-pqc)");
            Figure("Canonical assets", f.Total, $"{HtmlReport.Group(f.Exposed)} exposed across {HtmlReport.Plural(systems.Count, "system", "systems")}");
            Figure("Unique leaf CAs", tls.LeafIssuers.Count, tls.EarliestExpiry is { } expiry ? $"next exp {ShortDate(expiry)}" : "no certs observed");
        }
        else
        {
            var covered = new[] { plans.Count > 0, HasPlan(plans, 2028), HasPlan(plans, 2030) }.Count(met => met);
            Figure("Assets inventoried", f.Total, $"across {HtmlReport.Plural(systems.Count, "system", "systems")}");
            Figure("Quantum-vulnerable", f.Exposed, $"{f.Share}% of inventory");
            Figure("Migrate by 2028", f.Urgent, $"Tier 1: {f.Tier(1)} &middot; Tier 2: {f.Tier(2)}");
            Figure("Classically broken", f.Broken, "weak even without a quantum computer");
            Figure("Plans on file", plans.Count, $"covering {covered} of 3 ASD milestones");
        }
        h.Append("</section>\n");
    }

    private static void MilestoneList(StringBuilder h, Figures f, List<TransitionPlan> plans)
    {
        h.Append("<section class=\"card card-avoid\">\n  <h2>ASD transition milestones</h2>\n  <p class=\"sub\">Australian Signals Directorate (ASD) guidance for post-quantum migration</p>\n  <ul class=\"milestones\">\n");
        void Milestone(int year, string title, string text, string badge) =>
            h.Append($"    <li><span class=\"year\">{year}</span><span class=\"mt\">{title}</span><span class=\"md\">{text}</span>{badge}</li>\n");
        Milestone(2026, "Refined transition plan", "Complete cryptographic inventory across external and internal estates and agree a prioritised, funded transition plan.",
            plans.Count > 0 ? Badge("good", "Plan on file") : f.Total > 0 ? Badge("warning", "Inventory baseline established") : Badge("neutral", "Not started"));
        Milestone(2028, "Implementation begins", "Migrate Tier 1 and Tier 2 systems, enforce hybrid PQ key exchange on internet-facing TLS, and build certificate agility.",
            HasPlan(plans, 2028) ? Badge("hybrid", "Plan on file") : f.Urgent == 0 && f.Total > 0 ? Badge("good", "No Tier 1/2 blockers") : Badge("warning", $"{HtmlReport.Group(f.Urgent)} assets in scope"));
        Milestone(2030, "Implementation complete", "Retire legacy classical asymmetric cryptography across in-scope systems as NIST FIPS 203/204/205 adoption completes.",
            HasPlan(plans, 2030) ? Badge("hybrid", "Plan on file") : Badge("neutral", "Pending WebPKI & roadmap"));
        h.Append("  </ul>\n</section>\n");
    }

    private static void SystemTable(StringBuilder h, List<Row> scored, List<BoabSystem> systems)
    {
        if (systems.Count == 0) return;
        h.Append("<section class=\"card card-avoid\">\n  <h2>System exposure</h2>\n  <p class=\"sub\">Registered business systems and observed cryptographic posture</p>\n  <table>\n    <thead><tr><th style=\"width:28%\">System</th><th style=\"width:14%\">Criticality</th><th class=\"num\" style=\"width:10%\">Assets</th><th class=\"num\" style=\"width:11%\">Exposed</th><th class=\"num\" style=\"width:11%\">Tier 1/2</th><th class=\"num\" style=\"width:12%\">Peak score</th><th style=\"width:14%\">Status</th></tr></thead>\n    <tbody>\n");
        foreach (var sys in systems)
        {
            var mine = scored.Where(r => r.Asset.SystemId == sys.Id).ToList();
            var (exposed, urgent) = (mine.Count(r => r.Exposed), mine.Count(r => r.Score.TriageTier <= 2));
            var status = mine.Count == 0 ? Badge("neutral", "No assets") : exposed == 0 ? Badge("good", "Protected") : urgent > 0 ? Badge("vulnerable", "Action needed") : Badge("warning", "Track to 2030");
            h.Append($"      <tr><td><span class=\"an\">{Esc(sys.Name)}{(sys.IsSoci ? "<span class=\"tag\">SOCI</span>" : "")}</span>{(sys.Description is { } d ? $"<span class=\"aa\">{Esc(d)}</span>" : "")}</td><td>{HtmlReport.CriticalityLabel(sys.Criticality)}</td>");
            h.Append($"<td class=\"num\">{mine.Count}</td><td class=\"num\">{exposed}</td><td class=\"num\">{urgent}</td><td class=\"num\">{CanonicalJson.Fixed(mine.Count == 0 ? 0 : mine.Max(r => r.Score.Priority))}</td><td>{status}</td></tr>\n");
        }
        h.Append("    </tbody>\n  </table>\n</section>\n");
    }

    private static readonly (PqcStatus Status, string Label, string Text)[] Statuses =
    [
        (PqcStatus.Vulnerable, "Vulnerable", "Breakable by a future quantum computer"),
        (PqcStatus.Unknown, "Unknown", "Not yet classified; scored conservatively"),
        (PqcStatus.Hybrid, "Hybrid PQ/T", "Classical plus post-quantum hybrid"),
        (PqcStatus.Resistant, "Quantum-resistant", "NIST FIPS 203 / 204 / 205 standard"),
        (PqcStatus.SymmetricOk, "Symmetric OK", "Strong symmetric cipher or hash")
    ];

    private static void Charts(StringBuilder h, Figures f, TlsSummary? tls)
    {
        h.Append("<div class=\"grid2\">\n  <section class=\"card\">\n    <h2>Quantum exposure</h2>\n    <p class=\"sub\">Inventoried assets by post-quantum cryptographic status</p>\n    <div class=\"stack\">\n");
        foreach (var (status, _, _) in Statuses)
            if (f.Status(status) is > 0 and var count) h.Append($"      <span class=\"seg s-{HtmlReport.Key(status)}\" style=\"width:{Percent(count, f.Total)}%\"></span>\n");
        h.Append("    </div>\n    <ul class=\"legend\">\n");
        foreach (var (status, label, text) in Statuses)
            h.Append($"      <li><span class=\"key s-{HtmlReport.Key(status)}\"></span><span class=\"lk\">{label}</span><span class=\"lv\">{HtmlReport.Group(f.Status(status))}</span><span class=\"ld\">{text}</span></li>\n");
        h.Append("    </ul>\n  </section>\n");

        void Bar(string label, string text, string tone, int count, int most) =>
            h.Append($"      <li><div class=\"bl\"><strong>{label}</strong><span>{text}</span></div><span class=\"track\"><span class=\"fill t-{tone}\" style=\"width:{Percent(count, Math.Max(most, 1))}%\"></span></span><span class=\"bv\">{HtmlReport.Group(count)}</span></li>\n");
        void Tiers()
        {
            var most = Enumerable.Range(1, 4).Max(f.Tier);
            foreach (var (tier, text) in new[] { (1, "Migrate before 2028"), (2, "Inside the 2028 window"), (3, "Replace 2029–2030"), (4, "Monitor") }) Bar($"Tier {tier}", text, $"{tier}", f.Tier(tier), most);
        }
        if (tls is { LeafIssuers.Count: > 0 })
        {
            h.Append("  <section class=\"card\">\n    <h2>Certificate authorities &amp; TLS tiers</h2>\n    <p class=\"sub\">Leaf issuers observed across verified HTTPS endpoints</p>\n    <ul class=\"bars\">\n");
            foreach (var (issuer, count) in tls.LeafIssuers.OrderByDescending(i => i.Value)) Bar(Esc(issuer), "Verified leaf issuer", "hybrid", count, tls.LeafIssuers.Values.Max());
            h.Append("    </ul>\n    <h2 style=\"margin-top:10px;font-size:12px\">Migration priority tiers</h2>\n    <ul class=\"bars\" style=\"margin-top:4px\">\n");
        }
        else h.Append("  <section class=\"card\">\n    <h2>Migration priority</h2>\n    <p class=\"sub\">Inventoried assets by ASD triage tier</p>\n    <ul class=\"bars\">\n");
        Tiers();
        h.Append("    </ul>\n  </section>\n</div>\n");
    }

    private static void TlsInventory(StringBuilder h, TlsSummary tls, DateTimeOffset today)
    {
        h.Append($"<section class=\"card\">\n  <h2>TLS endpoint inventory ({HtmlReport.Plural(tls.Endpoints.Count, "endpoint", "endpoints")})</h2>\n  <p class=\"sub\">Every scanned TLS target with negotiated protocol, cipher suite, key exchange, and leaf certificate details</p>\n  <table>\n    <thead><tr><th class=\"num\" style=\"width:4%\">#</th><th style=\"width:29%\">Endpoint &amp; system</th><th style=\"width:17%\">TLS &amp; cipher</th><th style=\"width:16%\">Key exchange</th><th style=\"width:24%\">Leaf certificate</th><th style=\"width:10%\">Expires</th></tr></thead>\n    <tbody>\n");
        var n = 0;
        foreach (var e in tls.Endpoints)
        {
            h.Append($"      <tr><td class=\"num\">{++n}</td><td><span class=\"an-host\">{Esc(e.Target)}</span><span class=\"aa\">{Esc(e.System ?? "Unassigned")}</span></td>");
            if (!e.Succeeded)
            {
                h.Append($"<td><span class=\"aa\">Failed</span></td><td>{Badge("neutral", ShortError(e.Error ?? "Handshake failed"))}</td><td><span class=\"aa\">{Esc(e.Error ?? "No TLS response")}</span></td><td class=\"nowrap\">-</td></tr>\n");
                continue;
            }
            var exchange = e.Status switch
            {
                PqcStatus.Hybrid => Badge("hybrid", e.Group ?? "Hybrid"),
                PqcStatus.Resistant => Badge("good", e.Group ?? "PQ"),
                PqcStatus.Unknown when e.Group is null => Badge("unknown", "Not recorded"),
                _ => Badge("vulnerable", $"Classical ({e.Group ?? "unknown"})")
            };
            var cipher = e.Cipher ?? "-";
            while (cipher.StartsWith("TLS13_", StringComparison.Ordinal)) cipher = cipher[6..];
            while (cipher.StartsWith("TLS_", StringComparison.Ordinal)) cipher = cipher[4..];
            var leaf = e.LeafKey is null ? "<span class=\"aa\">-</span>" : $"<span class=\"an\">{Esc(e.LeafKey)}</span><span class=\"aa\">{Esc(e.LeafIssuer!)} ({e.ChainLength} certs)</span>";
            h.Append($"<td><span class=\"an\">{Esc(e.Version ?? "-")}</span><span class=\"aa\">{Esc(cipher)}</span></td><td>{exchange}</td><td>{leaf}</td><td class=\"nowrap\">{(e.LeafExpiry is { } expiry ? ShortDate(expiry) : "-")}</td></tr>\n");
        }
        h.Append("    </tbody>\n  </table>\n</section>\n");
        if (tls.Chain.Count == 0) return;
        h.Append("<section class=\"card card-avoid\">\n  <h2>Observed intermediate &amp; root certificates</h2>\n  <p class=\"sub\">Unique non-leaf certificates presented during TLS handshakes, deduplicated by SHA-256 fingerprint</p>\n  <table>\n    <thead><tr><th style=\"width:44%\">Certificate subject</th><th style=\"width:12%\">Public key</th><th style=\"width:20%\">Signature algorithm</th><th style=\"width:11%\">Expires</th><th style=\"width:13%\">SHA-256</th></tr></thead>\n    <tbody>\n");
        foreach (var c in tls.Chain.Values)
        {
            h.Append($"      <tr><td><span class=\"an\">{Esc(TlsSummary.CommonName(c.Subject) ?? c.Subject)}{(TlsSummary.ExpiresSoon(c, today) ? "<span class=\"tag tag-warn\">Expires &lt;12m</span>" : "")}</span><span class=\"aa\">{Esc(c.Subject)}</span></td>");
            h.Append($"<td class=\"nowrap\">{Esc(c.Key)}</td><td class=\"nowrap\">{Esc(c.Signature)}</td><td class=\"nowrap\">{(TlsSummary.FromUnix(c.NotAfter) is { } expiry ? ShortDate(expiry) : "-")}</td><td><code>{Esc(c.Fingerprint[..Math.Min(16, c.Fingerprint.Length)])}</code></td></tr>\n");
        }
        h.Append("    </tbody>\n  </table>\n</section>\n");
    }

    private static void AssetTable(StringBuilder h, List<Row> scored)
    {
        h.Append("<section class=\"card\">\n  <h2>Highest-priority cryptographic assets</h2>\n  <p class=\"sub\">Top 15 assets ranked by Boab priority score (0–10)</p>\n  <table>\n    <thead><tr><th class=\"num\" style=\"width:4%\">#</th><th style=\"width:29%\">Asset</th><th style=\"width:14%\">System</th><th style=\"width:13%\">Status</th><th class=\"num\" style=\"width:8%\">Score</th><th style=\"width:9%\">Tier</th><th style=\"width:23%\">Recommended action</th></tr></thead>\n    <tbody>\n");
        var n = 0;
        foreach (var row in scored.Take(15))
        {
            var (a, s) = (row.Asset, row.Score);
            var place = MarkdownReport.CodeLocation(a) is { } where ? $" &middot; {Esc(where)}" : "";
            var status = Badge(HtmlReport.Key(a.PqcStatus), a.PqcStatus == PqcStatus.Resistant ? "Resistant" : HtmlReport.Label(a.PqcStatus));
            var type = a.AssetType == AssetType.ProtocolEndpoint ? "TLS / Protocol" : HtmlReport.TypeLabel(a.AssetType);
            h.Append($"      <tr><td class=\"num\">{++n}</td><td><span class=\"an-host\">{Esc(a.Name)}{(row.Broken ? "<span class=\"tag tag-broken\">Broken today</span>" : "")}</span><span class=\"aa\">{type} &middot; {Esc(a.AlgorithmName)}{place}</span></td><td>{Esc(row.System?.Name ?? "Unassigned")}</td><td>{status}</td>");
            h.Append($"<td class=\"num\"><strong>{CanonicalJson.Fixed(s.Priority)}</strong></td><td>{Badge($"t{s.TriageTier}", $"Tier {s.TriageTier}")}</td><td style=\"color:var(--ink-2)\">{Esc(ActionFor(row))}</td></tr>\n");
        }
        h.Append("    </tbody>\n  </table>\n</section>\n");
    }

    private static string ActionFor(Row row) =>
        // Nothing to migrate: these are already post-quantum, hybrid or symmetric.
        !row.Exposed ? row.Score.RecommendedAction
        : row.Broken ? "Replace immediately: classically broken algorithm"
        : row.Asset.AssetType switch
        {
            AssetType.ProtocolEndpoint => "Enable TLS 1.3 with hybrid ML-KEM key exchange (X25519MLKEM768)",
            AssetType.Certificate => "Plan CA-supported migration to ML-DSA / hybrid certificate chains",
            AssetType.Key => "Rotate key material to NIST FIPS 203/204 or AES-256",
            AssetType.LibraryDependency => "Upgrade cryptographic library to a PQC-capable release",
            _ => "Migrate to ML-KEM / ML-DSA for asymmetric or AES-256 / SHA-384+"
        };

    private static void PlanTable(StringBuilder h, List<TransitionPlan> plans)
    {
        if (plans.Count == 0) return;
        h.Append("<section class=\"card card-avoid\">\n  <h2>Transition plans</h2>\n  <p class=\"sub\">Active ASD milestone plans recorded in this workspace</p>\n  <table>\n    <thead><tr><th style=\"width:36%\">Plan</th><th style=\"width:12%\">Milestone</th><th class=\"num\" style=\"width:12%\">Items</th><th class=\"num\" style=\"width:14%\">Completed</th><th style=\"width:26%\">Progress</th></tr></thead>\n    <tbody>\n");
        foreach (var p in plans)
        {
            var done = p.Items.Count(i => i.Status == PlanItemStatus.Complete);
            h.Append($"      <tr><td><span class=\"an\">{Esc(p.Name)}</span></td><td>{p.Milestone.Year()}</td><td class=\"num\">{p.Items.Count}</td><td class=\"num\">{done}</td><td><span class=\"track\"><span class=\"fill t-hybrid\" style=\"width:{(p.Items.Count == 0 ? "100.0" : Percent(done, p.Items.Count))}%\"></span></span></td></tr>\n");
        }
        h.Append("    </tbody>\n  </table>\n</section>\n");
    }

    private static void Methodology(StringBuilder h, ScoringWeights weights, int vendors, string date)
    {
        static string Weight(double w) => CanonicalJson.Fixed((float)w * 100f, 0) + "%";
        var custom = weights.IsDefault ? "" : $" Custom workspace weights active: {Weight(weights.AlgoVulnWeight)} algorithm vulnerability, {Weight(weights.HndlWeight)} HNDL, {Weight(weights.DataSensWeight)} data sensitivity, {Weight(weights.SysCritWeight)} system criticality, {Weight(weights.MigDiffWeight)} migration difficulty.";
        h.Append("<section class=\"card card-avoid method\" style=\"margin-bottom:0\">\n  <h2>Methodology &amp; scope notes</h2>\n  <p class=\"sub\">Offline-first assessment controls and Boab risk scoring model</p>\n  <div class=\"method-grid\">\n");
        h.Append($"    <div>\n      <h3>1. Non-intrusive collection</h3>\n      <p>Boab operates air-gapped by default. <code>boab scan tls</code> is the only scanner that uses the network. It performs standard sequential TLS 1.3/1.2 handshakes, rate-limited, against endpoints you supply, and sends no HTTP request unless <code>--probe-hsts</code> is given. Codebase, certificate store, host, and KMS scanners read local files only and never record private key bytes.</p>\n      <h3>2. Risk scoring &amp; triage</h3>\n      <p>Assets are scored on a 0&ndash;10 priority scale combining algorithm vulnerability, harvest-now-decrypt-later (HNDL) retention exposure, system criticality, and migration difficulty, then triaged into ASD Tiers 1&ndash;4 (<code>Tier 1</code> before 2028; <code>Tier 2</code> within 2028; <code>Tier 3</code> 2029&ndash;2030; <code>Tier 4</code> monitor).{custom}</p>\n    </div>\n    <div>\n      <h3>3. Vendor &amp; PQ verification notes</h3>\n      <p>This workspace bundles {vendors} vendor PQC registry entries for transition planning. A standard TLS scan offers classical key-exchange groups only. <code>boab scan tls --probe-pqc</code> also asks each server for hybrid ML-KEM groups such as <code>X25519MLKEM768</code>.</p>\n      <h3>4. Point-in-time snapshot</h3>\n      <p>Findings reflect observations recorded in the Boab workspace as of <strong>{date}</strong>. Re-run scans and save tamper-evident snapshots (<code>boab snapshot save</code>) to track migration progress over time with <code>boab diff</code>.</p>\n    </div>\n");
        h.Append("  </div>\n");
        h.Append($"  <div class=\"repo-footer\">\n    <span>Generated with <strong>Boab {ReportWriters.Version}</strong> &middot; Open-source PQC readiness &amp; CBOM CLI for ASD-aligned transition planning</span>\n    <a href=\"{ReportWriters.RepoUrl}\">{ReportWriters.RepoUrl}</a>\n  </div>\n");
        h.Append("</section>\n</main>\n</body>\n</html>\n");
    }

    private static bool HasPlan(List<TransitionPlan> plans, int year) => plans.Any(p => p.Milestone.Year() == year);
    private static string Percent(int part, int whole) => CanonicalJson.Fixed(whole == 0 ? 0f : part * 100f / whole);
    private static string Badge(string tone, string text) => $"<span class=\"badge b-{tone}\"><span class=\"pip\"></span>{Esc(text)}</span>";
    private static string ShortDate(DateTimeOffset at) => at.UtcDateTime.ToString("dd MMM yyyy", CultureInfo.InvariantCulture);

    private static string ShortError(string error) =>
        error.Contains("tcp connect timeout", StringComparison.OrdinalIgnoreCase) ? "Connection timed out"
        : error.Contains("connection refused", StringComparison.OrdinalIgnoreCase) ? "Connection refused"
        : error.Contains("tls handshake timeout", StringComparison.OrdinalIgnoreCase) ? "TLS handshake timeout"
        : "TLS handshake failed";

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

    private static string Esc(string text) => HtmlReport.Esc(text);
}
