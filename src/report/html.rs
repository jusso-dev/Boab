//! HTML readiness report. A single self-contained page for executives and
//! boards: inline CSS and SVG, no external resources, no network requests.
//!
//! The PowerShell port (`powershell/Boab/Private/HtmlReport.ps1`) produces the
//! same bytes, so keep the two in step. Output is ASCII apart from user data:
//! typographic characters are written as HTML entities. The .NET edition also
//! produces the same bytes, from the same `assets/report` stylesheets.

use std::path::Path;

use anyhow::{anyhow, Result};
use time::format_description::well_known::Rfc3339;
use time::{Date, OffsetDateTime};

/// Visual themes supported by `boab report --format html --theme <THEME>`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum HtmlTheme {
    /// Adaptive light/dark theme following the viewer's OS preference (default).
    #[default]
    Auto,
    /// Crisp daylight executive theme (always light on screen).
    Light,
    /// Deep midnight command-centre slate (always dark on screen, white on print).
    Dark,
    /// Warm Kimberley ochre, terracotta, and eucalyptus teal inspired by the Boab brand.
    Kimberley,
    /// Deep Pacific navy and crisp cobalt briefing theme.
    Ocean,
    /// WCAG AAA high-contrast theme for maximum legibility and accessibility.
    HighContrast,
}

impl HtmlTheme {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "auto" | "default" => Ok(Self::Auto),
            "light" => Ok(Self::Light),
            "dark" => Ok(Self::Dark),
            "kimberley" | "warm" | "sunset" => Ok(Self::Kimberley),
            "ocean" | "navy" | "gov" => Ok(Self::Ocean),
            "high-contrast" | "highcontrast" | "accessible" => Ok(Self::HighContrast),
            other => Err(anyhow!(
                "unknown HTML theme: {} (expected auto, light, dark, kimberley, ocean, or high-contrast)",
                other
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Light => "light",
            Self::Dark => "dark",
            Self::Kimberley => "kimberley",
            Self::Ocean => "ocean",
            Self::HighContrast => "high-contrast",
        }
    }

    fn color_scheme_meta(self) -> &'static str {
        match self {
            Self::Auto => "light dark",
            Self::Dark => "dark",
            Self::Light | Self::Kimberley | Self::Ocean | Self::HighContrast => "light",
        }
    }

    fn extra_css(self) -> Option<&'static str> {
        match self {
            Self::Auto => None,
            Self::Light => Some(THEME_LIGHT_CSS),
            Self::Dark => Some(THEME_DARK_CSS),
            Self::Kimberley => Some(THEME_KIMBERLEY_CSS),
            Self::Ocean => Some(THEME_OCEAN_CSS),
            Self::HighContrast => Some(THEME_HIGH_CONTRAST_CSS),
        }
    }
}

use crate::model::asset::{AssetType, CryptoAsset, PqcStatus};
use crate::model::plan::PlanItemStatus;
use crate::model::scan::ScanType;
use crate::model::score::RiskScore;
use crate::model::system::{Classification, Criticality, System};
use crate::scoring;
use crate::storage;
use crate::workspace::Workspace;

/// Number of assets shown in the "Highest-priority assets" table.
const TOP_ASSETS: usize = 10;

/// sha256 of [`PRINT_SCRIPT`], allowed by the page's Content-Security-Policy.
const PRINT_SCRIPT_HASH: &str = "sha256-8U7RJlWgu7WepxDnJbVVXadHk7k8MSogCSxej3/N0oo=";

/// Appendices are written expanded so they still print without JavaScript; on
/// screen this collapses them, and expands them again for printing or PDF.
const PRINT_SCRIPT: &str = "document.querySelectorAll('details[data-collapse]').forEach(function(d){d.open=false;});window.addEventListener('beforeprint',function(){document.querySelectorAll('details').forEach(function(d){d.open=true;});});";

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// Status order used by the exposure bar, legend and inventory counts.
const STATUS_ORDER: [PqcStatus; 5] = [
    PqcStatus::Vulnerable,
    PqcStatus::Unknown,
    PqcStatus::Hybrid,
    PqcStatus::Resistant,
    PqcStatus::SymmetricOk,
];

pub fn write(ws: &Workspace, out: &Path) -> Result<()> {
    write_with_theme(ws, out, HtmlTheme::Auto)
}

pub fn write_with_theme(ws: &Workspace, out: &Path, theme: HtmlTheme) -> Result<()> {
    let html = render_with_theme(ws, theme)?;
    storage::write_bytes_atomic(out, html.as_bytes())
}

/// Render the report for `ws` as a complete HTML document using the default theme.
pub fn render(ws: &Workspace) -> Result<String> {
    render_with_theme(ws, HtmlTheme::Auto)
}

/// Render the report for `ws` as a complete HTML document with the chosen theme.
pub fn render_with_theme(ws: &Workspace, theme: HtmlTheme) -> Result<String> {
    let weights = crate::config::load_scoring(ws)?;
    let systems = storage::load_systems(ws)?;
    let inventory = storage::load_inventory(ws)?;
    let plans = storage::list_plans(ws)?;
    let scans = storage::list_scan_summaries(ws)?;
    let registry = crate::vendor::load_merged(ws)?;
    let today = OffsetDateTime::now_utc();

    let mut scored: Vec<(CryptoAsset, RiskScore)> = inventory
        .into_iter()
        .map(|a| {
            let sys = find_system(&systems, &a);
            let s = scoring::score_asset_with_weights(&a, sys, today, &weights);
            (a, s)
        })
        .collect();
    scored.sort_by(|a, b| {
        b.1.priority
            .partial_cmp(&a.1.priority)
            .unwrap_or(std::cmp::Ordering::Equal)
    });

    // Headline figures ---------------------------------------------------------
    let total = scored.len();
    let mut status_counts = [0usize; 5];
    let mut tier_counts = [0usize; 4];
    let mut broken = 0usize;
    let mut unassigned = 0usize;
    for (a, s) in &scored {
        status_counts[status_index(a.pqc_status)] += 1;
        tier_counts[(s.triage_tier.clamp(1, 4) - 1) as usize] += 1;
        if s.algorithm_vulnerability >= 10 {
            broken += 1;
        }
        if find_system(&systems, a).is_none() {
            unassigned += 1;
        }
    }
    let unknown = status_counts[1];
    let exposed = status_counts[0] + unknown;
    let exposed_pct = if total == 0 {
        0.0
    } else {
        (exposed as f32) * 100.0 / (total as f32)
    };
    let (t1, t2, t3) = (tier_counts[0], tier_counts[1], tier_counts[2]);
    let has_plan = |year: u16| plans.iter().any(|p| p.milestone.year() == year);
    // Any plan on file meets the 2026 "refined transition plan" milestone.
    let covered =
        usize::from(!plans.is_empty()) + usize::from(has_plan(2028)) + usize::from(has_plan(2030));
    let soci = systems.iter().filter(|s| s.is_soci).count();

    let mut h = String::new();

    // Document head ------------------------------------------------------------
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    h.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    h.push_str(&format!(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src '{}'; base-uri 'none'; form-action 'none'\">\n",
        PRINT_SCRIPT_HASH
    ));
    h.push_str(&format!(
        "<meta name=\"color-scheme\" content=\"{}\">\n",
        theme.color_scheme_meta()
    ));
    h.push_str(&format!(
        "<meta name=\"generator\" content=\"Boab {}\">\n",
        env!("CARGO_PKG_VERSION")
    ));
    h.push_str("<title>Post-Quantum Cryptography Readiness Report</title>\n");
    h.push_str("<style>\n");
    h.push_str(CSS);
    if let Some(extra) = theme.extra_css() {
        h.push_str(extra);
    }
    h.push_str("</style>\n");
    // Protective marking: the highest classification of the systems in scope,
    // shown on screen and in every printed page's header and footer.
    let marking = protective_marking(&systems);
    if let Some(m) = marking {
        h.push_str(&format!(
            "<style>@media print{{@page{{@top-center{{content:\"{m}\"}}@bottom-center{{content:\"{m}\"}}}}}}</style>\n"
        ));
    }
    h.push_str("</head>\n<body>\n");
    if let Some(m) = marking {
        h.push_str(&format!("<div class=\"marking\">{m}</div>\n"));
    }

    // Masthead -----------------------------------------------------------------
    h.push_str("<header class=\"masthead\">\n<div class=\"wrap\">\n");
    h.push_str("<div class=\"brand\">");
    h.push_str(LOGO_SVG);
    h.push_str("<span class=\"brand-name\">Boab</span><span class=\"brand-tag\">Transitioning to post-quantum security</span></div>\n");
    h.push_str("<h1>Post-Quantum Cryptography Readiness Report</h1>\n");
    h.push_str(&format!(
        "<p class=\"meta\">Prepared {} &middot; Boab {} &middot; Aligned to the ASD 2026, 2028 and 2030 transition milestones</p>\n",
        human_date(super::local_date(today)),
        env!("CARGO_PKG_VERSION")
    ));
    let mut scan_counts = [0usize; 5];
    for s in &scans {
        scan_counts[match s.scan_type {
            ScanType::Codebase => 0,
            ScanType::TlsEndpoint => 1,
            ScanType::CertificateStore => 2,
            ScanType::HostCrypto => 3,
            ScanType::KmsListing => 4,
        }] += 1;
    }
    // Host and KMS counts appear only when present, so reports for
    // workspaces without them are unchanged.
    let mut extra_scope = String::new();
    if scan_counts[3] > 0 {
        extra_scope.push_str(&format!(
            " &middot; {}",
            plural(scan_counts[3], "host crypto scan", "host crypto scans")
        ));
    }
    if scan_counts[4] > 0 {
        extra_scope.push_str(&format!(
            " &middot; {}",
            plural(scan_counts[4], "KMS listing import", "KMS listing imports")
        ));
    }
    h.push_str(&format!(
        "<p class=\"meta\">Assessment scope: {} &middot; {} &middot; {}{}</p>\n",
        plural(scan_counts[0], "codebase scan", "codebase scans"),
        plural(scan_counts[1], "TLS endpoint scan", "TLS endpoint scans"),
        plural(
            scan_counts[2],
            "certificate store scan",
            "certificate store scans"
        ),
        extra_scope
    ));
    h.push_str("</div>\n</header>\n<main class=\"wrap\">\n");

    // Overall posture ----------------------------------------------------------
    let coverage = storage::coverage(ws, &scans)?;
    let (tone, posture) = if coverage.incomplete > 0 {
        ("warning", "Assessment incomplete")
    } else if total == 0 {
        ("neutral", "Not yet assessed")
    } else if t1 > 0 {
        ("critical", "Critical exposure")
    } else if t2 > 0 || exposed * 2 >= total {
        ("serious", "High exposure")
    } else if exposed > 0 {
        ("warning", "Moderate exposure")
    } else {
        ("good", "Low exposure")
    };
    let headline = if coverage.incomplete > 0 {
        "Collection was incomplete. Findings below cover observed assets only.".to_string()
    } else if total == 0 {
        "No cryptographic assets have been inventoried yet. Run the Boab codebase, TLS and certificate scanners to establish a baseline before the end-of-2026 planning milestone.".to_string()
    } else {
        let mut s = format!(
            "{} of {} ({}%) {} on cryptography that a future quantum computer could break, or {} not yet classified. ",
            group(exposed),
            plural(
                total,
                "inventoried cryptographic asset",
                "inventoried cryptographic assets"
            ),
            fmt1(exposed_pct),
            if exposed == 1 { "relies" } else { "rely" },
            if exposed == 1 { "is" } else { "are" }
        );
        if t1 + t2 > 0 {
            s.push_str(&format!(
                "{} {} migration inside the 2028 implementation window.",
                plural(t1 + t2, "asset", "assets"),
                if t1 + t2 == 1 { "needs" } else { "need" }
            ));
        } else if exposed > 0 {
            s.push_str("None require migration inside the 2028 window; the remainder fall into the 2029&ndash;2030 rollout or monitoring.");
        } else {
            s.push_str("No quantum-vulnerable cryptography was found in scope.");
        }
        s
    };
    h.push_str(&format!(
        "<section class=\"hero tone-{}\" aria-label=\"Overall posture\">\n",
        tone
    ));
    h.push_str("<div class=\"hero-text\">\n<p class=\"eyebrow\">Overall posture</p>\n");
    h.push_str(&format!(
        "<p class=\"posture\"><span class=\"pip\" aria-hidden=\"true\"></span>{}</p>\n",
        posture
    ));
    h.push_str(&format!("<p class=\"headline\">{}</p>\n</div>\n", headline));
    h.push_str("<div class=\"hero-figure\">\n");
    h.push_str(&format!(
        "<span class=\"big\">{}</span>\n",
        if total == 0 {
            "&ndash;".to_string()
        } else {
            format!("{}%", fmt1(exposed_pct))
        }
    ));
    h.push_str("<span class=\"cap\">of inventoried assets are quantum-vulnerable or unclassified</span>\n</div>\n</section>\n");

    // KPI tiles ----------------------------------------------------------------
    h.push_str("<section class=\"kpis\" aria-label=\"Key figures\">\n");
    kpi(
        &mut h,
        "Assets inventoried",
        &group(total),
        &if unassigned > 0 {
            format!("{} not linked to a system", group(unassigned))
        } else {
            format!("across {}", plural(systems.len(), "system", "systems"))
        },
    );
    kpi(
        &mut h,
        "Quantum-vulnerable",
        &group(exposed),
        &format!("{}% of inventory", fmt1(exposed_pct)),
    );
    kpi(
        &mut h,
        "Migrate by 2028",
        &group(t1 + t2),
        &format!("Tier 1: {} &middot; Tier 2: {}", group(t1), group(t2)),
    );
    kpi(
        &mut h,
        "Classically broken",
        &group(broken),
        "weak even without a quantum computer",
    );
    kpi(
        &mut h,
        "Plans on file",
        &group(plans.len()),
        &format!("covering {} of 3 ASD milestones", covered),
    );
    h.push_str("</section>\n");

    // Key actions --------------------------------------------------------------
    let mut actions: Vec<String> = Vec::new();
    if t1 > 0 {
        actions.push(format!(
            "<strong>Migrate {} now.</strong> {} high exposure with a practical migration path and should be completed before the 2028 milestone.",
            plural(t1, "Tier 1 asset", "Tier 1 assets"),
            if t1 == 1 { "It combines" } else { "They combine" }
        ));
    }
    if broken > 0 {
        actions.push(format!(
            "<strong>Replace {} using classically broken algorithms now</strong> (such as MD5, SHA-1, RSA-1024, 3DES and RC4). These are already weak against conventional attacks, so they are triaged as Tier 1 (Tier 2 where migration is hard) and marked <em>Broken today</em> below.",
            plural(broken, "asset", "assets")
        ));
    }
    if t2 > 0 {
        actions.push(format!(
            "<strong>Schedule {} inside the 2028 window</strong>, starting with hardware-locked and long-lived systems that take longest to change.",
            plural(t2, "Tier 2 asset", "Tier 2 assets")
        ));
    }
    if plans.is_empty() {
        actions.push("<strong>Generate and agree a transition plan</strong> to meet the ASD end-of-2026 milestone for a refined plan (<code>boab plan generate --milestone 2030</code> covers every tier).".to_string());
    }
    if unknown > 0 {
        actions.push(format!(
            "<strong>Classify {} with unknown quantum status.</strong> Unknowns are scored conservatively until they are reviewed.",
            plural(unknown, "asset", "assets")
        ));
    }
    if unassigned > 0 {
        actions.push(format!(
            "<strong>Link {} to business systems</strong> so data classification, SOCI status and retention are weighted correctly.",
            plural(unassigned, "asset", "assets")
        ));
    }
    if t3 > 0 {
        actions.push(format!(
            "<strong>Track {}</strong> for replacement during the 2029&ndash;2030 rollout window.",
            plural(t3, "Tier 3 asset", "Tier 3 assets")
        ));
    }
    if actions.is_empty() {
        actions.push("<strong>Maintain the inventory.</strong> Rescan after significant changes and keep monitoring vendor post-quantum roadmaps.".to_string());
    }
    h.push_str("<section class=\"card\">\n<h2>Recommended actions</h2>\n<ol class=\"actions\">\n");
    for a in &actions {
        h.push_str(&format!("<li>{}</li>\n", a));
    }
    h.push_str("</ol>\n</section>\n");

    // Charts -------------------------------------------------------------------
    h.push_str("<div class=\"grid2\">\n");
    h.push_str("<section class=\"card\">\n<h2>Quantum exposure</h2>\n<p class=\"sub\">Inventoried assets by post-quantum status</p>\n");
    if total == 0 {
        h.push_str("<p class=\"empty\">No assets inventoried yet.</p>\n");
    } else {
        h.push_str("<div class=\"stack\" role=\"img\" aria-label=\"");
        let mut aria: Vec<String> = Vec::new();
        for (i, st) in STATUS_ORDER.iter().enumerate() {
            aria.push(format!("{} {}", status_label(*st), status_counts[i]));
        }
        h.push_str(&aria.join(", "));
        h.push_str("\">");
        for (i, st) in STATUS_ORDER.iter().enumerate() {
            if status_counts[i] > 0 {
                h.push_str(&format!(
                    "<span class=\"seg s-{}\" style=\"flex-grow:{}\" title=\"{}: {}\"></span>",
                    status_key(*st),
                    status_counts[i],
                    status_label(*st),
                    status_counts[i]
                ));
            }
        }
        h.push_str("</div>\n");
    }
    h.push_str("<ul class=\"legend\">\n");
    for (i, st) in STATUS_ORDER.iter().enumerate() {
        h.push_str(&format!(
            "<li><span class=\"key s-{}\" aria-hidden=\"true\"></span><span class=\"lk\">{}</span><span class=\"lv\">{}</span><span class=\"ld\">{}</span></li>\n",
            status_key(*st),
            status_label(*st),
            group(status_counts[i]),
            status_blurb(*st)
        ));
    }
    h.push_str("</ul>\n</section>\n");

    h.push_str("<section class=\"card\">\n<h2>Migration priority</h2>\n<p class=\"sub\">Inventoried assets by triage tier</p>\n");
    let tier_max = tier_counts.iter().copied().max().unwrap_or(0);
    h.push_str("<ul class=\"bars\">\n");
    for (i, count) in tier_counts.iter().enumerate() {
        let tier = (i + 1) as u8;
        let width = (count * 1000).checked_div(tier_max).unwrap_or(0);
        h.push_str(&format!(
            "<li><span class=\"bl\"><strong>Tier {}</strong><span>{}</span></span><span class=\"track\"><span class=\"fill t-{}\" style=\"width:{}.{}%\" title=\"Tier {}: {}\"></span></span><span class=\"bv\">{}</span></li>\n",
            tier,
            tier_blurb(tier),
            tier,
            width / 10,
            width % 10,
            tier,
            count,
            group(*count)
        ));
    }
    h.push_str("</ul>\n</section>\n</div>\n");

    // Milestones ---------------------------------------------------------------
    h.push_str("<section class=\"card\">\n<h2>ASD transition milestones</h2>\n<p class=\"sub\">Australian Signals Directorate (ASD) guidance for post-quantum migration</p>\n<ol class=\"milestones\">\n");
    for (year, title, desc) in [
        (
            2026u16,
            "Refined transition plan",
            "Cryptographic inventory complete and a prioritised, funded transition plan agreed.",
        ),
        (
            2028,
            "Implementation begins",
            "Tier 1 and Tier 2 assets migrated or actively in flight.",
        ),
        (
            2030,
            "Implementation complete",
            "Classical public-key cryptography retired from in-scope systems.",
        ),
    ] {
        let (items, done) = plans
            .iter()
            .filter(|p| p.milestone.year() == year)
            .flat_map(|p| p.items.iter())
            .fold((0usize, 0usize), |(n, d), i| {
                (n + 1, d + usize::from(i.status == PlanItemStatus::Complete))
            });
        let (cls, label) = if year == 2026 {
            if plans.is_empty() {
                ("warning", "Plan outstanding".to_string())
            } else {
                ("neutral", "Plan on file".to_string())
            }
        } else if !has_plan(year) {
            ("warning", "Plan outstanding".to_string())
        } else if items == 0 {
            ("neutral", "Plan on file &middot; no items".to_string())
        } else if done == items {
            ("good", "All plan items complete".to_string())
        } else {
            (
                "neutral",
                format!("Plan on file &middot; {}% complete", done * 100 / items),
            )
        };
        h.push_str(&format!(
            "<li><span class=\"year\">{}</span><span class=\"mt\">{}</span><span class=\"md\">{}</span>{}</li>\n",
            year,
            title,
            desc,
            badge(cls, &label)
        ));
    }
    h.push_str("</ol>\n</section>\n");

    // Top assets ---------------------------------------------------------------
    h.push_str(&format!(
        "<section class=\"card\">\n<h2>Highest-priority assets</h2>\n<p class=\"sub\">Top {} by priority score (0&ndash;10)</p>\n",
        TOP_ASSETS
    ));
    asset_table(
        &mut h,
        scored.iter().take(TOP_ASSETS),
        &systems,
        "No assets inventoried yet.",
    );
    h.push_str("</section>\n");

    // Systems ------------------------------------------------------------------
    h.push_str("<section class=\"card\">\n<h2>Exposure by business system</h2>\n");
    h.push_str(&format!(
        "<p class=\"sub\">{} in scope, {} SOCI-regulated</p>\n",
        plural(systems.len(), "system", "systems"),
        group(soci)
    ));
    if systems.is_empty() && unassigned == 0 {
        h.push_str("<p class=\"empty\">No business systems recorded. Add them with <code>boab system add</code> so risk is weighted by classification and criticality.</p>\n");
    } else {
        h.push_str("<div class=\"tw\"><table>\n<thead><tr><th>System</th><th>Classification</th><th>Criticality</th><th class=\"num\">Assets</th><th class=\"num\">Vulnerable</th><th class=\"num\">Tier 1&ndash;2</th><th class=\"num\">Peak priority</th></tr></thead>\n<tbody>\n");
        for sys in &systems {
            let mine = scored
                .iter()
                .filter(|(a, _)| a.system_id == Some(sys.id))
                .map(|(a, s)| (a, s));
            let name = format!(
                "{}{}",
                esc(&sys.name),
                if sys.is_soci {
                    " <span class=\"tag\">SOCI</span>"
                } else {
                    ""
                }
            );
            system_row(
                &mut h,
                &name,
                classification_label(sys.classification),
                criticality_label(sys.criticality),
                mine,
            );
        }
        if unassigned > 0 {
            let mine = scored
                .iter()
                .filter(|(a, _)| find_system(&systems, a).is_none())
                .map(|(a, s)| (a, s));
            system_row(
                &mut h,
                "<em>Not linked to a system</em>",
                "&ndash;",
                "&ndash;",
                mine,
            );
        }
        h.push_str("</tbody>\n</table></div>\n");
    }
    h.push_str("</section>\n");

    // Plans --------------------------------------------------------------------
    h.push_str("<section class=\"card\">\n<h2>Transition plans</h2>\n");
    if plans.is_empty() {
        h.push_str("<p class=\"empty\">No transition plans generated yet. Create one with <code>boab plan generate --milestone 2028</code>.</p>\n");
    } else {
        h.push_str("<div class=\"tw\"><table>\n<thead><tr><th>Plan</th><th>Milestone</th><th class=\"num\">Items</th><th class=\"num\">In progress</th><th class=\"num\">Complete</th><th>Progress</th><th>Generated</th></tr></thead>\n<tbody>\n");
        for p in &plans {
            let items = p.items.len();
            let done = p
                .items
                .iter()
                .filter(|i| i.status == PlanItemStatus::Complete)
                .count();
            let doing = p
                .items
                .iter()
                .filter(|i| i.status == PlanItemStatus::InProgress)
                .count();
            let pct = (done * 100).checked_div(items).unwrap_or(0);
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td><span class=\"meter\"><span class=\"mf\" style=\"width:{}%\"></span></span> {}%</td><td><time datetime=\"{}\">{}</time></td></tr>\n",
                esc(&p.name),
                p.milestone.year(),
                group(items),
                group(doing),
                group(done),
                pct,
                pct,
                esc(&p.generated_at.format(&Rfc3339).unwrap_or_default()),
                human_date(super::local_date(p.generated_at))
            ));
        }
        h.push_str("</tbody>\n</table></div>\n");
    }
    h.push_str("</section>\n");

    // Vendors ------------------------------------------------------------------
    let mut vendor_counts = [0usize; 5];
    for e in &registry.entries {
        vendor_counts[status_index(e.pqc_status)] += 1;
    }
    h.push_str("<section class=\"card\">\n<h2>Vendor PQC dependencies</h2>\n");
    h.push_str(&format!(
        "<p class=\"sub\">Post-quantum readiness of {} in the vendor registry</p>\n",
        plural(
            registry.entries.len(),
            "tracked product",
            "tracked products"
        )
    ));
    h.push_str("<ul class=\"chips\">\n");
    for (i, st) in [
        PqcStatus::Resistant,
        PqcStatus::Hybrid,
        PqcStatus::Vulnerable,
        PqcStatus::Unknown,
        PqcStatus::SymmetricOk,
    ]
    .iter()
    .enumerate()
    {
        let n = vendor_counts[status_index(*st)];
        if n > 0 || i < 4 {
            h.push_str(&format!(
                "<li><span class=\"key s-{}\" aria-hidden=\"true\"></span>{} <strong>{}</strong></li>\n",
                status_key(*st),
                status_label(*st),
                group(n)
            ));
        }
    }
    h.push_str("</ul>\n");
    if !registry.entries.is_empty() {
        h.push_str(&format!(
            "<details open data-collapse>\n<summary>View all {} vendor products</summary>\n",
            group(registry.entries.len())
        ));
        h.push_str("<div class=\"tw\"><table>\n<thead><tr><th>Vendor</th><th>Product</th><th>Status</th><th>Target</th><th>Source</th></tr></thead>\n<tbody>\n");
        for e in &registry.entries {
            let source = match e.source_url.as_deref() {
                Some(u) if is_web_url(u) => format!(
                    "<a href=\"{}\" rel=\"noopener noreferrer\">{}</a>",
                    esc(u),
                    esc(e.source_note.as_deref().unwrap_or("source"))
                ),
                _ => match e.source_note.as_deref() {
                    Some(n) => esc(n),
                    None => "&ndash;".to_string(),
                },
            };
            h.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>\n",
                esc(&e.vendor),
                esc(&e.product),
                status_badge(e.pqc_status),
                match e.target_date.as_deref() {
                    Some(t) => esc(t),
                    None => "&ndash;".to_string(),
                },
                source
            ));
        }
        h.push_str("</tbody>\n</table></div>\n</details>\n");
    }
    h.push_str("</section>\n");

    // Appendix: full inventory -------------------------------------------------
    h.push_str(
        "<section class=\"card\">\n<h2>Appendix A &middot; Full cryptographic inventory</h2>\n",
    );
    h.push_str(&format!(
        "<p class=\"sub\">{}, ranked by priority</p>\n",
        plural(total, "asset", "assets")
    ));
    if total == 0 {
        h.push_str("<p class=\"empty\">No assets inventoried yet.</p>\n");
    } else {
        h.push_str(&format!(
            "<details open data-collapse>\n<summary>View all {}</summary>\n",
            plural(total, "asset", "assets")
        ));
        asset_table(&mut h, scored.iter(), &systems, "");
        h.push_str("</details>\n");
    }
    h.push_str("</section>\n");

    // Appendix: methodology ----------------------------------------------------
    h.push_str("<section class=\"card method\">\n<h2>Appendix B &middot; Methodology</h2>\n");
    h.push_str("<p>Each asset is scored with Boab&rsquo;s LATICE risk rubric, aligned to ASD guidance, on five axes, each from 0 to 10, and combined into a priority score:</p>\n");
    h.push_str(&format!(
        "<p class=\"formula\"><code>priority = algo_vuln &times; {:.2} + hndl &times; {:.2} + data_sens &times; {:.2} + sys_crit &times; {:.2} + mig_diff &times; {:.2}</code></p>\n",
        weights.algo_vuln_weight,
        weights.hndl_weight,
        weights.data_sens_weight,
        weights.sys_crit_weight,
        weights.mig_diff_weight
    ));
    if !weights.is_default() {
        h.push_str("<p><em>Custom workspace scoring weights are active (ASD LATICE defaults: 0.30 / 0.30 / 0.15 / 0.15 / 0.10).</em></p>\n");
    }
    h.push_str("<dl>\n");
    h.push_str("<dt>Algorithm vulnerability</dt><dd>How exposed the algorithm is: 10 for classically broken primitives, 8&ndash;9 for RSA and elliptic-curve cryptography, 5 for PQ/T hybrids, 1 for ML-KEM, ML-DSA and SLH-DSA, 0 for strong symmetric cryptography. Unrecognised algorithms score 7 until they are classified.</dd>\n");
    h.push_str("<dt>Harvest now, decrypt later</dt><dd>How far the data&rsquo;s confidentiality horizon extends past the expected arrival of a cryptographically relevant quantum computer.</dd>\n");
    h.push_str("<dt>Data sensitivity and system criticality</dt><dd>Data sensitivity is the asset&rsquo;s own classification. Criticality comes from the linked business system, and SOCI-regulated systems score as mission critical.</dd>\n");
    h.push_str("<dt>Migration difficulty</dt><dd>Effort to replace the asset, from trivial configuration changes to hardware-locked devices.</dd>\n");
    h.push_str("</dl>\n");
    h.push_str("<p><strong>Triage tiers.</strong> Tier 1: priority &ge; 7, or a classically broken algorithm, with a practical migration path; migrate before 2028. Tier 2: priority &ge; 6, or hardware-locked and clearly vulnerable, migrate inside the 2028 window. Tier 3: vulnerable algorithm, replace during 2029&ndash;2030. Tier 4: monitor. Classically broken algorithms are also marked <em>Broken today</em> and should be replaced now.</p>\n");
    h.push_str("<p><strong>Overall posture.</strong> Critical when any Tier 1 asset exists; high when any Tier 2 asset exists or at least half of the inventory is quantum-vulnerable or unclassified; moderate when any vulnerable or unclassified asset remains; otherwise low.</p>\n");
    h.push_str("<p>Run <code>boab check --guidance asd-pqc</code> for findings mapped to ASD Information Security Manual control IDs.</p>\n");
    h.push_str("</section>\n</main>\n");

    // Footer -------------------------------------------------------------------
    h.push_str(&format!(
        "<footer class=\"wrap\">Generated by Boab {} at <time datetime=\"{ts}\">{ts}</time>. This report is self-contained and loads nothing from the network.{}</footer>\n",
        env!("CARGO_PKG_VERSION"),
        if marking.is_some() {
            " The protective marking is the highest classification of the systems in scope; confirm it before release."
        } else {
            ""
        },
        ts = today.format(&Rfc3339).unwrap_or_default()
    ));
    if let Some(m) = marking {
        h.push_str(&format!("<div class=\"marking\">{m}</div>\n"));
    }
    h.push_str(&format!("<script>{}</script>\n", PRINT_SCRIPT));
    h.push_str("</body>\n</html>\n");
    Ok(h)
}

fn find_system<'a>(systems: &'a [System], asset: &CryptoAsset) -> Option<&'a System> {
    asset
        .system_id
        .and_then(|id| systems.iter().find(|s| s.id == id))
}

fn kpi(h: &mut String, label: &str, value: &str, sub: &str) {
    h.push_str(&format!(
        "<div class=\"kpi\"><span class=\"kl\">{}</span><span class=\"kv\">{}</span><span class=\"ks\">{}</span></div>\n",
        label, value, sub
    ));
}

fn asset_table<'a>(
    h: &mut String,
    rows: impl Iterator<Item = &'a (CryptoAsset, RiskScore)>,
    systems: &[System],
    empty: &str,
) {
    h.push_str("<div class=\"tw\"><table class=\"assets\">\n<colgroup><col class=\"c-n\"><col class=\"c-a\"><col class=\"c-s\"><col class=\"c-st\"><col class=\"c-p\"><col class=\"c-t\"><col class=\"c-r\"></colgroup>\n<thead><tr><th class=\"num\">#</th><th>Asset</th><th>System</th><th>Status</th><th>Priority</th><th>Tier</th><th>Recommended action</th></tr></thead>\n<tbody>\n");
    let mut n = 0usize;
    for (asset, score) in rows {
        n += 1;
        let p = fmt1(score.priority);
        let (short, subject) = display_name(&asset.name);
        let place = super::code_location(asset);
        let subject = subject.or(place.as_deref());
        let broken = score.algorithm_vulnerability >= 10;
        h.push_str(&format!(
            "<tr><td class=\"num\">{}</td><td><span class=\"an\" title=\"{}\">{}{}</span><span class=\"aa\">{} &middot; <code>{}</code>{}</span></td><td>{}</td><td>{}</td><td><span class=\"score\"><span class=\"meter\"><span class=\"mf t-{}\" style=\"width:{}%\"></span></span>{}</span></td><td>{}</td><td>{}</td></tr>\n",
            n,
            esc(&asset.name),
            esc(short),
            if broken {
                " <span class=\"tag tag-broken\">Broken today</span>"
            } else {
                ""
            },
            asset_type_label(asset),
            esc(&crate::scoring::algorithm_label(asset)),
            match subject {
                Some(s) => format!(" &middot; {}", esc(s)),
                None => String::new(),
            },
            match find_system(systems, asset) {
                Some(s) => esc(&s.name),
                None => "&ndash;".to_string(),
            },
            status_badge(asset.pqc_status),
            score.triage_tier,
            p.replace('.', "").parse::<u32>().unwrap_or(0),
            p,
            tier_badge(score.triage_tier),
            esc(&score.recommended_action)
        ));
    }
    if n == 0 {
        h.push_str(&format!(
            "<tr><td colspan=\"7\" class=\"empty\">{}</td></tr>\n",
            empty
        ));
    }
    h.push_str("</tbody>\n</table></div>\n");
}

/// Scanner asset names often join a location and a subject, e.g.
/// `/abs/path/cert.pem|CN=example`. Returns the part to headline (the file name
/// for absolute paths) and the subject, if any.
fn display_name(name: &str) -> (&str, Option<&str>) {
    let (head, subject) = match name.split_once('|') {
        Some((h, s)) => (h, Some(s)),
        None => (name, None),
    };
    let c: Vec<char> = head.chars().take(3).collect();
    let is_path = head.starts_with('/')
        || head.starts_with('\\')
        || (c.len() == 3
            && c[0].is_ascii_alphabetic()
            && c[1] == ':'
            && (c[2] == '\\' || c[2] == '/'));
    let short = if is_path {
        match head.rsplit(['/', '\\']).next() {
            Some(base) if !base.is_empty() => base,
            _ => head,
        }
    } else {
        head
    };
    if short.is_empty() {
        return (name, None);
    }
    (short, subject.filter(|s| !s.is_empty()))
}

fn system_row<'a>(
    h: &mut String,
    name: &str,
    classification: &str,
    criticality: &str,
    assets: impl Iterator<Item = (&'a CryptoAsset, &'a RiskScore)>,
) {
    let mut count = 0usize;
    let mut vulnerable = 0usize;
    let mut urgent = 0usize;
    let mut peak: Option<f32> = None;
    for (a, s) in assets {
        count += 1;
        if matches!(a.pqc_status, PqcStatus::Vulnerable | PqcStatus::Unknown) {
            vulnerable += 1;
        }
        if s.triage_tier <= 2 {
            urgent += 1;
        }
        if peak.is_none_or(|p| s.priority > p) {
            peak = Some(s.priority);
        }
    }
    h.push_str(&format!(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td></tr>\n",
        name,
        classification,
        criticality,
        group(count),
        group(vulnerable),
        group(urgent),
        match peak {
            Some(p) => fmt1(p),
            None => "&ndash;".to_string(),
        }
    ));
}

fn badge(class: &str, label: &str) -> String {
    format!(
        "<span class=\"badge b-{}\"><span class=\"pip\" aria-hidden=\"true\"></span>{}</span>",
        class, label
    )
}

fn status_badge(s: PqcStatus) -> String {
    badge(status_key(s), status_label(s))
}

fn tier_badge(tier: u8) -> String {
    badge(&format!("t{}", tier), &format!("Tier {}", tier))
}

fn status_index(s: PqcStatus) -> usize {
    match s {
        PqcStatus::Vulnerable => 0,
        PqcStatus::Unknown => 1,
        PqcStatus::Hybrid => 2,
        PqcStatus::Resistant => 3,
        PqcStatus::SymmetricOk => 4,
    }
}

fn status_key(s: PqcStatus) -> &'static str {
    match s {
        PqcStatus::Vulnerable => "vulnerable",
        PqcStatus::Unknown => "unknown",
        PqcStatus::Hybrid => "hybrid",
        PqcStatus::Resistant => "resistant",
        PqcStatus::SymmetricOk => "symmetric",
    }
}

fn status_label(s: PqcStatus) -> &'static str {
    match s {
        PqcStatus::Vulnerable => "Vulnerable",
        PqcStatus::Unknown => "Unknown",
        PqcStatus::Hybrid => "Hybrid PQ/T",
        PqcStatus::Resistant => "Quantum-resistant",
        PqcStatus::SymmetricOk => "Symmetric OK",
    }
}

fn status_blurb(s: PqcStatus) -> &'static str {
    match s {
        PqcStatus::Vulnerable => "Breakable by a quantum computer",
        PqcStatus::Unknown => "Not yet classified",
        PqcStatus::Hybrid => "Classical plus post-quantum",
        PqcStatus::Resistant => "NIST post-quantum standard",
        PqcStatus::SymmetricOk => "Strong symmetric or hash",
    }
}

fn tier_blurb(tier: u8) -> &'static str {
    match tier {
        1 => "Migrate before 2028",
        2 => "Inside the 2028 window",
        3 => "Replace 2029&ndash;2030",
        _ => "Monitor",
    }
}

fn asset_type_label(asset: &CryptoAsset) -> &'static str {
    match asset.asset_type {
        AssetType::Algorithm => "Algorithm",
        AssetType::Certificate => "Certificate",
        AssetType::Key => "Key",
        AssetType::ProtocolEndpoint => match asset.parameter_set["kind"].as_str() {
            Some("os_crypto_policy") => "Crypto policy",
            // Read from a file or code. Nothing can connect to it.
            Some("openssl_config" | "tls_server_config" | "tls_setting") => "TLS settings",
            _ => "TLS endpoint",
        },
        AssetType::LibraryDependency => "Library",
    }
}

fn classification_label(c: Classification) -> &'static str {
    match c {
        Classification::Unofficial => "UNOFFICIAL",
        Classification::Official => "OFFICIAL",
        Classification::OfficialSensitive => "OFFICIAL: Sensitive",
        Classification::Protected => "PROTECTED",
        Classification::Secret => "SECRET",
        Classification::TopSecret => "TOP SECRET",
    }
}

/// The highest classification among the registered systems, or `None` when
/// no systems are registered.
fn protective_marking(systems: &[System]) -> Option<&'static str> {
    systems
        .iter()
        .map(|s| s.classification)
        .max_by_key(|c| classification_rank(*c))
        .map(classification_label)
}

fn classification_rank(c: Classification) -> u8 {
    match c {
        Classification::Unofficial => 0,
        Classification::Official => 1,
        Classification::OfficialSensitive => 2,
        Classification::Protected => 3,
        Classification::Secret => 4,
        Classification::TopSecret => 5,
    }
}

fn criticality_label(c: Criticality) -> &'static str {
    match c {
        Criticality::Low => "Low",
        Criticality::Standard => "Standard",
        Criticality::Essential => "Essential",
        Criticality::MissionCritical => "Mission critical",
    }
}

fn is_web_url(u: &str) -> bool {
    let lower = u.to_ascii_lowercase();
    lower.starts_with("https://") || lower.starts_with("http://")
}

fn human_date(d: Date) -> String {
    format!(
        "{} {} {}",
        d.day(),
        MONTHS[(d.month() as usize) - 1],
        d.year()
    )
}

fn fmt1(v: f32) -> String {
    format!("{:.1}", v)
}

/// `1234567` -> `1,234,567`.
fn group(n: usize) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{} {}", group(n), if n == 1 { one } else { many })
}

/// Escape text for HTML element content and quoted attribute values.
fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

const LOGO_SVG: &str = "<svg class=\"logo\" viewBox=\"0 0 32 36\" width=\"30\" height=\"34\" aria-hidden=\"true\"><path d=\"M16 1L30 6V17C30 26 24 32 16 35C8 32 2 26 2 17V6Z\" fill=\"#2a78d6\"/><path d=\"M16 1L30 6V17C30 26 24 32 16 35Z\" fill=\"#d9622b\"/><path d=\"M14.4 29C14 24 13.6 20.5 12.2 17.6C10.2 16.8 8.4 15.4 7.6 13.4C9.8 13.8 11.8 14.8 13.3 15.8C13.3 13.4 12.4 11.4 11 9.8C13.4 10.8 15 12.8 16 15.2C17 12.8 18.6 10.8 21 9.8C19.6 11.4 18.7 13.4 18.7 15.8C20.2 14.8 22.2 13.8 24.4 13.4C23.6 15.4 21.8 16.8 19.8 17.6C18.4 20.5 18 24 17.6 29Z\" fill=\"#ffffff\"/></svg>";

const CSS: &str = include_str!("../../assets/report/base.css");

const THEME_LIGHT_CSS: &str = include_str!("../../assets/report/light.css");

const THEME_DARK_CSS: &str = include_str!("../../assets/report/dark.css");

const THEME_KIMBERLEY_CSS: &str = include_str!("../../assets/report/kimberley.css");

const THEME_OCEAN_CSS: &str = include_str!("../../assets/report/ocean.css");

const THEME_HIGH_CONTRAST_CSS: &str = include_str!("../../assets/report/high-contrast.css");

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_themes_parse_and_render() {
        for name in [
            "auto",
            "light",
            "dark",
            "kimberley",
            "ocean",
            "high-contrast",
        ] {
            let parsed = HtmlTheme::parse(name).unwrap();
            assert_eq!(parsed.as_str(), name);
        }
        assert!(HtmlTheme::parse("neon-rainbow").is_err());
    }

    #[test]
    fn protective_marking_is_highest_classification_in_any_order() {
        use Classification::*;
        let sys = |c| System::new("s".into(), None, c, Criticality::Low, false, None);
        assert_eq!(protective_marking(&[]), None);
        let cases: [(&[Classification], &str); 7] = [
            (&[Unofficial], "UNOFFICIAL"),
            (&[Unofficial, Official], "OFFICIAL"),
            (&[OfficialSensitive, Official], "OFFICIAL: Sensitive"),
            (&[Official, Protected, OfficialSensitive], "PROTECTED"),
            (&[Secret, Protected, Unofficial], "SECRET"),
            (&[Protected, TopSecret, Secret], "TOP SECRET"),
            (&[TopSecret, Unofficial], "TOP SECRET"),
        ];
        for (levels, expected) in cases {
            let systems: Vec<System> = levels.iter().map(|c| sys(*c)).collect();
            assert_eq!(protective_marking(&systems), Some(expected), "{levels:?}");
        }
    }

    #[test]
    fn escapes_markup() {
        assert_eq!(
            esc("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
    }

    #[test]
    fn groups_thousands() {
        assert_eq!(group(0), "0");
        assert_eq!(group(999), "999");
        assert_eq!(group(1000), "1,000");
        assert_eq!(group(1234567), "1,234,567");
    }

    #[test]
    fn only_web_urls_become_links() {
        assert!(is_web_url("https://example.com"));
        assert!(is_web_url("HTTP://example.com"));
        assert!(!is_web_url("javascript:alert(1)"));
        assert!(!is_web_url("data:text/html,x"));
    }

    #[test]
    fn print_script_hash_matches_csp() {
        use base64::Engine;
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(PRINT_SCRIPT.as_bytes());
        let expected = format!(
            "sha256-{}",
            base64::engine::general_purpose::STANDARD.encode(digest)
        );
        assert_eq!(PRINT_SCRIPT_HASH, expected);
    }

    #[test]
    fn display_names_shorten_paths_and_split_subjects() {
        assert_eq!(
            display_name("/home/u/certs/a.pem|CN=x|y"),
            ("a.pem", Some("CN=x|y"))
        );
        assert_eq!(display_name("C:\\certs\\b.crt"), ("b.crt", None));
        assert_eq!(
            display_name("api.example.com:443|CN=R13"),
            ("api.example.com:443", Some("CN=R13"))
        );
        assert_eq!(display_name("crypto/sha1"), ("crypto/sha1", None));
        assert_eq!(display_name("/"), ("/", None));
        assert_eq!(display_name("|"), ("|", None));
        assert_eq!(display_name("|bar"), ("|bar", None));
        assert_eq!(display_name("foo|"), ("foo", None));
    }

    /// The .NET and PowerShell suites check the same file. Set
    /// `BOAB_UPDATE_GOLDEN=1` to rewrite it after an intended change.
    #[test]
    fn html_matches_the_golden_file_shared_with_other_editions() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reports");
        let dir = tempfile::tempdir().unwrap();
        let (ws, _) = Workspace::init(dir.path(), false).unwrap();
        std::fs::copy(fixtures.join("inventory.json"), ws.inventory_path()).unwrap();
        // Only the stylesheet and when the report was generated are left out.
        let html = render(&ws).unwrap();
        let (head, rest) = html.split_once("<style>\n").unwrap();
        let (css, body) = rest.split_once("</style>\n").unwrap();
        assert_eq!(css, CSS);
        let text = format!("{head}{body}")
            .split('\n')
            .filter(|l| !l.contains("Prepared ") && !l.starts_with("<footer"))
            .collect::<Vec<_>>()
            .join("\n");
        let golden = fixtures.join("readiness.golden.html");
        if std::env::var_os("BOAB_UPDATE_GOLDEN").is_some() {
            std::fs::write(&golden, &text).unwrap();
        }
        let expected = std::fs::read_to_string(golden).unwrap();
        for (want, got) in expected
            .replace("\r\n", "\n")
            .split('\n')
            .zip(text.split('\n'))
        {
            assert_eq!(got, want);
        }
        assert_eq!(text, expected.replace("\r\n", "\n"));
    }

    #[test]
    fn human_dates_use_english_month_names() {
        let d = Date::from_calendar_date(2026, time::Month::October, 4).unwrap();
        assert_eq!(human_date(d), "4 October 2026");
    }
}
