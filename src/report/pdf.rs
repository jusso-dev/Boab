//! Public-styled PDF readiness report.
//!
//! Renders a self-contained, Boab-branded A4 HTML executive report featuring
//! the official Boab tree banner logo, Kimberley-inspired palette (or any
//! selected theme), zero protective markings, and repository attribution, then
//! prints it cleanly to PDF via a locally installed headless Chromium browser
//! (Chrome, Edge, Chromium, Brave) or WeasyPrint. Strictly offline: the HTML
//! embeds a strict `default-src 'none'` Content-Security-Policy and inline
//! data-URI logo with zero external network requests.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{anyhow, Context, Result};
use base64::Engine;
use once_cell::sync::Lazy;
use time::{Date, OffsetDateTime};
use uuid::Uuid;

use crate::model::asset::{AssetType, CryptoAsset, PqcStatus};
use crate::model::plan::PlanItemStatus;
use crate::model::scan::{Scan, ScanStatus, ScanType};
use crate::model::score::RiskScore;
use crate::model::system::{Criticality, System};
use crate::report::html::HtmlTheme;
use crate::scoring;
use crate::storage;
use crate::workspace::Workspace;

/// Repository URL embedded in headers, footers, and closing attribution.
pub const REPO_URL: &str = "https://github.com/jusso-dev/Boab";
const REPO_LABEL: &str = "github.com/jusso-dev/Boab";

/// Embedded retina-quality trimmed Boab tree banner PNG (~300 DPI at 58px height).
const LOGO_BANNER_PNG: &[u8] = include_bytes!("../../assets/boab-logo-banner.png");

static LOGO_DATA_URI: Lazy<String> = Lazy::new(|| {
    format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(LOGO_BANNER_PNG)
    )
});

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

const SHORT_MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

const STATUS_ORDER: [PqcStatus; 5] = [
    PqcStatus::Vulnerable,
    PqcStatus::Unknown,
    PqcStatus::Hybrid,
    PqcStatus::Resistant,
    PqcStatus::SymmetricOk,
];

/// Options controlling PDF report generation.
#[derive(Debug, Clone)]
pub struct PdfOptions {
    /// Visual theme. Defaults to Kimberley (signature Boab aesthetic) when `Auto` is passed.
    pub theme: HtmlTheme,
    /// Optional subject/title prefix (e.g. "example.gov.au").
    pub title: Option<String>,
    /// Optional explicit path to a Chromium-family browser or `weasyprint`.
    pub browser: Option<PathBuf>,
}

impl Default for PdfOptions {
    fn default() -> Self {
        Self {
            theme: HtmlTheme::Kimberley,
            title: None,
            browser: None,
        }
    }
}

/// Resolved PDF theme (never dark on paper; `Auto` defaults to signature Boab `Kimberley`).
fn effective_pdf_theme(theme: HtmlTheme) -> HtmlTheme {
    match theme {
        HtmlTheme::Auto | HtmlTheme::Kimberley => HtmlTheme::Kimberley,
        HtmlTheme::Ocean => HtmlTheme::Ocean,
        HtmlTheme::Light | HtmlTheme::Dark => HtmlTheme::Light,
        HtmlTheme::HighContrast => HtmlTheme::HighContrast,
    }
}

/// Render and write the styled PDF report to `out`.
pub fn write(ws: &Workspace, out: &Path, options: &PdfOptions) -> Result<()> {
    let html = render_html(ws, options)?;
    render_html_to_pdf(&html, out, options.browser.as_deref())
}

/// Render the self-contained print-ready HTML document backing the PDF report.
///
/// Exposed publicly so callers and tests can inspect or archive the exact HTML
/// without requiring a headless browser to be installed.
pub fn render_html(ws: &Workspace, options: &PdfOptions) -> Result<String> {
    let weights = crate::config::load_scoring(ws)?;
    let systems = storage::load_systems(ws)?;
    let inventory = storage::load_inventory(ws)?;
    let plans = storage::list_plans(ws)?;
    let scans = storage::list_scans(ws)?;
    let scan_summaries = storage::list_scan_summaries(ws)?;
    let registry = crate::vendor::load_merged(ws)?;
    let today = OffsetDateTime::now_utc();
    let theme = effective_pdf_theme(options.theme);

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

    // Build TLS endpoint rows from raw scan records (latest scan per target wins).
    let tls_data = collect_tls_data(&scans, &scored, &systems);
    let is_tls_focused = !tls_data.endpoints.is_empty()
        && scan_summaries
            .iter()
            .all(|s| s.scan_type == ScanType::TlsEndpoint);

    // Headline inventory figures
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
    let (t1, t2) = (tier_counts[0], tier_counts[1]);
    let has_plan = |year: u16| plans.iter().any(|p| p.milestone.year() == year);
    let covered =
        usize::from(!plans.is_empty()) + usize::from(has_plan(2028)) + usize::from(has_plan(2030));

    let date_str = human_date(super::local_date(today));
    let version = env!("CARGO_PKG_VERSION");

    let custom_title = options
        .title
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let doc_title = match custom_title {
        Some(t) => format!("{} - Post-Quantum Cryptography Readiness Report", t),
        None => "Post-Quantum Cryptography Readiness Report".to_string(),
    };
    let assessment_subtitle = if is_tls_focused {
        "External TLS & PQC Assessment"
    } else {
        "Post-Quantum Readiness Assessment"
    };

    let mut scan_counts = [0usize; 5];
    for s in &scan_summaries {
        scan_counts[match s.scan_type {
            ScanType::Codebase => 0,
            ScanType::TlsEndpoint => 1,
            ScanType::CertificateStore => 2,
            ScanType::HostCrypto => 3,
            ScanType::KmsListing => 4,
        }] += 1;
    }

    let mut scope_parts: Vec<String> = Vec::new();
    if scan_counts[1] > 0 {
        scope_parts.push(plural(
            scan_counts[1],
            "TLS endpoint scan",
            "TLS endpoint scans",
        ));
    }
    if scan_counts[0] > 0 {
        scope_parts.push(plural(scan_counts[0], "codebase scan", "codebase scans"));
    }
    if scan_counts[2] > 0 {
        scope_parts.push(plural(
            scan_counts[2],
            "certificate store scan",
            "certificate store scans",
        ));
    }
    if scan_counts[3] > 0 {
        scope_parts.push(plural(
            scan_counts[3],
            "host crypto scan",
            "host crypto scans",
        ));
    }
    if scan_counts[4] > 0 {
        scope_parts.push(plural(
            scan_counts[4],
            "KMS listing import",
            "KMS listing imports",
        ));
    }
    scope_parts.push(plural(
        total,
        "canonical cryptographic asset",
        "canonical cryptographic assets",
    ));
    let scope_line = scope_parts.join(" &middot; ");

    let mut h = String::with_capacity(32 * 1024);

    // Document head ------------------------------------------------------------
    h.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    h.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n",
    );
    h.push_str(&format!(
        "<meta name=\"generator\" content=\"Boab {}\">\n",
        version
    ));
    h.push_str(&format!("<title>{}</title>\n", esc(&doc_title)));
    h.push_str("<style>\n");
    h.push_str(BASE_PDF_CSS);
    h.push_str(theme_override_css(theme));
    h.push_str(&format!(
        "@page{{@bottom-left{{content:\"Generated with Boab {} ({}) \\00b7 {}\";font:8pt system-ui,-apple-system,\"Segoe UI\",sans-serif;color:var(--muted)}}@bottom-right{{content:\"Page \" counter(page) \" of \" counter(pages);font:600 8pt system-ui,-apple-system,\"Segoe UI\",sans-serif;color:var(--ink-2)}}}}\n",
        version, REPO_URL, date_str
    ));
    h.push_str("</style>\n</head>\n<body>\n");

    // Branded Header Shell (Boab Tree Logo + Kimberley Title Banner) -----------
    h.push_str("<div class=\"header-shell\">\n");
    h.push_str("  <div class=\"brand-bar\">\n");
    h.push_str(&format!(
        "    <a href=\"{}\"><img class=\"brand-logo\" src=\"{}\" alt=\"Boab - Transitioning to Post-Quantum Security\"></a>\n",
        REPO_URL, *LOGO_DATA_URI
    ));
    h.push_str("    <div class=\"brand-meta\">\n");
    h.push_str(&format!(
        "      <strong>{}</strong>\n      Prepared {} &middot; Aligned to ASD 2026, 2028 &amp; 2030<br>\n      Generated with Boab {} &middot; <a href=\"{}\">{}</a>\n",
        esc(assessment_subtitle),
        date_str,
        version,
        REPO_URL,
        REPO_LABEL
    ));
    h.push_str("    </div>\n  </div>\n");
    h.push_str("  <header class=\"masthead\">\n");
    h.push_str(&format!("    <h1>{}</h1>\n", esc(&doc_title)));
    h.push_str(&format!(
        "    <p class=\"meta\">Assessment scope: {}</p>\n",
        scope_line
    ));
    h.push_str("  </header>\n</div>\n\n<main>\n");

    // Hero Posture -------------------------------------------------------------
    let coverage = storage::coverage(ws, &scan_summaries)?;
    let (hero_tone, hero_posture, hero_headline, hero_big, hero_cap) = if is_tls_focused {
        let verified = tls_data.verified_count;
        let failed = tls_data.failed_count;
        let pq_hybrid = tls_data.pq_hybrid_count;
        let tls13 = tls_data.tls13_count;
        let pq_pct = if verified == 0 {
            0.0
        } else {
            (pq_hybrid as f32) * 100.0 / (verified as f32)
        };
        if verified == 0 {
            (
                "tone-warning",
                "No verified HTTPS endpoints".to_string(),
                format!(
                    "{} TLS endpoint scan(s) did not complete a verified handshake. Inspect failure reasons below.",
                    failed
                ),
                "0%".to_string(),
                "of endpoints completed TLS verification".to_string(),
            )
        } else if pq_hybrid == verified && failed == 0 {
            (
                "tone-hybrid",
                "PQ hybrid transport enabled".to_string(),
                format!(
                    "All <strong>{} verified HTTPS endpoints</strong> negotiate TLS 1.3 with post-quantum hybrid key exchange. All observed leaf certificates remain classical WebPKI pending public CA ML-DSA issuance.",
                    verified
                ),
                "100%".to_string(),
                format!("of verified HTTPS endpoints negotiate PQ hybrid KEX ({}/{})", pq_hybrid, verified),
            )
        } else if pq_hybrid > 0 {
            (
                "tone-warning",
                "Partial PQ transport adoption".to_string(),
                format!(
                    "<strong>{} of {} verified HTTPS endpoints</strong> negotiate TLS 1.3 ({} with post-quantum hybrid key exchange, {} classical-only). {} Observed leaf certificates remain classical pending public CA ML-DSA rollout.",
                    tls13,
                    verified,
                    pq_hybrid,
                    verified - pq_hybrid,
                    if failed > 0 {
                        format!("{} additional target(s) failed handshake or timed out on port 443.", failed)
                    } else {
                        String::new()
                    }
                ),
                format!("{:.1}%", pq_pct),
                format!("of verified HTTPS endpoints negotiate PQ hybrid KEX ({}/{})", pq_hybrid, verified),
            )
        } else {
            let tone = if broken > 0 || t1 > 0 {
                "tone-critical"
            } else if failed > 0 || tls13 < verified {
                "tone-warning"
            } else {
                "tone-serious"
            };
            let posture = if broken > 0 {
                "Classically weak TLS detected"
            } else if tls13 == verified {
                "Modern TLS 1.3 · Classical baseline"
            } else {
                "Classical TLS baseline"
            };
            (
                tone,
                posture.to_string(),
                format!(
                    "<strong>{} of {} verified HTTPS endpoints</strong> negotiate TLS 1.3 ({} TLS 1.2-only; {} broken classical findings). {} Boab&rsquo;s built-in probe offers classical key-exchange groups only; verify ML-KEM hybrid support with a PQ-capable client such as OpenSSL 3.5+.",
                    tls13,
                    verified,
                    verified.saturating_sub(tls13),
                    broken,
                    if failed > 0 {
                        format!("{} target(s) did not complete a verified handshake on port 443.", failed)
                    } else {
                        String::new()
                    }
                ),
                format!("{:.1}%", (tls13 as f32) * 100.0 / (verified as f32)),
                format!("of verified HTTPS endpoints negotiate TLS 1.3 ({}/{})", tls13, verified),
            )
        }
    } else {
        let (tone, posture) = if coverage.incomplete > 0 {
            ("tone-warning", coverage.label().to_string())
        } else if total == 0 {
            ("tone-neutral", "Not yet assessed".to_string())
        } else if t1 > 0 {
            ("tone-critical", "Critical exposure".to_string())
        } else if t2 > 0 || exposed * 2 >= total {
            ("tone-serious", "High exposure".to_string())
        } else if exposed > 0 {
            ("tone-warning", "Moderate exposure".to_string())
        } else {
            ("tone-good", "Low exposure".to_string())
        };
        let headline = if total == 0 {
            "No cryptographic assets have been inventoried yet. Run Boab scanners to establish an ASD 2026 baseline."
                .to_string()
        } else {
            let mut s = format!(
                "<strong>{} of {} ({:.1}%)</strong> inventoried cryptographic assets rely on quantum-vulnerable or unclassified cryptography.",
                group(exposed),
                group(total),
                exposed_pct
            );
            if t1 + t2 > 0 {
                s.push_str(&format!(
                    " <strong>{}</strong> require migration inside the ASD 2028 implementation window.",
                    plural(t1 + t2, "asset", "assets")
                ));
            }
            if broken > 0 {
                s.push_str(&format!(
                    " <strong>{}</strong> use classically broken algorithms and should be replaced immediately.",
                    plural(broken, "asset", "assets")
                ));
            }
            s
        };
        (
            tone,
            posture,
            headline,
            format!("{:.1}%", exposed_pct),
            "of inventoried assets are quantum-vulnerable or unclassified".to_string(),
        )
    };

    let eyebrow = match custom_title {
        Some(t) => format!("Overall posture &middot; {}", esc(t)),
        None => "Overall posture".to_string(),
    };
    h.push_str(&format!(
        "<section class=\"hero {}\">\n  <div>\n    <p class=\"eyebrow\">{}</p>\n    <p class=\"posture\"><span class=\"pip\"></span>{}</p>\n    <p class=\"headline\">{}</p>\n  </div>\n  <div class=\"hero-figure\">\n    <span class=\"big\">{}</span>\n    <span class=\"cap\">{}</span>\n  </div>\n</section>\n",
        hero_tone, eyebrow, esc(&hero_posture), hero_headline, esc(&hero_big), esc(&hero_cap)
    ));

    // KPI Strip ----------------------------------------------------------------
    h.push_str("<section class=\"kpis\">\n");
    if is_tls_focused {
        let earliest = tls_data
            .earliest_expiry
            .map(|d| format!("next exp {}", short_date(d)))
            .unwrap_or_else(|| "no certs observed".to_string());
        kpi(
            &mut h,
            "Endpoints scanned",
            &group(tls_data.endpoints.len()),
            &format!(
                "{} verified &middot; {} failed/closed",
                tls_data.verified_count, tls_data.failed_count
            ),
        );
        kpi(
            &mut h,
            "TLS 1.3 endpoints",
            &group(tls_data.tls13_count),
            &format!(
                "of {} verified ({} TLS 1.2)",
                tls_data.verified_count,
                tls_data.verified_count.saturating_sub(tls_data.tls13_count)
            ),
        );
        kpi(
            &mut h,
            "PQ hybrid KEX",
            &group(tls_data.pq_hybrid_count),
            if tls_data.pq_hybrid_count > 0 {
                "ML-KEM / hybrid negotiated"
            } else {
                "classical probe (verify w/ OpenSSL 3.5)"
            },
        );
        kpi(
            &mut h,
            "Canonical assets",
            &group(total),
            &format!(
                "{} across {}",
                plural(exposed, "exposed", "exposed"),
                plural(systems.len(), "system", "systems")
            ),
        );
        kpi(
            &mut h,
            "Unique leaf CAs",
            &group(tls_data.leaf_ca_counts.len()),
            &earliest,
        );
    } else {
        kpi(
            &mut h,
            "Assets inventoried",
            &group(total),
            &format!("across {}", plural(systems.len(), "system", "systems")),
        );
        kpi(
            &mut h,
            "Quantum-vulnerable",
            &group(exposed),
            &format!("{:.1}% of inventory", exposed_pct),
        );
        kpi(
            &mut h,
            "Migrate by 2028",
            &group(t1 + t2),
            &format!("Tier 1: {} &middot; Tier 2: {}", t1, t2),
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
    }
    h.push_str("</section>\n");

    // Recommended Actions ------------------------------------------------------
    h.push_str("<section class=\"card card-avoid\">\n  <h2>Recommended actions</h2>\n  <p class=\"sub\">Prioritised next steps aligned to ASD post-quantum transition milestones</p>\n  <ol class=\"actions\">\n");
    for act in build_actions(
        is_tls_focused,
        &tls_data,
        total,
        t1,
        t2,
        broken,
        unknown,
        unassigned,
        &plans,
        &systems,
        today,
    ) {
        h.push_str(&format!("    <li>{}</li>\n", act));
    }
    h.push_str("  </ol>\n</section>\n");

    // ASD Transition Milestones ------------------------------------------------
    h.push_str("<section class=\"card card-avoid\">\n  <h2>ASD transition milestones</h2>\n  <p class=\"sub\">Australian Signals Directorate (ASD) guidance for post-quantum migration</p>\n  <ul class=\"milestones\">\n");
    let m2026_badge = if !plans.is_empty() {
        badge("b-good", "Plan on file")
    } else if total > 0 {
        badge("b-warning", "Inventory baseline established")
    } else {
        badge("b-neutral", "Not started")
    };
    let m2028_badge = if has_plan(2028) {
        badge("b-hybrid", "Plan on file")
    } else if t1 + t2 == 0 && total > 0 {
        badge("b-good", "No Tier 1/2 blockers")
    } else {
        badge("b-warning", &format!("{} assets in scope", group(t1 + t2)))
    };
    let m2030_badge = if has_plan(2030) {
        badge("b-hybrid", "Plan on file")
    } else {
        badge("b-neutral", "Pending WebPKI & roadmap")
    };
    h.push_str(&format!(
        "    <li><span class=\"year\">2026</span><span class=\"mt\">Refined transition plan</span><span class=\"md\">Complete cryptographic inventory across external and internal estates and agree a prioritised, funded transition plan.</span>{}</li>\n",
        m2026_badge
    ));
    h.push_str(&format!(
        "    <li><span class=\"year\">2028</span><span class=\"mt\">Implementation begins</span><span class=\"md\">Migrate Tier 1 and Tier 2 systems, enforce hybrid PQ key exchange on internet-facing TLS, and build certificate agility.</span>{}</li>\n",
        m2028_badge
    ));
    h.push_str(&format!(
        "    <li><span class=\"year\">2030</span><span class=\"mt\">Implementation complete</span><span class=\"md\">Retire legacy classical asymmetric cryptography across in-scope systems as NIST FIPS 203/204/205 adoption completes.</span>{}</li>\n",
        m2030_badge
    ));
    h.push_str("  </ul>\n</section>\n");

    // System Exposure Table (if systems registered) ----------------------------
    if !systems.is_empty() {
        h.push_str("<section class=\"card card-avoid\">\n  <h2>System exposure</h2>\n  <p class=\"sub\">Registered business systems and observed cryptographic posture</p>\n  <table>\n    <thead><tr><th style=\"width:28%\">System</th><th style=\"width:14%\">Criticality</th><th class=\"num\" style=\"width:10%\">Assets</th><th class=\"num\" style=\"width:11%\">Exposed</th><th class=\"num\" style=\"width:11%\">Tier 1/2</th><th class=\"num\" style=\"width:12%\">Peak score</th><th style=\"width:14%\">Status</th></tr></thead>\n    <tbody>\n");
        for sys in &systems {
            let sys_assets: Vec<&(CryptoAsset, RiskScore)> = scored
                .iter()
                .filter(|(a, _)| a.system_id == Some(sys.id))
                .collect();
            let s_total = sys_assets.len();
            let s_exposed = sys_assets
                .iter()
                .filter(|(a, _)| matches!(a.pqc_status, PqcStatus::Vulnerable | PqcStatus::Unknown))
                .count();
            let s_t12 = sys_assets
                .iter()
                .filter(|(_, s)| s.triage_tier <= 2)
                .count();
            let peak = sys_assets
                .iter()
                .map(|(_, s)| s.priority)
                .fold(0.0_f32, f32::max);
            let status_b = if s_total == 0 {
                badge("b-neutral", "No assets")
            } else if s_exposed == 0 {
                badge("b-good", "Protected")
            } else if s_t12 > 0 {
                badge("b-vulnerable", "Action needed")
            } else {
                badge("b-warning", "Track to 2030")
            };
            let soci_tag = if sys.is_soci {
                "<span class=\"tag\">SOCI</span>"
            } else {
                ""
            };
            let desc = sys
                .description
                .as_deref()
                .map(|d| format!("<span class=\"aa\">{}</span>", esc(d)))
                .unwrap_or_default();
            h.push_str(&format!(
                "      <tr><td><span class=\"an\">{}{}</span>{}</td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td class=\"num\">{:.1}</td><td>{}</td></tr>\n",
                esc(&sys.name),
                soci_tag,
                desc,
                esc(criticality_label(sys.criticality)),
                s_total,
                s_exposed,
                s_t12,
                peak,
                status_b
            ));
        }
        h.push_str("    </tbody>\n  </table>\n</section>\n");
    }

    // 2-Column Visual Grid: Quantum Exposure + Priority / CA Distribution ------
    h.push_str("<div class=\"grid2\">\n");

    // Left: Quantum Exposure
    h.push_str("  <section class=\"card\">\n    <h2>Quantum exposure</h2>\n    <p class=\"sub\">Inventoried assets by post-quantum cryptographic status</p>\n");
    h.push_str("    <div class=\"stack\">\n");
    if total > 0 {
        for status in STATUS_ORDER {
            let cnt = status_counts[status_index(status)];
            if cnt > 0 {
                let pct = (cnt as f32) * 100.0 / (total as f32);
                h.push_str(&format!(
                    "      <span class=\"seg {}\" style=\"width:{:.1}%\"></span>\n",
                    status_seg_class(status),
                    pct
                ));
            }
        }
    }
    h.push_str("    </div>\n    <ul class=\"legend\">\n");
    for status in STATUS_ORDER {
        let cnt = status_counts[status_index(status)];
        let (label, desc) = status_meta(status);
        h.push_str(&format!(
            "      <li><span class=\"key {}\"></span><span class=\"lk\">{}</span><span class=\"lv\">{}</span><span class=\"ld\">{}</span></li>\n",
            status_seg_class(status),
            label,
            group(cnt),
            desc
        ));
    }
    h.push_str("    </ul>\n  </section>\n");

    // Right: Leaf CAs (if TLS-focused) OR Migration Priority Tiers
    if is_tls_focused && !tls_data.leaf_ca_counts.is_empty() {
        h.push_str("  <section class=\"card\">\n    <h2>Certificate authorities &amp; TLS tiers</h2>\n    <p class=\"sub\">Leaf issuers observed across verified HTTPS endpoints</p>\n    <ul class=\"bars\">\n");
        let mut ca_vec: Vec<(&String, &usize)> = tls_data.leaf_ca_counts.iter().collect();
        ca_vec.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
        let max_ca = ca_vec.first().map(|(_, c)| **c).unwrap_or(1).max(1);
        for (ca, cnt) in ca_vec {
            let pct = (*cnt as f32) * 100.0 / (max_ca as f32);
            h.push_str(&format!(
                "      <li><div class=\"bl\"><strong>{}</strong><span>Verified leaf issuer</span></div><span class=\"track\"><span class=\"fill t-hybrid\" style=\"width:{:.1}%\"></span></span><span class=\"bv\">{}</span></li>\n",
                esc(ca),
                pct,
                cnt
            ));
        }
        h.push_str("    </ul>\n    <h2 style=\"margin-top:10px;font-size:12px\">Migration priority tiers</h2>\n    <ul class=\"bars\" style=\"margin-top:4px\">\n");
        render_tier_bars(&mut h, tier_counts);
        h.push_str("    </ul>\n  </section>\n");
    } else {
        h.push_str("  <section class=\"card\">\n    <h2>Migration priority</h2>\n    <p class=\"sub\">Inventoried assets by ASD triage tier</p>\n    <ul class=\"bars\">\n");
        render_tier_bars(&mut h, tier_counts);
        h.push_str("    </ul>\n  </section>\n");
    }
    h.push_str("</div>\n");

    // Detailed TLS Inventory (when TLS scans exist) ----------------------------
    if !tls_data.endpoints.is_empty() {
        if tls_data.endpoints.len() >= 10 {
            h.push_str("<div class=\"page-break\"></div>\n");
        }
        h.push_str(&format!(
            "<section class=\"card\">\n  <h2>TLS endpoint inventory ({})</h2>\n  <p class=\"sub\">Every scanned TLS target with negotiated protocol, cipher suite, key exchange, and leaf certificate details</p>\n  <table>\n    <thead><tr><th class=\"num\" style=\"width:4%\">#</th><th style=\"width:29%\">Endpoint &amp; system</th><th style=\"width:17%\">TLS &amp; cipher</th><th style=\"width:16%\">Key exchange</th><th style=\"width:24%\">Leaf certificate</th><th style=\"width:10%\">Expires</th></tr></thead>\n    <tbody>\n",
            plural(tls_data.endpoints.len(), "endpoint", "endpoints")
        ));
        for (idx, ep) in tls_data.endpoints.iter().enumerate() {
            let sys_lbl = ep.system_name.as_deref().unwrap_or("Unassigned");
            if ep.succeeded {
                let kex_badge = match ep.pqc_status {
                    PqcStatus::Hybrid => badge(
                        "b-hybrid",
                        ep.negotiated_group.as_deref().unwrap_or("Hybrid"),
                    ),
                    PqcStatus::Resistant => {
                        badge("b-good", ep.negotiated_group.as_deref().unwrap_or("PQ"))
                    }
                    _ => badge(
                        "b-vulnerable",
                        &format!(
                            "Classical ({})",
                            ep.negotiated_group.as_deref().unwrap_or("unknown")
                        ),
                    ),
                };
                let cipher_short = ep
                    .cipher_suite
                    .as_deref()
                    .unwrap_or("-")
                    .trim_start_matches("TLS13_")
                    .trim_start_matches("TLS_");
                let cert_cell = match (&ep.leaf_key, &ep.leaf_issuer) {
                    (Some(k), Some(iss)) => format!(
                        "<span class=\"an\">{}</span><span class=\"aa\">{} ({} certs)</span>",
                        esc(k),
                        esc(iss),
                        ep.chain_len
                    ),
                    _ => "<span class=\"aa\">-</span>".to_string(),
                };
                let exp_cell = ep
                    .leaf_expiry
                    .map(short_date)
                    .unwrap_or_else(|| "-".to_string());
                h.push_str(&format!(
                    "      <tr><td class=\"num\">{}</td><td><span class=\"an-host\">{}</span><span class=\"aa\">{}</span></td><td><span class=\"an\">{}</span><span class=\"aa\">{}</span></td><td>{}</td><td>{}</td><td class=\"nowrap\">{}</td></tr>\n",
                    idx + 1,
                    esc(&ep.target),
                    esc(sys_lbl),
                    esc(ep.tls_version.as_deref().unwrap_or("-")),
                    esc(cipher_short),
                    kex_badge,
                    cert_cell,
                    esc(&exp_cell)
                ));
            } else {
                let err_short =
                    shorten_tls_error(ep.error.as_deref().unwrap_or("Handshake failed"));
                h.push_str(&format!(
                    "      <tr><td class=\"num\">{}</td><td><span class=\"an-host\">{}</span><span class=\"aa\">{}</span></td><td><span class=\"aa\">Failed</span></td><td>{}</td><td><span class=\"aa\">{}</span></td><td class=\"nowrap\">-</td></tr>\n",
                    idx + 1,
                    esc(&ep.target),
                    esc(sys_lbl),
                    badge("b-neutral", &err_short),
                    esc(ep.error.as_deref().unwrap_or("No TLS response"))
                ));
            }
        }
        h.push_str("    </tbody>\n  </table>\n</section>\n");

        // Intermediate & Root Certificate Chains Observed
        if !tls_data.chain_certs.is_empty() {
            h.push_str("<section class=\"card card-avoid\">\n  <h2>Observed intermediate &amp; root certificates</h2>\n  <p class=\"sub\">Unique non-leaf certificates presented during TLS handshakes, deduplicated by SHA-256 fingerprint</p>\n  <table>\n    <thead><tr><th style=\"width:44%\">Certificate subject</th><th style=\"width:12%\">Public key</th><th style=\"width:20%\">Signature algorithm</th><th style=\"width:11%\">Expires</th><th style=\"width:13%\">SHA-256</th></tr></thead>\n    <tbody>\n");
            let one_year = today.unix_timestamp() + 365 * 86_400;
            for c in tls_data.chain_certs.values() {
                let warn_tag = if c.not_after_unix > 0 && c.not_after_unix < one_year {
                    "<span class=\"tag tag-warn\">Expires &lt;12m</span>"
                } else {
                    ""
                };
                let cn = extract_cn(&c.subject).unwrap_or(&c.subject);
                let exp = unix_to_short_date(c.not_after_unix);
                let fp_prefix: String = c.fingerprint_sha256.chars().take(16).collect();
                h.push_str(&format!(
                    "      <tr><td><span class=\"an\">{}{}</span><span class=\"aa\">{}</span></td><td class=\"nowrap\">{}</td><td class=\"nowrap\">{}</td><td class=\"nowrap\">{}</td><td><code>{}</code></td></tr>\n",
                    esc(cn),
                    warn_tag,
                    esc(&c.subject),
                    esc(&c.key_label),
                    esc(&c.signature_algorithm),
                    esc(&exp),
                    esc(&fp_prefix)
                ));
            }
            h.push_str("    </tbody>\n  </table>\n</section>\n");
        }
    }

    // Highest-Priority Assets & Full Inventory (always shown for non-TLS / mixed)
    if !is_tls_focused && !scored.is_empty() {
        h.push_str("<section class=\"card\">\n  <h2>Highest-priority cryptographic assets</h2>\n  <p class=\"sub\">Top 15 assets ranked by Boab priority score (0–10)</p>\n  <table>\n    <thead><tr><th class=\"num\" style=\"width:4%\">#</th><th style=\"width:29%\">Asset</th><th style=\"width:14%\">System</th><th style=\"width:13%\">Status</th><th class=\"num\" style=\"width:8%\">Score</th><th style=\"width:9%\">Tier</th><th style=\"width:23%\">Recommended action</th></tr></thead>\n    <tbody>\n");
        for (idx, (a, s)) in scored.iter().take(15).enumerate() {
            let sys_name = find_system(&systems, a)
                .map(|x| x.name.as_str())
                .unwrap_or("Unassigned");
            let broken_tag = if s.algorithm_vulnerability >= 10 {
                "<span class=\"tag tag-broken\">Broken today</span>"
            } else {
                ""
            };
            h.push_str(&format!(
                "      <tr><td class=\"num\">{}</td><td><span class=\"an-host\">{}{}</span><span class=\"aa\">{} &middot; {}</span></td><td>{}</td><td>{}</td><td class=\"num\"><strong>{:.1}</strong></td><td>{}</td><td style=\"color:var(--ink-2)\">{}</td></tr>\n",
                idx + 1,
                esc(&a.name),
                broken_tag,
                asset_type_label(a.asset_type),
                esc(&a.algorithm_name),
                esc(sys_name),
                status_badge(a.pqc_status),
                s.priority,
                tier_badge(s.triage_tier),
                esc(&recommended_action_for(a, s))
            ));
        }
        h.push_str("    </tbody>\n  </table>\n</section>\n");
    }

    // Transition Plans (if any) ------------------------------------------------
    if !plans.is_empty() {
        h.push_str("<section class=\"card card-avoid\">\n  <h2>Transition plans</h2>\n  <p class=\"sub\">Active ASD milestone plans recorded in this workspace</p>\n  <table>\n    <thead><tr><th style=\"width:36%\">Plan</th><th style=\"width:12%\">Milestone</th><th class=\"num\" style=\"width:12%\">Items</th><th class=\"num\" style=\"width:14%\">Completed</th><th style=\"width:26%\">Progress</th></tr></thead>\n    <tbody>\n");
        for p in &plans {
            let done = p
                .items
                .iter()
                .filter(|i| i.status == PlanItemStatus::Complete)
                .count();
            let pct = if p.items.is_empty() {
                100.0
            } else {
                (done as f32) * 100.0 / (p.items.len() as f32)
            };
            h.push_str(&format!(
                "      <tr><td><span class=\"an\">{}</span></td><td>{}</td><td class=\"num\">{}</td><td class=\"num\">{}</td><td><span class=\"track\"><span class=\"fill t-hybrid\" style=\"width:{:.1}%\"></span></span></td></tr>\n",
                esc(&p.name),
                p.milestone.year(),
                p.items.len(),
                done,
                pct
            ));
        }
        h.push_str("    </tbody>\n  </table>\n</section>\n");
    }

    // Methodology & Attribution ------------------------------------------------
    h.push_str("<section class=\"card card-avoid method\" style=\"margin-bottom:0\">\n  <h2>Methodology &amp; scope notes</h2>\n  <p class=\"sub\">Offline-first assessment controls and Boab risk scoring model</p>\n  <div class=\"method-grid\">\n");
    let custom_weights_note = if weights.is_default() {
        String::new()
    } else {
        format!(
            " Custom workspace weights active: {:.0}% algorithm vulnerability, {:.0}% HNDL, {:.0}% data sensitivity, {:.0}% system criticality, {:.0}% migration difficulty.",
            weights.algo_vuln_weight * 100.0,
            weights.hndl_weight * 100.0,
            weights.data_sens_weight * 100.0,
            weights.sys_crit_weight * 100.0,
            weights.mig_diff_weight * 100.0
        )
    };
    h.push_str(&format!(
        "    <div>\n      <h3>1. Non-intrusive collection</h3>\n      <p>Boab operates air-gapped by default. Only <code>boab scan tls</code> opens network sockets, performing standard sequential TLS 1.3/1.2 handshakes (rate-limited, zero HTTP payloads) against user-supplied endpoints. Codebase, certificate store, host, and KMS scanners read local files only and never record private key bytes.</p>\n      <h3>2. Risk scoring &amp; triage</h3>\n      <p>Assets are scored on a 0&ndash;10 priority scale combining algorithm vulnerability, harvest-now-decrypt-later (HNDL) retention exposure, system criticality, and migration difficulty, then triaged into ASD Tiers 1&ndash;4 (<code>Tier 1</code> before 2028; <code>Tier 2</code> within 2028; <code>Tier 3</code> 2029&ndash;2030; <code>Tier 4</code> monitor).{}</p>\n    </div>\n    <div>\n      <h3>3. Vendor &amp; PQ verification notes</h3>\n      <p>This workspace bundles {} vendor PQC registry entries for transition planning. Because Boab&rsquo;s embedded <code>rustls</code>/<code>ring</code> TLS probe currently offers classical key-exchange groups only, confirm hybrid ML-KEM support (such as <code>X25519MLKEM768</code>) with a PQ-capable client like OpenSSL 3.5+ where needed.</p>\n      <h3>4. Point-in-time snapshot</h3>\n      <p>Findings reflect observations recorded in the Boab workspace as of <strong>{}</strong>. Re-run scans and save tamper-evident snapshots (<code>boab snapshot save</code>) to track migration progress over time with <code>boab diff</code>.</p>\n    </div>\n",
        custom_weights_note,
        registry.entries.len(),
        date_str
    ));
    h.push_str("  </div>\n");
    h.push_str(&format!(
        "  <div class=\"repo-footer\">\n    <span>Generated with <strong>Boab {}</strong> &middot; Open-source PQC readiness &amp; CBOM CLI for ASD-aligned transition planning</span>\n    <a href=\"{}\">{}</a>\n  </div>\n",
        version, REPO_URL, REPO_URL
    ));
    h.push_str("</section>\n</main>\n</body>\n</html>\n");

    Ok(h)
}

// ---------------------------------------------------------------------------
// Headless PDF printing engine
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PdfEngineKind {
    Chromium,
    WeasyPrint,
}

#[derive(Debug, Clone)]
struct PdfEngine {
    path: PathBuf,
    kind: PdfEngineKind,
}

/// Convert rendered self-contained HTML into a PDF file at `out_path`.
pub fn render_html_to_pdf(
    html: &str,
    out_path: &Path,
    explicit_browser: Option<&Path>,
) -> Result<()> {
    let engine = resolve_pdf_engine(explicit_browser)?;

    let temp_dir = std::env::temp_dir().join(format!("boab-pdf-{}", Uuid::new_v4()));
    std::fs::create_dir_all(&temp_dir)
        .with_context(|| format!("create temporary PDF directory {}", temp_dir.display()))?;
    let _cleanup = TempDirGuard(temp_dir.clone());

    let html_path = temp_dir.join("report.html");
    let pdf_path = temp_dir.join("report.pdf");
    let profile_dir = temp_dir.join("chrome-profile");

    std::fs::write(&html_path, html.as_bytes())
        .with_context(|| format!("write temporary HTML {}", html_path.display()))?;

    match engine.kind {
        PdfEngineKind::Chromium => {
            run_chromium_print(&engine.path, &html_path, &pdf_path, &profile_dir)?;
        }
        PdfEngineKind::WeasyPrint => {
            let output = Command::new(&engine.path)
                .arg(&html_path)
                .arg(&pdf_path)
                .output()
                .with_context(|| format!("launch weasyprint at {}", engine.path.display()))?;
            if !output.status.success() {
                let stderr = String::from_utf8_lossy(&output.stderr);
                return Err(anyhow!(
                    "weasyprint failed with exit status {}: {}",
                    output.status,
                    stderr.trim()
                ));
            }
        }
    }

    let bytes = std::fs::read(&pdf_path)
        .with_context(|| format!("read rendered PDF from {}", pdf_path.display()))?;
    if !is_complete_pdf(&bytes) {
        return Err(anyhow!(
            "PDF renderer at {} did not produce a valid, complete PDF",
            engine.path.display()
        ));
    }
    storage::write_bytes_atomic(out_path, &bytes)
}

fn is_complete_pdf(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"%PDF-") || bytes.len() < 16 {
        return false;
    }
    let tail_start = bytes.len().saturating_sub(1024);
    bytes[tail_start..].windows(5).any(|w| w == b"%%EOF")
}

fn run_chromium_print(
    browser: &Path,
    html_path: &Path,
    pdf_path: &Path,
    profile_dir: &Path,
) -> Result<()> {
    let file_url = path_to_file_url(html_path)?;
    for (attempt, headless_flag) in ["--headless=new", "--headless"].into_iter().enumerate() {
        let attempt_profile = profile_dir.join(format!("attempt-{}", attempt));
        let mut cmd = Command::new(browser);
        cmd.arg(headless_flag)
            .arg("--disable-gpu")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-background-networking")
            .arg("--disable-component-update")
            .arg("--disable-crash-reporter")
            .arg("--disable-extensions")
            .arg("--disable-sync")
            .arg("--no-pdf-header-footer")
            .arg(format!("--user-data-dir={}", attempt_profile.display()))
            .arg(format!("--print-to-pdf={}", pdf_path.display()))
            .arg(&file_url);
        if cfg!(target_os = "linux") {
            cmd.arg("--no-sandbox");
        }
        let output = cmd
            .output()
            .with_context(|| format!("launch headless browser at {}", browser.display()))?;
        if let Ok(bytes) = std::fs::read(pdf_path) {
            if is_complete_pdf(&bytes) {
                if !output.status.success() {
                    tracing::debug!(
                        "headless browser exited with {} during teardown after writing a complete PDF",
                        output.status
                    );
                }
                return Ok(());
            }
        }
        if headless_flag == "--headless" {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(anyhow!(
                "headless browser PDF render failed ({}): {}",
                browser.display(),
                stderr.trim()
            ));
        }
    }
    Err(anyhow!("headless browser PDF render failed"))
}

fn resolve_pdf_engine(explicit: Option<&Path>) -> Result<PdfEngine> {
    if let Some(p) = explicit {
        let resolved = find_executable(p).ok_or_else(|| {
            anyhow!(
                "specified PDF browser/renderer not found or not executable: {}",
                p.display()
            )
        })?;
        return Ok(classify_engine(resolved));
    }

    if let Ok(env_val) = std::env::var("BOAB_PDF_BROWSER") {
        let trimmed = env_val.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            let resolved = find_executable(&p).ok_or_else(|| {
                anyhow!(
                    "BOAB_PDF_BROWSER points to a missing executable: {}",
                    p.display()
                )
            })?;
            return Ok(classify_engine(resolved));
        }
    }

    for candidate in candidate_pdf_engines() {
        if let Some(found) = find_executable(&candidate) {
            return Ok(classify_engine(found));
        }
    }

    Err(anyhow!(
        "no supported PDF renderer found. Install Google Chrome, Microsoft Edge, Chromium, Brave, or WeasyPrint, or pass --browser <path> (or set BOAB_PDF_BROWSER). Alternatively, generate HTML with `boab report --format html --theme kimberley`."
    ))
}

fn classify_engine(path: PathBuf) -> PdfEngine {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let kind = if name.contains("weasyprint") {
        PdfEngineKind::WeasyPrint
    } else {
        PdfEngineKind::Chromium
    };
    PdfEngine { path, kind }
}

fn candidate_pdf_engines() -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    #[cfg(target_os = "macos")]
    {
        for p in [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
        ] {
            out.push(PathBuf::from(p));
        }
    }
    #[cfg(target_os = "windows")]
    {
        for env_key in ["PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA"] {
            if let Ok(base) = std::env::var(env_key) {
                let b = PathBuf::from(base);
                out.push(b.join("Google\\Chrome\\Application\\chrome.exe"));
                out.push(b.join("Microsoft\\Edge\\Application\\msedge.exe"));
                out.push(b.join("BraveSoftware\\Brave-Browser\\Application\\brave.exe"));
            }
        }
    }
    for cmd in [
        "google-chrome",
        "google-chrome-stable",
        "chromium",
        "chromium-browser",
        "microsoft-edge",
        "msedge",
        "brave-browser",
        "chrome",
        "weasyprint",
    ] {
        out.push(PathBuf::from(cmd));
    }
    out
}

fn find_executable(candidate: &Path) -> Option<PathBuf> {
    if candidate.is_absolute() || candidate.components().count() > 1 {
        return candidate.is_file().then(|| candidate.to_path_buf());
    }
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let full = dir.join(candidate);
        if full.is_file() {
            return Some(full);
        }
        #[cfg(target_os = "windows")]
        {
            let with_exe = dir.join(format!("{}.exe", candidate.display()));
            if with_exe.is_file() {
                return Some(with_exe);
            }
        }
    }
    None
}

fn path_to_file_url(path: &Path) -> Result<String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let s = abs
        .to_str()
        .ok_or_else(|| anyhow!("non-UTF-8 temporary path"))?;
    let normalized = s.replace('\\', "/");
    let mut encoded = String::with_capacity(normalized.len() + 16);
    if normalized.starts_with('/') {
        encoded.push_str("file://");
    } else {
        encoded.push_str("file:///");
    }
    for b in normalized.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' | b'/' | b':' => {
                encoded.push(b as char);
            }
            _ => encoded.push_str(&format!("%{:02X}", b)),
        }
    }
    Ok(encoded)
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

// ---------------------------------------------------------------------------
// TLS data aggregation from workspace scans
// ---------------------------------------------------------------------------

struct TlsEndpointRow {
    target: String,
    system_name: Option<String>,
    succeeded: bool,
    error: Option<String>,
    tls_version: Option<String>,
    cipher_suite: Option<String>,
    negotiated_group: Option<String>,
    pqc_status: PqcStatus,
    leaf_key: Option<String>,
    leaf_issuer: Option<String>,
    leaf_expiry: Option<Date>,
    chain_len: usize,
}

struct ChainCertRow {
    subject: String,
    key_label: String,
    signature_algorithm: String,
    not_after_unix: i64,
    fingerprint_sha256: String,
}

struct TlsData {
    endpoints: Vec<TlsEndpointRow>,
    chain_certs: BTreeMap<String, ChainCertRow>,
    leaf_ca_counts: BTreeMap<String, usize>,
    verified_count: usize,
    failed_count: usize,
    tls13_count: usize,
    pq_hybrid_count: usize,
    earliest_expiry: Option<Date>,
}

fn collect_tls_data(
    scans: &[Scan],
    scored: &[(CryptoAsset, RiskScore)],
    systems: &[System],
) -> TlsData {
    // Map target -> system name via any matching inventory asset
    let mut target_system: HashMap<String, String> = HashMap::new();
    for (a, _) in scored {
        if let Some(sys) = find_system(systems, a) {
            if let Some(t) = a.parameter_set.get("target").and_then(|v| v.as_str()) {
                target_system
                    .entry(t.to_string())
                    .or_insert_with(|| sys.name.clone());
            }
            if let Some((host_part, _)) = a.name.split_once('|') {
                target_system
                    .entry(host_part.to_string())
                    .or_insert_with(|| sys.name.clone());
            }
            if let Some((_, host_part)) = a.name.split_once('@') {
                target_system
                    .entry(format!("{}:443", host_part))
                    .or_insert_with(|| sys.name.clone());
                target_system
                    .entry(host_part.to_string())
                    .or_insert_with(|| sys.name.clone());
            }
        }
    }

    // Keep latest scan per target
    let mut latest_by_target: BTreeMap<String, &Scan> = BTreeMap::new();
    for s in scans {
        if s.scan_type != ScanType::TlsEndpoint {
            continue;
        }
        latest_by_target
            .entry(s.target.clone())
            .and_modify(|prev| {
                if s.started_at >= prev.started_at {
                    *prev = s;
                }
            })
            .or_insert(s);
    }

    let mut endpoints = Vec::new();
    let mut chain_certs: BTreeMap<String, ChainCertRow> = BTreeMap::new();
    let mut leaf_ca_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut verified_count = 0usize;
    let mut failed_count = 0usize;
    let mut tls13_count = 0usize;
    let mut pq_hybrid_count = 0usize;
    let mut earliest_expiry: Option<Date> = None;

    for (target, scan) in latest_by_target {
        let ep_ev = scan
            .findings
            .iter()
            .find(|f| f.evidence.get("kind").and_then(|v| v.as_str()) == Some("tls_endpoint"));
        let cert_evs: Vec<&serde_json::Value> = scan
            .findings
            .iter()
            .filter(|f| f.evidence.get("kind").and_then(|v| v.as_str()) == Some("tls_certificate"))
            .map(|f| &f.evidence)
            .collect();

        let sys_name = target_system.get(&target).cloned();

        if scan.status == ScanStatus::Completed {
            if let Some(ep) = ep_ev {
                verified_count += 1;
                let tls_version = ep
                    .evidence
                    .get("tls_version")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                if tls_version.as_deref() == Some("TLSv1.3") {
                    tls13_count += 1;
                }
                let cipher_suite = ep
                    .evidence
                    .get("cipher_suite")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let negotiated_group = ep
                    .evidence
                    .get("negotiated_group")
                    .and_then(|v| v.as_str())
                    .map(str::to_string);
                let pqc_status = match ep.evidence.get("pqc_status").and_then(|v| v.as_str()) {
                    Some("hybrid") => {
                        pq_hybrid_count += 1;
                        PqcStatus::Hybrid
                    }
                    Some("resistant") => {
                        pq_hybrid_count += 1;
                        PqcStatus::Resistant
                    }
                    Some("symmetric_ok") => PqcStatus::SymmetricOk,
                    Some("vulnerable") => PqcStatus::Vulnerable,
                    _ => PqcStatus::Unknown,
                };

                let (leaf_key, leaf_issuer, leaf_expiry) = if let Some(leaf) = cert_evs.first() {
                    let pk = leaf
                        .get("public_key_algorithm")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown");
                    let bits = leaf.get("public_key_bits").and_then(|v| v.as_u64());
                    let key_label = match bits {
                        Some(b) => format!("{}-{}", pk, b),
                        None => pk.to_string(),
                    };
                    let iss_full = leaf.get("issuer").and_then(|v| v.as_str()).unwrap_or("-");
                    let iss_short = extract_cn(iss_full).unwrap_or(iss_full).to_string();
                    *leaf_ca_counts.entry(iss_short.clone()).or_insert(0) += 1;
                    let exp_date = leaf
                        .get("not_after_unix")
                        .and_then(|v| v.as_i64())
                        .and_then(|ts| OffsetDateTime::from_unix_timestamp(ts).ok())
                        .map(|dt| dt.date());
                    if let Some(d) = exp_date {
                        earliest_expiry = Some(match earliest_expiry {
                            Some(prev) if prev <= d => prev,
                            _ => d,
                        });
                    }
                    (Some(key_label), Some(iss_short), exp_date)
                } else {
                    (None, None, None)
                };

                for c in cert_evs.iter().skip(1) {
                    let fp = c
                        .get("fingerprint_sha256")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    if fp.is_empty() {
                        continue;
                    }
                    let subject = c
                        .get("subject")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let pk = c
                        .get("public_key_algorithm")
                        .and_then(|v| v.as_str())
                        .unwrap_or("Unknown");
                    let bits = c.get("public_key_bits").and_then(|v| v.as_u64());
                    let key_label = match bits {
                        Some(b) => format!("{}-{}", pk, b),
                        None => pk.to_string(),
                    };
                    let sig = c
                        .get("signature_algorithm")
                        .and_then(|v| v.as_str())
                        .unwrap_or("unknown")
                        .to_string();
                    let not_after = c
                        .get("not_after_unix")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0);
                    chain_certs.entry(subject.clone()).or_insert(ChainCertRow {
                        subject,
                        key_label,
                        signature_algorithm: sig,
                        not_after_unix: not_after,
                        fingerprint_sha256: fp,
                    });
                }

                endpoints.push(TlsEndpointRow {
                    target,
                    system_name: sys_name,
                    succeeded: true,
                    error: None,
                    tls_version,
                    cipher_suite,
                    negotiated_group,
                    pqc_status,
                    leaf_key,
                    leaf_issuer,
                    leaf_expiry,
                    chain_len: cert_evs.len(),
                });
                continue;
            }
        }

        failed_count += 1;
        endpoints.push(TlsEndpointRow {
            target,
            system_name: sys_name,
            succeeded: false,
            error: scan.error_message.clone(),
            tls_version: None,
            cipher_suite: None,
            negotiated_group: None,
            pqc_status: PqcStatus::Unknown,
            leaf_key: None,
            leaf_issuer: None,
            leaf_expiry: None,
            chain_len: 0,
        });
    }

    TlsData {
        endpoints,
        chain_certs,
        leaf_ca_counts,
        verified_count,
        failed_count,
        tls13_count,
        pq_hybrid_count,
        earliest_expiry,
    }
}

// ---------------------------------------------------------------------------
// Formatting & helper utilities
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
fn build_actions(
    is_tls_focused: bool,
    tls: &TlsData,
    total: usize,
    t1: usize,
    t2: usize,
    broken: usize,
    unknown: usize,
    unassigned: usize,
    plans: &[crate::model::plan::Plan],
    systems: &[System],
    today: OffsetDateTime,
) -> Vec<String> {
    let mut actions = Vec::new();
    if is_tls_focused {
        let classical_verified = tls.verified_count.saturating_sub(tls.pq_hybrid_count);
        if classical_verified > 0 {
            actions.push(format!(
                "<strong>Verify &amp; enable TLS 1.3 ML-KEM hybrid key exchange.</strong> {} verified HTTPS endpoint(s) negotiated classical key exchange during Boab&rsquo;s baseline probe. Confirm hybrid <code>X25519MLKEM768</code> / <code>SecP384r1MLKEM1024</code> support with OpenSSL 3.5+ and enable hybrid PQ groups on any remaining classical-only endpoints.",
                classical_verified
            ));
        }
        if tls.failed_count > 0 {
            actions.push(format!(
                "<strong>Review {} failed or unreachable TLS target(s).</strong> Confirm whether endpoints returning connection timeouts or certificate trust errors are retired, non-HTTPS services, or misconfigured custom domains.",
                tls.failed_count
            ));
        }
        let one_year = today.unix_timestamp() + 365 * 86_400;
        let soon_intermediates = tls
            .chain_certs
            .values()
            .filter(|c| c.not_after_unix > 0 && c.not_after_unix < one_year)
            .count();
        if soon_intermediates > 0 {
            actions.push(format!(
                "<strong>Prepare for intermediate CA rotation &amp; certificate agility.</strong> {} observed intermediate certificate(s) expire within 12 months. Verify automated ACME/renewal pipelines across your CAs are ready to swap cleanly to future FIPS 204 (ML-DSA) chains.",
                soon_intermediates
            ));
        }
        actions.push(
            "<strong>Extend inventory beyond external TLS.</strong> Complement this external baseline with internal <code>boab scan codebase</code>, <code>boab scan host</code>, <code>boab scan certs</code>, and <code>boab scan kms</code> runs to satisfy the full ASD 2026 inventory milestone."
                .to_string(),
        );
        return actions;
    }

    if t1 > 0 {
        actions.push(format!(
            "<strong>Migrate {} Tier 1 asset(s) first.</strong> These combine high quantum or classical exposure with an actionable path ahead of the 2028 ASD milestone.",
            t1
        ));
    }
    if broken > 0 {
        actions.push(format!(
            "<strong>Replace {} classically broken asset(s) immediately</strong> (such as MD5, SHA-1, RSA-1024, 3DES, or RC4), which are weak even without a quantum computer.",
            broken
        ));
    }
    if t2 > 0 {
        actions.push(format!(
            "<strong>Schedule {} Tier 2 asset(s) inside the 2028 window,</strong> starting with hardware-locked and long-lived systems that take longest to migrate.",
            t2
        ));
    }
    if unknown > 0 {
        actions.push(format!(
            "<strong>Classify {} asset(s) with unknown quantum status.</strong> Unknowns are scored conservatively until reviewed.",
            unknown
        ));
    }
    if unassigned > 0 && !systems.is_empty() {
        actions.push(format!(
            "<strong>Link {} unassigned asset(s) to business systems</strong> so criticality and retention horizons refine priority scores.",
            unassigned
        ));
    }
    if plans.is_empty() && total > 0 {
        actions.push(
            "<strong>Generate ASD transition plans</strong> with <code>boab plan generate --milestone 2028</code> and <code>--milestone 2030</code> to formalise ownership and track migration progress."
                .to_string(),
        );
    }
    if actions.is_empty() {
        actions.push(
            "<strong>Establish your cryptographic baseline</strong> by running <code>boab scan tls</code>, <code>boab scan codebase</code>, <code>boab scan host</code>, or <code>boab scan certs</code>."
                .to_string(),
        );
    }
    actions
}

fn render_tier_bars(h: &mut String, tier_counts: [usize; 4]) {
    let max_t = tier_counts.into_iter().max().unwrap_or(1).max(1);
    let defs = [
        ("Tier 1", "Migrate before 2028", "t-1", tier_counts[0]),
        ("Tier 2", "Inside the 2028 window", "t-2", tier_counts[1]),
        ("Tier 3", "Replace 2029–2030", "t-3", tier_counts[2]),
        ("Tier 4", "Monitor", "t-4", tier_counts[3]),
    ];
    for (lbl, sub, cls, cnt) in defs {
        let pct = (cnt as f32) * 100.0 / (max_t as f32);
        h.push_str(&format!(
            "      <li><div class=\"bl\"><strong>{}</strong><span>{}</span></div><span class=\"track\"><span class=\"fill {}\" style=\"width:{:.1}%\"></span></span><span class=\"bv\">{}</span></li>\n",
            lbl,
            sub,
            cls,
            pct,
            group(cnt)
        ));
    }
}

fn kpi(h: &mut String, label: &str, value: &str, sub: &str) {
    h.push_str(&format!(
        "  <div class=\"kpi\"><span class=\"kl\">{}</span><span class=\"kv\">{}</span><span class=\"ks\">{}</span></div>\n",
        esc(label),
        esc(value),
        sub
    ));
}

fn badge(cls: &str, text: &str) -> String {
    format!(
        "<span class=\"badge {}\"><span class=\"pip\"></span>{}</span>",
        cls,
        esc(text)
    )
}

fn status_badge(s: PqcStatus) -> String {
    match s {
        PqcStatus::Vulnerable => badge("b-vulnerable", "Vulnerable"),
        PqcStatus::Unknown => badge("b-unknown", "Unknown"),
        PqcStatus::Hybrid => badge("b-hybrid", "Hybrid PQ/T"),
        PqcStatus::Resistant => badge("b-resistant", "Resistant"),
        PqcStatus::SymmetricOk => badge("b-symmetric", "Symmetric OK"),
    }
}

fn tier_badge(tier: u8) -> String {
    match tier {
        1 => badge("b-t1", "Tier 1"),
        2 => badge("b-t2", "Tier 2"),
        3 => badge("b-t3", "Tier 3"),
        _ => badge("b-t4", "Tier 4"),
    }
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

fn status_seg_class(s: PqcStatus) -> &'static str {
    match s {
        PqcStatus::Vulnerable => "s-vulnerable",
        PqcStatus::Unknown => "s-unknown",
        PqcStatus::Hybrid => "s-hybrid",
        PqcStatus::Resistant => "s-resistant",
        PqcStatus::SymmetricOk => "s-symmetric",
    }
}

fn status_meta(s: PqcStatus) -> (&'static str, &'static str) {
    match s {
        PqcStatus::Vulnerable => ("Vulnerable", "Breakable by a future quantum computer"),
        PqcStatus::Unknown => ("Unknown", "Not yet classified; scored conservatively"),
        PqcStatus::Hybrid => ("Hybrid PQ/T", "Classical plus post-quantum hybrid"),
        PqcStatus::Resistant => ("Quantum-resistant", "NIST FIPS 203 / 204 / 205 standard"),
        PqcStatus::SymmetricOk => ("Symmetric OK", "Strong symmetric cipher or hash"),
    }
}

fn asset_type_label(t: AssetType) -> &'static str {
    match t {
        AssetType::Algorithm => "Algorithm",
        AssetType::Certificate => "Certificate",
        AssetType::Key => "Key",
        AssetType::ProtocolEndpoint => "TLS / Protocol",
        AssetType::LibraryDependency => "Library",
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

fn recommended_action_for(a: &CryptoAsset, s: &RiskScore) -> String {
    if s.algorithm_vulnerability >= 10 {
        return "Replace immediately: classically broken algorithm".to_string();
    }
    match a.asset_type {
        AssetType::ProtocolEndpoint => {
            "Enable TLS 1.3 with hybrid ML-KEM key exchange (X25519MLKEM768)".to_string()
        }
        AssetType::Certificate => {
            "Plan CA-supported migration to ML-DSA / hybrid certificate chains".to_string()
        }
        AssetType::Key => "Rotate key material to NIST FIPS 203/204 or AES-256".to_string(),
        AssetType::Algorithm => {
            "Migrate to ML-KEM / ML-DSA for asymmetric or AES-256 / SHA-384+".to_string()
        }
        AssetType::LibraryDependency => {
            "Upgrade cryptographic library to a PQC-capable release".to_string()
        }
    }
}

fn find_system<'a>(systems: &'a [System], a: &CryptoAsset) -> Option<&'a System> {
    a.system_id
        .and_then(|id| systems.iter().find(|s| s.id == id))
}

fn extract_cn(dn: &str) -> Option<&str> {
    dn.split(',')
        .map(str::trim)
        .find_map(|part| part.strip_prefix("CN="))
}

fn shorten_tls_error(err: &str) -> String {
    let lower = err.to_ascii_lowercase();
    if lower.contains("tcp connect timeout") {
        "Port 443 timeout".to_string()
    } else if lower.contains("connection refused") {
        "Port 443 refused".to_string()
    } else if lower.contains("tls handshake timeout") {
        "TLS handshake timeout".to_string()
    } else {
        "TLS handshake failed".to_string()
    }
}

fn human_date(d: Date) -> String {
    format!(
        "{} {} {}",
        d.day(),
        MONTHS[(d.month() as usize).saturating_sub(1)],
        d.year()
    )
}

fn short_date(d: Date) -> String {
    format!(
        "{:02} {} {}",
        d.day(),
        SHORT_MONTHS[(d.month() as usize).saturating_sub(1)],
        d.year()
    )
}

fn unix_to_short_date(ts: i64) -> String {
    OffsetDateTime::from_unix_timestamp(ts)
        .map(|dt| short_date(dt.date()))
        .unwrap_or_else(|_| "-".to_string())
}

fn plural(n: usize, singular: &str, plural: &str) -> String {
    if n == 1 {
        format!("1 {}", singular)
    } else {
        format!("{} {}", group(n), plural)
    }
}

fn group(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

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

fn theme_override_css(theme: HtmlTheme) -> &'static str {
    match theme {
        HtmlTheme::Kimberley | HtmlTheme::Auto => "",
        HtmlTheme::Ocean => THEME_OCEAN_PDF_CSS,
        HtmlTheme::Light | HtmlTheme::Dark => THEME_LIGHT_PDF_CSS,
        HtmlTheme::HighContrast => THEME_HC_PDF_CSS,
    }
}

// ---------------------------------------------------------------------------
// Authentic Boab Kimberley A4 PDF Stylesheet
// ---------------------------------------------------------------------------

const BASE_PDF_CSS: &str = r#":root{
  color-scheme:light;
  --page:#faf5ee;
  --surface:#fffdf9;
  --ink:#231812;
  --ink-2:#544035;
  --muted:#7e6759;
  --line:#e7dacb;
  --track:#f2e7d9;
  --brand:#3d1b10;
  --brand-2:#8c3817;
  --accent:#e88d2a;
  --critical:#c9332b;
  --serious:#dd6b20;
  --warning:#d69e2e;
  --good:#1a7f5a;
  --neutral:#8d7b70;
  --hybrid:#147a74;
  --symmetric:#1e6091;
}
*{box-sizing:border-box}
html{-webkit-text-size-adjust:100%}
body{
  margin:0;
  background:#ffffff;
  color:var(--ink);
  font:11px/1.46 system-ui,-apple-system,"Segoe UI",Roboto,"Helvetica Neue",Arial,sans-serif;
  -webkit-print-color-adjust:exact;
  print-color-adjust:exact;
}
@page{
  size:A4 portrait;
  margin:13mm 12mm 14mm 12mm;
}
@page :first{margin-top:9mm}
a{color:var(--brand-2);text-decoration:none;font-weight:600}
a:hover{text-decoration:underline}
code{font:0.87em/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;overflow-wrap:break-word}
.header-shell{border:1px solid var(--line);border-radius:10px;overflow:hidden;margin-bottom:11px;break-inside:avoid}
.brand-bar{background:#ffffff;padding:10px 18px 8px;display:flex;align-items:center;justify-content:space-between;gap:16px}
.brand-logo{height:56px;width:auto;display:block}
.brand-meta{text-align:right;color:var(--muted);font-size:9.3px;line-height:1.45}
.brand-meta strong{display:block;color:var(--brand);font-size:11px;letter-spacing:0.02em}
.masthead{background:radial-gradient(circle at 84% 20%,rgba(232,141,42,.32),transparent 46%),linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%);color:#ffffff;padding:14px 20px 15px;border-top:3px solid var(--accent)}
.masthead h1{margin:0 0 4px;font-size:20px;line-height:1.18;font-weight:700;letter-spacing:-0.01em}
.masthead .meta{margin:2px 0 0;color:#f3dfd0;font-size:10px}
main{padding:0}
.card,.hero,.kpi{background:var(--surface);border:1px solid var(--line);border-radius:10px}
.card{padding:11px 15px;margin:0 0 9px}
.card-avoid{break-inside:avoid}
.card h2{margin:0 0 2px;font-size:13.2px;line-height:1.3;color:var(--brand);break-after:avoid}
.sub{margin:0 0 9px;color:var(--muted);font-size:9.8px;break-after:avoid}
.hero{display:flex;gap:18px;align-items:center;justify-content:space-between;padding:13px 17px;margin:0 0 10px;border-left:7px solid var(--tone);break-inside:avoid}
.tone-critical{--tone:var(--critical)}
.tone-serious{--tone:var(--serious)}
.tone-warning{--tone:var(--warning)}
.tone-good{--tone:var(--good)}
.tone-hybrid{--tone:var(--hybrid)}
.tone-neutral{--tone:var(--neutral)}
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
.actions li:last-child{margin-bottom:0}
.actions li::marker{color:var(--accent);font-weight:700}
.actions strong{color:var(--ink)}
.grid2{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:11px;margin:0 0 10px;break-inside:avoid}
.grid2 .card{margin:0}
.stack{display:flex;gap:2px;height:15px;border-radius:5px;overflow:hidden;margin:0 0 10px;background:var(--track)}
.seg{display:block;min-width:4px}
.s-vulnerable{background:var(--critical)}
.s-unknown{background:var(--warning)}
.s-hybrid{background:var(--hybrid)}
.s-resistant{background:var(--good)}
.s-symmetric{background:var(--symmetric)}
.legend,.bars,.milestones{list-style:none;margin:0;padding:0}
.legend li{display:grid;grid-template-columns:11px 1fr auto;column-gap:8px;align-items:center;padding:4px 0;border-top:1px solid var(--line)}
.legend li:first-child{border-top:0}
.key{display:inline-block;width:10px;height:10px;border-radius:3px}
.lk{font-weight:600;font-size:9.8px;color:var(--ink)}
.lv{font-weight:700;text-align:right;font-variant-numeric:tabular-nums;font-size:9.8px;color:var(--ink)}
.ld{grid-column:2 / 4;color:var(--muted);font-size:8.8px}
.bars li{display:grid;grid-template-columns:138px 1fr 26px;gap:9px;align-items:center;padding:4px 0;border-top:1px solid var(--line)}
.bars li:first-child{border-top:0}
.bl{display:flex;flex-direction:column;line-height:1.22;font-size:9.6px}
.bl span{color:var(--muted);font-size:8.5px}
.track{display:block;height:12px;background:var(--track);border-radius:4px;overflow:hidden}
.fill{display:block;height:100%;border-radius:0 4px 4px 0;min-width:2px}
.t-1{background:var(--critical)}
.t-2{background:var(--serious)}
.t-3{background:var(--warning)}
.t-4{background:var(--neutral)}
.t-hybrid{background:var(--hybrid)}
.bv{text-align:right;font-weight:700;font-variant-numeric:tabular-nums;font-size:9.8px}
.milestones{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.milestones li{border:1px solid var(--line);border-top:4px solid var(--hybrid);border-radius:8px;padding:9px 11px;display:flex;flex-direction:column;gap:4px;align-items:flex-start;break-inside:avoid}
.year{font-size:18px;font-weight:700;line-height:1;color:var(--brand)}
.mt{font-weight:600;font-size:10.3px;color:var(--ink)}
.md{color:var(--ink-2);font-size:9.2px;line-height:1.38;flex:1}
.badge{display:inline-flex;align-items:center;gap:5px;padding:2px 7px 2px 6px;border:1px solid var(--line);border-radius:999px;font-size:8.6px;font-weight:600;white-space:nowrap;background:#ffffff;color:var(--ink)}
.badge .pip{width:6.5px;height:6.5px;border-radius:50%;flex:none}
.b-vulnerable .pip,.b-t1 .pip{background:var(--critical)}
.b-unknown .pip,.b-warning .pip,.b-t3 .pip{background:var(--warning)}
.b-hybrid .pip{background:var(--hybrid)}
.b-resistant .pip,.b-good .pip{background:var(--good)}
.b-symmetric .pip{background:var(--symmetric)}
.b-t2 .pip{background:var(--serious)}
.b-t4 .pip,.b-neutral .pip{background:var(--neutral)}
.tag{display:inline-block;margin-left:4px;padding:0 5px;border-radius:4px;background:var(--brand-2);color:#ffffff;font-size:7.8px;font-weight:700;letter-spacing:0.03em;vertical-align:1px}
.tag-broken{background:var(--critical)}
.tag-warn{background:var(--accent);color:#231812}
table{width:100%;border-collapse:collapse;font-size:9.4px}
thead{display:table-header-group}
th{text-align:left;color:var(--muted);font-size:8.2px;text-transform:uppercase;letter-spacing:0.05em;font-weight:700;padding:5px 6px;border-bottom:2px solid var(--line);white-space:nowrap}
td{padding:4.5px 6px;border-bottom:1px solid var(--line);vertical-align:top}
tbody tr{break-inside:avoid}
tbody tr:last-child td{border-bottom:0}
.num{text-align:right;font-variant-numeric:tabular-nums}
.nowrap{white-space:nowrap}
.an{display:block;font-weight:600;color:var(--ink);font-size:9.4px}
.an-host{display:block;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-weight:600;font-size:8.5px;color:var(--brand);overflow-wrap:break-word}
.aa{display:block;color:var(--muted);font-size:8.2px;margin-top:1px;overflow-wrap:anywhere}
.method p{color:var(--ink-2);font-size:9.2px;line-height:1.38;margin:0 0 5px}
.method h3{margin:0 0 3px;font-size:10.3px;color:var(--brand)}
.method-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:14px}
.repo-footer{margin-top:8px;padding-top:6px;border-top:1px solid var(--line);font-size:8.8px;color:var(--muted);display:flex;justify-content:space-between;align-items:center}
.page-break{page-break-before:always;break-before:page}
"#;

const THEME_OCEAN_PDF_CSS: &str = r#":root{--page:#f0f6fb;--surface:#ffffff;--ink:#0b1f33;--ink-2:#334e68;--muted:#627d98;--line:#d6e4f0;--track:#e6f0f8;--brand:#08203e;--brand-2:#144675;--accent:#0ea5e9;--critical:#dc2626;--serious:#ea580c;--warning:#d97706;--good:#059669;--neutral:#64748b;--hybrid:#0284c7;--symmetric:#1d4ed8}
.masthead{background:radial-gradient(circle at 86% 18%,rgba(14,165,233,.28),transparent 44%),linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%)}
.masthead .meta{color:#cfe3f7}
"#;

const THEME_LIGHT_PDF_CSS: &str = r#":root{--page:#f4f6f9;--surface:#ffffff;--ink:#0f172a;--ink-2:#334155;--muted:#64748b;--line:#e2e8f0;--track:#eef2f6;--brand:#10233d;--brand-2:#1d3b66;--accent:#d9622b;--critical:#d03b3b;--serious:#ec835a;--warning:#fab219;--good:#0ca30c;--neutral:#8a94a6;--hybrid:#2563eb;--symmetric:#1d4ed8}
.masthead{background:linear-gradient(135deg,var(--brand) 0%,var(--brand-2) 100%)}
.masthead .meta{color:#c8d3e1}
"#;

const THEME_HC_PDF_CSS: &str = r#":root{--page:#ffffff;--surface:#ffffff;--ink:#000000;--ink-2:#111111;--muted:#222222;--line:#000000;--track:#e5e5e5;--brand:#000000;--brand-2:#111111;--accent:#ffbf00;--critical:#b00020;--serious:#b84300;--warning:#8a5a00;--good:#006400;--neutral:#404040;--hybrid:#0044cc;--symmetric:#003380}
.masthead{background:#000000}
.masthead .meta{color:#ffffff}
.card,.hero,.kpi,.badge,.milestones li,.header-shell{border:2px solid #000000}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_to_file_url_encodes_spaces() {
        // Use a path that is absolute on the host OS; "/tmp/..." is not
        // absolute on Windows and would be resolved against the current drive.
        #[cfg(windows)]
        let (path, expected) = (
            r"C:\tmp\my dir\report.html",
            "file:///C:/tmp/my%20dir/report.html",
        );
        #[cfg(not(windows))]
        let (path, expected) = (
            "/tmp/my dir/report.html",
            "file:///tmp/my%20dir/report.html",
        );
        let u = path_to_file_url(Path::new(path)).unwrap();
        assert_eq!(u, expected);
    }

    #[test]
    fn extract_cn_parses_x509_dn() {
        assert_eq!(
            extract_cn("C=US, O=DigiCert Inc, CN=GeoTrust TLS RSA CA G1"),
            Some("GeoTrust TLS RSA CA G1")
        );
        assert_eq!(extract_cn("O=NoCommonName"), None);
    }

    #[test]
    fn effective_pdf_theme_defaults_auto_to_kimberley() {
        assert_eq!(effective_pdf_theme(HtmlTheme::Auto), HtmlTheme::Kimberley);
        assert_eq!(effective_pdf_theme(HtmlTheme::Dark), HtmlTheme::Light);
        assert_eq!(effective_pdf_theme(HtmlTheme::Ocean), HtmlTheme::Ocean);
    }

    #[test]
    fn complete_pdf_check_requires_header_and_eof() {
        assert!(is_complete_pdf(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n"));
        assert!(!is_complete_pdf(b"%PDF-1.4\ntruncated without eof"));
        assert!(!is_complete_pdf(b"<html>not a pdf</html>%%EOF"));
    }
}
