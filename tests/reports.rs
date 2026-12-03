use assert_cmd::Command;
use predicates::prelude::*;
use std::path::PathBuf;
use tempfile::TempDir;

fn bin() -> Command {
    Command::cargo_bin("boab").expect("boab binary")
}

fn fixture_codebase() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests/fixtures/codebase");
    p
}

fn init_scan_plan() -> TempDir {
    let tmp = TempDir::new().unwrap();
    bin()
        .args(["--workspace", tmp.path().to_str().unwrap(), "init"])
        .assert()
        .success();
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "scan",
            "codebase",
            fixture_codebase().to_str().unwrap(),
        ])
        .assert()
        .success();
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "plan",
            "generate",
            "--milestone",
            "2030",
        ])
        .assert()
        .success();
    tmp
}

#[test]
fn json_report_round_trips() {
    let tmp = init_scan_plan();
    let out = tmp.path().join("report.json");
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "report",
            "--format",
            "json",
            "-o",
            out.to_str().unwrap(),
        ])
        .assert()
        .success();
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(v["metadata"]["tool"], "boab");
    assert!(v["inventory"].as_array().unwrap().len() > 5);
    assert!(v["vendor_registry"]["entries"].as_array().unwrap().len() >= 20);
}

#[test]
fn cbom_report_validates_against_subset_schema() {
    let tmp = init_scan_plan();
    let out = tmp.path().join("bom.cdx.json");
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "report",
            "--format",
            "cbom",
            "-o",
            out.to_str().unwrap(),
        ])
        .assert()
        .success();

    let bom_bytes = std::fs::read(&out).unwrap();
    let bom_value: serde_json::Value = serde_json::from_slice(&bom_bytes).unwrap();
    assert_eq!(bom_value["bomFormat"], "CycloneDX");
    assert_eq!(bom_value["specVersion"], "1.6");

    let schema_path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/cyclonedx-1.6.schema.json");
    let schema_raw = std::fs::read_to_string(&schema_path).unwrap();
    let schema: serde_json::Value = serde_json::from_str(&schema_raw).unwrap();
    let validator = jsonschema::JSONSchema::compile(&schema).expect("compile schema");
    let result = validator.validate(&bom_value);
    if let Err(errors) = result {
        let msgs: Vec<String> = errors.map(|e| format!("{}", e)).collect();
        panic!("CBOM failed schema validation: {:?}", msgs);
    }
}

#[test]
fn md_report_contains_executive_summary() {
    let tmp = init_scan_plan();
    let out = tmp.path().join("readiness.md");
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "report",
            "--format",
            "md",
            "-o",
            out.to_str().unwrap(),
        ])
        .assert()
        .success();
    let md = std::fs::read_to_string(&out).unwrap();
    assert!(md.contains("# Boab PQC Readiness Report"));
    assert!(md.contains("Executive summary"));
    assert!(md.contains("ASD LATICE phase status"));
    assert!(md.contains("Methodology"));
}

#[test]
fn report_invalid_format_errors() {
    let tmp = init_scan_plan();
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "report",
            "--format",
            "xml",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown report format: xml"));
}

#[test]
fn html_report_is_self_contained() {
    let tmp = init_scan_plan();
    let ws = tmp.path().to_str().unwrap();
    bin()
        .args([
            "--workspace",
            ws,
            "system",
            "add",
            "--name",
            "<script>alert(1)</script> & co",
            "--classification",
            "protected",
            "--criticality",
            "mission_critical",
            "--soci",
        ])
        .assert()
        .success();
    bin()
        .args([
            "--workspace",
            ws,
            "vendor",
            "add",
            "--vendor",
            "Evil",
            "--product",
            "Link",
            "--pqc-status",
            "unknown",
            "--source-url",
            "javascript:alert(1)",
        ])
        .assert()
        .success();
    bin()
        .args(["--workspace", ws, "report", "--format", "html"])
        .assert()
        .success()
        .stdout(predicate::str::contains("wrote html report to"));
    let out = tmp.path().join(".boab/reports/readiness.html");
    let html = std::fs::read_to_string(&out).unwrap();
    assert!(html.starts_with("<!DOCTYPE html>\n"));
    assert!(html.ends_with("</html>\n"));
    for section in [
        "Overall posture",
        "Recommended actions",
        "Quantum exposure",
        "Migration priority",
        "ASD transition milestones",
        "Highest-priority assets",
        "Exposure by business system",
        "Transition plans",
        "Vendor PQC dependencies",
        "Full cryptographic inventory",
        "Methodology",
    ] {
        assert!(html.contains(section), "missing section {section}");
    }
    // Self-contained: no external stylesheets, scripts, images or fonts.
    assert!(html.contains("default-src 'none'"));
    for needle in ["<link", "src=\"http", "url(", "@import"] {
        assert!(!html.contains(needle), "unexpected {needle}");
    }
    // User data is escaped and only http(s) URLs become links.
    assert!(html.contains(
        "&lt;script&gt;alert(1)&lt;/script&gt; &amp; co <span class=\"tag\">SOCI</span>"
    ));
    assert!(!html.contains("<script>alert(1)"));
    assert!(!html.contains("href=\"javascript:"));
    // Only the CSP-hashed print helper runs.
    assert_eq!(html.matches("<script>").count(), 1);
    // The highest system classification marks the top and bottom of the
    // page on screen and every printed page's header and footer.
    assert_eq!(
        html.matches("<div class=\"marking\">PROTECTED</div>")
            .count(),
        2
    );
    assert!(html.contains("@top-center{content:\"PROTECTED\"}"));
    assert!(html.contains("@bottom-center{content:\"PROTECTED\"}"));
    assert!(html.contains("counter(pages)"));
}

#[test]
fn html_report_renders_an_empty_workspace() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().to_str().unwrap();
    bin().args(["--workspace", ws, "init"]).assert().success();
    let out = tmp.path().join("empty.html");
    bin()
        .args([
            "--workspace",
            ws,
            "report",
            "--format",
            "HTML",
            "-o",
            out.to_str().unwrap(),
        ])
        .assert()
        .success();
    let html = std::fs::read_to_string(&out).unwrap();
    assert!(html.contains("Not yet assessed"));
    assert!(html.contains("No assets inventoried yet."));
    assert!(html.contains("No transition plans generated yet."));
    // No systems, so no protective marking is claimed.
    assert!(!html.contains("<div class=\"marking\">"));
    assert!(!html.contains("@top-center{content:"));
}

#[test]
fn html_report_themes_render_and_validate() {
    let tmp = init_scan_plan();
    let ws = tmp.path().to_str().unwrap();

    for (theme, expected_token) in [
        ("auto", "content=\"light dark\""),
        ("light", "--page:#f4f6f9"),
        ("dark", "--page:#0b1017"),
        ("kimberley", "--page:#faf5ee"),
        ("ocean", "--page:#f0f6fb"),
        ("high-contrast", "border:2px solid #000000"),
    ] {
        let out = tmp.path().join(format!("report-{}.html", theme));
        bin()
            .args([
                "--workspace",
                ws,
                "report",
                "--format",
                "html",
                "--theme",
                theme,
                "-o",
                out.to_str().unwrap(),
            ])
            .assert()
            .success();
        let html = std::fs::read_to_string(&out).unwrap();
        assert!(
            html.contains(expected_token),
            "theme {} missing expected CSS token {}",
            theme,
            expected_token
        );
        assert!(html.contains("Content-Security-Policy"));
    }

    // Invalid theme name errors cleanly.
    bin()
        .args([
            "--workspace",
            ws,
            "report",
            "--format",
            "html",
            "--theme",
            "bogus",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("unknown HTML theme: bogus"));

    // Non-default theme with non-HTML/PDF format errors cleanly.
    bin()
        .args([
            "--workspace",
            ws,
            "report",
            "--format",
            "json",
            "--theme",
            "kimberley",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--theme is only supported with --format html or --format pdf",
        ));

    // --title and --browser are only supported with --format pdf.
    bin()
        .args([
            "--workspace",
            ws,
            "report",
            "--format",
            "html",
            "--title",
            "Example",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains(
            "--title is only supported with --format pdf",
        ));
}

#[test]
fn pdf_html_template_uses_boab_tree_logo_no_markings_and_repo_link() {
    let tmp = init_scan_plan();
    let ws_str = tmp.path().to_str().unwrap();
    // Add a PROTECTED system and verify the public-styled PDF omits protective markings.
    bin()
        .args([
            "--workspace",
            ws_str,
            "system",
            "add",
            "--name",
            "Public Portal",
            "--classification",
            "protected",
            "--criticality",
            "essential",
        ])
        .assert()
        .success();

    let ws = boab::workspace::Workspace::open(tmp.path()).unwrap();
    let html = boab::report::pdf::render_html(
        &ws,
        &boab::report::pdf::PdfOptions {
            theme: boab::report::html::HtmlTheme::Auto,
            title: Some("example.gov.au".to_string()),
            browser: None,
        },
    )
    .unwrap();

    // Uses the embedded Boab tree PNG banner, not external URLs.
    assert!(html.contains("data:image/png;base64,"));
    assert!(html.contains("alt=\"Boab — Transitioning to Post-Quantum Security\""));
    // Defaults to Kimberley aesthetic for PDF.
    assert!(html.contains("--brand:#3d1b10"));
    assert!(html.contains("--accent:#e88d2a"));
    // Includes custom title and GitHub repository links.
    assert!(html.contains("example.gov.au — Post-Quantum Cryptography Readiness Report"));
    assert!(html.contains("https://github.com/jusso-dev/Boab"));
    assert!(html.contains("github.com/jusso-dev/Boab"));
    // Never emits protective marking banners.
    assert!(!html.contains("<div class=\"marking\">"));
    assert!(!html.contains("@top-center{content:\"PROTECTED\"}"));
    // Strict offline CSP.
    assert!(html.contains("default-src 'none'; style-src 'unsafe-inline'; img-src data:"));
}

#[test]
fn pdf_report_cli_generates_valid_pdf_or_reports_missing_browser() {
    let tmp = init_scan_plan();
    let ws = tmp.path().to_str().unwrap();
    let out = tmp.path().join("readiness.pdf");

    // Passing a nonexistent --browser always fails cleanly with a clear error.
    bin()
        .args([
            "--workspace",
            ws,
            "report",
            "--format",
            "pdf",
            "--browser",
            "/nonexistent/boab-browser-binary",
            "-o",
            out.to_str().unwrap(),
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("not found or not executable"));

    // Run with auto-detected browser: if Chrome/Edge/WeasyPrint is installed, verify valid PDF bytes.
    let output = bin()
        .args([
            "--workspace",
            ws,
            "report",
            "--format",
            "pdf",
            "--title",
            "Demo Assessment",
            "-o",
            out.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    if output.status.success() {
        let bytes = std::fs::read(&out).unwrap();
        assert!(
            bytes.starts_with(b"%PDF-"),
            "expected valid PDF header, got {:?}",
            &bytes[..bytes.len().min(16)]
        );
        assert!(
            bytes.len() > 10_000,
            "PDF unexpectedly small: {}",
            bytes.len()
        );
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("no supported PDF renderer found"),
            "unexpected failure: {}",
            stderr
        );
    }
}
