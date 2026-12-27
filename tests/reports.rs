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
    let validator = jsonschema::validator_for(&schema).expect("compile schema");
    let msgs: Vec<String> = validator
        .iter_errors(&bom_value)
        .map(|e| e.to_string())
        .collect();
    assert!(msgs.is_empty(), "CBOM failed schema validation: {msgs:?}");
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
    assert!(html.contains("alt=\"Boab - Transitioning to Post-Quantum Security\""));
    // Defaults to Kimberley aesthetic for PDF.
    assert!(html.contains("--brand:#3d1b10"));
    assert!(html.contains("--accent:#e88d2a"));
    // Includes custom title and GitHub repository links.
    assert!(html.contains("example.gov.au - Post-Quantum Cryptography Readiness Report"));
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

#[test]
fn sarif_report_is_valid_sarif_2_1_0() {
    let tmp = init_scan_plan();
    let ws = tmp.path().to_str().unwrap();

    // Default output path under .boab/reports/boab.sarif.json
    bin()
        .args(["--workspace", ws, "report", "--format", "sarif"])
        .assert()
        .success()
        .stdout(predicate::str::contains("wrote sarif report to"));

    let out = tmp.path().join(".boab/reports/boab.sarif.json");
    let sarif: serde_json::Value = serde_json::from_slice(&std::fs::read(&out).unwrap()).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );

    let runs = sarif["runs"].as_array().expect("runs array");
    assert_eq!(runs.len(), 1);
    let run = &runs[0];
    assert_eq!(run["tool"]["driver"]["name"], "Boab");
    let rules = run["tool"]["driver"]["rules"]
        .as_array()
        .expect("rules array");
    assert_eq!(rules.len(), 5);
    let rule_ids: std::collections::HashSet<&str> =
        rules.iter().filter_map(|r| r["id"].as_str()).collect();

    let results = run["results"].as_array().expect("results array");
    assert!(
        !results.is_empty(),
        "expected SARIF results for demo codebase"
    );

    let mut saw_broken = false;
    for res in results {
        let rule_id = res["ruleId"].as_str().expect("ruleId");
        assert!(rule_ids.contains(rule_id), "unknown ruleId {rule_id}");
        let level = res["level"].as_str().expect("level");
        assert!(matches!(level, "error" | "warning" | "note"));
        assert!(!res["message"]["text"].as_str().unwrap().is_empty());
        let uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .expect("artifactLocation.uri");
        assert!(!uri.is_empty());
        let fp = res["partialFingerprints"]["boab/snapshotKey/v1"]
            .as_str()
            .expect("fingerprint");
        assert_eq!(fp.len(), 64);
        assert!(fp.bytes().all(|b| b.is_ascii_hexdigit()));
        // Safe symmetric / PQC-resistant assets must not generate SARIF alerts.
        let status = res["properties"]["pqcStatus"].as_str().unwrap();
        let broken = res["properties"]["classicallyBroken"].as_bool().unwrap();
        if !broken {
            assert_ne!(status, "symmetric_ok");
            assert_ne!(status, "resistant");
        }
        if rule_id == "BOAB-PQC-001" {
            assert_eq!(level, "error");
            saw_broken = true;
        }
    }
    assert!(
        saw_broken,
        "expected classically broken findings (MD5/SHA-1/RC4/3DES/RSA-1024) as BOAB-PQC-001"
    );

    // Empty workspace produces valid SARIF with zero results.
    let empty_tmp = TempDir::new().unwrap();
    let empty_ws = empty_tmp.path().to_str().unwrap();
    let empty_out = empty_tmp.path().join("empty.sarif.json");
    bin()
        .args(["--workspace", empty_ws, "init"])
        .assert()
        .success();
    bin()
        .args([
            "--workspace",
            empty_ws,
            "report",
            "--format",
            "sarif",
            "-o",
            empty_out.to_str().unwrap(),
        ])
        .assert()
        .success();
    let empty_sarif: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&empty_out).unwrap()).unwrap();
    assert_eq!(empty_sarif["version"], "2.1.0");
    assert_eq!(
        empty_sarif["runs"][0]["results"].as_array().unwrap().len(),
        0
    );
}

/// A board paper made at 9 am in Sydney must not carry yesterday's date.
#[cfg(unix)]
#[test]
fn html_report_is_dated_where_it_is_made() {
    let dir = TempDir::new().unwrap();
    let prepared = |zone: &str| {
        let out = dir.path().join("readiness.html");
        Command::cargo_bin("boab")
            .unwrap()
            .env("TZ", zone)
            .arg("--workspace")
            .arg(dir.path())
            .args(["report", "--format", "html", "-o"])
            .arg(&out)
            .assert()
            .success();
        let html = std::fs::read_to_string(&out).unwrap();
        let (_, rest) = html.split_once("Prepared ").unwrap();
        rest.split_once(" &middot;").unwrap().0.to_string()
    };
    Command::cargo_bin("boab")
        .unwrap()
        .arg("--workspace")
        .arg(dir.path())
        .arg("init")
        .assert()
        .success();
    // 14 hours ahead and 12 behind: never the same date.
    assert_ne!(prepared("AHEAD-14"), prepared("BEHIND12"));
}

/// A pull request that adds a second use of an algorithm needs an alert on the
/// new line, and alerts must not all reopen when unrelated lines move.
#[test]
fn sarif_reports_each_use_in_code_on_its_own_line() {
    let repo = TempDir::new().unwrap();
    let src = repo.path().join("src/pay ments");
    std::fs::create_dir_all(&src).unwrap();
    let file = src.join("hash.py");
    let scan = |text: &str| -> Vec<(String, u64, String)> {
        std::fs::write(&file, text).unwrap();
        let run = |args: &[&str]| {
            bin()
                .arg("--workspace")
                .arg(repo.path())
                .args(args)
                .assert()
                .success();
        };
        run(&["init"]);
        // Overlapping scans must not report a line twice.
        run(&["scan", "codebase", repo.path().to_str().unwrap()]);
        run(&[
            "scan",
            "codebase",
            repo.path().join("src").to_str().unwrap(),
        ]);
        run(&["report", "--format", "sarif"]);
        let text =
            std::fs::read_to_string(repo.path().join(".boab/reports/boab.sarif.json")).unwrap();
        let sarif: serde_json::Value = serde_json::from_str(&text).unwrap();
        let mut found: Vec<_> = sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|r| r["properties"]["algorithm"] == "MD5")
            .map(|r| {
                let at = &r["locations"][0]["physicalLocation"];
                (
                    at["artifactLocation"]["uri"].as_str().unwrap().to_string(),
                    at["region"]["startLine"].as_u64().unwrap(),
                    r["partialFingerprints"]["boab/occurrence/v1"]
                        .as_str()
                        .unwrap()
                        .to_string(),
                )
            })
            .collect();
        found.sort_by_key(|f| f.1);
        found
    };
    let first = scan("import hashlib\nhashlib.md5(a)\n");
    assert_eq!(first.len(), 1, "{first:?}");
    assert_eq!(
        (first[0].0.as_str(), first[0].1),
        ("src/pay%20ments/hash.py", 2)
    );

    let second = scan("import hashlib\n# moved\n\nhashlib.md5(a)\nhashlib.md5(b)\n");
    assert_eq!(second.iter().map(|f| f.1).collect::<Vec<_>>(), [4, 5]);
    assert_eq!(second[0].2, first[0].2, "moved code is not a new finding");
    assert_ne!(second[1].2, first[0].2);
}
