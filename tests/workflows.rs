use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use tempfile::TempDir;

fn boab() -> Command {
    Command::cargo_bin("boab").expect("boab binary")
}

#[test]
fn target_manifest_scan_run_status_snapshot_and_diff_workflow() {
    let ws = TempDir::new().unwrap();
    let app = ws.path().join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("crypto.py"),
        "import hashlib\n# AES-256-GCM\nh = hashlib.sha256(b'ok')\n",
    )
    .unwrap();

    // Init workspace and add system.
    boab()
        .args(["--workspace", ws.path().to_str().unwrap(), "init"])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "system",
            "add",
            "--name",
            "Payments",
            "--classification",
            "protected",
            "--criticality",
            "mission_critical",
            "--soci",
            "--lifetime-years",
            "20",
        ])
        .assert()
        .success();

    // Add a saved target via CLI and verify listing.
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "target",
            "add",
            "--name",
            "payments-app",
            "--kind",
            "codebase",
            "--value",
            "./app",
            "--system",
            "Payments",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("added target 'payments-app'"));

    boab()
        .args(["--workspace", ws.path().to_str().unwrap(), "target", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("payments-app"))
        .stdout(predicate::str::contains("Payments"));

    // Run saved targets + save baseline snapshot + generate all reports.
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "scan",
            "run",
            "--snapshot",
            "baseline",
            "--report",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("[ok] payments-app (codebase)"))
        .stdout(predicate::str::contains("saved snapshot 'baseline'"))
        .stdout(predicate::str::contains(
            "wrote json, cbom, sarif, md and html reports",
        ));

    // Verify all 5 reports were created.
    for name in [
        "report.json",
        "bom.cdx.json",
        "boab.sarif.json",
        "readiness.md",
        "readiness.html",
    ] {
        assert!(ws.path().join(".boab/reports").join(name).is_file());
    }

    // Invalid --theme on scan run --report fails fast.
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "scan",
            "run",
            "--report",
            "--theme",
            "bogus-theme",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("unknown HTML theme"));

    // Status Markdown output renders clean CI summary table.
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "status",
            "--format",
            "md",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("## Boab PQC Readiness Status"))
        .stdout(predicate::str::contains("| Total assets |"));

    // Inventory list --unassigned shows 0 rows when all assets are linked, and conflicts with --system.
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "inventory",
            "list",
            "--unassigned",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("(no inventory entries)"));
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "inventory",
            "list",
            "--unassigned",
            "--system",
            "Payments",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "cannot use --unassigned together with --system",
        ));

    // Status JSON should reflect linked Payments system and 0 unassigned assets.
    let status_out = boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "status",
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let status_json: Value = serde_json::from_slice(&status_out).unwrap();
    assert_eq!(status_json["air_gapped"], true);
    assert_eq!(status_json["saved_targets"], 1);
    assert_eq!(status_json["snapshots"], 1);
    assert_eq!(status_json["summary"]["unassigned_assets"], 0);

    // Snapshot verify passes.
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "snapshot",
            "verify",
            "baseline",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("integrity OK"));

    // Diff baseline vs live workspace with no changes passes --fail-on-regression.
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "diff",
            "baseline",
            "--fail-on-regression",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("0 regression(s)"));

    // Introduce MD5 (classically broken) and rescan -> diff --fail-on-regression must fail!
    std::fs::write(
        app.join("legacy.py"),
        "import hashlib\nh = hashlib.md5(b'bad')\n",
    )
    .unwrap();
    boab()
        .args(["--workspace", ws.path().to_str().unwrap(), "scan", "run"])
        .assert()
        .success();

    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "diff",
            "baseline",
            "--fail-on-regression",
        ])
        .assert()
        .failure()
        .stdout(predicate::str::contains("MD5"))
        .stderr(predicate::str::contains("regression(s) detected"));

    // Diff also works directly against a native report.json file (json and md).
    let report_path = ws.path().join(".boab/reports/report.json");
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "diff",
            report_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"classically_broken\": 1"))
        .stdout(predicate::str::contains("\"regression_count\": 2"));

    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "diff",
            "baseline",
            "--format",
            "md",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("## Boab PQC Diff:"))
        .stdout(predicate::str::contains("| Metric | Delta |"))
        .stdout(predicate::str::contains("### Added"));

    // Tampering with snapshot fails verify.
    let snap_path = ws.path().join(".boab/snapshots/baseline.json");
    let mut doc: Value =
        serde_json::from_str(&std::fs::read_to_string(&snap_path).unwrap()).unwrap();
    doc["summary"]["vulnerable"] = Value::from(99);
    std::fs::write(&snap_path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "snapshot",
            "verify",
            "baseline",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("integrity check FAILED"));

    // Remove target.
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "target",
            "remove",
            "payments-app",
        ])
        .assert()
        .success();
    boab()
        .args(["--workspace", ws.path().to_str().unwrap(), "target", "list"])
        .assert()
        .success()
        .stdout(predicate::str::contains("(no scan targets configured)"));
}

#[test]
fn inventory_edit_and_scan_import_preserve_annotations() {
    let relay = TempDir::new().unwrap();
    let offline = TempDir::new().unwrap();
    let src = relay.path().join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("auth.rs"), "// RSA-2048 signing\n").unwrap();

    // Relay scans locally.
    boab()
        .args(["--workspace", relay.path().to_str().unwrap(), "init"])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            relay.path().to_str().unwrap(),
            "scan",
            "codebase",
            src.to_str().unwrap(),
        ])
        .assert()
        .success();

    let scan_file = std::fs::read_dir(relay.path().join(".boab/scans"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();

    // Offline workspace registers system and imports the relay scan JSON.
    boab()
        .args(["--workspace", offline.path().to_str().unwrap(), "init"])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            offline.path().to_str().unwrap(),
            "system",
            "add",
            "--name",
            "Identity",
            "--classification",
            "secret",
            "--criticality",
            "essential",
        ])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            offline.path().to_str().unwrap(),
            "scan",
            "import",
            scan_file.to_str().unwrap(),
            "--system",
            "Identity",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("imported 1 scan(s)"));

    let inv: Value = serde_json::from_str(
        &std::fs::read_to_string(offline.path().join(".boab/inventory.json")).unwrap(),
    )
    .unwrap();
    let asset_id = inv[0]["id"].as_str().unwrap().to_string();

    // Edit the imported asset via CLI.
    boab()
        .args([
            "--workspace",
            offline.path().to_str().unwrap(),
            "inventory",
            "edit",
            &asset_id,
            "--status",
            "in_progress",
            "--difficulty",
            "low",
            "--classification",
            "secret",
            "--milestone",
            "2028",
            "--retention-year",
            "2045",
            "--notes",
            "Migrating to ML-DSA-65",
            "--tag",
            "jwt",
            "--tag",
            "q2",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("updated asset"));

    // Re-importing the same scan must preserve all user edits.
    boab()
        .args([
            "--workspace",
            offline.path().to_str().unwrap(),
            "scan",
            "import",
            scan_file.to_str().unwrap(),
        ])
        .assert()
        .success();

    let inv_after: Value = serde_json::from_str(
        &std::fs::read_to_string(offline.path().join(".boab/inventory.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(inv_after.as_array().unwrap().len(), 1);
    assert_eq!(inv_after[0]["migration_status"], "in_progress");
    assert_eq!(inv_after[0]["notes"], "Migrating to ML-DSA-65");
    assert_eq!(inv_after[0]["tags"].as_array().unwrap().len(), 2);
}

#[test]
fn codebase_scan_distinct_cert_files_do_not_collapse() {
    let ws = TempDir::new().unwrap();
    let repo = ws.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(repo.join("a.pem"), "CERT-A-CONTENT").unwrap();
    std::fs::write(repo.join("b.pem"), "CERT-B-CONTENT").unwrap();

    boab()
        .args(["--workspace", ws.path().to_str().unwrap(), "init"])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            ws.path().to_str().unwrap(),
            "scan",
            "codebase",
            repo.to_str().unwrap(),
        ])
        .assert()
        .success();

    let inv: Value = serde_json::from_str(
        &std::fs::read_to_string(ws.path().join(".boab/inventory.json")).unwrap(),
    )
    .unwrap();
    let arr = inv.as_array().unwrap();
    assert_eq!(
        arr.len(),
        2,
        "two distinct cert files must produce two distinct inventory entries"
    );
    assert_ne!(
        arr[0]["parameter_set"]["fingerprint_sha256"],
        arr[1]["parameter_set"]["fingerprint_sha256"]
    );
}

#[test]
fn machine_readable_list_outputs_filters_sorting_csv_safety_and_status_gate() {
    let ws = TempDir::new().unwrap();
    let ws_str = ws.path().to_str().unwrap();
    let app = ws.path().join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("crypto.py"),
        "import hashlib\n# RSA-2048 and MD5\nh1 = hashlib.md5(b'a')\nh2 = hashlib.sha256(b'b')\n",
    )
    .unwrap();

    boab()
        .args(["--workspace", ws_str, "init"])
        .assert()
        .success();
    // Register a system whose name begins with '=' to verify CSV formula neutralisation.
    boab()
        .args([
            "--workspace",
            ws_str,
            "system",
            "add",
            "--name",
            "=Payments",
            "--classification",
            "protected",
            "--criticality",
            "mission_critical",
        ])
        .assert()
        .success();

    // `system list --format json`
    let sys_out = boab()
        .args(["--workspace", ws_str, "system", "list", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let sys_json: Value = serde_json::from_slice(&sys_out).unwrap();
    assert_eq!(sys_json.as_array().unwrap().len(), 1);
    assert_eq!(sys_json[0]["name"], "=Payments");

    // Scan codebase linked to "=Payments"
    boab()
        .args([
            "--workspace",
            ws_str,
            "scan",
            "codebase",
            app.to_str().unwrap(),
            "--system",
            "=Payments",
        ])
        .assert()
        .success();

    // `inventory list --system =Payments --broken-only --format json`
    let broken_out = boab()
        .args([
            "--workspace",
            ws_str,
            "inventory",
            "list",
            "--system",
            "=Payments",
            "--broken-only",
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let broken_json: Value = serde_json::from_slice(&broken_out).unwrap();
    let broken_arr = broken_json.as_array().unwrap();
    assert_eq!(broken_arr.len(), 1);
    assert_eq!(broken_arr[0]["asset"]["algorithm_name"], "MD5");
    assert_eq!(broken_arr[0]["system"], "=Payments");

    // `inventory list --format csv --sort priority` neutralises formula prefix `=Payments` -> `'=Payments`
    let csv_out = boab()
        .args([
            "--workspace",
            ws_str,
            "inventory",
            "list",
            "--format",
            "csv",
            "--sort",
            "priority",
            "--asset-type",
            "algorithm",
            "--status",
            "not_started",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let csv = String::from_utf8(csv_out).unwrap();
    let lines: Vec<&str> = csv.lines().collect();
    assert!(lines[0].starts_with("id,name,asset_type,algorithm,pqc_status,priority,"));
    assert!(lines.len() >= 3);
    // First data row (sorted by priority desc) should be MD5 and have `'=Payments` neutralised.
    assert!(lines[1].contains(",MD5,"));
    assert!(lines[1].contains(",'=Payments,"));

    // `vendor list --format json` and `vendor search azure --format json`
    let v_out = boab()
        .args([
            "--workspace",
            ws_str,
            "vendor",
            "search",
            "azure",
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let v_json: Value = serde_json::from_slice(&v_out).unwrap();
    assert!(!v_json.as_array().unwrap().is_empty());

    // `plan list --format json` on empty plans returns `[]`.
    let p_out = boab()
        .args(["--workspace", ws_str, "plan", "list", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(
        serde_json::from_slice::<Value>(&p_out).unwrap(),
        serde_json::json!([])
    );

    // `target list --format json` and `snapshot list --format json` return `[]` when empty.
    let t_out = boab()
        .args(["--workspace", ws_str, "target", "list", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(
        serde_json::from_slice::<Value>(&t_out).unwrap(),
        serde_json::json!([])
    );

    let s_out = boab()
        .args([
            "--workspace",
            ws_str,
            "snapshot",
            "list",
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    assert_eq!(
        serde_json::from_slice::<Value>(&s_out).unwrap(),
        serde_json::json!([])
    );

    // `status --fail-on critical` fails because MD5 produces Tier 1 (critical posture).
    boab()
        .args([
            "--workspace",
            ws_str,
            "status",
            "--format",
            "json",
            "--fail-on",
            "critical",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains(
            "meets or exceeds --fail-on 'critical'",
        ));

    // Clean workspace with only SHA-256 passes `status --fail-on moderate`.
    let clean_ws = TempDir::new().unwrap();
    let clean_str = clean_ws.path().to_str().unwrap();
    let clean_app = clean_ws.path().join("app");
    std::fs::create_dir_all(&clean_app).unwrap();
    std::fs::write(clean_app.join("safe.rs"), "let _ = \"SHA-256\";\n").unwrap();
    boab()
        .args(["--workspace", clean_str, "init"])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            clean_str,
            "scan",
            "codebase",
            clean_app.to_str().unwrap(),
        ])
        .assert()
        .success();
    boab()
        .args(["--workspace", clean_str, "status", "--fail-on", "moderate"])
        .assert()
        .success();
}

#[test]
fn system_show_and_csv_list_exports_work() {
    let ws = TempDir::new().unwrap();
    let ws_str = ws.path().to_str().unwrap();
    let app = ws.path().join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("crypto.py"),
        "import hashlib\na = hashlib.md5(b'x')\nb = 'RSA-2048'\nc = 'SHA-256'\n",
    )
    .unwrap();

    boab()
        .args(["--workspace", ws_str, "init"])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            ws_str,
            "system",
            "add",
            "--name",
            "=Payments, Core",
            "--description",
            "Tier-1, settlement",
            "--classification",
            "protected",
            "--criticality",
            "mission_critical",
            "--soci",
            "--lifetime-years",
            "20",
        ])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            ws_str,
            "system",
            "add",
            "--name",
            "Empty Portal",
            "--classification",
            "official",
        ])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            ws_str,
            "scan",
            "codebase",
            app.to_str().unwrap(),
            "--system",
            "=Payments, Core",
        ])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            ws_str,
            "plan",
            "generate",
            "--milestone",
            "2028",
        ])
        .assert()
        .success();
    boab()
        .args(["--workspace", ws_str, "snapshot", "save", "baseline"])
        .assert()
        .success();

    // `system show` resolves by case-insensitive name and renders linked exposure.
    boab()
        .args(["--workspace", ws_str, "system", "show", "=payments, core"])
        .assert()
        .success()
        .stdout(predicate::str::contains("System: =Payments, Core ("))
        .stdout(predicate::str::contains("Description: Tier-1, settlement"))
        .stdout(predicate::str::contains(
            "Classification: protected | Criticality: mission_critical | SOCI: yes | Data lifetime: 20y",
        ))
        .stdout(predicate::str::contains("classically broken: 1"))
        .stdout(predicate::str::contains("MD5"))
        .stdout(predicate::str::contains("RSA"));

    // `system show --format json` returns structured summary and priority-sorted assets.
    let show_out = boab()
        .args([
            "--workspace",
            ws_str,
            "system",
            "show",
            "=Payments, Core",
            "--format",
            "json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let show_json: Value = serde_json::from_slice(&show_out).unwrap();
    assert_eq!(show_json["system"]["name"], "=Payments, Core");
    assert_eq!(show_json["summary"]["classically_broken"], 1);
    assert!(show_json["summary"]["total_assets"].as_u64().unwrap() >= 3);
    assert!(show_json["summary"]["max_priority"].as_f64().unwrap() > 8.0);
    let sys_id = show_json["system"]["id"].as_str().unwrap();

    // Also resolves by UUID.
    boab()
        .args([
            "--workspace",
            ws_str,
            "system",
            "show",
            sys_id,
            "--format",
            "json",
        ])
        .assert()
        .success();

    // Empty system renders clean zero state.
    boab()
        .args(["--workspace", ws_str, "system", "show", "Empty Portal"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "(no assets linked to this system)",
        ))
        .stdout(predicate::str::contains("max priority: 0.0"));

    // Unknown system and invalid format fail cleanly with exit 1.
    boab()
        .args(["--workspace", ws_str, "system", "show", "NoSuchSystem"])
        .assert()
        .code(1);
    boab()
        .args([
            "--workspace",
            ws_str,
            "system",
            "show",
            "Empty Portal",
            "--format",
            "yaml",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("unknown system show format"));

    // CSV exports across system, plan, vendor, and snapshot list commands.
    let sys_csv = String::from_utf8(
        boab()
            .args(["--workspace", ws_str, "system", "list", "--format", "csv"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert!(sys_csv.starts_with(
        "id,name,classification,criticality,is_soci,expected_data_lifetime_years,description\n"
    ));
    assert!(sys_csv.contains("\"'=Payments, Core\""));
    assert!(sys_csv.contains("\"Tier-1, settlement\""));

    let plan_csv = String::from_utf8(
        boab()
            .args(["--workspace", ws_str, "plan", "list", "--format", "csv"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert!(plan_csv.starts_with("id,name,milestone,item_count,generated_at\n"));
    assert!(plan_csv.contains(",2028,"));

    let vendor_csv = String::from_utf8(
        boab()
            .args(["--workspace", ws_str, "vendor", "list", "--format", "csv"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert!(
        vendor_csv.starts_with("vendor,product,pqc_status,target_date,source_url,source_note\n")
    );
    assert!(vendor_csv.contains("OpenSSL"));

    let snap_csv = String::from_utf8(
        boab()
            .args(["--workspace", ws_str, "snapshot", "list", "--format", "csv"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap();
    assert!(snap_csv.starts_with(
        "label,created_at,total_assets,vulnerable,tier1,classically_broken,posture,integrity_ok,content_sha256\n"
    ));
    assert!(snap_csv.contains("baseline,"));
    assert!(snap_csv.contains(",true,"));
}

#[test]
fn scan_run_dry_run_validates_targets_without_scanning() {
    let ws = TempDir::new().unwrap();
    let ws_str = ws.path().to_str().unwrap();
    let app = ws.path().join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(app.join("main.py"), "import hashlib\nhashlib.md5(b'x')\n").unwrap();

    boab()
        .args(["--workspace", ws_str, "init"])
        .assert()
        .success();
    boab()
        .args([
            "--workspace",
            ws_str,
            "system",
            "add",
            "--name",
            "Payments",
            "--classification",
            "protected",
        ])
        .assert()
        .success();

    // Valid manifest mixing offline codebase and TLS target (dry-run opens no sockets).
    let valid_manifest = ws.path().join("boab.toml");
    std::fs::write(
        &valid_manifest,
        r#"schema_version = 1

[[target]]
name = "app-code"
kind = "codebase"
path = "./app"
system = "Payments"

[[target]]
name = "edge-tls"
kind = "tls"
endpoints = ["127.0.0.1:1", "127.0.0.1:1"]
system = "Payments"
rate_limit = "2/second"
timeout_seconds = 5
"#,
    )
    .unwrap();

    boab()
        .args([
            "--workspace",
            ws_str,
            "scan",
            "run",
            "--dry-run",
            "--snapshot",
            "baseline",
            "--report",
            "--theme",
            "kimberley",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "[ok] app-code (codebase): offline",
        ))
        .stdout(predicate::str::contains(
            "[ok] edge-tls (tls): network: TLS, 1 endpoint(s)",
        ))
        .stdout(predicate::str::contains(
            "[plan] would save snapshot 'baseline'",
        ))
        .stdout(predicate::str::contains(
            "dry run summary: 2 valid, 0 invalid, 1 network target(s)",
        ));

    // Confirm zero scans, snapshots, or reports were created during dry-run.
    let inv: Value = serde_json::from_str(
        &std::fs::read_to_string(ws.path().join(".boab/inventory.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(inv.as_array().unwrap().len(), 0);
    assert!(!ws.path().join(".boab/reports/report.json").exists());
    assert!(!ws.path().join(".boab/snapshots/baseline.json").exists());

    // Invalid snapshot label fails fast before running anything.
    boab()
        .args([
            "--workspace",
            ws_str,
            "scan",
            "run",
            "--dry-run",
            "--snapshot",
            "../evil",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("snapshot label"));

    // Invalid manifest catches missing paths, missing system, and air-gapped HSTS violation.
    let bad_manifest = ws.path().join("bad.toml");
    std::fs::write(
        &bad_manifest,
        r#"schema_version = 1

[[target]]
name = "missing-app"
kind = "codebase"
path = "./does-not-exist"
system = "UnknownSystem"

[[target]]
name = "hsts-airgap"
kind = "tls"
endpoints = ["example.com:443"]
probe_hsts = true
"#,
    )
    .unwrap();

    boab()
        .args([
            "--workspace",
            ws_str,
            "scan",
            "run",
            "--file",
            bad_manifest.to_str().unwrap(),
            "--dry-run",
        ])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("does not exist"))
        .stderr(predicate::str::contains("no system named 'UnknownSystem'"))
        .stderr(predicate::str::contains("scanner.air_gapped = true"))
        .stdout(predicate::str::contains("0 valid, 2 invalid"));
}
