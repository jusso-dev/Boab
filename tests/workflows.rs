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
            "wrote json, cbom, md and html reports",
        ));

    // Verify all 4 reports were created.
    for name in [
        "report.json",
        "bom.cdx.json",
        "readiness.md",
        "readiness.html",
    ] {
        assert!(ws.path().join(".boab/reports").join(name).is_file());
    }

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

    // Diff also works directly against a native report.json file.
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
