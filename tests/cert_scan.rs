use assert_cmd::Command;
use predicates::prelude::*;
use std::path::PathBuf;
use tempfile::TempDir;

fn bin() -> Command {
    Command::cargo_bin("boab").expect("boab binary")
}

fn pem_fixture() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests/fixtures/certs");
    p
}

#[test]
fn scan_certs_picks_up_rsa_certificate() {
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
            "certs",
            pem_fixture().to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("cert scan"));

    let inv_raw = std::fs::read_to_string(tmp.path().join(".boab/inventory.json")).unwrap();
    let inv: serde_json::Value = serde_json::from_str(&inv_raw).unwrap();
    let arr = inv.as_array().unwrap();
    assert!(!arr.is_empty(), "expected at least one cert in inventory");
    let has_cert = arr
        .iter()
        .any(|a| a.get("asset_type").and_then(|v| v.as_str()) == Some("certificate"));
    assert!(has_cert);
}

#[test]
fn tls_probe_hsts_in_air_gapped_mode_errors() {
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
            "tls",
            "example.com:443",
            "--probe-hsts",
        ])
        .assert()
        .failure()
        .stderr(predicate::str::contains("air-gapped"));
}

#[test]
fn tls_scan_no_targets_errors() {
    let tmp = TempDir::new().unwrap();
    bin()
        .args(["--workspace", tmp.path().to_str().unwrap(), "init"])
        .assert()
        .success();
    bin()
        .args(["--workspace", tmp.path().to_str().unwrap(), "scan", "tls"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("no TLS targets"));
}

#[test]
fn scan_certs_records_all_collection_errors_and_keeps_valid_certificates() {
    let tmp = TempDir::new().unwrap();
    let dir = tmp.path().join("store");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(
        pem_fixture().join("rsa2048-selfsigned.pem"),
        dir.join("valid.pem"),
    )
    .unwrap();
    std::fs::write(dir.join("broken_a.der"), b"not a valid der certificate").unwrap();
    std::fs::write(
        dir.join("broken_b.pem"),
        b"-----BEGIN CERTIFICATE-----\n!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();

    let ws = tmp.path().to_str().unwrap();
    bin().args(["--workspace", ws, "init"]).assert().success();

    // Exit code 1 because collection was incomplete, yet valid cert is still recorded.
    bin()
        .args(["--workspace", ws, "scan", "certs", dir.to_str().unwrap()])
        .assert()
        .code(1);

    let inv: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(tmp.path().join(".boab/inventory.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(inv.as_array().unwrap().len(), 1);

    let scan_path = std::fs::read_dir(tmp.path().join(".boab/scans"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let scan: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(scan_path).unwrap()).unwrap();
    let errs = scan["config"]["collection_errors"]
        .as_array()
        .expect("collection_errors array");
    assert_eq!(
        errs.len(),
        2,
        "expected both broken files in collection_errors, got: {errs:?}"
    );
    let err_msg = scan["error_message"].as_str().unwrap_or("");
    assert!(
        err_msg.contains("2 errors"),
        "expected summary count in error_message, got: {err_msg}"
    );
}

#[test]
fn scan_certs_accepts_single_file_and_status_reports_certificate_lifecycle() {
    let tmp = TempDir::new().unwrap();
    let ws = tmp.path().to_str().unwrap();
    bin().args(["--workspace", ws, "init"]).assert().success();

    // Scan a single PEM file directly.
    let single = pem_fixture().join("rsa2048-selfsigned.pem");
    bin()
        .args(["--workspace", ws, "scan", "certs", single.to_str().unwrap()])
        .assert()
        .success();

    // Scan the local demo certs (includes expired.crt and 20-year rsa4096.crt valid past 2030).
    let demo_certs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/demo/certs");
    bin()
        .args([
            "--workspace",
            ws,
            "scan",
            "certs",
            demo_certs.to_str().unwrap(),
        ])
        .assert()
        .success();

    let json_out = bin()
        .args(["--workspace", ws, "status", "--format", "json"])
        .output()
        .unwrap();
    assert!(json_out.status.success());
    let doc: serde_json::Value = serde_json::from_slice(&json_out.stdout).unwrap();
    assert!(doc["certificates"]["total"].as_u64().unwrap() >= 5);
    assert!(
        doc["certificates"]["expired"].as_u64().unwrap() >= 1,
        "expected expired.crt to be counted in status JSON: {doc}"
    );
    assert!(
        doc["certificates"]["valid_past_2030"].as_u64().unwrap() >= 1,
        "expected 20-year rsa4096.crt to be counted as valid past 2030: {doc}"
    );

    bin()
        .args(["--workspace", ws, "status"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Certs:"))
        .stdout(predicate::str::contains("valid past 2030"));
}
