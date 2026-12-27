//! `boab quickstart` and `boab check` (NSA PQC immediate actions).

use std::path::Path;

use assert_cmd::Command;
use predicates::prelude::*;
use serde_json::Value;
use tempfile::TempDir;

fn boab(ws: &Path) -> Command {
    let mut c = Command::cargo_bin("boab").unwrap();
    c.arg("--workspace").arg(ws).current_dir(ws);
    c
}

fn fixture_tree() -> TempDir {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let tmp = TempDir::new().unwrap();
    for (src, dst) in [
        ("examples/demo/app", "app"),
        ("examples/demo/certs", "certs"),
    ] {
        copy_dir(&root.join(src), &tmp.path().join(dst));
    }
    copy_dir(
        &root.join("tests/fixtures/host/rhel9"),
        &tmp.path().join("rhel9"),
    );
    tmp
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        let ft = entry.file_type().unwrap();
        if ft.is_dir() {
            copy_dir(&entry.path(), &target);
        } else if ft.is_symlink() {
            #[cfg(unix)]
            std::os::unix::fs::symlink(std::fs::read_link(entry.path()).unwrap(), &target).unwrap();
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

#[test]
fn quickstart_initialises_scans_reports_and_checks_in_one_command() {
    let tmp = fixture_tree();
    let ws = tmp.path();
    boab(ws)
        .args([
            "quickstart",
            "--system",
            "Payments",
            "--criticality",
            "mission_critical",
        ])
        .args(["--host-root", "rhel9"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "[4/4] NSA post-quantum immediate actions check",
        ))
        .stdout(predicate::str::contains(
            "3. Stand up PQC Certificate Authorities and roots of trust",
        ))
        .stdout(predicate::str::contains(
            "high value: mission-critical system",
        ));

    for f in [
        "report.json",
        "bom.cdx.json",
        "readiness.md",
        "readiness.html",
    ] {
        assert!(ws.join(".boab/reports").join(f).is_file(), "{f}");
    }
    assert!(ws.join(".boab/snapshots/baseline.json").is_file());
    let manifest = std::fs::read_to_string(ws.join(".boab/targets.toml")).unwrap();
    assert!(manifest.contains("quickstart-certs") && manifest.contains("quickstart-host"));
    assert!(
        !manifest.contains(&ws.display().to_string()),
        "paths stay relative"
    );

    // Re-running reuses the system, keeps one copy of each target and the baseline.
    boab(ws)
        .args(["quickstart", "--system", "payments", "--host-root", "rhel9"])
        .assert()
        .success()
        .stdout(predicate::str::contains("using system Payments"));
    let systems: Value =
        serde_json::from_str(&std::fs::read_to_string(ws.join(".boab/systems.json")).unwrap())
            .unwrap();
    assert_eq!(systems.as_array().unwrap().len(), 1);
    let manifest = std::fs::read_to_string(ws.join(".boab/targets.toml")).unwrap();
    assert_eq!(manifest.matches("name = \"quickstart-certs\"").count(), 1);
}

#[test]
fn check_maps_inventory_to_the_six_nsa_actions() {
    let tmp = fixture_tree();
    let ws = tmp.path();
    boab(ws)
        .args([
            "quickstart",
            "--system",
            "Payments",
            "--criticality",
            "mission_critical",
        ])
        .args(["--host-root", "rhel9"])
        .assert()
        .success();

    let out = boab(ws)
        .args(["check", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["guidance"], "nsa-pqc-2026");
    let actions = report["actions"].as_array().unwrap();
    assert_eq!(actions.len(), 6);

    let items = |n: usize| actions[n - 1]["items"].as_array().unwrap().clone();
    // Self-signed demo certificates are roots of trust (action 3).
    assert!(items(3).iter().any(|i| i["high_value"]
        .as_array()
        .unwrap()
        .contains(&"root of trust".into())));
    // SSH host keys land in action 4; DSA and P-256 are below CNSA.
    let dsa = items(4)
        .into_iter()
        .find(|i| i["asset"].as_str().unwrap().ends_with("ssh_host_dsa_key"))
        .unwrap();
    assert_eq!(dsa["severity"], "high");
    // sshd algorithms and OpenSSL/crypto-policy config land in action 5.
    assert!(items(5)
        .iter()
        .any(|i| i["asset"].as_str().unwrap().contains("sshd KexAlgorithms")));
    // No TLS scan ran, so coverage says so.
    let tls = report["coverage"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["area"] == "TLS endpoints")
        .unwrap();
    assert_eq!(tls["scans"], 0);

    boab(ws)
        .args(["check", "--fail-on", "high"])
        .assert()
        .code(1);

    // Marking an asset hardware-locked moves it to legacy triage (action 6).
    let id = dsa["asset_id"].as_str().unwrap();
    boab(ws)
        .args(["inventory", "edit", id, "--difficulty", "hardware_locked"])
        .assert()
        .success();
    let out = boab(ws)
        .args(["check", "--format", "json"])
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["actions"][5]["items"]
        .as_array()
        .unwrap()
        .iter()
        .any(|i| i["asset_id"] == id));
}

#[test]
fn check_supports_asd_and_nist_profiles_with_cited_sources() {
    let tmp = fixture_tree();
    let ws = tmp.path();
    boab(ws)
        .args([
            "quickstart",
            "--system",
            "Payments",
            "--criticality",
            "mission_critical",
        ])
        .args(["--host-root", "rhel9"])
        .assert()
        .success();

    // ASD ISM / LATICE profile
    let asd_out = boab(ws)
        .args(["check", "--guidance", "asd-pqc", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let asd: Value = serde_json::from_slice(&asd_out).unwrap();
    assert_eq!(asd["guidance"], "asd-pqc");
    assert!(asd["source"].as_str().unwrap().contains("cyber.gov.au"));
    assert!(asd["sources"].as_array().unwrap().len() >= 3);
    assert_eq!(asd["actions"].as_array().unwrap().len(), 6);
    // Expired demo cert and classical cert valid past 2030 should both rate high under ASD.
    let asd_roots = asd["actions"][2]["items"].as_array().unwrap();
    assert!(asd_roots
        .iter()
        .any(|i| i["issue"].as_str().unwrap().contains("certificate expired")));
    assert!(asd_roots
        .iter()
        .any(|i| i["issue"].as_str().unwrap().contains("2030") && i["severity"] == "high"));

    // NIST IR 8547 profile (also via alias `nist`)
    let nist_out = boab(ws)
        .args(["check", "--guidance", "nist", "--format", "json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let nist: Value = serde_json::from_slice(&nist_out).unwrap();
    assert_eq!(nist["guidance"], "nist-ir-8547");
    assert!(nist["source"].as_str().unwrap().contains("csrc.nist.gov"));
    assert!(nist["sources"].as_array().unwrap().len() >= 4);
    assert_eq!(nist["actions"].as_array().unwrap().len(), 6);

    // Human-readable output includes cited sources.
    boab(ws)
        .args(["check", "--guidance", "asd"])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "ASD post-quantum cryptography readiness check",
        ))
        .stdout(predicate::str::contains("Sources:"))
        .stdout(predicate::str::contains("cyber.gov.au"));

    // Markdown output + --output file + --profile alias.
    let md_path = tmp.path().join("asd-check.md");
    boab(ws)
        .args([
            "check",
            "--profile",
            "asd-pqc",
            "--format",
            "md",
            "--output",
            md_path.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("wrote check report"));
    let md = std::fs::read_to_string(&md_path).unwrap();
    assert!(md.contains("# ASD post-quantum cryptography readiness check"));
    assert!(md.contains("## Summary"));
    assert!(md.contains("## Sources"));
    assert!(md.contains("cyber.gov.au"));
    assert!(!md.contains('\u{2014}'));
}

#[test]
fn quickstart_supports_asd_guidance_classification_and_soci() {
    let tmp = fixture_tree();
    let ws = tmp.path();
    boab(ws)
        .args([
            "quickstart",
            "--system",
            "Core Banking",
            "--classification",
            "protected",
            "--criticality",
            "mission_critical",
            "--soci",
            "--guidance",
            "asd-pqc",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "ASD post-quantum cryptography readiness check",
        ))
        .stdout(predicate::str::contains(
            "--guidance asd-pqc --fail-on high",
        ));

    let systems: Value =
        serde_json::from_str(&std::fs::read_to_string(ws.join(".boab/systems.json")).unwrap())
            .unwrap();
    let sys = &systems.as_array().unwrap()[0];
    assert_eq!(sys["name"], "Core Banking");
    assert_eq!(sys["classification"], "protected");
    assert_eq!(sys["is_soci"], true);
}

#[test]
fn check_rejects_unknown_profile_and_needs_a_workspace() {
    let tmp = TempDir::new().unwrap();
    boab(tmp.path())
        .args(["check"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("boab init"));
    boab(tmp.path()).arg("init").assert().success();
    boab(tmp.path())
        .args(["check", "--guidance", "nope"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("nsa-pqc-2026"))
        .stderr(predicate::str::contains("asd-pqc"))
        .stderr(predicate::str::contains("nist-ir-8547"));
    boab(tmp.path())
        .args(["check", "--fail-on", "high"])
        .assert()
        .success()
        .stdout(predicate::str::contains("not scanned: boab scan tls"));
}

#[test]
fn quickstart_checks_its_options_before_creating_anything() {
    let tmp = tempfile::TempDir::new().unwrap();
    boab(tmp.path())
        .args(["quickstart", "--system", " "])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("system name must not be empty"));
    assert!(!tmp.path().join(".boab").exists());
}
