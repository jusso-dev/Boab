use serde_json::Value;
use std::{
    fs,
    path::Path,
    process::{Command, Output},
};
use tempfile::TempDir;

fn cli(ws: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_boab"))
        .arg("--workspace")
        .arg(ws)
        .args(args)
        .output()
        .unwrap()
}
fn ok(ws: &Path, args: &[&str]) {
    let result = cli(ws, args);
    assert!(
        result.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&result.stderr)
    );
}
fn json(path: impl AsRef<Path>) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}
fn workspace() -> TempDir {
    let ws = TempDir::new().unwrap();
    ok(ws.path(), &["init"]);
    ws
}
#[test]
fn concurrent_system_adds_survive() {
    let ws = workspace();
    std::thread::scope(|threads| {
        for n in 0..24 {
            let root = ws.path();
            threads.spawn(move || ok(root, &["system", "add", "--name", &format!("system-{n}")]));
        }
    });
    assert_eq!(
        json(ws.path().join(".boab/systems.json"))
            .as_array()
            .unwrap()
            .len(),
        24
    );
}

#[test]
fn complete_rescans_retire_only_their_target_and_restore_annotated_identity() {
    let ws = workspace();
    let root = ws.path();
    let a = root.join("a");
    let b = root.join("b");
    for dir in [&a, &b] {
        fs::create_dir_all(dir.join("src")).unwrap();
        fs::write(dir.join("src/app.py"), "# MD5").unwrap();
        ok(root, &["scan", "codebase", dir.to_str().unwrap()]);
    }
    let inventory = root.join(".boab/inventory.json");
    let first = json(&inventory);
    assert_eq!(first.as_array().unwrap().len(), 2);
    let id = first[0]["id"].as_str().unwrap();
    ok(root, &["inventory", "edit", id, "--notes", "keep"]);
    fs::write(a.join("src/app.py"), "# fixed").unwrap();
    ok(
        root,
        &["scan", "codebase", a.to_str().unwrap(), "--include", "*.js"],
    );
    assert_eq!(json(&inventory).as_array().unwrap().len(), 2);
    ok(root, &["scan", "codebase", a.to_str().unwrap()]);
    assert_eq!(json(&inventory).as_array().unwrap().len(), 1);
    ok(root, &["snapshot", "save", "fixed"]);
    fs::write(a.join("src/app.py"), "# MD5").unwrap();
    ok(root, &["scan", "codebase", a.to_str().unwrap()]);
    let current = json(&inventory);
    assert!(current
        .as_array()
        .unwrap()
        .iter()
        .any(|x| x["id"] == id && x["notes"] == "keep"));
    assert_eq!(
        cli(root, &["diff", "fixed", "--fail-on-regression"])
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn failed_coverage_is_persisted_and_cannot_pass_a_gate() {
    let ws = workspace();
    let root = ws.path();
    fs::write(root.join("boab.toml"),"[[target]]\nname='incomplete'\nkind='tls'\nendpoints=['invalid-port:x']\nrate_limit='100/second'").unwrap();
    assert_eq!(
        cli(root, &["scan", "run", "--snapshot", "failed", "--report"])
            .status
            .code(),
        Some(1)
    );
    let snap = json(root.join(".boab/snapshots/failed.json"));
    assert_eq!(snap["summary"]["posture"], "unassessed");
    assert_eq!(snap["summary"]["coverage"]["incomplete"], 1);
    assert_eq!(
        cli(root, &["diff", "failed", "--fail-on-regression"])
            .status
            .code(),
        Some(1)
    );
    let report = root.join(".boab/reports/report.json");
    assert!(
        !cli(root, &["snapshot", "verify", report.to_str().unwrap()])
            .status
            .success()
    );
}

#[test]
fn import_uses_collected_fingerprints_and_rejects_conflicting_replay() {
    let relay = workspace();
    let receiver = workspace();
    let src = tempfile::tempdir().unwrap();
    for (name, bytes) in [("a.pem", "a"), ("b.pem", "b")] {
        fs::write(src.path().join(name), bytes).unwrap();
    }
    ok(
        relay.path(),
        &["scan", "codebase", src.path().to_str().unwrap()],
    );
    drop(src);
    let file = fs::read_dir(relay.path().join(".boab/scans"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let import = ["scan", "import", file.to_str().unwrap()];
    ok(receiver.path(), &import);
    let inventory = receiver.path().join(".boab/inventory.json");
    let before = fs::read(&inventory).unwrap();
    assert_eq!(json(&inventory).as_array().unwrap().len(), 2);
    ok(receiver.path(), &import);
    assert_eq!(before, fs::read(&inventory).unwrap());
    let mut changed = json(&file);
    changed["name"] = "different".into();
    fs::write(&file, changed.to_string()).unwrap();
    assert!(!cli(receiver.path(), &import).status.success());
    assert_eq!(before, fs::read(&inventory).unwrap());
}

#[test]
fn relay_records_are_ordered_and_independent_collectors_keep_distinct_occurrences() {
    let local = workspace();
    let other = workspace();
    let root = local.path();
    let target = root.join("src");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("lib.rs"), "// MD5").unwrap();
    let args = ["scan", "codebase", target.to_str().unwrap()];
    ok(other.path(), &args);
    let scans = other.path().join(".boab/scans");
    let first = fs::read_dir(&scans)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    ok(root, &args);
    ok(root, &["scan", "import", first.to_str().unwrap()]);
    ok(root, &["snapshot", "save", "two"]);
    let snapshot = json(root.join(".boab/snapshots/two.json"));
    let assets = snapshot["assets"].as_array().unwrap();
    assert_eq!(assets.len(), 2);
    assert_ne!(assets[0]["dedup_key"], assets[1]["dedup_key"]);

    fs::write(target.join("lib.rs"), "// fixed").unwrap();
    ok(other.path(), &args);
    let latest = fs::read_dir(scans)
        .unwrap()
        .map(|e| e.unwrap().path())
        .find(|p| p != &first)
        .unwrap();
    let receiver = workspace();
    for scan in [&latest, &first] {
        ok(receiver.path(), &["scan", "import", scan.to_str().unwrap()]);
    }
    assert_eq!(
        json(receiver.path().join(".boab/inventory.json")),
        serde_json::json!([])
    );
    assert_eq!(
        fs::read_dir(receiver.path().join(".boab/scans"))
            .unwrap()
            .count(),
        2
    );
}

#[test]
fn reviewed_baseline_and_native_reports_gate_across_fresh_checkouts() {
    let baseline = workspace();
    let checkout = workspace();
    for ws in [&baseline, &checkout] {
        fs::write(ws.path().join("app.py"), "# MD5").unwrap();
        ok(
            ws.path(),
            &["scan", "codebase", ws.path().to_str().unwrap()],
        );
        ok(ws.path(), &["report", "--format", "json"]);
    }
    let base = baseline.path().join(".boab-baselines/baseline.json");
    ok(
        baseline.path(),
        &[
            "snapshot",
            "save",
            "base",
            "--output",
            base.to_str().unwrap(),
        ],
    );
    ok(
        checkout.path(),
        &["snapshot", "verify", base.to_str().unwrap()],
    );
    ok(
        checkout.path(),
        &["diff", base.to_str().unwrap(), "--fail-on-regression"],
    );
    let report = checkout.path().join(".boab/reports/report.json");
    ok(
        checkout.path(),
        &[
            "diff",
            base.to_str().unwrap(),
            report.to_str().unwrap(),
            "--fail-on-regression",
        ],
    );
}

#[test]
fn listed_findings_and_utf8_snippets_are_bounded() {
    let dir = TempDir::new().unwrap();
    fs::write(dir.path().join("app.py"), "é MD5 ".repeat(16_400)).unwrap();
    let scan = boab::scanners::codebase::scan_path(dir.path(), &Default::default()).unwrap();
    assert_eq!(scan.findings.len(), 16_384);
    // Every file was read and the algorithm is recorded, so nothing is missing
    // from the inventory, but the uses left out are counted.
    assert_eq!(scan.config["omitted_findings"], 16);
    assert_eq!(scan.config["coverage_complete"], true);
    assert_eq!(scan.error_message, None);
    assert!(scan
        .findings
        .iter()
        .all(|f| f.evidence["snippet"].as_str().unwrap().len() <= 1024));
}

#[test]
fn reader_recovers_interrupted_projection_before_returning_inventory() {
    let ws = workspace();
    let root = ws.path();
    fs::write(root.join("app.py"), "# MD5").unwrap();
    ok(root, &["scan", "codebase", root.to_str().unwrap()]);
    let dir = root.join(".boab");
    let scan = fs::read_dir(dir.join("scans"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let inventory = dir.join("inventory.json");
    let original = json(&inventory);
    let journal = serde_json::json!({
        "scan":json(&scan), "observations":json(dir.join("observations.json")), "inventory":original
    });
    fs::write(dir.join("pending.json"), journal.to_string()).unwrap();
    fs::remove_file(&scan).unwrap();
    fs::write(&inventory, "[]").unwrap();
    ok(root, &["inventory", "list"]);
    assert_eq!(json(inventory), original);
    assert!(scan.exists());
    assert!(!dir.join("pending.json").exists());
}

#[cfg(unix)]
#[test]
fn atomic_replacement_preserves_restrictive_owner_bits() {
    use std::os::unix::fs::PermissionsExt;
    let ws = workspace();
    let file = ws.path().join(".boab/systems.json");
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    ok(ws.path(), &["system", "add", "--name", "one"]);
    assert_eq!(
        fs::metadata(file).unwrap().permissions().mode() & 0o777,
        0o400
    );
}
