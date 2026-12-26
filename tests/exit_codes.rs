//! Stable exit code contract tests for CI automation.
//!
//! Documented exit codes (docs/usage.md):
//! - 0: success
//! - 1: runtime failure (uninitialised workspace, bad config/input, incomplete scan, failed CI gate)
//! - 2: CLI usage error (clap parse error)
//! - 64: feature not yet implemented (`EXIT_NOT_IMPLEMENTED`)

use assert_cmd::Command;
use tempfile::TempDir;

fn boab() -> Command {
    Command::cargo_bin("boab").expect("boab binary")
}

#[test]
fn exit_code_0_on_success_paths() {
    let ws = TempDir::new().unwrap();
    let ws_str = ws.path().to_str().unwrap();

    boab()
        .args(["--workspace", ws_str, "init"])
        .assert()
        .code(0);
    boab()
        .args(["--workspace", ws_str, "status"])
        .assert()
        .code(0);
    boab()
        .args(["--workspace", ws_str, "check"])
        .assert()
        .code(0);
    boab()
        .args(["--workspace", ws_str, "report", "--format", "sarif"])
        .assert()
        .code(0);
    boab()
        .args(["--workspace", ws_str, "snapshot", "save", "clean"])
        .assert()
        .code(0);
    boab()
        .args(["--workspace", ws_str, "snapshot", "verify", "clean"])
        .assert()
        .code(0);
}

#[test]
fn exit_code_1_on_runtime_errors_and_failed_ci_gates() {
    let empty = TempDir::new().unwrap();
    let empty_str = empty.path().to_str().unwrap();

    // Uninitialised workspace -> 1
    boab()
        .args(["--workspace", empty_str, "status"])
        .assert()
        .code(1);
    boab()
        .args(["--workspace", empty_str, "inventory", "list"])
        .assert()
        .code(1);
    boab()
        .args(["--workspace", empty_str, "check"])
        .assert()
        .code(1);

    // Invalid format / bad arguments caught by runner -> 1
    boab()
        .args(["--workspace", empty_str, "init"])
        .assert()
        .code(0);
    boab()
        .args(["--workspace", empty_str, "report", "--format", "xml"])
        .assert()
        .code(1);
    boab()
        .args(["--workspace", empty_str, "check", "--guidance", "unknown"])
        .assert()
        .code(1);
    boab()
        .args(["--workspace", empty_str, "status", "--fail-on", "bogus"])
        .assert()
        .code(1);

    // Failed CI gates -> 1
    let app = empty.path().join("app");
    std::fs::create_dir_all(&app).unwrap();
    std::fs::write(
        app.join("weak.py"),
        "import hashlib\nh = hashlib.md5(b'x')\n",
    )
    .unwrap();
    boab()
        .args([
            "--workspace",
            empty_str,
            "scan",
            "codebase",
            app.to_str().unwrap(),
        ])
        .assert()
        .code(0);
    boab()
        .args(["--workspace", empty_str, "check", "--fail-on", "high"])
        .assert()
        .code(1);
    boab()
        .args(["--workspace", empty_str, "status", "--fail-on", "critical"])
        .assert()
        .code(1);

    // Failed TLS scan (invalid target) -> 1
    boab()
        .args([
            "--workspace",
            empty_str,
            "scan",
            "tls",
            "not-a-valid-target",
        ])
        .assert()
        .code(1);
}

#[test]
fn exit_code_2_on_cli_usage_errors() {
    boab().arg("unknown-subcommand").assert().code(2);
    boab()
        .args(["system", "list", "--unknown-flag"])
        .assert()
        .code(2);
    boab().args(["system", "add"]).assert().code(2);
    boab()
        .args(["inventory", "list", "--tier", "300"])
        .assert()
        .code(2);
    boab()
        .args(["system", "delete", "not-a-uuid"])
        .assert()
        .code(2);
    boab()
        .args(["--verbose", "--quiet", "init"])
        .assert()
        .code(2);
}

#[test]
fn exit_code_64_on_not_yet_implemented_features() {
    let ws = TempDir::new().unwrap();
    let ws_str = ws.path().to_str().unwrap();
    boab()
        .args(["--workspace", ws_str, "init"])
        .assert()
        .code(0);
    boab()
        .args([
            "--workspace",
            ws_str,
            "scan",
            "codebase",
            "--git",
            "https://example.com/repo.git",
        ])
        .assert()
        .code(boab::EXIT_NOT_IMPLEMENTED);
}
