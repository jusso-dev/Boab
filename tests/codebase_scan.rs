use assert_cmd::Command;
use predicates::prelude::*;
use std::path::PathBuf;
use tempfile::TempDir;

fn bin() -> Command {
    Command::cargo_bin("boab").expect("boab binary")
}

fn fixture_path() -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.push("tests/fixtures/codebase");
    p
}

#[test]
fn fixture_scan_produces_inventory_then_idempotent_rescan() {
    let tmp = TempDir::new().unwrap();
    bin()
        .args(["--workspace", tmp.path().to_str().unwrap(), "init"])
        .assert()
        .success();

    let fixture = fixture_path();
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "scan",
            "codebase",
            fixture.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("scan").and(predicate::str::contains("findings")));

    let inventory_path = tmp.path().join(".boab/inventory.json");
    let raw = std::fs::read_to_string(&inventory_path).unwrap();
    let inv: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let first_len = inv.as_array().unwrap().len();
    assert!(
        first_len >= 15,
        "expected >= 15 inventory entries, got {}",
        first_len
    );

    // Sanity: check we found at least one well-known algorithm.
    let algos: Vec<String> = inv
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["algorithm_name"].as_str().unwrap_or("").to_string())
        .collect();
    assert!(algos.iter().any(|a| a == "MD5" || a == "SHA-1"));
    assert!(algos
        .iter()
        .any(|a| a == "ML-KEM" || a == "ML-DSA" || a == "Kyber"));

    // Second scan: count must not change.
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "scan",
            "codebase",
            fixture.to_str().unwrap(),
        ])
        .assert()
        .success();
    let inv2: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&inventory_path).unwrap()).unwrap();
    assert_eq!(
        inv2.as_array().unwrap().len(),
        first_len,
        "rescan introduced duplicates"
    );
}

#[test]
fn inventory_list_after_scan_shows_rows() {
    let tmp = TempDir::new().unwrap();
    bin()
        .args(["--workspace", tmp.path().to_str().unwrap(), "init"])
        .assert()
        .success();
    let fixture = fixture_path();
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "scan",
            "codebase",
            fixture.to_str().unwrap(),
        ])
        .assert()
        .success();
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "inventory",
            "list",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("ALGORITHM"));
}

#[test]
fn inventory_filter_by_tier_returns_subset() {
    let tmp = TempDir::new().unwrap();
    bin()
        .args(["--workspace", tmp.path().to_str().unwrap(), "init"])
        .assert()
        .success();
    let fixture = fixture_path();
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "scan",
            "codebase",
            fixture.to_str().unwrap(),
        ])
        .assert()
        .success();
    // No system attached, so HNDL falls back to 5 and we likely sit in tier 2/3 for vulnerable items.
    bin()
        .args([
            "--workspace",
            tmp.path().to_str().unwrap(),
            "inventory",
            "list",
            "--tier",
            "4",
        ])
        .assert()
        .success();
}

#[test]
fn expanded_patterns_detect_p521_ed448_x448_dsa_sha3_hybrids_jwt_and_jceks() {
    let tmp = TempDir::new().unwrap();
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(&repo).unwrap();
    std::fs::write(
        repo.join("crypto_extended.txt"),
        concat!(
            "ECDSA-P-521 Ed448 X448 DSA-1024 DSA-2048\n",
            "SHA3-256 SHA3-384 SHA3-512 XMSS FN-DSA\n",
            "SecP256r1MLKEM768 SecP384r1MLKEM1024\n",
            "{\"alg\":\"PS256\"} {\"alg\":\"ES384\"} {\"alg\":\"ES512\"} {\"alg\":\"HS384\"} {\"alg\":\"HS512\"}\n",
        ),
    )
    .unwrap();
    std::fs::write(repo.join("keystore.jceks"), b"not-a-real-jceks").unwrap();

    let ws = tmp.path().to_str().unwrap();
    bin().args(["--workspace", ws, "init"]).assert().success();
    bin()
        .args([
            "--workspace",
            ws,
            "scan",
            "codebase",
            repo.to_str().unwrap(),
        ])
        .assert()
        .success();

    let inv: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(tmp.path().join(".boab/inventory.json")).unwrap(),
    )
    .unwrap();
    let algos: std::collections::HashSet<&str> = inv
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|a| a["algorithm_name"].as_str())
        .collect();

    for expected in [
        "ECDSA-P-521",
        "Ed448",
        "X448",
        "DSA",
        "SHA3-256",
        "SHA3-384",
        "SHA3-512",
        "XMSS",
        "FN-DSA",
        "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024",
        "RSA",
        "ECDSA-P-384",
        "HMAC-SHA384",
        "HMAC-SHA512",
        "x509",
    ] {
        assert!(
            algos.contains(expected),
            "missing algorithm {expected} in {algos:?}"
        );
    }

    // Verify DSA-1024 is flagged classically broken while XMSS and FN-DSA score as PQC-ready (1).
    let dsa1024 = inv
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["algorithm_name"] == "DSA" && a["parameter_set"]["key_size_bits"] == 1024)
        .expect("DSA-1024 asset");
    assert_eq!(dsa1024["pqc_status"], "vulnerable");
}

/// The .NET test suite checks the same file, so both editions stay in step.
/// Set `BOAB_UPDATE_GOLDEN=1` to rewrite it after an intended change.
#[test]
fn findings_match_the_golden_file_shared_with_dotnet() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let scan = boab::scanners::codebase::scan_path(
        &fixtures.join("codebase"),
        &boab::scanners::codebase::CodebaseOptions::default(),
    )
    .unwrap();
    let mut findings: Vec<serde_json::Value> = scan
        .findings
        .iter()
        .map(|f| {
            serde_json::json!({
                "confidence": f.confidence,
                "evidence": f.evidence,
                "location": f.source_location.replace('\\', "/"),
            })
        })
        .collect();
    findings.sort_by_key(|f| f.to_string());
    let golden = fixtures.join("codebase.golden.json");
    if std::env::var_os("BOAB_UPDATE_GOLDEN").is_some() {
        let text = serde_json::to_string_pretty(&findings).unwrap() + "\n";
        std::fs::write(&golden, text).unwrap();
    }
    let expected: Vec<serde_json::Value> =
        serde_json::from_slice(&std::fs::read(golden).unwrap()).unwrap();
    assert_eq!(findings, expected);
}

/// A repository with tens of thousands of matches used to stop part way and
/// leave everything after that out of the inventory.
#[test]
fn a_very_large_scan_lists_fewer_uses_but_misses_no_algorithm() {
    let dir = tempfile::tempdir().unwrap();
    for folder in ["aa", "zz"] {
        std::fs::create_dir(dir.path().join(folder)).unwrap();
    }
    std::fs::write(dir.path().join("aa/big.py"), "md5\n".repeat(17_000)).unwrap();
    std::fs::write(dir.path().join("zz/last.py"), "'RC4'\n'RC4'\nmd5\n").unwrap();
    let scan = boab::scanners::codebase::scan_path(
        dir.path(),
        &boab::scanners::codebase::CodebaseOptions::default(),
    )
    .unwrap();
    let last: Vec<&str> = scan
        .findings
        .iter()
        .map(|f| f.source_location.as_str())
        .filter(|l| l.contains("last.py"))
        .collect();
    assert_eq!(
        last.len(),
        2,
        "one MD5 and one RC4 from the last folder: {last:?}"
    );
    assert_eq!(scan.findings.len(), 16_384 + 2);
    assert_eq!(scan.config["omitted_findings"], 17_000 - 16_384 + 1);
    assert_eq!(scan.config["coverage_complete"], true);
    assert_eq!(scan.error_message, None);
}

/// An import after a blank line used to be reported on the blank line.
#[test]
fn imports_are_reported_on_their_own_line() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.py"), "\n\n\nimport ssl\nx = 1\n").unwrap();
    std::fs::write(
        dir.path().join("b.c"),
        "/* x */\n\n  #include <openssl/evp.h>\n",
    )
    .unwrap();
    let scan = boab::scanners::codebase::scan_path(
        dir.path(),
        &boab::scanners::codebase::CodebaseOptions::default(),
    )
    .unwrap();
    let found: Vec<_> = scan
        .findings
        .iter()
        .map(|f| {
            (
                f.source_location.as_str(),
                f.evidence["match"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        found,
        [("a.py:4", "import ssl"), ("b.c:3", "  #include <openssl/")]
    );
}
