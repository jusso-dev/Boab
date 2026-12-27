//! OASIS SARIF 2.1.0 report writer for CI code-scanning integration
//! (GitHub Code Scanning, Azure DevOps, GitLab, and compatible tooling).

use std::collections::{HashMap, HashSet};
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::model::asset::{AssetType, CryptoAsset, MigrationStatus, PqcStatus};
use crate::model::scan::ScanType;
use crate::model::score::RiskScore;
use crate::model::system::System;
use crate::scoring;
use crate::storage;
use crate::workspace::Workspace;

/// 2031-01-01T00:00:00Z: classical certificates valid past this outlive the ASD 2030 deadline.
const END_OF_2030_UNIX: i64 = 1_924_992_000;

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const REPO_URI: &str = "https://github.com/jusso-dev/Boab";

const RULE_BROKEN: &str = "BOAB-PQC-001";
const RULE_CERT_DEADLINE: &str = "BOAB-PQC-002";
const RULE_HIGH_PRIORITY_VULN: &str = "BOAB-PQC-003";
const RULE_QUANTUM_VULN: &str = "BOAB-PQC-004";
const RULE_TRANSITIONAL_OR_UNKNOWN: &str = "BOAB-PQC-005";

fn sarif_rules() -> Value {
    json!([
        {
            "id": RULE_BROKEN,
            "name": "ClassicallyBrokenCryptography",
            "shortDescription": {
                "text": "Classically broken or prohibited cryptographic primitive"
            },
            "fullDescription": {
                "text": "Algorithms such as MD5, SHA-1, RC4, 3DES, DES, and RSA or DSA keys of 1024 bits or smaller are broken today and prohibited under the ASD Information Security Manual (ISM) and NIST SP 800-131A."
            },
            "helpUri": crate::guidance::ASD_ISM_CRYPTO_URL,
            "defaultConfiguration": { "level": "error" },
            "properties": {
                "security-severity": "9.0",
                "tags": ["security", "cryptography", "pqc", "asd-ism", "ISM-0471", "NIST-SP-800-131A"]
            }
        },
        {
            "id": RULE_CERT_DEADLINE,
            "name": "ExpiredOrPost2030Certificate",
            "shortDescription": {
                "text": "Expired or post-2030 quantum-vulnerable certificate"
            },
            "fullDescription": {
                "text": "X.509 certificates that are already expired or use quantum-vulnerable cryptography with validity extending past the end of 2030 violate ASD ISM transition milestones and require remediation or replacement planning."
            },
            "helpUri": crate::guidance::ASD_PLANNING_PQC_URL,
            "defaultConfiguration": { "level": "error" },
            "properties": {
                "security-severity": "8.0",
                "tags": ["security", "cryptography", "pqc", "certificates", "asd-ism", "ISM-1917", "ISM-1991"]
            }
        },
        {
            "id": RULE_HIGH_PRIORITY_VULN,
            "name": "HighPriorityQuantumVulnerableAsset",
            "shortDescription": {
                "text": "High-priority quantum-vulnerable cryptographic asset (Tier 1 or 2)"
            },
            "fullDescription": {
                "text": "Quantum-vulnerable public-key cryptography protecting high-value, long-lived, or mission-critical systems faces harvest-now-decrypt-later risk and should be prioritised for the ASD 2028 implementation milestone using NIST FIPS 203, 204, or 205."
            },
            "helpUri": crate::guidance::NIST_IR_8547_URL,
            "defaultConfiguration": { "level": "error" },
            "properties": {
                "security-severity": "7.5",
                "tags": ["security", "cryptography", "pqc", "asd-ism", "ISM-1917", "ISM-1991", "ISM-1995", "nist-ir-8547"]
            }
        },
        {
            "id": RULE_QUANTUM_VULN,
            "name": "QuantumVulnerableAsset",
            "shortDescription": {
                "text": "Quantum-vulnerable cryptographic asset requiring migration by 2030"
            },
            "fullDescription": {
                "text": "Traditional asymmetric cryptography (RSA, ECDSA, EdDSA, ECDH, DH) is vulnerable to cryptanalytically relevant quantum computers and must be ceased by the end of 2030 under ASD ISM guidance."
            },
            "helpUri": crate::guidance::NIST_IR_8547_URL,
            "defaultConfiguration": { "level": "warning" },
            "properties": {
                "security-severity": "5.0",
                "tags": ["security", "cryptography", "pqc", "asd-ism", "ISM-0471", "ISM-1917", "nist-ir-8547"]
            }
        },
        {
            "id": RULE_TRANSITIONAL_OR_UNKNOWN,
            "name": "TransitionalOrUnclassifiedCryptoAsset",
            "shortDescription": {
                "text": "Transitional PQ/T hybrid or unclassified cryptographic asset"
            },
            "fullDescription": {
                "text": "Cryptographic libraries, unclassified assets, or transitional post-quantum hybrid configurations require vendor confirmation or ongoing tracking through to finalised FIPS 203, 204, or 205 deployment."
            },
            "helpUri": crate::guidance::ASD_VENDOR_QUESTIONS_URL,
            "defaultConfiguration": { "level": "note" },
            "properties": {
                "security-severity": "3.0",
                "tags": ["security", "cryptography", "pqc", "asd-ism", "ISM-1917", "ISM-1990"]
            }
        }
    ])
}

fn asset_type_str(t: AssetType) -> &'static str {
    match t {
        AssetType::Algorithm => "algorithm",
        AssetType::Certificate => "certificate",
        AssetType::Key => "key",
        AssetType::LibraryDependency => "library_dependency",
        AssetType::ProtocolEndpoint => "protocol_endpoint",
    }
}

fn pqc_status_str(s: PqcStatus) -> &'static str {
    match s {
        PqcStatus::Vulnerable => "vulnerable",
        PqcStatus::Hybrid => "hybrid",
        PqcStatus::Resistant => "resistant",
        PqcStatus::SymmetricOk => "symmetric_ok",
        PqcStatus::Unknown => "unknown",
    }
}

fn migration_status_str(s: MigrationStatus) -> &'static str {
    match s {
        MigrationStatus::NotStarted => "not_started",
        MigrationStatus::Planned => "planned",
        MigrationStatus::InProgress => "in_progress",
        MigrationStatus::Migrated => "migrated",
        MigrationStatus::NotApplicable => "not_applicable",
    }
}

fn classify_rule(
    asset: &CryptoAsset,
    score: &RiskScore,
    today: OffsetDateTime,
) -> Option<(&'static str, &'static str, bool)> {
    if matches!(
        asset.migration_status,
        MigrationStatus::Migrated | MigrationStatus::NotApplicable
    ) {
        return None;
    }
    let broken = !scoring::is_tls_endpoint(asset)
        && score.algorithm_vulnerability >= scoring::CLASSICALLY_BROKEN;
    if !broken
        && matches!(
            asset.pqc_status,
            PqcStatus::SymmetricOk | PqcStatus::Resistant
        )
    {
        return None;
    }
    let cert_deadline_issue = asset.asset_type == AssetType::Certificate
        && asset
            .parameter_set
            .get("not_after_unix")
            .and_then(Value::as_i64)
            .is_some_and(|t| {
                t < today.unix_timestamp()
                    || (t >= END_OF_2030_UNIX
                        && matches!(asset.pqc_status, PqcStatus::Vulnerable | PqcStatus::Unknown))
            });

    let (rule_id, level) = if broken {
        (RULE_BROKEN, "error")
    } else if cert_deadline_issue {
        (RULE_CERT_DEADLINE, "error")
    } else if asset.pqc_status == PqcStatus::Vulnerable && score.triage_tier <= 2 {
        (RULE_HIGH_PRIORITY_VULN, "error")
    } else if asset.pqc_status == PqcStatus::Vulnerable {
        (RULE_QUANTUM_VULN, "warning")
    } else {
        (RULE_TRANSITIONAL_OR_UNKNOWN, "note")
    };
    Some((rule_id, level, broken))
}

fn artifact_uri(asset: &CryptoAsset, ws_root: &Path) -> String {
    let raw = asset
        .parameter_set
        .get("location")
        .or_else(|| asset.parameter_set.get("target"))
        .or_else(|| asset.parameter_set.get("source_root"))
        .and_then(Value::as_str)
        .unwrap_or(asset.name.as_str());
    let without_subject = raw.split('|').next().unwrap_or(raw).trim();
    let normalised = without_subject.replace('\\', "/");
    let root_norm = ws_root.display().to_string().replace('\\', "/");
    let root_prefix = if root_norm.ends_with('/') {
        root_norm
    } else {
        format!("{root_norm}/")
    };
    let rel = normalised
        .strip_prefix(&root_prefix)
        .unwrap_or(&normalised)
        .trim_start_matches("./");

    if asset.asset_type == AssetType::ProtocolEndpoint {
        if rel.is_empty() {
            "tls/unknown-endpoint".to_string()
        } else if rel.contains('/') {
            rel.to_string()
        } else {
            format!("tls/{rel}")
        }
    } else if rel.is_empty() {
        "inventory".to_string()
    } else if rel.contains(':') && !rel.contains('/') {
        format!("asset/{rel}")
    } else {
        rel.to_string()
    }
}

/// SARIF locations are URI references, so characters such as spaces are
/// percent-encoded. Fingerprints keep the plain path.
fn uri_reference(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/:@!$&'()*+,;=".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Where a scan found something in source code.
struct Place {
    path: String,
    line: Option<u64>,
}

/// Every place each asset was found by the newest code scan that saw it, with
/// paths relative to the workspace, which is normally the repository. Paths in a
/// folder outside the workspace stay relative to that folder.
fn code_places(ws: &Workspace) -> Result<HashMap<Uuid, Vec<Place>>> {
    let mut scans = storage::list_scans(ws)?;
    scans.retain(|s| s.scan_type == ScanType::Codebase);
    scans.sort_by_key(|s| (s.started_at, s.id));
    let root = ws.root().display().to_string().replace('\\', "/");
    let mut places = HashMap::new();
    for scan in scans {
        let target = scan.target.replace('\\', "/");
        let inside = target
            .strip_prefix(root.trim_end_matches('/'))
            .and_then(|p| {
                if p.is_empty() {
                    Some("")
                } else {
                    p.strip_prefix('/')
                }
            });
        let mut seen: HashMap<Uuid, Vec<Place>> = HashMap::new();
        for finding in &scan.findings {
            let Some(id) = finding.crypto_asset_id else {
                continue;
            };
            let line = finding.evidence.get("line").and_then(Value::as_u64);
            let location = finding.source_location.replace('\\', "/");
            let file = line
                .and_then(|n| location.strip_suffix(&format!(":{n}")))
                .unwrap_or(&location);
            let path = match (inside, file) {
                // The target is one file, so its findings have no path of their own.
                (Some(folder), "") => folder.to_string(),
                (None, "") => target.rsplit('/').next().unwrap_or_default().to_string(),
                (Some(folder), file) if !folder.is_empty() => format!("{folder}/{file}"),
                (_, file) => file.to_string(),
            };
            seen.entry(id).or_default().push(Place { path, line });
        }
        for found in seen.values_mut() {
            found.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
            found.dedup_by(|a, b| (&a.path, a.line) == (&b.path, b.line));
        }
        places.extend(seen);
    }
    Ok(places)
}

fn build_message(
    asset: &CryptoAsset,
    sys: Option<&System>,
    score: &RiskScore,
    broken: bool,
) -> String {
    let bits_suffix = asset
        .parameter_set
        .get("key_size_bits")
        .and_then(Value::as_u64)
        .map(|b| format!(" ({b}-bit)"))
        .unwrap_or_default();
    let sys_suffix = sys
        .map(|s| format!(" on system '{}'", s.name))
        .unwrap_or_default();
    let broken_note = if broken { " [classically broken]" } else { "" };
    // Code findings are named after their algorithm.
    let uses = if asset.name == asset.algorithm_name {
        "Uses".to_string()
    } else {
        format!("{} uses", asset.name)
    };
    format!(
        "{uses} {}{}{} (pqc_status={}, tier {}, priority {:.1}){}. Recommended action: {}",
        asset.algorithm_name,
        bits_suffix,
        broken_note,
        pqc_status_str(asset.pqc_status),
        score.triage_tier,
        score.priority,
        sys_suffix,
        score.recommended_action
    )
}

fn stable_fingerprint_key(asset: &CryptoAsset, uri: &str, ws_root: &Path) -> String {
    if let Some(local_key) = asset.parameter_set.get("local_key").and_then(Value::as_str) {
        return format!("codebase:{uri}:{local_key}");
    }
    let key = crate::dedup::asset_dedup_key(asset, None);
    let root_norm = ws_root.display().to_string().replace('\\', "/");
    let root_prefix = if root_norm.ends_with('/') {
        root_norm
    } else {
        format!("{root_norm}/")
    };
    key.replace('\\', "/").replace(&root_prefix, "./")
}

pub fn build(ws: &Workspace) -> Result<Value> {
    let weights = crate::config::load_scoring(ws)?;
    let systems = storage::load_systems(ws)?;
    let inventory = storage::load_inventory(ws)?;
    let scans = storage::list_scan_summaries(ws)?;
    let coverage = storage::coverage(ws, &scans)?;
    let today = OffsetDateTime::now_utc();
    let end_time_utc = today.format(&Rfc3339).unwrap_or_default();

    struct Candidate<'a> {
        asset: &'a CryptoAsset,
        system: Option<&'a System>,
        score: RiskScore,
        uri: String,
        fingerprint_key: String,
        rule_id: &'static str,
        level: &'static str,
        broken: bool,
    }

    let mut candidates = Vec::new();
    for asset in &inventory {
        let system = asset
            .system_id
            .and_then(|id| systems.iter().find(|s| s.id == id));
        let score = scoring::score_asset_with_weights(asset, system, today, &weights);
        let Some((rule_id, level, broken)) = classify_rule(asset, &score, today) else {
            continue;
        };
        let uri = artifact_uri(asset, ws.root());
        let fingerprint_key = stable_fingerprint_key(asset, &uri, ws.root());
        candidates.push(Candidate {
            asset,
            system,
            score,
            uri,
            fingerprint_key,
            rule_id,
            level,
            broken,
        });
    }

    candidates.sort_by(|a, b| {
        a.score
            .triage_tier
            .cmp(&b.score.triage_tier)
            .then_with(|| b.score.priority.total_cmp(&a.score.priority))
            .then_with(|| a.fingerprint_key.cmp(&b.fingerprint_key))
            .then_with(|| a.asset.name.cmp(&b.asset.name))
    });

    let places = code_places(ws)?;
    let digest = |text: &str| hex::encode(Sha256::digest(text.as_bytes()));
    let mut results: Vec<Value> = Vec::new();
    // Overlapping scans, such as `.` and `./src`, see the same line twice.
    let mut reported = HashSet::new();
    for c in candidates {
        let message = build_message(c.asset, c.system, &c.score, c.broken);
        let priority = ((f64::from(c.score.priority)) * 10.0).round() / 10.0;
        let result = |uri: &str| {
            json!({
                "ruleId": c.rule_id,
                "level": c.level,
                "message": { "text": message },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": { "uri": uri_reference(uri) }
                        },
                        "logicalLocations": [
                            {
                                "name": c.asset.name,
                                "kind": asset_type_str(c.asset.asset_type)
                            }
                        ]
                    }
                ],
                "partialFingerprints": {
                    "boab/snapshotKey/v1": digest(&c.fingerprint_key)
                },
                "properties": {
                    "assetId": c.asset.id,
                    "assetType": asset_type_str(c.asset.asset_type),
                    "algorithm": c.asset.algorithm_name,
                    "pqcStatus": pqc_status_str(c.asset.pqc_status),
                    "triageTier": c.score.triage_tier,
                    "priority": priority,
                    "system": c.system.map(|s| s.name.as_str()),
                    "migrationStatus": migration_status_str(c.asset.migration_status),
                    "recommendedAction": c.score.recommended_action,
                    "classicallyBroken": c.broken,
                    "fingerprintKey": c.fingerprint_key
                }
            })
        };
        // One result for each place in the code, so a pull request that adds
        // another use of an algorithm raises an alert on that line.
        let found = match places.get(&c.asset.id) {
            Some(found) if c.asset.parameter_set.get("local_key").is_some() => found.as_slice(),
            _ => {
                results.push(result(&c.uri));
                continue;
            }
        };
        let mut nth = 0;
        for (i, place) in found.iter().enumerate() {
            // Counted within the file rather than by line, which moves when
            // unrelated code is edited.
            nth = if i > 0 && found[i - 1].path == place.path {
                nth + 1
            } else {
                1
            };
            if !reported.insert((&c.asset.algorithm_name, &place.path, place.line)) {
                continue;
            }
            let mut r = result(&place.path);
            if let Some(line) = place.line {
                r["locations"][0]["physicalLocation"]["region"] = json!({ "startLine": line });
            }
            r["partialFingerprints"]["boab/occurrence/v1"] = json!(digest(&format!(
                "{}@{}#{nth}",
                c.fingerprint_key, place.path
            )));
            r["properties"]["occurrences"] = json!(found.len());
            results.push(r);
        }
    }

    Ok(json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Boab",
                        "informationUri": REPO_URI,
                        "semanticVersion": env!("CARGO_PKG_VERSION"),
                        "rules": sarif_rules()
                    }
                },
                "invocations": [
                    {
                        "executionSuccessful": true,
                        "endTimeUtc": end_time_utc
                    }
                ],
                "properties": {
                    "coverage": coverage.label(),
                    "assessedTargets": coverage.assessed,
                    "incompleteTargets": coverage.incomplete
                },
                "results": results
            }
        ]
    }))
}

pub fn write(ws: &Workspace, out: &Path) -> Result<()> {
    let doc = build(ws)?;
    let json = serde_json::to_string_pretty(&doc).context("serialise SARIF report")?;
    storage::write_bytes_atomic(out, json.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The PowerShell and .NET suites check the same file, so all editions stay in
    /// step. Set `BOAB_UPDATE_GOLDEN=1` to rewrite it after an intended change.
    #[test]
    fn sarif_matches_the_golden_file_shared_with_the_other_editions() {
        let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reports");
        let dir = tempfile::tempdir().unwrap();
        let (ws, _) = Workspace::init(dir.path(), false).unwrap();
        std::fs::copy(fixtures.join("inventory.json"), ws.inventory_path()).unwrap();
        // Code findings are reported line by line, so they need a scan.
        let scan = std::fs::read_to_string(fixtures.join("code-scan.json")).unwrap();
        storage::save_scan(&ws, &serde_json::from_str(&scan).unwrap()).unwrap();
        let mut run = build(&ws).unwrap()["runs"][0].take();
        run["invocations"].take();
        let golden = fixtures.join("sarif.golden.json");
        if std::env::var_os("BOAB_UPDATE_GOLDEN").is_some() {
            let text = serde_json::to_string_pretty(&run).unwrap() + "\n";
            std::fs::write(&golden, text).unwrap();
        }
        let expected: Value =
            serde_json::from_str(&std::fs::read_to_string(golden).unwrap()).unwrap();
        assert_eq!(run, expected);
    }

    #[test]
    fn only_vulnerable_or_unknown_certificates_breach_the_2030_deadline() {
        let today = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let rule_for = |status: PqcStatus, not_after: i64| {
            let mut cert = CryptoAsset::new(
                AssetType::Certificate,
                "RSA-3072".into(),
                "CN=fixture.example.gov.au".into(),
                status,
                true,
                crate::model::asset::MigrationDifficulty::Medium,
            );
            cert.parameter_set = json!({ "not_after_unix": not_after });
            let score = scoring::score_asset_with_weights(
                &cert,
                None,
                today,
                &crate::config::ScoringConfig::default(),
            );
            classify_rule(&cert, &score, today).map(|(rule, _, _)| rule)
        };
        for status in [PqcStatus::Vulnerable, PqcStatus::Unknown] {
            assert_eq!(rule_for(status, END_OF_2030_UNIX), Some(RULE_CERT_DEADLINE));
            assert_ne!(
                rule_for(status, END_OF_2030_UNIX - 1),
                Some(RULE_CERT_DEADLINE)
            );
        }
        // A PQ/T hybrid certificate may outlive 2030, but an expired one is still an error.
        assert_eq!(
            rule_for(PqcStatus::Hybrid, END_OF_2030_UNIX),
            Some(RULE_TRANSITIONAL_OR_UNKNOWN)
        );
        assert_eq!(
            rule_for(PqcStatus::Hybrid, today.unix_timestamp() - 1),
            Some(RULE_CERT_DEADLINE)
        );
    }

    #[test]
    fn endpoint_uri_avoids_scheme_confusion() {
        let mut a = CryptoAsset::new(
            AssetType::ProtocolEndpoint,
            "TLS13_AES_256_GCM_SHA384".into(),
            "TLS13_AES_256_GCM_SHA384@api.example.com".into(),
            PqcStatus::Vulnerable,
            true,
            crate::model::asset::MigrationDifficulty::Medium,
        );
        a.parameter_set = json!({ "target": "api.example.com:443" });
        let uri = artifact_uri(&a, Path::new("/tmp/ws"));
        assert_eq!(uri, "tls/api.example.com:443");
    }
}
