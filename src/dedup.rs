//! Dedup pipeline that promotes findings into the canonical inventory.

use std::collections::BTreeMap;
use std::path::Path;

use anyhow::Result;
use serde_json::Value;
use time::OffsetDateTime;

use crate::model::asset::{AssetType, CryptoAsset, MigrationDifficulty, PqcStatus, Primitive};
use crate::model::finding::Finding;
use crate::model::scan::Scan;
use crate::scanners::codebase::KIND_TLS_SETTING;

/// Group findings into inventory upserts. Returns the merged inventory.
///
/// Preserves user-set fields on existing assets: owner-related metadata,
/// classification, notes, migration_status, target_milestone, system_id,
/// data_retention_horizon_year, description, tags.
pub fn promote_findings(
    scan: &mut Scan,
    mut inventory: Vec<CryptoAsset>,
) -> Result<Vec<CryptoAsset>> {
    let now = scan.completed_at.unwrap_or(scan.started_at);
    let codebase = matches!(scan.scan_type, crate::model::scan::ScanType::Codebase);
    let mut index: BTreeMap<String, usize> = inventory
        .iter()
        .enumerate()
        .map(|(i, a)| (asset_dedup_key(a, None), i))
        .collect();

    let scan_target = scan.target.clone();
    let namespace = crate::observations::codebase_target(scan);
    for finding in scan.findings.iter_mut() {
        let key_data = finding_dedup_key(finding, &scan_target)?;
        let key = if codebase {
            occurrence_key(&namespace, &key_data.dedup_key)
        } else {
            key_data.dedup_key.clone()
        };

        let matched_idx = if let Some(&existing_idx) = index.get(&key) {
            Some(existing_idx)
        } else if !codebase && key.starts_with("cert:unresolved:") {
            // Adopt pre-upgrade unresolved certificate placeholders whose
            // stored key lacked `scan_target` (`cert:<source_location>`).
            let legacy_key = format!("cert:{}", finding.source_location);
            index.get(&legacy_key).copied().filter(|&idx| {
                inventory[idx].asset_type == AssetType::Certificate
                    && inventory[idx]
                        .parameter_set
                        .get("fingerprint_sha256")
                        .and_then(Value::as_str)
                        .is_none()
                    && inventory[idx]
                        .parameter_set
                        .get("scan_target")
                        .and_then(Value::as_str)
                        .is_none()
            })
        } else {
            None
        };

        if let Some(existing_idx) = matched_idx {
            if !codebase
                && key.starts_with("cert:unresolved:")
                && inventory[existing_idx]
                    .parameter_set
                    .get("scan_target")
                    .and_then(Value::as_str)
                    .is_none()
            {
                let legacy_key = format!("cert:{}", finding.source_location);
                index.remove(&legacy_key);
                inventory[existing_idx].parameter_set["scan_target"] =
                    Value::from(scan_target.clone());
                index.insert(key.clone(), existing_idx);
            }
            // Host crypto, keystore and KMS keys are identified by where they
            // live, not by their content, so the key behind an identity can
            // change (a keystore alias reissued from RSA to EC). Refresh the
            // scanner-owned fields; user-set fields are left alone.
            if now >= inventory[existing_idx].last_seen_at
                && (key_data.asset_name.is_some()
                    || matches!(key_data.asset_type, AssetType::ProtocolEndpoint))
            {
                let raw_key = key_data.dedup_key.clone();
                let mut fresh = build_asset_from_finding(finding, key_data)?;
                if codebase {
                    set_occurrence(&mut fresh, &key, &scan_target, &raw_key);
                }
                refresh_scanner_fields(&mut inventory[existing_idx], fresh);
            } else if now >= inventory[existing_idx].last_seen_at
                && finding.evidence["kind"] == "tls_certificate"
            {
                let fresh = build_asset_from_finding(finding, key_data)?;
                reclassify_certificate(&mut inventory[existing_idx], fresh);
            }
            inventory[existing_idx].last_seen_at = inventory[existing_idx].last_seen_at.max(now);
            finding.crypto_asset_id = Some(inventory[existing_idx].id);
            continue;
        }

        let raw_key = key_data.dedup_key.clone();
        let mut asset = build_asset_from_finding(finding, key_data)?;
        if codebase {
            set_occurrence(&mut asset, &key, &scan_target, &raw_key);
        } else if raw_key.starts_with("cert:unresolved:") {
            asset.parameter_set["scan_target"] = Value::from(scan_target.clone());
        }
        asset.first_seen_at = now;
        asset.last_seen_at = now;
        finding.crypto_asset_id = Some(asset.id);
        let new_key = asset_dedup_key(&asset, None);
        inventory.push(asset);
        index.insert(new_key, inventory.len() - 1);
    }

    Ok(inventory)
}

/// What tells a code asset apart from the same one in another scan target.
fn set_occurrence(asset: &mut CryptoAsset, key: &str, scan_target: &str, local_key: &str) {
    asset.parameter_set["occurrence_key"] = Value::from(key);
    asset.parameter_set["scan_target"] = Value::from(scan_target);
    asset.parameter_set["local_key"] = Value::from(local_key);
}

/// Copy the fields a scanner owns from a freshly built asset. Keeps the id,
/// first_seen_at and every user-set field (description, system_id,
/// data_classification, data_retention_horizon_year, migration_difficulty,
/// migration_status, target_milestone, tags, notes).
fn refresh_scanner_fields(existing: &mut CryptoAsset, fresh: CryptoAsset) {
    existing.algorithm_name = fresh.algorithm_name;
    existing.algorithm_oid = fresh.algorithm_oid;
    existing.primitive = fresh.primitive;
    existing.parameter_set = fresh.parameter_set;
    existing.pqc_status = fresh.pqc_status;
    existing.quantum_vulnerable = fresh.quantum_vulnerable;
    existing.name = fresh.name;
}

/// The same certificate can have been recorded by an older version that did not
/// know its key size or algorithm. Its bytes cannot have changed, so only the
/// classification is updated and missing details filled in; the name and target
/// stay with the place it was first seen.
fn reclassify_certificate(existing: &mut CryptoAsset, fresh: CryptoAsset) {
    existing.algorithm_name = fresh.algorithm_name;
    existing.primitive = fresh.primitive;
    existing.pqc_status = fresh.pqc_status;
    existing.quantum_vulnerable = fresh.quantum_vulnerable;
    if let (Some(old), Value::Object(new)) =
        (existing.parameter_set.as_object_mut(), fresh.parameter_set)
    {
        for (k, v) in new {
            old.entry(k).or_insert(v);
        }
    }
}

struct FindingKey {
    dedup_key: String,
    asset_type: AssetType,
    algorithm_name: String,
    pqc_status: PqcStatus,
    primitive: Option<Primitive>,
    key_size_bits: Option<u64>,
    source_root: String,
    library_name: Option<String>,
    /// Display name supplied by the scanner (host crypto kinds).
    asset_name: Option<String>,
    /// Computed SHA-256 fingerprint for `cert_or_keystore_file` findings.
    computed_fingerprint: Option<String>,
}

fn parse_primitive(s: &str) -> Option<Primitive> {
    match s {
        "block_cipher" => Some(Primitive::BlockCipher),
        "stream_cipher" => Some(Primitive::StreamCipher),
        "hash" => Some(Primitive::Hash),
        "signature" => Some(Primitive::Signature),
        "key_agreement" => Some(Primitive::KeyAgreement),
        "kem" => Some(Primitive::Kem),
        "pke" => Some(Primitive::Pke),
        "mac" => Some(Primitive::Mac),
        "drbg" => Some(Primitive::Drbg),
        _ => None,
    }
}

fn parse_pqc_status(v: &Value) -> PqcStatus {
    match v.as_str() {
        Some("vulnerable") => PqcStatus::Vulnerable,
        Some("hybrid") => PqcStatus::Hybrid,
        Some("resistant") => PqcStatus::Resistant,
        Some("symmetric_ok") => PqcStatus::SymmetricOk,
        _ => PqcStatus::Unknown,
    }
}

fn source_root_of(source_location: &str) -> String {
    // Strip line number suffix, then take the first path component as the root,
    // so duplicates of the same algorithm across the same module collapse.
    let path_only = source_location
        .rsplit_once(':')
        .map(|(p, _)| p)
        .unwrap_or(source_location);
    let comp = std::path::Path::new(path_only)
        .components()
        .next()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .unwrap_or_else(|| path_only.to_string());
    comp
}

fn finding_dedup_key(finding: &Finding, scan_target: &str) -> Result<FindingKey> {
    let kind = finding
        .evidence
        .get("kind")
        .and_then(|v| v.as_str())
        .unwrap_or("");

    let source_root = source_root_of(&finding.source_location);

    if let Some(asset_type) = crate::scanners::host_crypto_asset_type(kind) {
        return Ok(host_crypto_finding_key(finding, kind, asset_type));
    }

    match kind {
        "cert_or_keystore_file" => {
            let fingerprint = finding
                .evidence
                .get("fingerprint_sha256")
                .and_then(Value::as_str)
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .map(str::to_ascii_lowercase);
            let identity = fingerprint.clone().unwrap_or_else(|| {
                format!("unresolved:{}:{}", scan_target, finding.source_location)
            });
            Ok(FindingKey {
                dedup_key: format!("cert:{}", identity),
                asset_type: AssetType::Certificate,
                algorithm_name: "x509".to_string(),
                pqc_status: PqcStatus::Unknown,
                primitive: None,
                key_size_bits: None,
                source_root,
                library_name: None,
                asset_name: None,
                computed_fingerprint: fingerprint,
            })
        }
        "algorithm_match" => {
            let algo = finding
                .evidence
                .get("algorithm_name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let pqc = parse_pqc_status(finding.evidence.get("pqc_status").unwrap_or(&Value::Null));
            let params = finding
                .evidence
                .get("parameter_set")
                .cloned()
                .unwrap_or(Value::Object(serde_json::Map::new()));
            let primitive = params
                .get("primitive")
                .and_then(|v| v.as_str())
                .and_then(parse_primitive);
            let key_size_bits = params.get("key_size_bits").and_then(|v| v.as_u64());

            let dedup_key = format!(
                "algo:{}:{}:{}",
                algo.to_ascii_lowercase(),
                key_size_bits
                    .map(|b| b.to_string())
                    .unwrap_or_else(|| "_".to_string()),
                source_root
            );
            let setting = params["kind"] == KIND_TLS_SETTING;
            Ok(FindingKey {
                dedup_key,
                asset_type: if setting {
                    AssetType::ProtocolEndpoint
                } else {
                    AssetType::Algorithm
                },
                asset_name: setting.then(|| algo.clone()),
                algorithm_name: algo,
                pqc_status: pqc,
                primitive,
                key_size_bits,
                source_root,
                library_name: None,
                computed_fingerprint: None,
            })
        }
        "library_import" => {
            let lib = finding
                .evidence
                .get("library_name")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let dedup_key = format!("lib:{}:{}", lib.to_ascii_lowercase(), source_root);
            Ok(FindingKey {
                dedup_key,
                asset_type: AssetType::LibraryDependency,
                algorithm_name: lib.clone(),
                pqc_status: PqcStatus::Unknown,
                primitive: None,
                key_size_bits: None,
                source_root,
                library_name: Some(lib),
                asset_name: None,
                computed_fingerprint: None,
            })
        }
        "library_version" => {
            let evidence = &finding.evidence;
            let text = |v: &Value| v.as_str().unwrap_or("unknown").to_string();
            let params = &evidence["parameter_set"];
            // Each file has its own entry. The version is left out, so that an
            // upgrade updates the entry instead of replacing it.
            let file = finding
                .source_location
                .rsplit_once(':')
                .map_or(finding.source_location.as_str(), |(file, _)| file);
            Ok(FindingKey {
                dedup_key: format!(
                    "dep:{}:{}:{}",
                    text(&params["ecosystem"]),
                    text(&params["package"]).to_ascii_lowercase(),
                    file.replace('\\', "/")
                ),
                asset_type: AssetType::LibraryDependency,
                algorithm_name: text(&evidence["algorithm_name"]),
                pqc_status: parse_pqc_status(&evidence["pqc_status"]),
                primitive: None,
                key_size_bits: None,
                source_root,
                library_name: None,
                asset_name: Some(text(&evidence["asset_name"])),
                computed_fingerprint: None,
            })
        }
        "tls_certificate" => {
            let fp = finding
                .evidence
                .get("fingerprint_sha256")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let pqc_status =
                parse_pqc_status(finding.evidence.get("pqc_status").unwrap_or(&Value::Null));
            let mut algorithm_name = finding
                .evidence
                .get("signature_algorithm")
                .and_then(|v| v.as_str())
                .unwrap_or("x509")
                .to_string();
            // A classical key under a post-quantum signature: name the weak
            // half, so scoring and guidance see what has to be replaced.
            if pqc_status == PqcStatus::Vulnerable && crate::scanners::is_pqc_name(&algorithm_name)
            {
                algorithm_name = crate::scanners::classify_public_key_with_curve(
                    finding.evidence["public_key_algorithm"]
                        .as_str()
                        .unwrap_or("unknown"),
                    finding.evidence["public_key_bits"].as_u64(),
                    finding.evidence["public_key_curve"].as_str(),
                )
                .0;
            }
            Ok(FindingKey {
                dedup_key: format!("cert:{}", fp),
                asset_type: AssetType::Certificate,
                algorithm_name,
                pqc_status,
                primitive: Some(Primitive::Signature),
                key_size_bits: finding
                    .evidence
                    .get("public_key_bits")
                    .and_then(|v| v.as_u64()),
                source_root,
                library_name: None,
                asset_name: None,
                computed_fingerprint: None,
            })
        }
        "tls_endpoint" => {
            let suite = finding
                .evidence
                .get("cipher_suite")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            Ok(FindingKey {
                dedup_key: format!("tls_endpoint:{}:{}", finding.source_location, suite),
                asset_type: AssetType::ProtocolEndpoint,
                algorithm_name: suite.to_string(),
                pqc_status: crate::scanners::tls::group_pqc_status(
                    finding.evidence["negotiated_group_codepoint"]
                        .as_u64()
                        .and_then(|v| u16::try_from(v).ok()),
                ),
                primitive: None,
                key_size_bits: None,
                source_root: source_root.clone(),
                library_name: None,
                asset_name: None,
                computed_fingerprint: None,
            })
        }
        "tls_supported_group" => {
            let group = finding
                .evidence
                .get("group")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown");
            Ok(FindingKey {
                dedup_key: format!("tls_group:{}:{}", finding.source_location, group),
                asset_type: AssetType::ProtocolEndpoint,
                algorithm_name: group.to_string(),
                pqc_status: parse_pqc_status(
                    finding.evidence.get("pqc_status").unwrap_or(&Value::Null),
                ),
                primitive: Some(Primitive::Kem),
                key_size_bits: None,
                source_root: source_root.clone(),
                library_name: None,
                asset_name: None,
                computed_fingerprint: None,
            })
        }
        _ => Ok(FindingKey {
            dedup_key: format!("other:{}", finding.source_location),
            asset_type: AssetType::Algorithm,
            algorithm_name: "unknown".to_string(),
            pqc_status: PqcStatus::Unknown,
            primitive: None,
            key_size_bits: None,
            source_root,
            library_name: None,
            asset_name: None,
            computed_fingerprint: None,
        }),
    }
}

/// Host crypto, keystore and KMS findings carry everything in
/// `evidence.parameter_set`; the key is computed from those same fields so it
/// matches `asset_dedup_key` on the stored asset.
fn host_crypto_finding_key(finding: &Finding, kind: &str, asset_type: AssetType) -> FindingKey {
    let ev = &finding.evidence;
    let params = ev
        .get("parameter_set")
        .cloned()
        .unwrap_or(Value::Object(serde_json::Map::new()));
    let algorithm_name = ev
        .get("algorithm_name")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let dedup_key = crate::scanners::host_crypto_dedup_key(kind, &algorithm_name, &params)
        .unwrap_or_else(|| format!("other:{}", finding.source_location));
    FindingKey {
        dedup_key,
        asset_type,
        pqc_status: parse_pqc_status(ev.get("pqc_status").unwrap_or(&Value::Null)),
        primitive: params
            .get("primitive")
            .and_then(|v| v.as_str())
            .and_then(parse_primitive),
        key_size_bits: params.get("key_size_bits").and_then(|v| v.as_u64()),
        source_root: params
            .get("host")
            .and_then(|v| v.as_str())
            .unwrap_or("_")
            .to_string(),
        library_name: None,
        asset_name: ev
            .get("asset_name")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        algorithm_name,
        computed_fingerprint: None,
    }
}

pub(crate) fn occurrence_key(target: &str, key: &str) -> String {
    format!("codebase:{}:{}:{}", target.len(), target, key)
}

pub(crate) fn asset_dedup_key(asset: &CryptoAsset, source_root_override: Option<&str>) -> String {
    if let Some(key) = asset
        .parameter_set
        .get("occurrence_key")
        .and_then(Value::as_str)
    {
        return key.to_string();
    }
    if let Some(key) = asset
        .parameter_set
        .get("kind")
        .and_then(|v| v.as_str())
        .and_then(|kind| {
            crate::scanners::host_crypto_dedup_key(
                kind,
                &asset.algorithm_name,
                &asset.parameter_set,
            )
        })
    {
        return key;
    }
    let key_size = asset
        .parameter_set
        .get("key_size_bits")
        .and_then(|v| v.as_u64());
    let root = source_root_override
        .map(str::to_string)
        .or_else(|| {
            asset
                .parameter_set
                .get("source_root")
                .and_then(|v| v.as_str())
                .map(str::to_string)
        })
        .unwrap_or_else(|| "_".to_string());

    match asset.asset_type {
        AssetType::Algorithm => format!(
            "algo:{}:{}:{}",
            asset.algorithm_name.to_ascii_lowercase(),
            key_size
                .map(|b| b.to_string())
                .unwrap_or_else(|| "_".to_string()),
            root
        ),
        AssetType::Certificate => {
            if let Some(fp) = asset
                .parameter_set
                .get("fingerprint_sha256")
                .and_then(|v| v.as_str())
            {
                format!("cert:{}", fp)
            } else if let Some(target) = asset
                .parameter_set
                .get("scan_target")
                .and_then(|v| v.as_str())
            {
                format!("cert:unresolved:{}:{}", target, asset.name)
            } else {
                format!("cert:{}", asset.name)
            }
        }
        AssetType::LibraryDependency => {
            format!("lib:{}:{}", asset.algorithm_name.to_ascii_lowercase(), root)
        }
        AssetType::ProtocolEndpoint => {
            let kind = if asset.parameter_set.get("kind").and_then(|v| v.as_str())
                == Some("tls_supported_group")
            {
                "tls_group"
            } else {
                "tls_endpoint"
            };
            format!(
                "{}:{}:{}",
                kind,
                asset
                    .parameter_set
                    .get("target")
                    .and_then(|v| v.as_str())
                    .unwrap_or(&asset.name),
                asset.algorithm_name
            )
        }
        AssetType::Key => format!("key:{}", asset.name),
    }
}

fn migration_difficulty_for(asset_type: AssetType, pqc_status: PqcStatus) -> MigrationDifficulty {
    match (asset_type, pqc_status) {
        (AssetType::Certificate, _) => MigrationDifficulty::Medium,
        (AssetType::Key, _) => MigrationDifficulty::Medium,
        (AssetType::LibraryDependency, _) => MigrationDifficulty::Low,
        (AssetType::ProtocolEndpoint, _) => MigrationDifficulty::Medium,
        (AssetType::Algorithm, PqcStatus::SymmetricOk) => MigrationDifficulty::Trivial,
        (AssetType::Algorithm, PqcStatus::Resistant) => MigrationDifficulty::Trivial,
        (AssetType::Algorithm, _) => MigrationDifficulty::Medium,
    }
}

fn build_asset_from_finding(finding: &Finding, key: FindingKey) -> Result<CryptoAsset> {
    let now = OffsetDateTime::now_utc();
    let quantum_vulnerable = matches!(
        key.pqc_status,
        PqcStatus::Vulnerable | PqcStatus::Unknown | PqcStatus::Hybrid
    );
    let mig_diff = migration_difficulty_for(key.asset_type, key.pqc_status);
    let display_name = match key.asset_type {
        _ if key.asset_name.is_some() => key.asset_name.clone().unwrap_or_default(),
        AssetType::LibraryDependency => key
            .library_name
            .clone()
            .unwrap_or_else(|| key.algorithm_name.clone()),
        AssetType::Certificate => finding.source_location.clone(),
        AssetType::ProtocolEndpoint => format!("{}@{}", key.algorithm_name, key.source_root),
        _ => key.algorithm_name.clone(),
    };

    let mut params = serde_json::Map::new();
    if let Some(b) = key.key_size_bits {
        params.insert("key_size_bits".to_string(), Value::from(b));
    }
    // Host crypto findings already carry `primitive` in snake_case; the older
    // kinds keep their existing spelling (pinned by the PowerShell port).
    if let Some(p) = key.primitive.filter(|_| key.asset_name.is_none()) {
        params.insert(
            "primitive".to_string(),
            Value::from(format!("{:?}", p).to_ascii_lowercase()),
        );
    }
    params.insert(
        "source_root".to_string(),
        Value::from(key.source_root.clone()),
    );
    if let Some(extra) = finding
        .evidence
        .get("parameter_set")
        .and_then(|v| v.as_object())
    {
        for (k, v) in extra.iter() {
            if !matches!(k.as_str(), "occurrence_key" | "scan_target" | "local_key") {
                params.entry(k.clone()).or_insert_with(|| v.clone());
            }
        }
    }
    if let Some(target) = finding.evidence.get("target").and_then(|v| v.as_str()) {
        params.insert("target".to_string(), Value::from(target.to_string()));
    }
    let fingerprint = if finding.evidence["kind"] == "cert_or_keystore_file" {
        key.computed_fingerprint.as_deref()
    } else {
        finding.evidence["fingerprint_sha256"].as_str()
    };
    if let Some(fp) = fingerprint {
        params.insert(
            "fingerprint_sha256".to_string(),
            Value::from(fp.to_string()),
        );
    }
    // Preserve top-level TLS/certificate evidence fields needed for dedup
    // (`tls_supported_group`) and CBOM generation (`subject`, `issuer`,
    // `not_before_unix`, `not_after_unix`, `tls_version`).
    if let Some(kind) = finding.evidence.get("kind").and_then(|v| v.as_str()) {
        if kind == "tls_supported_group" {
            params
                .entry("kind".to_string())
                .or_insert_with(|| Value::from(kind.to_string()));
        }
    }
    for field in [
        "tls_version",
        "negotiated_group",
        "negotiated_group_codepoint",
        "pqc_probe",
        "classical_group",
        "hsts_present",
        "hsts_header",
        "subject",
        "issuer",
        "not_before_unix",
        "not_after_unix",
        "public_key_curve",
    ] {
        if let Some(v) = finding.evidence.get(field) {
            if !v.is_null() {
                params.entry(field.to_string()).or_insert_with(|| v.clone());
            }
        }
    }

    let mut asset = CryptoAsset::new(
        key.asset_type,
        key.algorithm_name,
        display_name,
        key.pqc_status,
        quantum_vulnerable,
        mig_diff,
    );
    asset.primitive = key.primitive;
    asset.parameter_set = Value::Object(params);
    asset.first_seen_at = now;
    asset.last_seen_at = now;
    Ok(asset)
}

/// Convenience: run dedup against the workspace inventory file and persist.
pub fn promote_into_workspace(
    scan: &mut Scan,
    ws: &crate::workspace::Workspace,
) -> Result<Vec<CryptoAsset>> {
    promote_into_workspace_for_system(scan, ws, None)
}

/// Run dedup against the workspace inventory, optionally linking unassigned
/// assets touched by `scan` to `system_id`, and persist atomically.
pub fn promote_into_workspace_for_system(
    scan: &mut Scan,
    ws: &crate::workspace::Workspace,
    system_id: Option<uuid::Uuid>,
) -> Result<Vec<CryptoAsset>> {
    crate::observations::commit(scan, ws, system_id, false)
}

// Helper for tests in other modules.
pub fn _path_to_string(p: &Path) -> String {
    p.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::finding::{Confidence, Finding, SourceType};
    use crate::model::scan::{Scan, ScanType};
    use serde_json::json;
    use uuid::Uuid;

    #[test]
    fn endpoint_safety_uses_negotiated_group_even_when_relay_claims_symmetric_ok() {
        for (group, expected, expected_min_score) in [
            (None, PqcStatus::Unknown, 7),
            (Some(29), PqcStatus::Vulnerable, 8),
            (Some(0x11eb), PqcStatus::Hybrid, 5),
            (Some(0x11ec), PqcStatus::Hybrid, 5),
            (Some(0x11ed), PqcStatus::Hybrid, 5),
            (Some(0x0202), PqcStatus::Resistant, 1),
            (Some(0xffff), PqcStatus::Unknown, 7),
        ] {
            let mut scan = Scan::new("endpoint".into(), ScanType::TlsEndpoint, "test:443".into());
            scan.findings.push(Finding::new(
                scan.id,
                SourceType::Host,
                "test:443".into(),
                json!({
                    "kind":"tls_endpoint", "target":"test:443", "tls_version":"TLS1.3",
                    "cipher_suite":"TLS13_AES_128_GCM_SHA256", "pqc_status":"symmetric_ok",
                    "negotiated_group_codepoint":group
                }),
                Confidence::High,
            ));
            let inventory = promote_findings(&mut scan, vec![]).unwrap();
            assert_eq!(inventory[0].pqc_status, expected);
            if expected == PqcStatus::Resistant {
                assert_eq!(crate::scoring::algo_vuln_score(&inventory[0]), 1);
            } else {
                assert!(crate::scoring::algo_vuln_score(&inventory[0]) >= expected_min_score);
            }
        }
    }

    fn make_scan_with(findings: Vec<Finding>) -> Scan {
        let mut s = Scan::new("t".into(), ScanType::Codebase, "x".into());
        s.findings = findings;
        s
    }

    fn algo_finding(
        scan_id: Uuid,
        algo: &str,
        status: &str,
        src: &str,
        bits: Option<u64>,
    ) -> Finding {
        let mut params = serde_json::Map::new();
        if let Some(b) = bits {
            params.insert("key_size_bits".into(), json!(b));
        }
        let ev = json!({
            "kind": "algorithm_match",
            "algorithm_name": algo,
            "pqc_status": status,
            "parameter_set": params,
        });
        Finding::new(scan_id, SourceType::File, src.into(), ev, Confidence::High)
    }

    #[test]
    fn first_run_creates_inventory_entries() {
        let mut scan = make_scan_with(vec![]);
        let scan_id = scan.id;
        scan.findings = vec![
            algo_finding(scan_id, "MD5", "vulnerable", "src/a.rs:10", None),
            algo_finding(scan_id, "AES-256", "symmetric_ok", "src/b.rs:5", Some(256)),
        ];
        let inv = promote_findings(&mut scan, vec![]).unwrap();
        assert_eq!(inv.len(), 2);
        assert!(scan.findings.iter().all(|f| f.crypto_asset_id.is_some()));
    }

    #[test]
    fn second_run_does_not_duplicate() {
        let mut scan1 = make_scan_with(vec![]);
        let sid = scan1.id;
        scan1.findings = vec![algo_finding(
            sid,
            "RSA",
            "vulnerable",
            "src/a.rs:1",
            Some(2048),
        )];
        let inv = promote_findings(&mut scan1, vec![]).unwrap();
        assert_eq!(inv.len(), 1);

        let mut scan2 = make_scan_with(vec![]);
        let sid2 = scan2.id;
        scan2.findings = vec![algo_finding(
            sid2,
            "RSA",
            "vulnerable",
            "src/a.rs:1",
            Some(2048),
        )];
        let inv2 = promote_findings(&mut scan2, inv).unwrap();
        assert_eq!(inv2.len(), 1, "second run should not add a duplicate");
    }

    #[test]
    fn rescan_reclassifies_a_certificate_recorded_without_its_key_size() {
        let scan = |evidence: Value| {
            let mut s = Scan::new("c".into(), ScanType::CertificateStore, "x".into());
            s.findings = vec![Finding::new(
                s.id,
                SourceType::CertSubject,
                "b.pem|CN=b".into(),
                evidence,
                Confidence::High,
            )];
            s
        };
        let mut evidence = json!({
            "kind": "tls_certificate", "target": "b.pem", "fingerprint_sha256": "ab",
            "signature_algorithm": "sha256WithRSAEncryption", "pqc_status": "vulnerable"
        });
        let mut inv = promote_findings(&mut scan(evidence.clone()), vec![]).unwrap();
        inv[0].name = "a.pem|CN=b".into();
        inv[0].notes = Some("mine".into());
        assert!(crate::scoring::algo_vuln_score(&inv[0]) < 10);
        evidence["public_key_bits"] = json!(1024);
        let inv = promote_findings(&mut scan(evidence), inv).unwrap();
        assert_eq!(inv.len(), 1);
        assert_eq!(crate::scoring::algo_vuln_score(&inv[0]), 10);
        assert_eq!(inv[0].name, "a.pem|CN=b");
        assert_eq!(inv[0].notes.as_deref(), Some("mine"));
    }

    #[test]
    fn user_set_fields_preserved_on_rescan() {
        let mut scan1 = make_scan_with(vec![]);
        let sid = scan1.id;
        scan1.findings = vec![algo_finding(
            sid,
            "RSA",
            "vulnerable",
            "src/a.rs:1",
            Some(2048),
        )];
        let mut inv = promote_findings(&mut scan1, vec![]).unwrap();
        // User annotates.
        inv[0].notes = Some("Owned by Payments team".into());
        inv[0].migration_status = crate::model::asset::MigrationStatus::InProgress;

        let mut scan2 = make_scan_with(vec![]);
        let sid2 = scan2.id;
        scan2.findings = vec![algo_finding(
            sid2,
            "RSA",
            "vulnerable",
            "src/a.rs:1",
            Some(2048),
        )];
        let inv2 = promote_findings(&mut scan2, inv).unwrap();
        assert_eq!(inv2.len(), 1);
        assert_eq!(inv2[0].notes.as_deref(), Some("Owned by Payments team"));
        assert!(matches!(
            inv2[0].migration_status,
            crate::model::asset::MigrationStatus::InProgress
        ));
    }
}
