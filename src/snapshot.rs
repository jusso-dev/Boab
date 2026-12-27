//! Point-in-time inventory snapshots, integrity verification, and diffing.
//!
//! Snapshots store a canonical, SHA-256 checksummed view of the scored
//! inventory under `.boab/snapshots/<label>.json`. `boab diff` compares any two
//! snapshots, native JSON reports, or a baseline against the live workspace so
//! teams can track PQC remediation over time and gate regressions in CI.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::dedup;
use crate::model::asset::{AssetType, CryptoAsset, MigrationStatus, PqcStatus};
use crate::model::score::RiskScore;
use crate::model::system::System;
use crate::scoring;
use crate::storage;
use crate::workspace::Workspace;

/// Maximum snapshot or report JSON size read from disk (64 MiB).
const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotSummary {
    pub total_assets: usize,
    pub vulnerable: usize,
    pub unknown: usize,
    pub hybrid: usize,
    pub resistant: usize,
    pub symmetric_ok: usize,
    pub tier_1: usize,
    pub tier_2: usize,
    pub tier_3: usize,
    pub tier_4: usize,
    pub classically_broken: usize,
    pub unassigned_assets: usize,
    pub migrated: usize,
    pub in_progress: usize,
    pub planned: usize,
    pub not_started: usize,
    pub posture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coverage: Option<storage::Coverage>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SnapshotAsset {
    pub dedup_key: String,
    pub id: Uuid,
    pub name: String,
    pub asset_type: AssetType,
    pub algorithm_name: String,
    pub pqc_status: PqcStatus,
    pub migration_status: MigrationStatus,
    pub system_name: Option<String>,
    pub priority: f32,
    pub triage_tier: u8,
    pub algorithm_vulnerability: u8,
    /// Outcome of the post-quantum TLS probe, when the endpoint was probed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pqc_probe: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub schema_version: u32,
    pub label: String,
    #[serde(with = "time::serde::rfc3339")]
    pub created_at: OffsetDateTime,
    pub tool_version: String,
    pub content_sha256: String,
    pub summary: SnapshotSummary,
    pub systems: Vec<System>,
    pub assets: Vec<SnapshotAsset>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AssetChange {
    pub dedup_key: String,
    pub name: String,
    pub algorithm_name: String,
    pub from_pqc_status: PqcStatus,
    pub to_pqc_status: PqcStatus,
    pub from_tier: u8,
    pub to_tier: u8,
    pub from_migration_status: MigrationStatus,
    pub to_migration_status: MigrationStatus,
    pub from_priority: f32,
    pub to_priority: f32,
    pub regression: bool,
    /// The endpoint looks worse only because its post-quantum probe was not repeated.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub probe_missing: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct SummaryDelta {
    pub total_assets: isize,
    pub vulnerable: isize,
    pub unknown: isize,
    pub hybrid: isize,
    pub resistant: isize,
    pub symmetric_ok: isize,
    pub tier_1: isize,
    pub tier_2: isize,
    pub tier_3: isize,
    pub tier_4: isize,
    pub classically_broken: isize,
    pub migrated: isize,
}

#[derive(Debug, Clone, Serialize)]
pub struct SnapshotDiff {
    pub from_label: String,
    pub to_label: String,
    pub from_posture: String,
    pub to_posture: String,
    pub summary_delta: SummaryDelta,
    pub added: Vec<SnapshotAsset>,
    pub removed: Vec<SnapshotAsset>,
    pub changed: Vec<AssetChange>,
    pub regression_count: usize,
}

/// Validate a snapshot label so it can safely be used as a file name inside
/// `.boab/snapshots/` without any path traversal.
pub fn validate_label(label: &str) -> Result<()> {
    if label.is_empty() || label.len() > 80 {
        bail!("snapshot label must be 1 to 80 characters");
    }
    if label.starts_with('.') || label.contains("..") {
        bail!("snapshot label must not start with '.' or contain '..'");
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        bail!("snapshot label may only contain ASCII letters, digits, '-', '_' and '.'");
    }
    Ok(())
}

/// Default UTC timestamp label safe on POSIX and Windows filesystems.
pub fn default_label(now: OffsetDateTime) -> String {
    format!(
        "{:04}{:02}{:02}-{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

pub fn posture_for(
    total: usize,
    vulnerable: usize,
    unknown: usize,
    tier_1: usize,
    tier_2: usize,
) -> &'static str {
    let exposed = vulnerable + unknown;
    let exposed_pct = if total == 0 {
        0.0
    } else {
        (exposed as f32) * 100.0 / (total as f32)
    };
    if tier_1 > 0 {
        "critical"
    } else if tier_2 > 0 || (total > 0 && exposed_pct >= 50.0) {
        "high"
    } else if exposed > 0 {
        "moderate"
    } else {
        "low"
    }
}

pub fn summarize_scored(
    scored: &[(CryptoAsset, RiskScore)],
    systems: &[System],
) -> SnapshotSummary {
    let mut vulnerable = 0usize;
    let mut unknown = 0usize;
    let mut hybrid = 0usize;
    let mut resistant = 0usize;
    let mut symmetric_ok = 0usize;
    let mut tier_1 = 0usize;
    let mut tier_2 = 0usize;
    let mut tier_3 = 0usize;
    let mut tier_4 = 0usize;
    let mut classically_broken = 0usize;
    let mut unassigned_assets = 0usize;
    let mut migrated = 0usize;
    let mut in_progress = 0usize;
    let mut planned = 0usize;
    let mut not_started = 0usize;

    for (asset, score) in scored {
        match asset.pqc_status {
            PqcStatus::Vulnerable => vulnerable += 1,
            PqcStatus::Unknown => unknown += 1,
            PqcStatus::Hybrid => hybrid += 1,
            PqcStatus::Resistant => resistant += 1,
            PqcStatus::SymmetricOk => symmetric_ok += 1,
        }
        match score.triage_tier {
            1 => tier_1 += 1,
            2 => tier_2 += 1,
            3 => tier_3 += 1,
            _ => tier_4 += 1,
        }
        if score.algorithm_vulnerability >= scoring::CLASSICALLY_BROKEN {
            classically_broken += 1;
        }
        let linked = asset
            .system_id
            .and_then(|id| systems.iter().find(|s| s.id == id))
            .is_some();
        if !linked {
            unassigned_assets += 1;
        }
        match asset.migration_status {
            MigrationStatus::Migrated => migrated += 1,
            MigrationStatus::InProgress => in_progress += 1,
            MigrationStatus::Planned => planned += 1,
            MigrationStatus::NotStarted => not_started += 1,
            MigrationStatus::NotApplicable => {}
        }
    }

    let total_assets = scored.len();
    let posture = posture_for(total_assets, vulnerable, unknown, tier_1, tier_2).to_string();

    SnapshotSummary {
        total_assets,
        vulnerable,
        unknown,
        hybrid,
        resistant,
        symmetric_ok,
        tier_1,
        tier_2,
        tier_3,
        tier_4,
        classically_broken,
        unassigned_assets,
        migrated,
        in_progress,
        planned,
        not_started,
        posture,
        coverage: None,
    }
}

pub(crate) fn apply_coverage(summary: &mut SnapshotSummary, coverage: storage::Coverage) {
    if coverage.label() != "assessed" {
        summary.posture = coverage.label().into();
    }
    summary.coverage = Some(coverage);
}

fn compute_digest(
    summary: &SnapshotSummary,
    systems: &[System],
    assets: &[SnapshotAsset],
) -> Result<String> {
    let bytes = serde_json::to_vec(&(summary, systems, assets))
        .context("serialise canonical snapshot payload for hashing")?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}

pub(crate) fn local_collector(ws: &Workspace) -> Result<Option<Uuid>> {
    let path = ws.dir().join("collector-id.json");
    if path.try_exists()? {
        Ok(Some(storage::read_json(&path)?))
    } else {
        Ok(None)
    }
}

pub(crate) fn snapshot_key(asset: &CryptoAsset, ws: &Workspace, collector: Option<Uuid>) -> String {
    if let (Some(target), Some(local)) = (
        asset.parameter_set["scan_target"].as_str(),
        asset.parameter_set["local_key"].as_str(),
    ) {
        let stored = asset.parameter_set["occurrence_key"].as_str();
        let legacy = dedup::occurrence_key(target, local);
        let owned = stored == Some(&legacy)
            || collector.is_some_and(|id| {
                stored == Some(&dedup::occurrence_key(&format!("{id}/{target}"), local))
            });
        if let Some(relative) = Path::new(target)
            .strip_prefix(ws.root())
            .ok()
            .filter(|_| owned)
        {
            return dedup::occurrence_key(
                &format!("./{}", relative.display()).replace('\\', "/"),
                local,
            );
        }
    }
    dedup::asset_dedup_key(asset, None)
}

/// Build an in-memory snapshot of the current workspace without writing to disk.
pub fn build_live(ws: &Workspace, label: String) -> Result<Snapshot> {
    let weights = crate::config::load_scoring(ws)?;
    let systems = storage::load_systems(ws)?;
    let inventory = storage::load_inventory(ws)?;
    let now = OffsetDateTime::now_utc();

    let scored: Vec<(CryptoAsset, RiskScore)> = inventory
        .into_iter()
        .map(|a| {
            let sys = a
                .system_id
                .and_then(|id| systems.iter().find(|s| s.id == id));
            let score = scoring::score_asset_with_weights(&a, sys, now, &weights);
            (a, score)
        })
        .collect();

    let mut summary = summarize_scored(&scored, &systems);
    apply_coverage(
        &mut summary,
        storage::coverage(ws, &storage::list_scan_summaries(ws)?)?,
    );
    let collector = local_collector(ws)?;
    let mut assets: Vec<SnapshotAsset> = scored
        .into_iter()
        .map(|(a, s)| {
            let system_name = a
                .system_id
                .and_then(|id| systems.iter().find(|sys| sys.id == id))
                .map(|sys| sys.name.clone());
            let dedup_key = snapshot_key(&a, ws, collector);
            let pqc_probe = pqc_probe_of(&a);
            SnapshotAsset {
                dedup_key,
                id: a.id,
                name: a.name,
                asset_type: a.asset_type,
                algorithm_name: a.algorithm_name,
                pqc_status: a.pqc_status,
                migration_status: a.migration_status,
                system_name,
                priority: s.priority,
                triage_tier: s.triage_tier,
                algorithm_vulnerability: s.algorithm_vulnerability,
                pqc_probe,
            }
        })
        .collect();
    assets.sort_by(|a, b| a.dedup_key.cmp(&b.dedup_key).then(a.id.cmp(&b.id)));

    let content_sha256 = compute_digest(&summary, &systems, &assets)?;
    Ok(Snapshot {
        schema_version: 2,
        label,
        created_at: now,
        tool_version: env!("CARGO_PKG_VERSION").to_string(),
        content_sha256,
        summary,
        systems,
        assets,
    })
}

/// Save a snapshot to `.boab/snapshots/<label>.json` (and optionally also copy
/// to `output`).
pub fn save(
    ws: &Workspace,
    label: Option<&str>,
    output: Option<&Path>,
) -> Result<(Snapshot, PathBuf)> {
    let now = OffsetDateTime::now_utc();
    let label = match label {
        Some(l) => {
            validate_label(l)?;
            l.to_string()
        }
        None => default_label(now),
    };
    let snap = build_live(ws, label.clone())?;
    let path = ws.snapshots_dir().join(format!("{}.json", label));
    storage::write_json(&path, &snap)?;
    if let Some(extra) = output {
        storage::write_json(extra, &snap)?;
    }
    Ok((snap, path))
}

/// Verify the embedded SHA-256 content digest of a snapshot.
pub fn verify(snap: &Snapshot) -> Result<bool> {
    if !matches!(snap.schema_version, 1 | 2) {
        bail!("unsupported snapshot schema {}", snap.schema_version);
    }
    let expected = compute_digest(&snap.summary, &snap.systems, &snap.assets)?;
    Ok(expected.eq_ignore_ascii_case(&snap.content_sha256))
}

pub(crate) fn paths(ws: &Workspace) -> Result<Vec<PathBuf>> {
    let dir = ws.snapshots_dir();
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) == Some("json") {
            out.push(path);
        }
    }
    Ok(out)
}

/// List all saved snapshots, oldest first.
pub fn list(ws: &Workspace) -> Result<Vec<(PathBuf, Snapshot)>> {
    let mut out = Vec::new();
    for path in paths(ws)? {
        // One unreadable file (for example one saved by an older .NET edition)
        // must not hide the others.
        match load_snapshot_file(&path) {
            Ok(snap) => out.push((path, snap)),
            Err(e) => tracing::warn!("skipped snapshot: {e:#}"),
        }
    }
    out.sort_by_key(|(_, s)| s.created_at);
    Ok(out)
}

fn read_bounded(path: &Path) -> Result<Vec<u8>> {
    storage::read_bytes_bounded(path, MAX_SNAPSHOT_BYTES)
}

pub fn load_snapshot_file(path: &Path) -> Result<Snapshot> {
    let bytes = read_bounded(path)?;
    serde_json::from_slice(&bytes)
        .with_context(|| format!("parse snapshot JSON from {}", path.display()))
}

/// Resolve a snapshot label or file path (supporting both Boab snapshots and
/// native Boab JSON reports) into a `Snapshot`.
pub fn resolve_path(ws: &Workspace, spec: &str) -> Result<PathBuf> {
    let as_path = Path::new(spec);
    let path = if as_path.is_file() {
        as_path.to_path_buf()
    } else {
        validate_label(spec).with_context(|| {
            format!(
                "'{}' is neither an existing file nor a valid snapshot label",
                spec
            )
        })?;
        let candidate = ws.snapshots_dir().join(format!("{}.json", spec));
        if !candidate.is_file() {
            return Err(anyhow!(
                "no snapshot named '{}' found in {}",
                spec,
                ws.snapshots_dir().display()
            ));
        }
        candidate
    };

    Ok(path)
}

pub fn load_for_diff(ws: &Workspace, spec: &str) -> Result<Snapshot> {
    let path = resolve_path(ws, spec)?;
    let bytes = read_bounded(&path)?;
    let raw: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse JSON from {}", path.display()))?;

    if raw.get("schema_version").is_some() && raw.get("content_sha256").is_some() {
        let snap: Snapshot = serde_json::from_value(raw)
            .with_context(|| format!("parse snapshot from {}", path.display()))?;
        if !verify(&snap)? {
            bail!("snapshot integrity check FAILED for {}", path.display());
        }
        return Ok(snap);
    }

    // Also accept native Boab JSON reports (`boab report --format json`).
    if raw.get("inventory").is_some() && raw.get("metadata").is_some() {
        return snapshot_from_native_report(&path, raw);
    }

    bail!(
        "{} is neither a Boab snapshot nor a native Boab JSON report",
        path.display()
    )
}

#[derive(Deserialize)]
struct NativeReportAsset {
    #[serde(flatten)]
    asset: CryptoAsset,
    risk_score: RiskScore,
    snapshot_key: Option<String>,
}

#[derive(Deserialize)]
struct NativeReportMeta {
    version: String,
    #[serde(with = "time::serde::rfc3339")]
    generated_at: OffsetDateTime,
}

#[derive(Deserialize)]
struct NativeReportShape {
    metadata: NativeReportMeta,
    coverage: Option<storage::Coverage>,
    #[serde(default)]
    systems: Vec<System>,
    #[serde(default)]
    inventory: Vec<NativeReportAsset>,
}

fn snapshot_from_native_report(path: &Path, raw: Value) -> Result<Snapshot> {
    let rep: NativeReportShape = serde_json::from_value(raw)
        .with_context(|| format!("parse native JSON report from {}", path.display()))?;
    let keys: BTreeMap<_, _> = rep
        .inventory
        .iter()
        .filter_map(|e| Some((e.asset.id, e.snapshot_key.clone()?)))
        .collect();
    let scored: Vec<(CryptoAsset, RiskScore)> = rep
        .inventory
        .into_iter()
        .map(|entry| (entry.asset, entry.risk_score))
        .collect();
    let mut summary = summarize_scored(&scored, &rep.systems);
    let schema_version = if rep.coverage.is_some() { 2 } else { 1 };
    if let Some(coverage) = rep.coverage {
        apply_coverage(&mut summary, coverage);
    }
    let mut assets: Vec<SnapshotAsset> = scored
        .into_iter()
        .map(|(a, s)| {
            let system_name = a
                .system_id
                .and_then(|id| rep.systems.iter().find(|sys| sys.id == id))
                .map(|sys| sys.name.clone());
            let pqc_probe = pqc_probe_of(&a);
            SnapshotAsset {
                dedup_key: keys
                    .get(&a.id)
                    .cloned()
                    .unwrap_or_else(|| dedup::asset_dedup_key(&a, None)),
                id: a.id,
                name: a.name,
                asset_type: a.asset_type,
                algorithm_name: a.algorithm_name,
                pqc_status: a.pqc_status,
                migration_status: a.migration_status,
                system_name,
                priority: s.priority,
                triage_tier: s.triage_tier,
                algorithm_vulnerability: s.algorithm_vulnerability,
                pqc_probe,
            }
        })
        .collect();
    assets.sort_by(|a, b| a.dedup_key.cmp(&b.dedup_key).then(a.id.cmp(&b.id)));
    let content_sha256 = compute_digest(&summary, &rep.systems, &assets)?;
    let label = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("report")
        .to_string();
    Ok(Snapshot {
        schema_version,
        label,
        created_at: rep.metadata.generated_at,
        tool_version: rep.metadata.version,
        content_sha256,
        summary,
        systems: rep.systems,
        assets,
    })
}

fn is_exposed(status: PqcStatus) -> bool {
    matches!(status, PqcStatus::Vulnerable | PqcStatus::Unknown)
}

fn pqc_probe_of(asset: &CryptoAsset) -> Option<String> {
    asset.parameter_set["pqc_probe"]
        .as_str()
        .map(str::to_string)
}

/// True when post-quantum support was proven before and the newer scan did not
/// check it (no probe, or no clear answer). Only a refusal shows it was removed.
fn probe_missing(from: &SnapshotAsset, to: &SnapshotAsset) -> bool {
    from.pqc_probe.as_deref() == Some("supported")
        && !matches!(to.pqc_probe.as_deref(), Some("supported" | "not_supported"))
}

fn asset_regressed(from: &SnapshotAsset, to: &SnapshotAsset) -> bool {
    // Tier 1 is highest urgency; a lower numeric tier means higher risk.
    let tier_worsened = to.triage_tier < from.triage_tier;
    let status_worsened = !is_exposed(from.pqc_status) && is_exposed(to.pqc_status);
    let newly_broken = from.algorithm_vulnerability < scoring::CLASSICALLY_BROKEN
        && to.algorithm_vulnerability >= scoring::CLASSICALLY_BROKEN;
    newly_broken || (!probe_missing(from, to) && (tier_worsened || status_worsened))
}

/// Compare two snapshots and classify additions, removals, changes, and regressions.
pub fn diff(from: &Snapshot, to: &Snapshot) -> SnapshotDiff {
    let from_map: BTreeMap<&str, &SnapshotAsset> = from
        .assets
        .iter()
        .map(|a| (a.dedup_key.as_str(), a))
        .collect();
    let to_map: BTreeMap<&str, &SnapshotAsset> = to
        .assets
        .iter()
        .map(|a| (a.dedup_key.as_str(), a))
        .collect();

    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut regression_count = 0usize;

    for (key, to_asset) in &to_map {
        match from_map.get(key) {
            None => {
                if is_exposed(to_asset.pqc_status)
                    || to_asset.algorithm_vulnerability >= scoring::CLASSICALLY_BROKEN
                {
                    regression_count += 1;
                }
                added.push((*to_asset).clone());
            }
            Some(from_asset) => {
                let modified = from_asset.pqc_status != to_asset.pqc_status
                    || from_asset.triage_tier != to_asset.triage_tier
                    || from_asset.migration_status != to_asset.migration_status
                    || (from_asset.priority - to_asset.priority).abs() >= 0.05;
                if modified {
                    let regression = asset_regressed(from_asset, to_asset);
                    if regression {
                        regression_count += 1;
                    }
                    changed.push(AssetChange {
                        dedup_key: (*key).to_string(),
                        name: to_asset.name.clone(),
                        algorithm_name: to_asset.algorithm_name.clone(),
                        from_pqc_status: from_asset.pqc_status,
                        to_pqc_status: to_asset.pqc_status,
                        from_tier: from_asset.triage_tier,
                        to_tier: to_asset.triage_tier,
                        from_migration_status: from_asset.migration_status,
                        to_migration_status: to_asset.migration_status,
                        from_priority: from_asset.priority,
                        to_priority: to_asset.priority,
                        regression,
                        probe_missing: probe_missing(from_asset, to_asset),
                    });
                }
            }
        }
    }

    for (key, from_asset) in &from_map {
        if !to_map.contains_key(key) {
            removed.push((*from_asset).clone());
        }
    }

    let delta = |a: usize, b: usize| b as isize - a as isize;
    let summary_delta = SummaryDelta {
        total_assets: delta(from.summary.total_assets, to.summary.total_assets),
        vulnerable: delta(from.summary.vulnerable, to.summary.vulnerable),
        unknown: delta(from.summary.unknown, to.summary.unknown),
        hybrid: delta(from.summary.hybrid, to.summary.hybrid),
        resistant: delta(from.summary.resistant, to.summary.resistant),
        symmetric_ok: delta(from.summary.symmetric_ok, to.summary.symmetric_ok),
        tier_1: delta(from.summary.tier_1, to.summary.tier_1),
        tier_2: delta(from.summary.tier_2, to.summary.tier_2),
        tier_3: delta(from.summary.tier_3, to.summary.tier_3),
        tier_4: delta(from.summary.tier_4, to.summary.tier_4),
        classically_broken: delta(
            from.summary.classically_broken,
            to.summary.classically_broken,
        ),
        migrated: delta(from.summary.migrated, to.summary.migrated),
    };

    SnapshotDiff {
        from_label: from.label.clone(),
        to_label: to.label.clone(),
        from_posture: from.summary.posture.clone(),
        to_posture: to.summary.posture.clone(),
        summary_delta,
        added,
        removed,
        changed,
        regression_count,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::asset::{AssetType, CryptoAsset, MigrationDifficulty, PqcStatus};
    use tempfile::TempDir;

    /// The .NET and PowerShell suites verify the same file. If this fails, snapshots
    /// people have already saved no longer verify.
    #[test]
    fn a_saved_snapshot_still_verifies() {
        let path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reports/snapshot.json");
        let snap = load_snapshot_file(&path).unwrap();
        assert!(verify(&snap).unwrap());
        assert_eq!(snap.assets.len(), snap.summary.total_assets);
    }

    #[test]
    fn unrepeated_post_quantum_probe_is_not_a_regression() {
        let dir = TempDir::new().unwrap();
        let (ws, _) = Workspace::init(dir.path(), false).unwrap();
        let mut endpoint = CryptoAsset::new(
            AssetType::ProtocolEndpoint,
            "TLS13_AES_256_GCM_SHA384".into(),
            "portal.example.gov.au:443".into(),
            PqcStatus::Hybrid,
            true,
            MigrationDifficulty::Medium,
        );
        let mut snapshot_with = |status: PqcStatus, probe: Option<&str>| {
            endpoint.pqc_status = status;
            endpoint.parameter_set = serde_json::json!({
                "target": "portal.example.gov.au:443",
                "tls_version": "TLSv1.3",
            });
            if let Some(outcome) = probe {
                endpoint.parameter_set["pqc_probe"] = outcome.into();
            }
            storage::save_inventory(&ws, std::slice::from_ref(&endpoint)).unwrap();
            let snap = build_live(&ws, "live".into()).unwrap();
            assert!(verify(&snap).unwrap());
            snap
        };
        let supported = snapshot_with(PqcStatus::Hybrid, Some("supported"));
        for probe in [None, Some("inconclusive")] {
            let d = diff(&supported, &snapshot_with(PqcStatus::Vulnerable, probe));
            assert_eq!(d.regression_count, 0, "{probe:?}");
            assert!(d.changed[0].probe_missing);
        }
        let refused = snapshot_with(PqcStatus::Vulnerable, Some("not_supported"));
        let d = diff(&supported, &refused);
        assert_eq!(d.regression_count, 1);
        assert!(!d.changed[0].probe_missing);
    }

    #[test]
    fn validates_snapshot_labels_against_traversal() {
        assert!(validate_label("baseline-2026").is_ok());
        assert!(validate_label("v1.0_rc1").is_ok());
        assert!(validate_label("../escape").is_err());
        assert!(validate_label("a/b").is_err());
        assert!(validate_label(".hidden").is_err());
        assert!(validate_label("").is_err());
    }

    #[test]
    fn snapshot_save_verify_and_diff_detects_regressions() {
        let dir = TempDir::new().unwrap();
        let (ws, _) = Workspace::init(dir.path(), false).unwrap();

        let aes = CryptoAsset::new(
            AssetType::Algorithm,
            "AES-256".into(),
            "AES-256".into(),
            PqcStatus::SymmetricOk,
            false,
            MigrationDifficulty::Trivial,
        );
        storage::save_inventory(&ws, std::slice::from_ref(&aes)).unwrap();
        let (base, _) = save(&ws, Some("baseline"), None).unwrap();
        assert!(verify(&base).unwrap());

        // Introduce MD5 (classically broken) -> should count as a regression.
        let md5 = CryptoAsset::new(
            AssetType::Algorithm,
            "MD5".into(),
            "MD5".into(),
            PqcStatus::Vulnerable,
            true,
            MigrationDifficulty::Low,
        );
        storage::save_inventory(&ws, &[aes, md5]).unwrap();
        let live = build_live(&ws, "workspace".into()).unwrap();
        let d = diff(&base, &live);
        assert_eq!(d.added.len(), 1);
        assert_eq!(d.removed.len(), 0);
        assert_eq!(d.regression_count, 1);
        assert_eq!(d.summary_delta.classically_broken, 1);

        // Tampering with snapshot summary must fail verification.
        let mut tampered = base.clone();
        tampered.summary.total_assets = 999;
        assert!(!verify(&tampered).unwrap());
    }
}
