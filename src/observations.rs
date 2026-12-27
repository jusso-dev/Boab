//! Transactional projection of immutable scans into active inventory.
use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::model::{
    asset::CryptoAsset,
    scan::{Scan, ScanStatus, ScanType},
};
use crate::{dedup, storage, workspace::Workspace};

#[derive(Default, Serialize, Deserialize)]
pub(crate) struct Observations {
    sources: BTreeMap<String, Source>,
    archived: Vec<CryptoAsset>,
}

#[derive(Serialize, Deserialize)]
struct Source {
    #[serde(with = "time::serde::rfc3339")]
    at: OffsetDateTime,
    id: Uuid,
    members: BTreeSet<Uuid>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    received_at: Option<OffsetDateTime>,
}

fn observed(scan: &Scan) -> OffsetDateTime {
    scan.completed_at.unwrap_or(scan.started_at)
}

pub(crate) fn codebase_target<F>(scan: &Scan<F>) -> String {
    match scan.config["collector_id"].as_str() {
        Some(id) => format!("{id}/{}", scan.target),
        None => scan.target.clone(),
    }
}

pub(crate) fn scope<F>(scan: &Scan<F>) -> String {
    let host = scan
        .config
        .get("host")
        .and_then(Value::as_str)
        .unwrap_or("");
    format!(
        "{}:{}:{}:{}",
        serde_json::to_value(scan.scan_type)
            .unwrap()
            .as_str()
            .unwrap(),
        host.len(),
        host,
        if scan.scan_type == ScanType::Codebase {
            codebase_target(scan)
        } else {
            scan.target.clone()
        }
    )
}

fn complete_scope(scan: &Scan) -> bool {
    if scan.status != ScanStatus::Completed
        || scan.error_message.is_some()
        || scan.config["coverage_complete"] != true
    {
        return false;
    }
    scan.scan_type != ScanType::Codebase
        || ["include", "exclude"]
            .iter()
            .all(|k| scan.config[k].as_array().is_some_and(Vec::is_empty))
}

impl Observations {
    fn load(ws: &Workspace, inventory: &mut [CryptoAsset]) -> Result<Self> {
        let path = ws.dir().join("observations.json");
        if path.try_exists()? {
            return storage::read_json(&path);
        }
        let mut result = Self::default();
        let mut targets = BTreeMap::<Uuid, BTreeSet<String>>::new();
        // One-time migration. Keep ambiguous annotations on their original UUID.
        for entry in std::fs::read_dir(ws.scans_dir())? {
            let path = entry?.path();
            if path.extension().is_none_or(|x| x != "json") {
                continue;
            }
            let scan: Scan = storage::read_json(&path)?;
            let members: BTreeSet<_> = scan
                .findings
                .iter()
                .filter_map(|f| f.crypto_asset_id)
                .collect();
            if scan.scan_type == ScanType::Codebase {
                for id in &members {
                    targets.entry(*id).or_default().insert(scan.target.clone());
                }
            }
            let source = result
                .sources
                .entry(scope(&scan))
                .or_insert_with(|| Source {
                    at: observed(&scan),
                    id: scan.id,
                    members: BTreeSet::new(),
                    received_at: None,
                });
            source.members.extend(members);
            if (observed(&scan), scan.id) > (source.at, source.id) {
                source.at = observed(&scan);
                source.id = scan.id;
            }
        }
        for a in inventory {
            if let Some(t) = targets.get(&a.id) {
                if t.len() == 1 {
                    let target = t.first().unwrap();
                    let key = dedup::asset_dedup_key(a, None);
                    a.parameter_set["occurrence_key"] = dedup::occurrence_key(target, &key).into();
                    a.parameter_set["scan_target"] = target.clone().into();
                    a.parameter_set["local_key"] = key.into();
                } else {
                    a.parameter_set["ambiguous_legacy_targets"] = serde_json::to_value(t)?;
                    tracing::warn!(asset=%a.id,"legacy asset spans multiple scan targets; review ownership");
                }
            }
        }
        Ok(result)
    }
}

pub(crate) fn commit(
    scan: &mut Scan,
    ws: &Workspace,
    system: Option<Uuid>,
    local: bool,
) -> Result<Vec<CryptoAsset>> {
    let ws = ws.locked()?;
    let mut inventory = storage::load_inventory(&ws)?;
    let path = ws.scans_dir().join(format!("{}.json", scan.id));
    if path.try_exists()? {
        let prior: Scan = storage::read_json(&path)?;
        let mut incoming = scan.clone();
        if local
            && scan.scan_type == ScanType::Codebase
            && scan.config["collector_id"].is_null()
            && !prior.config["collector_id"].is_null()
        {
            incoming.config["collector_id"] = prior.config["collector_id"].clone();
        }
        for f in &mut incoming.findings {
            f.crypto_asset_id = None;
        }
        let mut comparable = prior.clone();
        for f in &mut comparable.findings {
            f.crypto_asset_id = None;
        }
        if serde_json::to_value(incoming)? != serde_json::to_value(comparable)? {
            bail!("conflicting evidence for scan {}", scan.id);
        }
        *scan = prior;
        return Ok(inventory);
    }
    let systems = storage::load_systems(&ws)?;
    if let Some(id) = system {
        if !systems.iter().any(|s| s.id == id) {
            bail!("unknown system {id}");
        }
    }
    let mut state = Observations::load(&ws, &mut inventory)?;
    let old_scope = scope(scan);
    if local && scan.scan_type == ScanType::Codebase && scan.config["collector_id"].is_null() {
        let path = ws.dir().join("collector-id.json");
        let id: Uuid = if path.try_exists()? {
            storage::read_json(&path)?
        } else {
            let id = Uuid::new_v4();
            storage::write_json(&path, &id)?;
            id
        };
        scan.config["collector_id"] = id.to_string().into();
        let qualified = scope(scan);
        let adopt_legacy = !state.sources.contains_key(&qualified);
        if let Some(source) = adopt_legacy
            .then(|| state.sources.remove(&old_scope))
            .flatten()
        {
            for a in inventory
                .iter_mut()
                .chain(state.archived.iter_mut())
                .filter(|a| source.members.contains(&a.id))
            {
                if let Some(key) = a.parameter_set["local_key"].as_str() {
                    a.parameter_set["occurrence_key"] =
                        dedup::occurrence_key(&codebase_target(scan), key).into();
                }
            }
            state.sources.insert(qualified, source);
        }
    }
    let key = scope(scan);
    let previous = state.sources.get(&key);
    let newer = previous.is_none_or(|p| (observed(scan), scan.id) > (p.at, p.id));
    if newer && scan.status == ScanStatus::Completed {
        let mut candidates: BTreeSet<_> = state.archived.iter().map(|a| a.id).collect();
        inventory.append(&mut state.archived);
        inventory = dedup::promote_findings(scan, inventory)?;
        let mut members: BTreeSet<_> = scan
            .findings
            .iter()
            .filter_map(|f| f.crypto_asset_id)
            .collect();
        for a in &mut inventory {
            // A link to a system that was since deleted counts as unassigned.
            let linked = a
                .system_id
                .is_some_and(|id| systems.iter().any(|s| s.id == id));
            if !linked && members.contains(&a.id) {
                a.system_id = system;
            }
        }
        if let Some(old) = previous {
            if scan.config["user_keys_skipped"] == true {
                // Not looked for this time, so their absence proves nothing.
                let user_keys = inventory
                    .iter()
                    .filter(|a| a.parameter_set["kind"] == crate::scanners::KIND_SSH_AUTHORIZED_KEY)
                    .map(|a| a.id);
                members.extend(user_keys.filter(|id| old.members.contains(id)));
            }
            if complete_scope(scan) {
                candidates.extend(&old.members);
            } else {
                members.extend(&old.members);
            }
        }
        state.sources.insert(
            key,
            Source {
                at: observed(scan),
                id: scan.id,
                members,
                received_at: Some(OffsetDateTime::now_utc()),
            },
        );
        for source in state.sources.values() {
            for id in &source.members {
                candidates.remove(id);
            }
        }
        (state.archived, inventory) = inventory
            .into_iter()
            .partition(|a| candidates.contains(&a.id));
    } else {
        // Source UUID links from a relay have no meaning in this workspace.
        for f in &mut scan.findings {
            f.crypto_asset_id = None;
        }
    }
    storage::commit_scan(&ws, scan, &inventory, &state)?;
    Ok(inventory)
}

pub(crate) fn commit_local(
    scan: &mut Scan,
    ws: &Workspace,
    system: Option<Uuid>,
) -> Result<Vec<CryptoAsset>> {
    commit(scan, ws, system, true)
}
