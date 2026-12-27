//! Native JSON report. Full workspace state plus generation metadata.

use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;
use time::OffsetDateTime;

use crate::model::asset::CryptoAsset;
use crate::model::plan::Plan;
use crate::model::score::RiskScore;
use crate::model::system::System;
use crate::model::vendor::VendorRegistry;
use crate::scoring;
use crate::storage;
use crate::storage::{Coverage, ScanSummary};
use crate::workspace::Workspace;

#[derive(Debug, Serialize)]
struct AssetWithScore<'a> {
    #[serde(flatten)]
    asset: &'a CryptoAsset,
    risk_score: RiskScore,
    snapshot_key: String,
}

#[derive(Debug, Serialize)]
struct GenerationMetadata {
    tool: &'static str,
    version: &'static str,
    #[serde(with = "time::serde::rfc3339")]
    generated_at: OffsetDateTime,
}

#[derive(Debug, Serialize)]
struct VendorCoverageSummary {
    total: usize,
    by_status: serde_json::Value,
}

#[derive(Debug, Serialize)]
struct Report<'a> {
    metadata: GenerationMetadata,
    #[serde(skip_serializing_if = "Option::is_none")]
    scoring_weights: Option<crate::config::ScoringConfig>,
    systems: &'a [System],
    inventory: Vec<AssetWithScore<'a>>,
    scans: Vec<ScanSummary>,
    coverage: Coverage,
    plans: &'a [Plan],
    vendor_coverage: VendorCoverageSummary,
    vendor_registry: &'a VendorRegistry,
}

pub fn write(ws: &Workspace, out: &Path) -> Result<()> {
    let weights = crate::config::load_scoring(ws)?;
    let systems = storage::load_systems(ws)?;
    let inventory = storage::load_inventory(ws)?;
    let scans = storage::list_scan_summaries(ws)?;
    let plans = storage::list_plans(ws)?;
    let registry = crate::vendor::load_merged(ws)?;
    let today = OffsetDateTime::now_utc();

    let collector = crate::snapshot::local_collector(ws)?;
    let scored: Vec<AssetWithScore<'_>> = inventory
        .iter()
        .map(|a| {
            let sys = a
                .system_id
                .and_then(|id| systems.iter().find(|s| s.id == id));
            AssetWithScore {
                asset: a,
                snapshot_key: crate::snapshot::snapshot_key(a, ws, collector),
                risk_score: scoring::score_asset_with_weights(a, sys, today, &weights),
            }
        })
        .collect();

    let mut by_status = serde_json::Map::new();
    for entry in &registry.entries {
        let key = format!("{:?}", entry.pqc_status).to_ascii_lowercase();
        let v = by_status
            .entry(key)
            .or_insert_with(|| serde_json::Value::from(0u64));
        if let Some(n) = v.as_u64() {
            *v = serde_json::Value::from(n + 1);
        }
    }
    let vendor_coverage = VendorCoverageSummary {
        total: registry.entries.len(),
        by_status: serde_json::Value::Object(by_status),
    };

    let report = Report {
        metadata: GenerationMetadata {
            tool: "boab",
            version: env!("CARGO_PKG_VERSION"),
            generated_at: today,
        },
        scoring_weights: (!weights.is_default()).then_some(weights),
        systems: &systems,
        inventory: scored,
        coverage: storage::coverage(ws, &scans)?,
        scans,
        plans: &plans,
        vendor_coverage,
        vendor_registry: &registry,
    };

    let json = serde_json::to_string_pretty(&report).context("serialise JSON report")?;
    storage::write_bytes_atomic(out, json.as_bytes())
}
