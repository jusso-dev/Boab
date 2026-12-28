//! Plan generation.

use std::collections::HashMap;

use anyhow::{anyhow, Context, Result};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::model::asset::{CryptoAsset, TargetMilestone};
use crate::model::plan::{front_loaded_target_date, Plan, PlanItem, PlanItemStatus};
use crate::model::score::RiskScore;
use crate::scoring;
use crate::storage;
use crate::workspace::Workspace;

/// Map an asset's triage tier to the earliest milestone that should pick it up.
fn milestone_for_tier(tier: u8) -> TargetMilestone {
    match tier {
        1 => TargetMilestone::Y2028,
        2 => TargetMilestone::Y2028,
        3 => TargetMilestone::Y2030,
        _ => TargetMilestone::Y2030,
    }
}

/// Generate a plan against the given milestone.
///
/// Pulls inventory entries whose triage_tier maps to that milestone or earlier,
/// ordered by priority (desc) then migration_difficulty (asc).
pub fn generate(ws: &Workspace, milestone: TargetMilestone, name: Option<String>) -> Result<Plan> {
    let weights = crate::config::load_scoring(ws)?;
    let inventory = storage::load_inventory(ws)?;
    let systems = storage::load_systems(ws)?;
    let today = OffsetDateTime::now_utc();

    let mut scored: Vec<(CryptoAsset, RiskScore, Option<TargetMilestone>)> = inventory
        .into_iter()
        .map(|a| {
            let sys = a
                .system_id
                .and_then(|id| systems.iter().find(|s| s.id == id));
            let s = scoring::score_asset_with_weights(&a, sys, today, &weights);
            let ms = a
                .target_milestone
                .unwrap_or_else(|| milestone_for_tier(s.triage_tier));
            (a, s, Some(ms))
        })
        .collect();

    scored.retain(|(_, _, ms)| ms.map(|m| m.year() <= milestone.year()).unwrap_or(false));

    scored.sort_by(|a, b| {
        b.1.priority
            .partial_cmp(&a.1.priority)
            .unwrap_or(std::cmp::Ordering::Equal)
            .then(a.1.migration_difficulty.cmp(&b.1.migration_difficulty))
            .then(a.0.name.cmp(&b.0.name))
    });

    let mut plan = Plan::new(
        name.unwrap_or_else(|| format!("PQC transition plan {}", milestone.year())),
        milestone,
    );
    for (asset, score, _) in scored {
        let target_date = front_loaded_target_date(milestone, score.triage_tier);
        let dt = target_date
            .with_hms(0, 0, 0)
            .context("compose target datetime")?
            .assume_utc();
        plan.items.push(PlanItem {
            id: Uuid::new_v4(),
            crypto_asset_id: asset.id,
            asset_name: asset.name.clone(),
            algorithm_name: asset.algorithm_name.clone(),
            triage_tier: score.triage_tier,
            priority: score.priority,
            target_action: score.recommended_action.clone(),
            target_date: Some(dt),
            assignee: None,
            notes: None,
            status: PlanItemStatus::Pending,
        });
    }
    Ok(plan)
}

/// Regenerate a plan in place, preserving user edits where the asset is
/// unchanged. User-editable fields are `target_action`, `target_date`,
/// `assignee`, `notes`, `status`.
pub fn regenerate(ws: &Workspace, plan_id: Uuid) -> Result<Plan> {
    let existing = storage::load_plan(ws, plan_id)?;
    let user_edits: HashMap<Uuid, PlanItem> = existing
        .items
        .iter()
        .map(|i| (i.crypto_asset_id, i.clone()))
        .collect();

    let mut regenerated = generate(ws, existing.milestone, Some(existing.name.clone()))?;
    regenerated.id = existing.id;

    for item in regenerated.items.iter_mut() {
        if let Some(prev) = user_edits.get(&item.crypto_asset_id) {
            item.id = prev.id;
            let tier_changed = prev.triage_tier != item.triage_tier;
            let prev_default_date = front_loaded_target_date(existing.milestone, prev.triage_tier)
                .with_hms(0, 0, 0)
                .ok()
                .map(|d| d.assume_utc());
            if prev.target_action != item.target_action
                && (!tier_changed || !is_default_action(prev.triage_tier, &prev.target_action))
            {
                item.target_action = prev.target_action.clone();
            }
            if prev.target_date != item.target_date
                && (!tier_changed || prev.target_date != prev_default_date)
            {
                item.target_date = prev.target_date;
            }
            if prev.assignee.is_some() {
                item.assignee = prev.assignee.clone();
            }
            if prev.notes.is_some() {
                item.notes = prev.notes.clone();
            }
            if prev.status != PlanItemStatus::Pending {
                item.status = prev.status;
            }
        }
    }

    Ok(regenerated)
}

fn is_default_action(tier: u8, action: &str) -> bool {
    use crate::model::asset::AssetType;
    if scoring::SPECIFIC_ACTIONS.contains(&action) {
        return true;
    }
    [
        AssetType::Algorithm,
        AssetType::Certificate,
        AssetType::Key,
        AssetType::ProtocolEndpoint,
        AssetType::LibraryDependency,
    ]
    .into_iter()
    .any(|at| {
        scoring::recommended_action(tier, at) == action
            || scoring::broken_algorithm_action(at) == action
    })
}

pub fn save(ws: &Workspace, plan: &Plan) -> Result<()> {
    storage::save_plan(ws, plan)
}

pub fn parse_milestone(value: &str) -> Result<TargetMilestone> {
    TargetMilestone::parse(value)
        .ok_or_else(|| anyhow!("milestone must be one of 2026, 2028, 2030"))
}

pub fn parse_item_status(value: &str) -> Result<PlanItemStatus> {
    match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "pending" => Ok(PlanItemStatus::Pending),
        "in_progress" => Ok(PlanItemStatus::InProgress),
        "complete" => Ok(PlanItemStatus::Complete),
        "deferred" => Ok(PlanItemStatus::Deferred),
        "not_applicable" => Ok(PlanItemStatus::NotApplicable),
        other => Err(anyhow!(
            "unknown plan item status: {} (expected pending|in_progress|complete|deferred|not_applicable)",
            other
        )),
    }
}

pub fn item_status_str(status: PlanItemStatus) -> &'static str {
    match status {
        PlanItemStatus::Pending => "pending",
        PlanItemStatus::InProgress => "in_progress",
        PlanItemStatus::Complete => "complete",
        PlanItemStatus::Deferred => "deferred",
        PlanItemStatus::NotApplicable => "not_applicable",
    }
}

/// Parse a `YYYY-MM-DD` date as `00:00:00Z`.
pub fn parse_target_date(value: &str) -> Result<OffsetDateTime> {
    let trimmed = value.trim();
    let parts: Vec<&str> = trimmed.split('-').collect();
    if parts.len() != 3 || parts[0].len() != 4 || parts[1].len() != 2 || parts[2].len() != 2 {
        return Err(anyhow!(
            "invalid target_date '{}': expected YYYY-MM-DD",
            value
        ));
    }
    let year: i32 = parts[0]
        .parse()
        .map_err(|_| anyhow!("invalid target_date '{}': expected YYYY-MM-DD", value))?;
    let month_num: u8 = parts[1]
        .parse()
        .map_err(|_| anyhow!("invalid target_date '{}': expected YYYY-MM-DD", value))?;
    let day: u8 = parts[2]
        .parse()
        .map_err(|_| anyhow!("invalid target_date '{}': expected YYYY-MM-DD", value))?;
    let month = time::Month::try_from(month_num)
        .map_err(|_| anyhow!("invalid target_date '{}': invalid month", value))?;
    let date = time::Date::from_calendar_date(year, month, day)
        .map_err(|_| anyhow!("invalid target_date '{}': invalid calendar date", value))?;
    Ok(date
        .with_hms(0, 0, 0)
        .context("compose target datetime")?
        .assume_utc())
}

#[derive(Debug, Default)]
pub struct PlanItemEdit<'a> {
    pub status: Option<PlanItemStatus>,
    pub assignee: Option<&'a str>,
    pub target_date: Option<&'a str>,
    pub action: Option<&'a str>,
    pub notes: Option<&'a str>,
}

/// Edit a single item in a saved plan, matching by item UUID or `crypto_asset_id`.
/// Returns the updated plan and the matched item's UUID.
pub fn edit_item(
    ws: &Workspace,
    plan_id: Uuid,
    item_or_asset_id: Uuid,
    edit: &PlanItemEdit<'_>,
) -> Result<(Plan, Uuid)> {
    if edit.status.is_none()
        && edit.assignee.is_none()
        && edit.target_date.is_none()
        && edit.action.is_none()
        && edit.notes.is_none()
    {
        return Err(anyhow!(
            "no changes specified; pass at least one of --status, --assignee, --target-date, --action, or --notes"
        ));
    }
    let mut plan = storage::load_plan(ws, plan_id)?;
    let item = plan
        .items
        .iter_mut()
        .find(|i| i.id == item_or_asset_id || i.crypto_asset_id == item_or_asset_id)
        .ok_or_else(|| {
            anyhow!(
                "no item or asset {} found in plan {}",
                item_or_asset_id,
                plan_id
            )
        })?;
    if let Some(status) = edit.status {
        item.status = status;
    }
    if let Some(assignee) = edit.assignee {
        item.assignee = if assignee.is_empty() {
            None
        } else {
            Some(assignee.to_string())
        };
    }
    if let Some(date_str) = edit.target_date {
        item.target_date = if date_str.trim().is_empty() {
            None
        } else {
            Some(parse_target_date(date_str)?)
        };
    }
    if let Some(action) = edit.action {
        let trimmed = action.trim();
        if trimmed.is_empty() {
            return Err(anyhow!("--action cannot be empty"));
        }
        item.target_action = trimmed.to_string();
    }
    if let Some(notes) = edit.notes {
        item.notes = if notes.is_empty() {
            None
        } else {
            Some(notes.to_string())
        };
    }
    let matched_id = item.id;
    save(ws, &plan)?;
    Ok((plan, matched_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tier_to_milestone_mapping() {
        assert_eq!(milestone_for_tier(1).year(), 2028);
        assert_eq!(milestone_for_tier(2).year(), 2028);
        assert_eq!(milestone_for_tier(3).year(), 2030);
        assert_eq!(milestone_for_tier(4).year(), 2030);
    }
}
