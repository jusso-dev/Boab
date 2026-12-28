//! Subcommand dispatcher. Pure logic; I/O lives in the called modules.

use std::io::Write;

use anyhow::{anyhow, Context, Result};
use comfy_table::{presets, Cell, Table};

use crate::cli::{
    Cli, Command, ConfigCommand, DiffArgs, InventoryCommand, PlanCommand, ScanCommand,
    SnapshotCommand, StatusArgs, SystemCommand, TargetCommand, VendorCommand,
};
use crate::config;
use crate::model::asset::{MigrationDifficulty, MigrationStatus, TargetMilestone};
use crate::model::system::{Classification, Criticality, System};
use crate::storage;
use crate::workspace::Workspace;
use crate::EXIT_NOT_IMPLEMENTED;

/// Run a parsed CLI. Returns the process exit code.
pub fn run(cli: Cli) -> i32 {
    init_logging(cli.verbose, cli.quiet);

    let result: Result<i32> = match cli.command {
        Command::Init(ref args) => cmd_init(&cli.workspace, args),
        Command::Quickstart(ref args) => cmd_quickstart(&cli.workspace, args),
        Command::Status(ref args) => cmd_status(&cli.workspace, args),
        Command::Check(ref args) => cmd_check(&cli.workspace, args),
        Command::System(ref sub) => cmd_system(&cli.workspace, sub),
        Command::Target(ref sub) => cmd_target(&cli.workspace, sub),
        Command::Inventory(ref sub) => cmd_inventory(&cli.workspace, sub),
        Command::Scan(ref sub) => cmd_scan(&cli.workspace, sub),
        Command::Snapshot(ref sub) => cmd_snapshot(&cli.workspace, sub),
        Command::Diff(ref args) => cmd_diff(&cli.workspace, args),
        Command::Plan(ref sub) => cmd_plan(&cli.workspace, sub),
        Command::Vendor(ref sub) => cmd_vendor(&cli.workspace, sub),
        Command::Report(ref args) => cmd_report(&cli.workspace, args),
        Command::Push(ref args) => cmd_push(&cli.workspace, args),
        Command::Config(ref sub) => cmd_config(&cli.workspace, sub),
    };

    match result {
        Ok(code) => code,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "error: {:#}", e);
            1
        }
    }
}

fn init_logging(verbose: bool, quiet: bool) {
    use tracing_subscriber::EnvFilter;
    let filter = if let Ok(env) = std::env::var("RUST_LOG") {
        EnvFilter::new(env)
    } else if quiet {
        EnvFilter::new("error")
    } else if verbose {
        EnvFilter::new("debug")
    } else {
        EnvFilter::new("warn,boab=info")
    };
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .try_init();
}

fn cmd_init(workspace_root: &std::path::Path, args: &crate::cli::InitArgs) -> Result<i32> {
    if args.force && !args.yes {
        return Err(anyhow!("--force requires --yes"));
    }
    let (_ws, existed) = Workspace::init(workspace_root, args.force)?;
    if existed && !args.force {
        println!("workspace already initialised");
    } else {
        println!(
            "workspace initialised at {}/.boab",
            workspace_root.display()
        );
    }
    Ok(0)
}

fn cmd_system(workspace_root: &std::path::Path, sub: &SystemCommand) -> Result<i32> {
    let ws = Workspace::open_locked(workspace_root)?;
    match sub {
        SystemCommand::Add(args) => {
            let classification = Classification::parse(&args.classification)
                .with_context(|| format!("unknown classification: {}", args.classification))?;
            let criticality = Criticality::parse(&args.criticality)
                .with_context(|| format!("unknown criticality: {}", args.criticality))?;
            require_name(&args.name)?;
            let mut systems = storage::load_systems(&ws)?;
            let sys = System::new(
                args.name.clone(),
                args.description.clone(),
                classification,
                criticality,
                args.soci,
                args.lifetime_years,
            );
            println!("added system {} ({})", sys.name, sys.id);
            systems.push(sys);
            storage::save_systems(&ws, &systems)?;
            Ok(0)
        }
        SystemCommand::List(args) => {
            let systems = storage::load_systems(&ws)?;
            match args.format.to_ascii_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&systems)?);
                    Ok(0)
                }
                "csv" => {
                    println!(
                        "id,name,classification,criticality,is_soci,expected_data_lifetime_years,description"
                    );
                    for s in &systems {
                        let fields = [
                            s.id.to_string(),
                            csv_cell(&s.name, true),
                            s.classification.as_str().to_string(),
                            s.criticality.as_str().to_string(),
                            if s.is_soci { "true" } else { "false" }.to_string(),
                            s.expected_data_lifetime_years
                                .map(|y| y.to_string())
                                .unwrap_or_default(),
                            csv_cell(s.description.as_deref().unwrap_or(""), true),
                        ];
                        println!("{}", fields.join(","));
                    }
                    Ok(0)
                }
                "table" => {
                    if systems.is_empty() {
                        println!("(no systems)");
                        return Ok(0);
                    }
                    let mut table = Table::new();
                    table.load_style(presets::UTF8_FULL);
                    table.set_header(vec!["ID", "NAME", "CLASS", "CRIT", "SOCI", "LIFETIME"]);
                    for s in &systems {
                        table.add_row(vec![
                            Cell::new(s.id),
                            Cell::new(&s.name),
                            Cell::new(s.classification.as_str()),
                            Cell::new(s.criticality.as_str()),
                            Cell::new(if s.is_soci { "yes" } else { "no" }),
                            Cell::new(
                                s.expected_data_lifetime_years
                                    .map(|y| format!("{}y", y))
                                    .unwrap_or_else(|| "-".to_string()),
                            ),
                        ]);
                    }
                    println!("{}", table);
                    Ok(0)
                }
                other => Err(anyhow!(
                    "unknown list format: {} (expected table, json, or csv)",
                    other
                )),
            }
        }
        SystemCommand::Show(args) => {
            use crate::model::asset::{MigrationStatus, PqcStatus};
            use crate::scoring;

            let format = args.format.to_ascii_lowercase();
            if !matches!(format.as_str(), "text" | "json") {
                return Err(anyhow!(
                    "unknown system show format: {} (expected text or json)",
                    args.format
                ));
            }
            let systems = storage::load_systems(&ws)?;
            let trimmed = args.system.trim();
            let sys_id = if let Ok(id) = uuid::Uuid::parse_str(trimmed) {
                id
            } else {
                resolve_system_id(&systems, trimmed)?
            };
            let sys = systems
                .iter()
                .find(|s| s.id == sys_id)
                .ok_or_else(|| anyhow!("no system with id {}", sys_id))?;

            let weights = config::load_scoring(&ws)?;
            let inventory = storage::load_inventory(&ws)?;
            let today = time::OffsetDateTime::now_utc();
            let mut rows: Vec<_> = inventory
                .iter()
                .filter(|a| a.system_id == Some(sys.id))
                .map(|a| {
                    let score = scoring::score_asset_with_weights(a, Some(sys), today, &weights);
                    (a, score)
                })
                .collect();
            rows.sort_by(|a, b| {
                b.1.priority
                    .total_cmp(&a.1.priority)
                    .then_with(|| a.0.name.cmp(&b.0.name))
            });

            let mut vulnerable = 0usize;
            let mut hybrid = 0usize;
            let mut resistant = 0usize;
            let mut symmetric_ok = 0usize;
            let mut unknown = 0usize;
            let mut tier1 = 0usize;
            let mut tier2 = 0usize;
            let mut tier3 = 0usize;
            let mut tier4 = 0usize;
            let mut classically_broken = 0usize;
            let mut max_priority = 0.0_f32;
            let mut not_started = 0usize;
            let mut planned = 0usize;
            let mut in_progress = 0usize;
            let mut migrated = 0usize;
            let mut not_applicable = 0usize;

            for (a, score) in &rows {
                match a.pqc_status {
                    PqcStatus::Vulnerable => vulnerable += 1,
                    PqcStatus::Hybrid => hybrid += 1,
                    PqcStatus::Resistant => resistant += 1,
                    PqcStatus::SymmetricOk => symmetric_ok += 1,
                    PqcStatus::Unknown => unknown += 1,
                }
                match score.triage_tier {
                    1 => tier1 += 1,
                    2 => tier2 += 1,
                    3 => tier3 += 1,
                    _ => tier4 += 1,
                }
                if !scoring::is_tls_endpoint(a)
                    && score.algorithm_vulnerability >= scoring::CLASSICALLY_BROKEN
                {
                    classically_broken += 1;
                }
                if score.priority > max_priority {
                    max_priority = score.priority;
                }
                match a.migration_status {
                    MigrationStatus::NotStarted => not_started += 1,
                    MigrationStatus::Planned => planned += 1,
                    MigrationStatus::InProgress => in_progress += 1,
                    MigrationStatus::Migrated => migrated += 1,
                    MigrationStatus::NotApplicable => not_applicable += 1,
                }
            }

            if format == "json" {
                let assets_json: Vec<serde_json::Value> = rows
                    .iter()
                    .map(|(a, score)| {
                        serde_json::json!({
                            "asset": a,
                            "score": score,
                        })
                    })
                    .collect();
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "system": sys,
                        "summary": {
                            "total_assets": rows.len(),
                            "classically_broken": classically_broken,
                            "max_priority": crate::model::score::shortest_decimal(max_priority),
                            "by_pqc_status": {
                                "vulnerable": vulnerable,
                                "hybrid": hybrid,
                                "resistant": resistant,
                                "symmetric_ok": symmetric_ok,
                                "unknown": unknown,
                            },
                            "by_tier": {
                                "tier1": tier1,
                                "tier2": tier2,
                                "tier3": tier3,
                                "tier4": tier4,
                            },
                            "by_migration_status": {
                                "not_started": not_started,
                                "planned": planned,
                                "in_progress": in_progress,
                                "migrated": migrated,
                                "not_applicable": not_applicable,
                            },
                        },
                        "assets": assets_json,
                    }))?
                );
                return Ok(0);
            }

            println!("System: {} ({})", sys.name, sys.id);
            if let Some(desc) = sys.description.as_deref().filter(|d| !d.trim().is_empty()) {
                println!("Description: {}", desc);
            }
            let lifetime = sys
                .expected_data_lifetime_years
                .map(|y| format!("{}y", y))
                .unwrap_or_else(|| "-".to_string());
            println!(
                "Classification: {} | Criticality: {} | SOCI: {} | Data lifetime: {}",
                sys.classification.as_str(),
                sys.criticality.as_str(),
                if sys.is_soci { "yes" } else { "no" },
                lifetime
            );
            println!(
                "Assets: {} (classically broken: {}, max priority: {:.1})",
                rows.len(),
                classically_broken,
                max_priority
            );
            println!(
                "PQC status: vulnerable {}, hybrid {}, resistant {}, symmetric_ok {}, unknown {}",
                vulnerable, hybrid, resistant, symmetric_ok, unknown
            );
            println!(
                "Triage tiers: Tier 1: {} | Tier 2: {} | Tier 3: {} | Tier 4: {}",
                tier1, tier2, tier3, tier4
            );
            println!(
                "Migration: migrated {}, in_progress {}, planned {}, not_started {}, not_applicable {}",
                migrated, in_progress, planned, not_started, not_applicable
            );
            if rows.is_empty() {
                println!("(no assets linked to this system)");
                return Ok(0);
            }
            let mut table = Table::new();
            table.load_style(presets::UTF8_FULL);
            table.set_header(vec![
                "ID",
                "NAME",
                "ALGORITHM",
                "PQC",
                "PRIORITY",
                "TIER",
                "STATUS",
            ]);
            for (a, score) in &rows {
                table.add_row(vec![
                    Cell::new(a.id),
                    Cell::new(&a.name),
                    Cell::new(crate::scoring::algorithm_label(a)),
                    Cell::new(crate::scanners::pqc_status_str(a.pqc_status)),
                    Cell::new(format!("{:.1}", score.priority)),
                    Cell::new(score.triage_tier),
                    Cell::new(migration_status_label(a.migration_status)),
                ]);
            }
            println!("{}", table);
            Ok(0)
        }
        SystemCommand::Edit(args) => {
            let mut systems = storage::load_systems(&ws)?;
            let s = systems
                .iter_mut()
                .find(|s| s.id == args.id)
                .ok_or_else(|| anyhow!("no system with id {}", args.id))?;
            if let Some(v) = args.name.clone() {
                require_name(&v)?;
                s.name = v;
            }
            if args.description.is_some() {
                s.description = args.description.clone();
            }
            if let Some(v) = args.classification.as_deref() {
                s.classification = Classification::parse(v)
                    .with_context(|| format!("unknown classification: {}", v))?;
            }
            if let Some(v) = args.criticality.as_deref() {
                s.criticality =
                    Criticality::parse(v).with_context(|| format!("unknown criticality: {}", v))?;
            }
            if let Some(v) = args.soci {
                s.is_soci = v;
            }
            if let Some(v) = args.lifetime_years {
                s.expected_data_lifetime_years = Some(v);
            }
            storage::save_systems(&ws, &systems)?;
            println!("updated system {}", args.id);
            Ok(0)
        }
        SystemCommand::Delete(args) => {
            let mut systems = storage::load_systems(&ws)?;
            let before = systems.len();
            systems.retain(|s| s.id != args.id);
            if systems.len() == before {
                return Err(anyhow!("no system with id {}", args.id));
            }
            // Unlink first: a dangling id would stop later scans from assigning
            // the asset to another system.
            let mut inventory = storage::load_inventory(&ws)?;
            let mut unlinked = false;
            for asset in inventory
                .iter_mut()
                .filter(|a| a.system_id == Some(args.id))
            {
                asset.system_id = None;
                unlinked = true;
            }
            if unlinked {
                storage::save_inventory(&ws, &inventory)?;
            }
            storage::save_systems(&ws, &systems)?;
            println!("deleted system {}", args.id);
            Ok(0)
        }
    }
}

fn require_name(name: &str) -> Result<()> {
    if name.trim().is_empty() {
        return Err(anyhow!("system name must not be empty"));
    }
    Ok(())
}

fn cmd_inventory(workspace_root: &std::path::Path, sub: &InventoryCommand) -> Result<i32> {
    use crate::scoring;
    let ws = Workspace::open_locked(workspace_root)?;
    let weights = config::load_scoring(&ws)?;
    let inventory = storage::load_inventory(&ws)?;
    let systems = storage::load_systems(&ws)?;
    let today = time::OffsetDateTime::now_utc();

    match sub {
        InventoryCommand::List(args) => {
            let format = args.format.to_ascii_lowercase();
            if !matches!(format.as_str(), "table" | "json" | "csv") {
                return Err(anyhow!(
                    "unknown inventory format: {} (expected table, json, or csv)",
                    args.format
                ));
            }
            if let Some(v) = args.pqc_status.as_deref() {
                let known = [
                    "vulnerable",
                    "hybrid",
                    "resistant",
                    "symmetric_ok",
                    "unknown",
                ];
                if !known.iter().any(|k| {
                    k.eq_ignore_ascii_case(v) || k.replace('_', "").eq_ignore_ascii_case(v)
                }) {
                    return Err(anyhow!(
                        "unknown pqc_status: {} (expected {})",
                        v,
                        known.join("|")
                    ));
                }
            }
            if args.unassigned && args.system.is_some() {
                return Err(anyhow!("cannot use --unassigned together with --system"));
            }
            let filter_system_id = match args.system.as_deref() {
                Some(spec) => {
                    let trimmed = spec.trim();
                    if let Ok(id) = uuid::Uuid::parse_str(trimmed) {
                        Some(id)
                    } else {
                        Some(resolve_system_id(&systems, trimmed)?)
                    }
                }
                None => None,
            };
            if args.expired && args.expiring_within.is_some() {
                return Err(anyhow!(
                    "cannot use --expired together with --expiring-within"
                ));
            }
            let filter_status = args
                .status
                .as_deref()
                .map(parse_migration_status)
                .transpose()?;
            let filter_asset_type = args
                .asset_type
                .as_deref()
                .map(parse_asset_type)
                .transpose()?;
            let sort_by = args.sort.as_deref().map(parse_inventory_sort).transpose()?;
            let now_ts = today.unix_timestamp();
            const ASD_2030_UNIX: i64 = 1_924_992_000;

            let mut rows: Vec<_> = inventory
                .iter()
                .filter(|a| {
                    args.pqc_status
                        .as_deref()
                        .map(|v| {
                            format!("{:?}", a.pqc_status).eq_ignore_ascii_case(v)
                                || crate::scanners::pqc_status_str(a.pqc_status)
                                    .eq_ignore_ascii_case(v)
                        })
                        .unwrap_or(true)
                })
                .filter(|a| {
                    if args.unassigned {
                        a.system_id.is_none()
                    } else {
                        filter_system_id
                            .map(|s| a.system_id == Some(s))
                            .unwrap_or(true)
                    }
                })
                .filter(|a| {
                    filter_status
                        .map(|s| a.migration_status == s)
                        .unwrap_or(true)
                })
                .filter(|a| filter_asset_type.map(|t| a.asset_type == t).unwrap_or(true))
                .filter(|a| {
                    args.tag
                        .as_deref()
                        .map(|want| {
                            let w = want.trim();
                            a.tags.iter().any(|t| t.eq_ignore_ascii_case(w))
                        })
                        .unwrap_or(true)
                })
                .filter(|a| {
                    if !args.expired && args.expiring_within.is_none() && !args.valid_past_2030 {
                        return true;
                    }
                    if a.asset_type != crate::model::asset::AssetType::Certificate {
                        return false;
                    }
                    let Some(not_after) = a
                        .parameter_set
                        .get("not_after_unix")
                        .and_then(|v| v.as_i64())
                    else {
                        return false;
                    };
                    if args.expired && not_after >= now_ts {
                        return false;
                    }
                    if let Some(days) = args.expiring_within {
                        let horizon = now_ts
                            .saturating_add((days.min(365_000) as i64).saturating_mul(86_400));
                        if not_after < now_ts || not_after > horizon {
                            return false;
                        }
                    }
                    !(args.valid_past_2030
                        && (not_after < ASD_2030_UNIX
                            || !matches!(
                                a.pqc_status,
                                crate::model::asset::PqcStatus::Vulnerable
                                    | crate::model::asset::PqcStatus::Unknown
                            )))
                })
                .filter(|a| {
                    args.algorithm
                        .as_deref()
                        .map(|v| {
                            a.algorithm_name
                                .to_ascii_lowercase()
                                .contains(&v.to_ascii_lowercase())
                        })
                        .unwrap_or(true)
                })
                .map(|a| {
                    let sys = a
                        .system_id
                        .and_then(|id| systems.iter().find(|s| s.id == id));
                    let score = scoring::score_asset_with_weights(a, sys, today, &weights);
                    (a, sys, score)
                })
                .filter(|(_, _, score)| args.tier.map(|t| score.triage_tier == t).unwrap_or(true))
                .filter(|(a, _, score)| {
                    !args.broken_only
                        || (!scoring::is_tls_endpoint(a)
                            && score.algorithm_vulnerability >= scoring::CLASSICALLY_BROKEN)
                })
                .collect();

            if let Some(sort) = sort_by {
                match sort {
                    InventorySort::Priority => rows.sort_by(|a, b| {
                        b.2.priority
                            .total_cmp(&a.2.priority)
                            .then_with(|| a.0.name.cmp(&b.0.name))
                    }),
                    InventorySort::Tier => rows.sort_by(|a, b| {
                        a.2.triage_tier
                            .cmp(&b.2.triage_tier)
                            .then_with(|| b.2.priority.total_cmp(&a.2.priority))
                            .then_with(|| a.0.name.cmp(&b.0.name))
                    }),
                    InventorySort::Name => rows.sort_by(|a, b| {
                        a.0.name
                            .to_ascii_lowercase()
                            .cmp(&b.0.name.to_ascii_lowercase())
                            .then_with(|| a.0.name.cmp(&b.0.name))
                    }),
                    InventorySort::Algorithm => rows.sort_by(|a, b| {
                        a.0.algorithm_name
                            .to_ascii_lowercase()
                            .cmp(&b.0.algorithm_name.to_ascii_lowercase())
                            .then_with(|| b.2.priority.total_cmp(&a.2.priority))
                    }),
                    InventorySort::LastSeen => rows.sort_by(|a, b| {
                        b.0.last_seen_at
                            .cmp(&a.0.last_seen_at)
                            .then_with(|| a.0.name.cmp(&b.0.name))
                    }),
                }
            }

            match format.as_str() {
                "json" => {
                    let items: Vec<serde_json::Value> = rows
                        .iter()
                        .map(|(a, sys, score)| {
                            serde_json::json!({
                                "asset": a,
                                "system": sys.map(|s| s.name.as_str()),
                                "score": score,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::to_string_pretty(&items)?);
                    Ok(0)
                }
                "csv" => {
                    println!("id,name,asset_type,algorithm,pqc_status,priority,triage_tier,migration_status,system,last_seen");
                    for (a, sys, score) in &rows {
                        let last_seen = a
                            .last_seen_at
                            .format(&time::format_description::well_known::Rfc3339)
                            .unwrap_or_default();
                        let fields = [
                            a.id.to_string(),
                            csv_cell(&a.name, true),
                            asset_type_label(a.asset_type).to_string(),
                            csv_cell(&a.algorithm_name, true),
                            crate::scanners::pqc_status_str(a.pqc_status).to_string(),
                            format!("{:.1}", score.priority),
                            score.triage_tier.to_string(),
                            migration_status_label(a.migration_status).to_string(),
                            csv_cell(sys.map(|s| s.name.as_str()).unwrap_or(""), true),
                            last_seen,
                        ];
                        println!("{}", fields.join(","));
                    }
                    Ok(0)
                }
                _ => {
                    if rows.is_empty() {
                        println!("(no inventory entries)");
                        return Ok(0);
                    }
                    let mut table = Table::new();
                    table.load_style(presets::UTF8_FULL);
                    table.set_header(vec![
                        "ID",
                        "NAME",
                        "ALGORITHM",
                        "PQC",
                        "PRIORITY",
                        "TIER",
                        "SYSTEM",
                        "LAST_SEEN",
                    ]);
                    for (a, sys, score) in &rows {
                        table.add_row(vec![
                            Cell::new(a.id),
                            Cell::new(&a.name),
                            Cell::new(crate::scoring::algorithm_label(a)),
                            Cell::new(crate::scanners::pqc_status_str(a.pqc_status)),
                            Cell::new(format!("{:.1}", score.priority)),
                            Cell::new(score.triage_tier),
                            Cell::new(
                                sys.map(|s| s.name.clone())
                                    .unwrap_or_else(|| "-".to_string()),
                            ),
                            Cell::new(
                                a.last_seen_at
                                    .format(&time::format_description::well_known::Rfc3339)
                                    .unwrap_or_default(),
                            ),
                        ]);
                    }
                    println!("{}", table);
                    Ok(0)
                }
            }
        }
        InventoryCommand::Show(args) => {
            let asset = inventory
                .iter()
                .find(|a| a.id == args.id)
                .ok_or_else(|| anyhow!("no inventory entry with id {}", args.id))?;
            let sys = asset
                .system_id
                .and_then(|id| systems.iter().find(|s| s.id == id));
            let score = scoring::score_asset_with_weights(asset, sys, today, &weights);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::json!({
                    "asset": asset,
                    "score": score,
                }))?
            );
            Ok(0)
        }
        InventoryCommand::Edit(args) => {
            let mut inventory = inventory;
            let resolved_system = match args.system.as_deref() {
                Some(spec) => Some(resolve_system_id(&systems, spec)?),
                None => None,
            };
            let asset = inventory
                .iter_mut()
                .find(|a| a.id == args.id)
                .ok_or_else(|| anyhow!("no inventory entry with id {}", args.id))?;

            if args.clear_system {
                asset.system_id = None;
            } else if let Some(sid) = resolved_system {
                asset.system_id = Some(sid);
            }
            if let Some(status) = args.status.as_deref() {
                asset.migration_status = parse_migration_status(status)?;
            }
            if let Some(diff) = args.difficulty.as_deref() {
                asset.migration_difficulty = parse_migration_difficulty(diff)?;
            }
            if let Some(class) = args.classification.as_deref() {
                asset.data_classification = Some(
                    Classification::parse(class)
                        .with_context(|| format!("unknown classification: {}", class))?,
                );
            }
            if let Some(ms) = args.milestone.as_deref() {
                asset.target_milestone = Some(
                    TargetMilestone::parse(ms)
                        .ok_or_else(|| anyhow!("milestone must be one of 2026, 2028, 2030"))?,
                );
            }
            if let Some(year) = args.retention_year {
                asset.data_retention_horizon_year = Some(year);
            }
            if let Some(notes) = &args.notes {
                asset.notes = if notes.is_empty() {
                    None
                } else {
                    Some(notes.clone())
                };
            }
            for rm in &args.remove_tags {
                let r = rm.trim();
                if !r.is_empty() {
                    asset
                        .tags
                        .retain(|existing| !existing.eq_ignore_ascii_case(r));
                }
            }
            for tag in &args.tags {
                let t = tag.trim();
                if !t.is_empty() && !asset.tags.iter().any(|existing| existing == t) {
                    asset.tags.push(t.to_string());
                }
            }
            let sys = asset
                .system_id
                .and_then(|id| systems.iter().find(|s| s.id == id));
            let score = scoring::score_asset_with_weights(asset, sys, today, &weights);
            let id = asset.id;
            storage::save_inventory(&ws, &inventory)?;
            println!(
                "updated asset {} (priority {:.1}, tier {})",
                id, score.priority, score.triage_tier
            );
            Ok(0)
        }
    }
}

fn resolve_system_id(systems: &[System], spec: &str) -> Result<uuid::Uuid> {
    let trimmed = spec.trim();
    if let Ok(id) = uuid::Uuid::parse_str(trimmed) {
        if systems.iter().any(|s| s.id == id) {
            return Ok(id);
        }
        return Err(anyhow!("no system with id {}", id));
    }
    let matches: Vec<&System> = systems
        .iter()
        .filter(|s| s.name.eq_ignore_ascii_case(trimmed))
        .collect();
    match matches.len() {
        0 => Err(anyhow!(
            "no system named '{}' (run `boab system list` to view registered systems)",
            trimmed
        )),
        1 => Ok(matches[0].id),
        _ => Err(anyhow!(
            "multiple systems match '{}'; pass the system UUID instead",
            trimmed
        )),
    }
}

fn resolve_optional_system(ws: &Workspace, spec: Option<&str>) -> Result<Option<uuid::Uuid>> {
    match spec {
        None => Ok(None),
        Some(s) => {
            let systems = storage::load_systems(ws)?;
            Ok(Some(resolve_system_id(&systems, s)?))
        }
    }
}

fn parse_migration_status(value: &str) -> Result<MigrationStatus> {
    match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "not_started" => Ok(MigrationStatus::NotStarted),
        "planned" => Ok(MigrationStatus::Planned),
        "in_progress" => Ok(MigrationStatus::InProgress),
        "migrated" => Ok(MigrationStatus::Migrated),
        "not_applicable" => Ok(MigrationStatus::NotApplicable),
        other => Err(anyhow!(
            "unknown migration status: {} (expected not_started|planned|in_progress|migrated|not_applicable)",
            other
        )),
    }
}

fn migration_status_label(status: MigrationStatus) -> &'static str {
    match status {
        MigrationStatus::NotStarted => "not_started",
        MigrationStatus::Planned => "planned",
        MigrationStatus::InProgress => "in_progress",
        MigrationStatus::Migrated => "migrated",
        MigrationStatus::NotApplicable => "not_applicable",
    }
}

fn parse_asset_type(value: &str) -> Result<crate::model::asset::AssetType> {
    use crate::model::asset::AssetType;
    match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "algorithm" => Ok(AssetType::Algorithm),
        "certificate" | "cert" => Ok(AssetType::Certificate),
        "key" => Ok(AssetType::Key),
        "library_dependency" | "library" | "lib" => Ok(AssetType::LibraryDependency),
        "protocol_endpoint" | "endpoint" | "tls" => Ok(AssetType::ProtocolEndpoint),
        other => Err(anyhow!(
            "unknown asset_type: {} (expected algorithm, certificate, key, library_dependency, or protocol_endpoint)",
            other
        )),
    }
}

fn asset_type_label(t: crate::model::asset::AssetType) -> &'static str {
    use crate::model::asset::AssetType;
    match t {
        AssetType::Algorithm => "algorithm",
        AssetType::Certificate => "certificate",
        AssetType::Key => "key",
        AssetType::LibraryDependency => "library_dependency",
        AssetType::ProtocolEndpoint => "protocol_endpoint",
    }
}

#[derive(Debug, Clone, Copy)]
enum InventorySort {
    Priority,
    Tier,
    Name,
    Algorithm,
    LastSeen,
}

fn parse_inventory_sort(value: &str) -> Result<InventorySort> {
    match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "priority" => Ok(InventorySort::Priority),
        "tier" | "triage_tier" => Ok(InventorySort::Tier),
        "name" => Ok(InventorySort::Name),
        "algorithm" | "algo" => Ok(InventorySort::Algorithm),
        "last_seen" | "lastseen" => Ok(InventorySort::LastSeen),
        other => Err(anyhow!(
            "unknown sort field: {} (expected priority, tier, name, algorithm, or last_seen)",
            other
        )),
    }
}

/// Format an RFC 4180 CSV field, neutralising spreadsheet formula prefixes
/// (`=`, `+`, `-`, `@`, `\t`, `\r`) on untrusted string cells.
fn csv_cell(raw: &str, neutralise_formula: bool) -> String {
    let safe = if neutralise_formula
        && raw
            .chars()
            .next()
            .is_some_and(|c| matches!(c, '=' | '+' | '-' | '@' | '\t' | '\r'))
    {
        format!("'{raw}")
    } else {
        raw.to_string()
    };
    if safe.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", safe.replace('"', "\"\""))
    } else {
        safe
    }
}

fn parse_posture_threshold(value: &str) -> Result<(&'static str, u8)> {
    match value.trim().to_ascii_lowercase().as_str() {
        "low" => Ok(("low", 0)),
        "moderate" => Ok(("moderate", 1)),
        "high" => Ok(("high", 2)),
        "critical" => Ok(("critical", 3)),
        other => Err(anyhow!(
            "unknown posture threshold: {} (expected critical, high, moderate, or low)",
            other
        )),
    }
}

fn posture_rank(posture: &str) -> Option<u8> {
    match posture {
        "low" => Some(0),
        "moderate" => Some(1),
        "high" => Some(2),
        "critical" => Some(3),
        _ => None,
    }
}

fn parse_migration_difficulty(value: &str) -> Result<MigrationDifficulty> {
    match value.trim().to_ascii_lowercase().replace('-', "_").as_str() {
        "trivial" => Ok(MigrationDifficulty::Trivial),
        "low" => Ok(MigrationDifficulty::Low),
        "medium" => Ok(MigrationDifficulty::Medium),
        "high" => Ok(MigrationDifficulty::High),
        "hardware_locked" => Ok(MigrationDifficulty::HardwareLocked),
        other => Err(anyhow!(
            "unknown migration difficulty: {} (expected trivial|low|medium|high|hardware_locked)",
            other
        )),
    }
}

fn cmd_scan(workspace_root: &std::path::Path, sub: &ScanCommand) -> Result<i32> {
    use crate::scanners::codebase::{self, CodebaseOptions};

    match sub {
        ScanCommand::Codebase(args) => {
            let ws = Workspace::open(workspace_root)?;
            let system_id = resolve_optional_system(&ws, args.system.as_deref())?;
            let path = match (args.path.as_ref(), args.git.as_ref()) {
                (Some(p), _) => p.clone(),
                (None, Some(_url)) => {
                    eprintln!("git cloning is not yet implemented; pass a local path instead");
                    return Ok(EXIT_NOT_IMPLEMENTED);
                }
                (None, None) => return Err(anyhow!("missing path or --git URL")),
            };
            let opts = CodebaseOptions {
                include: args.include.clone(),
                exclude: args.exclude.clone(),
                name: args.name.clone(),
            };
            let mut scan = codebase::scan_path(&path, &opts)?;
            let inventory_count =
                crate::observations::commit_local(&mut scan, &ws, system_id)?.len();
            println!(
                "scan {} complete: {} findings, inventory {} entries",
                scan.id,
                scan.findings.len(),
                inventory_count
            );
            Ok(scan_exit(&scan))
        }
        ScanCommand::Tls(args) => {
            use crate::scanners::tls::{self, TlsOptions};
            let ws = Workspace::open(workspace_root)?;
            let cfg = crate::config::load(&ws)?;
            let system_id = resolve_optional_system(&ws, args.system.as_deref())?;
            let mut targets = args.targets.clone();
            if let Some(file) = &args.targets_file {
                targets.extend(tls::read_targets_file(file)?);
            }
            if targets.is_empty() {
                return Err(anyhow!(
                    "no TLS targets specified; pass host:port or --targets-file"
                ));
            }
            let opts = TlsOptions {
                rate_limit: args
                    .rate_limit
                    .clone()
                    .or_else(|| Some(cfg.scanner.default_rate_limit.clone())),
                timeout_seconds: args
                    .timeout_seconds
                    .unwrap_or(cfg.scanner.tls_timeout_seconds),
                probe_hsts: args.probe_hsts,
                probe_pqc: args.probe_pqc || cfg.scanner.probe_pqc,
                exclude: args.exclude.clone(),
                name: args.name.clone(),
                air_gapped: cfg.scanner.air_gapped,
            };
            let rt = tokio::runtime::Runtime::new()?;
            let scans = rt.block_on(tls::scan_targets(&targets, &opts))?;
            let failed = scans.is_empty()
                || scans
                    .iter()
                    .any(|s| s.status != crate::model::scan::ScanStatus::Completed);
            let mut inventory_count = 0usize;
            for mut scan in scans {
                inventory_count =
                    crate::observations::commit_local(&mut scan, &ws, system_id)?.len();
                println!(
                    "tls scan {} target={} status={:?} findings={}",
                    scan.id,
                    scan.target,
                    scan.status,
                    scan.findings.len()
                );
            }
            println!("inventory now has {} entries", inventory_count);
            Ok(i32::from(failed))
        }
        ScanCommand::Certs(args) => {
            use crate::scanners::cert_store::{self, CertStoreOptions};
            let ws = Workspace::open(workspace_root)?;
            let system_id = resolve_optional_system(&ws, args.system.as_deref())?;
            let opts = CertStoreOptions {
                password_file: args.password_file.clone(),
                name: args.name.clone(),
                host: args.host.clone(),
            };
            let mut scan = cert_store::scan_path(&args.path, &opts)?;
            let inventory_count =
                crate::observations::commit_local(&mut scan, &ws, system_id)?.len();
            println!(
                "cert scan {} complete: {} findings, inventory {} entries",
                scan.id,
                scan.findings.len(),
                inventory_count
            );
            Ok(scan_exit(&scan))
        }
        ScanCommand::Host(args) => {
            use crate::scanners::host::{self, HostScanOptions};
            let ws = Workspace::open(workspace_root)?;
            let system_id = resolve_optional_system(&ws, args.system.as_deref())?;
            let opts = HostScanOptions {
                host: args.host.clone(),
                name: args.name.clone(),
                skip_user_keys: args.skip_user_keys,
            };
            let mut scan = host::scan_root(&args.root, &opts)?;
            let inventory_count =
                crate::observations::commit_local(&mut scan, &ws, system_id)?.len();
            println!(
                "host scan {} complete: {} findings, inventory {} entries",
                scan.id,
                scan.findings.len(),
                inventory_count
            );
            Ok(scan_exit(&scan))
        }
        ScanCommand::Kms(args) => {
            use crate::scanners::kms::{self, KmsOptions, Provider};
            let ws = Workspace::open(workspace_root)?;
            let system_id = resolve_optional_system(&ws, args.system.as_deref())?;
            let provider = match args.provider.as_deref() {
                Some(p) => Some(Provider::parse(p).ok_or_else(|| {
                    anyhow!("unknown provider: {} (expected aws, azure or gcp)", p)
                })?),
                None => None,
            };
            let opts = KmsOptions {
                provider,
                name: args.name.clone(),
            };
            let mut scan = kms::scan_files(&args.files, &opts)?;
            let inventory_count =
                crate::observations::commit_local(&mut scan, &ws, system_id)?.len();
            println!(
                "kms scan {} complete: {} keys, inventory {} entries",
                scan.id,
                scan.findings.len(),
                inventory_count
            );
            Ok(scan_exit(&scan))
        }
        ScanCommand::Run(args) => cmd_scan_run(workspace_root, args),
        ScanCommand::Import(args) => cmd_scan_import(workspace_root, args),
    }
}

/// 1 for a scan that could not read everything, after saying why.
fn scan_exit(scan: &crate::model::scan::Scan) -> i32 {
    note_omitted(scan);
    match &scan.error_message {
        Some(problem) => {
            eprintln!("warning: {}: {problem}", scan.target);
            1
        }
        None => 0,
    }
}

/// Every algorithm is in the inventory, but not every use of it is listed.
fn note_omitted(scan: &crate::model::scan::Scan) {
    if let Some(n) = scan.config["omitted_findings"].as_u64() {
        eprintln!("note: {}: {n} more use(s) of the algorithms found are not listed one by one; the inventory is complete", scan.target);
    }
}

fn cmd_scan_import(
    workspace_root: &std::path::Path,
    args: &crate::cli::ScanImportArgs,
) -> Result<i32> {
    let ws = Workspace::open(workspace_root)?;
    let system_id = resolve_optional_system(&ws, args.system.as_deref())?;
    let mut imported = 0usize;
    let mut total_findings = 0usize;
    let mut inventory_count = storage::load_inventory(&ws)?.len();

    for path in &args.files {
        let mut scan: crate::model::scan::Scan = storage::read_json(path)
            .with_context(|| format!("import scan record from {}", path.display()))?;
        total_findings += scan.findings.len();
        inventory_count =
            crate::dedup::promote_into_workspace_for_system(&mut scan, &ws, system_id)?.len();
        imported += 1;
    }
    println!(
        "imported {} scan(s): {} findings, inventory {} entries",
        imported, total_findings, inventory_count
    );
    Ok(0)
}

fn cmd_scan_run(workspace_root: &std::path::Path, args: &crate::cli::ScanRunArgs) -> Result<i32> {
    use crate::targets::{self, TargetKind};

    let ws = Workspace::open(workspace_root)?;
    let report_theme = if args.report {
        Some(crate::report::html::HtmlTheme::parse(&args.theme)?)
    } else {
        None
    };
    if let Some(label) = args.snapshot.as_deref() {
        crate::snapshot::validate_label(label)?;
    }
    let cfg = config::load(&ws)?;
    let manifest_path = targets::resolve_read_path(&ws, args.file.as_deref()).ok_or_else(|| {
        anyhow!(
            "no target manifest found; add targets with `boab target add ...` or create boab.toml"
        )
    })?;
    let manifest_id = manifest_path.canonicalize()?;
    let manifest = targets::load(&manifest_path)?;
    let base_dir = targets::base_dir_for(&ws, &manifest_path);

    let selected: Vec<&targets::ScanTarget> = match args.target.as_deref() {
        Some(name) => {
            let found: Vec<_> = manifest
                .targets
                .iter()
                .filter(|t| t.name.eq_ignore_ascii_case(name))
                .collect();
            if found.is_empty() {
                return Err(anyhow!(
                    "no target named '{}' in {}",
                    name,
                    manifest_path.display()
                ));
            }
            found
        }
        None => manifest.targets.iter().collect(),
    };

    if selected.is_empty() {
        anyhow::bail!(
            "no targets configured in {} (add one with `boab target add`)",
            manifest_path.display()
        );
    }

    if args.dry_run {
        return dry_run_scan_targets(
            &ws,
            &cfg,
            &manifest_path,
            &base_dir,
            &selected,
            args,
            report_theme,
        );
    }

    let started_at = time::OffsetDateTime::now_utc();
    let before_count = storage::load_inventory(&ws)?.len();
    let mut failed_targets = 0usize;
    let mut succeeded_targets = 0usize;

    let mut run_outcomes = Vec::new();
    for target in selected {
        let system_id = match resolve_optional_system(&ws, target.system.as_deref()) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("target '{}' failed: {:#}", target.name, e);
                failed_targets += 1;
                run_outcomes.push((target.name.clone(), false));
                continue;
            }
        };

        let mut recorded_failure = false;
        let outcome: Result<usize> = (|| match target.kind {
            TargetKind::Codebase => {
                let raw = target
                    .path
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing path"))?;
                let path = targets::resolve_relative(&base_dir, raw);
                let opts = crate::scanners::codebase::CodebaseOptions {
                    include: target.include.clone(),
                    exclude: target.exclude.clone(),
                    name: Some(target.name.clone()),
                };
                crate::scanners::codebase::scan_path(&path, &opts).and_then(|mut scan| {
                    let findings = scan.findings.len();
                    crate::observations::commit_local(&mut scan, &ws, system_id)?;
                    note_omitted(&scan);
                    if let Some(error) = scan.error_message {
                        recorded_failure = true;
                        anyhow::bail!(error);
                    }
                    Ok(findings)
                })
            }
            TargetKind::Certs => {
                let raw = target
                    .path
                    .as_deref()
                    .ok_or_else(|| anyhow!("missing path"))?;
                let path = targets::resolve_relative(&base_dir, raw);
                let password_file = target
                    .password_file
                    .as_deref()
                    .map(|p| targets::resolve_relative(&base_dir, p));
                let opts = crate::scanners::cert_store::CertStoreOptions {
                    password_file,
                    name: Some(target.name.clone()),
                    host: target.host.clone(),
                };
                crate::scanners::cert_store::scan_path(&path, &opts).and_then(|mut scan| {
                    let findings = scan.findings.len();
                    crate::observations::commit_local(&mut scan, &ws, system_id)?;
                    if let Some(error) = scan.error_message {
                        recorded_failure = true;
                        anyhow::bail!(error);
                    }
                    Ok(findings)
                })
            }
            TargetKind::Host => {
                let raw = target
                    .root
                    .as_deref()
                    .or(target.path.as_deref())
                    .unwrap_or_else(|| std::path::Path::new("/"));
                let root = targets::resolve_relative(&base_dir, raw);
                let opts = crate::scanners::host::HostScanOptions {
                    host: target.host.clone(),
                    name: Some(target.name.clone()),
                    skip_user_keys: target.skip_user_keys,
                };
                crate::scanners::host::scan_root(&root, &opts).and_then(|mut scan| {
                    let findings = scan.findings.len();
                    crate::observations::commit_local(&mut scan, &ws, system_id)?;
                    if let Some(error) = scan.error_message {
                        recorded_failure = true;
                        anyhow::bail!(error);
                    }
                    Ok(findings)
                })
            }
            TargetKind::Kms => {
                let provider = match target.provider.as_deref() {
                    Some(p) => Some(crate::scanners::kms::Provider::parse(p).ok_or_else(|| {
                        anyhow!("unknown provider: {} (expected aws, azure or gcp)", p)
                    })?),
                    None => None,
                };
                let files: Vec<std::path::PathBuf> = target
                    .files
                    .iter()
                    .map(|f| targets::resolve_relative(&base_dir, f))
                    .collect();
                let opts = crate::scanners::kms::KmsOptions {
                    provider,
                    name: Some(target.name.clone()),
                };
                crate::scanners::kms::scan_files(&files, &opts).and_then(|mut scan| {
                    let findings = scan.findings.len();
                    crate::observations::commit_local(&mut scan, &ws, system_id)?;
                    if let Some(error) = scan.error_message {
                        recorded_failure = true;
                        anyhow::bail!(error);
                    }
                    Ok(findings)
                })
            }
            TargetKind::Tls => {
                let mut endpoints = target.endpoints.clone();
                if let Some(tf) = target.targets_file.as_deref() {
                    let resolved = targets::resolve_relative(&base_dir, tf);
                    endpoints.extend(crate::scanners::tls::read_targets_file(&resolved)?);
                }
                let opts = crate::scanners::tls::TlsOptions {
                    rate_limit: target
                        .rate_limit
                        .clone()
                        .or_else(|| Some(cfg.scanner.default_rate_limit.clone())),
                    timeout_seconds: target
                        .timeout_seconds
                        .unwrap_or(cfg.scanner.tls_timeout_seconds),
                    probe_hsts: target.probe_hsts,
                    probe_pqc: target.probe_pqc || cfg.scanner.probe_pqc,
                    exclude: target.exclude.clone(),
                    name: Some(target.name.clone()),
                    air_gapped: cfg.scanner.air_gapped,
                };
                let rt = tokio::runtime::Runtime::new()?;
                rt.block_on(crate::scanners::tls::scan_targets(&endpoints, &opts))
                    .and_then(|scans| {
                        let failed = scans
                            .iter()
                            .filter(|s| s.status != crate::model::scan::ScanStatus::Completed)
                            .count();
                        if scans.is_empty() {
                            anyhow::bail!("no endpoints assessed");
                        }
                        let mut findings = 0usize;
                        for mut scan in scans {
                            findings += scan.findings.len();
                            crate::observations::commit_local(&mut scan, &ws, system_id)?;
                        }
                        if failed > 0 {
                            recorded_failure = true;
                            anyhow::bail!("{failed} endpoint(s) failed");
                        }
                        Ok(findings)
                    })
            }
        })();
        run_outcomes.push((target.name.clone(), outcome.is_ok() || recorded_failure));
        match outcome {
            Ok(findings) => {
                succeeded_targets += 1;
                println!(
                    "[ok] {} ({}): {} finding(s)",
                    target.name,
                    target.kind.as_str(),
                    findings
                );
            }
            Err(e) => {
                failed_targets += 1;
                eprintln!("[fail] {} ({}): {:#}", target.name, target.kind.as_str(), e);
            }
        }
    }

    let ws = ws.locked()?;
    storage::finish_run(
        &ws,
        &manifest_id,
        &manifest.targets,
        started_at,
        run_outcomes,
    )?;
    let after_count = storage::load_inventory(&ws)?.len();
    let added = after_count.saturating_sub(before_count);
    println!(
        "run complete: {} succeeded, {} failed; inventory {} entries (+{} new)",
        succeeded_targets, failed_targets, after_count, added
    );

    if let Some(label) = args.snapshot.as_deref() {
        let (snap, path) = crate::snapshot::save(&ws, Some(label), None)?;
        println!(
            "saved snapshot '{}' to {} (sha256: {})",
            snap.label,
            path.display(),
            &snap.content_sha256[..12]
        );
    }

    if let Some(theme) = report_theme {
        let reports_dir = ws.reports_dir();
        crate::report::json::write(&ws, &reports_dir.join("report.json"))?;
        crate::report::cbom::write(&ws, &reports_dir.join("bom.cdx.json"))?;
        crate::report::sarif::write(&ws, &reports_dir.join("boab.sarif.json"))?;
        crate::report::markdown::write(&ws, &reports_dir.join("readiness.md"))?;
        crate::report::html::write_with_theme(&ws, &reports_dir.join("readiness.html"), theme)?;
        println!(
            "wrote json, cbom, sarif, md and html reports to {}",
            reports_dir.display()
        );
    }

    if failed_targets > 0 {
        Ok(1)
    } else {
        Ok(0)
    }
}

fn dry_run_scan_targets(
    ws: &Workspace,
    cfg: &config::Config,
    manifest_path: &std::path::Path,
    base_dir: &std::path::Path,
    selected: &[&crate::targets::ScanTarget],
    args: &crate::cli::ScanRunArgs,
    report_theme: Option<crate::report::html::HtmlTheme>,
) -> Result<i32> {
    use crate::targets::{self, TargetKind};
    use std::collections::HashSet;

    println!(
        "dry run: manifest {} ({} target(s), air_gapped = {})",
        manifest_path.display(),
        selected.len(),
        cfg.scanner.air_gapped
    );
    let mut errors = 0usize;
    let mut network_targets = 0usize;

    for target in selected {
        let mut issues: Vec<String> = Vec::new();
        if let Some(sys) = target.system.as_deref() {
            if let Err(e) = resolve_optional_system(ws, Some(sys)) {
                issues.push(format!("{e}"));
            }
        }
        let detail = match target.kind {
            TargetKind::Codebase => match target.path.as_deref() {
                Some(raw) => {
                    let resolved = targets::resolve_relative(base_dir, raw);
                    if !resolved.exists() {
                        issues.push(format!("path does not exist: {}", resolved.display()));
                    }
                    format!("offline, path {}", resolved.display())
                }
                None => {
                    issues.push("missing path".into());
                    "offline".into()
                }
            },
            TargetKind::Certs => match target.path.as_deref() {
                Some(raw) => {
                    let resolved = targets::resolve_relative(base_dir, raw);
                    if !resolved.exists() {
                        issues.push(format!("path does not exist: {}", resolved.display()));
                    }
                    if let Some(pw) = target.password_file.as_deref() {
                        let pw_path = targets::resolve_relative(base_dir, pw);
                        if !pw_path.exists() {
                            issues.push(format!(
                                "password file does not exist: {}",
                                pw_path.display()
                            ));
                        }
                    }
                    format!("offline, path {}", resolved.display())
                }
                None => {
                    issues.push("missing path".into());
                    "offline".into()
                }
            },
            TargetKind::Host => match target.root.as_deref() {
                Some(raw) => {
                    let resolved = targets::resolve_relative(base_dir, raw);
                    if !resolved.exists() {
                        issues.push(format!("root does not exist: {}", resolved.display()));
                    }
                    format!("offline, root {}", resolved.display())
                }
                None => {
                    issues.push("missing root".into());
                    "offline".into()
                }
            },
            TargetKind::Kms => {
                if let Some(p) = target.provider.as_deref() {
                    if crate::scanners::kms::Provider::parse(p).is_none() {
                        issues.push(format!(
                            "unknown provider: {} (expected aws, azure or gcp)",
                            p
                        ));
                    }
                }
                if target.files.is_empty() {
                    issues.push("no KMS export files specified".into());
                } else {
                    for f in &target.files {
                        let resolved = targets::resolve_relative(base_dir, f);
                        if !resolved.exists() {
                            issues.push(format!("file does not exist: {}", resolved.display()));
                        }
                    }
                }
                format!("offline, {} file(s)", target.files.len())
            }
            TargetKind::Tls => {
                network_targets += 1;
                if target.probe_hsts && cfg.scanner.air_gapped {
                    issues.push("--probe-hsts is forbidden while scanner.air_gapped = true".into());
                }
                let rate = target
                    .rate_limit
                    .as_deref()
                    .unwrap_or(cfg.scanner.default_rate_limit.as_str());
                if crate::scanners::tls::parse_rate_limit(rate).is_none() {
                    issues.push(format!("invalid rate limit: {}", rate));
                }
                let timeout = target
                    .timeout_seconds
                    .unwrap_or(cfg.scanner.tls_timeout_seconds);
                if timeout == 0 || timeout > crate::scanners::tls::MAX_TIMEOUT_SECONDS {
                    issues.push(format!(
                        "timeout_seconds must be between 1 and {}",
                        crate::scanners::tls::MAX_TIMEOUT_SECONDS
                    ));
                }
                let mut endpoints = target.endpoints.clone();
                if let Some(tf) = target.targets_file.as_deref() {
                    let resolved = targets::resolve_relative(base_dir, tf);
                    match crate::scanners::tls::read_targets_file(&resolved) {
                        Ok(list) => endpoints.extend(list),
                        Err(e) => issues.push(format!("{e}")),
                    }
                }
                let excluded: HashSet<String> = target
                    .exclude
                    .iter()
                    .map(|e| e.trim().to_ascii_lowercase())
                    .collect();
                let mut seen: HashSet<String> = HashSet::new();
                let active: Vec<String> = endpoints
                    .into_iter()
                    .map(|e| e.trim().to_string())
                    .filter(|e| !e.is_empty())
                    .filter(|e| !excluded.contains(&e.to_ascii_lowercase()))
                    .filter(|e| seen.insert(e.to_ascii_lowercase()))
                    .collect();
                if active.is_empty() && issues.is_empty() {
                    issues.push("no active TLS endpoints after excludes".into());
                }
                format!(
                    "network: TLS, {} endpoint(s), rate {}, timeout {}s",
                    active.len(),
                    rate,
                    timeout
                )
            }
        };

        let sys_note = target
            .system
            .as_deref()
            .map(|s| format!(", system '{}'", s))
            .unwrap_or_default();
        if issues.is_empty() {
            println!(
                "  [ok] {} ({}): {}{}",
                target.name,
                target.kind.as_str(),
                detail,
                sys_note
            );
        } else {
            errors += 1;
            eprintln!(
                "  [error] {} ({}): {}",
                target.name,
                target.kind.as_str(),
                issues.join("; ")
            );
        }
    }

    if let Some(label) = args.snapshot.as_deref() {
        println!("  [plan] would save snapshot '{}'", label);
    }
    if let Some(theme) = report_theme {
        println!(
            "  [plan] would write json, cbom, sarif, md and html reports (theme {}) to {}",
            theme.as_str(),
            ws.reports_dir().display()
        );
    }
    println!(
        "dry run summary: {} valid, {} invalid, {} network target(s) (no scans executed)",
        selected.len() - errors,
        errors,
        network_targets
    );
    Ok(i32::from(errors > 0))
}

fn cmd_plan(workspace_root: &std::path::Path, sub: &PlanCommand) -> Result<i32> {
    let ws = Workspace::open_locked(workspace_root)?;
    match sub {
        PlanCommand::Generate(args) => {
            let milestone = crate::plan::parse_milestone(&args.milestone)?;
            let plan = crate::plan::generate(&ws, milestone, args.name.clone())?;
            crate::plan::save(&ws, &plan)?;
            println!(
                "plan {} generated for {}: {} items",
                plan.id,
                milestone.year(),
                plan.items.len()
            );
            Ok(0)
        }
        PlanCommand::List(args) => {
            let plans = storage::list_plans(&ws)?;
            match args.format.to_ascii_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&plans)?);
                    Ok(0)
                }
                "csv" => {
                    println!("id,name,milestone,item_count,generated_at");
                    for p in &plans {
                        let generated = p
                            .generated_at
                            .format(&time::format_description::well_known::Rfc3339)
                            .unwrap_or_default();
                        let fields = [
                            p.id.to_string(),
                            csv_cell(&p.name, true),
                            p.milestone.year().to_string(),
                            p.items.len().to_string(),
                            generated,
                        ];
                        println!("{}", fields.join(","));
                    }
                    Ok(0)
                }
                "table" => {
                    if plans.is_empty() {
                        println!("(no plans)");
                        return Ok(0);
                    }
                    let mut t = Table::new();
                    t.load_style(presets::UTF8_FULL);
                    t.set_header(vec!["ID", "NAME", "MILESTONE", "ITEMS", "GENERATED"]);
                    for p in &plans {
                        t.add_row(vec![
                            Cell::new(p.id),
                            Cell::new(&p.name),
                            Cell::new(p.milestone.year()),
                            Cell::new(p.items.len()),
                            Cell::new(
                                p.generated_at
                                    .format(&time::format_description::well_known::Rfc3339)
                                    .unwrap_or_default(),
                            ),
                        ]);
                    }
                    println!("{}", t);
                    Ok(0)
                }
                other => Err(anyhow!(
                    "unknown list format: {} (expected table, json, or csv)",
                    other
                )),
            }
        }
        PlanCommand::Show(args) => {
            let plan = storage::load_plan(&ws, args.id)?;
            match args.format.to_ascii_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&plan)?);
                    Ok(0)
                }
                "table" => {
                    let complete = plan
                        .items
                        .iter()
                        .filter(|i| i.status == crate::model::plan::PlanItemStatus::Complete)
                        .count();
                    println!(
                        "Plan: {} (milestone {}, {}/{} complete)",
                        plan.name,
                        plan.milestone.year(),
                        complete,
                        plan.items.len()
                    );
                    if plan.items.is_empty() {
                        println!("(no items)");
                        return Ok(0);
                    }
                    let mut t = Table::new();
                    t.load_style(presets::UTF8_FULL);
                    t.set_header(vec![
                        "ITEM ID",
                        "ASSET",
                        "ALGORITHM",
                        "TIER",
                        "PRIORITY",
                        "STATUS",
                        "TARGET DATE",
                        "ASSIGNEE",
                    ]);
                    for item in &plan.items {
                        let date = item
                            .target_date
                            .map(|d| {
                                format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
                            })
                            .unwrap_or_else(|| "-".to_string());
                        t.add_row(vec![
                            Cell::new(item.id),
                            Cell::new(&item.asset_name),
                            Cell::new(&item.algorithm_name),
                            Cell::new(item.triage_tier),
                            Cell::new(format!("{:.1}", item.priority)),
                            Cell::new(crate::plan::item_status_str(item.status)),
                            Cell::new(date),
                            Cell::new(item.assignee.as_deref().unwrap_or("-")),
                        ]);
                    }
                    println!("{}", t);
                    Ok(0)
                }
                "md" | "markdown" => {
                    let complete = plan
                        .items
                        .iter()
                        .filter(|i| i.status == crate::model::plan::PlanItemStatus::Complete)
                        .count();
                    println!("# {} (ASD {} milestone)", plan.name, plan.milestone.year());
                    println!();
                    println!(
                        "- **Plan ID:** `{}`\n- **Progress:** {}/{} complete",
                        plan.id,
                        complete,
                        plan.items.len()
                    );
                    println!();
                    if plan.items.is_empty() {
                        println!("_No items in this transition plan._");
                        return Ok(0);
                    }
                    println!(
                        "| Status | Tier | Priority | Asset | Algorithm | Target Date | Assignee | Action |"
                    );
                    println!("| --- | ---: | ---: | --- | --- | --- | --- | --- |");
                    for item in &plan.items {
                        let date = item
                            .target_date
                            .map(|d| {
                                format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
                            })
                            .unwrap_or_else(|| "-".to_string());
                        let esc = |s: &str| s.replace('|', "\\|").replace(['\r', '\n'], " ");
                        println!(
                            "| `{}` | {} | {:.1} | {} | {} | {} | {} | {} |",
                            crate::plan::item_status_str(item.status),
                            item.triage_tier,
                            item.priority,
                            esc(&item.asset_name),
                            esc(&item.algorithm_name),
                            date,
                            esc(item.assignee.as_deref().unwrap_or("-")),
                            esc(&item.target_action),
                        );
                    }
                    Ok(0)
                }
                "csv" => {
                    println!("item_id,asset_id,asset_name,algorithm,triage_tier,priority,status,target_date,assignee,target_action,notes");
                    for item in &plan.items {
                        let date = item
                            .target_date
                            .map(|d| {
                                format!("{:04}-{:02}-{:02}", d.year(), u8::from(d.month()), d.day())
                            })
                            .unwrap_or_default();
                        let fields = [
                            item.id.to_string(),
                            item.crypto_asset_id.to_string(),
                            csv_cell(&item.asset_name, true),
                            csv_cell(&item.algorithm_name, true),
                            item.triage_tier.to_string(),
                            format!("{:.1}", item.priority),
                            crate::plan::item_status_str(item.status).to_string(),
                            date,
                            csv_cell(item.assignee.as_deref().unwrap_or(""), true),
                            csv_cell(&item.target_action, true),
                            csv_cell(item.notes.as_deref().unwrap_or(""), true),
                        ];
                        println!("{}", fields.join(","));
                    }
                    Ok(0)
                }
                other => Err(anyhow!(
                    "unknown plan show format: {} (expected json, table, md, or csv)",
                    other
                )),
            }
        }
        PlanCommand::Edit(args) => {
            let status = args
                .status
                .as_deref()
                .map(crate::plan::parse_item_status)
                .transpose()?;
            let edit = crate::plan::PlanItemEdit {
                status,
                assignee: args.assignee.as_deref(),
                target_date: args.target_date.as_deref(),
                action: args.action.as_deref(),
                notes: args.notes.as_deref(),
            };
            let (_, matched_id) = crate::plan::edit_item(&ws, args.plan_id, args.item_id, &edit)?;
            println!("updated plan item {} in plan {}", matched_id, args.plan_id);
            Ok(0)
        }
        PlanCommand::Regenerate(args) => {
            let plan = crate::plan::regenerate(&ws, args.id)?;
            crate::plan::save(&ws, &plan)?;
            println!(
                "plan {} regenerated: {} items (user edits preserved)",
                plan.id,
                plan.items.len()
            );
            Ok(0)
        }
    }
}

fn cmd_vendor(workspace_root: &std::path::Path, sub: &VendorCommand) -> Result<i32> {
    let ws = Workspace::open_locked(workspace_root)?;
    match sub {
        VendorCommand::List(args) => {
            let merged = crate::vendor::load_merged(&ws)?;
            match args.format.to_ascii_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&merged.entries)?);
                    Ok(0)
                }
                "csv" => {
                    println!("vendor,product,pqc_status,target_date,source_url,source_note");
                    for e in &merged.entries {
                        let fields = [
                            csv_cell(&e.vendor, true),
                            csv_cell(&e.product, true),
                            crate::scanners::pqc_status_str(e.pqc_status).to_string(),
                            csv_cell(e.target_date.as_deref().unwrap_or(""), true),
                            csv_cell(e.source_url.as_deref().unwrap_or(""), true),
                            csv_cell(e.source_note.as_deref().unwrap_or(""), true),
                        ];
                        println!("{}", fields.join(","));
                    }
                    Ok(0)
                }
                "table" => {
                    if merged.entries.is_empty() {
                        println!("(no vendor entries)");
                        return Ok(0);
                    }
                    let mut t = Table::new();
                    t.load_style(presets::UTF8_FULL);
                    t.set_header(vec!["VENDOR", "PRODUCT", "PQC", "TARGET", "SOURCE"]);
                    for e in &merged.entries {
                        t.add_row(vec![
                            Cell::new(&e.vendor),
                            Cell::new(&e.product),
                            Cell::new(crate::scanners::pqc_status_str(e.pqc_status)),
                            Cell::new(e.target_date.clone().unwrap_or_else(|| "-".into())),
                            Cell::new(e.source_url.clone().unwrap_or_else(|| "-".into())),
                        ]);
                    }
                    println!("{}", t);
                    Ok(0)
                }
                other => Err(anyhow!(
                    "unknown list format: {} (expected table, json, or csv)",
                    other
                )),
            }
        }
        VendorCommand::Search(args) => {
            let merged = crate::vendor::load_merged(&ws)?;
            let results = merged.search(&args.term);
            match args.format.to_ascii_lowercase().as_str() {
                "json" => {
                    println!("{}", serde_json::to_string_pretty(&results)?);
                    Ok(0)
                }
                "csv" => {
                    println!("vendor,product,pqc_status,target_date,source_url,source_note");
                    for e in results {
                        let fields = [
                            csv_cell(&e.vendor, true),
                            csv_cell(&e.product, true),
                            crate::scanners::pqc_status_str(e.pqc_status).to_string(),
                            csv_cell(e.target_date.as_deref().unwrap_or(""), true),
                            csv_cell(e.source_url.as_deref().unwrap_or(""), true),
                            csv_cell(e.source_note.as_deref().unwrap_or(""), true),
                        ];
                        println!("{}", fields.join(","));
                    }
                    Ok(0)
                }
                "table" => {
                    if results.is_empty() {
                        println!("(no matches for {})", args.term);
                        return Ok(0);
                    }
                    let mut t = Table::new();
                    t.load_style(presets::UTF8_FULL);
                    t.set_header(vec!["VENDOR", "PRODUCT", "PQC", "TARGET"]);
                    for e in results {
                        t.add_row(vec![
                            Cell::new(&e.vendor),
                            Cell::new(&e.product),
                            Cell::new(crate::scanners::pqc_status_str(e.pqc_status)),
                            Cell::new(e.target_date.clone().unwrap_or_else(|| "-".into())),
                        ]);
                    }
                    println!("{}", t);
                    Ok(0)
                }
                other => Err(anyhow!(
                    "unknown list format: {} (expected table, json, or csv)",
                    other
                )),
            }
        }
        VendorCommand::Add(args) => {
            use crate::model::asset::PqcStatus;
            use crate::model::vendor::VendorEntry;
            let status = match args.pqc_status.to_ascii_lowercase().as_str() {
                "vulnerable" => PqcStatus::Vulnerable,
                "hybrid" => PqcStatus::Hybrid,
                "resistant" => PqcStatus::Resistant,
                "symmetric_ok" => PqcStatus::SymmetricOk,
                "unknown" => PqcStatus::Unknown,
                other => {
                    return Err(anyhow!(
                        "unknown pqc_status: {} (expected vulnerable|hybrid|resistant|symmetric_ok|unknown)",
                        other
                    ))
                }
            };
            let mut overrides = storage::load_vendor_overrides(&ws)?;
            let entry = VendorEntry {
                vendor: args.vendor.clone(),
                product: args.product.clone(),
                pqc_status: status,
                target_date: args.target_date.clone(),
                source_url: args.source_url.clone(),
                source_note: args.source_note.clone(),
                last_verified_at: Some(time::OffsetDateTime::now_utc()),
            };
            let key = entry.key();
            if let Some(existing) = overrides.entries.iter_mut().find(|e| e.key() == key) {
                *existing = entry;
            } else {
                overrides.entries.push(entry);
            }
            storage::save_vendor_overrides(&ws, &overrides)?;
            println!("vendor override saved");
            Ok(0)
        }
    }
}

fn cmd_report(workspace_root: &std::path::Path, args: &crate::cli::ReportArgs) -> Result<i32> {
    let ws = Workspace::open_locked(workspace_root)?;
    let format = match &args.format {
        Some(format) => format.to_ascii_lowercase(),
        None => config::load(&ws)?.reporting.default_format,
    };
    // Validate push settings before writing anything, so a bad flag fails fast.
    let push_request = if args.push {
        if format != "cbom" {
            return Err(anyhow!("--push requires --format cbom"));
        }
        Some(push_request(&args.push_options)?)
    } else {
        None
    };
    let html_theme = if format == "html" || format == "pdf" {
        crate::report::html::HtmlTheme::parse(&args.theme)?
    } else if !args.theme.eq_ignore_ascii_case("auto") {
        return Err(anyhow!(
            "--theme is only supported with --format html or --format pdf"
        ));
    } else {
        crate::report::html::HtmlTheme::Auto
    };
    if args.title.is_some() && format != "pdf" {
        return Err(anyhow!("--title is only supported with --format pdf"));
    }
    if args.browser.is_some() && format != "pdf" {
        return Err(anyhow!("--browser is only supported with --format pdf"));
    }
    let default_name = match format.as_str() {
        "json" => "report.json",
        "cbom" => "bom.cdx.json",
        "md" => "readiness.md",
        "html" => "readiness.html",
        "pdf" => "readiness.pdf",
        "sarif" => "boab.sarif.json",
        other => return Err(anyhow!("unknown report format: {}", other)),
    };
    let out_path = args
        .output
        .clone()
        .unwrap_or_else(|| ws.reports_dir().join(default_name));

    match format.as_str() {
        "json" => crate::report::json::write(&ws, &out_path)?,
        "cbom" => crate::report::cbom::write(&ws, &out_path)?,
        "md" => crate::report::markdown::write(&ws, &out_path)?,
        "html" => crate::report::html::write_with_theme(&ws, &out_path, html_theme)?,
        "pdf" => {
            let pdf_opts = crate::report::pdf::PdfOptions {
                theme: html_theme,
                title: args.title.clone(),
                browser: args.browser.clone(),
            };
            crate::report::pdf::write(&ws, &out_path, &pdf_opts)?;
        }
        "sarif" => crate::report::sarif::write(&ws, &out_path)?,
        _ => unreachable!(),
    }
    println!("wrote {} report to {}", format, out_path.display());
    if let Some(request) = push_request {
        let (body, spec_version) = crate::push::load_cbom(&out_path)?;
        drop(ws);
        report_push(&crate::push::push(&request, &body, &spec_version)?);
    }
    Ok(0)
}

fn cmd_push(workspace_root: &std::path::Path, args: &crate::cli::PushArgs) -> Result<i32> {
    let request = push_request(&args.options)?;
    let source = match &args.file {
        Some(path) => path.clone(),
        None => Workspace::open_locked(workspace_root)?
            .reports_dir()
            .join("bom.cdx.json"),
    };
    let (body, spec_version) = crate::push::load_cbom(&source)?;
    report_push(&crate::push::push(&request, &body, &spec_version)?);
    Ok(0)
}

fn push_request(opts: &crate::cli::PushOptions) -> Result<crate::push::PushRequest> {
    let url = opts
        .url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(str::to_string)
        .ok_or_else(|| anyhow!("no push URL configured; pass --url or set BOAB_PUSH_URL"))?;
    let endpoint = crate::push::Endpoint::parse(&url)?;
    if !endpoint.https && !opts.insecure {
        return Err(anyhow!(
            "refusing to push over plain HTTP to {}; use https:// or pass --insecure",
            crate::push::redact_url(&url)
        ));
    }
    let headers = opts
        .headers
        .iter()
        .map(|raw| crate::push::parse_header(raw))
        .collect::<Result<Vec<_>>>()?;
    if let Some(run_id) = &opts.run_id {
        let valid = !run_id.is_empty()
            && run_id.len() <= 200
            && run_id.chars().all(|c| c.is_ascii_graphic() || c == ' ');
        if !valid {
            return Err(anyhow!("--run-id must be 1-200 printable ASCII characters"));
        }
    }
    // Secrets pasted from files or CI settings often carry a trailing newline. A
    // control character would also break (or inject into) the Authorization header.
    let token = opts
        .token
        .as_deref()
        .map(str::trim)
        .filter(|t| !t.is_empty())
        .map(str::to_string);
    if token
        .as_deref()
        .is_some_and(|t| t.bytes().any(|b| b.is_ascii_control()))
    {
        return Err(anyhow!(
            "push token contains control characters; check BOAB_PUSH_TOKEN or --token"
        ));
    }
    Ok(crate::push::PushRequest {
        url,
        token,
        headers,
        run_id: opts.run_id.clone(),
        insecure: opts.insecure,
        connect_timeout: std::time::Duration::from_secs(opts.connect_timeout_seconds),
        total_timeout: std::time::Duration::from_secs(opts.push_timeout_seconds),
        retries: opts.retries,
        retry_delay: std::time::Duration::from_millis(opts.retry_delay_ms),
    })
}

fn report_push(outcome: &crate::push::PushOutcome) {
    let mut line = format!("pushed CBOM: HTTP {} {}", outcome.status, outcome.reason)
        .trim_end()
        .to_string();
    if let Some(id) = &outcome.request_id {
        line.push_str(&format!(", request id {}", id));
    }
    if outcome.attempts > 1 {
        line.push_str(&format!(" (after {} attempts)", outcome.attempts));
    }
    println!("{}", line);
}

fn cmd_config(workspace_root: &std::path::Path, sub: &ConfigCommand) -> Result<i32> {
    let ws = Workspace::open_locked(workspace_root)?;
    match sub {
        ConfigCommand::Get(args) => {
            let cfg = config::load(&ws)?;
            match config::get_value(&cfg, &args.key) {
                Some(v) => println!("{}", v),
                None => return Err(anyhow!("unknown config key: {}", args.key)),
            }
            Ok(0)
        }
        ConfigCommand::Set(args) => {
            let mut cfg = config::load(&ws)?;
            config::set_value(&mut cfg, &args.key, &args.value)?;
            config::save(&ws, &cfg)?;
            println!("{} = {}", args.key, args.value);
            Ok(0)
        }
    }
}

fn cmd_status(workspace_root: &std::path::Path, args: &StatusArgs) -> Result<i32> {
    let fail_on = args
        .fail_on
        .as_deref()
        .map(parse_posture_threshold)
        .transpose()?;
    let ws = Workspace::open_locked(workspace_root)?;
    let cfg = config::load(&ws)?;
    let systems = storage::load_systems(&ws)?;
    let inventory = storage::load_inventory(&ws)?;
    let scans = storage::list_scan_summaries(&ws)?;
    let plans = storage::list_plans(&ws)?;
    let snapshots = crate::snapshot::paths(&ws)?.len();
    let target_count = match crate::targets::resolve_read_path(&ws, None) {
        Some(p) => crate::targets::load(&p)
            .map(|m| m.targets.len())
            .unwrap_or(0),
        None => 0,
    };
    let (scoped_inventory, scoped_system) = match args.system.as_deref() {
        Some(spec) => {
            let sid = resolve_system_id(&systems, spec)?;
            let matched = systems
                .iter()
                .find(|s| s.id == sid)
                .cloned()
                .ok_or_else(|| anyhow!("no system with id {}", sid))?;
            let inv: Vec<_> = inventory
                .into_iter()
                .filter(|a| a.system_id == Some(sid))
                .collect();
            (inv, Some(matched))
        }
        None => (inventory, None),
    };
    let today = time::OffsetDateTime::now_utc();
    let scored: Vec<_> = scoped_inventory
        .into_iter()
        .map(|a| {
            let sys = a
                .system_id
                .and_then(|id| systems.iter().find(|s| s.id == id));
            let s = crate::scoring::score_asset_with_weights(&a, sys, today, &cfg.scoring);
            (a, s)
        })
        .collect();
    let mut summary = crate::snapshot::summarize_scored(&scored, &systems);
    crate::snapshot::apply_coverage(&mut summary, storage::coverage(&ws, &scans)?);
    let soci_count = systems.iter().filter(|s| s.is_soci).count();
    let certs = summarize_certificate_health(&scored, today);

    let mut next_steps: Vec<String> = Vec::new();
    if let Some(sys) = scoped_system.as_ref() {
        if summary.total_assets == 0 {
            next_steps.push(format!(
                "Link assets to '{}' via `boab inventory edit <id> --system \"{}\"` or scan with `--system \"{}\"`",
                sys.name, sys.name, sys.name
            ));
        } else {
            if certs.expired > 0 {
                next_steps.push(format!(
                    "Replace or retire {} expired certificate(s) recorded in this inventory",
                    certs.expired
                ));
            }
            if certs.valid_past_2030 > 0 {
                next_steps.push(format!(
                    "Plan rotation for {} quantum-vulnerable certificate(s) valid past ASD's 2030 deadline",
                    certs.valid_past_2030
                ));
            }
            if !plans.iter().any(|p| p.milestone.year() == 2028)
                && (summary.tier_1 + summary.tier_2) > 0
            {
                next_steps.push(
                    "Generate a 2028 transition plan: boab plan generate --milestone 2028".into(),
                );
            }
            if snapshots == 0 {
                next_steps.push(
                    "Save a baseline snapshot for tracking progress: boab snapshot save baseline"
                        .into(),
                );
            }
            next_steps.push(format!(
                "Check '{}' against published PQC guidance: boab check --guidance asd-pqc --system \"{}\"",
                sys.name, sys.name
            ));
            next_steps.push("Generate executive report: boab report --format html".into());
        }
    } else {
        if systems.is_empty() {
            next_steps.push(
                "Register a business system: boab system add --name \"Payments\" --classification protected --criticality mission_critical"
                    .into(),
            );
        }
        if summary.total_assets == 0 {
            if target_count > 0 {
                next_steps.push("Run saved scan targets: boab scan run".into());
            } else {
                next_steps.push(
                    "Run a scan (e.g. `boab scan codebase .`) or define targets with `boab target add`"
                        .into(),
                );
            }
        } else {
            if certs.expired > 0 {
                next_steps.push(format!(
                    "Replace or retire {} expired certificate(s) recorded in this inventory",
                    certs.expired
                ));
            }
            if certs.valid_past_2030 > 0 {
                next_steps.push(format!(
                    "Plan rotation for {} quantum-vulnerable certificate(s) valid past ASD's 2030 deadline",
                    certs.valid_past_2030
                ));
            }
            if summary.unassigned_assets > 0 && !systems.is_empty() {
                next_steps.push(format!(
                    "Inspect {} unassigned asset(s) with `boab inventory list --unassigned` and link them via `boab inventory edit <id> --system <name>`",
                    summary.unassigned_assets
                ));
            }
            if !plans.iter().any(|p| p.milestone.year() == 2028)
                && (summary.tier_1 + summary.tier_2) > 0
            {
                next_steps.push(
                    "Generate a 2028 transition plan: boab plan generate --milestone 2028".into(),
                );
            }
            if snapshots == 0 {
                next_steps.push(
                    "Save a baseline snapshot for tracking progress: boab snapshot save baseline"
                        .into(),
                );
            }
            next_steps.push(
                "Check high-value assets against published PQC guidance: boab check --guidance asd-pqc (or nsa-pqc-2026 / nist-ir-8547)"
                    .into(),
            );
            next_steps.push("Generate executive report: boab report --format html".into());
        }
    }

    match args.format.to_ascii_lowercase().as_str() {
        "json" => {
            let mut payload = serde_json::Map::new();
            payload.insert(
                "workspace".into(),
                serde_json::json!(ws.root().display().to_string()),
            );
            if let Some(sys) = scoped_system.as_ref() {
                payload.insert("system".into(), serde_json::json!(sys.name));
            }
            payload.insert(
                "air_gapped".into(),
                serde_json::json!(cfg.scanner.air_gapped),
            );
            payload.insert("systems".into(), serde_json::json!(systems.len()));
            payload.insert("soci_systems".into(), serde_json::json!(soci_count));
            payload.insert("saved_targets".into(), serde_json::json!(target_count));
            payload.insert("scans".into(), serde_json::json!(scans.len()));
            payload.insert("plans".into(), serde_json::json!(plans.len()));
            payload.insert("snapshots".into(), serde_json::json!(snapshots));
            payload.insert("summary".into(), serde_json::to_value(&summary)?);
            payload.insert("certificates".into(), serde_json::to_value(&certs)?);
            payload.insert("next_steps".into(), serde_json::to_value(&next_steps)?);
            println!(
                "{}",
                serde_json::to_string_pretty(&serde_json::Value::Object(payload))?
            );
        }
        "text" => {
            println!("Workspace:  {}", ws.root().display());
            if let Some(sys) = scoped_system.as_ref() {
                println!(
                    "System:     {} ({}, {}{})",
                    sys.name,
                    sys.classification.as_str(),
                    sys.criticality.as_str(),
                    if sys.is_soci { ", SOCI" } else { "" }
                );
            }
            println!(
                "Security:   air_gapped = {}",
                if cfg.scanner.air_gapped {
                    "true (offline default)"
                } else {
                    "false"
                }
            );
            println!("Posture:    {}", summary.posture.to_ascii_uppercase());
            println!("Systems:    {} ({} SOCI)", systems.len(), soci_count);
            println!(
                "Assets:     {} total | {} vulnerable | {} unknown | {} hybrid | {} resistant | {} symmetric_ok",
                summary.total_assets,
                summary.vulnerable,
                summary.unknown,
                summary.hybrid,
                summary.resistant,
                summary.symmetric_ok
            );
            println!(
                "Triage:     Tier 1: {} | Tier 2: {} | Tier 3: {} | Tier 4: {} | Broken today: {}",
                summary.tier_1,
                summary.tier_2,
                summary.tier_3,
                summary.tier_4,
                summary.classically_broken
            );
            if certs.total > 0 {
                println!(
                    "Certs:      {} total | {} expired | {} expiring <=30d | {} quantum-vulnerable valid past 2030",
                    certs.total,
                    certs.expired,
                    certs.expiring_30d,
                    certs.valid_past_2030
                );
            }
            println!(
                "Progress:   {} migrated | {} in_progress | {} planned | {} not_started ({} unassigned)",
                summary.migrated,
                summary.in_progress,
                summary.planned,
                summary.not_started,
                summary.unassigned_assets
            );
            println!(
                "Artefacts:  {} target(s) | {} scan(s) | {} plan(s) | {} snapshot(s)",
                target_count,
                scans.len(),
                plans.len(),
                snapshots
            );
            if !next_steps.is_empty() {
                println!("\nNext steps:");
                for step in &next_steps {
                    println!("  - {}", step);
                }
            }
        }
        "md" | "markdown" => {
            println!("## Boab PQC Readiness Status\n");
            if let Some(sys) = scoped_system.as_ref() {
                println!("- **System:** `{}`", sys.name);
            }
            println!("- **Posture:** `{}`", summary.posture.to_ascii_uppercase());
            println!(
                "- **Security:** `air_gapped = {}`",
                if cfg.scanner.air_gapped {
                    "true (offline default)"
                } else {
                    "false"
                }
            );
            println!("- **Systems:** {} ({} SOCI)", systems.len(), soci_count);
            println!(
                "- **Artefacts:** {} target(s), {} scan(s), {} plan(s), {} snapshot(s)\n",
                target_count,
                scans.len(),
                plans.len(),
                snapshots
            );
            println!("| Metric | Count |");
            println!("| --- | ---: |");
            println!("| Total assets | {} |", summary.total_assets);
            println!("| Quantum-vulnerable | {} |", summary.vulnerable);
            println!("| Unknown | {} |", summary.unknown);
            println!("| Hybrid PQ/T | {} |", summary.hybrid);
            println!("| Quantum-resistant | {} |", summary.resistant);
            println!("| Symmetric OK | {} |", summary.symmetric_ok);
            println!("| Tier 1 (before 2028) | {} |", summary.tier_1);
            println!("| Tier 2 (within 2028) | {} |", summary.tier_2);
            println!("| Tier 3 (2029-2030) | {} |", summary.tier_3);
            println!("| Tier 4 (monitor) | {} |", summary.tier_4);
            println!(
                "| Classically broken today | {} |",
                summary.classically_broken
            );
            println!("| Unassigned assets | {} |", summary.unassigned_assets);
            if certs.total > 0 {
                println!("\n### Certificate lifecycle\n");
                println!("| Metric | Count |");
                println!("| --- | ---: |");
                println!("| Total certificates | {} |", certs.total);
                println!("| Expired | {} |", certs.expired);
                println!("| Expiring within 30 days | {} |", certs.expiring_30d);
                println!(
                    "| Quantum-vulnerable valid past 2030 | {} |",
                    certs.valid_past_2030
                );
            }
            println!(
                "\n**Migration progress:** {} migrated, {} in progress, {} planned, {} not started",
                summary.migrated, summary.in_progress, summary.planned, summary.not_started
            );
            if !next_steps.is_empty() {
                println!("\n### Next steps\n");
                for step in &next_steps {
                    println!("- {}", step);
                }
            }
        }
        other => {
            return Err(anyhow!(
                "unknown status format: {} (expected text, json, or md)",
                other
            ));
        }
    }

    if let Some((threshold_label, threshold_rank)) = fail_on {
        if summary
            .coverage
            .as_ref()
            .is_none_or(|c| c.label() != "assessed")
        {
            eprintln!(
                "error: status gate requires complete scan coverage (posture: {})",
                summary.posture
            );
            return Ok(1);
        }
        if posture_rank(&summary.posture).is_none_or(|r| r >= threshold_rank) {
            if let Some(sys) = scoped_system.as_ref() {
                eprintln!(
                    "error: system '{}' posture '{}' meets or exceeds --fail-on '{}'",
                    sys.name, summary.posture, threshold_label
                );
            } else {
                eprintln!(
                    "error: workspace posture '{}' meets or exceeds --fail-on '{}'",
                    summary.posture, threshold_label
                );
            }
            return Ok(1);
        }
    }
    Ok(0)
}

#[derive(Debug, Default, serde::Serialize)]
struct CertificateHealth {
    total: usize,
    expired: usize,
    expiring_30d: usize,
    valid_past_2030: usize,
    missing_expiry: usize,
}

/// 2031-01-01T00:00:00Z (immediately after ASD's end-of-2030 PQC deadline).
const ASD_2030_DEADLINE_UNIX: i64 = 1_924_992_000;

fn summarize_certificate_health(
    scored: &[(
        crate::model::asset::CryptoAsset,
        crate::model::score::RiskScore,
    )],
    now: time::OffsetDateTime,
) -> CertificateHealth {
    let now_ts = now.unix_timestamp();
    let soon_ts = now_ts + 30 * 86_400;
    let mut health = CertificateHealth::default();
    for (asset, _) in scored {
        if asset.asset_type != crate::model::asset::AssetType::Certificate {
            continue;
        }
        health.total += 1;
        let Some(not_after) = asset
            .parameter_set
            .get("not_after_unix")
            .and_then(|v| v.as_i64())
        else {
            health.missing_expiry += 1;
            continue;
        };
        if not_after < now_ts {
            health.expired += 1;
        } else if not_after <= soon_ts {
            health.expiring_30d += 1;
        }
        if not_after >= ASD_2030_DEADLINE_UNIX
            && matches!(
                asset.pqc_status,
                crate::model::asset::PqcStatus::Vulnerable
                    | crate::model::asset::PqcStatus::Unknown
            )
        {
            health.valid_past_2030 += 1;
        }
    }
    health
}

fn cmd_target(workspace_root: &std::path::Path, sub: &TargetCommand) -> Result<i32> {
    use crate::targets::{self, ScanTarget, TargetKind};
    let ws = Workspace::open_locked(workspace_root)?;
    match sub {
        TargetCommand::Add(args) => {
            let kind = TargetKind::parse(&args.kind)?;
            let manifest_path = targets::resolve_write_path(&ws, args.file.as_deref());
            let mut manifest = targets::load_or_empty(&manifest_path)?;

            let mut target = ScanTarget {
                name: args.name.clone(),
                kind,
                system: args.system.clone(),
                path: None,
                root: None,
                endpoints: Vec::new(),
                targets_file: args.targets_file.clone(),
                files: Vec::new(),
                include: args.include.clone(),
                exclude: args.exclude.clone(),
                host: args.host.clone(),
                password_file: args.password_file.clone(),
                provider: args.provider.clone(),
                rate_limit: args.rate_limit.clone(),
                timeout_seconds: args.timeout_seconds,
                probe_hsts: args.probe_hsts,
                probe_pqc: args.probe_pqc,
                skip_user_keys: args.skip_user_keys,
            };

            match kind {
                TargetKind::Codebase | TargetKind::Certs => {
                    if args.values.len() != 1 {
                        return Err(anyhow!(
                            "{} target requires exactly one --value <path>",
                            kind.as_str()
                        ));
                    }
                    target.path = Some(std::path::PathBuf::from(&args.values[0]));
                }
                TargetKind::Host => {
                    if args.values.len() > 1 {
                        return Err(anyhow!("host target accepts at most one --value <root>"));
                    }
                    target.root = Some(std::path::PathBuf::from(
                        args.values.first().map(String::as_str).unwrap_or("/"),
                    ));
                }
                TargetKind::Tls => {
                    target.endpoints = args.values.clone();
                }
                TargetKind::Kms => {
                    target.files = args.values.iter().map(std::path::PathBuf::from).collect();
                }
            }

            let replaced = targets::upsert(&mut manifest, target)?;
            targets::save(&manifest_path, &manifest)?;
            println!(
                "{} target '{}' in {}",
                if replaced { "updated" } else { "added" },
                args.name,
                manifest_path.display()
            );
            Ok(0)
        }
        TargetCommand::List(args) => {
            let format = args.format.to_ascii_lowercase();
            if !matches!(format.as_str(), "table" | "json" | "csv") {
                return Err(anyhow!(
                    "unknown list format: {} (expected table, json, or csv)",
                    args.format
                ));
            }
            let targets_vec = match targets::resolve_read_path(&ws, args.file.as_deref()) {
                Some(manifest_path) => targets::load(&manifest_path)?.targets,
                None => Vec::new(),
            };
            if format == "json" {
                println!("{}", serde_json::to_string_pretty(&targets_vec)?);
                return Ok(0);
            }
            if format == "csv" {
                println!("name,kind,target,system");
                for t in &targets_vec {
                    let fields = [
                        csv_cell(&t.name, true),
                        t.kind.as_str().to_string(),
                        csv_cell(&t.target_summary(), true),
                        csv_cell(t.system.as_deref().unwrap_or(""), true),
                    ];
                    println!("{}", fields.join(","));
                }
                return Ok(0);
            }
            if targets_vec.is_empty() {
                println!("(no scan targets configured)");
                return Ok(0);
            }
            let mut table = Table::new();
            table.load_style(presets::UTF8_FULL);
            table.set_header(vec!["NAME", "KIND", "TARGET", "SYSTEM"]);
            for t in &targets_vec {
                table.add_row(vec![
                    Cell::new(&t.name),
                    Cell::new(t.kind.as_str()),
                    Cell::new(t.target_summary()),
                    Cell::new(t.system.as_deref().unwrap_or("-")),
                ]);
            }
            println!("{}", table);
            Ok(0)
        }
        TargetCommand::Remove(args) => {
            let manifest_path = targets::resolve_write_path(&ws, args.file.as_deref());
            let mut manifest = targets::load(&manifest_path)?;
            targets::remove(&mut manifest, &args.name)?;
            targets::save(&manifest_path, &manifest)?;
            storage::forget_removed_targets(
                &ws,
                &manifest_path.canonicalize()?,
                &manifest.targets,
            )?;
            println!(
                "removed target '{}' from {}",
                args.name,
                manifest_path.display()
            );
            Ok(0)
        }
    }
}

fn cmd_snapshot(workspace_root: &std::path::Path, sub: &SnapshotCommand) -> Result<i32> {
    let ws = Workspace::open_locked(workspace_root)?;
    match sub {
        SnapshotCommand::Save(args) => {
            let (snap, path) =
                crate::snapshot::save(&ws, args.label.as_deref(), args.output.as_deref())?;
            println!(
                "saved snapshot '{}' to {} ({} assets, posture {}, sha256 {})",
                snap.label,
                path.display(),
                snap.summary.total_assets,
                snap.summary.posture,
                &snap.content_sha256[..12]
            );
            Ok(0)
        }
        SnapshotCommand::List(args) => {
            let format = args.format.to_ascii_lowercase();
            if !matches!(format.as_str(), "table" | "json" | "csv") {
                return Err(anyhow!(
                    "unknown list format: {} (expected table, json, or csv)",
                    args.format
                ));
            }
            let snaps = crate::snapshot::list(&ws)?;
            if format == "json" {
                let items: Vec<serde_json::Value> = snaps
                    .iter()
                    .map(|(_, s)| {
                        let ok = crate::snapshot::verify(s).unwrap_or(false);
                        serde_json::json!({
                            "label": s.label,
                            "created_at": s
                                .created_at
                                .format(&time::format_description::well_known::Rfc3339)
                                .unwrap_or_default(),
                            "summary": s.summary,
                            "integrity_ok": ok,
                            "content_sha256": s.content_sha256,
                        })
                    })
                    .collect();
                println!("{}", serde_json::to_string_pretty(&items)?);
                return Ok(0);
            }
            if format == "csv" {
                println!(
                    "label,created_at,total_assets,vulnerable,tier1,classically_broken,posture,integrity_ok,content_sha256"
                );
                for (_, s) in &snaps {
                    let ok = crate::snapshot::verify(s).unwrap_or(false);
                    let created = s
                        .created_at
                        .format(&time::format_description::well_known::Rfc3339)
                        .unwrap_or_default();
                    let fields = [
                        csv_cell(&s.label, true),
                        created,
                        s.summary.total_assets.to_string(),
                        s.summary.vulnerable.to_string(),
                        s.summary.tier_1.to_string(),
                        s.summary.classically_broken.to_string(),
                        csv_cell(&s.summary.posture, true),
                        if ok { "true" } else { "false" }.to_string(),
                        s.content_sha256.clone(),
                    ];
                    println!("{}", fields.join(","));
                }
                return Ok(0);
            }
            if snaps.is_empty() {
                println!("(no snapshots)");
                return Ok(0);
            }
            let mut table = Table::new();
            table.load_style(presets::UTF8_FULL);
            table.set_header(vec![
                "LABEL",
                "CREATED",
                "ASSETS",
                "VULN",
                "TIER1",
                "BROKEN",
                "POSTURE",
                "INTEGRITY",
            ]);
            for (_, s) in &snaps {
                let ok = crate::snapshot::verify(s).unwrap_or(false);
                table.add_row(vec![
                    Cell::new(&s.label),
                    Cell::new(
                        s.created_at
                            .format(&time::format_description::well_known::Rfc3339)
                            .unwrap_or_default(),
                    ),
                    Cell::new(s.summary.total_assets),
                    Cell::new(s.summary.vulnerable),
                    Cell::new(s.summary.tier_1),
                    Cell::new(s.summary.classically_broken),
                    Cell::new(&s.summary.posture),
                    Cell::new(if ok { "ok" } else { "TAMPERED" }),
                ]);
            }
            println!("{}", table);
            Ok(0)
        }
        SnapshotCommand::Verify(args) => {
            let path = crate::snapshot::resolve_path(&ws, &args.target)?;
            let snap = crate::snapshot::load_snapshot_file(&path)?;
            if crate::snapshot::verify(&snap)? {
                println!(
                    "snapshot '{}' integrity OK (sha256: {})",
                    snap.label, snap.content_sha256
                );
                Ok(0)
            } else {
                eprintln!(
                    "error: snapshot '{}' integrity check FAILED (content does not match sha256)",
                    snap.label
                );
                Ok(1)
            }
        }
    }
}

fn cmd_diff(workspace_root: &std::path::Path, args: &DiffArgs) -> Result<i32> {
    let ws = Workspace::open_locked(workspace_root)?;
    let from = crate::snapshot::load_for_diff(&ws, &args.from)?;
    let to = match args.to.as_deref() {
        Some(spec) => crate::snapshot::load_for_diff(&ws, spec)?,
        None => crate::snapshot::build_live(&ws, "workspace (live)".to_string())?,
    };
    let diff = crate::snapshot::diff(&from, &to);
    // The files and lines behind added and changed code findings. Only the live
    // workspace has the scans to tell.
    let mut places = std::collections::BTreeMap::new();
    if args.to.is_none() {
        let found = crate::code_places::find(&ws)?;
        let shown = diff
            .added
            .iter()
            .map(|a| &a.dedup_key)
            .chain(diff.changed.iter().map(|c| &c.dedup_key))
            .collect::<std::collections::HashSet<_>>();
        for asset in to.assets.iter().filter(|a| shown.contains(&a.dedup_key)) {
            if let Some(at) = found.get(&asset.id) {
                let at: Vec<String> = at.iter().map(ToString::to_string).collect();
                places.insert(asset.dedup_key.clone(), at);
            }
        }
    }
    let place = |key: &str| match places.get(key) {
        Some(at) => Some(crate::code_places::summary(at)),
        None => crate::code_places::folder_of_key(key),
    };
    let line = |key: &str| place(key).map_or(String::new(), |p| format!("\n      at {p}"));

    match args.format.to_ascii_lowercase().as_str() {
        "json" => {
            #[derive(serde::Serialize)]
            struct Output<'a> {
                #[serde(flatten)]
                diff: &'a crate::snapshot::SnapshotDiff,
                #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
                locations: &'a std::collections::BTreeMap<String, Vec<String>>,
            }
            let output = Output {
                diff: &diff,
                locations: &places,
            };
            println!("{}", serde_json::to_string_pretty(&output)?);
        }
        "text" => {
            let fmt_delta = |n: isize| {
                if n > 0 {
                    format!("+{}", n)
                } else {
                    n.to_string()
                }
            };
            println!("Diff: {} -> {}", diff.from_label, diff.to_label);
            println!(
                "Posture: {} -> {}",
                diff.from_posture.to_ascii_uppercase(),
                diff.to_posture.to_ascii_uppercase()
            );
            println!(
                "Delta:   assets {} | vulnerable {} | tier1 {} | broken {} | migrated {}",
                fmt_delta(diff.summary_delta.total_assets),
                fmt_delta(diff.summary_delta.vulnerable),
                fmt_delta(diff.summary_delta.tier_1),
                fmt_delta(diff.summary_delta.classically_broken),
                fmt_delta(diff.summary_delta.migrated),
            );
            println!(
                "Changes: +{} added, -{} removed, ~{} changed ({} regression(s))",
                diff.added.len(),
                diff.removed.len(),
                diff.changed.len(),
                diff.regression_count
            );
            if !diff.added.is_empty() {
                println!("\nAdded:");
                for a in &diff.added {
                    println!(
                        "  + {} ({}, pqc={:?}, tier={}, priority={:.1}){}",
                        a.name,
                        a.algorithm_name,
                        a.pqc_status,
                        a.triage_tier,
                        a.priority,
                        line(&a.dedup_key)
                    );
                }
            }
            if !diff.removed.is_empty() {
                println!("\nRemoved:");
                for a in &diff.removed {
                    println!(
                        "  - {} ({}, pqc={:?}, tier={}){}",
                        a.name,
                        a.algorithm_name,
                        a.pqc_status,
                        a.triage_tier,
                        line(&a.dedup_key)
                    );
                }
            }
            if !diff.changed.is_empty() {
                println!("\nChanged:");
                for c in &diff.changed {
                    println!(
                        "  ~ {} ({}): tier {}->{}, priority {:.1}->{:.1}, pqc {:?}->{:?}, migration {:?}->{:?}{}{}",
                        c.name,
                        c.algorithm_name,
                        c.from_tier,
                        c.to_tier,
                        c.from_priority,
                        c.to_priority,
                        c.from_pqc_status,
                        c.to_pqc_status,
                        c.from_migration_status,
                        c.to_migration_status,
                        match (c.regression, c.probe_missing) {
                            (true, _) => " [REGRESSION]",
                            (false, true) => " [post-quantum probe not repeated]",
                            (false, false) => "",
                        },
                        line(&c.dedup_key)
                    );
                }
            }
        }
        "md" | "markdown" => {
            let fmt_delta = |n: isize| {
                if n > 0 {
                    format!("+{}", n)
                } else {
                    n.to_string()
                }
            };
            let esc = |s: &str| s.replace('|', "\\|").replace(['\r', '\n'], " ");
            let named = |name: &str, key: &str| match place(key) {
                Some(p) => esc(&format!("{name} ({p})")),
                None => esc(name),
            };
            println!(
                "## Boab PQC Diff: `{}` -> `{}`\n",
                esc(&diff.from_label),
                esc(&diff.to_label)
            );
            println!(
                "- **Posture:** `{}` -> `{}`\n- **Changes:** +{} added, -{} removed, ~{} changed (**{} regression(s)**)\n",
                diff.from_posture.to_ascii_uppercase(),
                diff.to_posture.to_ascii_uppercase(),
                diff.added.len(),
                diff.removed.len(),
                diff.changed.len(),
                diff.regression_count
            );
            println!("| Metric | Delta |");
            println!("| --- | ---: |");
            println!(
                "| Total assets | {} |",
                fmt_delta(diff.summary_delta.total_assets)
            );
            println!(
                "| Quantum-vulnerable | {} |",
                fmt_delta(diff.summary_delta.vulnerable)
            );
            println!("| Tier 1 | {} |", fmt_delta(diff.summary_delta.tier_1));
            println!(
                "| Classically broken | {} |",
                fmt_delta(diff.summary_delta.classically_broken)
            );
            println!("| Migrated | {} |", fmt_delta(diff.summary_delta.migrated));
            if !diff.added.is_empty() {
                println!("\n### Added ({})\n", diff.added.len());
                println!("| Asset | Algorithm | PQC Status | Tier | Priority |");
                println!("| --- | --- | --- | ---: | ---: |");
                for a in &diff.added {
                    println!(
                        "| {} | {} | `{}` | {} | {:.1} |",
                        named(&a.name, &a.dedup_key),
                        esc(&a.algorithm_name),
                        crate::scanners::pqc_status_str(a.pqc_status),
                        a.triage_tier,
                        a.priority
                    );
                }
            }
            if !diff.removed.is_empty() {
                println!("\n### Removed ({})\n", diff.removed.len());
                println!("| Asset | Algorithm | PQC Status | Tier |");
                println!("| --- | --- | --- | ---: |");
                for a in &diff.removed {
                    println!(
                        "| {} | {} | `{}` | {} |",
                        named(&a.name, &a.dedup_key),
                        esc(&a.algorithm_name),
                        crate::scanners::pqc_status_str(a.pqc_status),
                        a.triage_tier
                    );
                }
            }
            if !diff.changed.is_empty() {
                println!("\n### Changed ({})\n", diff.changed.len());
                println!("| Asset | Algorithm | Tier | Priority | PQC Status | Regression |");
                println!("| --- | --- | --- | --- | --- | --- |");
                for c in &diff.changed {
                    println!(
                        "| {} | {} | {} -> {} | {:.1} -> {:.1} | `{}` -> `{}` | {} |",
                        named(&c.name, &c.dedup_key),
                        esc(&c.algorithm_name),
                        c.from_tier,
                        c.to_tier,
                        c.from_priority,
                        c.to_priority,
                        crate::scanners::pqc_status_str(c.from_pqc_status),
                        crate::scanners::pqc_status_str(c.to_pqc_status),
                        match (c.regression, c.probe_missing) {
                            (true, _) => "**YES**",
                            (false, true) => "no (post-quantum probe not repeated)",
                            (false, false) => "no",
                        }
                    );
                }
            }
        }
        other => {
            return Err(anyhow!(
                "unknown diff format: {} (expected text, json, or md)",
                other
            ));
        }
    }

    if args.fail_on_regression
        && to
            .summary
            .coverage
            .as_ref()
            .is_none_or(|c| c.label() != "assessed")
    {
        anyhow::bail!("regression gate requires complete scan coverage");
    }
    if args.fail_on_regression
        && from.schema_version != to.schema_version
        && to
            .assets
            .iter()
            .any(|a| a.dedup_key.starts_with("codebase:"))
    {
        anyhow::bail!("codebase identity changed between baseline schemas; review inventory and capture a new baseline");
    }
    if args.fail_on_regression && diff.regression_count > 0 {
        eprintln!(
            "error: {} regression(s) detected between '{}' and '{}'",
            diff.regression_count, diff.from_label, diff.to_label
        );
        return Ok(1);
    }
    Ok(0)
}

fn cmd_check(workspace_root: &std::path::Path, args: &crate::cli::CheckArgs) -> Result<i32> {
    let profile = crate::guidance::GuidanceProfile::parse(&args.guidance)?;
    let fail_on = args
        .fail_on
        .as_deref()
        .map(crate::guidance::Severity::parse)
        .transpose()?;
    let ws = Workspace::open_locked(workspace_root)?;
    let weights = config::load_scoring(&ws)?;
    let all_systems = storage::load_systems(&ws)?;
    let all_inventory = storage::load_inventory(&ws)?;
    let scans = storage::list_scan_summaries(&ws)?;
    let (scoped_inventory, scoped_systems, scoped_name) = match args.system.as_deref() {
        Some(spec) => {
            let sid = resolve_system_id(&all_systems, spec)?;
            let matched = all_systems
                .iter()
                .find(|s| s.id == sid)
                .cloned()
                .ok_or_else(|| anyhow!("no system with id {}", sid))?;
            let inv: Vec<_> = all_inventory
                .into_iter()
                .filter(|a| a.system_id == Some(sid))
                .collect();
            let name = matched.name.clone();
            (inv, vec![matched], Some(name))
        }
        None => (all_inventory, all_systems, None),
    };
    let mut report = crate::guidance::check_with_profile_and_weights(
        profile,
        &scoped_inventory,
        &scoped_systems,
        &scans,
        time::OffsetDateTime::now_utc(),
        &weights,
    );
    report.system = scoped_name;
    crate::guidance::add_locations(&mut report, &ws)?;
    let rendered = match args.format.to_ascii_lowercase().as_str() {
        "json" => format!("{}\n", serde_json::to_string_pretty(&report)?),
        "text" => crate::guidance::render_text(&report, args.limit),
        "md" | "markdown" => crate::guidance::render_markdown(&report, args.limit),
        other => {
            return Err(anyhow!(
                "unknown check format: {} (expected text, json, or md)",
                other
            ))
        }
    };
    if let Some(out) = args.output.as_deref() {
        storage::write_bytes_atomic(out, rendered.as_bytes())?;
        println!("wrote check report to {}", out.display());
    } else {
        print!("{}", rendered);
    }
    Ok(i32::from(fail_on.is_some_and(|s| report.worst() >= s)))
}

fn cmd_quickstart(
    workspace_root: &std::path::Path,
    args: &crate::cli::QuickstartArgs,
) -> Result<i32> {
    use crate::targets::{self, ScanTarget, TargetKind};

    let profile = crate::guidance::GuidanceProfile::parse(&args.guidance)?;
    let classification = Classification::parse(&args.classification)
        .with_context(|| format!("unknown classification: {}", args.classification))?;
    let criticality = Criticality::parse(&args.criticality)
        .with_context(|| format!("unknown criticality: {}", args.criticality))?;
    if let Some(name) = args.system.as_deref() {
        require_name(name)?;
    }

    let (ws, existed) = Workspace::init(workspace_root, false)?;
    println!(
        "[1/4] workspace {} at {}",
        if existed { "found" } else { "initialised" },
        ws.dir().display()
    );

    if let Some(name) = args.system.as_deref() {
        let ws = ws.locked()?;
        let mut systems = storage::load_systems(&ws)?;
        if let Some(s) = systems.iter().find(|s| s.name.eq_ignore_ascii_case(name)) {
            println!("[2/4] using system {} ({})", s.name, s.id);
        } else {
            let sys = System::new(
                name.to_string(),
                None,
                classification,
                criticality,
                args.soci,
                None,
            );
            println!(
                "[2/4] added system {} ({}, {})",
                sys.name,
                criticality.as_str(),
                sys.id
            );
            systems.push(sys);
            storage::save_systems(&ws, &systems)?;
        }
    } else {
        println!("[2/4] no --system given; findings stay unassigned (high-value ranking uses system criticality)");
    }

    // Store paths relative to the workspace root when possible, so the
    // manifest stays portable if it is committed.
    let rel = |p: &std::path::Path| -> Result<std::path::PathBuf> {
        let abs = p
            .canonicalize()
            .with_context(|| format!("could not resolve {}", p.display()))?;
        Ok(match abs.strip_prefix(ws.root()) {
            Ok(r) if r.as_os_str().is_empty() => std::path::PathBuf::from("."),
            Ok(r) => r.to_path_buf(),
            Err(_) => abs,
        })
    };
    let scan_path = rel(args.path.as_deref().unwrap_or(ws.root()))?;
    let base = |name: &str, kind| ScanTarget {
        name: name.to_string(),
        kind,
        system: args.system.clone(),
        path: None,
        root: None,
        endpoints: Vec::new(),
        targets_file: None,
        files: Vec::new(),
        include: Vec::new(),
        exclude: Vec::new(),
        host: None,
        password_file: None,
        provider: None,
        rate_limit: None,
        timeout_seconds: None,
        probe_hsts: false,
        probe_pqc: false,
        skip_user_keys: false,
    };
    // Certificates before code: the code scan then reuses parsed certificates
    // instead of recording unparsed placeholders for the same files.
    let mut wanted = vec![ScanTarget {
        path: Some(scan_path.clone()),
        ..base("quickstart-certs", TargetKind::Certs)
    }];
    if let Some(root) = args.host_root.as_deref() {
        wanted.push(ScanTarget {
            root: Some(rel(root)?),
            ..base("quickstart-host", TargetKind::Host)
        });
    }
    if !args.endpoints.is_empty() {
        wanted.push(ScanTarget {
            endpoints: args.endpoints.clone(),
            ..base("quickstart-tls", TargetKind::Tls)
        });
    }
    wanted.push(ScanTarget {
        path: Some(scan_path),
        ..base("quickstart-code", TargetKind::Codebase)
    });

    let manifest_path = {
        let ws = ws.locked()?;
        let path = targets::resolve_write_path(&ws, None);
        let mut manifest = targets::load_or_empty(&path)?;
        // Put quickstart targets first, in scan order, ahead of existing ones.
        manifest
            .targets
            .retain(|t| !wanted.iter().any(|w| w.name.eq_ignore_ascii_case(&t.name)));
        for t in &wanted {
            t.validate()?;
        }
        manifest.targets.splice(0..0, wanted);
        targets::save(&path, &manifest)?;
        path
    };
    println!(
        "[3/4] saved {} target(s) to {}; re-run any time with `boab scan run`",
        targets::load(&manifest_path)?.targets.len(),
        manifest_path.display()
    );

    let first_snapshot = crate::snapshot::paths(&ws)?.is_empty();
    let scan_code = cmd_scan_run(
        workspace_root,
        &crate::cli::ScanRunArgs {
            file: Some(manifest_path),
            target: None,
            report: true,
            theme: "auto".into(),
            snapshot: first_snapshot.then(|| "baseline".to_string()),
            dry_run: false,
        },
    )?;

    println!(
        "\n[4/4] {} (top items per action; full list: boab check --guidance {} --limit 0)\n",
        profile.heading(),
        profile.as_str()
    );
    let ws = ws.locked()?;
    let weights = config::load_scoring(&ws)?;
    let mut report = crate::guidance::check_with_profile_and_weights(
        profile,
        &storage::load_inventory(&ws)?,
        &storage::load_systems(&ws)?,
        &storage::list_scan_summaries(&ws)?,
        time::OffsetDateTime::now_utc(),
        &weights,
    );
    crate::guidance::add_locations(&mut report, &ws)?;
    print!("{}", crate::guidance::render_text(&report, 3));
    println!("\nNext steps:");
    if args.system.is_none() {
        println!("  - Register your crown-jewel system and re-run: boab quickstart --system \"Payments\" --criticality mission_critical");
    }
    if args.endpoints.is_empty() {
        println!(
            "  - Add internet-facing TLS endpoints: boab quickstart --endpoint api.example.com:443"
        );
    }
    if args.host_root.is_none() {
        println!("  - Check SSH and OpenSSL config on a server: boab quickstart --host-root /");
    }
    println!(
        "  - Open the executive report: {}",
        ws.reports_dir().join("readiness.html").display()
    );
    println!(
        "  - Gate CI on guidance gaps: boab check --guidance {} --fail-on high",
        profile.as_str()
    );
    Ok(scan_code)
}
