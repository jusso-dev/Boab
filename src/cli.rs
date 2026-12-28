//! Clap definitions for the Boab CLI.

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

/// Boab: PQC readiness CLI for ASD-aligned transition planning.
#[derive(Debug, Parser)]
#[command(
    name = "boab",
    version,
    about = "PQC readiness CLI for ASD-aligned transition planning",
    propagate_version = true
)]
pub struct Cli {
    /// Workspace root directory (default: current directory).
    #[arg(long, global = true, default_value = ".")]
    pub workspace: PathBuf,

    /// Increase log verbosity to DEBUG.
    #[arg(long, global = true)]
    pub verbose: bool,

    /// Reduce log verbosity to ERROR.
    #[arg(long, global = true, conflicts_with = "verbose")]
    pub quiet: bool,

    /// Disable progress bars and spinners.
    #[arg(long, global = true)]
    pub no_progress: bool,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Initialise a Boab workspace in the current directory.
    Init(InitArgs),
    /// One command to get started: init, discover targets, scan, report, and check.
    Quickstart(QuickstartArgs),
    /// Show a quick summary of workspace posture and next steps.
    Status(StatusArgs),
    /// Check the inventory against published PQC guidance (nsa-pqc-2026, asd-pqc, or nist-ir-8547).
    Check(CheckArgs),
    /// Manage business systems.
    #[command(subcommand)]
    System(SystemCommand),
    /// Manage saved scan targets in boab.toml or .boab/targets.toml.
    #[command(subcommand)]
    Target(TargetCommand),
    /// Manage the deduplicated cryptographic inventory.
    #[command(subcommand)]
    Inventory(InventoryCommand),
    /// Scan codebases, TLS endpoints, or certificate stores.
    #[command(subcommand)]
    Scan(ScanCommand),
    /// Save, list, and verify tamper-evident inventory snapshots.
    #[command(subcommand)]
    Snapshot(SnapshotCommand),
    /// Compare two snapshots, JSON reports, or a baseline against the current workspace.
    Diff(DiffArgs),
    /// Generate and inspect transition plans.
    #[command(subcommand)]
    Plan(PlanCommand),
    /// Inspect the bundled vendor PQC registry and customer overrides.
    #[command(subcommand)]
    Vendor(VendorCommand),
    /// Export the workspace state as JSON, CycloneDX 1.6 CBOM, Markdown, HTML, styled PDF, or SARIF 2.1.0.
    Report(ReportArgs),
    /// Upload a CycloneDX CBOM to an HTTPS endpoint you configure.
    Push(PushArgs),
    /// Get or set workspace configuration values.
    #[command(subcommand)]
    Config(ConfigCommand),
}

#[derive(Debug, Args)]
pub struct StatusArgs {
    /// Scope the status summary to a single business system (UUID or name).
    #[arg(long)]
    pub system: Option<String>,
    /// Output format: text, json, or md.
    #[arg(long, default_value = "text")]
    pub format: String,
    /// Exit with code 1 if posture meets or exceeds this threshold (or coverage is incomplete): critical, high, moderate, or low.
    #[arg(long, value_name = "POSTURE")]
    pub fail_on: Option<String>,
}

#[derive(Debug, Args)]
pub struct QuickstartArgs {
    /// Directory to inventory for code and certificates (default: the workspace root).
    pub path: Option<PathBuf>,
    /// TLS endpoint to probe, as host:port. Repeatable. The only option that opens network connections.
    #[arg(long = "endpoint", value_name = "HOST:PORT")]
    pub endpoints: Vec<String>,
    /// Filesystem root to read SSH and OpenSSL config from (/ for this machine, or a mounted image).
    #[arg(long, value_name = "PATH")]
    pub host_root: Option<PathBuf>,
    /// Business system to link findings to. Created if it does not exist.
    #[arg(long)]
    pub system: Option<String>,
    /// ASD ISM classification for a newly created system: unofficial, official, official_sensitive, protected, secret, top_secret.
    #[arg(long, default_value = "official")]
    pub classification: String,
    /// Criticality for a newly created system: low, standard, essential, mission_critical.
    #[arg(long, default_value = "standard")]
    pub criticality: String,
    /// Flag a newly created system as a SOCI critical asset.
    #[arg(long)]
    pub soci: bool,
    /// Guidance profile for the final check: nsa-pqc-2026, asd-pqc, or nist-ir-8547.
    #[arg(long, alias = "profile", default_value = "nsa-pqc-2026")]
    pub guidance: String,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Guidance profile to check against: nsa-pqc-2026, asd-pqc, or nist-ir-8547.
    #[arg(long, alias = "profile", default_value = "nsa-pqc-2026")]
    pub guidance: String,
    /// Scope the check to a single business system (UUID or name).
    #[arg(long)]
    pub system: Option<String>,
    /// Output format: text, json, or md.
    #[arg(long, default_value = "text")]
    pub format: String,
    /// Items shown per action in text and Markdown output (0 shows all).
    #[arg(long, default_value_t = 5usize)]
    pub limit: usize,
    /// Write output to a file instead of stdout.
    #[arg(long, short = 'o', value_name = "PATH")]
    pub output: Option<PathBuf>,
    /// Exit with code 1 if any asset needs attention at this severity or above: high, medium, or low.
    #[arg(long, value_name = "SEVERITY")]
    pub fail_on: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum TargetCommand {
    /// Add or update a saved scan target.
    Add(Box<TargetAddArgs>),
    /// List saved scan targets.
    List(TargetListArgs),
    /// Remove a saved scan target by name.
    Remove(TargetRemoveArgs),
}

#[derive(Debug, Args)]
pub struct TargetAddArgs {
    /// Unique name for the scan target.
    #[arg(long)]
    pub name: String,
    /// Scanner kind: codebase, tls, certs, host, or kms.
    #[arg(long)]
    pub kind: String,
    /// Target path, root, host:port endpoint, or KMS export file. Repeatable for tls and kms.
    #[arg(long = "value", value_name = "VALUE")]
    pub values: Vec<String>,
    /// Business system name or UUID to link discovered assets to.
    #[arg(long)]
    pub system: Option<String>,
    /// Host label (for certs and host targets).
    #[arg(long)]
    pub host: Option<String>,
    /// KMS provider override: aws, azure, or gcp.
    #[arg(long)]
    pub provider: Option<String>,
    /// Password file path (for certs targets with PKCS#12/JKS stores).
    #[arg(long)]
    pub password_file: Option<PathBuf>,
    /// File containing TLS host:port lines (for tls targets).
    #[arg(long)]
    pub targets_file: Option<PathBuf>,
    /// Scan only files matching these globs (for codebase targets).
    #[arg(long)]
    pub include: Vec<String>,
    /// Additional exclude globs or TLS endpoints.
    #[arg(long)]
    pub exclude: Vec<String>,
    /// TLS rate limit, e.g. "1/second".
    #[arg(long)]
    pub rate_limit: Option<String>,
    /// TLS connection timeout in seconds.
    #[arg(long)]
    pub timeout_seconds: Option<u64>,
    /// Probe HSTS on TLS targets (requires scanner.air_gapped = false).
    #[arg(long)]
    pub probe_hsts: bool,
    /// Check TLS targets for post-quantum key exchange (default: scanner.probe_pqc).
    #[arg(long)]
    pub probe_pqc: bool,
    /// Do not read authorized_keys files on host targets.
    #[arg(long)]
    pub skip_user_keys: bool,
    /// Manifest file to edit (defaults to boab.toml if present, then .boab/targets.toml).
    #[arg(long, short = 'f')]
    pub file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct TargetListArgs {
    /// Manifest file to read (defaults to boab.toml, then .boab/targets.toml).
    #[arg(long, short = 'f')]
    pub file: Option<PathBuf>,
    /// Output format: table, json, or csv.
    #[arg(long, default_value = "table")]
    pub format: String,
}

#[derive(Debug, Args)]
pub struct TargetRemoveArgs {
    /// Name of the target to remove.
    pub name: String,
    /// Manifest file to edit (defaults to boab.toml if present, then .boab/targets.toml).
    #[arg(long, short = 'f')]
    pub file: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum SnapshotCommand {
    /// Save a tamper-evident snapshot of the current inventory.
    Save(SnapshotSaveArgs),
    /// List saved snapshots in .boab/snapshots/.
    List(ListFormatArgs),
    /// Verify the SHA-256 content digest of a snapshot.
    Verify(SnapshotVerifyArgs),
}

#[derive(Debug, Args)]
pub struct ListFormatArgs {
    /// Output format: table, json, or csv.
    #[arg(long, default_value = "table")]
    pub format: String,
}

#[derive(Debug, Args)]
pub struct SnapshotSaveArgs {
    /// Optional label for the snapshot (default: UTC timestamp).
    pub label: Option<String>,
    /// Optional extra path to also write the snapshot JSON to.
    #[arg(long, short = 'o')]
    pub output: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct SnapshotVerifyArgs {
    /// Snapshot label in .boab/snapshots/ or path to a snapshot JSON file.
    pub target: String,
}

#[derive(Debug, Args)]
pub struct DiffArgs {
    /// Baseline snapshot label, snapshot JSON file, or native Boab JSON report.
    pub from: String,
    /// Target snapshot label, file, or report. Omit to compare against the live workspace.
    pub to: Option<String>,
    /// Output format: text, json, or md.
    #[arg(long, default_value = "text")]
    pub format: String,
    /// Exit with code 1 if any new exposed/broken assets or tier regressions are found.
    #[arg(long)]
    pub fail_on_regression: bool,
}

#[derive(Debug, Args)]
pub struct InitArgs {
    /// Remove and recreate the workspace if it exists. Requires --yes.
    #[arg(long)]
    pub force: bool,
    /// Confirm destructive operations.
    #[arg(long)]
    pub yes: bool,
}

#[derive(Debug, Subcommand)]
pub enum SystemCommand {
    /// Add a new system.
    Add(SystemAddArgs),
    /// List all systems.
    List(ListFormatArgs),
    /// Show a single system and its linked cryptographic exposure.
    Show(SystemShowArgs),
    /// Edit fields on an existing system.
    Edit(SystemEditArgs),
    /// Delete a system by id.
    Delete(SystemDeleteArgs),
}

#[derive(Debug, Args)]
pub struct SystemShowArgs {
    /// System UUID or name.
    pub system: String,
    /// Output format: text or json.
    #[arg(long, default_value = "text")]
    pub format: String,
}

#[derive(Debug, Args)]
pub struct SystemAddArgs {
    /// Human-readable name.
    #[arg(long)]
    pub name: String,
    /// Free-text description.
    #[arg(long)]
    pub description: Option<String>,
    /// ASD ISM classification: unofficial, official, official_sensitive, protected, secret, top_secret.
    #[arg(long, default_value = "official")]
    pub classification: String,
    /// Business criticality: low, standard, essential, mission_critical.
    #[arg(long, default_value = "standard")]
    pub criticality: String,
    /// Flag the system as a SOCI critical asset.
    #[arg(long)]
    pub soci: bool,
    /// Expected data lifetime in years (used for HNDL scoring).
    #[arg(long)]
    pub lifetime_years: Option<u16>,
}

#[derive(Debug, Args)]
pub struct SystemEditArgs {
    /// System id to edit.
    #[arg(long)]
    pub id: uuid::Uuid,
    #[arg(long)]
    pub name: Option<String>,
    #[arg(long)]
    pub description: Option<String>,
    #[arg(long)]
    pub classification: Option<String>,
    #[arg(long)]
    pub criticality: Option<String>,
    #[arg(long)]
    pub soci: Option<bool>,
    #[arg(long)]
    pub lifetime_years: Option<u16>,
}

#[derive(Debug, Args)]
pub struct SystemDeleteArgs {
    /// System id to delete.
    pub id: uuid::Uuid,
}

#[derive(Debug, Subcommand)]
pub enum InventoryCommand {
    /// List inventory entries with optional filters.
    List(InventoryListArgs),
    /// Show a single inventory entry by id.
    Show(InventoryShowArgs),
    /// Annotate or triage an inventory entry (preserved across rescans).
    Edit(InventoryEditArgs),
}

#[derive(Debug, Args)]
pub struct InventoryEditArgs {
    /// Inventory asset id to edit.
    pub id: uuid::Uuid,
    /// Link asset to a business system by UUID or name.
    #[arg(long)]
    pub system: Option<String>,
    /// Unlink asset from its current business system.
    #[arg(long, conflicts_with = "system")]
    pub clear_system: bool,
    /// Migration status: not_started, planned, in_progress, migrated, not_applicable.
    #[arg(long)]
    pub status: Option<String>,
    /// Migration difficulty: trivial, low, medium, high, hardware_locked.
    #[arg(long)]
    pub difficulty: Option<String>,
    /// Data classification: unofficial, official, official_sensitive, protected, secret, top_secret.
    #[arg(long)]
    pub classification: Option<String>,
    /// Target ASD milestone: 2026, 2028, or 2030.
    #[arg(long)]
    pub milestone: Option<String>,
    /// Data retention horizon year (e.g. 2040) for HNDL scoring.
    #[arg(long)]
    pub retention_year: Option<u16>,
    /// Free-text triage notes (pass empty string "" to clear).
    #[arg(long)]
    pub notes: Option<String>,
    /// Add a tag to the asset. Repeatable.
    #[arg(long = "tag")]
    pub tags: Vec<String>,
    /// Remove a tag from the asset (case-insensitive). Repeatable.
    #[arg(long = "remove-tag")]
    pub remove_tags: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InventoryListArgs {
    /// Filter by PQC status: vulnerable, hybrid, resistant, symmetric_ok, unknown.
    #[arg(long)]
    pub pqc_status: Option<String>,
    /// Filter by triage tier (1-4).
    #[arg(long)]
    pub tier: Option<u8>,
    /// Filter by business system UUID or name.
    #[arg(long)]
    pub system: Option<String>,
    /// Show only assets not linked to any business system.
    #[arg(long)]
    pub unassigned: bool,
    /// Filter by substring match on algorithm name.
    #[arg(long)]
    pub algorithm: Option<String>,
    /// Filter by migration status: not_started, planned, in_progress, migrated, not_applicable.
    #[arg(long)]
    pub status: Option<String>,
    /// Filter by asset type: algorithm, certificate, key, library_dependency, protocol_endpoint.
    #[arg(long)]
    pub asset_type: Option<String>,
    /// Filter by exact tag name (case-insensitive).
    #[arg(long)]
    pub tag: Option<String>,
    /// Show only classically broken assets (MD5, SHA-1, RC4, 3DES, DES, RSA/DSA <= 1024).
    #[arg(long)]
    pub broken_only: bool,
    /// Show only expired certificates.
    #[arg(long)]
    pub expired: bool,
    /// Show only certificates expiring within this many days.
    #[arg(long, value_name = "DAYS")]
    pub expiring_within: Option<u64>,
    /// Show only quantum-vulnerable or unknown certificates valid past ASD's end-of-2030 deadline.
    #[arg(long)]
    pub valid_past_2030: bool,
    /// Sort rows by: priority, tier, name, algorithm, or last_seen.
    #[arg(long)]
    pub sort: Option<String>,
    /// Output format: table, json, or csv.
    #[arg(long, default_value = "table")]
    pub format: String,
}

#[derive(Debug, Args)]
pub struct InventoryShowArgs {
    pub id: uuid::Uuid,
}

#[derive(Debug, Subcommand)]
pub enum ScanCommand {
    /// Scan a codebase directory or git repository.
    Codebase(ScanCodebaseArgs),
    /// Scan one or more TLS endpoints.
    Tls(ScanTlsArgs),
    /// Scan a directory of certificate files.
    Certs(ScanCertsArgs),
    /// Scan SSH keys, crypto policy, OpenSSL, web server and VPN config under a root.
    Host(ScanHostArgs),
    /// Import exported AWS, Azure or Google Cloud KMS key listings (metadata only).
    Kms(ScanKmsArgs),
    /// Run all saved targets from boab.toml or .boab/targets.toml.
    Run(ScanRunArgs),
    /// Import one or more saved scan JSON files (e.g. from an air-gapped relay).
    Import(ScanImportArgs),
}

#[derive(Debug, Args)]
pub struct ScanRunArgs {
    /// Manifest file to run (defaults to boab.toml, then .boab/targets.toml).
    #[arg(long, short = 'f')]
    pub file: Option<PathBuf>,
    /// Run only the named target from the manifest.
    #[arg(long)]
    pub target: Option<String>,
    /// Write json, cbom, sarif, md and html reports to .boab/reports/ after scanning.
    #[arg(long)]
    pub report: bool,
    /// Theme for the HTML report when --report is set: auto, light, dark, kimberley, ocean, or high-contrast.
    #[arg(long, default_value = "auto")]
    pub theme: String,
    /// Save an inventory snapshot with this label after scanning.
    #[arg(long)]
    pub snapshot: Option<String>,
    /// Validate the manifest, targets, systems, and paths without scanning or opening network connections.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct ScanImportArgs {
    /// Scan JSON files to import into the workspace inventory.
    #[arg(required = true)]
    pub files: Vec<PathBuf>,
    /// Link newly discovered assets to a business system (UUID or name).
    #[arg(long)]
    pub system: Option<String>,
}

#[derive(Debug, Args)]
pub struct ScanCodebaseArgs {
    /// Path to scan. Ignored when --git is provided.
    pub path: Option<PathBuf>,
    /// Clone and scan this git URL into a temporary directory.
    #[arg(long)]
    pub git: Option<String>,
    /// Scan only files matching these globs.
    #[arg(long)]
    pub include: Vec<String>,
    /// File or directory globs to exclude (in addition to defaults). Wins over --include.
    #[arg(long)]
    pub exclude: Vec<String>,
    /// Name for the scan record.
    #[arg(long)]
    pub name: Option<String>,
    /// Link unassigned assets found by this scan to a business system (UUID or name).
    #[arg(long)]
    pub system: Option<String>,
}

#[derive(Debug, Args)]
pub struct ScanTlsArgs {
    /// Targets as a host, host:port, or URL such as https://host or postgres://host. The port is 443
    /// unless the protocol has its own. May be given multiple times.
    pub targets: Vec<String>,
    /// File containing target host:port lines.
    #[arg(long)]
    pub targets_file: Option<PathBuf>,
    /// Rate limit, e.g. "1/second".
    #[arg(long)]
    pub rate_limit: Option<String>,
    /// Connection timeout in seconds (default: scanner.tls_timeout_seconds).
    #[arg(long)]
    pub timeout_seconds: Option<u64>,
    /// Probe HSTS via an HTTP GET. Forbidden in air-gapped mode.
    #[arg(long)]
    pub probe_hsts: bool,
    /// Check for post-quantum key exchange with an extra handshake (default: scanner.probe_pqc).
    #[arg(long)]
    pub probe_pqc: bool,
    /// Targets to exclude (host:port).
    #[arg(long)]
    pub exclude: Vec<String>,
    /// Name for the scan record.
    #[arg(long)]
    pub name: Option<String>,
    /// Link unassigned assets found by this scan to a business system (UUID or name).
    #[arg(long)]
    pub system: Option<String>,
}

#[derive(Debug, Args)]
pub struct ScanCertsArgs {
    /// Directory containing certificate files.
    pub path: PathBuf,
    /// Path to a file containing the keystore password.
    #[arg(long)]
    pub password_file: Option<PathBuf>,
    /// Name for the scan record.
    #[arg(long)]
    pub name: Option<String>,
    /// Host label recorded on keystore entries (default: this machine's host name).
    #[arg(long)]
    pub host: Option<String>,
    /// Link unassigned assets found by this scan to a business system (UUID or name).
    #[arg(long)]
    pub system: Option<String>,
}

#[derive(Debug, Args)]
pub struct ScanHostArgs {
    /// Filesystem root to read (/ for this machine, or a mounted image or copied /etc tree).
    #[arg(default_value = "/")]
    pub root: PathBuf,
    /// Host label recorded on every asset (default: <root>/etc/hostname).
    #[arg(long)]
    pub host: Option<String>,
    /// Do not read authorized_keys files, which need root on a live host.
    #[arg(long)]
    pub skip_user_keys: bool,
    /// Name for the scan record.
    #[arg(long)]
    pub name: Option<String>,
    /// Link unassigned assets found by this scan to a business system (UUID or name).
    #[arg(long)]
    pub system: Option<String>,
}

#[derive(Debug, Args)]
pub struct ScanKmsArgs {
    /// Exported listing files (aws kms list-keys/describe-key, az keyvault key list/show, gcloud kms keys list --format=json).
    #[arg(required = true)]
    pub files: Vec<PathBuf>,
    /// Provider of the listings: aws, azure, or gcp (default: detect from each file).
    #[arg(long)]
    pub provider: Option<String>,
    /// Name for the scan record.
    #[arg(long)]
    pub name: Option<String>,
    /// Link unassigned assets found by this scan to a business system (UUID or name).
    #[arg(long)]
    pub system: Option<String>,
}

#[derive(Debug, Subcommand)]
pub enum PlanCommand {
    /// Generate a transition plan for a milestone.
    Generate(PlanGenerateArgs),
    /// List plans in the workspace.
    List(ListFormatArgs),
    /// Show a plan by id.
    Show(PlanShowArgs),
    /// Edit a transition plan item (edits are preserved on regenerate).
    Edit(PlanEditArgs),
    /// Regenerate a plan, preserving user edits where assets are unchanged.
    Regenerate(PlanRegenerateArgs),
}

#[derive(Debug, Args)]
pub struct PlanGenerateArgs {
    /// Target ASD milestone year: 2026, 2028, or 2030.
    #[arg(long)]
    pub milestone: String,
    /// Optional plan name.
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Debug, Args)]
pub struct PlanShowArgs {
    pub id: uuid::Uuid,
    /// Output format: json, table, md, or csv.
    #[arg(long, default_value = "json")]
    pub format: String,
}

#[derive(Debug, Args)]
pub struct PlanEditArgs {
    /// Plan UUID.
    pub plan_id: uuid::Uuid,
    /// Plan item UUID or crypto_asset_id UUID.
    pub item_id: uuid::Uuid,
    /// Status: pending, in_progress, complete, deferred, or not_applicable.
    #[arg(long)]
    pub status: Option<String>,
    /// Assignee owner or team (pass empty string "" to clear).
    #[arg(long)]
    pub assignee: Option<String>,
    /// Target completion date as YYYY-MM-DD (pass empty string "" to clear).
    #[arg(long)]
    pub target_date: Option<String>,
    /// Custom target action text.
    #[arg(long)]
    pub action: Option<String>,
    /// Notes for this plan item (pass empty string "" to clear).
    #[arg(long)]
    pub notes: Option<String>,
}

#[derive(Debug, Args)]
pub struct PlanRegenerateArgs {
    pub id: uuid::Uuid,
}

#[derive(Debug, Subcommand)]
pub enum VendorCommand {
    /// List the merged vendor registry.
    List(ListFormatArgs),
    /// Add or override a vendor entry.
    Add(VendorAddArgs),
    /// Search the vendor registry.
    Search(VendorSearchArgs),
}

#[derive(Debug, Args)]
pub struct VendorAddArgs {
    #[arg(long)]
    pub vendor: String,
    #[arg(long)]
    pub product: String,
    #[arg(long)]
    pub pqc_status: String,
    #[arg(long)]
    pub target_date: Option<String>,
    #[arg(long)]
    pub source_url: Option<String>,
    #[arg(long)]
    pub source_note: Option<String>,
}

#[derive(Debug, Args)]
pub struct VendorSearchArgs {
    pub term: String,
    /// Output format: table, json, or csv.
    #[arg(long, default_value = "table")]
    pub format: String,
}

#[derive(Debug, Args)]
pub struct ReportArgs {
    /// Output format: json, cbom, md, html, pdf, or sarif (default: reporting.default_format).
    #[arg(long)]
    pub format: Option<String>,
    /// Output path. Defaults to .boab/reports/.
    #[arg(long, short = 'o')]
    pub output: Option<PathBuf>,
    /// Visual theme for HTML and PDF reports: auto, light, dark, kimberley, ocean, or high-contrast.
    #[arg(long, default_value = "auto")]
    pub theme: String,
    /// Optional report subject/title prefix for PDF reports (e.g. "example.gov.au").
    #[arg(long)]
    pub title: Option<String>,
    /// Path to a headless Chromium browser or weasyprint executable (for --format pdf).
    #[arg(
        long,
        env = "BOAB_PDF_BROWSER",
        hide_env_values = true,
        value_name = "PATH"
    )]
    pub browser: Option<PathBuf>,
    /// After writing a CBOM, push it to --url (requires --format cbom).
    #[arg(long)]
    pub push: bool,
    #[command(flatten)]
    pub push_options: PushOptions,
}

#[derive(Debug, Args)]
pub struct PushArgs {
    /// CBOM to upload, or `-` for stdin. Defaults to .boab/reports/bom.cdx.json.
    #[arg(long, short = 'f')]
    pub file: Option<PathBuf>,
    #[command(flatten)]
    pub options: PushOptions,
}

/// Destination and transport settings shared by `boab push` and `boab report --push`.
#[derive(Args)]
pub struct PushOptions {
    /// Endpoint to POST the CBOM to. Nothing is sent unless a URL is set.
    #[arg(
        long,
        env = "BOAB_PUSH_URL",
        hide_env_values = true,
        value_name = "URL"
    )]
    pub url: Option<String>,
    /// Bearer token or API key for the Authorization header. Prefer BOAB_PUSH_TOKEN.
    #[arg(
        long,
        env = "BOAB_PUSH_TOKEN",
        hide_env_values = true,
        value_name = "TOKEN"
    )]
    pub token: Option<String>,
    /// Extra request header as key=value. Repeatable.
    #[arg(long = "header", value_name = "KEY=VALUE")]
    pub headers: Vec<String>,
    /// Run identifier sent in the X-Boab-Run-Id header.
    #[arg(
        long,
        env = "BOAB_PUSH_RUN_ID",
        hide_env_values = true,
        value_name = "ID"
    )]
    pub run_id: Option<String>,
    /// Allow plain http:// URLs.
    #[arg(long)]
    pub insecure: bool,
    /// Seconds allowed to connect (and complete the TLS handshake).
    #[arg(long, default_value_t = 10u64, value_parser = clap::value_parser!(u64).range(1..=600))]
    pub connect_timeout_seconds: u64,
    /// Seconds allowed for each attempt, from connect to full response.
    #[arg(long, default_value_t = 60u64, value_parser = clap::value_parser!(u64).range(1..=3600))]
    pub push_timeout_seconds: u64,
    /// Retries after a network error, timeout, or 5xx response.
    #[arg(long, default_value_t = 3u32, value_parser = clap::value_parser!(u32).range(0..=10))]
    pub retries: u32,
    /// Delay before the first retry in milliseconds; doubles on each retry.
    #[arg(long, default_value_t = 1000u64, value_parser = clap::value_parser!(u64).range(0..=60_000))]
    pub retry_delay_ms: u64,
}

// Hand-written so `{:?}` of the parsed CLI can never print the token or header values.
impl std::fmt::Debug for PushOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushOptions")
            .field("url", &self.url.as_deref().map(crate::push::redact_url))
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("headers", &self.headers.len())
            .field("run_id", &self.run_id)
            .field("insecure", &self.insecure)
            .field("connect_timeout_seconds", &self.connect_timeout_seconds)
            .field("push_timeout_seconds", &self.push_timeout_seconds)
            .field("retries", &self.retries)
            .field("retry_delay_ms", &self.retry_delay_ms)
            .finish()
    }
}

#[derive(Debug, Subcommand)]
pub enum ConfigCommand {
    /// Get a config value by dotted key.
    Get(ConfigGetArgs),
    /// Set a config value by dotted key.
    Set(ConfigSetArgs),
}

#[derive(Debug, Args)]
pub struct ConfigGetArgs {
    pub key: String,
}

#[derive(Debug, Args)]
pub struct ConfigSetArgs {
    pub key: String,
    pub value: String,
}
