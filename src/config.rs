//! Workspace configuration: `.boab/config.toml`.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::workspace::Workspace;

/// Maximum `.boab/config.toml` size read into memory (1 MiB).
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub schema_version: u32,
    pub scanner: ScannerConfig,
    pub reporting: ReportingConfig,
    #[serde(default, skip_serializing_if = "ScoringConfig::is_default")]
    pub scoring: ScoringConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            schema_version: 1,
            scanner: ScannerConfig::default(),
            reporting: ReportingConfig::default(),
            scoring: ScoringConfig::default(),
        }
    }
}

/// Optional overrides for the five ASD LATICE priority weights.
///
/// Default weights match the ASD LATICE rubric (`0.30, 0.30, 0.15, 0.15, 0.10`).
/// Stored as `f64` so TOML serialisation stays human-readable (e.g. `0.4`), and
/// converted to `f32` during scoring to preserve 32-bit tie-breaking parity.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScoringConfig {
    pub algo_vuln_weight: f64,
    pub hndl_weight: f64,
    pub data_sens_weight: f64,
    pub sys_crit_weight: f64,
    pub mig_diff_weight: f64,
}

impl Default for ScoringConfig {
    fn default() -> Self {
        Self {
            algo_vuln_weight: 0.30,
            hndl_weight: 0.30,
            data_sens_weight: 0.15,
            sys_crit_weight: 0.15,
            mig_diff_weight: 0.10,
        }
    }
}

impl ScoringConfig {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    pub fn validate(&self) -> Result<()> {
        for (name, w) in [
            ("scoring.algo_vuln_weight", self.algo_vuln_weight),
            ("scoring.hndl_weight", self.hndl_weight),
            ("scoring.data_sens_weight", self.data_sens_weight),
            ("scoring.sys_crit_weight", self.sys_crit_weight),
            ("scoring.mig_diff_weight", self.mig_diff_weight),
        ] {
            if !w.is_finite() || !(0.0..=1.0).contains(&w) {
                bail!("{name} must be a finite number between 0.0 and 1.0 (got {w})");
            }
        }
        let sum = self.algo_vuln_weight
            + self.hndl_weight
            + self.data_sens_weight
            + self.sys_crit_weight
            + self.mig_diff_weight;
        if (sum - 1.0).abs() > 0.001 {
            bail!(
                "scoring weights must sum to 1.0 (got {:.4}); set all five atomically with `boab config set scoring.weights algo,hndl,data,sys,mig`",
                sum
            );
        }
        Ok(())
    }

    pub fn parse_csv(value: &str) -> Result<Self> {
        let trimmed = value.trim();
        if trimmed.eq_ignore_ascii_case("default") || trimmed.eq_ignore_ascii_case("reset") {
            return Ok(Self::default());
        }
        let parts: Vec<&str> = trimmed.split(',').collect();
        if parts.len() != 5 {
            bail!(
                "scoring.weights expects 5 comma-separated numbers (algo,hndl,data,sys,mig) or 'default' (got {} value(s))",
                parts.len()
            );
        }
        let parse = |s: &str, label: &str| -> Result<f64> {
            s.trim()
                .parse::<f64>()
                .with_context(|| format!("{label} must be a number between 0.0 and 1.0"))
        };
        let cfg = Self {
            algo_vuln_weight: parse(parts[0], "scoring.algo_vuln_weight")?,
            hndl_weight: parse(parts[1], "scoring.hndl_weight")?,
            data_sens_weight: parse(parts[2], "scoring.data_sens_weight")?,
            sys_crit_weight: parse(parts[3], "scoring.sys_crit_weight")?,
            mig_diff_weight: parse(parts[4], "scoring.mig_diff_weight")?,
        };
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn format_csv(&self) -> String {
        format!(
            "{},{},{},{},{}",
            self.algo_vuln_weight,
            self.hndl_weight,
            self.data_sens_weight,
            self.sys_crit_weight,
            self.mig_diff_weight
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ScannerConfig {
    pub default_rate_limit: String,
    pub tls_timeout_seconds: u64,
    pub air_gapped: bool,
    /// Probe every TLS scan for post-quantum key exchange, as `--probe-pqc` does.
    pub probe_pqc: bool,
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            default_rate_limit: "1/second".to_string(),
            tls_timeout_seconds: 10,
            air_gapped: true,
            probe_pqc: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct ReportingConfig {
    pub default_format: String,
}

impl Default for ReportingConfig {
    fn default() -> Self {
        Self {
            default_format: "md".to_string(),
        }
    }
}

pub fn load(ws: &Workspace) -> Result<Config> {
    let path = ws.config_path();
    let bytes = crate::storage::read_bytes_bounded(&path, MAX_CONFIG_BYTES)?;
    let text = String::from_utf8(bytes)
        .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
    let cfg: Config =
        toml::from_str(&text).with_context(|| format!("parse TOML from {}", path.display()))?;
    crate::toml_keys::warn(&path, ignored_keys(&text));
    cfg.scoring
        .validate()
        .with_context(|| format!("invalid [scoring] weights in {}", path.display()))?;
    Ok(cfg)
}

/// Settings in `config.toml` that Boab does not use, such as a misspelt one.
fn ignored_keys(text: &str) -> Vec<String> {
    use crate::toml_keys::ignored;
    let Ok(table) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    let mut messages = ignored(
        &table,
        "",
        &["schema_version", "scanner", "reporting", "scoring"],
    );
    for (section, known) in [
        (
            "scanner",
            &[
                "default_rate_limit",
                "tls_timeout_seconds",
                "air_gapped",
                "probe_pqc",
            ][..],
        ),
        ("reporting", &["default_format"]),
        (
            "scoring",
            &[
                "algo_vuln_weight",
                "hndl_weight",
                "data_sens_weight",
                "sys_crit_weight",
                "mig_diff_weight",
            ],
        ),
    ] {
        if let Some(settings) = table.get(section).and_then(toml::Value::as_table) {
            messages.extend(ignored(settings, &format!(" in [{section}]"), known));
        }
    }
    messages
}

/// Load just the validated scoring weights from `.boab/config.toml`.
pub fn load_scoring(ws: &Workspace) -> Result<ScoringConfig> {
    Ok(load(ws)?.scoring)
}

pub fn save(ws: &Workspace, cfg: &Config) -> Result<()> {
    cfg.scoring.validate()?;
    let text = toml::to_string_pretty(cfg).context("serialise config")?;
    crate::storage::write_bytes_atomic(&ws.config_path(), text.as_bytes())?;
    Ok(())
}

/// Get a single config value by dotted key, e.g. `scanner.air_gapped`.
pub fn get_value(cfg: &Config, key: &str) -> Option<String> {
    match key {
        "schema_version" => Some(cfg.schema_version.to_string()),
        "scanner.default_rate_limit" => Some(cfg.scanner.default_rate_limit.clone()),
        "scanner.tls_timeout_seconds" => Some(cfg.scanner.tls_timeout_seconds.to_string()),
        "scanner.air_gapped" => Some(cfg.scanner.air_gapped.to_string()),
        "scanner.probe_pqc" => Some(cfg.scanner.probe_pqc.to_string()),
        "reporting.default_format" => Some(cfg.reporting.default_format.clone()),
        "scoring.weights" => Some(cfg.scoring.format_csv()),
        "scoring.algo_vuln_weight" => Some(cfg.scoring.algo_vuln_weight.to_string()),
        "scoring.hndl_weight" => Some(cfg.scoring.hndl_weight.to_string()),
        "scoring.data_sens_weight" => Some(cfg.scoring.data_sens_weight.to_string()),
        "scoring.sys_crit_weight" => Some(cfg.scoring.sys_crit_weight.to_string()),
        "scoring.mig_diff_weight" => Some(cfg.scoring.mig_diff_weight.to_string()),
        _ => None,
    }
}

/// Set a single config value by dotted key. Returns an error if the key is unknown
/// or the value cannot be parsed for the target field.
pub fn set_value(cfg: &mut Config, key: &str, value: &str) -> Result<()> {
    match key {
        "schema_version" => {
            cfg.schema_version = value.parse().context("schema_version must be a u32")?;
        }
        "scanner.default_rate_limit" => {
            cfg.scanner.default_rate_limit = value.to_string();
        }
        "scanner.tls_timeout_seconds" => {
            cfg.scanner.tls_timeout_seconds =
                value.parse().context("tls_timeout_seconds must be a u64")?;
        }
        "scanner.air_gapped" => {
            cfg.scanner.air_gapped = value.parse().context("air_gapped must be true or false")?;
        }
        "scanner.probe_pqc" => {
            cfg.scanner.probe_pqc = value.parse().context("probe_pqc must be true or false")?;
        }
        "reporting.default_format" => {
            if !matches!(value, "json" | "md" | "cbom" | "html" | "pdf" | "sarif") {
                return Err(anyhow::anyhow!(
                    "default_format must be one of: json, md, cbom, html, pdf, sarif"
                ));
            }
            cfg.reporting.default_format = value.to_string();
        }
        "scoring.weights" => {
            cfg.scoring = ScoringConfig::parse_csv(value)?;
        }
        "scoring.algo_vuln_weight"
        | "scoring.hndl_weight"
        | "scoring.data_sens_weight"
        | "scoring.sys_crit_weight"
        | "scoring.mig_diff_weight" => {
            let parsed: f64 = value
                .trim()
                .parse()
                .with_context(|| format!("{key} must be a number between 0.0 and 1.0"))?;
            let mut next = cfg.scoring;
            match key {
                "scoring.algo_vuln_weight" => next.algo_vuln_weight = parsed,
                "scoring.hndl_weight" => next.hndl_weight = parsed,
                "scoring.data_sens_weight" => next.data_sens_weight = parsed,
                "scoring.sys_crit_weight" => next.sys_crit_weight = parsed,
                "scoring.mig_diff_weight" => next.mig_diff_weight = parsed,
                _ => unreachable!(),
            }
            next.validate()?;
            cfg.scoring = next;
        }
        other => return Err(anyhow::anyhow!("unknown config key: {}", other)),
    }
    Ok(())
}
