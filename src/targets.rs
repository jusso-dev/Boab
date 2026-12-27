//! Declarative scan targets: `boab.toml` or `.boab/targets.toml`.
//!
//! Lets teams define the codebases, certificate directories, TLS endpoints,
//! host roots and KMS export listings for a workspace once, commit `boab.toml`
//! alongside their code (or store it in `.boab/targets.toml`), and re-run
//! everything with `boab scan run`.

use std::path::{Path, PathBuf};

use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};

use crate::storage;
use crate::workspace::Workspace;

/// Maximum manifest size accepted from disk (4 MiB).
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Codebase,
    Tls,
    Certs,
    Host,
    Kms,
}

impl TargetKind {
    /// Settings a target of this kind uses.
    fn keys(self) -> &'static [&'static str] {
        match self {
            TargetKind::Codebase => &["name", "kind", "system", "path", "include", "exclude"],
            TargetKind::Tls => &[
                "name",
                "kind",
                "system",
                "endpoints",
                "targets_file",
                "exclude",
                "rate_limit",
                "timeout_seconds",
                "probe_hsts",
                "probe_pqc",
            ],
            TargetKind::Certs => &["name", "kind", "system", "path", "password_file", "host"],
            TargetKind::Host => &[
                "name",
                "kind",
                "system",
                "root",
                "path",
                "host",
                "skip_user_keys",
            ],
            TargetKind::Kms => &["name", "kind", "system", "files", "provider"],
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TargetKind::Codebase => "codebase",
            TargetKind::Tls => "tls",
            TargetKind::Certs => "certs",
            TargetKind::Host => "host",
            TargetKind::Kms => "kms",
        }
    }

    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "codebase" | "code" => Ok(TargetKind::Codebase),
            "tls" => Ok(TargetKind::Tls),
            "certs" | "cert" | "certificates" => Ok(TargetKind::Certs),
            "host" => Ok(TargetKind::Host),
            "kms" => Ok(TargetKind::Kms),
            other => bail!(
                "unknown target kind: {} (expected codebase, tls, certs, host, or kms)",
                other
            ),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TargetManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    #[serde(default, rename = "target")]
    pub targets: Vec<ScanTarget>,
}

fn default_schema_version() -> u32 {
    1
}

impl Default for TargetManifest {
    fn default() -> Self {
        Self {
            schema_version: 1,
            targets: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanTarget {
    pub name: String,
    pub kind: TargetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub endpoints: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub targets_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub include: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password_file: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rate_limit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_seconds: Option<u64>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub probe_hsts: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub probe_pqc: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub skip_user_keys: bool,
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl ScanTarget {
    /// Validate that the target has the required fields for its kind.
    pub fn validate(&self) -> Result<()> {
        let name = self.name.trim();
        if name.is_empty() || name.chars().any(|c| c.is_control()) {
            bail!("target name must be non-empty printable text");
        }
        match self.kind {
            TargetKind::Codebase => {
                if self.path.is_none() {
                    bail!("codebase target '{}' requires `path`", self.name);
                }
            }
            TargetKind::Certs => {
                if self.path.is_none() {
                    bail!("certs target '{}' requires `path`", self.name);
                }
            }
            TargetKind::Host => {
                if self.root.is_none() && self.path.is_none() {
                    bail!("host target '{}' requires `root` (or `path`)", self.name);
                }
            }
            TargetKind::Tls => {
                if self.endpoints.is_empty() && self.targets_file.is_none() {
                    bail!(
                        "tls target '{}' requires `endpoints` or `targets_file`",
                        self.name
                    );
                }
            }
            TargetKind::Kms => {
                if self.files.is_empty() {
                    bail!(
                        "kms target '{}' requires at least one entry in `files`",
                        self.name
                    );
                }
            }
        }
        Ok(())
    }

    /// Short human-readable summary of what this target scans.
    pub fn target_summary(&self) -> String {
        match self.kind {
            TargetKind::Codebase | TargetKind::Certs => self
                .path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "-".to_string()),
            TargetKind::Host => self
                .root
                .as_ref()
                .or(self.path.as_ref())
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "/".to_string()),
            TargetKind::Tls => {
                let mut parts = self.endpoints.clone();
                if let Some(f) = &self.targets_file {
                    parts.push(format!("file:{}", f.display()));
                }
                if parts.is_empty() {
                    "-".to_string()
                } else {
                    parts.join(", ")
                }
            }
            TargetKind::Kms => {
                if self.files.is_empty() {
                    "-".to_string()
                } else {
                    self.files
                        .iter()
                        .map(|f| f.display().to_string())
                        .collect::<Vec<_>>()
                        .join(", ")
                }
            }
        }
    }
}

/// Resolve which manifest path to read when `explicit` is optional:
/// 1. `--file <path>` if provided
/// 2. `<workspace>/boab.toml` if present
/// 3. `<workspace>/.boab/targets.toml` if present
pub fn resolve_read_path(ws: &Workspace, explicit: Option<&Path>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(p.to_path_buf());
    }
    let root_manifest = ws.manifest_path();
    if root_manifest.exists() {
        return Some(root_manifest);
    }
    let ws_targets = ws.targets_path();
    if ws_targets.exists() {
        return Some(ws_targets);
    }
    None
}

/// Resolve which manifest path to write when `explicit` is optional: the one
/// `scan run` reads, or a new `.boab/targets.toml`. Editing any other file
/// would save a target that is never scanned.
pub fn resolve_write_path(ws: &Workspace, explicit: Option<&Path>) -> PathBuf {
    resolve_read_path(ws, explicit).unwrap_or_else(|| ws.targets_path())
}

/// Base directory for resolving relative paths inside `manifest_path`.
/// For `.boab/targets.toml` inside a workspace, relative paths resolve against
/// the workspace root so `./src` means `<workspace>/src`, not `.boab/src`.
pub fn base_dir_for(ws: &Workspace, manifest_path: &Path) -> PathBuf {
    let same_file = |a: &Path, b: &Path| matches!((a.canonicalize(), b.canonicalize()), (Ok(a), Ok(b)) if a == b);
    let targets_path = ws.targets_path();
    if manifest_path == targets_path || same_file(manifest_path, &targets_path) {
        return ws.root().to_path_buf();
    }
    manifest_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| ws.root().to_path_buf())
}

/// Resolve a possibly-relative path against `base_dir`.
pub fn resolve_relative(base_dir: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base_dir.join(path)
    }
}

pub fn load(path: &Path) -> Result<TargetManifest> {
    let bytes = storage::read_bytes_bounded(path, MAX_MANIFEST_BYTES)?;
    let text = String::from_utf8(bytes)
        .with_context(|| format!("{} is not valid UTF-8", path.display()))?;
    let manifest: TargetManifest =
        toml::from_str(&text).with_context(|| format!("parse TOML from {}", path.display()))?;
    if manifest.schema_version != 1 {
        bail!(
            "unsupported target manifest schema_version {} in {} (expected 1)",
            manifest.schema_version,
            path.display()
        );
    }
    for t in &manifest.targets {
        t.validate()?;
    }
    crate::toml_keys::warn(path, ignored_keys(&text, &manifest));
    Ok(manifest)
}

/// Keys in a manifest that change nothing: misspelt ones, and settings that
/// belong to another kind of target.
fn ignored_keys(text: &str, manifest: &TargetManifest) -> Vec<String> {
    use crate::toml_keys::ignored;
    let Ok(table) = text.parse::<toml::Table>() else {
        return Vec::new();
    };
    let mut messages = ignored(&table, "", &["schema_version", "target"]);
    let tables = table.get("target").and_then(toml::Value::as_array);
    for (raw, target) in tables.into_iter().flatten().zip(&manifest.targets) {
        let place = format!(" in {} target '{}'", target.kind.as_str(), target.name);
        if let Some(raw) = raw.as_table() {
            messages.extend(ignored(raw, &place, target.kind.keys()));
        }
    }
    messages
}

pub fn load_or_empty(path: &Path) -> Result<TargetManifest> {
    if !path.exists() {
        return Ok(TargetManifest::default());
    }
    load(path)
}

pub fn save(path: &Path, manifest: &TargetManifest) -> Result<()> {
    for t in &manifest.targets {
        t.validate()?;
    }
    let text = toml::to_string_pretty(manifest).context("serialise target manifest")?;
    storage::write_bytes_atomic(path, text.as_bytes())
        .with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

/// Upsert a target by name (case-insensitive match replaces existing entry).
/// Returns `true` if an existing entry was replaced.
pub fn upsert(manifest: &mut TargetManifest, target: ScanTarget) -> Result<bool> {
    target.validate()?;
    if let Some(existing) = manifest
        .targets
        .iter_mut()
        .find(|t| t.name.eq_ignore_ascii_case(&target.name))
    {
        *existing = target;
        Ok(true)
    } else {
        manifest.targets.push(target);
        Ok(false)
    }
}

/// Remove a target by name (case-insensitive). Returns `Err` if not found.
pub fn remove(manifest: &mut TargetManifest, name: &str) -> Result<()> {
    let before = manifest.targets.len();
    manifest
        .targets
        .retain(|t| !t.name.eq_ignore_ascii_case(name));
    if manifest.targets.len() == before {
        return Err(anyhow!("no scan target named '{}'", name));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn manifest_round_trips_and_validates() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("boab.toml");
        let mut manifest = TargetManifest::default();
        let target = ScanTarget {
            name: "app".into(),
            kind: TargetKind::Codebase,
            system: Some("Payments".into()),
            path: Some(PathBuf::from("./src")),
            root: None,
            endpoints: vec![],
            targets_file: None,
            files: vec![],
            include: vec![],
            exclude: vec!["fixtures".into()],
            host: None,
            password_file: None,
            provider: None,
            rate_limit: None,
            timeout_seconds: None,
            probe_hsts: false,
            probe_pqc: false,
            skip_user_keys: false,
        };
        assert!(!upsert(&mut manifest, target.clone()).unwrap());
        assert!(upsert(&mut manifest, target).unwrap());
        assert_eq!(manifest.targets.len(), 1);
        save(&path, &manifest).unwrap();

        let loaded = load(&path).unwrap();
        assert_eq!(loaded.schema_version, 1);
        assert_eq!(loaded.targets.len(), 1);
        assert_eq!(loaded.targets[0].name, "app");
        assert_eq!(loaded.targets[0].system.as_deref(), Some("Payments"));
    }

    #[test]
    fn rejects_invalid_target_definitions() {
        let bad = ScanTarget {
            name: "empty-tls".into(),
            kind: TargetKind::Tls,
            system: None,
            path: None,
            root: None,
            endpoints: vec![],
            targets_file: None,
            files: vec![],
            include: vec![],
            exclude: vec![],
            host: None,
            password_file: None,
            provider: None,
            rate_limit: None,
            timeout_seconds: None,
            probe_hsts: false,
            probe_pqc: false,
            skip_user_keys: false,
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn edits_go_to_the_manifest_that_scan_run_reads() {
        let dir = TempDir::new().unwrap();
        let (ws, _) = Workspace::init(dir.path(), false).unwrap();
        assert_eq!(resolve_write_path(&ws, None), ws.targets_path());
        std::fs::write(ws.targets_path(), "").unwrap();
        assert_eq!(resolve_write_path(&ws, None), ws.targets_path());
        std::fs::write(ws.manifest_path(), "").unwrap();
        assert_eq!(resolve_write_path(&ws, None), ws.manifest_path());
        assert_eq!(resolve_read_path(&ws, None), Some(ws.manifest_path()));
    }

    #[test]
    fn base_dir_for_workspace_targets_is_workspace_root() {
        let dir = TempDir::new().unwrap();
        let (ws, _) = Workspace::init(dir.path(), false).unwrap();
        assert_eq!(base_dir_for(&ws, &ws.targets_path()), ws.root());
        let nested = dir.path().join("sub").join("boab.toml");
        assert_eq!(base_dir_for(&ws, &nested), dir.path().join("sub"));
    }
}
