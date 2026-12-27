//! Versions of cryptographic libraries in lock files and project files.
//!
//! An import shows that a library is used. Whether it can do post-quantum
//! cryptography depends on the version, so this compares the one a project pins
//! with the first that could. `data/library-support.json` has both the versions,
//! each with its source, and where each kind of file keeps them; the other
//! editions read the same file.

use std::cmp::Ordering;

use once_cell::sync::Lazy;
use regex::Regex;
use serde::Deserialize;
use serde_json::{json, Value};

use crate::model::finding::Finding;

#[derive(Deserialize)]
struct Support {
    libraries: Vec<Library>,
    manifests: Vec<Manifest>,
    lock_files: Vec<String>,
}

#[derive(Deserialize)]
struct Library {
    ecosystem: String,
    package: String,
    library: String,
    since: String,
    adds: String,
    /// Report it only if this language's source uses cryptography: every Go
    /// project names a version of Go.
    only_with: Option<String>,
}

#[derive(Deserialize)]
struct Manifest {
    files: Vec<String>,
    ecosystem: String,
    pattern: String,
}

struct Check {
    files: &'static [String],
    library: &'static Library,
    regex: Regex,
}

static SUPPORT: Lazy<Support> = Lazy::new(|| {
    serde_json::from_str(include_str!("../../../data/library-support.json"))
        .expect("invalid built-in library support data")
});

static CHECKS: Lazy<Vec<Check>> = Lazy::new(|| {
    let mut checks = Vec::new();
    for manifest in &SUPPORT.manifests {
        for library in &SUPPORT.libraries {
            if library.ecosystem == manifest.ecosystem {
                let name = regex::escape(&library.package);
                checks.push(Check {
                    files: &manifest.files,
                    library,
                    regex: Regex::new(&manifest.pattern.replace("{package}", &name))
                        .expect("invalid built-in regex"),
                });
            }
        }
    }
    checks
});

/// A library pinned by one file, at the offset of its oldest version.
pub(super) struct Pinned {
    pub offset: usize,
    pub evidence: Value,
}

/// `requirements*.txt` matches `requirements-dev.txt`. There is at most one star.
fn is_named(pattern: &str, name: &str) -> bool {
    match pattern.split_once('*') {
        None => pattern == name,
        Some((start, end)) => {
            name.len() >= start.len() + end.len() && name.starts_with(start) && name.ends_with(end)
        }
    }
}

/// Compare dotted numbers: 0.9 comes before 0.10, and 1.24 equals 1.24.0.
fn compare(a: &str, b: &str) -> Ordering {
    let parts = |v: &str| -> Vec<u64> {
        let mut parts: Vec<u64> = v.split('.').map(|p| p.parse().unwrap_or(0)).collect();
        while parts.last() == Some(&0) {
            parts.pop();
        }
        parts
    };
    parts(a).cmp(&parts(b))
}

/// Whether a package manager wrote this file. Its hashes check downloads, and say
/// nothing about the cryptography that the project uses.
pub(super) fn is_lock_file(file_name: &str) -> bool {
    SUPPORT.lock_files.iter().any(|f| f == file_name)
}

/// Remove libraries that only matter to code this scan did not find.
pub(super) fn drop_irrelevant(findings: &mut Vec<Finding>) {
    for library in &SUPPORT.libraries {
        let Some(language) = &library.only_with else {
            continue;
        };
        if !findings
            .iter()
            .any(|f| f.evidence["language"] == **language)
        {
            findings.retain(|f| f.evidence["parameter_set"]["package"] != *library.package);
        }
    }
}

pub(super) fn find(file_name: &str, content: &str) -> Vec<Pinned> {
    let mut out = Vec::new();
    for check in CHECKS.iter() {
        if !check.files.iter().any(|f| is_named(f, file_name)) {
            continue;
        }
        let mut found: Vec<(&str, usize)> = check
            .regex
            .captures_iter(content)
            .filter_map(|c| Some((c.get(1)?.as_str(), c.get(1)?.start())))
            .collect();
        found.sort_by(|a, b| compare(a.0, b.0).then(a.0.cmp(b.0)).then(a.1.cmp(&b.1)));
        found.dedup_by_key(|f| f.0);
        let Some(&(oldest, offset)) = found.first() else {
            continue;
        };
        let versions: Vec<&str> = found.iter().map(|f| f.0).collect();
        let Library {
            ecosystem,
            package,
            library,
            since,
            adds,
            ..
        } = check.library;
        // Having the algorithms is not the same as using them.
        let (status, reason) = if compare(oldest, since) == Ordering::Less {
            (
                "vulnerable",
                format!("{library} {oldest} does not have {adds}, which arrived in {since}"),
            )
        } else {
            (
                "unknown",
                format!("{library} {oldest} has {adds}: check that it is used"),
            )
        };
        out.push(Pinned {
            offset,
            evidence: json!({
                "kind": "library_version",
                "algorithm_name": library,
                "asset_name": format!("{library} {}", versions.join(", ")),
                "pqc_status": status,
                "parameter_set": {
                    "ecosystem": ecosystem,
                    "package": package,
                    "library_version": oldest,
                    "library_versions": versions,
                    "post_quantum_since": since,
                    "pqc_reason": reason,
                },
            }),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_as_numbers() {
        assert_eq!(compare("0.9.1", "0.10"), Ordering::Less);
        assert_eq!(compare("1.24", "1.24.0"), Ordering::Equal);
        assert_eq!(compare("48.0.1", "48.0.0"), Ordering::Greater);
    }

    #[test]
    fn file_names_have_one_star_at_most() {
        assert!(is_named("requirements*.txt", "requirements.txt"));
        assert!(is_named("*.csproj", "App.csproj"));
        assert!(!is_named("aa*aa", "aaa"));
        assert!(!is_named("Cargo.lock", "cargo.lock"));
    }

    /// The PowerShell module ships its own copy.
    #[test]
    fn the_powershell_copy_is_the_same() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let read = |p: &str| std::fs::read_to_string(root.join(p)).unwrap();
        assert_eq!(
            read("data/library-support.json"),
            read("powershell/Boab/Data/library-support.json")
        );
    }
}
