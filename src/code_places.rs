//! Where in source code each asset was found. Code findings are named after their
//! algorithm, so on its own "MD5" tells nobody what to change.

use std::collections::HashMap;
use std::fmt;

use anyhow::Result;
use serde_json::Value;
use uuid::Uuid;

use crate::model::scan::ScanType;
use crate::storage;
use crate::workspace::Workspace;

/// Where a scan found something in source code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    pub path: String,
    pub line: Option<u64>,
}

/// Every place each asset was found by the newest code scan that saw it, with
/// paths relative to the workspace, which is normally the repository. Paths in a
/// folder outside the workspace stay relative to that folder.
pub(crate) fn find(ws: &Workspace) -> Result<HashMap<Uuid, Vec<Place>>> {
    let mut scans = storage::list_scans(ws)?;
    scans.retain(|s| s.scan_type == ScanType::Codebase);
    scans.sort_by_key(|s| (s.started_at, s.id));
    let root = ws.root().display().to_string().replace('\\', "/");
    let mut places = HashMap::new();
    for scan in scans {
        let target = scan.target.replace('\\', "/");
        let inside = target
            .strip_prefix(root.trim_end_matches('/'))
            .and_then(|p| {
                if p.is_empty() {
                    Some("")
                } else {
                    p.strip_prefix('/')
                }
            });
        let mut seen: HashMap<Uuid, Vec<Place>> = HashMap::new();
        for finding in &scan.findings {
            let Some(id) = finding.crypto_asset_id else {
                continue;
            };
            let line = finding.evidence.get("line").and_then(Value::as_u64);
            let location = finding.source_location.replace('\\', "/");
            let file = line
                .and_then(|n| location.strip_suffix(&format!(":{n}")))
                .unwrap_or(&location);
            let path = match (inside, file) {
                // The target is one file, so its findings have no path of their own.
                (Some(folder), "") => folder.to_string(),
                (None, "") => target.rsplit('/').next().unwrap_or_default().to_string(),
                (Some(folder), file) if !folder.is_empty() => format!("{folder}/{file}"),
                (_, file) => file.to_string(),
            };
            seen.entry(id).or_default().push(Place { path, line });
        }
        for found in seen.values_mut() {
            found.sort_by(|a, b| (&a.path, a.line).cmp(&(&b.path, b.line)));
            found.dedup_by(|a, b| (&a.path, a.line) == (&b.path, b.line));
        }
        places.extend(seen);
    }
    Ok(places)
}

impl fmt::Display for Place {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.line {
            Some(line) => write!(f, "{}:{line}", self.path),
            None => f.write_str(&self.path),
        }
    }
}

/// The first few places, such as `src/a.py:2, src/b.py:9 (+4 more)`.
pub(crate) fn summary(places: &[String]) -> String {
    let shown = places.len().min(3);
    let mut text = places[..shown].join(", ");
    if places.len() > shown {
        text.push_str(&format!(" (+{} more)", places.len() - shown));
    }
    text
}

/// The folder in a code finding's snapshot key, such as `payments/src` from
/// `codebase:10:./payments:algo:md5:_:src`. Used when no scan is at hand to say
/// more, as for an asset that has since been removed.
pub(crate) fn folder_of_key(key: &str) -> Option<String> {
    let (length, rest) = key.strip_prefix("codebase:")?.split_once(':')?;
    let length: usize = length.parse().ok()?;
    let target = rest.get(..length)?;
    let root = rest.get(length + 1..)?.rsplit(':').next()?;
    let target = target.replace('\\', "/");
    let target = match target.strip_prefix("./") {
        Some(inside) => inside.trim_end_matches('/'),
        // Outside the workspace: only the last part means anything elsewhere.
        None => target.trim_end_matches('/').rsplit('/').next()?,
    };
    let folder = [target, root]
        .into_iter()
        .filter(|p| !matches!(*p, "" | "_" | "." | "/"))
        .collect::<Vec<_>>()
        .join("/");
    (!folder.is_empty()).then_some(folder)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folders_come_from_snapshot_keys() {
        for (key, folder) in [
            ("codebase:2:./:algo:md5:_:src", Some("src")),
            (
                "codebase:10:./payments:algo:md5:_:src",
                Some("payments/src"),
            ),
            ("codebase:10:./payments:lib:node:crypto:_", Some("payments")),
            ("codebase:9:/srv/a:b/:algo:rsa:2048:x", Some("a:b/x")),
            ("codebase:2:./:algo:md5:_:_", None),
            ("codebase:999:./:algo", None),
            ("codebase:x", None),
            ("cert:abc", None),
        ] {
            assert_eq!(folder_of_key(key).as_deref(), folder, "{key}");
        }
    }

    #[test]
    fn long_lists_are_shortened() {
        let places = |n: usize| (1..=n).map(|i| format!("a:{i}")).collect::<Vec<_>>();
        assert_eq!(summary(&places(1)), "a:1");
        assert_eq!(summary(&places(5)), "a:1, a:2, a:3 (+2 more)");
    }
}
