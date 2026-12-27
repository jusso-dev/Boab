//! Reports TOML keys that Boab does not use. A misspelt setting is otherwise
//! dropped without a word, and the scan covers less than its author thinks.

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Mutex;

/// One message per key of `table` that is not in `known`. `place` says where
/// the table is, e.g. ` in [scanner]`.
pub(crate) fn ignored(table: &toml::Table, place: &str, known: &[&str]) -> Vec<String> {
    table
        .keys()
        .filter(|key| !known.contains(&key.as_str()))
        .map(|key| {
            format!(
                "ignored key `{}`{place} (expected {})",
                key.escape_debug(),
                known.join(", ")
            )
        })
        .collect()
}

/// Warn once per process: one command can load the same file several times.
pub(crate) fn warn(path: &Path, messages: Vec<String>) {
    static SHOWN: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());
    for message in messages {
        let message = format!("{}: {message}", path.display());
        let mut shown = SHOWN.lock().unwrap_or_else(|e| e.into_inner());
        if shown.insert(message.clone()) {
            tracing::warn!("{message}");
        }
    }
}
