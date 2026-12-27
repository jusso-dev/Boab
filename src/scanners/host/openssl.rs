//! Which key exchange TLS software on the host ends up with.
//!
//! A server with no groups of its own uses those in openssl.cnf, and without
//! those the list built into the OpenSSL library. That list has a post-quantum
//! hybrid group from version 3.5, so the installed version decides.

use std::collections::BTreeSet;

use super::packages::{is_openssl_package, major_minor, upstream_version};
use super::{Ctx, OpenSslSettings};
use crate::model::asset::PqcStatus;

/// The one hybrid group in OpenSSL's built-in list.
const DEFAULT_HYBRID_GROUP: &str = "x25519mlkem768";

/// RHEL, Fedora and SUSE name the library file after its full version. Reading
/// that avoids opening the RPM database.
const LIBRARY_DIRS: &[&str] = &["usr/lib64", "usr/lib", "lib64", "lib"];

/// The OpenSSL that packaged software on the host uses.
#[derive(Debug, Default)]
pub(super) struct SystemOpenSsl {
    /// Installed versions, such as `3.0.13`. Empty when they are not known.
    pub versions: Vec<String>,
    /// Settings from openssl.cnf and the path of that file.
    pub config: Option<(OpenSslSettings, String)>,
}

/// What a list of groups offers.
#[derive(Debug, PartialEq, Eq)]
pub enum GroupChoice {
    Hybrid,
    Classical,
    /// The list built into the library.
    LibraryDefault,
}

/// Work out what a group list leaves enabled. OpenSSL 3.5 takes `?NAME` (ignore
/// it if not known), `*NAME` (send a key share), `-NAME` (remove), `DEFAULT` and
/// `/` between groups of equal strength.
pub fn group_choice(groups: &[String]) -> GroupChoice {
    if groups.is_empty() {
        return GroupChoice::LibraryDefault;
    }
    let mut hybrids = BTreeSet::new();
    let mut default = false;
    for name in groups.iter().flat_map(|g| g.split('/')) {
        let name = name.trim().to_ascii_lowercase();
        if let Some(removed) = name.strip_prefix('-') {
            hybrids.remove(removed);
            default &= removed != DEFAULT_HYBRID_GROUP;
            continue;
        }
        let name = name.trim_start_matches(['?', '*']);
        if name == "default" {
            default = true;
        } else if ["mlkem", "ml-kem", "kyber"]
            .iter()
            .any(|k| name.contains(k))
        {
            hybrids.insert(name.to_string());
        }
    }
    if !hybrids.is_empty() {
        GroupChoice::Hybrid
    } else if default {
        GroupChoice::LibraryDefault
    } else {
        GroupChoice::Classical
    }
}

/// `Some(true)` when every installed version has post-quantum key exchange,
/// `Some(false)` when none has, and `None` when that is not known.
fn built_in_hybrid(versions: &[String]) -> Option<bool> {
    let has = |v: &String| major_minor(v) >= (3, 5);
    let first = has(versions.first()?);
    versions.iter().all(|v| has(v) == first).then_some(first)
}

/// The status of a TLS configuration, and why.
pub(super) fn key_exchange(
    groups: &[String],
    has_tls13: bool,
    versions: &[String],
) -> (PqcStatus, String) {
    let installed = versions.join(", ");
    let built_in = built_in_hybrid(versions);
    let (status, reason) = match (group_choice(groups), has_tls13, built_in) {
        (GroupChoice::Hybrid, false, _) => (
            PqcStatus::Vulnerable,
            "a post-quantum hybrid group is configured, but it needs TLS 1.3, which is not enabled".into(),
        ),
        (GroupChoice::Hybrid, true, Some(false)) => (
            PqcStatus::Unknown,
            format!("a post-quantum hybrid group is configured, but the installed OpenSSL ({installed}) has none built in: check that a provider such as oqsprovider adds it"),
        ),
        (GroupChoice::Hybrid, true, _) => (
            PqcStatus::Hybrid,
            "the configured groups include a post-quantum hybrid group".into(),
        ),
        (GroupChoice::Classical, _, _) => (
            PqcStatus::Vulnerable,
            "the configured groups are all classical".into(),
        ),
        (GroupChoice::LibraryDefault, false, _) => (
            PqcStatus::Vulnerable,
            "TLS 1.3 is not enabled, and post-quantum key exchange needs it".into(),
        ),
        (GroupChoice::LibraryDefault, true, Some(true)) => (
            PqcStatus::Hybrid,
            format!("the TLS library's default groups apply, and the installed OpenSSL ({installed}) offers X25519MLKEM768 by default"),
        ),
        (GroupChoice::LibraryDefault, true, Some(false)) => (
            PqcStatus::Vulnerable,
            format!("the TLS library's default groups apply, and the installed OpenSSL ({installed}) has no post-quantum key exchange: version 3.5 is the first that does"),
        ),
        (GroupChoice::LibraryDefault, true, None) => (
            PqcStatus::Unknown,
            "the TLS library's default groups apply: OpenSSL 3.5 and later offer X25519MLKEM768, earlier versions do not".into(),
        ),
    };
    (status, reason)
}

impl Ctx<'_> {
    /// Versions of OpenSSL installed by the operating system.
    pub(super) fn installed_openssl(&self) -> Vec<String> {
        let mut found: BTreeSet<String> = self
            .packages
            .versions(is_openssl_package)
            .into_iter()
            .collect();
        for dir in LIBRARY_DIRS {
            for (name, _) in self.fs.list_dir(&self.root.join(dir)) {
                // OpenSSL has a single digit major version; LibreSSL starts at 40 or so.
                let version = name.strip_prefix("libssl.so.").filter(|v| {
                    v.find('.') == Some(1)
                        && v.split('.').count() == 3
                        && upstream_version(v).as_deref() == Some(*v)
                });
                found.extend(version.map(str::to_string));
            }
        }
        found.into_iter().collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_lists_follow_openssl_3_5_syntax() {
        for (list, want) in [
            ("", GroupChoice::LibraryDefault),
            ("X25519:P-256", GroupChoice::Classical),
            ("?*X25519MLKEM768/*X25519:P-256", GroupChoice::Hybrid),
            ("P-256/SecP256r1MLKEM768", GroupChoice::Hybrid),
            ("DEFAULT", GroupChoice::LibraryDefault),
            ("*default:P-521", GroupChoice::LibraryDefault),
            ("DEFAULT:-X25519MLKEM768", GroupChoice::Classical),
            (
                "X25519MLKEM768:X25519:-x25519mlkem768",
                GroupChoice::Classical,
            ),
            ("DEFAULT:-X448", GroupChoice::LibraryDefault),
            ("-X25519MLKEM768:DEFAULT", GroupChoice::LibraryDefault),
        ] {
            let groups: Vec<String> = list
                .split(':')
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect();
            assert_eq!(group_choice(&groups), want, "{list}");
        }
    }

    #[test]
    fn a_mix_of_old_and_new_versions_is_not_known() {
        let v = |l: &[&str]| l.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(built_in_hybrid(&v(&["1.1.1k", "3.0.7"])), Some(false));
        assert_eq!(built_in_hybrid(&v(&["3.5.1", "4.0.0"])), Some(true));
        assert_eq!(built_in_hybrid(&v(&["1.1.1k", "3.5.1"])), None);
        assert_eq!(built_in_hybrid(&[]), None);
    }
}
