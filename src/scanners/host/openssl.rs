//! Which key exchange TLS software on the host ends up with.
//!
//! A server with no groups of its own uses those in openssl.cnf, and without
//! those the list built into the OpenSSL library. That list has a post-quantum
//! hybrid group from version 3.5, so the installed version decides.

use std::collections::BTreeSet;

use super::{Ctx, OpenSslSettings};
use crate::model::asset::PqcStatus;

/// The one hybrid group in OpenSSL's built-in list.
const DEFAULT_HYBRID_GROUP: &str = "x25519mlkem768";

/// RHEL, Fedora and SUSE name the library file after its full version. Reading
/// that avoids opening the RPM database.
const LIBRARY_DIRS: &[&str] = &["usr/lib64", "usr/lib", "lib64", "lib"];

const APK_DATABASES: &[&str] = &["lib/apk/db/installed", "usr/lib/apk/db/installed"];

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
    let has = |v: &String| {
        let mut parts = v.split('.').map(|p| p.parse::<u32>().unwrap_or(0));
        (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (3, 5)
    };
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

/// `3.0.13` from a package version such as `1:3.0.13-0ubuntu3.5`. OpenSSL has a
/// single digit major version; LibreSSL library files start at 40 or so.
fn upstream_version(text: &str) -> Option<String> {
    let text = match text.split_once(':') {
        Some((epoch, rest)) if epoch.bytes().all(|b| b.is_ascii_digit()) => rest,
        _ => text,
    };
    let digits = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let number = text[..digits].trim_end_matches('.');
    let mut parts = number.split('.');
    if parts.next()?.len() != 1 || !(1..=2).contains(&parts.clone().count()) {
        return None;
    }
    if parts.any(str::is_empty) {
        return None;
    }
    // 1.1.1k and earlier have a patch letter; 3.5.0beta1 does not.
    let mut rest = text[number.len()..].chars();
    let letter = rest.next().filter(char::is_ascii_lowercase);
    let alone = !rest.next().is_some_and(|c| c.is_ascii_alphanumeric());
    Some(match letter {
        Some(l) if alone => format!("{number}{l}"),
        _ => number.to_string(),
    })
}

/// `libssl3`, `libssl3t64` or `libssl1.1`, but not `libssl-dev`.
fn is_openssl_package(name: &str) -> bool {
    name.strip_prefix("libssl").is_some_and(|rest| {
        rest.starts_with(|c: char| c.is_ascii_digit())
            && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
    })
}

/// OpenSSL versions in a dpkg (`Package: `) or apk (`P:`) database.
fn packaged_versions(raw: &str, name: &str, version: &str, out: &mut BTreeSet<String>) {
    let raw = raw.replace("\r\n", "\n");
    for stanza in raw.split("\n\n") {
        let field = |key: &str| {
            stanza
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .map(str::trim)
        };
        // A removed package can leave its record behind.
        let installed = field("Status:").is_none_or(|s| s.ends_with(" installed"));
        if installed && field(name).is_some_and(is_openssl_package) {
            out.extend(field(version).and_then(upstream_version));
        }
    }
}

impl Ctx<'_> {
    /// Versions of OpenSSL installed by the operating system.
    pub(super) fn installed_openssl(&self) -> Vec<String> {
        let mut found = BTreeSet::new();
        let mut dpkg = vec![self.root.join("var/lib/dpkg/status")];
        // Distroless images have one file for each package.
        let distroless = self.root.join("var/lib/dpkg/status.d");
        dpkg.extend(
            self.fs
                .list_dir(&distroless)
                .into_iter()
                .filter(|(name, _)| is_openssl_package(name))
                .map(|(_, path)| path),
        );
        for path in dpkg {
            if let Some(raw) = self.fs.read_text(&path) {
                packaged_versions(&raw, "Package:", "Version:", &mut found);
            }
        }
        for path in APK_DATABASES {
            if let Some(raw) = self.fs.read_text(&self.root.join(path)) {
                packaged_versions(&raw, "P:", "V:", &mut found);
            }
        }
        for dir in LIBRARY_DIRS {
            for (name, _) in self.fs.list_dir(&self.root.join(dir)) {
                let version = name.strip_prefix("libssl.so.").filter(|v| {
                    v.split('.').count() == 3 && upstream_version(v).as_deref() == Some(*v)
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
    fn package_versions_give_the_openssl_version() {
        for (text, want) in [
            ("3.0.13-0ubuntu3.5", Some("3.0.13")),
            ("1:3.5.4-1~deb13u1", Some("3.5.4")),
            ("1.1.1w-0+deb11u2", Some("1.1.1w")),
            ("1.1.1k", Some("1.1.1k")),
            ("3.5.0beta1-1", Some("3.5.0")),
            ("3.5.0~~alpha1-1", Some("3.5.0")),
            ("4.0", Some("4.0")),
            ("56.0.1", None),
            ("3", None),
            ("3..1", None),
            ("", None),
        ] {
            assert_eq!(upstream_version(text).as_deref(), want, "{text}");
        }
    }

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
    fn only_installed_libraries_count() {
        let mut found = BTreeSet::new();
        packaged_versions(
            "Package: libssl1.1\nStatus: deinstall ok config-files\nVersion: 1.1.1w-0\n\n\
             Package: libssl-dev\nStatus: install ok installed\nVersion: 3.4.0-1\n\n\
             Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.4-1\n",
            "Package:",
            "Version:",
            &mut found,
        );
        assert_eq!(found.into_iter().collect::<Vec<_>>(), ["3.5.4"]);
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
