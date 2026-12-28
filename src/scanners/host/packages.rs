//! Versions of the packages that decide what a host's defaults are.

use std::collections::BTreeSet;

use super::RootFs;

const APK_DATABASES: &[&str] = &["lib/apk/db/installed", "usr/lib/apk/db/installed"];

/// Name and version, such as `openssh-server` and `9.6`. Only the packages that
/// Boab uses are kept.
#[derive(Debug, Default)]
pub(super) struct Packages(BTreeSet<(String, String)>);

impl Packages {
    pub fn read(fs: &RootFs) -> Self {
        let mut packages = Self::default();
        let mut dpkg = vec![fs.root.join("var/lib/dpkg/status")];
        // Distroless images have one file for each package.
        dpkg.extend(
            fs.list_dir(&fs.root.join("var/lib/dpkg/status.d"))
                .into_iter()
                .filter(|(name, _)| is_wanted(name))
                .map(|(_, path)| path),
        );
        for path in dpkg {
            if let Some(raw) = fs.read_text(&path) {
                packages.add(&raw, "Package:", "Version:");
            }
        }
        for path in APK_DATABASES {
            if let Some(raw) = fs.read_text(&fs.root.join(path)) {
                packages.add(&raw, "P:", "V:");
            }
        }
        packages
    }

    /// Add what is installed according to a dpkg or apk database.
    fn add(&mut self, raw: &str, name: &str, version: &str) {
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
            let Some(name) = field(name).filter(|n| installed && is_wanted(n)) else {
                continue;
            };
            if let Some(version) = field(version).and_then(upstream_version) {
                self.0.insert((name.to_string(), version));
            }
        }
    }

    /// Installed versions of the packages with these names, without repeats.
    pub fn versions(&self, is_named: fn(&str) -> bool) -> Vec<String> {
        let found: BTreeSet<_> = self.0.iter().filter(|(name, _)| is_named(name)).collect();
        let versions: BTreeSet<_> = found.into_iter().map(|(_, v)| v.clone()).collect();
        versions.into_iter().collect()
    }
}

fn is_wanted(name: &str) -> bool {
    is_openssl_package(name)
        || is_openssh_package(name)
        || is_postfix_package(name)
        || is_mysql_package(name)
        || is_mariadb_package(name)
}

/// `mysql-server-8.0`, or `mysql-community-server` from Oracle.
pub(super) fn is_mysql_package(name: &str) -> bool {
    name == "mysql-community-server"
        || name.starts_with("mysql-server-8")
        || name.starts_with("mysql-server-9")
}

pub(super) fn is_mariadb_package(name: &str) -> bool {
    name == "mariadb-server" || name == "mariadb"
}

pub(super) fn is_postfix_package(name: &str) -> bool {
    name == "postfix"
}

pub(super) fn is_openssh_package(name: &str) -> bool {
    name == "openssh-server"
}

/// `libssl3`, `libssl3t64` or `libssl1.1`, but not `libssl-dev`.
pub(super) fn is_openssl_package(name: &str) -> bool {
    name.strip_prefix("libssl").is_some_and(|rest| {
        rest.starts_with(|c: char| c.is_ascii_digit())
            && rest.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
    })
}

/// `3.0.13` from a package version such as `1:3.0.13-0ubuntu3.5`.
pub(super) fn upstream_version(text: &str) -> Option<String> {
    let text = match text.split_once(':') {
        Some((epoch, rest)) if epoch.bytes().all(|b| b.is_ascii_digit()) => rest,
        _ => text,
    };
    let digits = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let number = text[..digits].trim_end_matches('.');
    let parts: Vec<&str> = number.split('.').collect();
    if !(2..=3).contains(&parts.len()) || parts.iter().any(|p| p.is_empty()) {
        return None;
    }
    // OpenSSL 1.1.1k has a patch letter; 3.5.0beta1 and 9.6p1 do not.
    let mut rest = text[number.len()..].chars();
    let letter = rest.next().filter(char::is_ascii_lowercase);
    let alone = !rest.next().is_some_and(|c| c.is_ascii_alphanumeric());
    Some(match letter {
        Some(l) if alone => format!("{number}{l}"),
        _ => number.to_string(),
    })
}

/// `(3, 5)` from `3.5.4`.
pub(super) fn major_minor(version: &str) -> (u32, u32) {
    let mut parts = version.split('.').map(|p| p.parse().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_versions_give_the_upstream_version() {
        for (text, want) in [
            ("3.0.13-0ubuntu3.5", Some("3.0.13")),
            ("1:3.5.4-1~deb13u1", Some("3.5.4")),
            ("1.1.1w-0+deb11u2", Some("1.1.1w")),
            ("1.1.1k", Some("1.1.1k")),
            ("3.5.0beta1-1", Some("3.5.0")),
            ("3.5.0~~alpha1-1", Some("3.5.0")),
            ("1:9.6p1-3ubuntu13.5", Some("9.6")),
            ("10.0_p1-r7", Some("10.0")),
            ("4.0", Some("4.0")),
            ("1.2.3.4", None),
            ("3", None),
            ("3..1", None),
            ("", None),
        ] {
            assert_eq!(upstream_version(text).as_deref(), want, "{text}");
        }
    }

    #[test]
    fn only_installed_packages_count() {
        let mut packages = Packages::default();
        packages.add(
            "Package: libssl1.1\nStatus: deinstall ok config-files\nVersion: 1.1.1w-0\n\n\
             Package: libssl-dev\nStatus: install ok installed\nVersion: 3.4.0-1\n\n\
             Package: openssh-server\nStatus: install ok installed\nVersion: 1:10.0p1-7\n\n\
             Package: libssl3t64\nStatus: install ok installed\nVersion: 3.5.4-1\n",
            "Package:",
            "Version:",
        );
        assert_eq!(packages.versions(is_openssl_package), ["3.5.4"]);
        assert_eq!(packages.versions(is_openssh_package), ["10.0"]);
    }
}
