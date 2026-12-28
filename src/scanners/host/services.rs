//! TLS settings of PostgreSQL, MySQL, MariaDB, Redis, Postfix and Dovecot.
//!
//! Databases and mail stores hold data for decades, which makes traffic recorded
//! today worth decrypting later. PostgreSQL and older Postfix versions set their
//! own classical groups, so a new OpenSSL is not enough to make them hybrid.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use super::packages::{is_mariadb_package, is_mysql_package, is_postfix_package, major_minor};
use super::web::{list, tls_version, Fallback, Server, Tls};
use super::Ctx;
use crate::model::asset::PqcStatus;

/// Includes can nest, and can be circular.
const MAX_DEPTH: usize = 16;

type Settings = BTreeMap<String, String>;

/// Cut a comment that is not inside quotes, and trim.
fn without_comment(line: &str) -> &str {
    let mut quote = None;
    for (i, c) in line.char_indices() {
        match (quote, c) {
            (None, '#') => return line[..i].trim(),
            (None, '\'' | '"') => quote = Some(c),
            (Some(q), _) if q == c => quote = None,
            _ => {}
        }
    }
    line.trim()
}

fn unquoted(value: &str) -> &str {
    let value = value.trim();
    ['\'', '"']
        .iter()
        .find_map(|q| value.strip_prefix(*q)?.strip_suffix(*q))
        .unwrap_or(value)
}

impl Ctx<'_> {
    /// Debian and Ubuntu keep `postgresql.conf` under `/etc/postgresql/17/main`.
    /// Red Hat, SUSE and container images keep it with the data.
    pub(super) fn postgresql_configs(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        for (_, version) in self.fs.list_dir(&self.root.join("etc/postgresql")) {
            if self.fs.is_dir(&version) {
                for (_, cluster) in self.fs.list_dir(&version) {
                    found.push(cluster.join("postgresql.conf"));
                }
            }
        }
        for (home, data) in [
            ("var/lib/pgsql", "data"),
            ("var/lib/postgresql", "data"),
            ("var/lib/postgresql", "docker"),
        ] {
            let home = self.root.join(home);
            found.push(home.join(data).join("postgresql.conf"));
            // One directory for each version, such as `/var/lib/pgsql/16/data`.
            for (name, version) in self.fs.list_dir(&home) {
                if name.starts_with(|c: char| c.is_ascii_digit()) {
                    found.push(version.join(data).join("postgresql.conf"));
                }
            }
        }
        found
    }

    pub(super) fn postgresql_server(&self, path: &Path, out: &mut Vec<Server>) {
        let mut settings = Settings::new();
        self.read_postgresql(path, &mut settings, &mut BTreeSet::new(), 0);
        let data = match settings.get("data_directory") {
            Some(directory) if directory.starts_with('/') => self.rebase(directory),
            _ => path.parent().unwrap_or(self.root).to_path_buf(),
        };
        // What `ALTER SYSTEM` sets beats every other file.
        let auto = data.join("postgresql.auto.conf");
        self.read_postgresql(&auto, &mut settings, &mut BTreeSet::new(), 0);
        let get = |key: &str| settings.get(key).map(String::as_str).unwrap_or("");
        if !matches!(
            get("ssl").to_ascii_lowercase().as_str(),
            "on" | "true" | "yes" | "1"
        ) {
            return;
        }
        let location = self.host_path(path);
        let mut parts = location.rsplit('/').skip(1);
        let cluster = parts.next().unwrap_or_default();
        let version = if location.starts_with("/etc/postgresql/") {
            parts.next().map(str::to_string)
        } else {
            self.first_value_line(&data.join("PG_VERSION"))
        };
        let name = match &version {
            Some(version) => format!("{version}/{cluster}"),
            None => cluster.to_string(),
        };
        let version = version.unwrap_or_default();
        let mut tls = Tls::default();
        tls.settings.min_protocol = tls_version(get("ssl_min_protocol_version"));
        tls.settings.max_protocol = tls_version(get("ssl_max_protocol_version"));
        tls.settings.cipher_string = settings.get("ssl_ciphers").cloned();
        tls.settings.ciphersuites = list(get("ssl_tls13_ciphers"));
        // `ssl_ecdh_curve` is the older name, and still works.
        let groups = settings
            .get("ssl_groups")
            .or(settings.get("ssl_ecdh_curve"));
        tls.settings.groups = list(groups.map_or("", String::as_str));
        let reason = match version.split('.').next().and_then(|v| v.parse::<u32>().ok()) {
            Some(major) if major < 18 => format!(
                "PostgreSQL {version} takes one classical curve, whatever OpenSSL offers: 18 is the first version that takes a hybrid group"
            ),
            _ => "PostgreSQL's own default groups are classical, whatever OpenSSL offers: ssl_groups has to name a hybrid group".into(),
        };
        out.push(Server {
            product: "PostgreSQL",
            name,
            location,
            tls,
            fallback: Fallback::Own(PqcStatus::Vulnerable, reason),
        });
    }

    /// `name = value` or `name value`. The last value wins.
    fn read_postgresql(
        &self,
        path: &Path,
        settings: &mut Settings,
        visited: &mut BTreeSet<PathBuf>,
        depth: usize,
    ) {
        let real = self.fs.resolve(path).unwrap_or_else(|_| path.into());
        if depth > MAX_DEPTH || !visited.insert(real) {
            return;
        }
        let Some(raw) = self.fs.read_text(path) else {
            return;
        };
        for line in raw.lines() {
            let line = without_comment(line);
            let end = line
                .find(|c: char| c == '=' || c.is_whitespace())
                .unwrap_or(line.len());
            let name = line[..end].to_ascii_lowercase();
            let value = line[end..].trim_start();
            let value = unquoted(value.strip_prefix('=').unwrap_or(value));
            match name.as_str() {
                "" => {}
                "include" | "include_if_exists" => {
                    for file in self.included_files(path, value) {
                        self.read_postgresql(&file, settings, visited, depth + 1);
                    }
                }
                "include_dir" => {
                    let pattern = format!("{}/*.conf", value.trim_end_matches('/'));
                    for file in self.included_files(path, &pattern) {
                        self.read_postgresql(&file, settings, visited, depth + 1);
                    }
                }
                _ => {
                    settings.insert(name, value.to_string());
                }
            }
        }
    }

    pub(super) fn postfix_server(&self, path: &Path, out: &mut Vec<Server>) {
        let Some(raw) = self.fs.read_text(path) else {
            return;
        };
        let mut settings = Settings::new();
        let mut current: Option<String> = None;
        for line in raw.lines() {
            if line.trim().is_empty() || line.trim_start().starts_with('#') {
                continue;
            }
            // A line that starts with a space continues the one before.
            if line.starts_with([' ', '\t']) {
                if let Some(value) = current.as_ref().and_then(|k| settings.get_mut(k)) {
                    value.push(' ');
                    value.push_str(line.trim());
                }
            } else if let Some((name, value)) = line.split_once('=') {
                let name = name.trim().to_string();
                settings.insert(name.clone(), value.trim().to_string());
                current = Some(name);
            }
        }
        // Settings can name one another: `smtpd_tls_mandatory_protocols = $smtpd_tls_protocols`.
        let get = |key: &str| {
            let value = settings.get(key)?;
            let other = value
                .strip_prefix("${")
                .and_then(|v| v.strip_suffix('}'))
                .or_else(|| value.strip_prefix('$'));
            match other {
                Some(name) => settings.get(name),
                None => Some(value),
            }
        };
        let on = |key: &str| get(key).is_some_and(|v| v == "yes");
        let level = get("smtpd_tls_security_level").map_or("", String::as_str);
        let mandatory = level == "encrypt" || (level.is_empty() && on("smtpd_enforce_tls"));
        if !(mandatory || level == "may" || (level.is_empty() && on("smtpd_use_tls"))) {
            return;
        }
        let prefix = if mandatory {
            "smtpd_tls_mandatory"
        } else {
            "smtpd_tls"
        };
        let mut tls = Tls::default();
        if let Some(protocols) = get(&format!("{prefix}_protocols")) {
            postfix_protocols(&mut tls, protocols);
        }
        tls.settings.cipher_string = get(&format!("{prefix}_ciphers")).cloned();
        let curves = get("tls_eecdh_auto_curves");
        tls.settings.groups = curves.map_or_else(Vec::new, |v| {
            v.split([' ', '\t', ',', ':'])
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .collect()
        });
        let versions = self.packages.versions(is_postfix_package);
        let fallback = if curves.is_some() {
            // An empty value leaves the choice to OpenSSL.
            Fallback::Library
        } else {
            match versions.iter().map(|v| major_minor(v)).min() {
                Some(v) if v >= (3, 11) => Fallback::BuiltIn,
                Some(_) => Fallback::Own(PqcStatus::Vulnerable, format!("the default curves of Postfix {} are classical, whatever OpenSSL offers: 3.11 is the first version that offers X25519MLKEM768", versions.join(", "))),
                None => Fallback::Own(PqcStatus::Unknown, "Postfix's own default curves apply: 3.11 and later offer X25519MLKEM768 with OpenSSL 3.5, earlier versions do not".into()),
            }
        };
        out.push(Server {
            product: "Postfix",
            location: self.host_path(path),
            name: "smtpd".into(),
            tls,
            fallback,
        });
    }

    /// MySQL and MariaDB share a configuration format, so the program that is
    /// installed says which one it is.
    pub(super) fn mysql_server(&self, path: &Path, out: &mut Vec<Server>) {
        let installed = |name: &str| {
            ["usr/sbin", "usr/libexec", "usr/bin"]
                .iter()
                .any(|dir| self.fs.is_file(&self.root.join(dir).join(name)))
        };
        let maria = installed("mariadbd");
        if !maria && !installed("mysqld") {
            return;
        }
        let mut settings = Settings::new();
        self.read_mysql(path, &mut settings, &mut BTreeSet::new(), 0);
        let get = |key: &str| settings.get(key).map(String::as_str);
        let off = |key: &str| get(key).is_some_and(|v| matches!(v, "0" | "off" | "OFF"));
        let versions = self.packages.versions(if maria {
            is_mariadb_package
        } else {
            is_mysql_package
        });
        let oldest = versions.iter().map(|v| major_minor(v)).min();
        // MySQL makes its own certificate, and so does MariaDB from 11.4.
        let automatic = !maria || oldest.is_some_and(|v| v >= (11, 4));
        if off("ssl")
            || settings.contains_key("skip_ssl")
            || get("tls_version") == Some("")
            || !(automatic || get("ssl_cert").is_some_and(|v| !v.is_empty()))
        {
            return;
        }
        let mut tls = Tls::default();
        let allowed: Vec<String> = get("tls_version")
            .unwrap_or_default()
            .split(',')
            .filter_map(|v| tls_version(v.trim()))
            .collect();
        if !allowed.is_empty() {
            tls.set_protocols(&allowed);
        }
        tls.settings.cipher_string = settings.get("ssl_cipher").cloned();
        tls.settings.ciphersuites = list(get("tls_ciphersuites").unwrap_or_default());
        let fallback = match oldest {
            _ if maria => Fallback::Library,
            Some(v) if v <= (9, 7) => Fallback::Own(PqcStatus::Vulnerable, format!("MySQL {} has a fixed list of classical groups, whatever OpenSSL offers, and no setting changes it", versions.join(", "))),
            _ => Fallback::Own(PqcStatus::Unknown, "MySQL 9.7 and earlier have a fixed list of classical groups, whatever OpenSSL offers".into()),
        };
        out.push(Server {
            product: if maria { "MariaDB" } else { "MySQL" },
            location: self.host_path(path),
            name: if maria { "mariadb" } else { "mysql" }.into(),
            tls,
            fallback,
        });
    }

    /// Settings in the sections that the server reads. The last value wins, and
    /// `tls-version` is the same as `tls_version`.
    fn read_mysql(
        &self,
        path: &Path,
        settings: &mut Settings,
        visited: &mut BTreeSet<PathBuf>,
        depth: usize,
    ) {
        let real = self.fs.resolve(path).unwrap_or_else(|_| path.into());
        if depth > MAX_DEPTH || !visited.insert(real) {
            return;
        }
        let Some(raw) = self.fs.read_text(path) else {
            return;
        };
        let mut read = false;
        for line in raw.lines() {
            let line = without_comment(line);
            let include = line
                .strip_prefix("!includedir")
                .map(|dir| format!("{}/*.cnf", dir.trim().trim_end_matches('/')))
                .or_else(|| line.strip_prefix("!include").map(|f| f.trim().to_string()));
            if let Some(pattern) = include {
                for file in self.included_files(path, &pattern) {
                    self.read_mysql(&file, settings, visited, depth + 1);
                }
            } else if let Some(section) = line.strip_prefix('[') {
                let section = section.trim_end_matches(']');
                read = ["mysqld", "server", "mariadb", "mariadbd"].contains(&section);
            } else if read && !line.is_empty() && !line.starts_with(';') {
                let (name, value) = line.split_once('=').unwrap_or((line, "1"));
                settings.insert(name.trim().replace('-', "_"), unquoted(value).to_string());
            }
        }
    }

    /// Redis and its fork Valkey. The file can hold passwords, so nothing but the TLS
    /// settings is kept.
    pub(super) fn redis_server(&self, path: &Path, out: &mut Vec<Server>) {
        let mut settings = Settings::new();
        self.read_redis(path, &mut settings, &mut BTreeSet::new(), 0);
        let get = |key: &str| settings.get(key).map(String::as_str).unwrap_or("");
        if matches!(get("tls-port"), "" | "0") {
            return;
        }
        let mut tls = Tls::default();
        let versions: Vec<String> = get("tls-protocols")
            .split_whitespace()
            .filter_map(tls_version)
            .collect();
        if !versions.is_empty() {
            tls.set_protocols(&versions);
        }
        tls.settings.cipher_string = settings.get("tls-ciphers").cloned();
        tls.settings.ciphersuites = list(get("tls-ciphersuites"));
        tls.settings.groups = list(get("tls-groups"));
        let location = self.host_path(path);
        let valkey = location.contains("valkey");
        out.push(Server {
            product: if valkey { "Valkey" } else { "Redis" },
            name: if valkey { "valkey" } else { "redis" }.into(),
            location,
            tls,
            fallback: Fallback::Library,
        });
    }

    /// `name value`. The last value wins.
    fn read_redis(
        &self,
        path: &Path,
        settings: &mut Settings,
        visited: &mut BTreeSet<PathBuf>,
        depth: usize,
    ) {
        let real = self.fs.resolve(path).unwrap_or_else(|_| path.into());
        if depth > MAX_DEPTH || !visited.insert(real) {
            return;
        }
        let Some(raw) = self.fs.read_text(path) else {
            return;
        };
        for line in raw.lines().map(str::trim) {
            let (name, value) = line.split_once([' ', '\t']).unwrap_or((line, ""));
            let name = name.to_ascii_lowercase();
            if name == "include" {
                for file in self.included_files(path, unquoted(value)) {
                    self.read_redis(&file, settings, visited, depth + 1);
                }
            } else if name.starts_with("tls-") {
                settings.insert(name, unquoted(value).to_string());
            }
        }
    }

    pub(super) fn dovecot_server(&self, path: &Path, out: &mut Vec<Server>) {
        let mut settings = Settings::new();
        self.read_dovecot(path, &mut settings, &mut BTreeSet::new(), 0);
        let get = |key: &str| settings.get(key).map(String::as_str).unwrap_or("");
        // TLS is on unless it is turned off, but only works with a certificate.
        let certificate = ["ssl_server_cert_file", "ssl_cert", "ssl_cert_file"]
            .iter()
            .any(|key| !get(key).is_empty());
        if get("ssl") == "no" || !certificate {
            return;
        }
        let mut tls = Tls::default();
        tls.settings.min_protocol = tls_version(get("ssl_min_protocol"));
        tls.settings.cipher_string = settings.get("ssl_cipher_list").cloned();
        tls.settings.ciphersuites = list(get("ssl_cipher_suites"));
        tls.settings.groups = list(get("ssl_curve_list"));
        out.push(Server {
            product: "Dovecot",
            location: self.host_path(path),
            name: "dovecot".into(),
            tls,
            fallback: Fallback::Library,
        });
    }

    /// Settings outside every block. The last value wins.
    fn read_dovecot(
        &self,
        path: &Path,
        settings: &mut Settings,
        visited: &mut BTreeSet<PathBuf>,
        depth: usize,
    ) {
        let real = self.fs.resolve(path).unwrap_or_else(|_| path.into());
        if depth > MAX_DEPTH || !visited.insert(real) {
            return;
        }
        let Some(raw) = self.fs.read_text(path) else {
            return;
        };
        let mut blocks = 0usize;
        for line in raw.lines() {
            let line = without_comment(line);
            let include = line
                .strip_prefix("!include_try")
                .or_else(|| line.strip_prefix("!include"));
            if let Some(pattern) = include {
                for file in self.included_files(path, unquoted(pattern)) {
                    self.read_dovecot(&file, settings, visited, depth + 1);
                }
            } else if line.ends_with('{') {
                blocks += 1;
            } else if line == "}" {
                blocks = blocks.saturating_sub(1);
            } else if let (0, Some((name, value))) = (blocks, line.split_once('=')) {
                settings.insert(name.trim().to_string(), unquoted(value).to_string());
            }
        }
    }
}

/// `>=TLSv1.2`, `!SSLv2, !SSLv3, !TLSv1` or `TLSv1.2 TLSv1.3`.
fn postfix_protocols(tls: &mut Tls, value: &str) {
    let all = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
    let at = |v: &str| {
        all.iter()
            .position(|a| Some(*a) == tls_version(v).as_deref())
    };
    let (mut low, mut high) = (0, all.len() - 1);
    let (mut named, mut removed) = (Vec::new(), Vec::new());
    for word in value.split([' ', '\t', ',', ':']).filter(|s| !s.is_empty()) {
        if let Some(v) = word.strip_prefix(">=") {
            low = at(v).unwrap_or(low);
        } else if let Some(v) = word.strip_prefix("<=") {
            high = at(v).unwrap_or(high);
        } else if let Some(v) = word.strip_prefix('!') {
            removed.extend(at(v));
        } else {
            named.extend(at(word));
        }
    }
    let allowed: Vec<String> = (low..=high)
        .filter(|i| (named.is_empty() || named.contains(i)) && !removed.contains(i))
        .map(|i| all[i].to_string())
        .collect();
    tls.set_protocols(&allowed);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postfix_protocol_lists() {
        for (value, want) in [
            (">=TLSv1.2", "TLSv1.2 TLSv1.3"),
            (">=TLSv1.2, <=TLSv1.2", "TLSv1.2"),
            ("!SSLv2, !SSLv3, !TLSv1, !TLSv1.1", "TLSv1.2 TLSv1.3"),
            ("!SSLv2,!SSLv3", "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3"),
            ("TLSv1.2 TLSv1.3", "TLSv1.2 TLSv1.3"),
        ] {
            let mut tls = Tls::default();
            postfix_protocols(&mut tls, value);
            assert_eq!(tls.allowed().unwrap().join(" "), want, "{value}");
        }
    }

    #[test]
    fn comments_can_be_quoted() {
        assert_eq!(without_comment("a = 'b#c' # d"), "a = 'b#c'");
        assert_eq!(unquoted(" 'b#c' "), "b#c");
        assert_eq!(unquoted("it's"), "it's");
    }
}
