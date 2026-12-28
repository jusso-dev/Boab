//! TLS settings of nginx, Apache httpd and HAProxy.
//!
//! A web server's own settings override openssl.cnf, and this is where hybrid
//! post-quantum key exchange is turned on for most sites. There is one asset for
//! each TLS server, with the settings it ends up with after inheritance.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde_json::{json, Map};

use super::openssl::{key_exchange, SystemOpenSsl};
use super::{strip_comment, Ctx, OpenSslSettings, TLS_VERSIONS};
use crate::model::asset::PqcStatus;
use crate::model::finding::Finding;
use crate::scanners::{HostAsset, KIND_TLS_SERVER_CONFIG};

const NGINX_PATHS: &[&str] = &[
    "etc/nginx/nginx.conf",
    "usr/local/nginx/conf/nginx.conf",
    "usr/local/etc/nginx/nginx.conf",
    "opt/homebrew/etc/nginx/nginx.conf",
];
const APACHE_PATHS: &[&str] = &[
    "etc/httpd/conf/httpd.conf",
    "etc/apache2/apache2.conf",
    "etc/apache2/httpd.conf",
    "usr/local/apache2/conf/httpd.conf",
];
const HAPROXY_PATHS: &[&str] = &[
    "etc/haproxy/haproxy.cfg",
    "usr/local/etc/haproxy/haproxy.cfg",
];

const REDIS_PATHS: &[&str] = &[
    "etc/redis/redis.conf",
    "etc/redis.conf",
    "etc/valkey/valkey.conf",
];

/// Includes can nest, and can be circular.
const MAX_DEPTH: usize = 16;
/// Hosting servers can have thousands of sites with the same settings.
const MAX_SERVERS: usize = 1000;

/// What the settings of one server, or of the block around it, say.
#[derive(Debug, Clone, Default)]
pub(super) struct Tls {
    pub settings: OpenSslSettings,
    /// Versions turned off between the lowest and the highest allowed.
    excluded: BTreeSet<String>,
}

impl Tls {
    /// Allow exactly these versions.
    pub fn set_protocols(&mut self, allowed: &[String]) {
        let listed = |v: &&&str| allowed.iter().any(|a| a == **v);
        self.settings.min_protocol = TLS_VERSIONS.iter().find(listed).map(|v| v.to_string());
        self.settings.max_protocol = TLS_VERSIONS
            .iter()
            .rev()
            .find(listed)
            .map(|v| v.to_string());
        self.excluded = self
            .settings
            .allowed_protocols()
            .unwrap_or_default()
            .into_iter()
            .filter(|v| !allowed.contains(v))
            .collect();
    }

    /// Take whatever is not set here from the settings around it.
    fn inherit(&mut self, from: &Tls) {
        let (own, outer) = (&mut self.settings, &from.settings);
        if own.min_protocol.is_none() && own.max_protocol.is_none() {
            self.excluded = from.excluded.clone();
            own.min_protocol = outer.min_protocol.clone();
            own.max_protocol = outer.max_protocol.clone();
        }
        if own.cipher_string.is_none() {
            own.cipher_string = outer.cipher_string.clone();
        }
        if own.ciphersuites.is_empty() {
            own.ciphersuites = outer.ciphersuites.clone();
        }
        if own.groups.is_empty() {
            own.groups = outer.groups.clone();
        }
    }

    pub fn allowed(&self) -> Option<Vec<String>> {
        let mut allowed = self.settings.allowed_protocols()?;
        allowed.retain(|v| !self.excluded.contains(v));
        Some(allowed)
    }

    /// Hybrid key exchange needs TLS 1.3. True when the default applies.
    fn has_tls13(&self) -> bool {
        match self.allowed() {
            Some(allowed) => allowed.iter().any(|v| v == "TLSv1.3"),
            None => self.settings.max_protocol.as_deref().unwrap_or("TLSv1.3") == "TLSv1.3",
        }
    }
}

#[derive(Debug)]
pub(super) struct Server {
    pub product: &'static str,
    pub location: String,
    pub name: String,
    pub tls: Tls,
    pub fallback: Fallback,
}

/// Which groups a server uses when its settings name none.
#[derive(Debug)]
pub(super) enum Fallback {
    /// Those in openssl.cnf, then those built into the library.
    Library,
    /// Those built into the library, whatever openssl.cnf says.
    BuiltIn,
    /// Its own, with their status and why.
    Own(PqcStatus, String),
}

/// `TLSv1.2` for any spelling of a version that nginx, Apache or HAProxy takes.
pub(super) fn tls_version(text: &str) -> Option<String> {
    TLS_VERSIONS
        .iter()
        .find(|v| v.eq_ignore_ascii_case(text) || (text == "TLSv1.0" && **v == "TLSv1"))
        .map(|v| v.to_string())
}

pub(super) fn list(value: &str) -> Vec<String> {
    value
        .split([':', ','])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

impl Ctx<'_> {
    pub(super) fn web_servers(&self, openssl: &SystemOpenSsl, out: &mut Vec<Finding>) {
        let mut servers = Vec::new();
        let mut seen = BTreeSet::new();
        let mut first_time = |path: &Path| {
            self.fs.is_file(path)
                && seen.insert(self.fs.resolve(path).unwrap_or_else(|_| path.into()))
        };
        type Reader<'c> = fn(&Ctx<'c>, &Path, &mut Vec<Server>);
        let software: [(&[&str], Reader<'_>); 7] = [
            (NGINX_PATHS, Ctx::nginx_servers),
            (APACHE_PATHS, Ctx::apache_servers),
            (HAPROXY_PATHS, Ctx::haproxy_servers),
            (&["etc/postfix/main.cf"], Ctx::postfix_server),
            (&["etc/dovecot/dovecot.conf"], Ctx::dovecot_server),
            (REDIS_PATHS, Ctx::redis_server),
            (&["etc/mysql/my.cnf", "etc/my.cnf"], Ctx::mysql_server),
        ];
        for (paths, read) in software {
            for rel in paths {
                let path = self.root.join(rel);
                if first_time(&path) {
                    let mut found = Vec::new();
                    read(self, &path, &mut found);
                    // Software built under /usr/local can have its own OpenSSL.
                    let packaged = rel.starts_with("etc/");
                    servers.extend(found.into_iter().map(|s| (packaged, s)));
                }
            }
        }
        for path in self.postgresql_configs() {
            if first_time(&path) {
                let mut found = Vec::new();
                self.postgresql_server(&path, &mut found);
                servers.extend(found.into_iter().map(|s| (true, s)));
            }
        }
        // A name used twice in one file is one site, such as IPv4 and IPv6.
        let mut names = BTreeSet::new();
        for (packaged, server) in servers {
            if names.len() < MAX_SERVERS
                && names.insert((server.location.clone(), server.name.clone()))
            {
                out.push(self.web_finding(&server, packaged.then_some(openssl)));
            }
        }
    }

    fn web_finding(&self, server: &Server, openssl: Option<&SystemOpenSsl>) -> Finding {
        let tls = &server.tls;
        let versions = openssl.map_or(&[][..], |o| &o.versions);
        // A server with no groups of its own takes those in openssl.cnf.
        let inherited = openssl.and_then(|o| o.config.as_ref()).filter(|(conf, _)| {
            matches!(server.fallback, Fallback::Library)
                && tls.settings.groups.is_empty()
                && !conf.groups.is_empty()
        });
        let groups = inherited.map_or(&tls.settings.groups, |(conf, _)| &conf.groups);
        let (status, mut reason) = match &server.fallback {
            Fallback::Own(status, reason) if groups.is_empty() && tls.has_tls13() => {
                (*status, reason.clone())
            }
            Fallback::BuiltIn if groups.is_empty() => {
                key_exchange(&["DEFAULT".into()], tls.has_tls13(), versions)
            }
            _ => key_exchange(groups, tls.has_tls13(), versions),
        };
        if let Some((_, path)) = inherited {
            reason.push_str(&format!(" (groups from {path})"));
        }
        let mut extra = Map::new();
        extra.insert("server_software".into(), json!(server.product));
        extra.insert("server_name".into(), json!(server.name));
        tls.settings.write_into(&mut extra);
        extra.insert("allowed_protocols".into(), json!(tls.allowed()));
        extra.insert("installed_openssl".into(), json!(versions));
        extra.insert("pqc_reason".into(), json!(reason));
        let min = tls.settings.min_protocol.as_deref().unwrap_or("default");
        self.finding(HostAsset {
            kind: KIND_TLS_SERVER_CONFIG,
            host: self.host,
            location: &server.location,
            asset_name: format!("{}:{}:{}", self.host, server.location, server.name),
            algorithm_name: format!("{} MinProtocol {min}", server.product),
            pqc_status: status,
            primitive: None,
            key_size_bits: None,
            extra,
        })
    }

    // --- nginx ----------------------------------------------------------------

    fn nginx_servers(&self, path: &Path, out: &mut Vec<Server>) {
        let base = path.parent().unwrap_or(self.root).to_path_buf();
        let mut directives = Vec::new();
        self.read_nginx(path, &base, &mut directives, 0);
        let mut blocks: Vec<NginxBlock> = vec![NginxBlock::default()];
        for d in directives {
            match d {
                Nginx::Open(name, location) => blocks.push(NginxBlock {
                    is_server: name == "server",
                    location,
                    ..NginxBlock::default()
                }),
                Nginx::Close if blocks.len() > 1 => {
                    let block = blocks.pop().unwrap_or_default();
                    if let Some(outer) = blocks.last_mut() {
                        outer.servers.extend(block.close());
                    }
                }
                Nginx::Close => {}
                Nginx::Set(words) => {
                    if let Some(block) = blocks.last_mut() {
                        block.set(&words);
                    }
                }
            }
        }
        // A file that ends inside a block still says what is in it.
        while let Some(block) = blocks.pop() {
            let servers = block.close();
            match blocks.last_mut() {
                Some(outer) => outer.servers.extend(servers),
                None => out.extend(servers),
            }
        }
    }

    /// Read a file into `out` with its includes in place. nginx resolves relative
    /// includes from the directory of nginx.conf, whichever file they are in.
    fn read_nginx(&self, path: &Path, base: &Path, out: &mut Vec<Nginx>, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        let Some(raw) = self.fs.read_text(path) else {
            return;
        };
        let location = self.host_path(path);
        let mut words: Vec<String> = Vec::new();
        for token in nginx_tokens(&raw) {
            match token.as_str() {
                "{" => {
                    let name = words.first().cloned().unwrap_or_default();
                    out.push(Nginx::Open(name, location.clone()));
                    words.clear();
                }
                "}" => {
                    out.push(Nginx::Close);
                    words.clear();
                }
                ";" => {
                    if words.first().is_some_and(|w| w == "include") && words.len() > 1 {
                        for file in self.included_files(&base.join("nginx.conf"), &words[1]) {
                            self.read_nginx(&file, base, out, depth + 1);
                        }
                    } else if !words.is_empty() {
                        out.push(Nginx::Set(std::mem::take(&mut words)));
                    }
                    words.clear();
                }
                _ => words.push(token),
            }
        }
    }

    // --- Apache httpd -----------------------------------------------------------

    fn apache_servers(&self, path: &Path, out: &mut Vec<Server>) {
        let mut state = Apache {
            // Debian keeps no ServerRoot in apache2.conf: it is built in.
            server_root: if path.ends_with("conf/httpd.conf") {
                path.parent().and_then(Path::parent)
            } else {
                path.parent()
            }
            .unwrap_or(self.root)
            .to_path_buf(),
            ..Apache::default()
        };
        self.read_apache(path, &mut state, 0);
        for mut host in state.hosts {
            if !host.engine.unwrap_or(state.main.engine.unwrap_or(false)) {
                continue;
            }
            host.tls.inherit(&state.main.tls);
            out.push(Server {
                product: "Apache httpd",
                location: host.location,
                name: host.name.unwrap_or(host.address),
                tls: host.tls,
                fallback: Fallback::Library,
            });
        }
    }

    fn read_apache(&self, path: &Path, state: &mut Apache, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        let Some(raw) = self.fs.read_text(path) else {
            return;
        };
        let location = self.host_path(path);
        for line in raw.replace("\\\n", " ").lines() {
            let line = line.trim();
            if line.starts_with('#') {
                continue;
            }
            let words = quoted_words(line);
            let Some(first) = words.first() else {
                continue;
            };
            match first.to_ascii_lowercase().as_str() {
                "<virtualhost" => {
                    state.inside = true;
                    state.hosts.push(ApacheHost {
                        location: location.clone(),
                        address: words[1..].join(" ").trim_end_matches('>').to_string(),
                        ..ApacheHost::default()
                    });
                }
                "</virtualhost>" => state.inside = false,
                "serverroot" if words.len() > 1 => {
                    state.server_root = self.rebase(&words[1]);
                }
                "include" | "includeoptional" if words.len() > 1 => {
                    for file in self.included_files(&state.server_root.join("x"), &words[1]) {
                        self.read_apache(&file, state, depth + 1);
                    }
                }
                directive => {
                    let host = if state.inside {
                        state.hosts.last_mut()
                    } else {
                        Some(&mut state.main)
                    };
                    if let Some(host) = host {
                        host.set(directive, &words[1..]);
                    }
                }
            }
        }
    }

    // --- HAProxy ----------------------------------------------------------------

    fn haproxy_servers(&self, path: &Path, out: &mut Vec<Server>) {
        let Some(raw) = self.fs.read_text(path) else {
            return;
        };
        let location = self.host_path(path);
        let mut defaults = Tls::default();
        let mut section = (String::new(), String::new());
        for line in raw.lines() {
            let words = quoted_words(strip_comment(line).trim());
            let Some(first) = words.first() else {
                continue;
            };
            match first.as_str() {
                "global" | "defaults" | "frontend" | "listen" | "backend" | "userlist"
                | "peers" | "resolvers" | "program" | "cache" => {
                    let name = words.get(1).cloned().unwrap_or_default();
                    section = (first.clone(), name);
                }
                "bind" if matches!(section.0.as_str(), "frontend" | "listen") => {
                    if words.iter().any(|w| w == "ssl") {
                        let mut tls = defaults.clone();
                        haproxy_options(&mut tls, &words[2..]);
                        out.push(Server {
                            product: "HAProxy",
                            location: location.clone(),
                            name: section.1.clone(),
                            tls,
                            fallback: Fallback::Library,
                        });
                    }
                }
                name if section.0 == "global" => {
                    let value = words[1..].join(" ");
                    match name {
                        "ssl-default-bind-ciphers" => {
                            defaults.settings.cipher_string = Some(value);
                        }
                        "ssl-default-bind-ciphersuites" => {
                            defaults.settings.ciphersuites = list(&value);
                        }
                        "ssl-default-bind-curves" => defaults.settings.groups = list(&value),
                        "ssl-default-bind-options" => {
                            haproxy_options(&mut defaults, &words[1..]);
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
    }
}

// --- nginx -----------------------------------------------------------------------

enum Nginx {
    /// A block, and the file that opens it.
    Open(String, String),
    Close,
    Set(Vec<String>),
}

#[derive(Debug, Default)]
struct NginxBlock {
    is_server: bool,
    uses_tls: bool,
    location: String,
    names: Vec<String>,
    listen: Option<String>,
    tls: Tls,
    /// Servers inside this block.
    servers: Vec<Server>,
}

impl NginxBlock {
    /// The TLS servers in a finished block. A setting applies to all of its block
    /// wherever it is, so what servers inherit is known only now.
    fn close(mut self) -> Vec<Server> {
        for server in &mut self.servers {
            server.tls.inherit(&self.tls);
        }
        if self.is_server && self.uses_tls {
            self.servers.push(Server {
                product: "nginx",
                name: self.name(),
                location: std::mem::take(&mut self.location),
                tls: std::mem::take(&mut self.tls),
                fallback: Fallback::Library,
            });
        }
        self.servers
    }

    fn name(&self) -> String {
        self.names
            .iter()
            .find(|n| !n.is_empty() && *n != "_")
            .or(self.listen.as_ref())
            .cloned()
            .unwrap_or_else(|| "default".to_string())
    }

    fn set(&mut self, words: &[String]) {
        let values = &words[1..];
        match words[0].as_str() {
            "listen" => {
                if values.iter().any(|v| v == "ssl" || v == "quic") {
                    self.uses_tls = true;
                }
                if self.listen.is_none() {
                    self.listen = values.first().cloned();
                }
            }
            "ssl" => self.uses_tls |= values.first().is_some_and(|v| v == "on"),
            "server_name" => self.names.extend(values.iter().cloned()),
            "ssl_protocols" => {
                let allowed: Vec<String> = values.iter().filter_map(|v| tls_version(v)).collect();
                self.tls.set_protocols(&allowed);
            }
            "ssl_ciphers" => self.tls.settings.cipher_string = values.first().cloned(),
            "ssl_ecdh_curve" => {
                self.tls.settings.groups = values
                    .first()
                    .filter(|v| *v != "auto")
                    .map(|v| list(v))
                    .unwrap_or_default();
            }
            // Passed to OpenSSL, after everything above.
            "ssl_conf_command" if values.len() > 1 => self.tls.settings.set(&values[0], &values[1]),
            _ => {}
        }
    }
}

/// Words, quoted strings and `{`, `}` and `;` as nginx reads them.
fn nginx_tokens(raw: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut word = String::new();
    let mut chars = raw.chars().peekable();
    let mut in_word = false;
    while let Some(c) = chars.next() {
        match c {
            '#' if !in_word => while chars.next().is_some_and(|c| c != '\n') {},
            '"' | '\'' if !in_word => {
                let mut text = String::new();
                while let Some(q) = chars.next() {
                    match q {
                        '\\' => text.extend(chars.next()),
                        q if q == c => break,
                        q => text.push(q),
                    }
                }
                tokens.push(text);
            }
            // `${name}` is a variable, not a block.
            '{' if word.ends_with('$') => {
                word.push(c);
                for v in chars.by_ref() {
                    word.push(v);
                    if v == '}' {
                        break;
                    }
                }
            }
            '{' | '}' | ';' => {
                if in_word {
                    tokens.push(std::mem::take(&mut word));
                    in_word = false;
                }
                tokens.push(c.to_string());
            }
            c if c.is_whitespace() => {
                if in_word {
                    tokens.push(std::mem::take(&mut word));
                    in_word = false;
                }
            }
            '\\' => {
                in_word = true;
                word.extend(chars.next());
            }
            c => {
                in_word = true;
                word.push(c);
            }
        }
    }
    if in_word {
        tokens.push(word);
    }
    tokens
}

// --- Apache httpd -----------------------------------------------------------------

#[derive(Debug, Default)]
struct Apache {
    server_root: PathBuf,
    /// Settings outside any virtual host, which every one inherits.
    main: ApacheHost,
    hosts: Vec<ApacheHost>,
    inside: bool,
}

#[derive(Debug, Default)]
struct ApacheHost {
    location: String,
    address: String,
    name: Option<String>,
    engine: Option<bool>,
    tls: Tls,
}

impl ApacheHost {
    fn set(&mut self, directive: &str, values: &[String]) {
        let Some(value) = values.first() else {
            return;
        };
        match directive {
            "servername" => self.name = Some(value.clone()),
            "sslengine" => self.engine = Some(!value.eq_ignore_ascii_case("off")),
            "sslprotocol" => {
                // `all -TLSv1 +TLSv1.2`. SSLv3 is not part of `all` since 2.4.
                let mut allowed: BTreeSet<String> = BTreeSet::new();
                for word in values {
                    let (add, name) = match word.strip_prefix('-') {
                        Some(name) => (false, name),
                        None => (true, word.strip_prefix('+').unwrap_or(word)),
                    };
                    let versions: Vec<String> = if name.eq_ignore_ascii_case("all") {
                        TLS_VERSIONS[1..].iter().map(|v| v.to_string()).collect()
                    } else {
                        tls_version(name).into_iter().collect()
                    };
                    for version in versions {
                        if add {
                            allowed.insert(version);
                        } else {
                            allowed.remove(&version);
                        }
                    }
                }
                let allowed: Vec<String> = allowed.into_iter().collect();
                self.tls.set_protocols(&allowed);
            }
            "sslciphersuite" => match values {
                [family, suites, ..] if family.eq_ignore_ascii_case("TLSv1.3") => {
                    self.tls.settings.ciphersuites = list(suites);
                }
                [family, suites, ..] if family.eq_ignore_ascii_case("SSL") => {
                    self.tls.settings.cipher_string = Some(suites.clone());
                }
                _ => self.tls.settings.cipher_string = Some(value.clone()),
            },
            "sslopensslconfcmd" if values.len() > 1 => {
                self.tls.settings.set(value, &values[1]);
            }
            _ => {}
        }
    }
}

/// Words split on white space, except inside double or single quotes.
fn quoted_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut quote = None;
    let mut started = false;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => word.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                started = true;
            }
            None if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            None => {
                started = true;
                word.push(c);
            }
        }
    }
    if started {
        words.push(word);
    }
    words
}

// --- HAProxy --------------------------------------------------------------------

/// Options of a `bind` line or of `ssl-default-bind-options`.
fn haproxy_options(tls: &mut Tls, words: &[String]) {
    let mut words = words.iter();
    while let Some(word) = words.next() {
        match word.as_str() {
            "ssl-min-ver" => {
                tls.settings.min_protocol = words.next().and_then(|v| tls_version(v));
            }
            "ssl-max-ver" => {
                tls.settings.max_protocol = words.next().and_then(|v| tls_version(v));
            }
            "ciphers" => tls.settings.cipher_string = words.next().cloned(),
            "ciphersuites" => {
                tls.settings.ciphersuites = words.next().map(|v| list(v)).unwrap_or_default();
            }
            "curves" | "ecdhe" => {
                tls.settings.groups = words.next().map(|v| list(v)).unwrap_or_default();
            }
            "no-sslv3" | "no-tlsv10" | "no-tlsv11" | "no-tlsv12" | "no-tlsv13" => {
                let version = TLS_VERSIONS[match word.as_str() {
                    "no-sslv3" => 0,
                    "no-tlsv10" => 1,
                    "no-tlsv11" => 2,
                    "no-tlsv12" => 3,
                    _ => 4,
                }];
                tls.excluded.insert(version.to_string());
            }
            _ => {}
        }
    }
    // Turning off old versions is another way to set the lowest.
    if tls.settings.min_protocol.is_none() && !tls.excluded.is_empty() {
        tls.settings.min_protocol = TLS_VERSIONS
            .iter()
            .find(|v| !tls.excluded.contains(**v))
            .map(|v| v.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nginx_words_and_blocks() {
        assert_eq!(
            nginx_tokens("a \"b; c\" 'd'; # x {\nif ($h = \"${v}\") { e\\ f ${g}h; }"),
            ["a", "b; c", "d", ";", "if", "($h", "=", "${v}", ")", "{", "e f", "${g}h", ";", "}"]
        );
    }

    #[test]
    fn apache_protocol_lists() {
        let allowed = |text: &str| {
            let mut host = ApacheHost::default();
            host.set("sslprotocol", &quoted_words(text));
            host.tls.allowed().unwrap_or_default().join(" ")
        };
        assert_eq!(allowed("all -SSLv3 -TLSv1 -TLSv1.1"), "TLSv1.2 TLSv1.3");
        assert_eq!(allowed("-all +TLSv1.2"), "TLSv1.2");
        assert_eq!(allowed("TLSv1.3"), "TLSv1.3");
        assert_eq!(allowed("all"), "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3");
        assert_eq!(allowed("all -TLSv1.1"), "TLSv1 TLSv1.2 TLSv1.3");
        // A later minimum narrows the list.
        let mut host = ApacheHost::default();
        host.set("sslprotocol", &quoted_words("all"));
        host.set("sslopensslconfcmd", &quoted_words("MinProtocol TLSv1.3"));
        assert_eq!(host.tls.allowed().unwrap(), ["TLSv1.3"]);
    }

    #[test]
    fn haproxy_versions() {
        let allowed = |text: &str| {
            let mut tls = Tls::default();
            haproxy_options(&mut tls, &quoted_words(text));
            tls.allowed().unwrap_or_default().join(" ")
        };
        assert_eq!(allowed("ssl-min-ver TLSv1.2"), "TLSv1.2 TLSv1.3");
        assert_eq!(
            allowed("ssl-min-ver TLSv1.2 no-tlsv13 no-tls-tickets"),
            "TLSv1.2"
        );
        assert_eq!(allowed("no-sslv3 no-tlsv10 no-tlsv11"), "TLSv1.2 TLSv1.3");
        assert_eq!(allowed("ssl-min-ver TLSv1.3 no-tlsv10"), "TLSv1.3");
        let mut tls = Tls::default();
        haproxy_options(&mut tls, &quoted_words("ssl-max-ver TLSv1.2"));
        assert!(!tls.has_tls13() && Tls::default().has_tls13());
        assert_eq!(
            allowed("ssl-min-ver TLSv1.0"),
            "TLSv1 TLSv1.1 TLSv1.2 TLSv1.3"
        );
    }
}
