//! VPN key exchange: strongSwan (`swanctl.conf` and `ipsec.conf`), Libreswan
//! (`ipsec.conf`) and WireGuard.
//!
//! One asset per connection. The weakest key exchange a connection accepts
//! decides its status, because the other end can always pick it.
//!
//! `ipsec.secrets` is never opened. `swanctl.conf` can hold secrets next to its
//! connections, so only the settings in `SWANCTL_SETTINGS` are kept while it is
//! parsed. WireGuard files hold the private key, so they are listed by name and
//! never opened. Addresses and identities are not recorded.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{json, Map, Value};

use super::{wildcard_match, Ctx};
use crate::model::asset::PqcStatus;
use crate::model::finding::Finding;
use crate::scanners::{HostAsset, KIND_VPN_CONNECTION};

const SWANCTL_PATHS: &[&str] = &[
    "etc/swanctl/swanctl.conf",
    "etc/strongswan/swanctl/swanctl.conf",
    "usr/local/etc/swanctl/swanctl.conf",
];
const IPSEC_PATHS: &[&str] = &[
    "etc/ipsec.conf",
    "etc/strongswan/ipsec.conf",
    "usr/local/etc/ipsec.conf",
];
const SWANCTL_SETTINGS: &[&str] = &[
    "version",
    "proposals",
    "esp_proposals",
    "ah_proposals",
    "ppk_id",
    "ppk_required",
];
const IPSEC_SETTINGS: &[&str] = &[
    "ike",
    "esp",
    "phase2alg",
    "ah",
    "keyexchange",
    "ikev2",
    "ppk",
    "type",
    "authby",
    "auto",
];
/// Nested includes, sections and references deeper than this are not followed.
const MAX_DEPTH: usize = 16;

// --- Key exchange methods ----------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Family {
    Classical,
    /// A post-quantum method from before the NIST standards.
    Draft,
    MlKem,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct KeyExchange {
    name: String,
    family: Family,
    bits: Option<u64>,
    /// Classical security in bits, or the ML-KEM parameter set.
    strength: u64,
}

/// A strongSwan or Libreswan key exchange keyword, or `None` for any other
/// algorithm in a proposal.
fn key_exchange(keyword: &str) -> Option<KeyExchange> {
    use Family::*;
    let k = |name: &str, family, bits, strength| {
        Some(KeyExchange {
            name: name.to_string(),
            family,
            bits,
            strength,
        })
    };
    let dh = |bits, strength| k("DH", Classical, Some(bits), strength);
    match keyword {
        "modp768" | "dh1" => dh(768, 60),
        "modp1024" | "modp1024s160" | "dh2" | "dh22" => dh(1024, 80),
        "modp1536" | "dh5" => dh(1536, 90),
        "modp2048" | "modp2048s224" | "modp2048s256" | "dh14" | "dh23" | "dh24" => dh(2048, 112),
        "modp3072" | "dh15" => dh(3072, 128),
        "modp4096" | "dh16" => dh(4096, 152),
        "modp6144" | "dh17" => dh(6144, 176),
        "modp8192" | "dh18" => dh(8192, 200),
        "ecp192" | "dh25" => k("ECDH-P192", Classical, Some(192), 96),
        "ecp224" | "dh26" => k("ECDH-P224", Classical, Some(224), 112),
        "ecp256" | "ecp_256" | "dh19" => k("ECDH-P256", Classical, Some(256), 128),
        "ecp384" | "ecp_384" | "dh20" => k("ECDH-P384", Classical, Some(384), 192),
        "ecp521" | "ecp_521" | "dh21" => k("ECDH-P521", Classical, Some(521), 256),
        "ecp224bp" | "dh27" => k("ECDH-brainpoolP224r1", Classical, Some(224), 112),
        "ecp256bp" | "dh28" => k("ECDH-brainpoolP256r1", Classical, Some(256), 128),
        "ecp384bp" | "dh29" => k("ECDH-brainpoolP384r1", Classical, Some(384), 192),
        "ecp512bp" | "dh30" => k("ECDH-brainpoolP512r1", Classical, Some(512), 256),
        "curve25519" | "x25519" | "dh31" => k("X25519", Classical, Some(256), 128),
        "curve448" | "x448" | "dh32" => k("X448", Classical, Some(448), 224),
        "mlkem512" | "ml_kem_512" => k("ML-KEM-512", MlKem, None, 512),
        "mlkem768" | "ml_kem_768" => k("ML-KEM-768", MlKem, None, 768),
        "mlkem1024" | "ml_kem_1024" => k("ML-KEM-1024", MlKem, None, 1024),
        _ => ["ntru", "newhope", "kyber", "frodo", "bike", "hqc"]
            .iter()
            .any(|p| keyword.starts_with(p))
            .then(|| KeyExchange {
                name: keyword.to_string(),
                family: Draft,
                bits: None,
                strength: 0,
            }),
    }
}

/// Key exchange methods of one IKE proposal.
#[derive(Debug, Default)]
struct Proposal {
    initial: Vec<KeyExchange>,
    /// Additional rounds (RFC 9370). `None` lets the peer skip the round.
    additional: BTreeMap<u8, Vec<Option<KeyExchange>>>,
}

impl Proposal {
    /// strongSwan writes `aes256-sha384-ecp384-ke1_mlkem1024`, Libreswan
    /// `aes256-sha2_512-dh20;addke1=ml_kem_1024`. `+` separates alternatives.
    fn parse(text: &str) -> Self {
        let mut out = Self::default();
        let round = |digits: &str| digits.parse::<u8>().ok().filter(|n| (1..=7).contains(n));
        for token in text.split(['-', ';']) {
            let token = token.trim().to_ascii_lowercase();
            let additional = token
                .strip_prefix("addke")
                .and_then(|t| t.split_once('='))
                .or_else(|| token.strip_prefix("ke").and_then(|t| t.split_once('_')))
                .and_then(|(n, list)| Some((round(n)?, list)));
            if let Some((n, list)) = additional {
                let methods = list.split('+').map(|m| key_exchange(m.trim()));
                out.additional.entry(n).or_default().extend(methods);
                continue;
            }
            let list = token.strip_prefix("ke=").unwrap_or(&token);
            out.initial
                .extend(list.split('+').filter_map(|m| key_exchange(m.trim())));
        }
        out
    }

    /// The best family that every way of completing this proposal includes.
    fn family(&self) -> Family {
        let initial = self.initial.iter().map(|k| k.family).min();
        let rounds = self.additional.values().map(|alternatives| {
            alternatives
                .iter()
                .map(|k| k.as_ref().map_or(Family::Classical, |k| k.family))
                .min()
                .unwrap_or(Family::Classical)
        });
        initial
            .into_iter()
            .chain(rounds)
            .max()
            .unwrap_or(Family::Classical)
    }

    fn methods(&self) -> impl Iterator<Item = &KeyExchange> {
        let additional = self.additional.values().flatten().flatten();
        self.initial.iter().chain(additional)
    }

    fn weakest(&self, family: Family) -> Option<&KeyExchange> {
        self.methods()
            .filter(|k| k.family == family)
            .min_by_key(|k| k.strength)
    }
}

// --- Assessment --------------------------------------------------------------

/// One connection, whatever the file format.
#[derive(Debug, Default)]
struct Connection {
    name: String,
    location: String,
    format: &'static str,
    ike_version: Option<&'static str>,
    ike_proposals: Vec<String>,
    esp_proposals: Vec<String>,
    /// `required` or `optional` post-quantum preshared key (RFC 8784).
    ppk: Option<&'static str>,
}

struct Assessment {
    algorithm: String,
    status: PqcStatus,
    bits: Option<u64>,
    key_exchanges: Vec<String>,
    uses_defaults: bool,
    reason: String,
}

fn assess(connection: &Connection) -> Assessment {
    let mut uses_defaults = connection.ike_proposals.is_empty();
    let mut proposals = Vec::new();
    for text in &connection.ike_proposals {
        let proposal = Proposal::parse(text);
        // `default`, or a proposal that leaves the key exchange to the software.
        if proposal.methods().next().is_none() {
            uses_defaults = true;
        } else {
            proposals.push(proposal);
        }
    }
    let mut key_exchanges: Vec<String> = Vec::new();
    for method in proposals.iter().flat_map(Proposal::methods) {
        let name = match method.bits.filter(|_| method.name == "DH") {
            Some(bits) => format!("DH-{bits}"),
            None => method.name.clone(),
        };
        if !key_exchanges.contains(&name) {
            key_exchanges.push(name);
        }
    }

    let families: Vec<Family> = proposals.iter().map(Proposal::family).collect();
    let weakest_family = if uses_defaults {
        Family::Classical
    } else {
        families.iter().copied().min().unwrap_or(Family::Classical)
    };
    let weakest_proposals = || {
        let pairs = proposals.iter().zip(&families);
        pairs.filter(|(_, f)| **f == weakest_family).map(|(p, _)| p)
    };
    let (algorithm, status, bits, mut reason) = match weakest_family {
        Family::Classical => {
            let weakest = weakest_proposals()
                .filter_map(|p| p.weakest(Family::Classical))
                .min_by_key(|k| k.strength);
            let reason = if families.contains(&Family::MlKem) {
                "ML-KEM is offered, but a classical key exchange is still accepted"
            } else if weakest.is_none() {
                "the built-in default proposals have no post-quantum key exchange"
            } else {
                "no post-quantum key exchange configured"
            };
            (
                weakest.map_or("ECDH".to_string(), |k| k.name.clone()),
                PqcStatus::Vulnerable,
                weakest.and_then(|k| k.bits),
                reason.to_string(),
            )
        }
        Family::Draft => (
            weakest_proposals()
                .find_map(|p| p.weakest(Family::Draft))
                .map_or("unknown".to_string(), |k| k.name.clone()),
            PqcStatus::Unknown,
            None,
            "uses a post-quantum key exchange from before the NIST standards".to_string(),
        ),
        Family::MlKem => {
            let weakest = weakest_proposals()
                .min_by_key(|p| p.weakest(Family::MlKem).map_or(0, |k| k.strength));
            let kem = weakest.and_then(|p| p.weakest(Family::MlKem));
            let kem = kem.map_or("ML-KEM", |k| k.name.as_str());
            match weakest.and_then(|p| p.weakest(Family::Classical)) {
                Some(classical) => (
                    format!("{}+{kem}", classical.name),
                    PqcStatus::Hybrid,
                    None,
                    "every proposal combines a classical key exchange with ML-KEM".to_string(),
                ),
                None => (
                    kem.to_string(),
                    PqcStatus::Resistant,
                    None,
                    "every proposal uses ML-KEM".to_string(),
                ),
            }
        }
    };
    if connection.ike_version == Some("IKEv1") {
        reason.push_str("; IKEv1 has no post-quantum key exchange, so move to IKEv2");
    }
    match connection.ppk {
        Some("required") => {
            reason.push_str("; a post-quantum preshared key is required (RFC 8784)")
        }
        Some(_) => reason.push_str("; a post-quantum preshared key is used if the peer has one"),
        None => {}
    }
    Assessment {
        algorithm,
        status,
        bits,
        key_exchanges,
        uses_defaults,
        reason,
    }
}

impl Ctx<'_> {
    pub(super) fn vpn_connections(&self, out: &mut Vec<Finding>) {
        let mut connections = Vec::new();
        let mut seen = BTreeSet::new();
        let mut first_time = |path: &Path| {
            self.fs.is_file(path)
                && seen.insert(self.fs.resolve(path).unwrap_or_else(|_| path.into()))
        };
        for path in SWANCTL_PATHS.iter().map(|p| self.root.join(p)) {
            if first_time(&path) {
                connections.extend(self.swanctl_connections(&path));
            }
        }
        for path in IPSEC_PATHS.iter().map(|p| self.root.join(p)) {
            if first_time(&path) {
                connections.extend(self.ipsec_connections(&path));
            }
        }
        for connection in &connections {
            let assessment = assess(connection);
            let mut extra = Map::new();
            extra.insert("protocol".into(), json!("ipsec"));
            extra.insert("connection".into(), json!(connection.name));
            extra.insert("config_format".into(), json!(connection.format));
            extra.insert("ike_version".into(), json!(connection.ike_version));
            extra.insert("ike_proposals".into(), json!(connection.ike_proposals));
            extra.insert("esp_proposals".into(), json!(connection.esp_proposals));
            extra.insert("key_exchanges".into(), json!(assessment.key_exchanges));
            extra.insert(
                "uses_default_proposals".into(),
                json!(assessment.uses_defaults),
            );
            extra.insert("post_quantum_preshared_key".into(), json!(connection.ppk));
            extra.insert("pqc_reason".into(), json!(assessment.reason));
            out.push(self.vpn_finding(
                &connection.location,
                &connection.name,
                assessment.algorithm,
                assessment.status,
                assessment.bits,
                extra,
            ));
        }
        self.wireguard_interfaces(out);
    }

    fn wireguard_interfaces(&self, out: &mut Vec<Finding>) {
        for (name, path) in self.fs.list_dir(&self.root.join("etc/wireguard")) {
            let Some(interface) = name.strip_suffix(".conf").filter(|n| !n.is_empty()) else {
                continue;
            };
            let mut extra = Map::new();
            extra.insert("protocol".into(), json!("wireguard"));
            extra.insert("connection".into(), json!(interface));
            extra.insert("config_format".into(), json!("wireguard"));
            extra.insert("key_exchanges".into(), json!(["X25519"]));
            extra.insert(
                "pqc_reason".into(),
                json!("WireGuard only has X25519 key exchange; the file holds a private key, so it was not opened to look for a preshared key"),
            );
            out.push(self.vpn_finding(
                &self.host_path(&path),
                interface,
                "X25519".into(),
                PqcStatus::Vulnerable,
                Some(256),
                extra,
            ));
        }
    }

    fn vpn_finding(
        &self,
        location: &str,
        connection: &str,
        algorithm_name: String,
        pqc_status: PqcStatus,
        key_size_bits: Option<u64>,
        extra: Map<String, Value>,
    ) -> Finding {
        self.finding(HostAsset {
            kind: KIND_VPN_CONNECTION,
            host: self.host,
            location,
            asset_name: format!("{}:{location}:{connection}", self.host),
            algorithm_name,
            pqc_status,
            primitive: Some(if pqc_status == PqcStatus::Vulnerable {
                "key_agreement"
            } else {
                "kem"
            }),
            key_size_bits,
            extra,
        })
    }

    /// Files an `include` names. Relative patterns start at the including file's
    /// directory, and wildcards are supported in the last path component.
    pub(super) fn included_files(&self, from: &Path, pattern: &str) -> Vec<PathBuf> {
        let full = if pattern.starts_with('/') {
            self.rebase(pattern)
        } else {
            from.parent().unwrap_or(self.root).join(pattern)
        };
        let last = full.file_name().map(|f| f.to_string_lossy().into_owned());
        match last {
            Some(last) if last.contains(['*', '?']) => self
                .fs
                .list_dir(full.parent().unwrap_or(self.root))
                .into_iter()
                // As in a shell, a wildcard does not match a hidden file.
                .filter(|(name, _)| !name.starts_with('.') && wildcard_match(&last, name))
                .map(|(_, path)| path)
                .collect(),
            _ => vec![full],
        }
    }
}

fn proposals(value: Option<&str>) -> Vec<String> {
    value
        .unwrap_or_default()
        .split(',')
        // `!` only stops strongSwan adding its defaults.
        .map(|p| p.trim().trim_end_matches('!').trim_end().to_string())
        .filter(|p| !p.is_empty())
        .collect()
}

// --- swanctl.conf ------------------------------------------------------------

/// A section of a strongSwan settings file.
#[derive(Debug, Default, Clone)]
struct Section {
    /// The file that opened this section first.
    file: String,
    /// Sections this one inherits from, as dotted paths from the top.
    parents: Vec<String>,
    settings: BTreeMap<String, String>,
    sections: Vec<(String, Section)>,
}

impl Section {
    fn child(&self, name: &str) -> Option<&Section> {
        self.sections.iter().find(|(n, _)| n == name).map(|p| &p.1)
    }

    /// Add what `other` has and this section does not.
    fn inherit(&mut self, other: &Section) {
        for (key, value) in &other.settings {
            self.settings
                .entry(key.clone())
                .or_insert_with(|| value.clone());
        }
        for (name, section) in &other.sections {
            match self.sections.iter_mut().find(|(n, _)| n == name) {
                Some((_, own)) => own.inherit(section),
                None => self.sections.push((name.clone(), section.clone())),
            }
        }
    }

    /// This section with everything it inherits filled in.
    fn resolved(&self, top: &Section, depth: usize) -> Section {
        let mut out = self.clone();
        if depth > MAX_DEPTH {
            return out;
        }
        for (_, section) in &mut out.sections {
            *section = section.resolved(top, depth + 1);
        }
        for parent in &self.parents {
            let found = parent
                .split('.')
                .try_fold(top, |section, name| section.child(name));
            if let Some(found) = found {
                out.inherit(&found.resolved(top, depth + 1));
            }
        }
        out
    }
}

/// Characters of one settings file, following strongSwan's `settings_lexer.l`.
struct Cursor<'a> {
    chars: std::iter::Peekable<std::str::Chars<'a>>,
}

impl Cursor<'_> {
    fn skip_blanks(&mut self) {
        while let Some(c) = self.chars.peek() {
            match c {
                '#' => self.skip_line(),
                c if c.is_whitespace() => {
                    self.chars.next();
                }
                _ => break,
            }
        }
    }

    fn skip_line(&mut self) {
        while self.chars.next_if(|c| *c != '\n').is_some() {}
    }

    /// A section or setting name.
    fn name(&mut self) -> String {
        let mut out = String::new();
        while let Some(c) = self
            .chars
            .next_if(|c| !"#{}:,=\"".contains(*c) && !c.is_whitespace())
        {
            out.push(c);
        }
        out
    }

    /// A value: words and quoted strings up to the end of the line, `#` or `}`.
    fn value(&mut self) -> String {
        let mut words: Vec<String> = Vec::new();
        loop {
            match self.chars.peek() {
                None | Some('\n' | '#' | '}') => return words.join(" "),
                Some('"') => words.push(self.quoted()),
                Some(c) if c.is_whitespace() => {
                    self.chars.next();
                }
                Some(_) => {
                    let mut word = String::new();
                    while let Some(c) = self
                        .chars
                        .next_if(|c| !"#}\"".contains(*c) && !c.is_whitespace())
                    {
                        word.push(c);
                    }
                    words.push(word);
                }
            }
        }
    }

    fn quoted(&mut self) -> String {
        self.chars.next();
        let mut out = String::new();
        while let Some(c) = self.chars.next() {
            match c {
                '"' => break,
                '\\' => match self.chars.next() {
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('\n') | None => {}
                    Some(c) => out.push(c),
                },
                c => out.push(c),
            }
        }
        out
    }
}

impl Ctx<'_> {
    fn swanctl_connections(&self, path: &Path) -> Vec<Connection> {
        let mut top = Section::default();
        self.read_settings(path, &mut top, 0);
        let Some(connections) = top.child("connections") else {
            return Vec::new();
        };
        connections
            .resolved(&top, 0)
            .sections
            .into_iter()
            .map(|(name, section)| {
                let get = |key: &str| section.settings.get(key).map(String::as_str);
                let mut esp_proposals = Vec::new();
                for (_, child) in section
                    .child("children")
                    .into_iter()
                    .flat_map(|c| &c.sections)
                {
                    for key in ["esp_proposals", "ah_proposals"] {
                        for p in proposals(child.settings.get(key).map(String::as_str)) {
                            if !esp_proposals.contains(&p) {
                                esp_proposals.push(p);
                            }
                        }
                    }
                }
                Connection {
                    location: section.file.clone(),
                    format: "swanctl.conf",
                    ike_version: Some(match get("version") {
                        Some("1") => "IKEv1",
                        Some("0") => "IKEv1 or IKEv2",
                        _ => "IKEv2",
                    }),
                    ike_proposals: proposals(get("proposals")),
                    esp_proposals,
                    ppk: match (get("ppk_required"), get("ppk_id")) {
                        (Some("yes" | "true" | "enabled" | "1"), _) => Some("required"),
                        (_, Some(id)) if !id.is_empty() => Some("optional"),
                        _ => None,
                    },
                    name,
                }
            })
            .collect()
    }

    fn read_settings(&self, path: &Path, section: &mut Section, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        if let Some(raw) = self.fs.read_text(path) {
            let mut cursor = Cursor {
                chars: raw.chars().peekable(),
            };
            self.statements(path, &mut cursor, section, depth);
        }
    }

    /// Statements up to the `}` that closes `section`, or the end of the file.
    fn statements(
        &self,
        path: &Path,
        cursor: &mut Cursor<'_>,
        section: &mut Section,
        depth: usize,
    ) {
        loop {
            cursor.skip_blanks();
            let name = cursor.name();
            if name.is_empty() {
                match cursor.chars.next() {
                    None | Some('}') => return,
                    Some(_) => continue,
                }
            }
            let blank = cursor.chars.peek().is_some_and(|c| *c == ' ' || *c == '\t');
            while cursor.chars.next_if(|c| *c == ' ' || *c == '\t').is_some() {}
            if name == "include" && blank && cursor.chars.peek() != Some(&'=') {
                for file in self.included_files(path, &cursor.value()) {
                    self.read_settings(&file, section, depth + 1);
                }
                continue;
            }
            cursor.skip_blanks();
            if cursor.chars.next_if_eq(&'=').is_some() {
                let value = cursor.value();
                if SWANCTL_SETTINGS.contains(&name.as_str()) {
                    section.settings.insert(name, value);
                }
                continue;
            }
            let mut parents = Vec::new();
            if cursor.chars.next_if_eq(&':').is_some() {
                loop {
                    cursor.skip_blanks();
                    parents.push(cursor.name());
                    cursor.skip_blanks();
                    if cursor.chars.next_if_eq(&',').is_none() {
                        break;
                    }
                }
            }
            if cursor.chars.next_if_eq(&'{').is_none() {
                continue;
            }
            let index = section.sections.iter().position(|(n, _)| *n == name);
            let index = index.unwrap_or_else(|| {
                let new = Section {
                    file: self.host_path(path),
                    ..Section::default()
                };
                section.sections.push((name, new));
                section.sections.len() - 1
            });
            let inner = &mut section.sections[index].1;
            inner.parents.extend(parents);
            if depth >= MAX_DEPTH {
                return;
            }
            self.statements(path, cursor, inner, depth + 1);
        }
    }
}

// --- ipsec.conf --------------------------------------------------------------

#[derive(Debug, Default)]
struct Conn {
    file: String,
    also: Vec<String>,
    settings: BTreeMap<String, String>,
}

impl Ctx<'_> {
    fn ipsec_connections(&self, path: &Path) -> Vec<Connection> {
        let mut conns: Vec<(String, Conn)> = Vec::new();
        self.read_ipsec(path, &mut conns, 0);
        // A conn that others include and that never starts by itself is a template.
        let templates: BTreeSet<&String> = conns
            .iter()
            .flat_map(|(_, c)| &c.also)
            .filter(|name| {
                let conn = conns.iter().find(|(n, _)| n == *name);
                conn.is_some_and(|(_, c)| !c.settings.contains_key("auto"))
            })
            .collect();
        let mut out = Vec::new();
        for (name, conn) in &conns {
            if name == "%default" || templates.contains(name) {
                continue;
            }
            let get = |key: &str| {
                conn_setting(&conns, name, key, 0)
                    .or_else(|| conn_setting(&conns, "%default", key, 0))
            };
            // These never negotiate keys.
            let shunt = matches!(
                get("type"),
                Some("passthrough" | "pass" | "drop" | "reject")
            );
            if shunt || get("authby") == Some("never") {
                continue;
            }
            let esp = get("esp")
                .or_else(|| get("phase2alg"))
                .or_else(|| get("ah"));
            out.push(Connection {
                name: name.clone(),
                location: conn.file.clone(),
                format: "ipsec.conf",
                ike_version: match (get("keyexchange"), get("ikev2")) {
                    (Some("ikev1"), _) | (_, Some("no" | "never")) => Some("IKEv1"),
                    (Some("ikev2"), _) | (_, Some("insist" | "yes")) => Some("IKEv2"),
                    _ => None,
                },
                ike_proposals: proposals(get("ike")),
                esp_proposals: proposals(esp),
                ppk: match get("ppk") {
                    Some("insist") => Some("required"),
                    Some("yes" | "propose" | "permit") => Some("optional"),
                    _ => None,
                },
            });
        }
        out
    }

    fn read_ipsec(&self, path: &Path, conns: &mut Vec<(String, Conn)>, depth: usize) {
        if depth > MAX_DEPTH {
            return;
        }
        let Some(raw) = self.fs.read_text(path) else {
            return;
        };
        // Index of the conn being read; `config setup` and `ca` sections have none.
        let mut current: Option<usize> = None;
        for line in raw.lines() {
            // A comment starts the line or follows a blank.
            let end = line
                .char_indices()
                .find(|(i, c)| *c == '#' && (*i == 0 || line[..*i].ends_with([' ', '\t'])))
                .map_or(line.len(), |(i, _)| i);
            let line = line[..end].trim();
            if let Some((key, value)) = line.split_once('=') {
                let Some(conn) = current.and_then(|i| conns.get_mut(i)) else {
                    continue;
                };
                let key = key.trim().to_ascii_lowercase();
                let value = value.trim().trim_matches('"').trim();
                if key == "also" {
                    conn.1.also.push(value.to_string());
                } else if IPSEC_SETTINGS.contains(&key.as_str()) {
                    conn.1.settings.insert(key, value.to_string());
                }
                continue;
            }
            let mut words = line.split_whitespace();
            match (words.next(), words.next()) {
                (Some("conn"), Some(name)) => {
                    let index = conns.iter().position(|(n, _)| n == name);
                    current = Some(index.unwrap_or_else(|| {
                        let conn = Conn {
                            file: self.host_path(path),
                            ..Conn::default()
                        };
                        conns.push((name.to_string(), conn));
                        conns.len() - 1
                    }));
                }
                (Some("config" | "ca"), _) => current = None,
                (Some("include"), Some(pattern)) => {
                    for file in self.included_files(path, pattern.trim_matches('"')) {
                        self.read_ipsec(&file, conns, depth + 1);
                    }
                }
                _ => {}
            }
        }
    }
}

/// A setting of a conn, or of the conns it includes with `also`.
fn conn_setting<'c>(
    conns: &'c [(String, Conn)],
    name: &str,
    key: &str,
    depth: usize,
) -> Option<&'c str> {
    let (_, conn) = conns.iter().find(|(n, _)| n == name)?;
    if let Some(value) = conn.settings.get(key) {
        return Some(value);
    }
    if depth > MAX_DEPTH {
        return None;
    }
    conn.also
        .iter()
        .find_map(|other| conn_setting(conns, other, key, depth + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assessed(ike: &str) -> (String, PqcStatus) {
        let connection = Connection {
            ike_proposals: proposals(Some(ike)),
            ..Connection::default()
        };
        let a = assess(&connection);
        (a.algorithm, a.status)
    }

    #[test]
    fn the_weakest_accepted_key_exchange_decides() {
        use PqcStatus::*;
        for (ike, algorithm, status) in [
            // strongSwan
            ("aes256-sha256-modp2048!", "DH", Vulnerable),
            ("aes256gcm16-prfsha384-ecp384", "ECDH-P384", Vulnerable),
            ("aes256-sha384-ecp384-x25519", "X25519", Vulnerable),
            (
                "aes256gcm16-prfsha384-ecp384-ke1_mlkem1024",
                "ECDH-P384+ML-KEM-1024",
                Hybrid,
            ),
            (
                "aes256-sha256-x25519-ke1_mlkem768-ke1_mlkem1024",
                "X25519+ML-KEM-768",
                Hybrid,
            ),
            // The peer may skip the round.
            (
                "aes256-sha256-x25519-ke1_mlkem768-ke1_none",
                "X25519",
                Vulnerable,
            ),
            // Any later proposal is accepted too.
            (
                "aes256-sha256-x25519-ke1_mlkem768, aes256-sha256-modp1024",
                "DH",
                Vulnerable,
            ),
            (
                "aes256-sha256-x25519-ke1_mlkem768,default",
                "ECDH",
                Vulnerable,
            ),
            ("aes256gcm16-prfsha384-mlkem1024", "ML-KEM-1024", Resistant),
            ("aes256-sha512-ntru256", "ntru256", Unknown),
            // Libreswan
            (
                "aes_gcm256-sha2_512-dh20;addke1=ml_kem_1024",
                "ECDH-P384+ML-KEM-1024",
                Hybrid,
            ),
            (
                "aes_gcm256-sha2_512-dh19+dh31;addke1=ml_kem_768",
                "ECDH-P256+ML-KEM-768",
                Hybrid,
            ),
            ("aes256-sha2;ke=dh14", "DH", Vulnerable),
            ("aes_gcm256", "ECDH", Vulnerable),
            ("", "ECDH", Vulnerable),
        ] {
            assert_eq!(assessed(ike), (algorithm.to_string(), status), "{ike}");
        }
    }
}
