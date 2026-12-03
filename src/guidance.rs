//! Guidance profiles: map the inventory onto published government actions.
//!
//! `nsa-pqc-2026` follows NSA Cybersecurity Advisory PP-26-4956, "Immediate
//! Actions to Push Toward Post-Quantum" (December 2026). Each inventory asset
//! is assigned to one of the advisory's six actions and rated against the
//! CNSA 2.0 suite (ML-KEM-1024, ML-DSA-87, LMS/XMSS, AES-256, SHA-384/512),
//! with CNSA 1.0 (RSA-3072+, P-384, AES-256, SHA-384) as the interim floor.
//! Pure logic over the stored workspace; no I/O beyond reading it.

use anyhow::{bail, Result};
use serde::Serialize;
use serde_json::Value;
use time::OffsetDateTime;

use crate::model::asset::{
    AssetType, CryptoAsset, MigrationDifficulty, MigrationStatus, PqcStatus, Primitive,
};
use crate::model::scan::ScanType;
use crate::model::system::{Classification, Criticality, System};
use crate::scoring;
use crate::storage::ScanSummary;

pub const NSA_PQC_2026: &str = "nsa-pqc-2026";
pub const SOURCE_URL: &str = "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF";
/// 2031-01-01T00:00:00Z: anything valid past this outlives the ASD 2030 milestone.
const END_OF_2030_UNIX: i64 = 1_924_992_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Ok,
    Low,
    Medium,
    High,
}

impl Severity {
    pub fn parse(value: &str) -> Result<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "low" => Ok(Self::Low),
            "medium" => Ok(Self::Medium),
            "high" => Ok(Self::High),
            other => bail!("unknown severity: {other} (expected high, medium, or low)"),
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Ok => "OK",
            Self::Low => "LOW",
            Self::Medium => "MEDIUM",
            Self::High => "HIGH",
        }
    }
}

/// The advisory's six actions, in its order ("quick wins with the broadest reach first").
pub const ACTIONS: [(&str, &str); 6] = [
    (
        "Inventory where cryptography is currently used",
        "Enumerate TLS, IPsec, SSH, PKI/certificates, code signing, Wi-Fi and identity credentials; record key establishment, signature and certificate algorithms; flag long-term-protection systems that are mission critical, internet-facing or widely depended on.",
    ),
    (
        "Move TLS services to TLS 1.3 with approved crypto profiles",
        "TLS 1.3 with PQC settings where available, otherwise the strongest CNSA 1.0 options; hybrids per RFC 10024; remove weaker curves and deprecated DH. TLS 1.2 under CNSA 1.0 only where 1.3 is not possible.",
    ),
    (
        "Stand up PQC Certificate Authorities and roots of trust",
        "Build PQC CAs and roots of trust, or engage your provider; verify RSA-3072 or P-384 as the base size for roots when updating infrastructure.",
    ),
    (
        "Replace or reconfigure certificates, PKI, and code signing",
        "Reissue certificates on deprecated algorithms, re-sign software and firmware, remove old chains and trust anchors, track an owner for each certificate and signing process.",
    ),
    (
        "Update and upgrade software and firmware to enable PQC",
        "Apply PQC-capable updates (ask vendors where none exist), widely deployed and internet-facing first; then use the approved profile exclusively: do not leave non-PQC defaults in place.",
    ),
    (
        "Triage non-upgradable systems and add live detection for residual weak cryptography",
        "Put systems that cannot be upgraded in a mitigation plan (product, algorithm, mission criticality, POA&M or hardware refresh; CNSA 1.0 as an interim), isolate them, and deploy live traffic detection for legacy cryptography.",
    ),
];

#[derive(Debug, Clone, Serialize)]
pub struct CheckItem {
    pub severity: Severity,
    pub asset_id: uuid::Uuid,
    pub asset: String,
    pub algorithm: String,
    pub system: Option<String>,
    pub issue: String,
    pub recommendation: String,
    /// Why the asset is high value (empty when it is not).
    pub high_value: Vec<String>,
    pub priority: f32,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Counts {
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub ok: usize,
}

impl Counts {
    fn add(&mut self, s: Severity) {
        match s {
            Severity::High => self.high += 1,
            Severity::Medium => self.medium += 1,
            Severity::Low => self.low += 1,
            Severity::Ok => self.ok += 1,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ActionResult {
    pub action: u8,
    pub title: &'static str,
    pub guidance: &'static str,
    pub counts: Counts,
    pub items: Vec<CheckItem>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Coverage {
    pub area: &'static str,
    pub scans: usize,
    pub hint: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckReport {
    pub guidance: &'static str,
    pub title: &'static str,
    pub source: &'static str,
    pub target_profile: &'static str,
    pub systems: usize,
    pub high_value_systems: usize,
    pub coverage: Vec<Coverage>,
    pub actions: Vec<ActionResult>,
    pub totals: Counts,
    /// Assets the user marked migrated or not applicable.
    pub accepted: usize,
    /// Symmetric primitives outside the advisory's scope (it targets key establishment and signatures).
    pub not_in_scope: usize,
}

impl CheckReport {
    pub fn worst(&self) -> Severity {
        self.actions
            .iter()
            .flat_map(|a| &a.items)
            .map(|i| i.severity)
            .max()
            .unwrap_or(Severity::Ok)
    }
}

pub fn resolve_profile(name: &str) -> Result<&'static str> {
    match name.trim().to_ascii_lowercase().as_str() {
        "nsa-pqc-2026" | "nsa" | "pp-26-4956" => Ok(NSA_PQC_2026),
        other => bail!("unknown guidance profile: {other} (available: nsa-pqc-2026)"),
    }
}

/// Assess the inventory against the NSA PQC immediate actions.
pub fn check(
    inventory: &[CryptoAsset],
    systems: &[System],
    scans: &[ScanSummary],
    today: OffsetDateTime,
) -> CheckReport {
    let mut actions: Vec<ActionResult> = ACTIONS
        .iter()
        .enumerate()
        .map(|(i, (title, guidance))| ActionResult {
            action: i as u8 + 1,
            title,
            guidance,
            counts: Counts::default(),
            items: Vec::new(),
        })
        .collect();
    let mut accepted = 0;
    let mut not_in_scope = 0;

    for asset in inventory {
        if matches!(
            asset.migration_status,
            MigrationStatus::Migrated | MigrationStatus::NotApplicable
        ) {
            accepted += 1;
            continue;
        }
        let Some(mut a) = assess(asset) else {
            not_in_scope += 1;
            continue;
        };
        if asset.migration_difficulty == MigrationDifficulty::HardwareLocked
            && a.severity >= Severity::Medium
        {
            a.action = 6;
            a.recommendation = "Cannot be upgraded now: add it to the mitigation plan (product, algorithm, mission criticality, POA&M or hardware refresh), move to CNSA 1.0 as an interim if possible, segment it or restrict its traffic path, and watch for its legacy crypto with live traffic detection.".into();
        }
        let system = asset
            .system_id
            .and_then(|id| systems.iter().find(|s| s.id == id));
        let score = scoring::score_asset(asset, system, today);
        let item = CheckItem {
            severity: a.severity,
            asset_id: asset.id,
            asset: asset.name.clone(),
            algorithm: asset.algorithm_name.clone(),
            system: system.map(|s| s.name.clone()),
            issue: a.issue,
            recommendation: a.recommendation,
            high_value: high_value_reasons(asset, system, a.root, today),
            priority: score.priority,
        };
        let slot = &mut actions[usize::from(a.action - 1)];
        slot.counts.add(item.severity);
        slot.items.push(item);
    }

    let mut totals = Counts::default();
    for action in &mut actions {
        action.items.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(
                    b.high_value
                        .is_empty()
                        .cmp(&a.high_value.is_empty())
                        .reverse(),
                )
                .then(b.priority.total_cmp(&a.priority))
                .then(a.asset.cmp(&b.asset))
        });
        totals.high += action.counts.high;
        totals.medium += action.counts.medium;
        totals.low += action.counts.low;
        totals.ok += action.counts.ok;
    }

    CheckReport {
        guidance: NSA_PQC_2026,
        title: "NSA CSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (December 2026)",
        source: SOURCE_URL,
        target_profile:
            "CNSA 2.0: ML-KEM-1024, ML-DSA-87, LMS/XMSS (firmware), AES-256, SHA-384/512",
        systems: systems.len(),
        high_value_systems: systems.iter().filter(|s| is_high_value_system(s)).count(),
        coverage: coverage(scans),
        actions,
        totals,
        accepted,
        not_in_scope,
    }
}

fn coverage(scans: &[ScanSummary]) -> Vec<Coverage> {
    let count = |t: ScanType| scans.iter().filter(|s| s.scan_type == t).count();
    vec![
        Coverage {
            area: "TLS endpoints",
            scans: count(ScanType::TlsEndpoint),
            hint: "boab scan tls api.example.com:443",
        },
        Coverage {
            area: "Certificates and PKI",
            scans: count(ScanType::CertificateStore),
            hint: "boab scan certs /etc/pki",
        },
        Coverage {
            area: "SSH and OpenSSL config",
            scans: count(ScanType::HostCrypto),
            hint: "boab scan host /",
        },
        Coverage {
            area: "KMS and signing keys",
            scans: count(ScanType::KmsListing),
            hint: "boab scan kms aws-describe-key.json",
        },
        Coverage {
            area: "Source code",
            scans: count(ScanType::Codebase),
            hint: "boab scan codebase .",
        },
    ]
}

fn is_high_value_system(s: &System) -> bool {
    s.is_soci
        || matches!(
            s.criticality,
            Criticality::MissionCritical | Criticality::Essential
        )
}

fn high_value_reasons(
    asset: &CryptoAsset,
    system: Option<&System>,
    root: bool,
    today: OffsetDateTime,
) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(s) = system {
        match s.criticality {
            Criticality::MissionCritical => out.push("mission-critical system".into()),
            Criticality::Essential => out.push("essential system".into()),
            _ => {}
        }
        if s.is_soci {
            out.push("SOCI asset".into());
        }
    }
    let lifetime_end = system
        .and_then(|s| s.expected_data_lifetime_years)
        .map(|y| today.year() + i32::from(y));
    let horizon = asset
        .data_retention_horizon_year
        .map(i32::from)
        .or(lifetime_end);
    if horizon.is_some_and(|y| y > 2030) {
        out.push("long-lived data".into());
    }
    if matches!(
        asset
            .data_classification
            .or(system.map(|s| s.classification)),
        Some(Classification::Protected | Classification::Secret | Classification::TopSecret)
    ) {
        out.push("classified data".into());
    }
    if scoring::is_tls_endpoint(asset) {
        out.push("network-facing endpoint".into());
    }
    if root {
        out.push("root of trust".into());
    }
    if kind(asset) == Some(crate::scanners::KIND_KMS_KEY)
        && asset.primitive == Some(Primitive::Signature)
    {
        out.push("signing key".into());
    }
    out
}

struct Assessment {
    action: u8,
    severity: Severity,
    issue: String,
    recommendation: String,
    root: bool,
}

fn kind(asset: &CryptoAsset) -> Option<&str> {
    asset.parameter_set.get("kind").and_then(Value::as_str)
}

fn param_str<'a>(asset: &'a CryptoAsset, key: &str) -> Option<&'a str> {
    asset.parameter_set.get(key).and_then(Value::as_str)
}

fn bits(asset: &CryptoAsset) -> Option<u64> {
    asset
        .parameter_set
        .get("key_size_bits")
        .and_then(Value::as_u64)
}

fn norm(name: &str) -> String {
    name.to_ascii_lowercase().replace(['_', ' ', '/'], "-")
}

fn broken(asset: &CryptoAsset) -> bool {
    !scoring::is_tls_endpoint(asset)
        && scoring::algo_vuln_score(asset) >= scoring::CLASSICALLY_BROKEN
}

/// (severity, issue) for a signature algorithm against CNSA 2.0.
pub fn rate_signature(name: &str, bits: Option<u64>) -> (Severity, String) {
    use Severity::*;
    let n = norm(name);
    let n = n.as_str();
    if n.contains("ml-dsa-87") || n.contains("mldsa87") {
        return (Ok, "ML-DSA-87 meets CNSA 2.0".into());
    }
    if n.contains("ml-dsa") || n.contains("mldsa") || n.contains("dilithium") {
        return if n.contains("44") || n.contains("65") {
            (
                Medium,
                format!("{name} is post-quantum but below the CNSA 2.0 level (ML-DSA-87)"),
            )
        } else {
            (
                Low,
                "ML-DSA parameter set not recorded; CNSA 2.0 requires ML-DSA-87".into(),
            )
        };
    }
    if n.starts_with("lms") || n.starts_with("hss") || n.contains("xmss") {
        return (
            Ok,
            "LMS/XMSS meets CNSA 2.0 for firmware and software signing".into(),
        );
    }
    if n.contains("slh-dsa")
        || n.contains("sphincs")
        || n.contains("falcon")
        || n.contains("fn-dsa")
    {
        return (Low, format!("{name} is post-quantum but not part of CNSA 2.0 (ML-DSA-87, or LMS/XMSS for firmware)"));
    }
    if n.contains("bls12") || n.contains("bn254") || n.contains("bn256") || n.contains("pairing") {
        return (
            High,
            format!("{name} is pairing-based cryptography, which CNSA does not approve"),
        );
    }
    if n.contains("ed25519") || n.contains("ed448") || n.contains("eddsa") {
        return (
            High,
            format!("{name} (EdDSA) is outside CNSA; only P-384/P-521 curves qualify"),
        );
    }
    if n.contains("ecdsa") || n == "ec" || n.contains("secp") || n.contains("sm2") {
        let curve = bits.or_else(|| {
            [384u64, 521, 256]
                .into_iter()
                .find(|b| n.contains(&format!("p{b}")) || n.contains(&format!("p-{b}")))
        });
        return match curve {
            _ if n.contains("k1") || n.contains("256k") || n.contains("sm2") => {
                (High, format!("{name} uses a curve outside CNSA"))
            }
            Some(384 | 521) => (
                Medium,
                format!("{name} meets CNSA 1.0 only; quantum-vulnerable"),
            ),
            Some(_) => (
                High,
                format!("{name} uses P-256, below the CNSA minimum of P-384"),
            ),
            None => (
                Medium,
                format!("{name}: curve not recorded; CNSA requires P-384 or P-521 in the interim"),
            ),
        };
    }
    if n.contains("dsa") {
        return (High, format!("{name} (DSA) is not CNSA-approved"));
    }
    if n.contains("rsa") {
        return match bits {
            Some(b) if b >= 3072 => (
                Medium,
                format!("RSA-{b} meets CNSA 1.0 only; quantum-vulnerable"),
            ),
            Some(b) => (
                High,
                format!("RSA-{b} is below the CNSA 1.0 minimum of 3072 bits"),
            ),
            None => (
                Medium,
                format!("{name}: key size not recorded; CNSA 1.0 requires RSA-3072 or larger"),
            ),
        };
    }
    (
        Low,
        format!("{name}: could not classify against CNSA 2.0; review manually"),
    )
}

/// (severity, issue) for a key establishment algorithm or TLS/SSH group.
pub fn rate_key_exchange(name: &str, bits: Option<u64>) -> (Severity, String) {
    use Severity::*;
    let n = norm(name).replace('-', "");
    let n = n.as_str();
    let pq =
        n.contains("mlkem") || n.contains("kyber") || n.contains("sntrup") || n.contains("xwing");
    if pq {
        let p384 = n.contains("384") || !(n.contains("25519") || n.contains("256"));
        return if n.contains("1024") && p384 {
            (Ok, format!("{name} meets CNSA 2.0"))
        } else {
            (Medium, format!("{name} is post-quantum hybrid but not CNSA 2.0 (SecP384r1MLKEM1024 or ML-KEM-1024)"))
        };
    }
    if n.contains("384") || n.contains("521") {
        return (
            Medium,
            format!("{name} meets CNSA 1.0 only; quantum-vulnerable"),
        );
    }
    if n.contains("ffdhe") || n.starts_with("dh") || n.contains("diffiehellman") {
        let size = bits.or_else(|| n.trim_start_matches("ffdhe").parse().ok());
        return match size {
            Some(b) if b >= 3072 && !n.contains("sha1") => (
                Medium,
                format!("{name} ({b}-bit) meets CNSA 1.0 only; quantum-vulnerable"),
            ),
            _ => (
                High,
                format!("{name} is a deprecated Diffie-Hellman group (below 3072 bits or SHA-1)"),
            ),
        };
    }
    if n.contains("rsa") {
        return match bits {
            Some(b) if b >= 3072 => (Medium, format!("RSA-{b} key transport meets CNSA 1.0 only")),
            _ => (
                High,
                format!("{name} key transport is below CNSA 1.0 (RSA-3072)"),
            ),
        };
    }
    if n.contains("25519") || n.contains("448") || n.contains("256") || n.contains("ecdh") {
        return (
            High,
            format!("{name} is outside CNSA (P-384 or ML-KEM-1024 required)"),
        );
    }
    (
        Low,
        format!("{name}: could not classify against CNSA 2.0; review manually"),
    )
}

fn rate_symmetric(name: &str) -> (Severity, String) {
    let n = norm(name);
    if n.contains("sha3-") {
        return (
            Severity::Low,
            format!("{name}: CNSA 2.0 allows SHA3-384/512 only for internal hardware integrity (e.g. boot checks)"),
        );
    }
    let ok = [
        "aes-256", "aes256", "sha-384", "sha384", "sha-512", "sha512",
    ];
    if ok.iter().any(|k| n.contains(k)) {
        (Severity::Ok, format!("{name} meets CNSA 2.0"))
    } else {
        (
            Severity::Low,
            format!("{name} is below CNSA 2.0 (AES-256, SHA-384/512)"),
        )
    }
}

fn is_key_exchange_name(n: &str) -> bool {
    let n = norm(n);
    [
        "ecdh",
        "x25519",
        "x448",
        "curve25519",
        "dh",
        "mlkem",
        "ml-kem",
        "kyber",
        "kem",
        "ffdhe",
    ]
    .iter()
    .any(|k| n.contains(k))
        && !n.contains("dsa")
}

fn tls_group_name(codepoint: u64) -> Option<&'static str> {
    Some(match codepoint {
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x11EB => "SecP256r1MLKEM768",
        0x11EC => "X25519MLKEM768",
        0x11ED => "SecP384r1MLKEM1024",
        c => match crate::scanners::tls::group_name(u16::try_from(c).ok()?) {
            "unknown" => return None,
            n => n,
        },
    })
}

fn assess(asset: &CryptoAsset) -> Option<Assessment> {
    let a = |action: u8, (severity, issue): (Severity, String), rec: &str| Assessment {
        action,
        severity,
        issue,
        recommendation: rec.to_string(),
        root: false,
    };
    let name = asset.algorithm_name.as_str();

    if scoring::is_tls_endpoint(asset) {
        return Some(assess_tls(asset));
    }

    match kind(asset) {
        Some(crate::scanners::KIND_SSH_CONFIG_ALGORITHM) => {
            let rec = "Restrict sshd to an approved profile: ML-KEM-1024 key exchange where your SSH implementation supports it (e.g. mlkem1024nistp384-sha384), otherwise ecdh-sha2-nistp384; AES-256 ciphers; HMAC-SHA2-512; remove SHA-1, small DH groups and non-P-384/P-521 curves.";
            let rating = match param_str(asset, "directive") {
                Some("KexAlgorithms") => rate_key_exchange(name, bits(asset)),
                Some("HostKeyAlgorithms") => rate_signature(name, bits(asset)),
                _ if broken(asset) => (Severity::High, format!("{name} is classically broken")),
                _ => rate_symmetric(name),
            };
            return Some(a(5, rating, rec));
        }
        Some(crate::scanners::KIND_SSH_HOST_KEY) => {
            return Some(a(
                4,
                rate_signature(name, bits(asset)),
                "Replace SSH host keys with ECDSA P-384 now and post-quantum host keys when your SSH implementation supports them; drop DSA, RSA below 3072 and Ed25519.",
            ));
        }
        Some(crate::scanners::KIND_OS_CRYPTO_POLICY | crate::scanners::KIND_OPENSSL_CONFIG) => {
            return Some(assess_tls_config(asset));
        }
        Some(crate::scanners::KIND_KEYSTORE_ENTRY) => {
            return Some(a(
                4,
                rate_signature(name, bits(asset)),
                "Reissue the keystore credential on approved algorithms (RSA-3072+/P-384 now, ML-DSA-87 when your CA supports it), remove the old alias and record an owner.",
            ));
        }
        Some(crate::scanners::KIND_KMS_KEY) => {
            let rating = match asset.primitive {
                _ if broken(asset) => (Severity::High, format!("{name} is classically broken")),
                Some(Primitive::BlockCipher | Primitive::Mac | Primitive::Hash) => {
                    rate_symmetric(name)
                }
                Some(Primitive::Kem | Primitive::KeyAgreement | Primitive::Pke) => {
                    rate_key_exchange(name, bits(asset))
                }
                _ => rate_signature(name, bits(asset)),
            };
            return Some(a(
                4,
                rating,
                "KMS signing keys back code, firmware and PKI: create ML-DSA-87 keys (LMS/XMSS for firmware), re-sign, then disable the classical key; give each key an owner.",
            ));
        }
        _ => {}
    }

    match asset.asset_type {
        AssetType::Certificate if name == "x509" => Some(a(
            1,
            (Severity::Low, "file found by the code scan; it is recorded again with its algorithms if a certificate scan covers it".into()),
            "Make sure `boab scan certs <dir>` covers this file's directory so its algorithms and expiry are recorded, then mark this entry `--status not_applicable`.",
        )),
        AssetType::Certificate => Some(assess_certificate(asset)),
        AssetType::Key => Some(a(
            4,
            rate_signature(name, bits(asset)),
            "Reissue the credential on approved algorithms and record an owner.",
        )),
        AssetType::LibraryDependency => Some(a(
            5,
            (Severity::Low, format!("cryptographic library {name} in use")),
            "Confirm the version in use supports ML-KEM-1024 and ML-DSA-87, upgrade if not, and configure the approved profile rather than defaults. Where no update exists, ask the vendor (ASD's \"Post-quantum questions to ask your vendors\"; `boab vendor search`).",
        )),
        AssetType::Algorithm => {
            let rec = "Application code: move key establishment to ML-KEM-1024 and signatures to ML-DSA-87 (CNSA 1.0 as an interim), starting with code that protects long-lived data.";
            if broken(asset) {
                return Some(a(5, (Severity::High, format!("{name} is classically broken today")), rec));
            }
            let asym = matches!(
                asset.primitive,
                Some(Primitive::Signature | Primitive::Kem | Primitive::KeyAgreement | Primitive::Pke)
            ) || matches!(asset.pqc_status, PqcStatus::Vulnerable | PqcStatus::Hybrid | PqcStatus::Resistant);
            if !asym {
                return None;
            }
            let kex = matches!(asset.primitive, Some(Primitive::Kem | Primitive::KeyAgreement))
                || (asset.primitive.is_none() && is_key_exchange_name(name));
            let (sev, issue) = if kex {
                rate_key_exchange(name, bits(asset))
            } else {
                rate_signature(name, bits(asset))
            };
            // Code references are pattern matches, so lower confidence than parsed config.
            Some(a(5, (sev.min(Severity::Medium), issue), rec))
        }
        AssetType::ProtocolEndpoint => Some(a(
            5,
            (Severity::Low, format!("{name}: protocol endpoint without TLS details")),
            "Re-scan with `boab scan tls host:port` to record the negotiated version, suite and group.",
        )),
    }
}

fn assess_tls(asset: &CryptoAsset) -> Assessment {
    let version = param_str(asset, "tls_version").unwrap_or("unknown");
    let suite = asset.algorithm_name.as_str();
    let group = asset
        .parameter_set
        .get("negotiated_group_codepoint")
        .and_then(Value::as_u64)
        .and_then(tls_group_name);
    let mut severity = Severity::Ok;
    let mut issues = Vec::new();
    match version {
        "TLSv1.3" => {}
        "TLSv1.2" => {
            severity = Severity::Medium;
            issues.push(
                "negotiated TLS 1.2: acceptable under CNSA 1.0 only where TLS 1.3 is not possible"
                    .to_string(),
            );
        }
        _ => {
            severity = Severity::High;
            issues.push(format!("negotiated {version}, below TLS 1.2"));
        }
    }
    // CNSA 1.0 and 2.0 both require AES-256 and SHA-384.
    if !(suite.contains("AES_256") && suite.contains("SHA384")) {
        severity = severity.max(Severity::Medium);
        issues.push(format!("suite {suite} is not AES-256 with SHA-384"));
    }
    let mut probe_note = false;
    match group {
        Some(g) => {
            let (s, issue) = rate_key_exchange(g, None);
            if s != Severity::Ok {
                // Boab's probe offers only x25519, secp256r1 and secp384r1, so a
                // classical result does not prove the server lacks PQC groups.
                let pq = g.to_ascii_lowercase().contains("mlkem") || g.contains("Kyber");
                probe_note = !pq;
                severity = severity.max(if pq { s } else { s.min(Severity::Medium) });
                issues.push(if pq {
                    issue
                } else {
                    format!("key exchange {g} is classical")
                });
            }
        }
        None => {
            severity = severity.max(Severity::Low);
            issues.push("key exchange group not recorded".into());
        }
    }
    let mut recommendation = "Move to TLS 1.3 with PQC key establishment (ML-KEM-1024; hybrids such as SecP384r1MLKEM1024 per RFC 10024) and TLS_AES_256_GCM_SHA384; remove weaker curves and deprecated DH; validate and document the change. If neither TLS 1.3 nor TLS 1.2 is possible, add the server to the mitigation plan.".to_string();
    if probe_note {
        recommendation.push_str(" Boab's probe offers classical groups only, so confirm PQ group support with a PQ-capable client (e.g. OpenSSL 3.5 `s_client -groups SecP384r1MLKEM1024`).");
    }
    Assessment {
        action: 2,
        severity,
        issue: if issues.is_empty() {
            "TLS 1.3, CNSA suite and CNSA 2.0 key exchange".into()
        } else {
            issues.join("; ")
        },
        recommendation,
        root: false,
    }
}

fn assess_tls_config(asset: &CryptoAsset) -> Assessment {
    let groups: Vec<&str> = asset
        .parameter_set
        .get("groups")
        .and_then(Value::as_array)
        .map(|g| g.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut severity;
    let mut issues = Vec::new();
    if groups
        .iter()
        .any(|g| rate_key_exchange(g, None).0 == Severity::Ok)
    {
        severity = Severity::Ok;
    } else if asset.pqc_status == PqcStatus::Hybrid {
        severity = Severity::Medium;
        issues.push(
            "post-quantum hybrid enabled but not at CNSA 2.0 level (SecP384r1MLKEM1024)"
                .to_string(),
        );
    } else {
        severity = Severity::High;
        issues.push("no post-quantum key exchange group configured".to_string());
    }
    if let Some(min) = param_str(asset, "min_protocol") {
        if ["sslv3", "tlsv1", "tlsv1.1"].contains(&min.to_ascii_lowercase().as_str()) {
            severity = Severity::High;
            issues.push(format!("MinProtocol {min} allows deprecated TLS versions"));
        }
    }
    Assessment {
        action: 5,
        severity,
        issue: if issues.is_empty() {
            "CNSA 2.0 key exchange group configured".into()
        } else {
            issues.join("; ")
        },
        recommendation: "Upgrade to a PQC-capable OpenSSL (3.5+) or enable the distribution's post-quantum crypto-policy, then set Groups to SecP384r1MLKEM1024 first and MinProtocol to TLSv1.2 or higher.".into(),
        root: false,
    }
}

fn assess_certificate(asset: &CryptoAsset) -> Assessment {
    let subject = param_str(asset, "subject").unwrap_or("");
    let root = !subject.is_empty() && param_str(asset, "issuer") == Some(subject);
    let (severity, mut issue) = if broken(asset) {
        (
            Severity::High,
            format!("{} is classically broken today", asset.algorithm_name),
        )
    } else {
        rate_signature(&asset.algorithm_name, bits(asset))
    };
    let expiry = asset
        .parameter_set
        .get("not_after_unix")
        .and_then(Value::as_i64);
    if let Some(t) = expiry.filter(|t| *t >= END_OF_2030_UNIX && severity > Severity::Ok) {
        if let Ok(dt) = OffsetDateTime::from_unix_timestamp(t) {
            issue.push_str(&format!(
                "; valid until {}, past the ASD 2030 completion milestone",
                dt.year()
            ));
        }
    }
    let (action, recommendation) = if root {
        (3, "Root of trust: stand up an ML-DSA-87 CA or root (or contract a provider who runs one); until then keep roots at RSA-3072+ or P-384 and plan the cross-over.")
    } else {
        (4, "Reissue on approved algorithms (RSA-3072+/P-384 now, ML-DSA-87 when your CA supports it), retire the old chain and record an owner.")
    };
    Assessment {
        action,
        severity,
        issue,
        recommendation: recommendation.into(),
        root,
    }
}

/// Human-readable report. `limit` caps listed items per action (0 = all).
pub fn render_text(report: &CheckReport, limit: usize) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "NSA post-quantum immediate actions check");
    let _ = writeln!(out, "Guidance:  {}", report.title);
    let _ = writeln!(out, "Target:    {}", report.target_profile);
    let _ = writeln!(
        out,
        "Systems:   {} registered, {} high value (mission-critical, essential or SOCI)",
        report.systems, report.high_value_systems
    );
    for action in &report.actions {
        let c = &action.counts;
        let _ = writeln!(
            out,
            "\n{}. {}    high {} | medium {} | low {} | ok {}",
            action.action, action.title, c.high, c.medium, c.low, c.ok
        );
        let _ = writeln!(out, "   {}", action.guidance);
        if action.action == 1 {
            for cov in &report.coverage {
                if cov.scans > 0 {
                    let _ = writeln!(out, "   [x] {:<24} {} scan(s)", cov.area, cov.scans);
                } else {
                    let _ = writeln!(out, "   [ ] {:<24} not scanned: {}", cov.area, cov.hint);
                }
            }
            if report.systems == 0 {
                let _ = writeln!(out, "   [ ] {:<24} none registered: boab system add --name \"Payments\" --criticality mission_critical", "Business systems");
            }
        }
        if action.action == 6 && action.items.is_empty() {
            let _ = writeln!(out, "   Mark assets that cannot be upgraded with `boab inventory edit <id> --difficulty hardware_locked` to build the triage list.");
        }
        let open: Vec<_> = action
            .items
            .iter()
            .filter(|i| i.severity > Severity::Ok)
            .collect();
        let shown = if limit == 0 {
            open.len()
        } else {
            limit.min(open.len())
        };
        for item in &open[..shown] {
            let hv = if item.high_value.is_empty() {
                String::new()
            } else {
                format!(" [high value: {}]", item.high_value.join(", "))
            };
            let _ = writeln!(out, "   {:<6} {}{}", item.severity.label(), item.asset, hv);
            let _ = writeln!(out, "          {}", item.issue);
            let _ = writeln!(out, "          -> {}", item.recommendation);
            let _ = writeln!(out, "          id {}", item.asset_id);
        }
        if open.len() > shown {
            let _ = writeln!(
                out,
                "   ... and {} more (use --limit 0 to show all)",
                open.len() - shown
            );
        }
    }
    let t = &report.totals;
    let _ = writeln!(
        out,
        "\nSummary: {} high, {} medium, {} low; {} asset(s) meet CNSA 2.0; {} migrated or accepted; {} symmetric asset(s) outside the advisory's scope.",
        t.high, t.medium, t.low, t.ok, report.accepted, report.not_in_scope
    );
    let _ = writeln!(out, "Source:  {}", report.source);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn asset(t: AssetType, name: &str, params: Value) -> CryptoAsset {
        let mut a = CryptoAsset::new(
            t,
            name.into(),
            name.into(),
            PqcStatus::Vulnerable,
            true,
            MigrationDifficulty::Medium,
        );
        a.parameter_set = params;
        a
    }

    #[test]
    fn signature_ratings_follow_cnsa() {
        assert_eq!(rate_signature("ML-DSA-87", None).0, Severity::Ok);
        assert_eq!(rate_signature("ML-DSA-65", None).0, Severity::Medium);
        assert_eq!(rate_signature("RSA", Some(2048)).0, Severity::High);
        assert_eq!(rate_signature("RSA", Some(3072)).0, Severity::Medium);
        assert_eq!(rate_signature("ECDSA-P256", Some(256)).0, Severity::High);
        assert_eq!(rate_signature("ECDSA-P384", Some(384)).0, Severity::Medium);
        assert_eq!(
            rate_signature("ecdsa-with-SHA384", Some(384)).0,
            Severity::Medium
        );
        assert_eq!(rate_signature("Ed25519", Some(256)).0, Severity::High);
        assert_eq!(rate_signature("DSA", Some(2048)).0, Severity::High);
        assert_eq!(rate_signature("LMS", None).0, Severity::Ok);
        assert_eq!(
            rate_signature("ECDSA-secp256k1", Some(256)).0,
            Severity::High
        );
        assert_eq!(rate_signature("BLS12-381", None).0, Severity::High);
        assert_eq!(rate_symmetric("SHA3-384").0, Severity::Low);
        assert_eq!(rate_symmetric("AES-256-GCM").0, Severity::Ok);
    }

    #[test]
    fn key_exchange_ratings_follow_cnsa() {
        assert_eq!(
            rate_key_exchange("SecP384r1MLKEM1024", None).0,
            Severity::Ok
        );
        assert_eq!(rate_key_exchange("ML-KEM-1024", None).0, Severity::Ok);
        assert_eq!(
            rate_key_exchange("X25519MLKEM768", None).0,
            Severity::Medium
        );
        assert_eq!(
            rate_key_exchange("sntrup761x25519", None).0,
            Severity::Medium
        );
        assert_eq!(
            rate_key_exchange("ECDH-P384", Some(384)).0,
            Severity::Medium
        );
        assert_eq!(rate_key_exchange("X25519", Some(256)).0, Severity::High);
        assert_eq!(rate_key_exchange("secp256r1", None).0, Severity::High);
        assert_eq!(rate_key_exchange("DH-SHA-1", Some(2048)).0, Severity::High);
        assert_eq!(rate_key_exchange("DH", Some(4096)).0, Severity::Medium);
        assert_eq!(rate_key_exchange("ffdhe2048", None).0, Severity::High);
    }

    #[test]
    fn tls_endpoint_maps_to_action_two() {
        let a = asset(
            AssetType::ProtocolEndpoint,
            "TLS13_AES_128_GCM_SHA256",
            json!({"tls_version":"TLSv1.2","negotiated_group_codepoint":29}),
        );
        let r = assess(&a).unwrap();
        assert_eq!((r.action, r.severity), (2, Severity::Medium));
        let old = asset(
            AssetType::ProtocolEndpoint,
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            json!({"tls_version":"TLSv1.1","negotiated_group_codepoint":29}),
        );
        assert_eq!(assess(&old).unwrap().severity, Severity::High);
        assert!(r.recommendation.contains("classical groups only"));

        let good = asset(
            AssetType::ProtocolEndpoint,
            "TLS13_AES_256_GCM_SHA384",
            json!({"tls_version":"TLSv1.3","negotiated_group_codepoint":0x11ED}),
        );
        assert_eq!(assess(&good).unwrap().severity, Severity::Ok);
    }

    #[test]
    fn self_signed_certificate_is_a_root_of_trust() {
        let a = asset(
            AssetType::Certificate,
            "sha256WithRSAEncryption",
            json!({"subject":"CN=Root","issuer":"CN=Root","key_size_bits":2048,"not_after_unix":2_000_000_000i64}),
        );
        let r = assess(&a).unwrap();
        assert_eq!((r.action, r.severity, r.root), (3, Severity::High, true));
        assert!(r.issue.contains("past the ASD 2030"));
    }

    #[test]
    fn hardware_locked_assets_move_to_triage_and_accepted_are_skipped() {
        let mut locked = asset(AssetType::Key, "RSA", json!({"key_size_bits":2048}));
        locked.migration_difficulty = MigrationDifficulty::HardwareLocked;
        let mut done = asset(AssetType::Key, "RSA", json!({"key_size_bits":2048}));
        done.migration_status = MigrationStatus::Migrated;
        let sym = {
            let mut s = asset(AssetType::Algorithm, "AES-256-GCM", json!({}));
            s.pqc_status = PqcStatus::SymmetricOk;
            s.primitive = Some(Primitive::BlockCipher);
            s
        };
        let r = check(&[locked, done, sym], &[], &[], OffsetDateTime::now_utc());
        assert_eq!(r.actions[5].counts.high, 1);
        assert_eq!(r.accepted, 1);
        assert_eq!(r.not_in_scope, 1);
        assert_eq!(r.worst(), Severity::High);
    }

    #[test]
    fn code_findings_are_capped_at_medium_unless_broken() {
        let mut ecdh = asset(AssetType::Algorithm, "X25519", json!({}));
        ecdh.primitive = Some(Primitive::KeyAgreement);
        assert_eq!(assess(&ecdh).unwrap().severity, Severity::Medium);
        let md5 = asset(AssetType::Algorithm, "MD5", json!({}));
        assert_eq!(assess(&md5).unwrap().severity, Severity::High);
    }
}
