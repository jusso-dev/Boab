//! Guidance profiles: map the inventory onto published government PQC guidance.
//!
//! Supported profiles:
//! - `nsa-pqc-2026`: NSA Cybersecurity Advisory PP-26-4956, "Immediate Actions
//!   to Push Toward Post-Quantum" (December 2026), aligned to CNSA 2.0 with
//!   CNSA 1.0 as the interim floor.
//! - `asd-pqc`: Australian Signals Directorate (ASD) Information Security Manual
//!   (ISM) *Guidelines for Cryptography* and the LATICE transition framework
//!   (2026 plan, 2028 implementation, end of 2030 traditional asymmetric
//!   cessation).
//! - `nist-ir-8547`: NIST IR 8547 *Transition to Post-Quantum Cryptography
//!   Standards* (2030 deprecation, 2035 disallowance) with FIPS 203, 204, 205
//!   and SP 800-208.
//!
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
pub const ASD_PQC: &str = "asd-pqc";
pub const NIST_IR_8547: &str = "nist-ir-8547";

pub const SOURCE_URL: &str = "https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF";
pub const ASD_ISM_CRYPTO_URL: &str = "https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism/cyber-security-guidelines/guidelines-cryptography";
pub const ASD_PLANNING_PQC_URL: &str = "https://www.cyber.gov.au/resources-business-and-government/governance-and-user-education/governance/planning-post-quantum-cryptography";
pub const ASD_VENDOR_QUESTIONS_URL: &str =
    "https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors";
pub const NIST_IR_8547_URL: &str = "https://csrc.nist.gov/pubs/ir/8547/ipd";
pub const NIST_FIPS_203_URL: &str = "https://csrc.nist.gov/pubs/fips/203/final";
pub const NIST_FIPS_204_URL: &str = "https://csrc.nist.gov/pubs/fips/204/final";
pub const NIST_FIPS_205_URL: &str = "https://csrc.nist.gov/pubs/fips/205/final";
pub const NIST_SP_800_208_URL: &str = "https://csrc.nist.gov/pubs/sp/800/208/final";

/// 2031-01-01T00:00:00Z: anything valid past this outlives the 2030 milestone.
const END_OF_2030_UNIX: i64 = 1_924_992_000;
/// 2036-01-01T00:00:00Z: anything valid past this outlives the NIST 2035 disallowance milestone.
const END_OF_2035_UNIX: i64 = 2_082_758_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuidanceProfile {
    NsaPqc2026,
    AsdPqc,
    NistIr8547,
}

impl GuidanceProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NsaPqc2026 => NSA_PQC_2026,
            Self::AsdPqc => ASD_PQC,
            Self::NistIr8547 => NIST_IR_8547,
        }
    }

    pub fn parse(name: &str) -> Result<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "nsa-pqc-2026" | "nsa" | "pp-26-4956" => Ok(Self::NsaPqc2026),
            "asd-pqc" | "asd" | "asd-ism" | "acsc" | "latice" => Ok(Self::AsdPqc),
            "nist-ir-8547" | "nist" | "nist-pqc" | "ir-8547" => Ok(Self::NistIr8547),
            other => bail!(
                "unknown guidance profile: {other} (available: nsa-pqc-2026, asd-pqc, nist-ir-8547)"
            ),
        }
    }

    pub fn heading(self) -> &'static str {
        match self {
            Self::NsaPqc2026 => "NSA post-quantum immediate actions check",
            Self::AsdPqc => "ASD post-quantum cryptography readiness check",
            Self::NistIr8547 => "NIST IR 8547 post-quantum transition check",
        }
    }

    fn title(self) -> &'static str {
        match self {
            Self::NsaPqc2026 => {
                "NSA CSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (December 2026)"
            }
            Self::AsdPqc => {
                "ASD ISM Guidelines for Cryptography & LATICE PQC Transition (2026/2028/2030)"
            }
            Self::NistIr8547 => {
                "NIST IR 8547: Transition to Post-Quantum Cryptography Standards (2030/2035)"
            }
        }
    }

    fn target_profile(self) -> &'static str {
        match self {
            Self::NsaPqc2026 => {
                "CNSA 2.0: ML-KEM-1024, ML-DSA-87, LMS/XMSS (firmware), AES-256, SHA-384/512"
            }
            Self::AsdPqc => {
                "ASD ISM (ISM-1917 / ISM-1991 / ISM-1995 / ISM-1769): ML-KEM-1024 (ML-KEM-768 interim to 2030), ML-DSA-87 (ML-DSA-65 interim to 2030), SLH-DSA, AES-256, SHA-384/512; cease traditional asymmetric crypto by end of 2030"
            }
            Self::NistIr8547 => {
                "NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), SP 800-208 (LMS/XMSS); deprecate quantum-vulnerable public-key crypto after 2030, disallow after 2035"
            }
        }
    }

    fn summary_target_label(self) -> &'static str {
        match self {
            Self::NsaPqc2026 => "CNSA 2.0",
            Self::AsdPqc => "ASD PQC guidance",
            Self::NistIr8547 => "NIST IR 8547",
        }
    }

    fn actions(self) -> &'static [(&'static str, &'static str); 6] {
        match self {
            Self::NsaPqc2026 => &ACTIONS,
            Self::AsdPqc => &ASD_ACTIONS,
            Self::NistIr8547 => &NIST_ACTIONS,
        }
    }

    fn sources(self) -> Vec<GuidanceSource> {
        match self {
            Self::NsaPqc2026 => vec![
                GuidanceSource {
                    title: "NSA CSA PP-26-4956: Immediate Actions to Push Toward Post-Quantum (December 2026)",
                    url: SOURCE_URL,
                },
                GuidanceSource {
                    title: "ASD, CISA, NSA: Post-quantum questions to ask your vendors",
                    url: ASD_VENDOR_QUESTIONS_URL,
                },
            ],
            Self::AsdPqc => vec![
                GuidanceSource {
                    title: "ASD Information Security Manual (ISM): Guidelines for Cryptography",
                    url: ASD_ISM_CRYPTO_URL,
                },
                GuidanceSource {
                    title: "ASD: Planning for post-quantum cryptography (LATICE framework)",
                    url: ASD_PLANNING_PQC_URL,
                },
                GuidanceSource {
                    title: "ASD, CISA, NSA: Post-quantum questions to ask your vendors",
                    url: ASD_VENDOR_QUESTIONS_URL,
                },
                GuidanceSource {
                    title: "NIST FIPS 203 (ML-KEM)",
                    url: NIST_FIPS_203_URL,
                },
                GuidanceSource {
                    title: "NIST FIPS 204 (ML-DSA)",
                    url: NIST_FIPS_204_URL,
                },
                GuidanceSource {
                    title: "NIST FIPS 205 (SLH-DSA)",
                    url: NIST_FIPS_205_URL,
                },
            ],
            Self::NistIr8547 => vec![
                GuidanceSource {
                    title: "NIST IR 8547: Transition to Post-Quantum Cryptography Standards",
                    url: NIST_IR_8547_URL,
                },
                GuidanceSource {
                    title: "NIST FIPS 203: Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)",
                    url: NIST_FIPS_203_URL,
                },
                GuidanceSource {
                    title: "NIST FIPS 204: Module-Lattice-Based Digital Signature Standard (ML-DSA)",
                    url: NIST_FIPS_204_URL,
                },
                GuidanceSource {
                    title: "NIST FIPS 205: Stateless Hash-Based Digital Signature Standard (SLH-DSA)",
                    url: NIST_FIPS_205_URL,
                },
                GuidanceSource {
                    title: "NIST SP 800-208: Stateful Hash-Based Signature Schemes (LMS/XMSS)",
                    url: NIST_SP_800_208_URL,
                },
            ],
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct GuidanceSource {
    pub title: &'static str,
    pub url: &'static str,
}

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

/// The NSA advisory's six actions, in its order ("quick wins with the broadest reach first").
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

/// ASD ISM & LATICE framework actions aligned to the 2026/2028/2030 milestones.
pub const ASD_ACTIONS: [(&str, &str); 6] = [
    (
        "Locate: build and maintain the cryptographic inventory",
        "Discover TLS endpoints, certificates, SSH/OpenSSL configs, KMS keys and source code across all systems; register mission-critical, essential and SOCI assets to support the 2026 transition plan.",
    ),
    (
        "Assess: move TLS services to TLS 1.3 with ASD-approved PQC or hybrid key exchange",
        "Adopt TLS 1.3 with ML-KEM-768/1024 or PQ/T hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024) and AES-256 where supported; retire TLS below 1.2 and weak DH immediately.",
    ),
    (
        "Triage: prepare PQC Certificate Authorities and roots of trust for 2030",
        "Plan replacement of classical root CAs and trust anchors so no traditional asymmetric root outlives the end of 2030; prepare ML-DSA-65/87 or SLH-DSA issuing hierarchies.",
    ),
    (
        "Implement: replace certificates, keystores, SSH host keys and signing keys",
        "Eliminate classically broken and expired credentials immediately; schedule migration of RSA, ECDSA and EdDSA keys to FIPS 204 ML-DSA-65/87 or FIPS 205 SLH-DSA by end of 2030.",
    ),
    (
        "Implement: upgrade libraries, host policies and application cryptography",
        "Enable PQC-capable TLS/SSH/OpenSSL builds and crypto-policies, prioritise internet-facing and harvest-now-decrypt-later workloads, and remove classically broken primitives in code.",
    ),
    (
        "Communicate and contain: triage hardware-locked systems and engage vendors",
        "Document non-upgradable systems in a risk-managed transition plan, isolate legacy cryptographic paths, and ask vendors for ASD-aligned PQC roadmaps (`boab vendor search`).",
    ),
];

/// NIST IR 8547 transition actions aligned to the 2030 deprecation and 2035 disallowance milestones.
pub const NIST_ACTIONS: [(&str, &str); 6] = [
    (
        "Inventory cryptographic assets and discovery coverage",
        "Catalog all public-key algorithms (RSA, ECDSA, EdDSA, DH, ECDH), certificates, protocols, libraries and signing keys to plan migration before 2030 deprecation.",
    ),
    (
        "Transition TLS and network protocols to FIPS 203 ML-KEM",
        "Enable TLS 1.3 with FIPS 203 ML-KEM or PQ/T hybrids (X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024); remove TLS below 1.2 and weak DH immediately.",
    ),
    (
        "Establish FIPS 204/205 post-quantum Certificate Authorities and roots of trust",
        "Prepare ML-DSA or SLH-DSA Certificate Authorities and roots of trust before classical roots expire or cross the 2030 deprecation and 2035 disallowance boundaries.",
    ),
    (
        "Replace quantum-vulnerable certificates, keystores and signing keys",
        "Retire disallowed algorithms (DSA, RSA below 2048, SHA-1, expired certificates) now; migrate RSA-2048+, ECDSA and EdDSA to FIPS 204 ML-DSA, FIPS 205 SLH-DSA, or SP 800-208 LMS/XMSS.",
    ),
    (
        "Upgrade software libraries, SSH, OpenSSL and application code to FIPS 203/204/205",
        "Update libraries and host configurations to finalised FIPS 203/204/205 standards (replacing pre-standard drafts) and prioritise long-lived confidential data.",
    ),
    (
        "Contain hardware-locked systems and plan refresh before 2035 disallowance",
        "Record non-upgradable assets with compensating network controls and hardware refresh schedules so no quantum-vulnerable public-key system remains exposed past 2035.",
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
    /// Applicable published control or standard identifiers (e.g. ASD ISM-1917, NIST FIPS 203).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub controls: Vec<String>,
    /// Files and lines, for assets found in source code.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locations: Vec<String>,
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
    pub sources: Vec<GuidanceSource>,
    pub target_profile: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system: Option<String>,
    pub systems: usize,
    pub high_value_systems: usize,
    pub coverage: Vec<Coverage>,
    pub actions: Vec<ActionResult>,
    pub totals: Counts,
    /// Assets the user marked migrated or not applicable.
    pub accepted: usize,
    /// Symmetric primitives outside the profile's asymmetric migration scope.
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
    GuidanceProfile::parse(name).map(GuidanceProfile::as_str)
}

/// Assess the inventory against the default NSA PQC immediate actions profile.
pub fn check(
    inventory: &[CryptoAsset],
    systems: &[System],
    scans: &[ScanSummary],
    today: OffsetDateTime,
) -> CheckReport {
    check_with_profile(
        GuidanceProfile::NsaPqc2026,
        inventory,
        systems,
        scans,
        today,
    )
}

/// Assess the inventory against a selected published PQC guidance profile.
pub fn check_with_profile(
    profile: GuidanceProfile,
    inventory: &[CryptoAsset],
    systems: &[System],
    scans: &[ScanSummary],
    today: OffsetDateTime,
) -> CheckReport {
    check_with_profile_and_weights(
        profile,
        inventory,
        systems,
        scans,
        today,
        &crate::config::ScoringConfig::default(),
    )
}

/// Say where in the code each item is, from the scans in the workspace.
pub(crate) fn add_locations(
    report: &mut CheckReport,
    ws: &crate::workspace::Workspace,
) -> anyhow::Result<()> {
    let places = crate::code_places::find(ws)?;
    for item in report.actions.iter_mut().flat_map(|a| &mut a.items) {
        if let Some(found) = places.get(&item.asset_id) {
            item.locations = found.iter().map(ToString::to_string).collect();
        }
    }
    Ok(())
}

/// Assess the inventory against a selected guidance profile using custom scoring weights.
pub fn check_with_profile_and_weights(
    profile: GuidanceProfile,
    inventory: &[CryptoAsset],
    systems: &[System],
    scans: &[ScanSummary],
    today: OffsetDateTime,
    weights: &crate::config::ScoringConfig,
) -> CheckReport {
    let mut actions: Vec<ActionResult> = profile
        .actions()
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
        let Some(mut a) = assess_for_profile(profile, asset, today) else {
            not_in_scope += 1;
            continue;
        };
        if asset.migration_difficulty == MigrationDifficulty::HardwareLocked
            && a.severity >= Severity::Medium
        {
            a.action = 6;
            a.recommendation = match profile {
                GuidanceProfile::NsaPqc2026 => "Cannot be upgraded now: add it to the mitigation plan (product, algorithm, mission criticality, POA&M or hardware refresh), move to CNSA 1.0 as an interim if possible, segment it or restrict its traffic path, and watch for its legacy crypto with live traffic detection.".into(),
                GuidanceProfile::AsdPqc => "Cannot be upgraded now: document it in the ASD 2026/2028/2030 transition risk register, isolate or proxy its network path behind a PQC-capable gateway, and record a vendor roadmap or hardware refresh milestone.".into(),
                GuidanceProfile::NistIr8547 => "Cannot be upgraded now: add compensating network controls and schedule hardware replacement before the NIST IR 8547 2030 deprecation and 2035 disallowance milestones.".into(),
            };
        }
        let system = asset
            .system_id
            .and_then(|id| systems.iter().find(|s| s.id == id));
        let score = scoring::score_asset_with_weights(asset, system, today, weights);
        let item = CheckItem {
            severity: a.severity,
            asset_id: asset.id,
            asset: asset.name.clone(),
            algorithm: asset.algorithm_name.clone(),
            system: system.map(|s| s.name.clone()),
            issue: a.issue,
            recommendation: a.recommendation,
            high_value: high_value_reasons(asset, system, a.root, today),
            controls: controls_for_item(profile, a.action, asset),
            locations: Vec::new(),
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

    let sources = profile.sources();
    let primary_source = sources.first().map(|s| s.url).unwrap_or(SOURCE_URL);

    CheckReport {
        guidance: profile.as_str(),
        title: profile.title(),
        source: primary_source,
        sources,
        target_profile: profile.target_profile(),
        system: None,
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
            area: "SSH, OpenSSL and VPN config",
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
        if n.contains("dilithium") {
            return (
                Medium,
                format!(
                    "{name} is pre-standard Dilithium; CNSA 2.0 requires finalised FIPS 204 ML-DSA-87"
                ),
            );
        }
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
    if n.contains("ecdsa")
        || n == "ec"
        || n.contains("secp")
        || n.contains("sm2")
        || n.contains("brainpool")
    {
        let curve = bits.or_else(|| {
            [521u64, 384, 256, 224, 192]
                .into_iter()
                .find(|b| n.contains(&format!("p{b}")) || n.contains(&format!("p-{b}")))
        });
        return match curve {
            _ if n.contains("k1")
                || n.contains("256k")
                || n.contains("sm2")
                || n.contains("brainpool") =>
            {
                (High, format!("{name} uses a curve outside CNSA"))
            }
            Some(384 | 521) => (
                Medium,
                format!("{name} meets CNSA 1.0 only; quantum-vulnerable"),
            ),
            Some(b) => (
                High,
                format!("{name} uses P-{b}, below the CNSA minimum of P-384"),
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

/// (severity, issue) for a key establishment algorithm or TLS/SSH group against CNSA 2.0.
/// `DH` or `Diffie-Hellman` on its own, as code usually has it: the size is
/// unknown, which is not the same as too small.
fn unsized_name(name: &str) -> bool {
    !name.bytes().any(|b| b.is_ascii_digit())
}

pub fn rate_key_exchange(name: &str, bits: Option<u64>) -> (Severity, String) {
    use Severity::*;
    let n = norm(name).replace('-', "");
    let n = n.as_str();
    let is_draft = n.contains("kyber") || n.contains("sntrup");
    let is_final_mlkem = n.contains("mlkem");
    let is_hybrid = n.contains("x25519")
        || n.contains("25519")
        || n.contains("secp")
        || n.contains("p256")
        || n.contains("p384")
        || n.contains("xwing");
    if is_final_mlkem || is_draft || n.contains("xwing") {
        if is_draft {
            return (
                Medium,
                format!(
                    "{name} uses a pre-standard PQ draft; CNSA 2.0 requires finalised FIPS 203 ML-KEM-1024"
                ),
            );
        }
        let p384 = n.contains("384") || !(n.contains("25519") || n.contains("256"));
        return if n.contains("1024") && p384 {
            (Ok, format!("{name} meets CNSA 2.0"))
        } else if is_hybrid {
            (
                Medium,
                format!(
                    "{name} is post-quantum hybrid but not CNSA 2.0 (SecP384r1MLKEM1024 or ML-KEM-1024)"
                ),
            )
        } else {
            (
                Medium,
                format!("{name} is post-quantum but below CNSA 2.0 (ML-KEM-1024)"),
            )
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
            None if unsized_name(n) => (
                Medium,
                format!("{name}: group size not recorded; CNSA 1.0 requires 3072 bits or more, and it is quantum-vulnerable"),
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

fn rate_signature_for_profile(
    profile: GuidanceProfile,
    name: &str,
    bits: Option<u64>,
) -> (Severity, String) {
    match profile {
        GuidanceProfile::NsaPqc2026 => rate_signature(name, bits),
        GuidanceProfile::AsdPqc => rate_signature_asd(name, bits),
        GuidanceProfile::NistIr8547 => rate_signature_nist(name, bits),
    }
}

fn rate_key_exchange_for_profile(
    profile: GuidanceProfile,
    name: &str,
    bits: Option<u64>,
) -> (Severity, String) {
    match profile {
        GuidanceProfile::NsaPqc2026 => rate_key_exchange(name, bits),
        GuidanceProfile::AsdPqc => rate_key_exchange_asd(name, bits),
        GuidanceProfile::NistIr8547 => rate_key_exchange_nist(name, bits),
    }
}

fn rate_symmetric_for_profile(profile: GuidanceProfile, name: &str) -> (Severity, String) {
    match profile {
        GuidanceProfile::NsaPqc2026 => rate_symmetric(name),
        GuidanceProfile::AsdPqc => rate_symmetric_asd(name),
        GuidanceProfile::NistIr8547 => rate_symmetric_nist(name),
    }
}

fn rate_signature_asd(name: &str, bits: Option<u64>) -> (Severity, String) {
    use Severity::*;
    let n = norm(name);
    let n = n.as_str();
    if n.contains("ml-dsa-87") || n.contains("mldsa87") {
        return (
            Ok,
            format!("{name} meets ASD ISM-1991 and ISM-1917 post-quantum signature guidance"),
        );
    }
    if n.contains("ml-dsa-65") || n.contains("mldsa65") {
        return (
            Ok,
            format!("{name} is approved under ASD ISM-1991 today (prefer ML-DSA-87 for post-2030 longevity)"),
        );
    }
    if n.contains("ml-dsa-44") || n.contains("mldsa44") {
        return (
            Low,
            format!(
                "{name} is FIPS 204 Category 2; ASD recommends ML-DSA-65 or ML-DSA-87 for high-value systems"
            ),
        );
    }
    if n.contains("ml-dsa") || n.contains("mldsa") {
        return (
            Low,
            "ML-DSA parameter set not recorded; confirm ML-DSA-65 or ML-DSA-87 under ASD ISM"
                .into(),
        );
    }
    if n.contains("slh-dsa") || n.contains("slhdsa") {
        return (
            Ok,
            format!("{name} (FIPS 205) meets ASD ISM post-quantum guidance"),
        );
    }
    if n.starts_with("lms") || n.starts_with("hss") || n.contains("xmss") {
        return (
            Ok,
            "LMS/XMSS (SP 800-208) is approved for stateful software and firmware signing".into(),
        );
    }
    if n.contains("dilithium") || n.contains("sphincs") {
        return (
            Medium,
            format!("{name} is a pre-standard draft; upgrade to finalised FIPS 204 ML-DSA or FIPS 205 SLH-DSA"),
        );
    }
    if n.contains("falcon") || n.contains("fn-dsa") {
        return (
            Low,
            format!("{name} is not yet finalised as a FIPS standard; prefer FIPS 204 ML-DSA-65/87"),
        );
    }
    if n.contains("dsa") && !n.contains("ecdsa") && !n.contains("eddsa") {
        return (
            High,
            format!("{name} (DSA) is not an ASD-approved cryptographic algorithm"),
        );
    }
    if n.contains("ed25519") || n.contains("ed448") || n.contains("eddsa") {
        return (
            Medium,
            format!(
                "{name} is quantum-vulnerable; ASD ISM requires ceasing traditional asymmetric crypto by end of 2030"
            ),
        );
    }
    if n.contains("ecdsa")
        || n == "ec"
        || n.contains("secp")
        || n.contains("sm2")
        || n.contains("brainpool")
    {
        if n.contains("k1") || n.contains("256k") || n.contains("sm2") || n.contains("brainpool") {
            return (
                High,
                format!("{name} uses a curve outside ASD-Approved Cryptographic Algorithms (AACA)"),
            );
        }
        let curve = bits.or_else(|| {
            [521u64, 384, 256, 224, 192]
                .into_iter()
                .find(|b| n.contains(&format!("p{b}")) || n.contains(&format!("p-{b}")))
        });
        return match curve {
            Some(b) if b < 256 => (
                High,
                format!("{name} (P-{b}) is below ASD ISM minimum classical curve strength (P-256)"),
            ),
            Some(b) => (
                Medium,
                format!(
                    "{name} (P-{b}) is classically approved today but quantum-vulnerable; cease by end of 2030"
                ),
            ),
            None => (
                Medium,
                format!("{name} is quantum-vulnerable; cease traditional asymmetric crypto by end of 2030"),
            ),
        };
    }
    if n.contains("rsa") {
        return match bits {
            Some(b) if b < 2048 => (
                High,
                format!("RSA-{b} is below the ASD ISM minimum classical key size of 2048 bits"),
            ),
            Some(b) => (
                Medium,
                format!(
                    "RSA-{b} is classically approved today but quantum-vulnerable; cease by end of 2030"
                ),
            ),
            None => (
                Medium,
                format!("{name} is quantum-vulnerable; verify key size >= 2048 now and cease by end of 2030"),
            ),
        };
    }
    (
        Low,
        format!("{name}: could not classify against ASD ISM; review manually"),
    )
}

fn rate_key_exchange_asd(name: &str, bits: Option<u64>) -> (Severity, String) {
    use Severity::*;
    let n = norm(name).replace('-', "");
    let n = n.as_str();
    if n.contains("mlkem1024") {
        return (
            Ok,
            format!(
                "{name} meets ASD ISM-1995 and ISM-1917 post-quantum key establishment guidance"
            ),
        );
    }
    if n.contains("mlkem768") {
        return (
            Ok,
            format!("{name} is approved under ASD ISM-1995 today (prefer ML-KEM-1024 for post-2030 longevity)"),
        );
    }
    if n.contains("mlkem512") {
        return (
            Low,
            format!("{name} is FIPS 203 Category 1; ASD recommends ML-KEM-768 or ML-KEM-1024"),
        );
    }
    if n.contains("mlkem") {
        return (
            Low,
            "ML-KEM parameter set not recorded; confirm ML-KEM-768 or ML-KEM-1024 under ASD ISM"
                .into(),
        );
    }
    if n.contains("xwing") {
        return (
            Ok,
            format!("{name} provides ML-KEM-768 hybrid key establishment"),
        );
    }
    if n.contains("kyber") || n.contains("sntrup") {
        return (
            Medium,
            format!("{name} is a pre-standard PQ draft; upgrade to finalised FIPS 203 ML-KEM-768 or ML-KEM-1024"),
        );
    }
    if n.contains("ffdhe") || n.starts_with("dh") || n.contains("diffiehellman") {
        let size = bits.or_else(|| n.trim_start_matches("ffdhe").parse().ok());
        return match size {
            Some(b) if b >= 2048 && !n.contains("sha1") => (
                Medium,
                format!(
                    "{name} ({b}-bit) is quantum-vulnerable; migrate to ML-KEM hybrid by end of 2030"
                ),
            ),
            None if unsized_name(n) => (
                Medium,
                format!("{name}: group size not recorded; ASD ISM requires 2048 bits or more, and it is quantum-vulnerable"),
            ),
            _ => (
                High,
                format!("{name} is a weak Diffie-Hellman group (below 2048 bits or SHA-1)"),
            ),
        };
    }
    if n.contains("rsa") {
        return match bits {
            Some(b) if b < 2048 => (
                High,
                format!("RSA-{b} key transport is below ASD ISM minimum 2048 bits"),
            ),
            _ => (
                Medium,
                format!(
                    "{name} key transport is quantum-vulnerable; migrate to ML-KEM by end of 2030"
                ),
            ),
        };
    }
    if n.contains("25519")
        || n.contains("448")
        || n.contains("256")
        || n.contains("384")
        || n.contains("521")
        || n.contains("ecdh")
    {
        return (
            Medium,
            format!(
                "{name} is quantum-vulnerable; transition to ML-KEM-768/1024 hybrid by end of 2030"
            ),
        );
    }
    (
        Low,
        format!("{name}: could not classify against ASD ISM; review manually"),
    )
}

fn rate_symmetric_asd(name: &str) -> (Severity, String) {
    let n = norm(name);
    if [
        "aes-256", "aes256", "chacha20", "sha-256", "sha256", "sha-384", "sha384", "sha-512",
        "sha512", "sha3-256", "sha3-384", "sha3-512",
    ]
    .iter()
    .any(|k| n.contains(k))
    {
        (
            Severity::Ok,
            format!("{name} meets ASD ISM symmetric guidance"),
        )
    } else if n.contains("aes-128") || n.contains("aes128") || n.contains("aes-192") {
        (
            Severity::Low,
            format!("{name} is acceptable today; ASD ISM-1769 does not approve AES-128 or AES-192 beyond 2030 (migrate to AES-256)"),
        )
    } else {
        (
            Severity::Low,
            format!("{name}: review symmetric strength against ASD ISM (AES-256, SHA-256/384/512)"),
        )
    }
}

fn rate_signature_nist(name: &str, bits: Option<u64>) -> (Severity, String) {
    use Severity::*;
    let n = norm(name);
    let n = n.as_str();
    if n.contains("ml-dsa") || n.contains("mldsa") {
        return (
            Ok,
            format!("{name} meets NIST FIPS 204 / IR 8547 post-quantum signature guidance"),
        );
    }
    if n.contains("slh-dsa") || n.contains("slhdsa") {
        return (
            Ok,
            format!("{name} meets NIST FIPS 205 / IR 8547 post-quantum signature guidance"),
        );
    }
    if n.starts_with("lms") || n.starts_with("hss") || n.contains("xmss") {
        return (
            Ok,
            "LMS/XMSS meets NIST SP 800-208 for stateful software and firmware signing".into(),
        );
    }
    if n.contains("dilithium") || n.contains("sphincs") {
        return (
            Medium,
            format!("{name} is a pre-standard draft; migrate to finalised FIPS 204 ML-DSA or FIPS 205 SLH-DSA"),
        );
    }
    if n.contains("falcon") || n.contains("fn-dsa") {
        return (
            Low,
            format!("{name} (draft FIPS 206) is not yet finalised; prefer FIPS 204 ML-DSA or FIPS 205 SLH-DSA"),
        );
    }
    if n.contains("dsa") && !n.contains("ecdsa") && !n.contains("eddsa") {
        return (
            High,
            format!("{name} (DSA) is disallowed by NIST SP 800-131A / IR 8547"),
        );
    }
    if n.contains("ed25519") || n.contains("ed448") || n.contains("eddsa") {
        return (
            Medium,
            format!("{name} is quantum-vulnerable; NIST IR 8547 deprecates EdDSA after 2030 and disallows it after 2035"),
        );
    }
    if n.contains("ecdsa")
        || n == "ec"
        || n.contains("secp")
        || n.contains("sm2")
        || n.contains("brainpool")
    {
        if n.contains("k1") || n.contains("256k") || n.contains("sm2") || n.contains("brainpool") {
            return (High, format!("{name} uses a curve outside NIST FIPS 186-5"));
        }
        let curve = bits.or_else(|| {
            [521u64, 384, 256, 224, 192]
                .into_iter()
                .find(|b| n.contains(&format!("p{b}")) || n.contains(&format!("p-{b}")))
        });
        return match curve {
            Some(b) if b < 224 => (
                High,
                format!("{name} (P-{b}) is disallowed by NIST SP 800-131A"),
            ),
            Some(b) => (
                Medium,
                format!("{name} (P-{b}) is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
            ),
            None => (
                Medium,
                format!("{name} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
            ),
        };
    }
    if n.contains("rsa") {
        return match bits {
            Some(b) if b < 2048 => (
                High,
                format!("RSA-{b} is disallowed by NIST SP 800-131A (minimum 2048 bits)"),
            ),
            Some(b) => (
                Medium,
                format!("RSA-{b} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
            ),
            None => (
                Medium,
                format!("{name} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
            ),
        };
    }
    (
        Low,
        format!("{name}: could not classify against NIST IR 8547; review manually"),
    )
}

fn rate_key_exchange_nist(name: &str, bits: Option<u64>) -> (Severity, String) {
    use Severity::*;
    let n = norm(name).replace('-', "");
    let n = n.as_str();
    if n.contains("mlkem") || n.contains("xwing") {
        return (
            Ok,
            format!("{name} meets NIST FIPS 203 / IR 8547 post-quantum key establishment guidance"),
        );
    }
    if n.contains("kyber") || n.contains("sntrup") {
        return (
            Medium,
            format!("{name} is a pre-standard PQ draft; migrate to finalised FIPS 203 ML-KEM"),
        );
    }
    if n.contains("ffdhe") || n.starts_with("dh") || n.contains("diffiehellman") {
        let size = bits.or_else(|| n.trim_start_matches("ffdhe").parse().ok());
        return match size {
            Some(b) if b >= 2048 && !n.contains("sha1") => (
                Medium,
                format!("{name} ({b}-bit) is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
            ),
            None if unsized_name(n) => (
                Medium,
                format!("{name}: group size not recorded; NIST SP 800-131A requires 2048 bits or more, and it is quantum-vulnerable"),
            ),
            _ => (
                High,
                format!("{name} is disallowed by NIST SP 800-131A (below 2048 bits or SHA-1)"),
            ),
        };
    }
    if n.contains("rsa") {
        return match bits {
            Some(b) if b < 2048 => (
                High,
                format!("RSA-{b} key transport is disallowed by NIST SP 800-131A"),
            ),
            _ => (
                Medium,
                format!("{name} key transport is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
            ),
        };
    }
    if n.contains("25519")
        || n.contains("448")
        || n.contains("256")
        || n.contains("384")
        || n.contains("521")
        || n.contains("ecdh")
    {
        return (
            Medium,
            format!("{name} is quantum-vulnerable; deprecated after 2030 and disallowed after 2035 under NIST IR 8547"),
        );
    }
    (
        Low,
        format!("{name}: could not classify against NIST IR 8547; review manually"),
    )
}

fn rate_symmetric_nist(name: &str) -> (Severity, String) {
    let n = norm(name);
    if [
        "aes-128", "aes128", "aes-192", "aes192", "aes-256", "aes256", "sha-256", "sha256",
        "sha-384", "sha384", "sha-512", "sha512", "sha3-",
    ]
    .iter()
    .any(|k| n.contains(k))
    {
        (
            Severity::Ok,
            format!("{name} meets NIST symmetric guidance"),
        )
    } else {
        (
            Severity::Low,
            format!("{name}: review symmetric algorithm against NIST FIPS 197/180-4/202"),
        )
    }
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
        "x-wing",
        "xwing",
    ]
    .iter()
    .any(|k| n.contains(k))
        && !n.contains("dsa")
}

fn tls_group_name(codepoint: u64) -> Option<&'static str> {
    let code = u16::try_from(codepoint).ok()?;
    match crate::scanners::tls::group_name(code) {
        "unknown" => None,
        n => Some(n),
    }
}

#[cfg(test)]
fn assess(asset: &CryptoAsset) -> Option<Assessment> {
    assess_for_profile(
        GuidanceProfile::NsaPqc2026,
        asset,
        OffsetDateTime::now_utc(),
    )
}

fn assess_for_profile(
    profile: GuidanceProfile,
    asset: &CryptoAsset,
    today: OffsetDateTime,
) -> Option<Assessment> {
    let a = |action: u8, (severity, issue): (Severity, String), rec: &str| Assessment {
        action,
        severity,
        issue,
        recommendation: rec.to_string(),
        root: false,
    };
    let name = asset.algorithm_name.as_str();

    if scoring::is_tls_endpoint(asset) {
        return Some(assess_tls(profile, asset));
    }

    match kind(asset) {
        Some(crate::scanners::KIND_SSH_CONFIG_ALGORITHM) => {
            let rec = match profile {
                GuidanceProfile::NsaPqc2026 => "Restrict sshd to an approved profile: ML-KEM-1024 key exchange where your SSH implementation supports it (e.g. mlkem1024nistp384-sha384), otherwise ecdh-sha2-nistp384; AES-256 ciphers; HMAC-SHA2-512; remove SHA-1, small DH groups and non-P-384/P-521 curves.",
                GuidanceProfile::AsdPqc => "Configure sshd for ASD ISM PQC transition: enable ML-KEM hybrid key exchange (mlkem768x25519-sha256 or mlkem1024nistp384-sha384), AES-256 ciphers and SHA-256/512 MACs; remove SHA-1 and weak DH groups.",
                GuidanceProfile::NistIr8547 => "Configure sshd to enable FIPS 203 ML-KEM hybrid key exchange (mlkem768x25519-sha256 or mlkem1024nistp384-sha384), AES-256 ciphers and SHA-2 MACs; remove disallowed SHA-1 and weak DH groups.",
            };
            let reason = param_str(asset, "pqc_reason");
            let rating = match param_str(asset, "directive") {
                // Nothing is configured, so say what decides it.
                Some("KexAlgorithms")
                    if asset.pqc_status == PqcStatus::Unknown && reason.is_some() =>
                {
                    (Severity::Medium, reason.unwrap_or_default().to_string())
                }
                Some("KexAlgorithms") => rate_key_exchange_for_profile(profile, name, bits(asset)),
                Some("HostKeyAlgorithms") => rate_signature_for_profile(profile, name, bits(asset)),
                _ if broken(asset) => (Severity::High, format!("{name} is classically broken")),
                _ => rate_symmetric_for_profile(profile, name),
            };
            let rating = match reason {
                Some(reason) if rating.1 != reason => (rating.0, format!("{}: {reason}", rating.1)),
                _ => rating,
            };
            return Some(a(5, rating, rec));
        }
        Some(crate::scanners::codebase::KIND_TLS_SETTING) => {
            let group = match profile {
                GuidanceProfile::NsaPqc2026 => "SecP384r1MLKEM1024",
                GuidanceProfile::AsdPqc | GuidanceProfile::NistIr8547 => "X25519MLKEM768",
            };
            if param_str(asset, "protocol_version") == Some("TLSv1.3") {
                let rating = if asset.pqc_status == PqcStatus::Hybrid {
                    (
                        Severity::Ok,
                        format!("{name} in use, with hybrid ML-KEM key exchange"),
                    )
                } else {
                    (
                        Severity::Medium,
                        format!("{name} in use, with no post-quantum key exchange"),
                    )
                };
                return Some(a(2, rating, "Use a load balancer policy with PQ in its name, such as `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`."));
            }
            // The one setting that is not about an old version.
            let (severity, issue) = if param_str(asset, "protocol_version") == Some("TLSv1.2") {
                (
                    Severity::Medium,
                    "TLS 1.3 is turned off, and post-quantum key exchange needs it".to_string(),
                )
            } else {
                (
                    Severity::High,
                    format!(
                        "{name} is allowed: it is deprecated, and has no post-quantum key exchange"
                    ),
                )
            };
            let rec = format!("Allow TLS 1.3, refuse anything older than TLS 1.2, and enable a hybrid group such as {group}.");
            return Some(a(2, (severity, issue), &rec));
        }
        Some(crate::scanners::KIND_VPN_CONNECTION) => {
            let rec = match profile {
                GuidanceProfile::NsaPqc2026 => "Move the connection to IKEv2 with ML-KEM-1024 as an additional key exchange alongside ECP-384 (strongSwan 6 `ecp384-ke1_mlkem1024`, Libreswan 5.4 `dh20;addke1=ml_kem_1024`), then remove the classical proposals once every peer supports it. Until then, require a post-quantum preshared key. WireGuard has no post-quantum key exchange; plan a replacement.",
                GuidanceProfile::AsdPqc => "Move the connection to IKEv2 with ML-KEM as an additional key exchange (strongSwan 6 `ecp384-ke1_mlkem1024`, Libreswan 5.4 `dh20;addke1=ml_kem_1024`), then remove the classical proposals once every peer supports it, before the end of 2030. WireGuard has no post-quantum key exchange; plan a replacement.",
                GuidanceProfile::NistIr8547 => "Move the connection to IKEv2 with FIPS 203 ML-KEM as an additional key exchange (strongSwan 6 `ecp384-ke1_mlkem1024`, Libreswan 5.4 `dh20;addke1=ml_kem_1024`), then remove the classical proposals once every peer supports it, before the 2030 deprecation. WireGuard has no post-quantum key exchange; plan a replacement.",
            };
            let (severity, mut issue) = rate_key_exchange_for_profile(profile, name, bits(asset));
            if let Some(reason) = param_str(asset, "pqc_reason") {
                issue = format!("{issue}: {reason}");
            }
            return Some(a(5, (severity, issue), rec));
        }
        Some(crate::scanners::KIND_SSH_HOST_KEY) => {
            let rec = match profile {
                GuidanceProfile::NsaPqc2026 => "Replace SSH host keys with ECDSA P-384 now and post-quantum host keys when your SSH implementation supports them; drop DSA, RSA below 3072 and Ed25519.",
                GuidanceProfile::AsdPqc => "Retire DSA and weak RSA SSH host keys immediately; plan migration of classical SSH host keys to FIPS 204 ML-DSA when supported by your SSH implementation before end of 2030.",
                GuidanceProfile::NistIr8547 => "Retire disallowed DSA and RSA < 2048 SSH host keys now; plan migration of classical SSH host keys to FIPS 204 ML-DSA before 2030 deprecation / 2035 disallowance.",
            };
            return Some(a(
                4,
                rate_signature_for_profile(profile, name, bits(asset)),
                rec,
            ));
        }
        Some(crate::scanners::KIND_SSH_AUTHORIZED_KEY) => {
            let rec = match profile {
                GuidanceProfile::NsaPqc2026 => "Replace SSH user keys with ECDSA P-384 now and post-quantum keys when your SSH implementation supports them; remove DSA, RSA below 3072 and Ed25519 entries, and any key without a current owner, from authorized_keys.",
                GuidanceProfile::AsdPqc => "Remove DSA and weak RSA entries, and any key without a current owner, from authorized_keys immediately; plan migration of SSH user keys to FIPS 204 ML-DSA when supported by your SSH implementation before end of 2030.",
                GuidanceProfile::NistIr8547 => "Remove disallowed DSA and RSA < 2048 entries, and any key without a current owner, from authorized_keys now; plan migration of SSH user keys to FIPS 204 ML-DSA before 2030 deprecation / 2035 disallowance.",
            };
            return Some(a(
                4,
                rate_signature_for_profile(profile, name, bits(asset)),
                rec,
            ));
        }
        Some(
            crate::scanners::KIND_OS_CRYPTO_POLICY
            | crate::scanners::KIND_OPENSSL_CONFIG
            | crate::scanners::KIND_TLS_SERVER_CONFIG,
        ) => {
            return Some(assess_tls_config(profile, asset));
        }
        Some(crate::scanners::KIND_KEYSTORE_ENTRY) => {
            let rec = match profile {
                GuidanceProfile::NsaPqc2026 => "Reissue the keystore credential on approved algorithms (RSA-3072+/P-384 now, ML-DSA-87 when your CA supports it), remove the old alias and record an owner.",
                GuidanceProfile::AsdPqc => "Retire classically broken keystore credentials immediately and schedule migration to FIPS 204 ML-DSA-65/87 or FIPS 205 SLH-DSA by end of 2030; record an owner.",
                GuidanceProfile::NistIr8547 => "Retire disallowed keystore credentials immediately and migrate quantum-vulnerable aliases to FIPS 204 ML-DSA or FIPS 205 SLH-DSA before 2030/2035.",
            };
            return Some(a(
                4,
                rate_signature_for_profile(profile, name, bits(asset)),
                rec,
            ));
        }
        Some(crate::scanners::KIND_KMS_KEY) => {
            let rating = match asset.primitive {
                _ if broken(asset) => (Severity::High, format!("{name} is classically broken")),
                Some(Primitive::BlockCipher | Primitive::Mac | Primitive::Hash) => {
                    rate_symmetric_for_profile(profile, name)
                }
                Some(Primitive::Kem | Primitive::KeyAgreement | Primitive::Pke) => {
                    rate_key_exchange_for_profile(profile, name, bits(asset))
                }
                _ => rate_signature_for_profile(profile, name, bits(asset)),
            };
            let rec = match profile {
                GuidanceProfile::NsaPqc2026 => "KMS signing keys back code, firmware and PKI: create ML-DSA-87 keys (LMS/XMSS for firmware), re-sign, then disable the classical key; give each key an owner.",
                GuidanceProfile::AsdPqc => "KMS keys back code, PKI and data protection: migrate asymmetric KMS keys to ML-DSA-65/87 or ML-KEM-768/1024 as cloud KMS support becomes available, retiring classical keys by end of 2030.",
                GuidanceProfile::NistIr8547 => "Migrate quantum-vulnerable KMS asymmetric keys to FIPS 203 ML-KEM, FIPS 204 ML-DSA, or SP 800-208 LMS/XMSS before 2030 deprecation and 2035 disallowance.",
            };
            return Some(a(4, rating, rec));
        }
        _ => {}
    }

    match asset.asset_type {
        AssetType::Certificate if name == "x509" => Some(a(
            1,
            (Severity::Low, "file found by the code scan; it is recorded again with its algorithms if a certificate scan covers it".into()),
            "Make sure `boab scan certs <dir>` covers this file's directory so its algorithms and expiry are recorded, then mark this entry `--status not_applicable`.",
        )),
        AssetType::Certificate => Some(assess_certificate(profile, asset, today)),
        AssetType::Key => Some(a(
            4,
            rate_signature_for_profile(profile, name, bits(asset)),
            "Reissue the credential on approved algorithms and record an owner.",
        )),
        AssetType::LibraryDependency if param_str(asset, "library_version").is_some() => {
            let level = match profile {
                GuidanceProfile::NsaPqc2026 => "ML-KEM-1024 and ML-DSA-87",
                GuidanceProfile::AsdPqc => "ML-KEM-768 or 1024, and ML-DSA-65 or 87",
                GuidanceProfile::NistIr8547 => "the algorithms in FIPS 203, 204 and 205",
            };
            let since = param_str(asset, "post_quantum_since").unwrap_or_default();
            let (severity, rec) = if asset.pqc_status == PqcStatus::Vulnerable {
                (Severity::Medium, format!("Upgrade {name} to {since} or later, then use {level} where the library offers them."))
            } else {
                (Severity::Low, format!("Use {level} where {name} offers them, then mark this entry `--status migrated`."))
            };
            let reason = param_str(asset, "pqc_reason").unwrap_or_default();
            Some(a(5, (severity, reason.to_string()), &rec))
        }
        AssetType::LibraryDependency => {
            let rec = match profile {
                GuidanceProfile::NsaPqc2026 => "Confirm the version in use supports ML-KEM-1024 and ML-DSA-87, upgrade if not, and configure the approved profile rather than defaults. Where no update exists, ask the vendor (ASD's \"Post-quantum questions to ask your vendors\"; `boab vendor search`).",
                GuidanceProfile::AsdPqc => "Confirm the library version supports FIPS 203 ML-KEM-768/1024 and FIPS 204 ML-DSA-65/87, plan upgrades ahead of the 2028 ASD implementation milestone, and consult `boab vendor search`.",
                GuidanceProfile::NistIr8547 => "Confirm the library version supports finalised FIPS 203, 204 and 205 algorithms, upgrade from pre-standard drafts, and configure crypto-agility ahead of 2030 deprecation.",
            };
            Some(a(
                5,
                (Severity::Low, format!("cryptographic library {name} in use")),
                rec,
            ))
        }
        AssetType::Algorithm => {
            if broken(asset) {
                let kex = matches!(asset.primitive, Some(Primitive::Kem | Primitive::KeyAgreement));
                let rec = code_advice(profile, asset, kex, Severity::High);
                return Some(a(5, (Severity::High, format!("{name} is classically broken today")), &rec));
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
                rate_key_exchange_for_profile(profile, name, bits(asset))
            } else {
                rate_signature_for_profile(profile, name, bits(asset))
            };
            let rec = code_advice(profile, asset, kex, sev);
            // Code references are pattern matches, so lower confidence than parsed config.
            Some(a(5, (sev.min(Severity::Medium), issue), &rec))
        }
        AssetType::ProtocolEndpoint => Some(a(
            5,
            (Severity::Low, format!("{name}: protocol endpoint without TLS details")),
            "Re-scan with `boab scan tls host:port` to record the negotiated version, suite and group.",
        )),
    }
}

/// What to use instead of an algorithm found in code, by the job it does.
fn code_advice(
    profile: GuidanceProfile,
    asset: &CryptoAsset,
    kex: bool,
    rated: Severity,
) -> String {
    let name = asset.algorithm_name.as_str();
    if rated == Severity::Ok {
        return "No change is needed.".into();
    }
    match asset.primitive {
        Some(Primitive::Hash | Primitive::Mac) => {
            return format!("Replace {name} with SHA-384 or SHA-512. Where it protects stored passwords, use a password hash such as Argon2id instead.");
        }
        Some(Primitive::BlockCipher | Primitive::StreamCipher) => {
            return format!("Replace {name} with AES-256 in an authenticated mode such as GCM, and encrypt again any stored data that has to stay confidential.");
        }
        _ => {}
    }
    let (kem, signature, at_least, deadline) = match profile {
        GuidanceProfile::NsaPqc2026 => (
            "ML-KEM-1024",
            "ML-DSA-87 (LMS or XMSS for firmware)",
            "RSA-3072 or P-384",
            "",
        ),
        GuidanceProfile::AsdPqc => (
            "ML-KEM-1024 (ML-KEM-768 is approved until 2030)",
            "ML-DSA-87 (ML-DSA-65 is approved until 2030)",
            "RSA-3072 or P-384",
            " by the end of 2030",
        ),
        GuidanceProfile::NistIr8547 => (
            "ML-KEM (FIPS 203)",
            "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)",
            "RSA-3072 or P-256",
            " before the 2030 deprecation",
        ),
    };
    let target = if kex { kem } else { signature };
    if ["Kyber", "Dilithium"]
        .iter()
        .any(|draft| name.contains(draft))
    {
        return format!("Upgrade the library to one with the final standard, then use {target}.");
    }
    if matches!(asset.pqc_status, PqcStatus::Hybrid | PqcStatus::Resistant) {
        return format!("Use {target}.");
    }
    // The part that cannot wait comes first: recorded traffic, then long-lived trust.
    let exchange = "Start with data that has to stay confidential for years, because traffic recorded today can be decrypted later.";
    let signing =
        "Start with signatures that are trusted for years, such as those on code and firmware.";
    let mut text = if broken(asset) {
        format!("Do not wait for post-quantum support: use at least {at_least} now. ")
    } else {
        String::new()
    };
    if name.starts_with("RSA") {
        text.push_str(&format!("Where RSA signs, move to {signature}. Where it encrypts or carries keys, move to {kem}. Do both{deadline_or}. {exchange}", deadline_or = if deadline.is_empty() { " as soon as your libraries allow" } else { deadline }));
    } else if kex {
        text.push_str(&format!(
            "Move key exchange to {kem}{deadline}, alone or in a hybrid. {exchange}"
        ));
    } else {
        text.push_str(&format!(
            "Move signatures to {signature}{deadline}. {signing}"
        ));
    }
    text
}

fn assess_tls(profile: GuidanceProfile, asset: &CryptoAsset) -> Assessment {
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
            issues.push(match profile {
                GuidanceProfile::NsaPqc2026 => {
                    "negotiated TLS 1.2: acceptable under CNSA 1.0 only where TLS 1.3 is not possible"
                        .to_string()
                }
                GuidanceProfile::AsdPqc => {
                    "negotiated TLS 1.2: TLS 1.3 is required to adopt ML-KEM hybrid key exchange under ASD ISM"
                        .to_string()
                }
                GuidanceProfile::NistIr8547 => {
                    "negotiated TLS 1.2: upgrade to TLS 1.3 to enable FIPS 203 ML-KEM key establishment"
                        .to_string()
                }
            });
        }
        _ => {
            severity = Severity::High;
            issues.push(format!("negotiated {version}, below TLS 1.2"));
        }
    }

    match profile {
        GuidanceProfile::NsaPqc2026 => {
            // CNSA 1.0 and 2.0 both require AES-256 and SHA-384.
            if !(suite.contains("AES_256") && suite.contains("SHA384")) {
                severity = severity.max(Severity::Medium);
                issues.push(format!("suite {suite} is not AES-256 with SHA-384"));
            }
        }
        GuidanceProfile::AsdPqc => {
            let suite_upper = suite.to_ascii_uppercase();
            if suite_upper.contains("RC4")
                || suite_upper.contains("3DES")
                || suite_upper.contains("CBC_SHA")
                || suite_upper.contains("_NULL_")
            {
                severity = Severity::High;
                issues.push(format!(
                    "suite {suite} uses deprecated or broken cryptography"
                ));
            } else if suite_upper.contains("AES_128") {
                severity = severity.max(Severity::Low);
                issues.push(format!(
                    "suite {suite} uses AES-128; ASD ISM prefers AES-256 post-2030"
                ));
            }
        }
        GuidanceProfile::NistIr8547 => {
            let suite_upper = suite.to_ascii_uppercase();
            if suite_upper.contains("RC4")
                || suite_upper.contains("3DES")
                || suite_upper.contains("CBC_SHA")
                || suite_upper.contains("_NULL_")
            {
                severity = Severity::High;
                issues.push(format!("suite {suite} uses disallowed cryptography"));
            }
        }
    }

    let probe = asset.parameter_set.get("pqc_probe").and_then(Value::as_str);
    let mut advise_probe = false;
    match group {
        Some(g) => {
            let (s, issue) = rate_key_exchange_for_profile(profile, g, None);
            if s != Severity::Ok {
                // A plain scan offers only x25519, secp256r1 and secp384r1, so a
                // classical result does not prove the server lacks PQC groups.
                let pq = g.to_ascii_lowercase().contains("mlkem") || g.contains("Kyber");
                advise_probe = !pq;
                severity = severity.max(if pq { s } else { s.min(Severity::Medium) });
                issues.push(if pq {
                    issue
                } else {
                    format!("key exchange {g} is classical")
                });
            }
        }
        // The .NET edition cannot see the group, but the probe can rule out the rest.
        None if probe == Some("not_supported") => {
            let (s, _) = rate_key_exchange_for_profile(profile, "x25519", None);
            advise_probe = true;
            severity = severity.max(s.min(Severity::Medium));
            issues.push("key exchange is classical".into());
        }
        None => {
            advise_probe = true;
            severity = severity.max(Severity::Low);
            issues.push("key exchange group not recorded".into());
        }
    }
    let mut recommendation = match profile {
        GuidanceProfile::NsaPqc2026 => "Move to TLS 1.3 with PQC key establishment (ML-KEM-1024; hybrids such as SecP384r1MLKEM1024 per RFC 10024) and TLS_AES_256_GCM_SHA384; remove weaker curves and deprecated DH; validate and document the change. If neither TLS 1.3 nor TLS 1.2 is possible, add the server to the mitigation plan.".to_string(),
        GuidanceProfile::AsdPqc => "Move to TLS 1.3 with ML-KEM-768/1024 or PQ/T hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024) and prefer TLS_AES_256_GCM_SHA384 before end of 2030.".to_string(),
        GuidanceProfile::NistIr8547 => "Move to TLS 1.3 with FIPS 203 ML-KEM or PQ/T hybrid key exchange (X25519MLKEM768, SecP256r1MLKEM768 or SecP384r1MLKEM1024) ahead of 2030 deprecation.".to_string(),
    };
    if advise_probe {
        let sample_group = match profile {
            GuidanceProfile::NsaPqc2026 => "SecP384r1MLKEM1024",
            GuidanceProfile::AsdPqc | GuidanceProfile::NistIr8547 => "X25519MLKEM768",
        };
        recommendation.push_str(&match probe {
            Some("not_supported") => " Boab's post-quantum probe found no ML-KEM group this server accepts, so the server itself needs the change.".to_string(),
            Some("inconclusive") => format!(" Boab's post-quantum probe was inconclusive, so confirm with a PQ-capable client (e.g. OpenSSL 3.5 `s_client -groups {sample_group}`)."),
            _ => " Run `boab scan tls --probe-pqc` to find out whether the server accepts a post-quantum group.".to_string(),
        });
    }
    Assessment {
        action: 2,
        severity,
        issue: if issues.is_empty() {
            match profile {
                GuidanceProfile::NsaPqc2026 => {
                    "TLS 1.3, CNSA suite and CNSA 2.0 key exchange".into()
                }
                GuidanceProfile::AsdPqc => {
                    "TLS 1.3 with ASD-approved post-quantum key exchange".into()
                }
                GuidanceProfile::NistIr8547 => {
                    "TLS 1.3 with FIPS 203 post-quantum key exchange".into()
                }
            }
        } else {
            issues.join("; ")
        },
        recommendation,
        root: false,
    }
}

/// How to turn on hybrid key exchange in one web server.
fn web_server_advice(profile: GuidanceProfile, software: &str) -> String {
    let groups = match profile {
        GuidanceProfile::NsaPqc2026 => "SecP384r1MLKEM1024:P-384",
        GuidanceProfile::AsdPqc | GuidanceProfile::NistIr8547 => "X25519MLKEM768:X25519",
    };
    let hybrid = groups.split(':').next().unwrap_or_default();
    let check = match software {
        "PostgreSQL" => "`boab scan tls --probe-pqc <host>:5432`",
        "MariaDB" => "`boab scan tls --probe-pqc <host>:3306`",
        "Postfix" => "`boab scan tls --probe-pqc <host>:25`",
        _ => "`boab scan tls --probe-pqc`",
    };
    match software {
        // No setting makes MySQL hybrid.
        "MySQL" => return "MySQL 9.7 and earlier cannot use hybrid key exchange. Until a release that can, carry its connections inside one that does, such as a TLS 1.3 tunnel or proxy with OpenSSL 3.5, and set `tls_version = TLSv1.2,TLSv1.3`.".into(),
        "MariaDB" => return format!("Run MariaDB with OpenSSL 3.5 or later, set `Groups = {groups}` in `openssl.cnf` and `tls_version = TLSv1.2,TLSv1.3` for MariaDB, and check the result with {check}."),
        _ => {}
    }
    let mut needs = "";
    let settings = match software {
        "PostgreSQL" => {
            needs = " 18 or later";
            format!("`ssl_groups = '{groups}'` and `ssl_min_protocol_version = 'TLSv1.2'`")
        }
        "Postfix" => {
            needs = " 3.11 or later";
            // Its default list, which keeps the curves that other mail servers need.
            format!(
                "`tls_eecdh_auto_curves = ?{hybrid}:DEFAULT` and `smtpd_tls_protocols = >=TLSv1.2`"
            )
        }
        "Redis" | "Valkey" => format!(
            "`tls-protocols \"TLSv1.2 TLSv1.3\"` and, if this version has the setting, `tls-groups {groups}`"
        ),
        "Dovecot" => {
            format!("`ssl_curve_list = {groups}` and `ssl_min_protocol = TLSv1.2`")
        }
        "nginx" => {
            format!("`ssl_ecdh_curve {groups};` and `ssl_protocols TLSv1.2 TLSv1.3;`")
        }
        "HAProxy" => format!(
            "`ssl-default-bind-curves {groups}` and `ssl-default-bind-options ssl-min-ver TLSv1.2`"
        ),
        _ => {
            format!("`SSLOpenSSLConfCmd Groups {groups}` and `SSLProtocol -all +TLSv1.2 +TLSv1.3`")
        }
    };
    format!("Run {software}{needs} with OpenSSL 3.5 or later, set {settings}, and check the result with {check}.")
}

fn assess_tls_config(profile: GuidanceProfile, asset: &CryptoAsset) -> Assessment {
    let groups: Vec<&str> = asset
        .parameter_set
        .get("groups")
        .and_then(Value::as_array)
        .map(|g| g.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let mut severity;
    let mut issues = Vec::new();
    // A group that cannot be used does not count: TLS 1.3 can be off, or the
    // library too old.
    if asset.pqc_status == PqcStatus::Hybrid
        && groups
            .iter()
            .any(|g| rate_key_exchange_for_profile(profile, g, None).0 == Severity::Ok)
    {
        severity = Severity::Ok;
    } else if asset.pqc_status == PqcStatus::Hybrid {
        match profile {
            GuidanceProfile::NsaPqc2026 => {
                severity = Severity::Medium;
                issues.push(
                    "post-quantum hybrid enabled but not at CNSA 2.0 level (SecP384r1MLKEM1024)"
                        .to_string(),
                );
            }
            GuidanceProfile::AsdPqc | GuidanceProfile::NistIr8547 => {
                severity = Severity::Ok;
            }
        }
    } else {
        severity = match profile {
            GuidanceProfile::NsaPqc2026 if asset.pqc_status == PqcStatus::Vulnerable => {
                Severity::High
            }
            _ => Severity::Medium,
        };
        // The scanner knows which setting or version decided it.
        let reason = param_str(asset, "pqc_reason");
        issues.push(
            reason
                .unwrap_or("no post-quantum key exchange group configured")
                .to_string(),
        );
    }
    if let Some(min) = param_str(asset, "min_protocol") {
        if ["sslv3", "tlsv1", "tlsv1.1"].contains(&min.to_ascii_lowercase().as_str()) {
            severity = Severity::High;
            issues.push(format!("MinProtocol {min} allows deprecated TLS versions"));
        }
    }
    let rec = match profile {
        GuidanceProfile::NsaPqc2026 => "Upgrade to a PQC-capable OpenSSL (3.5+) or enable the distribution's post-quantum crypto-policy, then set Groups to SecP384r1MLKEM1024 first and MinProtocol to TLSv1.2 or higher.",
        GuidanceProfile::AsdPqc => "Upgrade to OpenSSL 3.5+ or enable the OS post-quantum crypto-policy, configure Groups with X25519MLKEM768 or SecP384r1MLKEM1024, and set MinProtocol to TLSv1.2 or TLSv1.3.",
        GuidanceProfile::NistIr8547 => "Upgrade to OpenSSL 3.5+ or a FIPS 203 capable crypto-policy, prioritise ML-KEM hybrid Groups, and set MinProtocol to TLSv1.2 or TLSv1.3.",
    };
    Assessment {
        action: 5,
        severity,
        issue: if issues.is_empty() {
            match profile {
                GuidanceProfile::NsaPqc2026 => "CNSA 2.0 key exchange group configured".into(),
                GuidanceProfile::AsdPqc => {
                    "ASD-approved post-quantum key exchange group configured".into()
                }
                GuidanceProfile::NistIr8547 => {
                    "FIPS 203 post-quantum key exchange group configured".into()
                }
            }
        } else {
            issues.join("; ")
        },
        recommendation: match param_str(asset, "server_software") {
            Some(software) => web_server_advice(profile, software),
            None => rec.into(),
        },
        root: false,
    }
}

fn assess_certificate(
    profile: GuidanceProfile,
    asset: &CryptoAsset,
    today: OffsetDateTime,
) -> Assessment {
    let subject = param_str(asset, "subject").unwrap_or("");
    let root = !subject.is_empty() && param_str(asset, "issuer") == Some(subject);
    let (mut severity, mut issue) = if broken(asset) {
        (
            Severity::High,
            format!("{} is classically broken today", asset.algorithm_name),
        )
    } else if let Some(curve) = param_str(asset, "public_key_curve") {
        let curve_name = if curve.eq_ignore_ascii_case("sm2") {
            "SM2".to_string()
        } else {
            format!("ECDSA-{curve}")
        };
        let (curve_sev, curve_issue) =
            rate_signature_for_profile(profile, &curve_name, bits(asset));
        let (sig_sev, sig_issue) =
            rate_signature_for_profile(profile, &asset.algorithm_name, bits(asset));
        if curve_sev >= sig_sev {
            (curve_sev, curve_issue)
        } else {
            (sig_sev, sig_issue)
        }
    } else {
        rate_signature_for_profile(profile, &asset.algorithm_name, bits(asset))
    };
    let expiry = asset
        .parameter_set
        .get("not_after_unix")
        .and_then(Value::as_i64);
    if let Some(t) = expiry {
        if t < today.unix_timestamp() {
            severity = Severity::High;
            if let Ok(dt) = OffsetDateTime::from_unix_timestamp(t) {
                issue.push_str(&format!(
                    "; certificate expired on {:04}-{:02}-{:02}",
                    dt.year(),
                    u8::from(dt.month()),
                    dt.day()
                ));
            } else {
                issue.push_str("; certificate is expired");
            }
        } else if severity > Severity::Ok {
            match profile {
                GuidanceProfile::NsaPqc2026 => {
                    if t >= END_OF_2030_UNIX {
                        if let Ok(dt) = OffsetDateTime::from_unix_timestamp(t) {
                            issue.push_str(&format!(
                                "; valid until {}, past the ASD 2030 completion milestone",
                                dt.year()
                            ));
                        }
                    }
                }
                GuidanceProfile::AsdPqc => {
                    if t >= END_OF_2030_UNIX {
                        severity = Severity::High;
                        if let Ok(dt) = OffsetDateTime::from_unix_timestamp(t) {
                            issue.push_str(&format!(
                                "; valid until {}, past the ASD 2030 cessation deadline",
                                dt.year()
                            ));
                        }
                    }
                }
                GuidanceProfile::NistIr8547 => {
                    if t >= END_OF_2035_UNIX {
                        severity = Severity::High;
                        if let Ok(dt) = OffsetDateTime::from_unix_timestamp(t) {
                            issue.push_str(&format!(
                                "; valid until {}, past the NIST IR 8547 2035 disallowance deadline",
                                dt.year()
                            ));
                        }
                    } else if t >= END_OF_2030_UNIX {
                        if let Ok(dt) = OffsetDateTime::from_unix_timestamp(t) {
                            issue.push_str(&format!(
                                "; valid until {}, past the NIST IR 8547 2030 deprecation milestone",
                                dt.year()
                            ));
                        }
                    }
                }
            }
        }
    }
    let (action, recommendation) = match (profile, root) {
        (GuidanceProfile::NsaPqc2026, true) => (
            3,
            "Root of trust: stand up an ML-DSA-87 CA or root (or contract a provider who runs one); until then keep roots at RSA-3072+ or P-384 and plan the cross-over.",
        ),
        (GuidanceProfile::NsaPqc2026, false) => (
            4,
            "Reissue on approved algorithms (RSA-3072+/P-384 now, ML-DSA-87 when your CA supports it), retire the old chain and record an owner.",
        ),
        (GuidanceProfile::AsdPqc, true) => (
            3,
            "Root of trust: plan an ML-DSA-65/87 or SLH-DSA issuing hierarchy so classical roots are retired by end of 2030; record an owner.",
        ),
        (GuidanceProfile::AsdPqc, false) => (
            4,
            "Replace expired or weak certificates immediately; plan reissuance on FIPS 204 ML-DSA-65/87 or FIPS 205 SLH-DSA before end of 2030 and record an owner.",
        ),
        (GuidanceProfile::NistIr8547, true) => (
            3,
            "Root of trust: stand up FIPS 204 ML-DSA or FIPS 205 SLH-DSA roots ahead of the 2030 deprecation and 2035 disallowance milestones.",
        ),
        (GuidanceProfile::NistIr8547, false) => (
            4,
            "Replace expired or disallowed certificates immediately; transition leaf and intermediate certificates to FIPS 204 ML-DSA or FIPS 205 SLH-DSA before 2030/2035.",
        ),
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
    let profile = GuidanceProfile::parse(report.guidance).unwrap_or(GuidanceProfile::NsaPqc2026);
    let mut out = String::new();
    let _ = writeln!(out, "{}", profile.heading());
    let _ = writeln!(out, "Guidance:  {}", report.title);
    let _ = writeln!(out, "Target:    {}", report.target_profile);
    if let Some(sys) = &report.system {
        let _ = writeln!(out, "System:    {}", sys);
    }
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
            if !item.locations.is_empty() {
                let _ = writeln!(
                    out,
                    "          at {}",
                    crate::code_places::summary(&item.locations)
                );
            }
            let _ = writeln!(out, "          {}", item.issue);
            let _ = writeln!(out, "          -> {}", item.recommendation);
            if !item.controls.is_empty() {
                let _ = writeln!(out, "          controls: {}", item.controls.join(", "));
            }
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
        "\nSummary: {} high, {} medium, {} low; {} asset(s) meet {}; {} migrated or accepted; {} symmetric asset(s) outside the profile's scope.",
        t.high,
        t.medium,
        t.low,
        t.ok,
        profile.summary_target_label(),
        report.accepted,
        report.not_in_scope
    );
    let _ = writeln!(out, "Source:  {}", report.source);
    if report.sources.len() > 1 {
        let _ = writeln!(out, "Sources:");
        for src in &report.sources {
            let _ = writeln!(out, "  - {}: {}", src.title, src.url);
        }
    }
    out
}

/// GitHub-flavoured Markdown guidance report. `limit` caps listed items per action (0 = all).
pub fn render_markdown(report: &CheckReport, limit: usize) -> String {
    use std::fmt::Write;
    let profile = GuidanceProfile::parse(report.guidance).unwrap_or(GuidanceProfile::NsaPqc2026);
    let esc = |s: &str| s.replace('|', "\\|").replace(['\r', '\n'], " ");
    let mut out = String::new();
    let _ = writeln!(out, "# {}\n", profile.heading());
    let _ = writeln!(out, "- **Guidance:** {}", report.title);
    let _ = writeln!(out, "- **Target:** {}", report.target_profile);
    if let Some(sys) = &report.system {
        let _ = writeln!(out, "- **System:** {}", esc(sys));
    }
    let _ = writeln!(
        out,
        "- **Systems:** {} registered, {} high value (mission-critical, essential, or SOCI)\n",
        report.systems, report.high_value_systems
    );

    let t = &report.totals;
    let _ = writeln!(out, "## Summary\n");
    let _ = writeln!(
        out,
        "| High | Medium | Low | Meets {} | Migrated / accepted | Outside scope |",
        esc(profile.summary_target_label())
    );
    let _ = writeln!(out, "| ---: | ---: | ---: | ---: | ---: | ---: |");
    let _ = writeln!(
        out,
        "| {} | {} | {} | {} | {} | {} |\n",
        t.high, t.medium, t.low, t.ok, report.accepted, report.not_in_scope
    );

    for action in &report.actions {
        let c = &action.counts;
        let _ = writeln!(
            out,
            "## {}. {} (high: {}, medium: {}, low: {}, ok: {})\n",
            action.action, action.title, c.high, c.medium, c.low, c.ok
        );
        let _ = writeln!(out, "{}\n", action.guidance);
        if action.action == 1 {
            for cov in &report.coverage {
                if cov.scans > 0 {
                    let _ = writeln!(out, "- [x] **{}:** {} scan(s)", cov.area, cov.scans);
                } else {
                    let _ = writeln!(out, "- [ ] **{}:** not scanned (`{}`)", cov.area, cov.hint);
                }
            }
            if report.systems == 0 {
                let _ = writeln!(
                    out,
                    "- [ ] **Business systems:** none registered (`boab system add --name \"Payments\" --criticality mission_critical`)"
                );
            }
            let _ = writeln!(out);
        }
        if action.action == 6 && action.items.is_empty() {
            let _ = writeln!(
                out,
                "_Mark assets that cannot be upgraded with `boab inventory edit <id> --difficulty hardware_locked` to build the triage list._\n"
            );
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
        if shown > 0 {
            let _ = writeln!(
                out,
                "| Severity | Asset | Controls | High-value factors | Issue | Recommendation |"
            );
            let _ = writeln!(out, "| --- | --- | --- | --- | --- | --- |");
            for item in &open[..shown] {
                let hv = if item.high_value.is_empty() {
                    "-".to_string()
                } else {
                    esc(&item.high_value.join(", "))
                };
                let ctrls = if item.controls.is_empty() {
                    "-".to_string()
                } else {
                    item.controls
                        .iter()
                        .map(|c| format!("`{}`", esc(c)))
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                let _ = writeln!(
                    out,
                    "| `{}` | {} | {} | {} | {} | {} |",
                    item.severity.label(),
                    esc(&if item.locations.is_empty() {
                        item.asset.clone()
                    } else {
                        format!(
                            "{} ({})",
                            item.asset,
                            crate::code_places::summary(&item.locations)
                        )
                    }),
                    ctrls,
                    hv,
                    esc(&item.issue),
                    esc(&item.recommendation)
                );
            }
            if open.len() > shown {
                let _ = writeln!(
                    out,
                    "\n_... and {} more (use `--limit 0` to show all)._",
                    open.len() - shown
                );
            }
            let _ = writeln!(out);
        }
    }

    let _ = writeln!(out, "## Sources\n");
    if report.sources.is_empty() {
        let _ = writeln!(out, "- {}", report.source);
    } else {
        for src in &report.sources {
            let _ = writeln!(out, "- [{}]({})", src.title, src.url);
        }
    }
    out
}

/// Map a guidance item onto verified published control / standard identifiers.
///
/// ASD ISM identifiers come from the ASD Information Security Manual (ISM)
/// *Guidelines for Cryptography*:
/// - `ISM-0469`: ASD-Approved Cryptographic Protocol (AACP) for data in transit
/// - `ISM-0471`: ASD-Approved Cryptographic Algorithms (AACAs)
/// - `ISM-0472`: Diffie-Hellman (DH) modulus length (>= 2048, prefer 3072, cease by 2030)
/// - `ISM-0474`: ECDH key size (prefer P-384, cease by 2030)
/// - `ISM-1139`: Use only the latest version of TLS
/// - `ISM-1766` / `ISM-1767`: SHA-2 hashing (prefer SHA-384 or SHA-512)
/// - `ISM-1769`: AES key lengths (AES-128/192 not approved beyond 2030; use AES-256)
/// - `ISM-1917`: PQC transition planning and 2030 support for ML-DSA-87, ML-KEM-1024, AES-256, SHA-384/512
/// - `ISM-1990`: Prefer FIPS 140-3 validated PQC implementations
/// - `ISM-1991`: ML-DSA-65/87 (prefer ML-DSA-87; ML-DSA-65 not approved beyond 2030)
/// - `ISM-1995`: ML-KEM-768/1024 (prefer ML-KEM-1024; ML-KEM-768 not approved beyond 2030)
fn controls_for_item(profile: GuidanceProfile, action: u8, asset: &CryptoAsset) -> Vec<String> {
    let n = norm(&asset.algorithm_name);
    let is_kem_or_ka = matches!(
        asset.primitive,
        Some(Primitive::KeyAgreement | Primitive::Kem)
    ) || n.contains("ml-kem")
        || n.contains("mlkem")
        || n.contains("kyber")
        || n.contains("x25519")
        || n.contains("x448")
        || n.contains("ecdh")
        || n.contains("xwing")
        || n.contains("x-wing");
    let is_dh = n.contains("ffdhe") || n.starts_with("dh") || n.contains("diffie");
    let is_stateful = n.starts_with("lms") || n.starts_with("hss") || n.contains("xmss");
    let k = kind(asset);

    let list: Vec<String> = match profile {
        GuidanceProfile::AsdPqc => match action {
            1 => vec!["ISM-1917".into(), "ISM-0471".into()],
            2 => vec![
                "ISM-1139".into(),
                "ISM-0469".into(),
                "ISM-1995".into(),
                "ISM-1917".into(),
            ],
            3 => vec!["ISM-0471".into(), "ISM-1991".into(), "ISM-1917".into()],
            4 => {
                if is_kem_or_ka {
                    vec![
                        "ISM-0471".into(),
                        "ISM-0474".into(),
                        "ISM-1995".into(),
                        "ISM-1917".into(),
                    ]
                } else {
                    vec!["ISM-0471".into(), "ISM-1991".into(), "ISM-1917".into()]
                }
            }
            5 => {
                // A broken cipher or hash is replaced by an approved one, not by a signature.
                let code = k != Some(crate::scanners::KIND_SSH_CONFIG_ALGORITHM);
                let is = |a, b| code && (asset.primitive == Some(a) || asset.primitive == Some(b));
                if n.contains("aes") || is(Primitive::BlockCipher, Primitive::StreamCipher) {
                    vec!["ISM-1769".into(), "ISM-1917".into()]
                } else if (n.contains("sha") && !n.contains("rsa") && !n.contains("dsa"))
                    || is(Primitive::Hash, Primitive::Mac)
                {
                    vec!["ISM-1766".into(), "ISM-1767".into(), "ISM-1917".into()]
                } else if is_dh {
                    vec!["ISM-0471".into(), "ISM-0472".into(), "ISM-1917".into()]
                } else if is_kem_or_ka {
                    vec![
                        "ISM-0471".into(),
                        "ISM-0474".into(),
                        "ISM-1995".into(),
                        "ISM-1917".into(),
                    ]
                } else if matches!(
                    k,
                    Some(
                        crate::scanners::KIND_SSH_CONFIG_ALGORITHM
                            | crate::scanners::KIND_OPENSSL_CONFIG
                            | crate::scanners::KIND_TLS_SERVER_CONFIG
                            | crate::scanners::KIND_OS_CRYPTO_POLICY
                    )
                ) {
                    vec!["ISM-0469".into(), "ISM-0471".into(), "ISM-1917".into()]
                } else if asset.asset_type == AssetType::LibraryDependency {
                    vec!["ISM-1917".into(), "ISM-1990".into()]
                } else {
                    vec!["ISM-0471".into(), "ISM-1991".into(), "ISM-1917".into()]
                }
            }
            _ => vec!["ISM-1917".into(), "ISM-0471".into()],
        },
        GuidanceProfile::NistIr8547 => match action {
            1 => vec!["NIST IR 8547".into()],
            2 => vec![
                "NIST IR 8547".into(),
                "FIPS 203".into(),
                "SP 800-52r2".into(),
            ],
            3 => vec!["NIST IR 8547".into(), "FIPS 204".into(), "FIPS 205".into()],
            4 => {
                if broken(asset) {
                    vec![
                        "NIST IR 8547".into(),
                        "SP 800-131A".into(),
                        "FIPS 204".into(),
                    ]
                } else if is_stateful {
                    vec!["NIST IR 8547".into(), "SP 800-208".into()]
                } else if is_kem_or_ka {
                    vec!["NIST IR 8547".into(), "FIPS 203".into()]
                } else {
                    vec!["NIST IR 8547".into(), "FIPS 204".into(), "FIPS 205".into()]
                }
            }
            5 => {
                if broken(asset) {
                    vec!["NIST IR 8547".into(), "SP 800-131A".into()]
                } else if is_kem_or_ka || is_dh {
                    vec!["NIST IR 8547".into(), "FIPS 203".into()]
                } else {
                    vec![
                        "NIST IR 8547".into(),
                        "FIPS 203".into(),
                        "FIPS 204".into(),
                        "FIPS 205".into(),
                    ]
                }
            }
            _ => vec!["NIST IR 8547".into()],
        },
        GuidanceProfile::NsaPqc2026 => match action {
            2 => vec![
                "NSA PP-26-4956 Action 2".into(),
                "CNSA 2.0".into(),
                "CNSA 1.0".into(),
            ],
            6 => vec!["NSA PP-26-4956 Action 6".into(), "CNSA 1.0".into()],
            a => vec![format!("NSA PP-26-4956 Action {a}"), "CNSA 2.0".into()],
        },
    };
    list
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

    /// The .NET suite checks the same file. Set `BOAB_UPDATE_GOLDEN=1` to rewrite
    /// it after an intended change.
    #[test]
    fn check_matches_the_golden_file_shared_with_dotnet() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/reports");
        let inventory: Vec<CryptoAsset> =
            serde_json::from_slice(&std::fs::read(dir.join("inventory.json")).unwrap()).unwrap();
        let today = OffsetDateTime::now_utc();
        let reports: Vec<CheckReport> = [
            GuidanceProfile::NsaPqc2026,
            GuidanceProfile::AsdPqc,
            GuidanceProfile::NistIr8547,
        ]
        .into_iter()
        .map(|profile| check_with_profile(profile, &inventory, &[], &[], today))
        .collect();
        let golden = dir.join("check.golden.json");
        // Compared as text because 32-bit priorities print differently as numbers.
        let text = serde_json::to_string_pretty(&reports).unwrap() + "\n";
        if std::env::var_os("BOAB_UPDATE_GOLDEN").is_some() {
            std::fs::write(&golden, &text).unwrap();
        }
        let expected = std::fs::read_to_string(golden).unwrap();
        assert_eq!(text, expected.replace("\r\n", "\n"));
    }

    /// The other suites check the same file. Set `BOAB_UPDATE_GOLDEN=1` to rewrite
    /// the advice in it after an intended change.
    #[test]
    fn code_advice_depends_on_the_job_an_algorithm_does() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/code-advice.json");
        let stored: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let mut current = stored.clone();
        for row in current.as_array_mut().unwrap() {
            let mut subject = asset(
                AssetType::Algorithm,
                row["name"].as_str().unwrap(),
                json!({ "key_size_bits": row["bits"] }),
            );
            subject.primitive = serde_json::from_value(row["primitive"].clone()).unwrap();
            subject.pqc_status = serde_json::from_value(row["status"].clone()).unwrap();
            for profile in [
                GuidanceProfile::NsaPqc2026,
                GuidanceProfile::AsdPqc,
                GuidanceProfile::NistIr8547,
            ] {
                let found = assess_for_profile(profile, &subject, OffsetDateTime::now_utc());
                let found = found.expect("in scope");
                row["advice"][profile.as_str()] = json!({
                    "severity": found.severity,
                    "recommendation": found.recommendation,
                    "controls": controls_for_item(profile, found.action, &subject),
                });
            }
        }
        if std::env::var_os("BOAB_UPDATE_GOLDEN").is_some() {
            let text = serde_json::to_string_pretty(&current).unwrap() + "\n";
            std::fs::write(&path, text).unwrap();
        } else {
            assert_eq!(current, stored, "run with BOAB_UPDATE_GOLDEN=1");
        }
    }

    #[test]
    fn signature_ratings_follow_cnsa() {
        assert_eq!(rate_signature("ML-DSA-87", None).0, Severity::Ok);
        assert_eq!(rate_signature("ML-DSA-65", None).0, Severity::Medium);
        assert_eq!(rate_signature("Dilithium5", None).0, Severity::Medium);
        assert_eq!(rate_signature("RSA", Some(2048)).0, Severity::High);
        assert_eq!(rate_signature("RSA", Some(3072)).0, Severity::Medium);
        assert_eq!(rate_signature("ECDSA-P256", Some(256)).0, Severity::High);
        let (p224_sev, p224_msg) = rate_signature("ECDSA", Some(224));
        assert_eq!(p224_sev, Severity::High);
        assert!(p224_msg.contains("P-224"));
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
        let (mlkem768_sev, mlkem768_msg) = rate_key_exchange("ML-KEM-768", None);
        assert_eq!(mlkem768_sev, Severity::Medium);
        assert!(
            !mlkem768_msg.contains("hybrid"),
            "pure ML-KEM-768 should not be described as hybrid: {mlkem768_msg}"
        );
        assert_eq!(rate_key_exchange("Kyber1024", None).0, Severity::Medium);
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
    fn asd_and_nist_profiles_reflect_published_guidance() {
        assert_eq!(resolve_profile("asd").unwrap(), ASD_PQC);
        assert_eq!(resolve_profile("asd-ism").unwrap(), ASD_PQC);
        assert_eq!(resolve_profile("nist").unwrap(), NIST_IR_8547);
        assert_eq!(resolve_profile("ir-8547").unwrap(), NIST_IR_8547);

        // ASD accepts ML-DSA-65, SLH-DSA, X25519MLKEM768; treats RSA-2048 as Medium transition debt.
        assert_eq!(
            rate_signature_for_profile(GuidanceProfile::AsdPqc, "ML-DSA-65", None).0,
            Severity::Ok
        );
        assert_eq!(
            rate_signature_for_profile(GuidanceProfile::AsdPqc, "SLH-DSA-SHA2-128s", None).0,
            Severity::Ok
        );
        assert_eq!(
            rate_signature_for_profile(GuidanceProfile::AsdPqc, "RSA", Some(2048)).0,
            Severity::Medium
        );
        assert_eq!(
            rate_signature_for_profile(GuidanceProfile::AsdPqc, "RSA", Some(1024)).0,
            Severity::High
        );
        assert_eq!(
            rate_key_exchange_for_profile(GuidanceProfile::AsdPqc, "X25519MLKEM768", None).0,
            Severity::Ok
        );

        // NIST IR 8547 accepts FIPS 203/204/205; flags DSA as High and RSA-2048 as Medium (2030/2035).
        assert_eq!(
            rate_signature_for_profile(GuidanceProfile::NistIr8547, "ML-DSA-44", None).0,
            Severity::Ok
        );
        assert_eq!(
            rate_signature_for_profile(GuidanceProfile::NistIr8547, "DSA", Some(2048)).0,
            Severity::High
        );
        let (nist_rsa_sev, nist_rsa_msg) =
            rate_signature_for_profile(GuidanceProfile::NistIr8547, "RSA", Some(2048));
        assert_eq!(nist_rsa_sev, Severity::Medium);
        assert!(nist_rsa_msg.contains("2030") && nist_rsa_msg.contains("2035"));
        assert_eq!(
            rate_key_exchange_for_profile(GuidanceProfile::NistIr8547, "ML-KEM-512", None).0,
            Severity::Ok
        );
    }

    #[test]
    fn a_group_of_unknown_size_is_not_called_too_small() {
        for profile in [
            GuidanceProfile::NsaPqc2026,
            GuidanceProfile::AsdPqc,
            GuidanceProfile::NistIr8547,
        ] {
            let (severity, issue) = rate_key_exchange_for_profile(profile, "DH", None);
            assert_eq!(severity, Severity::Medium);
            assert!(
                issue.starts_with("DH: group size not recorded; "),
                "{issue}"
            );
            let (severity, issue) = rate_key_exchange_for_profile(profile, "DH", Some(1024));
            assert_eq!(severity, Severity::High);
            assert!(issue.contains("(below"), "{issue}");
        }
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
        assert!(r.recommendation.contains("boab scan tls --probe-pqc"));

        // Once probed, say what was found instead of asking for another test.
        let probed = |params| {
            assess(&asset(
                AssetType::ProtocolEndpoint,
                "TLS13_AES_256_GCM_SHA384",
                params,
            ))
            .unwrap()
        };
        let refused = probed(
            json!({"tls_version":"TLSv1.3","negotiated_group_codepoint":29,"pqc_probe":"not_supported"}),
        );
        assert_eq!(refused.severity, Severity::Medium);
        assert!(refused.recommendation.contains("no ML-KEM group"));
        let unseen = probed(json!({"tls_version":"TLSv1.3","pqc_probe":"not_supported"}));
        assert_eq!(unseen.severity, Severity::Medium);
        assert_eq!(unseen.issue, "key exchange is classical");
        assert!(probed(
            json!({"tls_version":"TLSv1.3","negotiated_group_codepoint":29,"pqc_probe":"inconclusive"})
        )
        .recommendation
        .contains("was inconclusive"));

        let good = asset(
            AssetType::ProtocolEndpoint,
            "TLS13_AES_256_GCM_SHA384",
            json!({"tls_version":"TLSv1.3","negotiated_group_codepoint":0x11ED}),
        );
        assert_eq!(assess(&good).unwrap().severity, Severity::Ok);

        let asd_hybrid = asset(
            AssetType::ProtocolEndpoint,
            "TLS13_AES_256_GCM_SHA384",
            json!({"tls_version":"TLSv1.3","negotiated_group_codepoint":0x11EC}),
        );
        assert_eq!(
            assess_for_profile(
                GuidanceProfile::AsdPqc,
                &asd_hybrid,
                OffsetDateTime::now_utc()
            )
            .unwrap()
            .severity,
            Severity::Ok
        );
    }

    #[test]
    fn self_signed_and_expired_certificates_flagged() {
        let now = OffsetDateTime::from_unix_timestamp(1_780_000_000).unwrap();
        let a = asset(
            AssetType::Certificate,
            "sha256WithRSAEncryption",
            json!({"subject":"CN=Root","issuer":"CN=Root","key_size_bits":2048,"not_after_unix":2_000_000_000i64}),
        );
        let r = assess_for_profile(GuidanceProfile::NsaPqc2026, &a, now).unwrap();
        assert_eq!((r.action, r.severity, r.root), (3, Severity::High, true));
        assert!(r.issue.contains("past the ASD 2030"));

        // Under ASD PQC, a classical cert valid past 2030 elevates to High.
        let r_asd = assess_for_profile(GuidanceProfile::AsdPqc, &a, now).unwrap();
        assert_eq!(r_asd.severity, Severity::High);
        assert!(r_asd.issue.contains("2030"));

        // An expired certificate elevates to High under every profile.
        let expired = asset(
            AssetType::Certificate,
            "sha256WithRSAEncryption",
            json!({"subject":"CN=Leaf","issuer":"CN=CA","key_size_bits":4096,"not_after_unix":1_700_000_000i64}),
        );
        for prof in [
            GuidanceProfile::NsaPqc2026,
            GuidanceProfile::AsdPqc,
            GuidanceProfile::NistIr8547,
        ] {
            let res = assess_for_profile(prof, &expired, now).unwrap();
            assert_eq!(res.severity, Severity::High);
            assert!(res.issue.contains("certificate expired on 2023-11-14"));
        }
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
        assert!(!r.sources.is_empty());
    }

    #[test]
    fn code_findings_are_capped_at_medium_unless_broken() {
        let mut ecdh = asset(AssetType::Algorithm, "X25519", json!({}));
        ecdh.primitive = Some(Primitive::KeyAgreement);
        assert_eq!(assess(&ecdh).unwrap().severity, Severity::Medium);
        let md5 = asset(AssetType::Algorithm, "MD5", json!({}));
        assert_eq!(assess(&md5).unwrap().severity, Severity::High);
    }

    #[test]
    fn non_approved_curves_rate_high_across_all_profiles_and_markdown_renders_sources() {
        for curve in ["ECDSA-secp256k1", "ECDSA-brainpoolP256r1", "SM2"] {
            assert_eq!(rate_signature(curve, Some(256)).0, Severity::High);
            assert_eq!(rate_signature_asd(curve, Some(256)).0, Severity::High);
            assert_eq!(rate_signature_nist(curve, Some(256)).0, Severity::High);
        }
        // A certificate signed with ecdsa-with-SHA256 or sha256WithRSAEncryption whose
        // leaf key uses a non-approved curve (`secp256k1`, `brainpoolP256r1`, `P-192`)
        // must still rate High across all guidance profiles.
        for (sig, curve, bits) in [
            ("ecdsa-with-SHA256", "secp256k1", 256u64),
            ("sha256WithRSAEncryption", "brainpoolP256r1", 256u64),
            ("sha256WithRSAEncryption", "P-192", 192u64),
        ] {
            let cert = asset(
                AssetType::Certificate,
                sig,
                json!({
                    "key_size_bits": bits,
                    "public_key_curve": curve,
                    "subject": "CN=leaf.example.gov.au",
                    "issuer": "CN=Issuer CA",
                }),
            );
            for profile in [
                GuidanceProfile::NsaPqc2026,
                GuidanceProfile::AsdPqc,
                GuidanceProfile::NistIr8547,
            ] {
                let res = assess_for_profile(profile, &cert, OffsetDateTime::now_utc()).unwrap();
                assert_eq!(
                    res.severity,
                    Severity::High,
                    "expected High for {sig}/{curve} under {profile:?}, got {:?} ({})",
                    res.severity,
                    res.issue
                );
            }
        }
        let a = asset(
            AssetType::Key,
            "ECDSA-secp256k1",
            json!({"key_size_bits": 256}),
        );
        for profile in [
            GuidanceProfile::NsaPqc2026,
            GuidanceProfile::AsdPqc,
            GuidanceProfile::NistIr8547,
        ] {
            let report = check_with_profile(
                profile,
                std::slice::from_ref(&a),
                &[],
                &[],
                OffsetDateTime::now_utc(),
            );
            let md = render_markdown(&report, 5);
            assert!(md.contains(&format!("# {}", profile.heading())));
            assert!(md.contains("## Summary"));
            assert!(md.contains("## Sources"));
            assert!(!md.contains('\u{2014}'));
        }
    }

    #[test]
    fn ism_and_nist_control_ids_map_per_category() {
        let now = OffsetDateTime::now_utc();
        let tls = asset(
            AssetType::ProtocolEndpoint,
            "TLS13_AES_256_GCM_SHA384",
            json!({
                "target": "api.example.gov.au:443",
                "tls_version": "TLSv1.3",
                "negotiated_group": "X25519"
            }),
        );
        let cert = asset(
            AssetType::Certificate,
            "sha256WithRSAEncryption",
            json!({
                "key_size_bits": 2048,
                "subject": "CN=api.example.gov.au",
                "issuer": "CN=CA"
            }),
        );
        let mut dh = asset(
            AssetType::Algorithm,
            "ffdhe2048",
            json!({"key_size_bits": 2048}),
        );
        dh.primitive = Some(Primitive::KeyAgreement);

        let asd = check_with_profile(
            GuidanceProfile::AsdPqc,
            &[tls.clone(), cert.clone(), dh.clone()],
            &[],
            &[],
            now,
        );
        let tls_item = &asd.actions[1].items[0];
        assert!(tls_item.controls.contains(&"ISM-1139".to_string()));
        assert!(tls_item.controls.contains(&"ISM-0469".to_string()));
        assert!(tls_item.controls.contains(&"ISM-1995".to_string()));
        assert!(tls_item.controls.contains(&"ISM-1917".to_string()));

        let cert_item = &asd.actions[3].items[0];
        assert!(cert_item.controls.contains(&"ISM-0471".to_string()));
        assert!(cert_item.controls.contains(&"ISM-1991".to_string()));

        let dh_item = &asd.actions[4].items[0];
        assert!(dh_item.controls.contains(&"ISM-0472".to_string()));

        let txt = render_text(&asd, 5);
        assert!(txt.contains("controls: ISM-1139, ISM-0469, ISM-1995, ISM-1917"));
        let md = render_markdown(&asd, 5);
        assert!(md.contains("| Severity | Asset | Controls |"));
        assert!(md.contains("`ISM-1991`"));

        let nist = check_with_profile(GuidanceProfile::NistIr8547, &[tls, cert], &[], &[], now);
        assert!(nist.actions[1].items[0]
            .controls
            .contains(&"FIPS 203".to_string()));
        assert!(nist.actions[3].items[0]
            .controls
            .contains(&"FIPS 204".to_string()));
    }
}
