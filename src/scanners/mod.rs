//! Scanner implementations. Each scanner produces a `Scan` populated with
//! `Finding` records that the dedup layer then promotes into the inventory.

pub mod cert_store;
pub mod codebase;
pub mod host;
pub mod jks;
pub mod kms;
#[cfg(feature = "pkcs12")]
pub mod pkcs12;
pub mod tls;

use std::path::Path;

use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::model::asset::{AssetType, PqcStatus};
use crate::model::finding::{Confidence, Finding, SourceType};

/// Finding kinds produced by the host crypto, keystore and KMS scanners.
///
/// Every one of them carries `kind`, `host` and `location` inside
/// `parameter_set`, so the inventory and the CBOM can say where the asset
/// lives. See `docs/cbom.md` ("GRiCk import contract").
pub const HOST_CRYPTO_KINDS: &[&str] = &[
    KIND_SSH_HOST_KEY,
    KIND_SSH_AUTHORIZED_KEY,
    KIND_SSH_CONFIG_ALGORITHM,
    KIND_OS_CRYPTO_POLICY,
    KIND_OPENSSL_CONFIG,
    KIND_KEYSTORE_ENTRY,
    KIND_KMS_KEY,
    KIND_VPN_CONNECTION,
    KIND_TLS_SERVER_CONFIG,
];

pub const KIND_SSH_HOST_KEY: &str = "ssh_host_key";
pub const KIND_SSH_AUTHORIZED_KEY: &str = "ssh_authorized_key";
pub const KIND_SSH_CONFIG_ALGORITHM: &str = "ssh_config_algorithm";
pub const KIND_OS_CRYPTO_POLICY: &str = "os_crypto_policy";
pub const KIND_OPENSSL_CONFIG: &str = "openssl_config";
pub const KIND_KEYSTORE_ENTRY: &str = "keystore_entry";
pub const KIND_KMS_KEY: &str = "kms_key";
pub const KIND_VPN_CONNECTION: &str = "vpn_connection";
pub const KIND_TLS_SERVER_CONFIG: &str = "tls_server_config";

/// Asset type for a host crypto finding kind, or `None` for any other kind.
pub fn host_crypto_asset_type(kind: &str) -> Option<AssetType> {
    match kind {
        KIND_SSH_HOST_KEY | KIND_SSH_AUTHORIZED_KEY | KIND_KEYSTORE_ENTRY | KIND_KMS_KEY => {
            Some(AssetType::Key)
        }
        KIND_SSH_CONFIG_ALGORITHM | KIND_VPN_CONNECTION => Some(AssetType::Algorithm),
        KIND_OS_CRYPTO_POLICY | KIND_OPENSSL_CONFIG | KIND_TLS_SERVER_CONFIG => {
            Some(AssetType::ProtocolEndpoint)
        }
        _ => None,
    }
}

/// Inventory dedup key for a host crypto asset. Built only from fields that
/// are stored in `parameter_set`, so the key computed from a fresh finding and
/// the key computed from an inventory entry always agree.
pub fn host_crypto_dedup_key(kind: &str, algorithm_name: &str, params: &Value) -> Option<String> {
    let s = |k: &str| params.get(k).and_then(|v| v.as_str()).unwrap_or("");
    let key = match kind {
        KIND_SSH_HOST_KEY => {
            let id = if s("fingerprint_sha256").is_empty() {
                s("location")
            } else {
                s("fingerprint_sha256")
            };
            format!("ssh_host_key:{}:{}", s("host"), id)
        }
        // One key can be accepted in many files, and each has to be updated.
        KIND_SSH_AUTHORIZED_KEY => format!(
            "ssh_authorized_key:{}:{}:{}",
            s("host"),
            s("location"),
            s("fingerprint_sha256")
        ),
        KIND_SSH_CONFIG_ALGORITHM => format!(
            "ssh_alg:{}:{}:{}",
            s("host"),
            s("directive"),
            if s("ssh_name").is_empty() {
                algorithm_name.to_ascii_lowercase()
            } else {
                s("ssh_name").to_ascii_lowercase()
            }
        ),
        KIND_OS_CRYPTO_POLICY => format!("crypto_policy:{}", s("host")),
        KIND_OPENSSL_CONFIG => format!("openssl_config:{}:{}", s("host"), s("location")),
        KIND_KEYSTORE_ENTRY => format!("keystore:{}:{}:{}", s("host"), s("location"), s("alias")),
        // The full reference: related multi-Region AWS keys share a KeyId.
        KIND_KMS_KEY => format!("kms:{}:{}", s("provider"), s("key_ref")),
        KIND_VPN_CONNECTION => format!("vpn:{}:{}:{}", s("host"), s("location"), s("connection")),
        KIND_TLS_SERVER_CONFIG => format!(
            "tls_server_config:{}:{}:{}",
            s("host"),
            s("location"),
            s("server_name")
        ),
        _ => return None,
    };
    Some(key)
}

pub(crate) fn pqc_status_str(s: PqcStatus) -> &'static str {
    match s {
        PqcStatus::Vulnerable => "vulnerable",
        PqcStatus::Hybrid => "hybrid",
        PqcStatus::Resistant => "resistant",
        PqcStatus::SymmetricOk => "symmetric_ok",
        PqcStatus::Unknown => "unknown",
    }
}

/// Fields shared by every host crypto finding.
pub(crate) struct HostAsset<'a> {
    pub kind: &'static str,
    pub host: &'a str,
    pub location: &'a str,
    /// Display name for the inventory entry. Unique per asset.
    pub asset_name: String,
    /// Canonical algorithm name used by the scoring rubric.
    pub algorithm_name: String,
    pub pqc_status: PqcStatus,
    /// `parameter_set.primitive`, in the snake_case `Primitive` spelling.
    pub primitive: Option<&'static str>,
    pub key_size_bits: Option<u64>,
    /// Kind-specific metadata. Never contains key material or secrets.
    pub extra: Map<String, Value>,
}

impl HostAsset<'_> {
    pub fn into_finding(
        self,
        scan_id: Uuid,
        source_type: SourceType,
        confidence: Confidence,
    ) -> Finding {
        let mut params = Map::new();
        params.insert("kind".into(), Value::from(self.kind));
        params.insert("host".into(), Value::from(self.host));
        params.insert("location".into(), Value::from(self.location));
        if let Some(p) = self.primitive {
            params.insert("primitive".into(), Value::from(p));
        }
        if let Some(b) = self.key_size_bits {
            params.insert("key_size_bits".into(), Value::from(b));
        }
        for (k, v) in self.extra {
            params.entry(k).or_insert(v);
        }
        let asset_key = host_crypto_dedup_key(
            self.kind,
            &self.algorithm_name,
            &Value::Object(params.clone()),
        )
        .unwrap_or_default();
        params.insert("asset_key".into(), Value::from(asset_key));
        let source_location = format!("{}:{}", self.host, self.location);
        Finding::new(
            scan_id,
            source_type,
            source_location,
            json!({
                "kind": self.kind,
                "asset_name": self.asset_name,
                "algorithm_name": self.algorithm_name,
                "pqc_status": pqc_status_str(self.pqc_status),
                "target": self.location,
                "parameter_set": Value::Object(params),
            }),
            confidence,
        )
    }
}

/// Best-effort label for the machine Boab runs on. Reads no network state.
pub fn local_host_label() -> String {
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(v) = std::env::var(var) {
            let v = v.trim();
            if !v.is_empty() {
                return v.to_string();
            }
        }
    }
    for file in ["/etc/hostname", "/proc/sys/kernel/hostname"] {
        if let Some(h) = read_hostname_file(Path::new(file)) {
            return h;
        }
    }
    "localhost".to_string()
}

/// First non-empty, non-comment line of a hostname file.
pub(crate) fn read_hostname_file(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    raw.lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
}

/// Canonical name and status for a certificate public key algorithm with an
/// optional named EC curve (e.g. `P-256`, `secp256k1`, `brainpoolP256r1`, `SM2`).
pub(crate) fn classify_public_key_with_curve(
    pk_algorithm: &str,
    key_bits: Option<u64>,
    curve: Option<&str>,
) -> (String, PqcStatus, &'static str) {
    let lower = pk_algorithm.to_ascii_lowercase();
    if lower == "rsa" {
        return ("RSA".into(), PqcStatus::Vulnerable, "signature");
    }
    if lower == "dsa" {
        return ("DSA".into(), PqcStatus::Vulnerable, "signature");
    }
    if lower == "sm2" {
        return ("SM2".into(), PqcStatus::Vulnerable, "signature");
    }
    if lower == "ec" {
        let name = match curve {
            Some("SM2") => "SM2".to_string(),
            Some("P-256") => "ECDSA-P256".to_string(),
            Some("P-384") => "ECDSA-P384".to_string(),
            Some("P-521") => "ECDSA-P521".to_string(),
            Some("P-224") => "ECDSA-P224".to_string(),
            Some("P-192") => "ECDSA-P192".to_string(),
            Some(other) => format!("ECDSA-{other}"),
            None => match key_bits {
                Some(256) => "ECDSA-P256".to_string(),
                Some(384) => "ECDSA-P384".to_string(),
                Some(521) => "ECDSA-P521".to_string(),
                _ => "ECDSA".to_string(),
            },
        };
        return (name, PqcStatus::Vulnerable, "signature");
    }
    if lower == "ed25519" || lower == "ed448" {
        return (pk_algorithm.into(), PqcStatus::Vulnerable, "signature");
    }
    if lower == "x25519" || lower == "x448" {
        return (pk_algorithm.into(), PqcStatus::Vulnerable, "key_agreement");
    }
    if is_pqc_name(pk_algorithm) {
        let prim = if lower.contains("ml-kem") || lower.contains("mlkem") {
            "kem"
        } else {
            "signature"
        };
        return (pk_algorithm.into(), PqcStatus::Resistant, prim);
    }
    (pk_algorithm.into(), PqcStatus::Unknown, "signature")
}

/// Friendly name for a certificate signature algorithm OID (the OID itself
/// when unrecognised). Shared by the TLS and certificate store scanners.
pub(crate) fn friendly_sig_oid(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.2" => "md2WithRSAEncryption",
        "1.2.840.113549.1.1.4" => "md5WithRSAEncryption",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption",
        "1.2.840.113549.1.1.10" => "rsassa-pss",
        "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption",
        "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption",
        "1.2.840.113549.1.1.14" => "sha224WithRSAEncryption",
        "1.2.840.10040.4.3" => "dsa-with-SHA1",
        "2.16.840.1.101.3.4.3.1" => "dsa-with-SHA224",
        "2.16.840.1.101.3.4.3.2" => "dsa-with-SHA256",
        "2.16.840.1.101.3.4.3.3" => "dsa-with-SHA384",
        "2.16.840.1.101.3.4.3.4" => "dsa-with-SHA512",
        "2.16.840.1.101.3.4.3.9" => "ecdsa-with-SHA3-224",
        "2.16.840.1.101.3.4.3.10" => "ecdsa-with-SHA3-256",
        "2.16.840.1.101.3.4.3.11" => "ecdsa-with-SHA3-384",
        "2.16.840.1.101.3.4.3.12" => "ecdsa-with-SHA3-512",
        "2.16.840.1.101.3.4.3.13" => "rsassa-pkcs1-v1_5-with-SHA3-224",
        "2.16.840.1.101.3.4.3.14" => "rsassa-pkcs1-v1_5-with-SHA3-256",
        "2.16.840.1.101.3.4.3.15" => "rsassa-pkcs1-v1_5-with-SHA3-384",
        "2.16.840.1.101.3.4.3.16" => "rsassa-pkcs1-v1_5-with-SHA3-512",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.1" => "ecdsa-with-SHA224",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "1.2.156.10197.1.501" => "SM2-with-SM3",
        _ => return pqc_oid_name(oid).unwrap_or(oid).to_string(),
    }
    .to_string()
}

/// Friendly name for a subject public key algorithm OID.
pub(crate) fn friendly_pk_oid(oid: &str) -> String {
    match oid {
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => "RSA",
        "1.2.840.10040.4.1" => "DSA",
        "1.2.840.10045.2.1" => "EC",
        "1.3.101.110" => "X25519",
        "1.3.101.111" => "X448",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "1.2.156.10197.1.301" => "SM2",
        _ => return pqc_oid_name(oid).unwrap_or(oid).to_string(),
    }
    .to_string()
}

/// NIST FIPS 203, 204, 205 and SP 800-208 algorithm identifiers. ML-DSA,
/// SLH-DSA, and HSS-LMS/XMSS use the same OID for the key and the signature.
fn pqc_oid_name(oid: &str) -> Option<&'static str> {
    Some(match oid {
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "2.16.840.1.101.3.4.3.20" => "SLH-DSA-SHA2-128s",
        "2.16.840.1.101.3.4.3.21" => "SLH-DSA-SHA2-128f",
        "2.16.840.1.101.3.4.3.22" => "SLH-DSA-SHA2-192s",
        "2.16.840.1.101.3.4.3.23" => "SLH-DSA-SHA2-192f",
        "2.16.840.1.101.3.4.3.24" => "SLH-DSA-SHA2-256s",
        "2.16.840.1.101.3.4.3.25" => "SLH-DSA-SHA2-256f",
        "2.16.840.1.101.3.4.3.26" => "SLH-DSA-SHAKE-128s",
        "2.16.840.1.101.3.4.3.27" => "SLH-DSA-SHAKE-128f",
        "2.16.840.1.101.3.4.3.28" => "SLH-DSA-SHAKE-192s",
        "2.16.840.1.101.3.4.3.29" => "SLH-DSA-SHAKE-192f",
        "2.16.840.1.101.3.4.3.30" => "SLH-DSA-SHAKE-256s",
        "2.16.840.1.101.3.4.3.31" => "SLH-DSA-SHAKE-256f",
        "2.16.840.1.101.3.4.4.1" => "ML-KEM-512",
        "2.16.840.1.101.3.4.4.2" => "ML-KEM-768",
        "2.16.840.1.101.3.4.4.3" => "ML-KEM-1024",
        // RFC 8708 / NIST SP 800-208 stateful hash-based signatures.
        "1.2.840.113549.1.9.16.3.17" => "HSS-LMS",
        "1.3.6.1.5.5.7.6.34" => "XMSS",
        _ => return None,
    })
}

/// True for a NIST post-quantum algorithm name from [`pqc_oid_name`].
pub(crate) fn is_pqc_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    [
        "ml-dsa", "mldsa", "slh-dsa", "slhdsa", "ml-kem", "mlkem", "fn-dsa", "fndsa", "hss-lms",
        "xmss",
    ]
    .iter()
    .any(|p| lower.contains(p))
}

/// PQC status of a certificate. Both halves count: a classical key certified
/// by a post-quantum CA is still quantum-vulnerable, and so is a post-quantum
/// key under a classical signature.
pub(crate) fn certificate_pqc_status(sig_name: &str, pk_name: &str) -> PqcStatus {
    let classical = |name: &str| {
        let lower = name.to_ascii_lowercase();
        !is_pqc_name(name)
            && (lower == "ec"
                || [
                    "sha1", "md5", "md2", "rsa", "dsa", "ed25519", "ed448", "x25519", "x448", "sm2",
                ]
                .iter()
                .any(|p| lower.contains(p)))
    };
    if classical(sig_name) || (is_pqc_name(sig_name) && classical(pk_name)) {
        PqcStatus::Vulnerable
    } else if is_pqc_name(sig_name) && is_pqc_name(pk_name) {
        PqcStatus::Resistant
    } else {
        PqcStatus::Unknown
    }
}

/// Public key size recorded on certificate and keystore findings.
pub(crate) fn certificate_key_bits(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> Option<u64> {
    use x509_parser::public_key::PublicKey;
    match cert
        .public_key()
        .algorithm
        .algorithm
        .to_id_string()
        .as_str()
    {
        "1.3.101.112" => return Some(256), // Ed25519
        "1.3.101.113" => return Some(456), // Ed448
        _ => {}
    }
    let mut key = cert.public_key().clone();
    // An RSA key that is only for PSS signatures has the same form under another OID.
    if key.algorithm.algorithm == x509_parser::oid_registry::OID_PKCS1_RSASSAPSS {
        key.algorithm.algorithm = x509_parser::oid_registry::OID_PKCS1_RSAENCRYPTION;
    }
    let bits = match key.parsed().ok()? {
        PublicKey::RSA(rsa) => Some(rsa.key_size() as u64).filter(|b| *b > 0),
        // The named curve gives the real size; the point width does not for
        // P-521 (it is byte-aligned to 528 bits).
        PublicKey::EC(ec) => {
            ec_curve_bits(cert).or_else(|| Some(ec.key_size() as u64).filter(|b| *b > 0))
        }
        PublicKey::DSA(y) => {
            let trimmed = y
                .iter()
                .position(|&b| b != 0)
                .map(|i| &y[i..])
                .unwrap_or(&[]);
            (!trimmed.is_empty()).then_some((trimmed.len() * 8) as u64)
        }
        _ => None,
    };
    bits
}

pub(crate) fn ec_curve_name(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> Option<&'static str> {
    let params = cert.public_key().algorithm.parameters.as_ref()?;
    match params.as_oid().ok()?.to_id_string().as_str() {
        "1.2.840.10045.3.1.7" => Some("P-256"),
        "1.3.132.0.34" => Some("P-384"),
        "1.3.132.0.35" => Some("P-521"),
        "1.3.132.0.10" => Some("secp256k1"),
        "1.2.840.10045.3.1.1" => Some("P-192"),
        "1.3.132.0.33" => Some("P-224"),
        "1.3.36.3.3.2.8.1.1.7" => Some("brainpoolP256r1"),
        "1.3.36.3.3.2.8.1.1.11" => Some("brainpoolP384r1"),
        "1.3.36.3.3.2.8.1.1.13" => Some("brainpoolP512r1"),
        "1.2.156.10197.1.301" => Some("SM2"),
        _ => None,
    }
}

/// Returns the named curve when it is outside the standard NIST P-256/P-384/P-521
/// family (e.g. `secp256k1`, `brainpoolP256r1`, `SM2`, `P-192`, `P-224`).
pub(crate) fn non_nist_ec_curve(
    cert: &x509_parser::certificate::X509Certificate<'_>,
) -> Option<&'static str> {
    ec_curve_name(cert).filter(|c| !matches!(*c, "P-256" | "P-384" | "P-521"))
}

pub(crate) fn ec_curve_bits(cert: &x509_parser::certificate::X509Certificate<'_>) -> Option<u64> {
    match ec_curve_name(cert)? {
        "P-256" | "secp256k1" | "brainpoolP256r1" | "SM2" => Some(256),
        "P-384" | "brainpoolP384r1" => Some(384),
        "P-521" => Some(521),
        "brainpoolP512r1" => Some(512),
        "P-192" => Some(192),
        "P-224" => Some(224),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certificate_status_needs_both_key_and_signature_to_be_post_quantum() {
        let status = |sig: &str, pk: &str| {
            certificate_pqc_status(&friendly_sig_oid(sig), &friendly_pk_oid(pk))
        };
        const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
        const RSA_KEY: &str = "1.2.840.113549.1.1.1";
        const EC_KEY: &str = "1.2.840.10045.2.1";
        assert_eq!(friendly_sig_oid(ML_DSA_65), "ML-DSA-65");
        assert_eq!(status(ML_DSA_65, ML_DSA_65), PqcStatus::Resistant);
        assert_eq!(
            status(ML_DSA_65, "2.16.840.1.101.3.4.4.2"),
            PqcStatus::Resistant
        );
        assert_eq!(status(ML_DSA_65, RSA_KEY), PqcStatus::Vulnerable);
        assert_eq!(status(ML_DSA_65, EC_KEY), PqcStatus::Vulnerable);
        assert_eq!(
            status("1.2.840.113549.1.1.11", ML_DSA_65),
            PqcStatus::Vulnerable
        );
        assert_eq!(status("1.2.840.10045.4.1", EC_KEY), PqcStatus::Vulnerable);
        assert_eq!(status("1.2.3.4", EC_KEY), PqcStatus::Unknown);
        // Stateful hash-based signature OIDs (RFC 8708 / SP 800-208) and SM2.
        const HSS_LMS: &str = "1.2.840.113549.1.9.16.3.17";
        const SM2_SIG: &str = "1.2.156.10197.1.501";
        const SM2_PK: &str = "1.2.156.10197.1.301";
        assert_eq!(friendly_sig_oid(HSS_LMS), "HSS-LMS");
        assert_eq!(status(HSS_LMS, HSS_LMS), PqcStatus::Resistant);
        assert_eq!(friendly_sig_oid(SM2_SIG), "SM2-with-SM3");
        assert_eq!(status(SM2_SIG, SM2_PK), PqcStatus::Vulnerable);

        // Non-NIST curves preserve their exact curve identity instead of collapsing to P-256.
        assert_eq!(
            classify_public_key_with_curve("EC", Some(256), Some("secp256k1")).0,
            "ECDSA-secp256k1"
        );
        assert_eq!(
            classify_public_key_with_curve("EC", Some(256), Some("brainpoolP256r1")).0,
            "ECDSA-brainpoolP256r1"
        );
        assert_eq!(
            classify_public_key_with_curve("EC", Some(256), Some("SM2")).0,
            "SM2"
        );
    }

    #[test]
    fn every_kind_has_an_asset_type_and_key() {
        for kind in HOST_CRYPTO_KINDS {
            assert!(host_crypto_asset_type(kind).is_some(), "{kind}");
            assert!(host_crypto_dedup_key(kind, "x", &json!({})).is_some());
        }
        assert!(host_crypto_asset_type("algorithm_match").is_none());
        assert!(host_crypto_dedup_key("algorithm_match", "x", &json!({})).is_none());
    }
}
