//! Certificate store scanner. Walks a directory for PEM/DER/PKCS#12/JKS
//! certificates and parses each one with `x509-parser`.
//!
//! Keystores (PKCS#12, JKS, JCEKS) also produce one `keystore_entry` finding
//! per alias, with the key algorithm and size taken from the entry's
//! certificate public key. Private key bytes are never recorded or logged.
//!
//! How each format treats private key bytes:
//! - JKS and JCEKS: protected key blobs are skipped by length and never
//!   decrypted or decoded (`src/scanners/jks.rs`).
//! - PKCS#12: the `p12-keystore` importer decrypts shrouded key bags with the
//!   store password as part of parsing and holds the plaintext in memory until
//!   the store is dropped at the end of `parse_pkcs12`. Boab never reads those
//!   bytes (`PrivateKeyChain::key` is not called) and they never leave the
//!   function. Use a certificate-only truststore, or JKS, where even in-memory
//!   decryption is not acceptable.

use std::borrow::Cow;
use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use once_cell::sync::Lazy;
use regex::Regex;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Maximum certificate or keystore file size read into memory (32 MiB).
const MAX_CERT_FILE_BYTES: u64 = 32 * 1024 * 1024;

use crate::model::asset::PqcStatus;
use crate::model::finding::{Confidence, Finding, SourceType};
use crate::model::scan::{Scan, ScanStatus, ScanType};
use crate::scanners::{
    certificate_key_bits, certificate_pqc_status, classify_public_key_with_curve, ec_curve_name,
    friendly_pk_oid, friendly_sig_oid, non_nist_ec_curve, pqc_status_str, HostAsset,
    KIND_KEYSTORE_ENTRY,
};

#[derive(Debug, Clone, Default)]
pub struct CertStoreOptions {
    pub password_file: Option<PathBuf>,
    pub name: Option<String>,
    /// Host label recorded on keystore entries. Defaults to the local host name.
    pub host: Option<String>,
}

const SUPPORTED_EXTS: &[&str] = &[
    "pem", "crt", "cer", "der", "p7b", "p12", "pfx", "jks", "jceks",
];

/// Text files that can hold certificates among other settings: Kubernetes
/// manifests and kubeconfigs, Terraform files and state, and OpenVPN profiles.
const TEXT_EXTS: &[&str] = &[
    "yaml",
    "yml",
    "json",
    "conf",
    "kubeconfig",
    "tf",
    "tfstate",
    "ovpn",
];

/// Start of a certificate in PEM, and the same text in base64, which is how
/// Kubernetes stores it. Nothing else is decoded, and so no private key is.
const PEM_START: &str = "-----BEGIN ";
const PEM_START_BASE64: &str = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t";

pub fn scan_path(path: &Path, options: &CertStoreOptions) -> Result<Scan> {
    let root = path
        .canonicalize()
        .with_context(|| format!("could not resolve cert store path {}", path.display()))?;
    let mut scan = Scan::new(
        options
            .name
            .clone()
            .unwrap_or_else(|| format!("certs:{}", root.display())),
        ScanType::CertificateStore,
        root.display().to_string(),
    );
    scan.status = ScanStatus::Running;
    scan.config = json!({
        "password_provided": options.password_file.is_some(),
    });

    let password = match &options.password_file {
        Some(p) => Some(load_password(p)?),
        None => None,
    };

    let host = options
        .host
        .clone()
        .unwrap_or_else(crate::scanners::local_host_label);
    let scan_id = scan.id;
    let mut collection_errors: Vec<String> = Vec::new();
    let walked = walk_files(&root, |file| {
        let ext = file
            .extension()
            .and_then(|s| s.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if !SUPPORTED_EXTS.contains(&ext.as_str()) {
            // A file that was named, such as `~/.kube/config`, needs no extension.
            let named = file == root;
            if named || TEXT_EXTS.contains(&ext.as_str()) {
                match crate::storage::read_bytes_bounded(file, MAX_CERT_FILE_BYTES) {
                    Ok(bytes) => scan
                        .findings
                        .extend(certificates_in_text(scan_id, file, &bytes)),
                    Err(e) if named => collection_errors.push(format!("{}: {e}", file.display())),
                    // Most text files hold no certificate, so this says nothing.
                    Err(e) => tracing::debug!("{} not searched: {e}", file.display()),
                }
            }
            return;
        }
        let parsed = parse_cert_file(
            scan_id,
            file,
            ext.as_str(),
            password.as_deref().map(String::as_str),
            &host,
        );
        let error = match parsed {
            Ok(mut parsed) => {
                scan.findings.append(&mut parsed.findings);
                parsed.error
            }
            Err(e) => Some(e.to_string()),
        };
        if let Some(e) = error {
            let msg = format!("{}: {e}", file.display());
            tracing::warn!("certificate collection error: {msg}");
            collection_errors.push(msg);
        }
    });

    if !walked {
        collection_errors.push("directory walk encountered unreadable entries".into());
    }
    if !collection_errors.is_empty() {
        scan.error_message = Some(if collection_errors.len() == 1 {
            format!(
                "incomplete certificate collection: {}",
                collection_errors[0]
            )
        } else {
            format!(
                "incomplete certificate collection ({} errors; first: {})",
                collection_errors.len(),
                collection_errors[0]
            )
        });
        scan.config["collection_errors"] = json!(collection_errors);
    }
    if let Some(label) = options.host.as_deref() {
        scan.config["host"] = json!(label);
    }
    // Legacy store formats may yield placeholders, so absence cannot retire a prior alias.
    scan.status = ScanStatus::Completed;
    scan.completed_at = Some(OffsetDateTime::now_utc());
    Ok(scan)
}

fn load_password(path: &Path) -> Result<Zeroizing<String>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mode = meta.permissions().mode();
            if mode & 0o077 != 0 {
                tracing::warn!(
                    "password file {} has permissive mode {:04o}; recommend `chmod 600`",
                    path.display(),
                    mode & 0o777
                );
            }
        }
    }
    let raw = Zeroizing::new(
        crate::storage::read_text(path, 64 * 1024)
            .with_context(|| format!("could not read password file {}", path.display()))?,
    );
    Ok(Zeroizing::new(raw.trim().to_string()))
}

fn walk_files<F: FnMut(&Path)>(root: &Path, mut f: F) -> bool {
    use ignore::WalkBuilder;
    let walker = WalkBuilder::new(root)
        .hidden(true)
        .git_ignore(false)
        .require_git(false)
        // The same tree always gives the same scan, and the same first error.
        .sort_by_file_path(|a, b| a.cmp(b))
        .build();
    let mut complete = true;
    for entry in walker {
        let Ok(dent) = entry else {
            complete = false;
            continue;
        };
        if dent.file_type().map(|t| t.is_file()).unwrap_or(false) {
            f(dent.path());
        }
    }
    complete
}

fn parse_cert_file(
    scan_id: Uuid,
    file: &Path,
    ext: &str,
    _password: Option<&str>,
    _host: &str,
) -> Result<Parsed> {
    let bytes = crate::storage::read_bytes_bounded(file, MAX_CERT_FILE_BYTES)?;
    let findings = match ext {
        "pem" | "crt" | "cer" | "p7b" => return Ok(parse_pem_or_der(scan_id, file, &bytes)),
        "der" => parse_der(scan_id, file, &bytes),
        #[cfg(feature = "pkcs12")]
        "p12" | "pfx" => parse_pkcs12(scan_id, file, &bytes, _password, _host),
        #[cfg(not(feature = "pkcs12"))]
        "p12" | "pfx" => Ok(vec![keystore_placeholder(
            scan_id,
            file,
            "PKCS12 (feature disabled)",
        )]),
        // JKS and JCEKS are read by the in-tree parser. Java 9+ writes PKCS#12
        // into `.jks` files by default, so fall back to PKCS#12 when the magic
        // bytes are not JKS/JCEKS. Anything unreadable still appears as a
        // placeholder.
        "jks" | "jceks" => {
            if crate::scanners::jks::is_jks(&bytes) {
                match parse_jks(scan_id, file, &bytes, _password, _host) {
                    Ok(f) => Ok(f),
                    Err(e) => {
                        tracing::debug!("JKS parse failed for {}: {}", file.display(), e);
                        Ok(vec![keystore_placeholder(
                            scan_id,
                            file,
                            "JKS (could not be parsed; convert to PKCS12 with keytool)",
                        )])
                    }
                }
            } else {
                #[cfg(feature = "pkcs12")]
                if let Ok(findings) = parse_pkcs12(scan_id, file, &bytes, _password, _host) {
                    return Ok(Parsed {
                        findings,
                        error: None,
                    });
                }
                tracing::debug!(
                    "JKS/PKCS12 parse failed for {}: unrecognised keystore format",
                    file.display()
                );
                Ok(vec![keystore_placeholder(
                    scan_id,
                    file,
                    "JKS (could not be parsed; convert to PKCS12 with keytool)",
                )])
            }
        }
        _ => Ok(Vec::new()),
    }?;
    Ok(Parsed {
        findings,
        error: None,
    })
}

#[allow(dead_code)]
fn keystore_placeholder(scan_id: Uuid, file: &Path, kind: &str) -> Finding {
    Finding::new(
        scan_id,
        SourceType::File,
        file.display().to_string(),
        json!({
            "kind": "cert_or_keystore_file",
            "store_type": kind,
        }),
        Confidence::Low,
    )
}

/// Certificates read from one file, and why the file is incomplete if any
/// certificate in it could not be read.
struct Parsed {
    findings: Vec<Finding>,
    error: Option<String>,
}

/// PEM bundles (certificates and PKCS#7), or a single DER certificate or
/// PKCS#7 bundle. Keys, requests and parameters in a bundle are ignored.
fn parse_pem_or_der(scan_id: Uuid, file: &Path, bytes: &[u8]) -> Parsed {
    use x509_parser::pem::Pem;
    let mut findings = Vec::new();
    let mut error = None;
    if !bytes.windows(11).any(|w| w == b"-----BEGIN ") {
        for der in pkcs7_certificates(bytes).unwrap_or_else(|| vec![bytes]) {
            match finding_from_der(scan_id, file, der) {
                Ok(f) => findings.push(f),
                Err(e) => error = Some(e.to_string()),
            }
        }
        return Parsed { findings, error };
    }
    let mut blocks = 0usize;
    for pem in Pem::iter_from_buffer(bytes) {
        blocks += 1;
        let pem = match pem {
            Ok(pem) => pem,
            Err(e) => {
                error = Some(format!("PEM block {blocks}: {e}"));
                break;
            }
        };
        let ders = match pem.label.as_str() {
            "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
                Some(vec![pem.contents.as_slice()])
            }
            "PKCS7" | "PKCS #7 SIGNED DATA" | "CMS" => pkcs7_certificates(&pem.contents),
            _ => continue,
        };
        let parsed = ders.is_some_and(|ders| {
            ders.into_iter().fold(true, |ok, der| {
                let finding = finding_from_der(scan_id, file, der);
                let parsed = finding.is_ok();
                findings.extend(finding);
                ok && parsed
            })
        });
        if !parsed {
            error = Some(format!("PEM block {blocks} ({}): x509 parse", pem.label));
        }
    }
    Parsed { findings, error }
}

/// Certificates inside a text file, each once. A block that is not a real
/// certificate is likely to be an example, so it is not an error.
fn certificates_in_text(scan_id: Uuid, file: &Path, bytes: &[u8]) -> Vec<Finding> {
    // JSON escapes a new line, twice in `kubectl.kubernetes.io/last-applied-configuration`.
    static BLOCK: Lazy<Regex> = Lazy::new(|| {
        Regex::new(&format!(
            r"-----BEGIN (?:X509 )?CERTIFICATE-----((?:[A-Za-z0-9+/= \t\r\n]|\\+[nr])*)-----END |({PEM_START_BASE64}[A-Za-z0-9+/]+=*)"
        ))
        .expect("valid regex")
    });
    static ESCAPE: Lazy<Regex> = Lazy::new(|| Regex::new(r"\\+[nr]|\s").expect("valid regex"));
    fn blocks(text: &str, ders: &mut Vec<Vec<u8>>, nested: bool) {
        use base64::{engine::general_purpose::STANDARD, Engine};
        for found in BLOCK.captures_iter(text) {
            if let Some(body) = found.get(1) {
                ders.extend(STANDARD.decode(ESCAPE.replace_all(body.as_str(), "").as_bytes()));
            } else if let (false, Some(Ok(inner))) =
                (nested, found.get(2).map(|m| STANDARD.decode(m.as_str())))
            {
                blocks(&String::from_utf8_lossy(&inner), ders, true);
            }
        }
    }
    let text = crate::storage::decode_utf16(bytes)
        .map(Cow::Owned)
        .unwrap_or_else(|| String::from_utf8_lossy(bytes));
    let mut ders = Vec::new();
    if text.contains(PEM_START) || text.contains(PEM_START_BASE64) {
        blocks(&text, &mut ders, false);
    }
    let mut seen = HashSet::new();
    ders.iter()
        .filter(|der| seen.insert(der.as_slice()))
        .filter_map(|der| finding_from_der(scan_id, file, der).ok())
        .collect()
}

/// One DER element: (tag, contents, whole element, rest of the input).
type DerElement<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

/// Split off one definite-length DER element.
fn der_element(b: &[u8]) -> Option<DerElement<'_>> {
    let (tag, first) = (*b.first()?, *b.get(1)?);
    let (header, len) = if first < 0x80 {
        (2, first as usize)
    } else {
        let n = (first & 0x7f) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let len = b
            .get(2..2 + n)?
            .iter()
            .fold(0usize, |l, x| (l << 8) | *x as usize);
        (2 + n, len)
    };
    let end = header.checked_add(len)?;
    Some((tag, b.get(header..end)?, &b[..end], &b[end..]))
}

/// DER certificates carried by a PKCS#7 `SignedData` bundle (RFC 2315), or
/// `None` when the bytes are not one.
fn pkcs7_certificates(bytes: &[u8]) -> Option<Vec<&[u8]>> {
    const SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
    let expect = |b, tag| der_element(b).filter(|e| e.0 == tag);
    let (_, content_info, _, _) = expect(bytes, 0x30)?;
    let (_, oid, _, rest) = expect(content_info, 0x06)?;
    if oid != SIGNED_DATA {
        return None;
    }
    let (_, explicit, _, _) = expect(rest, 0xa0)?;
    let (_, signed_data, _, _) = expect(explicit, 0x30)?;
    let (_, _, _, rest) = expect(signed_data, 0x02)?; // version
    let (_, _, _, rest) = expect(rest, 0x31)?; // digestAlgorithms
    let (_, _, _, rest) = expect(rest, 0x30)?; // contentInfo
    let mut certs = Vec::new();
    // `certificates` is optional: a bundle may hold only CRLs.
    if let Some((_, mut set, _, _)) = expect(rest, 0xa0) {
        while !set.is_empty() {
            let (_, _, whole, next) = der_element(set)?;
            certs.push(whole);
            set = next;
        }
    }
    Some(certs)
}

fn parse_der(scan_id: Uuid, file: &Path, bytes: &[u8]) -> Result<Vec<Finding>> {
    let f = finding_from_der(scan_id, file, bytes)?;
    Ok(vec![f])
}

#[cfg(feature = "pkcs12")]
fn parse_pkcs12(
    scan_id: Uuid,
    file: &Path,
    bytes: &[u8],
    password: Option<&str>,
    host: &str,
) -> Result<Vec<Finding>> {
    use p12_keystore::{KeyStore, KeyStoreEntry, Pkcs12ImportPolicy};
    // `from_pkcs12` verifies the MAC only when the file carries one, so
    // record whether there was one to verify.
    let mac_present = pkcs12_has_mac(bytes);
    let store =
        KeyStore::from_pkcs12(bytes, password.unwrap_or(""), Pkcs12ImportPolicy::Relaxed)
            .context("not a readable PKCS#12 store (wrong or missing password, or damaged file)")?;
    let mut out = Vec::new();
    let mut entries = Vec::new();
    for (alias, entry) in store.entries() {
        match entry {
            KeyStoreEntry::Certificate(c) => {
                if let Ok(f) = finding_from_der(scan_id, file, c.as_der()) {
                    out.push(f);
                }
                entries.push((alias.clone(), "trusted_certificate", vec![c.as_der()]));
            }
            // Only the certificate chain is read. `chain.key()` is never called.
            KeyStoreEntry::PrivateKeyChain(chain) => {
                for c in chain.certs() {
                    if let Ok(f) = finding_from_der(scan_id, file, c.as_der()) {
                        out.push(f);
                    }
                }
                let certs = chain.certs().iter().map(|c| c.as_der()).collect();
                entries.push((alias.clone(), "private_key", certs));
            }
            KeyStoreEntry::Secret(_) => {}
        }
    }
    let meta = KeystoreMeta {
        store_type: "PKCS12",
        // A successful parse with a MAC means the MAC matched; without one,
        // nothing was checked.
        integrity_verified: mac_present.then_some(true),
    };
    for (alias, entry_type, certs) in entries {
        out.push(keystore_entry_finding(
            scan_id, file, host, &meta, &alias, entry_type, &certs, None,
        ));
    }
    Ok(out)
}

/// True when a PFX carries `macData`: the outer SEQUENCE has a third element
/// after `version` and `authSafe`. Handles both DER definite length and BER
/// indefinite length (which `openssl pkcs12 -export` commonly emits).
#[cfg(feature = "pkcs12")]
fn pkcs12_has_mac(bytes: &[u8]) -> bool {
    /// Advance past one BER/DER TLV element at `pos`, returning the next offset.
    fn skip_tlv(b: &[u8], pos: usize, depth: usize) -> Option<usize> {
        if depth > 32 {
            return None;
        }
        let tag = *b.get(pos)?;
        let mut i = pos + 1;
        if tag & 0x1F == 0x1F {
            loop {
                let tb = *b.get(i)?;
                i += 1;
                if tb & 0x80 == 0 {
                    break;
                }
            }
        }
        let first = *b.get(i)?;
        i += 1;
        if first == 0x80 {
            // Indefinite length: only valid on constructed tags; ends with 0x00 0x00.
            if tag & 0x20 == 0 {
                return None;
            }
            while b.get(i..i + 2) != Some(&[0x00, 0x00]) {
                i = skip_tlv(b, i, depth + 1)?;
            }
            return Some(i + 2);
        }
        let len = if first < 0x80 {
            first as usize
        } else {
            let n = (first & 0x7F) as usize;
            if n == 0 || n > 4 {
                return None;
            }
            let mut l = 0usize;
            for k in 0..n {
                l = (l << 8) | *b.get(i + k)? as usize;
            }
            i += n;
            l
        };
        let end = i.checked_add(len)?;
        (end <= b.len()).then_some(end)
    }

    // Outer PFX must be a SEQUENCE (0x30).
    if bytes.first().copied() != Some(0x30) {
        return false;
    }
    let first_len = match bytes.get(1) {
        Some(&l) => l,
        None => return false,
    };
    let (mut pos, end, indefinite) = if first_len == 0x80 {
        (2usize, bytes.len(), true)
    } else if first_len < 0x80 {
        let end = 2usize.saturating_add(first_len as usize);
        if end > bytes.len() {
            return false;
        }
        (2usize, end, false)
    } else {
        let n = (first_len & 0x7F) as usize;
        if n == 0 || n > 4 || bytes.len() < 2 + n {
            return false;
        }
        let mut len = 0usize;
        for k in 0..n {
            len = (len << 8) | bytes[2 + k] as usize;
        }
        let start = 2 + n;
        let Some(end) = start.checked_add(len).filter(|e| *e <= bytes.len()) else {
            return false;
        };
        (start, end, false)
    };

    let mut count = 0usize;
    while pos < end {
        if indefinite && bytes.get(pos..pos + 2) == Some(&[0x00, 0x00]) {
            break;
        }
        let Some(next) = skip_tlv(&bytes[..end], pos, 0) else {
            return false;
        };
        pos = next;
        count += 1;
    }
    count >= 3
}

fn parse_jks(
    scan_id: Uuid,
    file: &Path,
    bytes: &[u8],
    password: Option<&str>,
    host: &str,
) -> Result<Vec<Finding>> {
    let store = crate::scanners::jks::parse(bytes, password)
        .with_context(|| format!("parse JKS {}", file.display()))?;
    if store.integrity_verified == Some(false) {
        tracing::warn!(
            "keystore integrity check failed for {} (wrong password or tampered file); entries listed unverified",
            file.display()
        );
    }
    let meta = KeystoreMeta {
        store_type: store.store_type,
        integrity_verified: store.integrity_verified,
    };
    let mut out = Vec::new();
    for entry in &store.entries {
        for der in &entry.certificates {
            if let Ok(f) = finding_from_der(scan_id, file, der) {
                out.push(f);
            }
        }
        let certs: Vec<&[u8]> = entry.certificates.iter().map(Vec::as_slice).collect();
        out.push(keystore_entry_finding(
            scan_id,
            file,
            host,
            &meta,
            &entry.alias,
            entry.entry_type.as_str(),
            &certs,
            entry.seal_algorithm.as_deref(),
        ));
    }
    Ok(out)
}

struct KeystoreMeta {
    store_type: &'static str,
    integrity_verified: Option<bool>,
}

/// One inventory key per keystore alias. Algorithm and size come from the
/// leaf certificate's public key. Secret key entries have no certificate and
/// are recorded with an unknown algorithm and no primitive (the key could be
/// AES, HMAC or anything else; its type is inside the sealed bytes).
#[allow(clippy::too_many_arguments)]
fn keystore_entry_finding(
    scan_id: Uuid,
    file: &Path,
    host: &str,
    store: &KeystoreMeta,
    alias: &str,
    entry_type: &str,
    certs: &[&[u8]],
    seal_algorithm: Option<&str>,
) -> Finding {
    use x509_parser::prelude::*;
    let location = file.display().to_string();
    let mut extra = Map::new();
    extra.insert("store_type".into(), Value::from(store.store_type));
    extra.insert("alias".into(), Value::from(alias));
    extra.insert("entry_type".into(), Value::from(entry_type));
    extra.insert("chain_length".into(), Value::from(certs.len()));
    extra.insert("integrity_verified".into(), json!(store.integrity_verified));
    if let Some(seal) = seal_algorithm {
        extra.insert("seal_algorithm".into(), Value::from(seal));
    }
    let mut algorithm = "unknown".to_string();
    let mut status = PqcStatus::Unknown;
    let mut primitive = None;
    let mut bits = None;
    if let Some(Ok((_, cert))) = certs.first().map(|d| X509Certificate::from_der(d)) {
        let pk_oid = cert.public_key().algorithm.algorithm.to_id_string();
        let pk_name = friendly_pk_oid(&pk_oid);
        bits = certificate_key_bits(&cert);
        let curve = ec_curve_name(&cert);
        let (name, st, prim) = classify_public_key_with_curve(&pk_name, bits, curve);
        algorithm = name;
        status = st;
        primitive = Some(prim);
        let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
        extra.insert("public_key_algorithm".into(), Value::from(pk_name));
        extra.insert("public_key_algorithm_oid".into(), Value::from(pk_oid));
        if let Some(non_nist) = non_nist_ec_curve(&cert) {
            extra.insert("public_key_curve".into(), Value::from(non_nist));
        }
        extra.insert(
            "signature_algorithm".into(),
            Value::from(friendly_sig_oid(&sig_oid)),
        );
        extra.insert("subject".into(), Value::from(cert.subject().to_string()));
        extra.insert("issuer".into(), Value::from(cert.issuer().to_string()));
        extra.insert(
            "not_before_unix".into(),
            Value::from(cert.validity().not_before.to_datetime().unix_timestamp()),
        );
        extra.insert(
            "not_after_unix".into(),
            Value::from(cert.validity().not_after.to_datetime().unix_timestamp()),
        );
        extra.insert(
            "certificate_sha256".into(),
            Value::from(hex::encode(Sha256::digest(certs[0]))),
        );
    }
    HostAsset {
        kind: KIND_KEYSTORE_ENTRY,
        host,
        location: &location,
        asset_name: format!("{}|{}", location, alias),
        algorithm_name: algorithm,
        pqc_status: status,
        primitive,
        key_size_bits: bits,
        extra,
    }
    .into_finding(scan_id, SourceType::File, Confidence::High)
}

fn finding_from_der(scan_id: Uuid, file: &Path, der: &[u8]) -> Result<Finding> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).context("x509 parse")?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let sig_oid = cert.signature_algorithm.algorithm.to_id_string();
    let pk_oid = cert.public_key().algorithm.algorithm.to_id_string();
    let sig_name = friendly_sig_oid(&sig_oid);
    let pk_name = friendly_pk_oid(&pk_oid);
    let not_before = cert.validity().not_before.to_datetime().unix_timestamp();
    let not_after = cert.validity().not_after.to_datetime().unix_timestamp();
    let mut hasher = Sha256::new();
    hasher.update(der);
    let fp = hex::encode(hasher.finalize());

    let pqc = certificate_pqc_status(&sig_name, &pk_name);

    let mut ev = json!({
        "kind": "tls_certificate",
        "target": file.display().to_string(),
        "subject": subject,
        "issuer": issuer,
        "signature_algorithm": sig_name,
        "signature_algorithm_oid": sig_oid,
        "public_key_algorithm": pk_name,
        "public_key_algorithm_oid": pk_oid,
        "public_key_bits": certificate_key_bits(&cert),
        "not_before_unix": not_before,
        "not_after_unix": not_after,
        "fingerprint_sha256": fp,
        "pqc_status": pqc_status_str(pqc),
    });
    if let Some(curve) = non_nist_ec_curve(&cert) {
        ev["public_key_curve"] = json!(curve);
    }

    Ok(Finding::new(
        scan_id,
        SourceType::CertSubject,
        format!("{}|{}", file.display(), subject),
        ev,
        Confidence::High,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    // A self-signed RSA-2048 cert (sha256) is bundled below as a base64-encoded PEM
    // so the test does not need network access. Generated once and checked in
    // as a test fixture below.

    const SAMPLE_PEM: &str = include_str!("../../tests/fixtures/certs/rsa2048-selfsigned.pem");

    fn wrap(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag, 0x82];
        out.extend((body.len() as u16).to_be_bytes());
        out.extend(body);
        out
    }

    #[test]
    fn reads_der_and_pkcs7_and_reports_unreadable_certificates() {
        use base64::Engine;
        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
        let der = x509_parser::pem::parse_x509_pem(SAMPLE_PEM.as_bytes())
            .unwrap()
            .1
            .contents;
        let empty = [0x31, 0x00];
        let data = [
            0x30, 0x0b, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 1,
        ];
        let signed = [&[2, 1, 1], &empty[..], &data, &wrap(0xa0, &der), &empty].concat();
        let oid = [6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 7, 2];
        let p7b = wrap(
            0x30,
            &[&oid[..], &wrap(0xa0, &wrap(0x30, &signed))].concat(),
        );
        let block = |label: &str, body: &str| {
            format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
        };
        let key = block("PRIVATE KEY", "AAAA");
        // (file, contents, certificates found, collection complete)
        let cases: Vec<(&str, Vec<u8>, usize, bool)> = vec![
            ("windows.cer", der.clone(), 1, true),
            ("chain.p7b", p7b.clone(), 1, true),
            ("chain-pem.p7b", block("PKCS7", &b64(&p7b)).into(), 1, true),
            ("key.pem", key.clone().into(), 0, true),
            ("both.pem", format!("{key}{SAMPLE_PEM}").into(), 1, true),
            (
                "partial.pem",
                format!("{SAMPLE_PEM}{}", block("CERTIFICATE", "AAAA")).into(),
                1,
                false,
            ),
            ("junk.crt", b"garbage\n".to_vec(), 0, false),
        ];
        for (name, body, certs, complete) in cases {
            let dir = TempDir::new().unwrap();
            std::fs::write(dir.path().join(name), body).unwrap();
            let scan = scan_path(dir.path(), &CertStoreOptions::default()).unwrap();
            assert_eq!(scan.findings.len(), certs, "{name}");
            assert_eq!(scan.error_message.is_none(), complete, "{name}");
        }
    }

    #[test]
    fn scans_pem_directory() {
        let dir = TempDir::new().unwrap();
        let f = dir.path().join("rsa.pem");
        std::fs::write(&f, SAMPLE_PEM).unwrap();
        let scan = scan_path(dir.path(), &CertStoreOptions::default()).unwrap();
        assert!(!scan.findings.is_empty(), "expected at least one finding");
        let evidence = &scan.findings[0].evidence;
        assert_eq!(
            evidence.get("kind").and_then(|v| v.as_str()),
            Some("tls_certificate")
        );
        assert!(evidence
            .get("public_key_algorithm")
            .and_then(|v| v.as_str())
            .map(|s| s.contains("RSA"))
            .unwrap_or(false));
    }
}
