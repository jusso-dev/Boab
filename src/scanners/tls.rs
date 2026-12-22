//! TLS endpoint scanner. Uses rustls + tokio-rustls.
//!
//! Performs a TLS handshake against each target and records the negotiated
//! cipher suite, certificate chain, and the supported_groups extension where
//! it can be inferred from a key share retry. Air-gapped by default: no
//! outbound calls other than the configured targets.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use serde_json::json;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use crate::model::asset::PqcStatus;
use crate::model::finding::{Confidence, Finding, SourceType};
use crate::model::scan::{Scan, ScanStatus, ScanType};
use crate::scanners::{
    certificate_key_bits, certificate_pqc_status, friendly_pk_oid, friendly_sig_oid, pqc_status_str,
};

#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub rate_limit: Option<String>,
    pub timeout_seconds: u64,
    pub probe_hsts: bool,
    pub exclude: Vec<String>,
    pub name: Option<String>,
    pub air_gapped: bool,
}

impl Default for TlsOptions {
    fn default() -> Self {
        Self {
            rate_limit: None,
            timeout_seconds: 10,
            probe_hsts: false,
            exclude: Vec::new(),
            name: None,
            air_gapped: true,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub enum TlsVersionPolicy {
    PreferTls13,
    Tls12Only,
}

/// Map a TLS 1.3 supported-group codepoint to a friendly name. Includes the
/// PQ hybrid groups standardised by the IETF.
pub fn group_name(codepoint: u16) -> &'static str {
    match codepoint {
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x001D => "x25519",
        0x001E => "x448",
        0x0100 => "ffdhe2048",
        0x0101 => "ffdhe3072",
        0x0102 => "ffdhe4096",
        0x11EC => "X25519MLKEM768",
        0x6399 => "X25519Kyber768Draft00",
        _ => "unknown",
    }
}

pub fn is_hybrid_group(codepoint: u16) -> bool {
    matches!(codepoint, 0x11EC | 0x6399)
}

/// Scan a list of TLS targets in sequence. Returns one Scan per target.
pub async fn scan_targets(targets: &[String], options: &TlsOptions) -> Result<Vec<Scan>> {
    if options.probe_hsts && options.air_gapped {
        return Err(anyhow!("--probe-hsts is not allowed in air-gapped mode"));
    }

    // Simple sequential rate limit: 1 host/sec by default unless overridden. A
    // limit that cannot be read must not become "no limit".
    let delay = match options.rate_limit.as_deref() {
        Some(raw) => parse_rate_limit(raw).ok_or_else(|| {
            anyhow!("invalid rate limit '{raw}' (expected N/second or N/minute, N at least 1)")
        })?,
        None => Duration::from_secs(1),
    };

    let mut scans = Vec::new();
    for target in targets {
        if options.exclude.iter().any(|x| x == target) {
            continue;
        }
        if !scans.is_empty() {
            tokio::time::sleep(delay).await;
        }
        scans.push(scan_one(target, options).await);
    }
    Ok(scans)
}

fn parse_rate_limit(s: &str) -> Option<Duration> {
    let (n, unit) = s.split_once('/')?;
    let n: u64 = n.trim().parse().ok()?;
    if n == 0 {
        return None;
    }
    match unit.trim() {
        "second" | "sec" | "s" => Some(Duration::from_millis(1000 / n)),
        "minute" | "min" => Some(Duration::from_millis(60_000 / n)),
        _ => None,
    }
}

async fn scan_one(target: &str, options: &TlsOptions) -> Scan {
    let mut scan = Scan::new(
        options
            .name
            .clone()
            .unwrap_or_else(|| format!("tls:{}", target)),
        ScanType::TlsEndpoint,
        target.to_string(),
    );
    scan.status = ScanStatus::Running;

    match handshake(
        target,
        options.timeout_seconds,
        TlsVersionPolicy::PreferTls13,
    )
    .await
    {
        Ok(result) => {
            populate_findings(&mut scan, target, &result);
            scan.status = ScanStatus::Completed;
        }
        Err(e_first) => {
            match handshake(target, options.timeout_seconds, TlsVersionPolicy::Tls12Only).await {
                Ok(result) => {
                    populate_findings(&mut scan, target, &result);
                    scan.status = ScanStatus::Completed;
                }
                Err(e_second) => {
                    scan.status = ScanStatus::Failed;
                    scan.error_message = Some(format!(
                        "TLS handshake failed: tls13={:#} tls12={:#}",
                        e_first, e_second
                    ));
                }
            }
        }
    }

    scan.config = json!({"coverage_complete": scan.status==ScanStatus::Completed});
    scan.completed_at = Some(OffsetDateTime::now_utc());
    scan
}

struct HandshakeResult {
    negotiated_version: &'static str,
    cipher_suite: String,
    group: Option<u16>,
    cert_chain: Vec<Vec<u8>>,
    alpn: Option<String>,
    certificate_trusted: bool,
}

/// Records whether the server certificate verifies, without aborting the
/// handshake when it does not. Boab inventories what an endpoint presents and
/// sends it no data, so an internal CA, an expired certificate or a weak key is
/// something to report, not a reason to leave the endpoint out.
#[derive(Debug)]
struct RecordingVerifier {
    inner: Arc<WebPkiServerVerifier>,
    untrusted: AtomicBool,
}

impl RecordingVerifier {
    fn record<T>(&self, result: std::result::Result<T, rustls::Error>, accepted: T) -> T {
        result.unwrap_or_else(|e| {
            tracing::debug!("server certificate not trusted: {e}");
            self.untrusted.store(true, Ordering::Relaxed);
            accepted
        })
    }
}

impl ServerCertVerifier for RecordingVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let result = self.inner.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        );
        Ok(self.record(result, ServerCertVerified::assertion()))
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let result = self.inner.verify_tls12_signature(message, cert, dss);
        Ok(self.record(result, HandshakeSignatureValid::assertion()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        let result = self.inner.verify_tls13_signature(message, cert, dss);
        Ok(self.record(result, HandshakeSignatureValid::assertion()))
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // Offer ML-DSA too, or an endpoint that has already moved to a
        // post-quantum certificate refuses the handshake. ring cannot verify
        // these signatures, so such a certificate is recorded as not trusted.
        let mut schemes = self.inner.supported_verify_schemes();
        schemes.extend([
            SignatureScheme::ML_DSA_44,
            SignatureScheme::ML_DSA_65,
            SignatureScheme::ML_DSA_87,
        ]);
        schemes
    }
}

async fn handshake(
    target: &str,
    timeout_seconds: u64,
    policy: TlsVersionPolicy,
) -> Result<HandshakeResult> {
    let (host, port) = parse_target(target)?;

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    let versions: &[&SupportedProtocolVersion] = match policy {
        TlsVersionPolicy::PreferTls13 => &[&rustls::version::TLS13, &rustls::version::TLS12],
        TlsVersionPolicy::Tls12Only => &[&rustls::version::TLS12],
    };

    // Pin the ring provider explicitly so relying on a process-wide default
    // cannot panic or silently change the offered suites / key exchange groups.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier = Arc::new(RecordingVerifier {
        inner: WebPkiServerVerifier::builder_with_provider(Arc::new(root_store), provider.clone())
            .build()
            .context("configure certificate verifier")?,
        untrusted: AtomicBool::new(false),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("configure TLS protocol versions")?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    cfg.enable_sni = true;
    let connector = TlsConnector::from(Arc::new(cfg));

    let server_name = ServerName::try_from(host.clone())
        .with_context(|| format!("invalid server name: {}", host))?;

    let connect_addr = if host.contains(':') {
        format!("[{}]:{}", host, port)
    } else {
        format!("{}:{}", host, port)
    };
    let stream = timeout(
        Duration::from_secs(timeout_seconds),
        TcpStream::connect(&connect_addr),
    )
    .await
    .map_err(|_| anyhow!("TCP connect timeout"))?
    .context("TCP connect")?;
    let tls = timeout(
        Duration::from_secs(timeout_seconds),
        connector.connect(server_name, stream),
    )
    .await
    .map_err(|_| anyhow!("TLS handshake timeout"))?
    .context("TLS handshake")?;

    let (_, session) = tls.get_ref();
    let proto = session
        .protocol_version()
        .ok_or_else(|| anyhow!("no negotiated TLS version"))?;
    let suite = session
        .negotiated_cipher_suite()
        .ok_or_else(|| anyhow!("no negotiated cipher suite"))?;
    let cipher_name = format!("{:?}", suite.suite());
    let cert_chain: Vec<Vec<u8>> = session
        .peer_certificates()
        .map(|cs| cs.iter().map(|c| c.as_ref().to_vec()).collect())
        .unwrap_or_default();
    let alpn = session
        .alpn_protocol()
        .map(|b| String::from_utf8_lossy(b).into_owned());

    let version_name = match proto {
        rustls::ProtocolVersion::TLSv1_3 => "TLSv1.3",
        rustls::ProtocolVersion::TLSv1_2 => "TLSv1.2",
        _ => "TLS",
    };

    Ok(HandshakeResult {
        negotiated_version: version_name,
        cipher_suite: cipher_name,
        group: session
            .negotiated_key_exchange_group()
            .map(|g| u16::from(g.name())),
        cert_chain,
        alpn,
        certificate_trusted: !verifier.untrusted.load(Ordering::Relaxed),
    })
}

fn parse_target(target: &str) -> Result<(String, u16)> {
    let (host, port) = if let Some(rest) = target.strip_prefix('[') {
        let (h, p) = rest
            .split_once("]:")
            .ok_or_else(|| anyhow!("target must be host:port, got {}", target))?;
        (h, p)
    } else {
        target
            .rsplit_once(':')
            .ok_or_else(|| anyhow!("target must be host:port, got {}", target))?
    };
    if host.is_empty() {
        return Err(anyhow!("target must be host:port, got {}", target));
    }
    let port: u16 = port
        .parse()
        .with_context(|| format!("invalid port in target {}", target))?;
    Ok((host.to_string(), port))
}

fn populate_findings(scan: &mut Scan, target: &str, result: &HandshakeResult) {
    let scan_id = scan.id;
    let endpoint_pqc_status = match result.group {
        Some(group) if is_hybrid_group(group) => PqcStatus::Hybrid,
        Some(group) if group_name(group) != "unknown" => PqcStatus::Vulnerable,
        _ => PqcStatus::Unknown,
    };
    let endpoint_ev = json!({
        "kind": "tls_endpoint",
        "target": target,
        "tls_version": result.negotiated_version,
        "cipher_suite": result.cipher_suite,
        "negotiated_group": result.group.map(group_name),
        "negotiated_group_codepoint": result.group,
        "alpn": result.alpn,
        "certificate_trusted": result.certificate_trusted,
        "pqc_status": pqc_status_str(endpoint_pqc_status),
    });
    scan.findings.push(Finding::new(
        scan_id,
        SourceType::Host,
        target.to_string(),
        endpoint_ev,
        Confidence::High,
    ));

    for cert_der in &result.cert_chain {
        match cert_finding_from_der(scan_id, target, cert_der) {
            Ok(f) => scan.findings.push(f),
            Err(e) => tracing::debug!("could not parse cert from {}: {}", target, e),
        }
    }
}

fn cert_finding_from_der(scan_id: Uuid, target: &str, der: &[u8]) -> Result<Finding> {
    use x509_parser::prelude::*;
    let (_, cert) = X509Certificate::from_der(der).context("x509 parse")?;
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let sig_alg = cert.signature_algorithm.algorithm.to_id_string();
    let sig_name = friendly_sig_oid(&sig_alg);
    let pk_alg = cert.public_key().algorithm.algorithm.to_id_string();
    let pk_name = friendly_pk_oid(&pk_alg);
    let not_before = cert.validity().not_before.to_datetime().unix_timestamp();
    let not_after = cert.validity().not_after.to_datetime().unix_timestamp();
    let pk_bits = certificate_key_bits(&cert);
    let mut hasher = Sha256::new();
    hasher.update(der);
    let fp = hex::encode(hasher.finalize());

    let pqc = certificate_pqc_status(&sig_name, &pk_name);
    let ev = json!({
        "kind": "tls_certificate",
        "target": target,
        "subject": subject,
        "issuer": issuer,
        "signature_algorithm": sig_name,
        "signature_algorithm_oid": sig_alg,
        "public_key_algorithm": pk_name,
        "public_key_algorithm_oid": pk_alg,
        "public_key_bits": pk_bits,
        "not_before_unix": not_before,
        "not_after_unix": not_after,
        "fingerprint_sha256": fp,
        "pqc_status": pqc_status_str(pqc),
    });

    Ok(Finding::new(
        scan_id,
        SourceType::CertSubject,
        format!("{}|{}", target, subject),
        ev,
        Confidence::High,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_parses() {
        assert_eq!(
            parse_rate_limit("1/second"),
            Some(Duration::from_millis(1000))
        );
        assert_eq!(parse_rate_limit("2/sec"), Some(Duration::from_millis(500)));
        assert_eq!(
            parse_rate_limit("60/minute"),
            Some(Duration::from_millis(1000))
        );
        assert!(parse_rate_limit("garbage").is_none());
        assert!(parse_rate_limit("0/second").is_none());
    }

    #[test]
    fn parse_target_works() {
        let (h, p) = parse_target("example.com:443").unwrap();
        assert_eq!(h, "example.com");
        assert_eq!(p, 443);
        assert!(parse_target("no-port").is_err());
        assert!(parse_target("bad:port").is_err());
    }

    #[test]
    fn hybrid_groups_classified() {
        assert!(is_hybrid_group(0x11EC));
        assert!(is_hybrid_group(0x6399));
        assert!(!is_hybrid_group(0x001D));
        assert_eq!(group_name(0x11EC), "X25519MLKEM768");
        assert_eq!(group_name(0x001D), "x25519");
    }

    #[test]
    fn probe_hsts_rejected_in_air_gapped_mode() {
        // We use a runtime locally to drive the async function.
        let rt = tokio::runtime::Runtime::new().unwrap();
        let opts = TlsOptions {
            probe_hsts: true,
            air_gapped: true,
            ..Default::default()
        };
        let err = rt
            .block_on(scan_targets(&["example.com:443".to_string()], &opts))
            .unwrap_err();
        assert!(err.to_string().contains("air-gapped"));
    }
}
