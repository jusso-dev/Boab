//! TLS endpoint scanner. Uses rustls + tokio-rustls.
//!
//! Performs a TLS handshake against each target and records the negotiated
//! cipher suite, certificate chain, and the negotiated key-exchange group.
//! Air-gapped by default: no outbound calls other than the configured targets,
//! and no HTTP data is sent unless `--probe-hsts` is explicitly enabled with
//! `scanner.air_gapped = false`.

use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme, SupportedProtocolVersion};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};
use tokio_rustls::TlsConnector;
use uuid::Uuid;

use crate::model::asset::PqcStatus;
use crate::model::finding::{Confidence, Finding, SourceType};
use crate::model::scan::{Scan, ScanStatus, ScanType};
use crate::scanners::{
    certificate_key_bits, certificate_pqc_status, friendly_pk_oid, friendly_sig_oid,
    non_nist_ec_curve, pqc_status_str,
};

mod starttls;
use starttls::{split_target, StartTls};

/// Upper bound on `--timeout-seconds` to prevent unbounded hangs in CI or batch runs.
pub const MAX_TIMEOUT_SECONDS: u64 = 600;
/// Maximum size of a `--targets-file` input (4 MiB).
pub const MAX_TARGETS_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum HTTP response header bytes read when `--probe-hsts` is enabled.
const MAX_HSTS_RESPONSE_BYTES: usize = 16 * 1024;
/// Maximum length recorded for a sanitised Strict-Transport-Security header value.
const MAX_HSTS_HEADER_LEN: usize = 256;

#[derive(Debug, Clone)]
pub struct TlsOptions {
    pub rate_limit: Option<String>,
    pub timeout_seconds: u64,
    pub probe_hsts: bool,
    /// Make one extra handshake offering only post-quantum groups.
    pub probe_pqc: bool,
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
            probe_pqc: false,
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

/// Map a TLS 1.3 supported-group codepoint to a friendly IANA name. Includes
/// classical ECDHE/FFDHE groups, IETF PQ/T hybrids and pure ML-KEM groups.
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
        0x0103 => "ffdhe6144",
        0x0104 => "ffdhe8192",
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x11EB => "SecP256r1MLKEM768",
        0x11EC => "X25519MLKEM768",
        0x11ED => "SecP384r1MLKEM1024",
        0x6399 => "X25519Kyber768Draft00",
        _ => "unknown",
    }
}

/// True for IETF post-quantum/traditional hybrid key-exchange groups.
pub fn is_hybrid_group(codepoint: u16) -> bool {
    matches!(codepoint, 0x11EB..=0x11ED | 0x6399)
}

/// True for pure post-quantum ML-KEM key-exchange groups (IANA 0x0200-0x0202).
pub fn is_pq_group(codepoint: u16) -> bool {
    matches!(codepoint, 0x0200..=0x0202)
}

/// Classify a negotiated TLS key-exchange group codepoint into its PQC status.
pub fn group_pqc_status(group: Option<u16>) -> PqcStatus {
    match group {
        Some(code) if is_pq_group(code) => PqcStatus::Resistant,
        Some(code) if is_hybrid_group(code) => PqcStatus::Hybrid,
        Some(code) if group_name(code) != "unknown" => PqcStatus::Vulnerable,
        _ => PqcStatus::Unknown,
    }
}

/// Read newline-separated TLS targets from `path`, ignoring blank lines and
/// `#` comments, with a hard size bound of [`MAX_TARGETS_FILE_BYTES`].
pub fn read_targets_file(path: &Path) -> Result<Vec<String>> {
    let raw = crate::storage::read_text(path, MAX_TARGETS_FILE_BYTES)?;
    Ok(raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect())
}

/// Where to connect for each target: trimmed, without excluded ones, and each
/// address once.
fn active_targets(
    targets: &[String],
    exclude: &[String],
) -> Result<Vec<(String, Option<StartTls>)>> {
    let key = |target: &str| split_target(target.trim()).0.to_ascii_lowercase();
    let excluded: HashSet<String> = exclude.iter().map(|x| key(x)).collect();
    let mut seen = HashSet::new();
    let mut active = Vec::new();
    for target in targets.iter().map(|t| t.trim()).filter(|t| !t.is_empty()) {
        // Someone may paste a database URL. Results and messages must not repeat its password.
        if target.contains('@') {
            return Err(anyhow!(
                "a TLS target contains '@': give host:port without a user name or password"
            ));
        }
        if !excluded.contains(&key(target)) && seen.insert(key(target)) {
            active.push(split_target(target));
        }
    }
    Ok(active)
}

/// How many endpoints a scan would contact. An error when a target must not be
/// saved or repeated.
pub fn count_targets(targets: &[String], exclude: &[String]) -> Result<usize> {
    active_targets(targets, exclude).map(|active| active.len())
}

/// Scan a list of TLS targets in sequence. Returns one Scan per unique
/// non-excluded target.
pub async fn scan_targets(targets: &[String], options: &TlsOptions) -> Result<Vec<Scan>> {
    if options.probe_hsts && options.air_gapped {
        return Err(anyhow!("--probe-hsts is not allowed in air-gapped mode"));
    }
    if options.timeout_seconds == 0 || options.timeout_seconds > MAX_TIMEOUT_SECONDS {
        return Err(anyhow!(
            "invalid timeout_seconds {} (expected 1..={})",
            options.timeout_seconds,
            MAX_TIMEOUT_SECONDS
        ));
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
    for (address, starttls) in active_targets(targets, &options.exclude)? {
        if !scans.is_empty() {
            tokio::time::sleep(delay).await;
        }
        scans.push(scan_one(&address, starttls, options).await);
    }
    Ok(scans)
}

pub(crate) fn parse_rate_limit(s: &str) -> Option<Duration> {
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

enum HandshakeError {
    /// Failed before TLS negotiation (bad target syntax, invalid host, DNS or
    /// TCP connect failure/timeout). Retrying with TLS 1.2 cannot succeed.
    PreTls(anyhow::Error),
    /// Failed during TLS negotiation; retrying with TLS 1.2 only may succeed
    /// against servers intolerant of TLS 1.3 extensions.
    Tls(anyhow::Error),
}

impl HandshakeError {
    fn into_error(self) -> anyhow::Error {
        match self {
            Self::PreTls(e) | Self::Tls(e) => e,
        }
    }
}

async fn scan_one(target: &str, starttls: Option<StartTls>, options: &TlsOptions) -> Scan {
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
        starttls,
        options.timeout_seconds,
        TlsVersionPolicy::PreferTls13,
        options.probe_hsts,
    )
    .await
    {
        Ok(mut result) => {
            if options.probe_pqc {
                apply_pqc_probe(target, starttls, options.timeout_seconds, &mut result).await;
            }
            populate_findings(&mut scan, target, &result);
            scan.status = ScanStatus::Completed;
        }
        Err(HandshakeError::PreTls(e_first)) => {
            scan.status = ScanStatus::Failed;
            scan.error_message = Some(format!("TLS handshake failed: {:#}", e_first));
        }
        Err(HandshakeError::Tls(e_first)) => {
            match handshake(
                target,
                starttls,
                options.timeout_seconds,
                TlsVersionPolicy::Tls12Only,
                options.probe_hsts,
            )
            .await
            {
                Ok(mut result) => {
                    if options.probe_pqc {
                        apply_pqc_probe(target, starttls, options.timeout_seconds, &mut result)
                            .await;
                    }
                    populate_findings(&mut scan, target, &result);
                    scan.status = ScanStatus::Completed;
                }
                Err(e_second) => {
                    scan.status = ScanStatus::Failed;
                    scan.error_message = Some(format!(
                        "TLS handshake failed: tls13={:#} tls12={:#}",
                        e_first,
                        e_second.into_error()
                    ));
                }
            }
        }
    }

    scan.config = json!({"coverage_complete": scan.status == ScanStatus::Completed});
    scan.completed_at = Some(OffsetDateTime::now_utc());
    scan
}

struct HstsProbeResult {
    present: bool,
    header: Option<String>,
}

struct HandshakeResult {
    negotiated_version: &'static str,
    cipher_suite: String,
    group: Option<u16>,
    cert_chain: Vec<Vec<u8>>,
    alpn: Option<String>,
    certificate_trusted: bool,
    hsts: Option<HstsProbeResult>,
    /// Protocol spoken before TLS, for servers that start in plain text.
    starttls: Option<StartTls>,
    /// Outcome of `--probe-pqc`, when it was requested.
    pqc_probe: Option<PqcProbe>,
    /// Group a client without post-quantum support gets, when the probe found one with it.
    classical_group: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PqcProbe {
    /// The server selected this post-quantum or hybrid group.
    Supported(u16),
    NotSupported,
    /// No clear answer (timeout, closed connection, unexpected reply).
    Inconclusive,
}

impl PqcProbe {
    fn as_str(self) -> &'static str {
        match self {
            Self::Supported(_) => "supported",
            Self::NotSupported => "not_supported",
            Self::Inconclusive => "inconclusive",
        }
    }
}

/// Finalised post-quantum groups offered by `--probe-pqc`, strongest hybrid first.
const PQC_PROBE_GROUPS: [u16; 5] = [0x11ED, 0x11EC, 0x11EB, 0x0202, 0x0201];

/// The fixed ServerHello.random that marks a HelloRetryRequest (RFC 8446, 4.1.3).
const HELLO_RETRY_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Ask whether the endpoint supports post-quantum key exchange. When it does,
/// `group` becomes what a post-quantum capable client negotiates.
async fn apply_pqc_probe(
    target: &str,
    starttls: Option<StartTls>,
    timeout_seconds: u64,
    result: &mut HandshakeResult,
) {
    // Post-quantum groups exist only in TLS 1.3, which the first handshake offered.
    let probe = if result.negotiated_version == "TLSv1.3" {
        probe_pqc_group(target, starttls, timeout_seconds)
            .await
            .unwrap_or_else(|e| {
                tracing::debug!("post-quantum probe of {target} inconclusive: {e:#}");
                PqcProbe::Inconclusive
            })
    } else {
        PqcProbe::NotSupported
    };
    if let PqcProbe::Supported(group) = probe {
        result.classical_group = result.group.replace(group);
    }
    result.pqc_probe = Some(probe);
}

/// Offer only post-quantum groups with an empty key share. RFC 8446 (4.2.8)
/// makes a server that supports one name it in a HelloRetryRequest, so support
/// is proven without implementing ML-KEM or completing the handshake.
async fn probe_pqc_group(
    target: &str,
    starttls: Option<StartTls>,
    timeout_seconds: u64,
) -> Result<PqcProbe> {
    let (host, port) = parse_target(target)?;
    let hello = pqc_probe_client_hello(&host)?;
    let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
    let mut stream = open_stream(&host, port, starttls, deadline).await?;
    timeout_at(deadline, stream.write_all(&hello)).await??;

    let mut header = [0u8; 5];
    timeout_at(deadline, stream.read_exact(&mut header)).await??;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    if len > 16 * 1024 {
        return Err(anyhow!("oversized TLS record"));
    }
    let mut body = vec![0u8; len];
    timeout_at(deadline, stream.read_exact(&mut body)).await??;
    Ok(classify_pqc_probe_reply(header[0], &body))
}

fn pqc_probe_client_hello(host: &str) -> Result<Vec<u8>> {
    fn extension(out: &mut Vec<u8>, code: u16, data: &[u8]) {
        out.extend(code.to_be_bytes());
        out.extend((data.len() as u16).to_be_bytes());
        out.extend(data);
    }
    fn u16_list(values: &[u16]) -> Vec<u8> {
        let mut out = ((values.len() * 2) as u16).to_be_bytes().to_vec();
        out.extend(values.iter().flat_map(|v| v.to_be_bytes()));
        out
    }

    let mut extensions = Vec::new();
    if let ServerName::DnsName(name) =
        ServerName::try_from(host).with_context(|| format!("invalid server name: {host}"))?
    {
        let name = name.as_ref().trim_end_matches('.').as_bytes();
        let mut sni = ((name.len() + 3) as u16).to_be_bytes().to_vec();
        sni.push(0);
        sni.extend((name.len() as u16).to_be_bytes());
        sni.extend(name);
        extension(&mut extensions, 0x0000, &sni);
    }
    extension(&mut extensions, 0x002B, &[2, 0x03, 0x04]); // supported_versions: TLS 1.3
    extension(&mut extensions, 0x000A, &u16_list(&PQC_PROBE_GROUPS));
    extension(
        &mut extensions,
        0x000D, // signature_algorithms: ECDSA, Ed25519, RSA-PSS, RSA PKCS#1, ML-DSA
        &u16_list(&[
            0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0904,
            0x0905, 0x0906,
        ]),
    );
    extension(&mut extensions, 0x0033, &[0, 0]); // key_share: none, please choose a group

    let mut hello = vec![0x03, 0x03];
    hello.extend(Uuid::new_v4().as_bytes());
    hello.extend(Uuid::new_v4().as_bytes());
    hello.push(32); // legacy_session_id, for middlebox compatibility
    hello.extend(Uuid::new_v4().as_bytes());
    hello.extend(Uuid::new_v4().as_bytes());
    hello.extend(u16_list(&[0x1302, 0x1301, 0x1303]));
    hello.extend([1, 0]); // null compression only
    hello.extend((extensions.len() as u16).to_be_bytes());
    hello.extend(extensions);

    let mut record = vec![22, 0x03, 0x01];
    record.extend(((hello.len() + 4) as u16).to_be_bytes());
    record.push(1); // client_hello
    record.extend(&(hello.len() as u32).to_be_bytes()[1..]);
    record.extend(hello);
    Ok(record)
}

/// Interpret the first TLS record sent in reply to the probe.
fn classify_pqc_probe_reply(content_type: u8, body: &[u8]) -> PqcProbe {
    match content_type {
        // handshake_failure, protocol_version and insufficient_security all mean
        // the server found nothing acceptable in a post-quantum-only offer.
        21 if matches!(body, [_, 40 | 70 | 71]) => PqcProbe::NotSupported,
        22 => hello_retry_group(body)
            .filter(|group| PQC_PROBE_GROUPS.contains(group))
            .map_or(PqcProbe::Inconclusive, PqcProbe::Supported),
        _ => PqcProbe::Inconclusive,
    }
}

/// The group named by a HelloRetryRequest handshake message, if that is what `body` holds.
fn hello_retry_group(body: &[u8]) -> Option<u16> {
    let be16 = |b: &[u8]| Some(u16::from_be_bytes([*b.first()?, *b.get(1)?]));
    if *body.first()? != 2 || body.get(6..38)? != HELLO_RETRY_RANDOM {
        return None;
    }
    // session id, then cipher suite (2), compression (1) and extensions length (2)
    let after_session = 39 + usize::from(*body.get(38)?);
    let mut rest = body.get(after_session + 5..)?;
    while rest.len() >= 4 {
        let (code, len) = (be16(rest)?, usize::from(be16(&rest[2..])?));
        let data = rest.get(4..4 + len)?;
        if code == 0x0033 {
            return (len == 2).then(|| be16(data)).flatten();
        }
        rest = &rest[4 + len..];
    }
    None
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

/// Connect, and bring a server that starts in plain text to the point where TLS begins.
async fn open_stream(
    host: &str,
    port: u16,
    starttls: Option<StartTls>,
    deadline: Instant,
) -> Result<TcpStream> {
    let mut stream = timeout_at(deadline, TcpStream::connect((host, port)))
        .await
        .map_err(|_| anyhow!("TCP connect timeout"))?
        .context("TCP connect")?;
    if let Some(protocol) = starttls {
        timeout_at(deadline, protocol.negotiate(&mut stream))
            .await
            .map_err(|_| anyhow!("{} STARTTLS timeout", protocol.name()))?
            .with_context(|| format!("{} STARTTLS", protocol.name()))?;
    }
    Ok(stream)
}

async fn handshake(
    target: &str,
    starttls: Option<StartTls>,
    timeout_seconds: u64,
    policy: TlsVersionPolicy,
    probe_hsts: bool,
) -> std::result::Result<HandshakeResult, HandshakeError> {
    let (host, port) = parse_target(target).map_err(HandshakeError::PreTls)?;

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
            .context("configure certificate verifier")
            .map_err(HandshakeError::PreTls)?,
        untrusted: AtomicBool::new(false),
    });
    let mut cfg = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .context("configure TLS protocol versions")
        .map_err(HandshakeError::PreTls)?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    cfg.enable_sni = true;
    let connector = TlsConnector::from(Arc::new(cfg));

    let server_name = ServerName::try_from(host.clone())
        .with_context(|| format!("invalid server name: {}", host))
        .map_err(HandshakeError::PreTls)?;

    let deadline = Instant::now() + Duration::from_secs(timeout_seconds);
    let stream = open_stream(&host, port, starttls, deadline)
        .await
        .map_err(HandshakeError::PreTls)?;
    let mut tls = timeout_at(deadline, connector.connect(server_name, stream))
        .await
        .map_err(|_| HandshakeError::Tls(anyhow!("TLS handshake timeout")))?
        .context("TLS handshake")
        .map_err(HandshakeError::Tls)?;

    let (version_name, cipher_name, group, cert_chain, alpn) = {
        let (_, session) = tls.get_ref();
        let proto = session
            .protocol_version()
            .ok_or_else(|| HandshakeError::Tls(anyhow!("no negotiated TLS version")))?;
        let suite = session
            .negotiated_cipher_suite()
            .ok_or_else(|| HandshakeError::Tls(anyhow!("no negotiated cipher suite")))?;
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
        let group = session
            .negotiated_key_exchange_group()
            .map(|g| u16::from(g.name()));
        (version_name, cipher_name, group, cert_chain, alpn)
    };

    // HSTS is an HTTP header: do not send an HTTP request to a mail server or database.
    let hsts = if probe_hsts && starttls.is_none() {
        Some(probe_hsts_header(&mut tls, &host, port, deadline).await)
    } else {
        None
    };

    Ok(HandshakeResult {
        negotiated_version: version_name,
        cipher_suite: cipher_name,
        group,
        cert_chain,
        alpn,
        certificate_trusted: !verifier.untrusted.load(Ordering::Relaxed),
        hsts,
        starttls,
        pqc_probe: None,
        classical_group: None,
    })
}

async fn probe_hsts_header(
    tls: &mut tokio_rustls::client::TlsStream<TcpStream>,
    host: &str,
    port: u16,
    deadline: Instant,
) -> HstsProbeResult {
    let host_header = match (host.contains(':'), port) {
        (true, 443) => format!("[{host}]"),
        (true, p) => format!("[{host}]:{p}"),
        (false, 443) => host.to_string(),
        (false, p) => format!("{host}:{p}"),
    };
    let req = format!(
        "HEAD / HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: boab\r\nConnection: close\r\n\r\n"
    );
    if timeout_at(deadline, tls.write_all(req.as_bytes()))
        .await
        .ok()
        .and_then(|r| r.ok())
        .is_none()
    {
        return HstsProbeResult {
            present: false,
            header: None,
        };
    }
    let _ = timeout_at(deadline, tls.flush()).await;

    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    while buf.len() < MAX_HSTS_RESPONSE_BYTES {
        let remaining = MAX_HSTS_RESPONSE_BYTES - buf.len();
        let to_read = remaining.min(chunk.len());
        match timeout_at(deadline, tls.read(&mut chunk[..to_read])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.windows(2).any(|w| w == b"\n\n")
                {
                    break;
                }
            }
            Ok(Err(_)) | Err(_) => break,
        }
    }

    let header = parse_hsts_header(&buf);
    HstsProbeResult {
        present: header.is_some(),
        header,
    }
}

fn parse_hsts_header(response: &[u8]) -> Option<String> {
    let text = String::from_utf8_lossy(response);
    let mut lines = text.lines();
    let status = lines.next()?;
    if !status.starts_with("HTTP/") {
        return None;
    }
    for line in lines {
        if line.trim().is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            if name
                .trim()
                .eq_ignore_ascii_case("strict-transport-security")
            {
                let cleaned: String = val
                    .trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(MAX_HSTS_HEADER_LEN)
                    .collect();
                if !cleaned.is_empty() {
                    return Some(cleaned);
                }
            }
        }
    }
    None
}

fn parse_target(target: &str) -> Result<(String, u16)> {
    if target.contains("://") {
        return Err(anyhow!(
            "unknown prefix in {target}: use host:port, https:// or a protocol such as postgres://"
        ));
    }
    if target.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(anyhow!("target must be host:port, got {}", target));
    }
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
    if port == 0 {
        return Err(anyhow!("invalid port in target {}", target));
    }
    Ok((host.to_string(), port))
}

fn populate_findings(scan: &mut Scan, target: &str, result: &HandshakeResult) {
    let scan_id = scan.id;
    let endpoint_pqc_status = group_pqc_status(result.group);
    let mut endpoint_ev = json!({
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
    if let Some(protocol) = result.starttls {
        endpoint_ev["starttls"] = json!(protocol.name());
    }
    if let (Some(hsts), Some(obj)) = (&result.hsts, endpoint_ev.as_object_mut()) {
        obj.insert("hsts_present".to_string(), Value::from(hsts.present));
        obj.insert("hsts_header".to_string(), json!(hsts.header));
    }
    if let (Some(probe), Some(obj)) = (result.pqc_probe, endpoint_ev.as_object_mut()) {
        obj.insert("pqc_probe".to_string(), Value::from(probe.as_str()));
        obj.insert(
            "classical_group".to_string(),
            json!(result.classical_group.map(group_name)),
        );
    }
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
    let mut ev = json!({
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
    if let Some(curve) = non_nist_ec_curve(&cert) {
        ev["public_key_curve"] = json!(curve);
    }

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
        let (h6, p6) = parse_target("[::1]:8443").unwrap();
        assert_eq!(h6, "::1");
        assert_eq!(p6, 8443);
        assert!(parse_target("no-port").is_err());
        assert!(parse_target("bad:port").is_err());
        assert!(parse_target("example.com:0").is_err());
        assert!(parse_target("bad host:443").is_err());
        assert!(parse_target("example.com:443\n").is_err());
    }

    #[test]
    fn pq_and_hybrid_groups_classified() {
        assert!(is_hybrid_group(0x11EB));
        assert!(is_hybrid_group(0x11EC));
        assert!(is_hybrid_group(0x11ED));
        assert!(is_hybrid_group(0x6399));
        assert!(!is_hybrid_group(0x001D));
        assert!(!is_hybrid_group(0x0202));

        assert!(is_pq_group(0x0200));
        assert!(is_pq_group(0x0201));
        assert!(is_pq_group(0x0202));
        assert!(!is_pq_group(0x11EC));

        assert_eq!(group_name(0x11EB), "SecP256r1MLKEM768");
        assert_eq!(group_name(0x11EC), "X25519MLKEM768");
        assert_eq!(group_name(0x11ED), "SecP384r1MLKEM1024");
        assert_eq!(group_name(0x0200), "MLKEM512");
        assert_eq!(group_name(0x0201), "MLKEM768");
        assert_eq!(group_name(0x0202), "MLKEM1024");
        assert_eq!(group_name(0x001D), "x25519");
        assert_eq!(group_name(0x0103), "ffdhe6144");
        assert_eq!(group_name(0x0104), "ffdhe8192");

        assert_eq!(group_pqc_status(Some(0x0202)), PqcStatus::Resistant);
        assert_eq!(group_pqc_status(Some(0x11ED)), PqcStatus::Hybrid);
        assert_eq!(group_pqc_status(Some(0x001D)), PqcStatus::Vulnerable);
        assert_eq!(group_pqc_status(Some(0xFFFF)), PqcStatus::Unknown);
        assert_eq!(group_pqc_status(None), PqcStatus::Unknown);
    }

    fn hello_retry(group: u16, session_id: &[u8]) -> Vec<u8> {
        let mut body = vec![2, 0, 0, 0, 0x03, 0x03];
        body.extend(HELLO_RETRY_RANDOM);
        body.push(session_id.len() as u8);
        body.extend(session_id);
        body.extend([0x13, 0x02, 0, 0, 12]);
        body.extend([0x00, 0x2B, 0, 2, 0x03, 0x04]);
        body.extend([0x00, 0x33, 0, 2]);
        body.extend(group.to_be_bytes());
        body
    }

    #[test]
    fn pqc_probe_reply_classification() {
        for session_id in [&[][..], &[7u8; 32][..]] {
            assert_eq!(
                classify_pqc_probe_reply(22, &hello_retry(0x11EC, session_id)),
                PqcProbe::Supported(0x11EC)
            );
        }
        // A group that was never offered is not evidence of support.
        assert_eq!(
            classify_pqc_probe_reply(22, &hello_retry(0x001D, &[])),
            PqcProbe::Inconclusive
        );
        for alert in [40, 70, 71] {
            assert_eq!(
                classify_pqc_probe_reply(21, &[2, alert]),
                PqcProbe::NotSupported
            );
        }
        assert_eq!(
            classify_pqc_probe_reply(21, &[2, 80]),
            PqcProbe::Inconclusive
        );
        // Truncated replies of any length must not panic or claim support.
        let full = hello_retry(0x11EC, &[7u8; 32]);
        for end in 0..full.len() {
            assert_eq!(
                classify_pqc_probe_reply(22, &full[..end]),
                PqcProbe::Inconclusive
            );
        }
    }

    #[test]
    fn pqc_probe_hello_sends_sni_only_for_dns_names() {
        let dns = pqc_probe_client_hello("portal.example.gov.au").unwrap();
        assert!(dns.windows(21).any(|w| w == b"portal.example.gov.au"));
        let ip = pqc_probe_client_hello("127.0.0.1").unwrap();
        assert!(!ip.windows(9).any(|w| w == b"127.0.0.1"));
        for hello in [&dns, &ip] {
            let record_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
            assert_eq!(record_len + 5, hello.len());
        }
        assert!(pqc_probe_client_hello("bad host").is_err());
    }

    #[test]
    fn timeout_bounds_validated() {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let zero = TlsOptions {
            timeout_seconds: 0,
            ..Default::default()
        };
        assert!(rt
            .block_on(scan_targets(&["example.com:443".to_string()], &zero))
            .is_err());

        let huge = TlsOptions {
            timeout_seconds: MAX_TIMEOUT_SECONDS + 1,
            ..Default::default()
        };
        assert!(rt
            .block_on(scan_targets(&["example.com:443".to_string()], &huge))
            .is_err());
    }

    #[test]
    fn hsts_header_parser_extracts_and_sanitises() {
        let resp = b"HTTP/1.1 200 OK\r\nServer: test\r\nStrict-Transport-Security: max-age=31536000; includeSubDomains\r\n\r\n";
        assert_eq!(
            parse_hsts_header(resp).as_deref(),
            Some("max-age=31536000; includeSubDomains")
        );
        assert_eq!(parse_hsts_header(b"HTTP/1.1 200 OK\r\n\r\n"), None);
        assert_eq!(parse_hsts_header(b"not-http\r\n\r\n"), None);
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
