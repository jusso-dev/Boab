//! Local loopback TLS fixture tests for the TLS endpoint scanner.
//!
//! Uses in-process `tokio-rustls` servers bound to `127.0.0.1:0` with checked-in
//! demo certificates under `examples/demo/certs/` so the TLS scanner is tested
//! thoroughly without live network dependencies.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use assert_cmd::Command;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ServerConfig, SupportedProtocolVersion};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

use boab::model::scan::ScanStatus;
use boab::scanners::tls::{self, TlsOptions, MAX_TARGETS_FILE_BYTES};

fn demo_cert_path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("examples/demo/certs")
        .join(name)
}

fn load_server_config(
    cert_file: &str,
    key_file: &str,
    versions: &[&'static SupportedProtocolVersion],
) -> Arc<ServerConfig> {
    let certs: Vec<CertificateDer<'static>> =
        CertificateDer::pem_file_iter(demo_cert_path(cert_file))
            .expect("open cert pem")
            .map(|c| c.expect("parse cert pem"))
            .collect();
    let key = PrivateKeyDer::from_pem_file(demo_cert_path(key_file)).expect("parse key pem");
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .expect("configure protocol versions")
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .expect("configure cert");
    Arc::new(cfg)
}

async fn spawn_tls_server(
    cfg: Arc<ServerConfig>,
    hsts_value: Option<&'static str>,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let acceptor = TlsAcceptor::from(cfg);
    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                if let Ok(mut tls) = acceptor.accept(tcp).await {
                    let mut buf = [0u8; 512];
                    if let Ok(n) = tls.read(&mut buf).await {
                        if n > 0 && buf.starts_with(b"HEAD ") {
                            let resp = match hsts_value {
                                Some(hsts) => format!(
                                    "HTTP/1.1 200 OK\r\nStrict-Transport-Security: {hsts}\r\nConnection: close\r\n\r\n"
                                ),
                                None => "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_string(),
                            };
                            let _ = tls.write_all(resp.as_bytes()).await;
                            let _ = tls.shutdown().await;
                        }
                    }
                }
            });
        }
    });
    (addr, handle)
}

#[tokio::test]
async fn scans_local_tls13_rsa2048_fixture() {
    let cfg = load_server_config("rsa2048.crt", "rsa2048.key", &[&rustls::version::TLS13]);
    let (addr, handle) = spawn_tls_server(cfg, None).await;
    let target = addr.to_string();

    let opts = TlsOptions {
        rate_limit: Some("1000/second".into()),
        timeout_seconds: 5,
        ..Default::default()
    };
    let scans = tls::scan_targets(std::slice::from_ref(&target), &opts)
        .await
        .expect("scan succeeds");
    handle.abort();

    assert_eq!(scans.len(), 1);
    let scan = &scans[0];
    assert_eq!(scan.status, ScanStatus::Completed);
    assert_eq!(scan.findings.len(), 2);

    let endpoint = &scan.findings[0].evidence;
    assert_eq!(endpoint["kind"], "tls_endpoint");
    assert_eq!(endpoint["tls_version"], "TLSv1.3");
    assert_eq!(endpoint["certificate_trusted"], false);
    assert!(endpoint["negotiated_group"].is_string());
    assert!(endpoint["negotiated_group_codepoint"].is_u64());
    assert_eq!(endpoint["pqc_status"], "vulnerable");
    assert!(endpoint.get("hsts_present").is_none());

    let cert = &scan.findings[1].evidence;
    assert_eq!(cert["kind"], "tls_certificate");
    assert_eq!(cert["public_key_algorithm"], "RSA");
    assert_eq!(cert["public_key_bits"], 2048);
    assert_eq!(cert["signature_algorithm"], "sha256WithRSAEncryption");
    assert_eq!(cert["pqc_status"], "vulnerable");
}

#[tokio::test]
async fn scans_local_tls12_only_ecdsa_p256_fixture() {
    let cfg = load_server_config(
        "ecdsa-p256.crt",
        "ecdsa-p256.key",
        &[&rustls::version::TLS12],
    );
    let (addr, handle) = spawn_tls_server(cfg, None).await;
    let target = addr.to_string();

    let opts = TlsOptions {
        rate_limit: Some("1000/second".into()),
        timeout_seconds: 5,
        ..Default::default()
    };
    let scans = tls::scan_targets(&[target], &opts)
        .await
        .expect("scan succeeds");
    handle.abort();

    assert_eq!(scans.len(), 1);
    let scan = &scans[0];
    assert_eq!(scan.status, ScanStatus::Completed);
    assert_eq!(scan.findings[0].evidence["tls_version"], "TLSv1.2");
    assert_eq!(scan.findings[1].evidence["public_key_algorithm"], "EC");
    assert_eq!(scan.findings[1].evidence["public_key_bits"], 256);
    assert_eq!(
        scan.findings[1].evidence["signature_algorithm"],
        "ecdsa-with-SHA256"
    );
}

#[tokio::test]
async fn records_expired_certificate_without_aborting_handshake() {
    let cfg = load_server_config("expired.crt", "expired.key", &[&rustls::version::TLS13]);
    let (addr, handle) = spawn_tls_server(cfg, None).await;
    let target = addr.to_string();

    let opts = TlsOptions {
        rate_limit: Some("1000/second".into()),
        timeout_seconds: 5,
        ..Default::default()
    };
    let scans = tls::scan_targets(&[target], &opts)
        .await
        .expect("scan succeeds");
    handle.abort();

    assert_eq!(scans[0].status, ScanStatus::Completed);
    assert_eq!(scans[0].findings[0].evidence["certificate_trusted"], false);
    assert_eq!(
        scans[0].findings[1].evidence["subject"],
        "CN=expired.example, O=Boab Demo, C=AU"
    );
    let not_after = scans[0].findings[1].evidence["not_after_unix"]
        .as_i64()
        .expect("not_after_unix");
    assert!(not_after < 1_750_000_000);
}

#[tokio::test]
async fn probes_hsts_when_explicitly_enabled_outside_air_gapped_mode() {
    let cfg = load_server_config("rsa2048.crt", "rsa2048.key", &[&rustls::version::TLS13]);
    let (addr, handle) = spawn_tls_server(cfg, Some("max-age=63072000; includeSubDomains")).await;
    let target = addr.to_string();

    let opts = TlsOptions {
        rate_limit: Some("1000/second".into()),
        timeout_seconds: 5,
        probe_hsts: true,
        air_gapped: false,
        ..Default::default()
    };
    let scans = tls::scan_targets(&[target], &opts)
        .await
        .expect("scan succeeds");
    handle.abort();

    assert_eq!(scans[0].status, ScanStatus::Completed);
    let ep = &scans[0].findings[0].evidence;
    assert_eq!(ep["hsts_present"], true);
    assert_eq!(ep["hsts_header"], "max-age=63072000; includeSubDomains");
}

#[tokio::test]
async fn stalls_respect_timeout_and_closed_port_does_not_retry_tls12() {
    // 1. Stalled server accepts TCP but never responds to ClientHello.
    let stall_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let stall_addr = stall_listener.local_addr().expect("local_addr");
    let stall_task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _)) = stall_listener.accept().await {
            held.push(stream);
        }
    });

    // 2. Closed port: bind then immediately drop so connection is refused.
    let closed_addr = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("local_addr")
    };

    let opts = TlsOptions {
        rate_limit: Some("1000/second".into()),
        timeout_seconds: 1,
        ..Default::default()
    };

    let started = Instant::now();
    let scans = tls::scan_targets(&[closed_addr.to_string(), stall_addr.to_string()], &opts)
        .await
        .expect("scan returns scan records");
    let elapsed = started.elapsed();
    stall_task.abort();

    assert_eq!(scans.len(), 2);
    assert_eq!(scans[0].status, ScanStatus::Failed);
    let closed_err = scans[0].error_message.as_deref().unwrap_or("");
    assert!(
        closed_err.contains("TCP connect") && !closed_err.contains("tls12="),
        "TCP connect error should fail fast without TLS 1.2 retry: {closed_err}"
    );

    assert_eq!(scans[1].status, ScanStatus::Failed);
    let stall_err = scans[1].error_message.as_deref().unwrap_or("");
    assert!(
        stall_err.contains("TLS handshake timeout"),
        "expected handshake timeout, got: {stall_err}"
    );
    // 1s for TLS 1.3 + 1s for TLS 1.2 fallback (+ small scheduling headroom),
    // verifying it does not stall for 2x per attempt.
    assert!(
        elapsed.as_secs() < 6,
        "stalled TLS scan took too long: {elapsed:?}"
    );
}

#[tokio::test]
async fn deduplicates_targets_and_honours_exclude() {
    let cfg = load_server_config("rsa2048.crt", "rsa2048.key", &[&rustls::version::TLS13]);
    let (addr, handle) = spawn_tls_server(cfg, None).await;
    let target = addr.to_string();

    let opts = TlsOptions {
        rate_limit: Some("1000/second".into()),
        timeout_seconds: 5,
        exclude: vec!["excluded.example:443".into()],
        ..Default::default()
    };
    let scans = tls::scan_targets(
        &[
            target.clone(),
            format!("  {target}  "),
            "excluded.example:443".into(),
        ],
        &opts,
    )
    .await
    .expect("scan succeeds");
    handle.abort();

    assert_eq!(scans.len(), 1);
    assert_eq!(scans[0].target, target);
    assert_eq!(scans[0].status, ScanStatus::Completed);
}

#[test]
fn read_targets_file_filters_comments_and_rejects_oversized_files() {
    let tmp = TempDir::new().unwrap();
    let ok = tmp.path().join("targets.txt");
    std::fs::write(&ok, "# comment\n\n  example.com:443 \n[::1]:8443\n").unwrap();
    assert_eq!(
        tls::read_targets_file(&ok).unwrap(),
        vec!["example.com:443".to_string(), "[::1]:8443".to_string()]
    );

    let big = tmp.path().join("huge.txt");
    let data = vec![b'a'; (MAX_TARGETS_FILE_BYTES + 16) as usize];
    std::fs::write(&big, data).unwrap();
    let err = tls::read_targets_file(&big).unwrap_err();
    assert!(err.to_string().contains("exceeds maximum size"));
}

#[test]
fn cli_scan_tls_against_local_fixture_promotes_inventory() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (addr, handle) = rt.block_on(async {
        let cfg = load_server_config("rsa2048.crt", "rsa2048.key", &[&rustls::version::TLS13]);
        spawn_tls_server(cfg, None).await
    });

    let tmp = TempDir::new().unwrap();
    let ws = tmp.path();
    let target_file = ws.join("endpoints.txt");
    std::fs::write(&target_file, format!("# local fixture\n{addr}\n{addr}\n")).unwrap();

    Command::cargo_bin("boab")
        .unwrap()
        .args(["--workspace", ws.to_str().unwrap(), "init"])
        .assert()
        .success();

    Command::cargo_bin("boab")
        .unwrap()
        .args([
            "--workspace",
            ws.to_str().unwrap(),
            "scan",
            "tls",
            "--targets-file",
            target_file.to_str().unwrap(),
            "--rate-limit",
            "1000/second",
            "--timeout-seconds",
            "5",
        ])
        .assert()
        .success();

    handle.abort();

    let inv_json = std::fs::read_to_string(ws.join(".boab/inventory.json")).unwrap();
    let inv: serde_json::Value = serde_json::from_str(&inv_json).unwrap();
    let assets = inv.as_array().expect("inventory array");
    assert_eq!(assets.len(), 2, "expected 1 endpoint + 1 certificate");
    assert!(assets
        .iter()
        .any(|a| a["asset_type"] == "protocol_endpoint"));
    assert!(assets.iter().any(|a| a["asset_type"] == "certificate"));
}

/// Serve a normal handshake first, then answer the probe connection with `reply`.
async fn spawn_probe_server(
    cfg: Arc<ServerConfig>,
    reply: Vec<u8>,
) -> (SocketAddr, tokio::task::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("local_addr");
    let handle = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.expect("handshake connection");
        let _tls = TlsAcceptor::from(cfg).accept(tcp).await.expect("handshake");
        let (mut tcp, _) = listener.accept().await.expect("probe connection");
        let mut hello = vec![0u8; 2048];
        let n = tcp.read(&mut hello).await.expect("probe hello");
        hello.truncate(n);
        tcp.write_all(&reply).await.expect("probe reply");
        hello
    });
    (addr, handle)
}

fn probe_options() -> TlsOptions {
    TlsOptions {
        rate_limit: Some("1000/second".into()),
        timeout_seconds: 5,
        probe_pqc: true,
        ..Default::default()
    }
}

#[tokio::test]
async fn pqc_probe_records_the_group_a_post_quantum_client_gets() {
    // HelloRetryRequest selecting X25519MLKEM768 (0x11EC).
    let mut body = hex::decode(
        "0303cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c00130200000c",
    )
    .unwrap();
    body.extend(hex::decode("002b0002030400330002" /* key_share */).unwrap());
    body.extend([0x11, 0xEC]);
    let mut reply = vec![22, 3, 3];
    reply.extend(((body.len() + 4) as u16).to_be_bytes());
    reply.extend([2, 0, 0, body.len() as u8]);
    reply.extend(&body);

    let cfg = load_server_config("rsa2048.crt", "rsa2048.key", &[&rustls::version::TLS13]);
    let (addr, server) = spawn_probe_server(cfg, reply).await;
    let scans = tls::scan_targets(&[addr.to_string()], &probe_options())
        .await
        .expect("scan succeeds");
    let hello = server.await.expect("probe server");

    let endpoint = &scans[0].findings[0].evidence;
    assert_eq!(endpoint["pqc_probe"], "supported");
    assert_eq!(endpoint["negotiated_group"], "X25519MLKEM768");
    assert_eq!(endpoint["negotiated_group_codepoint"], 0x11EC);
    assert_eq!(endpoint["pqc_status"], "hybrid");
    // Which classical group wins is the server's choice.
    let classical = endpoint["classical_group"]
        .as_str()
        .expect("classical group");
    assert!(["x25519", "secp256r1", "secp384r1"].contains(&classical));
    // The probe is a bare ClientHello: a handshake record and nothing after it.
    assert_eq!(hello[0], 22);
    assert_eq!(
        usize::from(u16::from_be_bytes([hello[3], hello[4]])) + 5,
        hello.len()
    );
}

#[tokio::test]
async fn pqc_probe_keeps_classical_results_without_proof_of_support() {
    // A real TLS stack with only classical groups refuses the offer.
    let cfg = load_server_config("rsa2048.crt", "rsa2048.key", &[&rustls::version::TLS13]);
    let (addr, handle) = spawn_tls_server(cfg.clone(), None).await;
    let refused = tls::scan_targets(&[addr.to_string()], &probe_options())
        .await
        .expect("scan succeeds");
    handle.abort();

    // A reply that is not TLS proves nothing, and must not fail the scan.
    let (addr, _server) =
        spawn_probe_server(cfg, b"HTTP/1.1 400 Bad Request\r\n\r\n".to_vec()).await;
    let garbage = tls::scan_targets(&[addr.to_string()], &probe_options())
        .await
        .expect("scan succeeds");

    // TLS 1.2 has no post-quantum groups, so no probe connection is needed.
    let cfg = load_server_config("rsa2048.crt", "rsa2048.key", &[&rustls::version::TLS12]);
    let (addr, handle) = spawn_tls_server(cfg, None).await;
    let tls12 = tls::scan_targets(&[addr.to_string()], &probe_options())
        .await
        .expect("scan succeeds");
    handle.abort();

    for (scans, outcome) in [
        (refused, "not_supported"),
        (garbage, "inconclusive"),
        (tls12, "not_supported"),
    ] {
        assert_eq!(scans[0].status, ScanStatus::Completed);
        let endpoint = &scans[0].findings[0].evidence;
        assert_eq!(endpoint["pqc_probe"], outcome);
        assert_eq!(endpoint["pqc_status"], "vulnerable");
        assert!(endpoint["classical_group"].is_null());
    }
}

/// A pasted database URL can hold a password, so it is refused before anything is
/// saved, and not repeated.
#[test]
fn a_password_in_a_target_is_refused_and_not_repeated() {
    let tmp = TempDir::new().unwrap();
    let boab = |args: &[&str]| {
        let output = Command::cargo_bin("boab")
            .unwrap()
            .arg("--workspace")
            .arg(tmp.path())
            .args(args)
            .output()
            .unwrap();
        let text = [output.stdout, output.stderr].concat();
        (
            output.status.success(),
            String::from_utf8_lossy(&text).into_owned(),
        )
    };
    let url = "postgres://app:hunter2@db.example/sales";
    let quickstart = boab(&["quickstart", "--endpoint", url]);
    assert!(!tmp.path().join(".boab").exists(), "{}", quickstart.1);
    assert!(boab(&["init"]).0);
    let add = [
        "target", "add", "--name", "db", "--kind", "tls", "--value", url,
    ];
    for (ok, text) in [quickstart, boab(&add), boab(&["scan", "tls", url])] {
        assert!(
            !ok && text.contains("without a user name or password"),
            "{text}"
        );
        assert!(!text.contains("hunter2"), "{text}");
    }
}

/// The reason a scan failed is printed, not only recorded.
#[test]
fn a_failed_scan_says_why() {
    let tmp = TempDir::new().unwrap();
    let workspace = tmp.path().to_str().unwrap();
    let mut boab = Command::cargo_bin("boab").unwrap();
    boab.args(["--workspace", workspace, "init"])
        .assert()
        .success();
    let mut boab = Command::cargo_bin("boab").unwrap();
    boab.args(["--workspace", workspace, "scan", "tls", "http://127.0.0.1"]);
    let output = boab.assert().code(1).get_output().stderr.clone();
    assert!(String::from_utf8_lossy(&output).contains("unknown prefix in http://127.0.0.1"));
}
