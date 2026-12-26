# Security Policy

Boab is built to run inside sensitive, regulated, and air-gapped Australian
environments, including networks handling OFFICIAL: Sensitive and PROTECTED
material. Security and auditability are primary design requirements, not
afterthoughts.

## Reporting a vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately via GitHub's
[Security Advisories](https://github.com/jusso-dev/Boab/security/advisories/new)
("Report a vulnerability" in the repository's **Security** tab).

When reporting, please include:

- A description of the issue and potential impact.
- Minimal steps to reproduce (or a sanitised fixture).
- The Boab version (`boab --version`), OS, and whether you ran the Rust binary
  or the PowerShell module.

We aim to acknowledge reports within 3 business days and coordinate a fix and
advisory before public disclosure.

## Supported versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` / `main` | Yes |

## Security guarantees

Boab enforces the following invariants by design:

1. **Air-gapped by default, zero telemetry.**
   Boab makes no background network calls, no update checks, no licence checks,
   and no analytics. The only two modules that open network sockets are:
   - `boab scan tls` (standard TLS handshakes against host:port targets you
     explicitly supply), and
   - `boab push` / `boab report --push` (an opt-in single HTTPS `POST` to a URL
     you explicitly configure; nothing is sent unless `--url` or
     `BOAB_PUSH_URL` is set).
   `scanner.air_gapped = true` is the default in `.boab/config.toml` and blocks
   active HTTP probes (`--probe-hsts`).

2. **Read-only scanning of targets.**
   Scanners never modify your source repositories, certificate directories,
   host `/etc` trees, or KMS exports. All state writes go exclusively into the
   `.boab/` workspace directory (or an explicit `--output` path) using atomic
   write-and-rename so interrupted runs cannot corrupt workspace state.

3. **Private keys and credentials are never stored or logged.**
   - **SSH host keys (`scan host`):** Private key files (`ssh_host_*_key`) are
     detected from directory listings by filename only and are **never opened**.
   - **JKS / JCEKS (`scan certs`):** Protected private key blobs and sealed
     secret key payloads are skipped by byte length and never decrypted.
   - **PKCS#12 (`scan certs`):** Only certificate metadata is read;
     `PrivateKeyChain::key()` is never called. Keystore passwords read from
     `--password-file` are held in `zeroize::Zeroizing` buffers (wiped on drop),
     never written to `.boab/`, and Boab warns on Unix if the password file is
     group- or world-readable.
     *(Note: the underlying `p12-keystore` crate decrypts shrouded key bags in
     memory while parsing the archive. Scan certificate-only truststores or JKS
     where even transient in-memory decryption is outside policy.)*
   - **Cloud KMS (`scan kms`):** Offline metadata-only JSON parsing. No cloud
     SDKs or credentials are used. Azure public key parameters (`n`, `e`, `x`,
     `y`) are dropped after computing key length.
   - **CBOM push (`boab push`):** Push tokens are accepted via `BOAB_PUSH_TOKEN`
     (preferred over `--token` to keep them out of shell history and `ps`),
     redacted from `{:?}` debug output, redacted if echoed in server error
     bodies, stripped of control characters, and zeroised in the assembled
     request head buffer on drop. Plain `http://` is rejected unless
     `--insecure` is explicitly passed for local testing.

4. **Bounded input reading & symlink containment.**
   - `scan host` resolves all symlinks inside the supplied root directory so
     scanning a mounted disk image or copied `/etc` tree can never escape into
     the scanning host's filesystem.
   - `scan codebase`, `scan certs`, `scan kms`, `scan tls --targets-file`,
     workspace JSON/config files, target manifests, snapshots, and `boab push`
     enforce explicit maximum file-size limits to prevent memory exhaustion on
     unexpected or adversarial inputs.
   - Snapshot labels are strictly validated against path traversal characters.

5. **Tamper-evident snapshots and self-contained HTML reports.**
   - `boab snapshot save` embeds a SHA-256 content digest verifiable at any
     time via `boab snapshot verify`.
   - `boab report --format html` generates a single offline HTML file with a
     strict `Content-Security-Policy` (`default-src 'none'`, pinned SHA-256
     script hash, zero external fonts/scripts/images) and proper HTML escaping
     on all user-supplied strings and URLs (`javascript:` links are blocked).

6. **Automated supply-chain checks.**
   Every commit and pull request runs:
   - `cargo audit` against the RustSec Advisory Database,
   - Trivy vulnerability, secret, and misconfiguration scanning (SARIF upload),
   - `cargo clippy --all-targets -- -D warnings`,
   - Cross-platform Rust and PowerShell parity test suites on Linux, macOS, and
     Windows with least-privilege GitHub Actions `permissions: contents: read`.

For architecture details, threat model, data-flow diagrams, and step-by-step
verification commands for security assessors, see
[`docs/security-assurance.md`](docs/security-assurance.md).
