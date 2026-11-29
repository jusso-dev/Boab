# Security Policy

Boab is built to run inside sensitive, regulated, and air-gapped Australian environments — including networks handling OFFICIAL: Sensitive and PROTECTED material.

## Reporting a Vulnerability

!!! warning "Private disclosure only"
    Please **do not** open a public GitHub issue for security vulnerabilities.

Report vulnerabilities privately via GitHub's
[Security Advisories](https://github.com/jusso-dev/Boab/security/advisories/new)
(**Security &rarr; Advisories &rarr; Report a vulnerability**).

Please include:

- A description of the issue and potential impact.
- Minimal steps to reproduce (or a sanitised fixture).
- The Boab version (`boab --version`), OS, and whether you ran the Rust binary or the PowerShell module.

We aim to acknowledge reports within 3 business days and coordinate a fix and advisory before public disclosure.

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` / `main` | Yes |

## Core Security Invariants

1. **Air-gapped by default, zero telemetry.** Only `boab scan tls` (against user-supplied `host:port` endpoints) and opt-in `boab push` (to a user-configured HTTPS URL) open network sockets.
2. **Read-only scanning of targets.** Scanners never modify target repositories, certificate directories, host `/etc` trees, or KMS exports. Workspace writes under `.boab/` are atomic (write temp file, `fsync`, atomic rename).
3. **Private keys and credentials are never stored or logged.**
   - SSH private host keys (`ssh_host_*_key`) are never opened.
   - JKS/JCEKS private key blobs and sealed secret keys are skipped unread by byte length.
   - Keystore passwords (`--password-file`) and CBOM push auth headers are scrubbed from memory via `zeroize` on drop, never written to `.boab/`, and redacted from logs and echoed error bodies.
   - Unix `--password-file` permission checks warn if a file is group- or world-readable.
4. **Bounded input reading &amp; symlink containment.** Every scanner, manifest reader, snapshot loader, and CBOM upload enforces strict maximum file-size limits, and `scan host` confines symlink resolution inside the supplied root directory.
5. **Tamper-evident snapshots &amp; CSP-hardened HTML reports.** Snapshots carry canonical SHA-256 digests verifiable via `boab snapshot verify`. HTML reports enforce `default-src 'none'` CSP and strict HTML/URL escaping.
6. **Continuous supply-chain verification.** CI runs `cargo audit`, Trivy vulnerability/secret/IaC scanning, `cargo clippy --all-targets -- -D warnings`, and cross-platform Rust/PowerShell parity tests with least-privilege `permissions: contents: read`.

For architecture diagrams, exact file/network matrices, honest caveats, and step-by-step verification commands, see [Security Assurance &amp; Verification](security-assurance.md).
