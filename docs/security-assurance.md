# Security assurance and verification guide

This document gives security architects, IRAP/ISM assessors, and platform teams
concrete evidence of what Boab touches, what it never touches, and how to
independently verify those guarantees before running Boab in a sensitive or
air-gapped environment.

## Trust boundaries and data flow

```mermaid
flowchart LR
  subgraph Targets["Read-only Scan Inputs"]
    Code["Source code"]
    Certs["Certs & keystores"]
    Host["Host /etc or image"]
    Kms["Exported KMS JSON"]
    Tls["User-supplied TLS host:port"]
  end

  subgraph Boab["Boab Process (Offline by default)"]
    Scanners["Scanners"]
    Dedup["Dedup & Scoring"]
    Store["Atomic Workspace Writer"]
    Snap["SHA-256 Snapshots & Diff"]
    Report["Reports (JSON / CBOM / SARIF / MD / HTML)"]
  end

  subgraph Local["Local Workspace (.boab/)"]
    Inv["inventory.json / systems.json"]
    Scans["scans/*.json"]
    Snaps["snapshots/*.json"]
    Out["reports/*"]
  end

  subgraph OptIn["Opt-in Network (Disabled unless configured)"]
    Collector["HTTPS Collector (boab push)"]
  end

  Code --> Scanners
  Certs --> Scanners
  Host --> Scanners
  Kms --> Scanners
  Tls -. "Only when `scan tls` is invoked" .-> Scanners

  Scanners --> Dedup --> Store --> Local
  Local --> Snap
  Local --> Report --> Out
  Out -. "Only when `boab push` or `--push` + URL" .-> Collector
```

## Exact network surface

Boab has **no** embedded HTTP client library, no telemetry SDK, no crash
reporter, no automatic update check, and no cloud provider SDKs.

Only two modules in the entire codebase open a TCP socket:

| Module | Triggered by | Destination | Notes |
| --- | --- | --- | --- |
| [`src/scanners/tls.rs`](https://github.com/jusso-dev/Boab/blob/main/src/scanners/tls.rs) | `boab scan tls` (or a `kind = "tls"` entry in `boab.toml`) | Only the exact `host:port` endpoints you supply | Standard TLS handshake using `rustls` + `webpki-roots`. Mail, directory and database servers are first asked to turn to TLS, without logging in. `--probe-pqc` adds one unfinished handshake that offers only post-quantum groups. `--probe-hsts` is rejected while `scanner.air_gapped = true` (default). |
| [`src/push.rs`](https://github.com/jusso-dev/Boab/blob/main/src/push.rs) | `boab push` or `boab report --format cbom --push` | Only the exact URL in `--url` / `BOAB_PUSH_URL` | Requires `https://` unless `--insecure` is explicitly passed. Validates that the payload is CycloneDX JSON before connecting. Does not follow redirects. The PowerShell (`Push.ps1`) and .NET (`CbomPush.cs`) editions behave the same, but check certificates against the operating system's trust store. |

Every other command (`init`, `status`, `system`, `target`, `inventory`,
`scan codebase`, `scan certs`, `scan host`, `scan kms`, `scan import`,
`snapshot`, `diff`, `plan`, `vendor`, `report`, `config`) performs **zero
network I/O**.

### Verify offline operation yourself

On Linux you can run Boab inside a network-isolated namespace (zero network
interfaces) to prove it needs no connectivity:

```sh
unshare --net --map-root-user boab scan run --report --snapshot verified-offline
```

On macOS you can verify with `sandbox-exec` (denying all network access):

```sh
sandbox-exec -p '(version 1)(allow default)(deny network*)' \
  boab scan codebase ./src
```

Or inspect system calls directly on Linux:

```sh
strace -f -e trace=network boab scan codebase ./src
# Expected: zero connect() / socket() calls to external addresses.
```

## What Boab reads vs. never reads

| Scanner | Files / sources read | Never read / never recorded |
| --- | --- | --- |
| `scan codebase` | UTF-8 source/config files <= 4 MiB respecting `.gitignore` and default excludes (`node_modules`, `vendor`, `.venv`, `target`, `dist`, `build`, `.git`); SHA-256 of cert/keystore files <= 32 MiB | Files outside target directory; binary blobs > 4 MiB |
| `scan certs` | PEM/DER X.509 certificates; PKCS#12/JKS/JCEKS aliases and certificate chains (files <= 32 MiB); certificates inside YAML, JSON, `.conf`, kubeconfig, Terraform and OpenVPN files; optional `--password-file` | Private key bytes are never recorded or logged. In text files, only blocks marked as certificates are decoded. JKS/JCEKS private key blobs and sealed secret keys are skipped unread by byte length. Passwords are wiped from memory via `zeroize` and never written to `.boab/`. |
| `scan host` | `/etc/hostname`, `/etc/ssh/ssh_host_*_key.pub`, `*-cert.pub`, `/etc/passwd` (account names and home directories), `authorized_keys` files (unless `--skip-user-keys`), `/etc/ssh/sshd_config` (+ `Include`), `/etc/crypto-policies/*`, `/etc/ssl/openssl.cnf` (+ `.include`), `swanctl.conf` and `ipsec.conf` (+ `include`), nginx, Apache httpd, HAProxy, PostgreSQL, MySQL, MariaDB, Redis, Postfix and Dovecot settings (+ includes), the dpkg and apk package databases, names of files in `/lib`, `/lib64`, `/usr/lib` and `/usr/lib64` | **SSH private keys (`ssh_host_*_key`), WireGuard files and `ipsec.secrets` are never opened** (the first two are detected by directory entry name only). Server settings can hold passwords: only TLS versions, ciphers, groups and server names are kept, and the certificate and key files they name are not opened. `swanctl.conf` can hold secrets: only proposal, IKE version and preshared key policy settings are kept while it is parsed. VPN addresses and identities are not recorded. Only the versions of OpenSSL, OpenSSH, Postfix, MySQL and MariaDB are kept from the package databases. SSH `.pub` comments (`user@host`) are dropped. Symlinks cannot escape `<root>`. |
| `scan kms` | User-exported AWS/Azure/GCP JSON files (<= 64 MiB) | No live cloud API calls or IAM credentials. Descriptions, tags, labels, policies, and Azure public key coordinates (`n`, `e`, `x`, `y`) are dropped after reading key length. |
| `scan tls` | TLS server handshake metadata and presented X.509 certificate chain | Application payloads (no HTTP request is sent in air-gapped mode). |

### Honest operational caveats

Assessor teams should note three explicit design trade-offs so you can apply
local controls where needed:

1. **Source snippets in `.boab/scans/*.json`:** `scan codebase` records a
   3-line source snippet around each algorithm/import match in
   `.boab/scans/<id>.json` for triage context. Treat `.boab/scans/` at the same
   sensitivity level as the scanned source code; do not publish raw scan files
   publicly if your source repo is private. (`boab report --format cbom` and
   `boab report --format html` do **not** include raw source snippets.)
2. **PKCS#12 files:** Boab uses the store password to decrypt the certificates in
   a `.p12`/`.pfx` file. Private and secret keys are encrypted separately, and
   stay encrypted: Boab reads only their names. A store that holds its keys in
   plain text inside the same encrypted part as its certificates is rare, and
   there they pass through memory unread.
3. **PowerShell vs. Rust:** Both the Rust binary and PowerShell module read and
   write the same `.boab/` workspace. In high-assurance environments, prefer
   the compiled Rust binary with `cargo audit` and pinned dependencies, or
   audit the plain-text PowerShell scripts under `powershell/Boab/`.

## Storage, secret hygiene, and report safety

- Both runtimes lock the workspace during state changes. A scan commit stages
  its scan, inventory and observation changes in a journal. The next reader or
  writer holding the lock finishes any interrupted commit. New files are
  private during staging. On Unix, replacement files keep any stricter owner
  permission bits. On Windows, replacement preserves the destination DACL.
- **Password file permission check:** On Unix, `boab scan certs --password-file`
  logs a warning if the password file is readable by group or other users
  (recommend `chmod 600`).
- **Token handling in `boab push`:** Pass push tokens via `BOAB_PUSH_TOKEN`
  rather than `--token` so secrets stay out of shell history and process
  listings (`ps`). Boab strips trailing newlines, rejects control characters
  (preventing HTTP header injection), redacts tokens from debug output and
  echoed server errors, and wipes the assembled HTTP header buffer via
  `zeroize`.
- **Snapshot integrity:** Every snapshot created with `boab snapshot save`
  includes a canonical `content_sha256` digest over the summary, systems, and
  sorted asset list. Verify stored snapshots before audit or CI comparison with:
  ```sh
  boab snapshot verify baseline
  ```
- **Offline HTML report CSP:** `boab report --format html` embeds:
  `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-...'; img-src data:; base-uri 'none'; form-action 'none'`
  so opening the report in a browser cannot load remote resources or execute
  injected scripts. All untrusted text (subjects, vendor names, paths) is HTML
  escaped, and only `http://` / `https://` vendor URLs become clickable links.

## Air-gapped / enclave relay pattern

To inventory external TLS endpoints or internet-side repositories while keeping
your authoritative `.boab/` workspace inside an air-gapped enclave:

1. **On the internet-facing relay** (empty temporary workspace):
   ```sh
   boab init
   boab scan tls api.example.com:443 auth.example.com:443
   ```
2. **Inspect and transfer** `.boab/scans/*.json` across your data diode or
   approved media transfer gate (plain UTF-8 JSON, easy to inspect/scan).
3. **Inside the offline enclave:**
   ```sh
   boab scan import ./transferred-scans/*.json --system "External API"
   boab status
   boab snapshot save monthly-2026-11
   boab report --format html --output readiness.html
   ```

## Two-minute assessor verification checklist

```sh
# 1. Confirm zero known dependency advisories
cargo audit

# 2. Build from source with locked dependencies
cargo build --release --locked

# 3. Run the full test suite (including private-key non-read & symlink tests)
cargo test --all-features --locked

# 4. Verify workspace defaults are air-gapped
boab init
boab config get scanner.air_gapped   # prints: true

# 5. Verify snapshot integrity check catches tampering
boab snapshot save check
boab snapshot verify check           # prints: snapshot 'check' integrity OK
```
