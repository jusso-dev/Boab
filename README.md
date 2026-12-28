<p align="center">
  <img src="assets/boab-logo.png" alt="Boab - Transitioning to Post-Quantum Security" width="480">
</p>

# Boab

Boab is a Rust command-line tool that helps Australian organisations
prepare for and execute the transition to post-quantum cryptography
(PQC). It scans codebases, TLS endpoints, certificate stores, Linux hosts
and cloud KMS exports; produces a deduplicated cryptographic inventory;
scores assets against a published risk rubric aligned to ASD guidance;
generates transition plans against the 2026, 2028, and 2030 milestones;
and exports the result as JSON, CycloneDX 1.6 CBOM, OASIS SARIF 2.1.0, Markdown,
self-contained HTML, and styled A4 PDF executive reports. Available as
a compiled Rust CLI, a PowerShell 7 module ([`powershell/`](powershell/README.md)),
and a self-contained single-file .NET 11 C# binary ([`dotnet/`](dotnet/README.md)).

Boab is air-gapped by default. The only outbound network connections
it makes are TLS handshakes against targets you supply, and, only if
you configure a URL, an opt-in `boab push` of the CBOM to that URL.

**Documentation site:** [**https://jusso-dev.github.io/Boab/**](https://jusso-dev.github.io/Boab/) | **Browser Cert Scanner:** [**https://jusso-dev.github.io/Boab/app/**](https://jusso-dev.github.io/Boab/app/) ([`web/`](web/README.md))

**Quick links:**
[5-minute Getting Started](docs/getting-started.md) |
[NSA PQC Immediate Actions check](docs/nsa-pqc-immediate-actions.md) |
[Reports &amp; HTML Themes](docs/reports.md) |
[Workflows &amp; Iteration](docs/workflows.md) |
[Examples](examples/README.md) |
[Security Policy](SECURITY.md) &amp; [Security Assurance](docs/security-assurance.md) |
[Scanner Reference](docs/scanners.md)

## Why this exists

### The harvest-now-decrypt-later (HNDL) threat is already live

A sufficiently powerful quantum computer running Shor's algorithm
breaks the public-key cryptography that protects almost every
confidential channel on the public internet today, including RSA,
ECDSA, and Diffie-Hellman across all sizes in production use.
No such computer exists as of writing. The problem is that adversaries
do not need one yet to do harm. Encrypted traffic and stored ciphertext
captured today can be archived now and decrypted later, the moment a
cryptographically relevant quantum computer (CRQC) becomes available.

This is the HNDL attack. It is the central reason that PQC transition
is a today problem, not a 2030 problem. Any data with a confidentiality
horizon that extends past the arrival of a CRQC is at risk now, even
though the attack completes later. National security material,
long-lived medical and legal records, intellectual property, and
classified communications all sit in that risk band.

### NIST has standardised the replacement primitives

In August 2024, NIST finalised three post-quantum standards:

- **FIPS 203 ML-KEM** (formerly Kyber), a key encapsulation mechanism
  for hybrid TLS and other key exchange.
- **FIPS 204 ML-DSA** (formerly Dilithium), a digital signature scheme
  for code signing and certificates.
- **FIPS 205 SLH-DSA** (formerly SPHINCS+), a hash-based signature
  scheme with a different security argument to ML-DSA.

Draft FIPS 206 FN-DSA (Falcon) is expected to follow. These standards
are what Boab considers "resistant" when classifying assets.

### Australian government direction

The Australian Signals Directorate (ASD) and the Australian Cyber
Security Centre (ACSC) have published clear direction on PQC
migration. The headline obligations Boab is built around are:

- Have a refined PQC transition plan in place by **end of 2026**.
- **Begin implementation by 2028**.
- **Complete implementation by 2030**.

These dates align with the Cyber Security Strategy 2023 to 2030 and
the broader expectation that classical asymmetric primitives such as
SHA-1, 3DES, RSA below 2048 bits, and DSA below 2048 bits be retired
well before the 2030 deadline. The ASD Information Security Manual
(ISM) carries the operational controls. ASD-Approved Cryptographic
Algorithms (AACA) and ASD-Approved Cryptographic Protocols (AACP)
list the specific primitives and protocol versions approved for
Australian Government use; the AACA and AACP both gain post-quantum
entries as the transition progresses.

Organisations subject to the Security of Critical Infrastructure Act
2018 (SOCI) have additional incentive to move early: a successful
HNDL attack against SOCI-regulated data is precisely the kind of
incident the Act is designed to prevent. Boab supports a `--soci`
flag on systems so the rubric weighs criticality accordingly.

### Why a CLI, not a platform

PQC inventory and planning is a long-tail data problem. The hard part
is not running a single scan; it is producing a comprehensive,
deduplicated, auditable record of every place cryptography lives in
your estate, then keeping it current. A command-line tool that drops
into existing CI pipelines and produces machine-readable artefacts
beats a UI-led platform on three axes that matter to Australian
organisations:

1. **Air-gapped by default.** Boab makes no outbound network calls
   except for TLS scans against targets you specify and an opt-in
   `boab push` to a URL you configure. Suitable for classified
   networks and offline build environments.
2. **Auditable artefacts.** Every output (inventory, scan records,
   plans, reports) is a plain JSON or Markdown file you can diff,
   sign, and commit alongside your code.
3. **Open standard outputs.** Boab emits CycloneDX 1.6 cryptographic
   BOMs (CBOM), the open standard for crypto inventory exchange.
   Boards, regulators, and supply chain partners can consume the
   output without a Boab licence.

## What Boab does, end to end

1. **Inventory.** Walks your code with `.gitignore` semantics,
   detects algorithm references across Rust, Go, Python,
   JavaScript/TypeScript, Java/Kotlin, and .NET, and picks up cert
   and keystore files by extension. Adds TLS endpoint and certificate
   store findings.
2. **Deduplicate.** A shared pipeline collapses raw findings into
   canonical inventory entries by `(algorithm, parameters, source
   root)` for algorithms, by SHA-256 fingerprint for cert and key
   files, and by `(target, suite)` for TLS endpoints. Rerunning a
   scan does not introduce duplicates and preserves user annotations.
3. **Score.** Each inventory entry is scored on five axes:
   algorithm vulnerability, data sensitivity, harvest-now-decrypt-later
   exposure, system criticality, and migration difficulty. The
   weighted score lands every asset in one of four triage tiers.
4. **Plan.** Generates transition plans against the 2026, 2028, and
   2030 milestones with front-loaded target dates. Regenerating a
   plan preserves user edits (target dates, assignees, notes,
   status) when the underlying asset is unchanged.
5. **Report.** Exports the workspace state as native JSON, CycloneDX
   1.6 CBOM, OASIS SARIF 2.1.0 (for GitHub Code Scanning and CI), a
   board-ready Markdown readiness report, a self-contained HTML report
   themed for executives, or a styled A4 PDF.
6. **Check.** `boab check` evaluates every asset against published PQC
   guidance profiles (`--guidance nsa-pqc-2026`, `asd-pqc`, or
   `nist-ir-8547`) with official sources cited, text/JSON/Markdown output,
   and high-value assets ranked first. See [docs/nsa-pqc-immediate-actions.md](docs/nsa-pqc-immediate-actions.md).

## Scoring rubric

The asset risk score is:

```
priority = round(
    algo_vuln  * 0.30 +
    hndl       * 0.30 +
    data_sens  * 0.15 +
    sys_crit   * 0.15 +
    mig_diff   * 0.10,
    1
)
```

These ASD LATICE weights are the default and can be customised per workspace via `boab config set scoring.weights 0.40,0.20,0.15,0.15,0.10` (or `[scoring]` in `.boab/config.toml`).

Triage tiers:

- **Tier 1.** Priority at or above 7, or a classically broken
  algorithm (algorithm vulnerability 10: MD5, SHA-1, RSA-1024,
  DSA-1024, 3DES, RC4), with migration difficulty at or below 6. Must
  be migrated inside the 2028 milestone window; broken algorithms are
  flagged for immediate replacement.
- **Tier 2.** Priority at or above 6, or hardware-locked and clearly
  vulnerable. Fits inside the 2028 milestone but harder.
- **Tier 3.** Algorithm vulnerability at or above 7 with migration
  scheduled inside the 2029 to 2030 window.
- **Tier 4.** Monitor only.

Algorithm vulnerability classes (selected):

| Score | Class |
| ----- | ----- |
| 10 | MD5, SHA-1, RSA-1024, DSA-1024, 3DES, RC4 |
| 9 | RSA-2048, ECDSA P-256, DH-2048, ECDH P-256 |
| 8 | RSA-3072 to 4096, ECDSA P-384/P-521, X25519, Ed25519 |
| 5 | PQ/T hybrid (e.g. X25519MLKEM768) |
| 1 | ML-KEM, ML-DSA, SLH-DSA, Kyber, Dilithium, Falcon |
| 0 | AES-256, SHA-256+, ChaCha20, HMAC-SHA256+ |
| 7 | Unknown (the conservative default) |

The full rubric, including every algorithm class and the boundary
behaviour, lives in `src/scoring.rs` with 100 percent unit coverage
on the boundary cases.

## Install

```sh
cargo install boab
```

Prebuilt binaries are published on the GitHub Releases page for
Linux (x86_64 musl, aarch64 musl), macOS (x86_64, aarch64), and
Windows (x86_64 MSVC) when releases are cut.

### PowerShell module

A PowerShell 7.2+ port lives in [`powershell/`](powershell/README.md). It
is a standalone alternative to the binary: no Rust toolchain or other
dependencies are needed. It reads and writes the same `.boab/` workspace and
produces the same JSON, CycloneDX CBOM, SARIF 2.1.0, Markdown, HTML, `status`,
`check`, `target`, `snapshot`, `diff`, and console output as the Rust binary:

```powershell
Import-Module ./powershell/Boab
Invoke-Boab scan codebase ./services/payments   # same argv as `boab`
pwsh ./powershell/boab.ps1 report --format html --output readiness.html
```

Idiomatic cmdlets (`Add-BoabSystem`, `Start-BoabTlsScan`, `New-BoabPlan`,
`Export-BoabReport`, ...) are exported too. CI runs the module's Pester suite,
including a diff against the Rust binary, on Linux, macOS and Windows.

## Quickstart

One command initialises a workspace, scans, writes every report and checks your
high-value assets against the December 2026 NSA advisory
[*Immediate Actions to Push Toward Post-Quantum*](docs/nsa-pqc-immediate-actions.md):

```sh
boab quickstart --system "Payments" --criticality mission_critical \
  --endpoint api.example.com:443 --host-root /
boab check --fail-on high     # re-check any time; CI gate on CNSA 2.0 gaps
```

Or step by step:

```sh
# 1. Initialise a workspace inside your repo (air-gapped by default).
boab init

# 2. Describe the business systems in scope. Repeat per system.
boab system add \
  --name "Payments" \
  --classification protected \
  --criticality mission_critical \
  --soci \
  --lifetime-years 25

# 3. Scan directly (linking findings to a system) OR save targets in boab.toml.
boab scan codebase . --system "Payments"
boab scan certs ./certs --system "Payments"
boab scan tls api.example.com:443 --system "Payments"
boab scan host /                       # SSH, crypto policy, OpenSSL, web, mail, PostgreSQL, VPNs
boab scan kms aws-describe.json        # exported KMS listings (AWS, Azure, GCP), metadata only

# Or define repeatable scan targets once and run everything in one command:
boab target add --name payments-code --kind codebase --value . --system "Payments"
boab scan run --snapshot baseline --report

# 4. Inspect posture (workspace-wide or per system), triage assets, and diff progress as you iterate.
boab status --fail-on high
boab status --system "Payments" --format json --fail-on high
boab inventory list --tier 1 --sort priority --format json
boab inventory edit <asset-id> --status in_progress --notes "Migrating to ML-DSA-65"
boab check --guidance asd-pqc --fail-on high
boab snapshot verify baseline
boab diff baseline --fail-on-regression

# 5. Generate a transition plan for the 2028 milestone.
boab plan generate --milestone 2028

# 6. Produce individual reports on demand.
boab report --format json   --output board-pack.json
boab report --format cbom   --output bom.cdx.json
boab report --format sarif  --output boab.sarif.json
boab report --format md     --output readiness.md
boab report --format html   --output readiness.html
```

See [docs/getting-started.md](docs/getting-started.md) for a guided 5-minute
walkthrough, [docs/workflows.md](docs/workflows.md) for CI gating and air-gapped
relay imports (`boab scan import`), and [docs/security-assurance.md](docs/security-assurance.md)
for security verification steps.

## Example output

[`examples/`](./examples) contains a self-contained worked example that
exercises every scanner against intentionally-weak material:

- five locally generated certs (RSA-1024 with SHA-1, RSA-2048,
  RSA-4096 with a 20-year validity, ECDSA P-256, and a pre-expired
  RSA-2048),
- a tiny Python + Go sample app importing MD5, SHA-1, DES, DSA, RSA,
  and ECDSA P-256, and
- eight public [badssl.com](https://badssl.com) TLS endpoints
  (`expired`, `self-signed`, `rsa2048`, `rsa4096`, `sha1-intermediate`,
  `tls-v1-0`, `tls-v1-1`, plus the healthy baseline).

The committed [`examples/demo/reports/`](./examples/demo/reports/)
directory is the output of one such run:

- [`inventory.json`](./examples/demo/reports/inventory.json): native
  Boab schema (18 assets, 12 quantum-vulnerable).
- [`cbom.cdx.json`](./examples/demo/reports/cbom.cdx.json): CycloneDX
  1.6 CBOM, with `nistQuantumSecurityLevel` where it is known.
- [`readiness.md`](./examples/demo/reports/readiness.md): the
  board-ready Markdown readiness report, ranked by LATICE priority.
- [`readiness.html`](./examples/demo/reports/readiness.html): the
  self-contained executive HTML report (download and open it in a
  browser).

Sample inventory rows:

| Asset | Algorithm | PQC status | Priority | Tier |
|-------|-----------|------------|---------:|-----:|
| RSA-1024 cert signed with SHA-1 | `sha1WithRSAEncryption` | vulnerable | 5.4 | 3 |
| `rsa2048.badssl.com` leaf cert | `sha256WithRSAEncryption` | vulnerable | 5.4 | 3 |
| `MD5` import in demo app | `MD5` | vulnerable | 5.7 | 3 |
| `X25519` group in TLS handshake | `X25519` | vulnerable | 5.1 | 3 |
| `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256` | suite | symmetric_ok | 2.7 | 4 |

Reproduce locally with:

```sh
cargo build --release
cd examples/demo
./run-demo.sh ../../target/release/boab
```

See [`examples/README.md`](./examples/README.md) for the full
walkthrough.

## Air-gapped operation

`scanner.air_gapped = true` is the default in `.boab/config.toml`.
With air-gapped mode on, Boab refuses to perform HSTS probes against
TLS endpoints (the `--probe-hsts` flag returns an error). The TLS
scanner itself still connects to the user-specified targets to
complete the standard handshake. The only other outbound traffic is
`boab push` (or `boab report --push`), which sends the CBOM to the URL
you configure and nothing else; without a URL it sends nothing. See
[`docs/push.md`](./docs/push.md).

For fully offline use, run TLS scans on an internet-facing relay and
import the resulting `.boab/scans/<id>.json` files into your offline
workspace with `boab scan import ./scans/*.json`. See
[`SECURITY.md`](./SECURITY.md) and
[`docs/security-assurance.md`](./docs/security-assurance.md) for the full
security model and assessor verification commands.

## Outputs

### Native JSON

Full workspace state for diffing across scan runs. Stable key order.

### CycloneDX 1.6 CBOM

Open-standard cryptographic bill of materials, JSON-encoded. Each
inventory entry maps to a `components[].type = "cryptographic-asset"`
with the appropriate `cryptoProperties` block (`algorithm`,
`certificate`, `related-crypto-material`, or `protocol`). Boab sets
`nistQuantumSecurityLevel` per asset so consumers can sort by NIST
security categories 1 to 5. It is left out when the category is not known.
Each entry has its post-quantum status and where it was found: the file and
line in code, or the certificate file or endpoint.

### Markdown readiness report

GitHub-flavoured Markdown intended to be screenshotted into a board
pack or pasted into a SteerCo update. Sections: executive summary,
ASD LATICE phase status, top 25 priority assets, triage tier
distribution, PQC status distribution, vendor PQC dependency
summary, plans on file, methodology appendix, generated-at footer.

### HTML executive report

`boab report --format html` writes `readiness.html`, a single
self-contained page for executives, boards and SteerCo packs. Choose from six
built-in themes with `--theme`: `auto` (default, follows OS light/dark),
`light`, `dark`, `kimberley`, `ocean`, and `high-contrast` (see the
[theme gallery](docs/reports.md)). It has
inline CSS and SVG, no external fonts, scripts or images, and a
Content-Security-Policy that stops it loading anything from the
network, so it can be emailed, attached to a board paper, or opened on
an air-gapped machine. The only outbound links are the vendor roadmap
sources, which open only if the reader clicks them. It follows the reader's light or dark preference and prints
cleanly to A4 PDF. Collapsed appendices expand automatically when
printed. When systems are registered, the highest classification
among them (for example PROTECTED) is shown as the protective marking
at the top and bottom of the report. When printed from Chrome or Edge
it is also repeated in every page's header and footer, alongside
"Page X of Y" numbering.

Sections:

- **Overall posture**: a one-line verdict (critical, high, moderate,
  or low exposure) with the share of quantum-vulnerable or unclassified
  assets as the headline figure.
- **Key figures**: assets inventoried, quantum-vulnerable assets,
  Tier 1 and 2 assets to migrate by 2028, assets using classically
  broken algorithms (flagged *Broken today* wherever they appear), and
  transition plans on file.
- **Recommended actions** generated from the inventory, in priority
  order.
- **Quantum exposure** by PQC status and **migration priority** by
  triage tier, as labelled bar charts.
- **ASD transition milestones** for 2026, 2028 and 2030, with plan
  status and completion.
- **Highest-priority assets**: the top 10 with status, priority,
  tier and recommended action.
- **Exposure by business system**, including SOCI flags and assets
  not yet linked to a system.
- **Transition plans** with item progress, and **vendor PQC
  dependencies**.
- **Appendices**: the full ranked inventory and the scoring
  methodology.

The Rust binary and the PowerShell module produce byte-identical
HTML.

## What Boab checks

Boab ships five scanners (`codebase`, `tls`, `certs`, `host`, and `kms`). Each
emits findings into a shared dedup pipeline that promotes them into the
canonical inventory.

### Codebase scanner: languages and patterns

The codebase scanner walks the target path with `.gitignore`
semantics (default excludes: `node_modules`, `vendor`, `.venv`,
`venv`, `target`, `dist`, `build`, `.git`). For each file, Boab
applies a language-agnostic algorithm-name pattern pack plus a
per-language crypto-library import pattern pack.
It also reads the library versions that lock files and project files pin, and
says which came before the library's first post-quantum release.

**Languages detected by file extension:**

| Language | Extensions |
| -------- | ---------- |
| Rust | `.rs` |
| Go | `.go` |
| Python | `.py` |
| JavaScript / TypeScript | `.js`, `.mjs`, `.cjs`, `.ts`, `.tsx`, `.jsx` |
| Java / Kotlin | `.java`, `.kt`, `.kts` |
| .NET (C#, VB, F#) | `.cs`, `.vb`, `.fs` |
| Generic config | `.toml`, `.yaml`, `.yml`, `.json`, `.xml`, `.conf`, `.ini` |

**Algorithm literals detected in any file (high confidence):**

| Class | Algorithms |
| ----- | ---------- |
| Broken hashes | MD5, SHA-1 |
| Vulnerable RSA | RSA-1024, RSA-2048, RSA-3072, RSA-4096 |
| Vulnerable ECC | ECDSA-P-256, ECDSA-P-384, Ed25519, X25519 |
| Other broken primitives | 3DES, TripleDES, DES-EDE3, RC4 |
| Symmetric (safe) | AES-128 (GCM/CBC/CCM/CTR), AES-256 (GCM/CBC/CCM/CTR), ChaCha20, ChaCha20-Poly1305 |
| Modern hashes (safe) | SHA-256, SHA-384, SHA-512 |
| PQC standards | ML-KEM (512/768/1024), ML-DSA (44/65/87), SLH-DSA, Kyber, Dilithium |
| PQ hybrid signals | X25519MLKEM768 |

**JWT / JWA `alg` token values detected in source:**

| Token | Algorithm | PQC status |
| ----- | --------- | ---------- |
| `RS256` | RSA + SHA-256 | vulnerable |
| `ES256` | ECDSA P-256 | vulnerable |
| `EdDSA` | Ed25519 | vulnerable |
| `HS256` | HMAC-SHA-256 | symmetric_ok |

**Crypto library imports detected (medium confidence):**

| Language | Libraries |
| -------- | --------- |
| Rust | `ring`, `rustls`, `openssl`, `sha2` |
| Go | `crypto/*` standard library, `golang.org/x/crypto/*` |
| Python | `cryptography`, `pycryptodome` (Crypto), `hashlib`, `ssl`, `pyjwt` |
| JavaScript / TypeScript | `node:crypto` (require/import), `node-forge`, `tweetnacl`, `jsonwebtoken` |
| Java / Kotlin | `javax.crypto`, `java.security`, BouncyCastle (`org.bouncycastle`) |
| .NET | `System.Security.Cryptography` |

**Cert and key files detected by extension (low confidence
placeholder findings):** `.pem`, `.crt`, `.cer`, `.der`, `.p7b`,
`.p12`, `.pfx`, `.jks`, `.key`.

### TLS endpoint scanner: what it captures

For each target, given as a host, `host:port` or URL, Boab attempts a TLS 1.3 handshake and
falls back to TLS 1.2 if needed. Per target it records:

- Negotiated TLS protocol version.
- Negotiated cipher suite (full IANA name).
- ALPN protocol if negotiated.
- Full certificate chain. For each certificate: subject, issuer,
  signature algorithm (OID and friendly name), public key algorithm
  and approximate key size in bits, validity window
  (`notBefore` / `notAfter`), and SHA-256 fingerprint.
- PQ hybrid group recognition by codepoint, including
  `X25519MLKEM768` (`0x11EC`) and `X25519Kyber768Draft00` (`0x6399`).

SMTP, IMAP, POP3, FTP, LDAP, PostgreSQL and MySQL servers start in plain text.
Boab recognises them by port and asks for TLS first. For an unusual port, name
the protocol, such as `postgres://db.example.com:6432`.

Defaults: 10 second connection timeout, 1 host per second rate limit
(overridable with `--rate-limit`). `--probe-pqc` makes one extra handshake
per target to check for post-quantum key exchange. HSTS probing requires `--probe-hsts`
and is refused in air-gapped mode.

### Certificate store scanner: file types and fields

Walks a directory for files matching `.pem`, `.crt`, `.cer`, `.der`,
`.p7b`, `.p12`, `.pfx`, `.jks`. Parsing:

| Format | Parser | Notes |
| ------ | ------ | ----- |
| PEM (`.pem`, `.crt`, `.cer`, `.p7b`) | `x509-parser` | Multi-block files supported. |
| DER (`.der`) | `x509-parser` | |
| PKCS#12 (`.p12`, `.pfx`) | in-tree reader | Lists aliases and certificates; keys stay encrypted. Password via `--password-file`. |
| JKS and JCEKS (`.jks`, `.jceks`) | in-tree reader | Lists aliases and certificates; protected key blobs are skipped unread. |

Certificates inside Kubernetes manifests, kubeconfig files, Terraform state and
OpenVPN profiles are found too, whether as PEM or in base64.

For every X.509 certificate Boab records subject, issuer, signature
algorithm OID and friendly name, public key algorithm OID and
friendly name, validity window, and SHA-256 fingerprint of the DER
bytes. Passwords are never logged or stored in `.boab/`.

### Algorithm risk classification

Every detected algorithm is mapped to a `pqc_status`:

- `vulnerable`: broken by Shor's or Grover's algorithm at production
  parameters, e.g. RSA, ECDSA, classic DH.
- `hybrid`: PQ/T hybrid such as `X25519MLKEM768`. Provides classical
  security today and post-quantum security in the long term.
- `resistant`: NIST FIPS 203/204/205 primitives (ML-KEM, ML-DSA,
  SLH-DSA) and their Round 3 predecessors (Kyber, Dilithium, Falcon).
- `symmetric_ok`: AES-128 or larger, SHA-256 or larger, ChaCha20.
  Quantum-resistant under Grover with doubled key sizes.
- `unknown`: Boab could not classify (defaults to a conservative
  vulnerability score of 7).

## Vendor PQC dependency registry

Boab bundles a starter registry of the vendors most Australian
organisations encounter inside an ASD-aligned ICT estate. Each entry
records the vendor's published PQC status and source URL. Customer
overrides live in `.boab/vendor-overrides.json` and merge on top by
`(vendor, product)`.

**Bundled coverage (26 products across 18 vendors):**

| Vendor | Product | Current PQC status |
| ------ | ------- | ------------------ |
| Microsoft | Windows | unknown |
| Microsoft | Azure | unknown |
| Microsoft | M365 | unknown |
| AWS | KMS | hybrid |
| AWS | ACM | unknown |
| AWS | TLS (s2n-tls) | hybrid |
| Google | Cloud | hybrid |
| Oracle | Database | unknown |
| Oracle | WebLogic | unknown |
| Cisco | IOS XE | unknown |
| Cisco | ASA | unknown |
| Cisco | Firepower | unknown |
| Palo Alto Networks | PAN-OS | unknown |
| Fortinet | FortiOS | unknown |
| F5 | BIG-IP | unknown |
| Citrix | NetScaler | unknown |
| Apache | httpd | unknown |
| Apache | Tomcat | unknown |
| nginx | nginx | unknown |
| OpenSSL | OpenSSL | hybrid |
| BoringSSL | BoringSSL | hybrid |
| BouncyCastle | Java | resistant |
| HashiCorp | Vault | unknown |
| CyberArk | PAM | unknown |
| Thales | Luna HSM | hybrid |
| Entrust | nShield | hybrid |

There is no live fetching. The registry is a code artefact that
refreshes via pull request, with the process documented in
`docs/vendor-registry.md`. Status values follow the same five-way
classification Boab uses elsewhere (`vulnerable`, `hybrid`,
`resistant`, `symmetric_ok`, `unknown`).

`unknown` is the honest default for any vendor that has not made a
public, dated PQC commitment. Boab does not synthesise optimistic
roadmap dates.

## Reading list

If you are coming to PQC migration for the first time, work through
these in order:

- ACSC and ASD PQC guidance pages (current version, search the
  cyber.gov.au and asd.gov.au sites for "post-quantum cryptography").
- The ASD Information Security Manual (ISM), in particular the
  cryptography chapter and AACA/AACP listings.
- The Cyber Security Strategy 2023 to 2030.
- NIST FIPS 203 (ML-KEM), 204 (ML-DSA), and 205 (SLH-DSA).
- NIST IR 8547 "Transition to Post-Quantum Cryptography Standards".
- CISA, NIST, and NSA joint guidance "Quantum-Readiness: Migration to
  Post-Quantum Cryptography" (referenced internationally).
- CycloneDX 1.6 specification, cryptographic asset model.
- Mosca's theorem: `Y + X > Z`, where Y is the time you need data to
  remain confidential, X is the time required to migrate, and Z is
  the time until a CRQC arrives. If `Y + X > Z`, you are already
  late.

## How Boab fits with your existing tooling

Boab is intentionally narrow. It does not try to replace:

- **SBOM tooling.** Boab's CBOM is complementary to a software BOM
  produced by tools like `cargo cyclonedx`, `syft`, or `cdxgen`. Boab
  records cryptographic posture; SBOM tooling records package
  posture. Many teams will produce both.
- **Vulnerability scanners.** Boab does not scan for CVEs. Pair it
  with Grype, Trivy, or a commercial scanner.
- **Secret scanners.** Boab does not scan for leaked credentials.
- **KMS or HSM management.** Boab will surface that a HSM appears in
  the inventory but will not manage keys for you.

Boab does try to do one thing well: produce an auditable, ASD-aligned
view of your cryptographic posture against the 2026/2028/2030
milestone clock.

## Out of scope for v1

Live KMS API scanners (exported listings are supported via
`boab scan kms`), Kubernetes secret enumeration, GPG key inventory,
live vendor PQC roadmap fetching, automatic remediation,
daemon mode, and multi-machine federation. These are tracked in
`docs/backlog-v1.1.md`. (ASD ISM control ID mapping, configurable
scoring weight overrides, and the static browser certificate scanner
under `web/` now ship.)

## Project status

Boab is built in five phases:

- Phase 0: planning and crate selection.
- Phase 1: workspace foundation, models, scoring engine, CLI skeleton.
- Phase 2: codebase scanner with dedup pipeline.
- Phase 3: TLS endpoint and certificate store scanners.
- Phase 4: plan generation and vendor PQC registry.
- Phase 5: JSON, CBOM, and Markdown reports plus CI.

See `PLAN.md` for the planning document and the commit history for
the phase-by-phase build record.

## Licence

Dual licensed under either of:

- MIT licence (`LICENSE-MIT`)
- Apache Licence, Version 2.0 (`LICENSE-APACHE`)

at your option (`MIT OR Apache-2.0`, as set in `Cargo.toml`).

## Code signing policy

Free code signing provided by SignPath.io, certificate by SignPath Foundation.

**This applies only once the SignPath Foundation application is approved.** Until then, no Boab file is signed with the SignPath Foundation certificate.

- **What is signed:** Boab's own Windows executables (the Rust and .NET single-file `boab.exe`), built from this repository in GitHub Actions.
- **Team roles:** committers, reviewers and approvers are [Justin Middler](https://github.com/jusso-dev), the only maintainer. Some commits are co-authored with AI coding assistants, and Justin reviews and merges every change. Every signing request is approved manually. All team members use multi-factor authentication on GitHub and SignPath.
- **Privacy policy:** this program will not transfer any information to other networked systems unless specifically requested by the user or the person installing or operating it. See [PRIVACY.md](PRIVACY.md).

Full policy: [docs/code-signing-policy.md](docs/code-signing-policy.md).

## A note on the name

A boab is a tree native to the Kimberley in Western Australia. It
hollows out as it ages and stores water inside, which is why
Indigenous people of the Kimberley have used boabs as containers,
shelters, and waypoints for thousands of years. The tool is named
for the same reason: it is a sturdy thing you walk up to in order
to find out what is inside.
