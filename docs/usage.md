# Boab usage guide

This guide walks through Boab from a fresh install through to the first
exported readiness report. All commands assume you have run `cargo install
boab` or downloaded a Boab binary from the GitHub Releases page.

Boab is air-gapped by default. The only outbound network connections it
makes are TLS handshakes against the targets you supply to `boab scan tls`,
and the opt-in `boab push` to a URL you configure.

## 1. Initialise a workspace

A Boab workspace is just a `.boab/` directory inside the project root.

```sh
cd /path/to/project
boab init
```

This creates `.boab/` with the following layout:

```
.boab/
  config.toml
  systems.json
  inventory.json
  scans/
  plans/
  reports/
  vendor-overrides.json
```

Re-running `boab init` is safe: it prints "already initialised" and exits
0. Use `boab init --force --yes` to wipe and recreate.

## 2. Add the business systems in scope

Boab uses systems to weight assets correctly via the ASD LATICE rubric.

```sh
boab system add \
  --name "Payments" \
  --classification protected \
  --criticality mission_critical \
  --soci \
  --lifetime-years 25
```

Classification options: `unofficial`, `official`, `official_sensitive`,
`protected`, `secret`, `top_secret`. Criticality options: `low`,
`standard`, `essential`, `mission_critical`. Pass `--soci` for SOCI
critical assets, which forces system criticality to 10.

`boab system list` (`--format table|json|csv`), `boab system show <name-or-uuid>`
(`--format text|json`), `boab system edit`, and `boab system delete` round out
the system commands.

## 3. Run scanners

### Codebase

```sh
boab scan codebase ./services/payments
```

Boab walks the path with `.gitignore` semantics, applies per-language
library packs (including Rust, Go, Python, JavaScript/TypeScript, Java/Kotlin,
.NET, C/C++, Ruby, PHP and Swift) plus patterns for algorithm names, API calls,
configuration and commands in any file, and records every match as a
Finding. In a very large repository, past 16,384 matches Boab lists only the
first use of each algorithm in each top-level folder, and says how many it left
out. The inventory still has every algorithm. Cert and keystore files (`.pem`, `.crt`, `.cer`, `.der`, `.p12`,
`.pfx`, `.jks`, `.jceks`, `.key`) are also picked up.

Use `--exclude` to skip more files or directories, and `--include` to scan
only matching files. These directories are skipped by default
(`node_modules`, `vendor`, `.venv`, `target`, `dist`, `build`, `.git`).

### TLS endpoints

```sh
boab scan tls www.example.com https://api.example.com:8443
```

The port is 443 unless you give one. When a scan fails, Boab says why.

Boab runs a TLS 1.3 handshake (falling back to 1.2), records the
negotiated cipher suite, certificate chain, and ALPN, and detects PQ
hybrid and pure PQ key exchange groups by IANA codepoint (`0x11EC`
`X25519MLKEM768`, `0x11EB` `SecP256r1MLKEM768`, `0x11ED`
`SecP384r1MLKEM1024`, `0x0200..=0x0202` `MLKEM512/768/1024`, and `0x6399`
`X25519Kyber768Draft00`).

Add `--probe-pqc` to check whether each server supports post-quantum key
exchange. This makes one extra handshake per target and sends no application
data. Run `boab config set scanner.probe_pqc true` to do this on every TLS
scan, so results stay comparable over time. See
[TLS endpoint scanner](scanners.md#tls-endpoint-scanner).

Mail, directory and database servers work too: `boab scan tls db.example.com:5432`
asks PostgreSQL to turn to TLS first. For a server on an unusual port, name the
protocol, as in `postgres://db.example.com:6432`.

Rate limit is 1 host/second by default. Override with `--rate-limit`.
HSTS probing (`--probe-hsts`) is forbidden when the workspace is in
air-gapped mode (the default).

### Certificate stores

```sh
boab scan certs ./certs/production
```

Walks for X.509 in PEM/DER, plus PKCS#12, JKS, and JCEKS keystores (with
`--password-file` if required). Private key bytes are never recorded or logged.
It also finds the certificates inside Kubernetes manifests, kubeconfig files,
Terraform state and OpenVPN profiles.

### Declarative targets, batch runs, and air-gapped imports

Save scan targets in `.boab/targets.toml` (or commit a `boab.toml` manifest at
your repo root) so you can re-scan everything with a single command:

```sh
boab target add --name app --kind codebase --value ./src --system "Payments"
boab target list [--format table|json|csv]
boab scan run --dry-run                       # validate manifest, systems, paths and air-gap rules without scanning
boab scan run --snapshot baseline --report
```

Every `boab scan` subcommand also accepts `--system <name-or-uuid>` to link
newly discovered assets straight to a registered business system.

For air-gapped relays, import exported scan records into an offline workspace:

```sh
boab scan import ./relay-scans/*.json --system "Perimeter"
```

## Quickstart and PQC guidance checks

```sh
boab quickstart [PATH] --system "Payments" --classification protected --criticality mission_critical --soci \
  --guidance asd-pqc [--endpoint host:443 ...] [--host-root /]
boab check [--guidance nsa-pqc-2026|asd-pqc|nist-ir-8547] [--format text|json|md] [--output PATH] [--limit N] [--fail-on high|medium|low]
```

`quickstart` runs init, system registration, target setup, `scan run --report`
and `check` in one go. `check` evaluates the inventory against published PQC
guidance with official sources cited: `nsa-pqc-2026` (NSA PP-26-4956 and
CNSA 2.0, default), `asd-pqc` (ASD ISM and 2026/2028/2030 transition roadmap),
or `nist-ir-8547` (NIST IR 8547 ipd and FIPS 203/204/205). See
[PQC guidance checks](nsa-pqc-immediate-actions.md).

## 4. Inspect, triage, snapshot, and diff

```sh
boab status
boab status --format md
boab status --format json --fail-on high
boab inventory list
boab inventory list --unassigned --sort priority
boab inventory list --tier 1 --system "Payments" --sort priority
boab inventory list --pqc-status vulnerable --broken-only --format csv
boab inventory list --asset-type certificate --status not_started --format json
boab inventory list --tag internet-facing --format csv
boab inventory list --expired --format csv
boab inventory list --expiring-within 30
boab inventory list --valid-past-2030
boab inventory show <asset-id>
boab inventory edit <asset-id> --system "Payments" --status in_progress --tag internet-facing --notes "Migrating to ML-DSA-65"
boab inventory edit <asset-id> --remove-tag internet-facing --notes ""   # remove a tag and clear notes
```

Store tamper-evident baselines (SHA-256 checksummed) and compare progress over
time:

```sh
boab snapshot save baseline
boab snapshot list --format json   # also supports --format csv
boab snapshot verify baseline
boab diff baseline
boab diff baseline --fail-on-regression
```

See [workflows.md](./workflows.md) for CI gating and Git storage patterns, and
[security-assurance.md](./security-assurance.md) for security verification.

`inventory list` renders a Unicode table (or `--format json` / `--format csv`
with CSV formula-injection neutralisation) with priority, tier, PQC status,
and the system the asset is attached to. Filter by `--tier`, `--system` (name
or UUID), `--unassigned`, `--algorithm`, `--pqc-status`, `--status`,
`--asset-type`, `--broken-only`, `--expired`, `--expiring-within <DAYS>`, or
`--valid-past-2030`, and order results with
`--sort priority|tier|name|algorithm|last_seen`.
`system list`, `plan list`, `vendor list`, `vendor search`, `target list`, and
`snapshot list` also support `--format json`.

`inventory show <id>` prints the full record and its scored values as
pretty-printed JSON.

## 5. Generate transition plans

```sh
boab plan generate --milestone 2028
boab plan generate --milestone 2030 --name "Long tail rollout"
boab plan list
boab plan show <plan-id> --format table
boab plan show <plan-id> --format md
boab plan show <plan-id> --format csv
boab plan edit <plan-id> <item-or-asset-id> --status in_progress --assignee "Payments" --target-date 2027-06-30
boab plan regenerate <plan-id>
```

The 2028 plan only contains tier 1 and tier 2 assets. The 2030 plan
extends to tier 3 and tier 4. `boab plan show` defaults to JSON and also
supports `--format table`, `--format md`, and `--format csv`.

User edits to `target_action`, `target_date`, `assignee`, `notes`, and
`status` (made via `boab plan edit` or in JSON) are preserved across
`boab plan regenerate <id>`, provided the underlying `crypto_asset_id` is
unchanged.

## 6. Inspect vendor PQC roadmaps

```sh
boab vendor list
boab vendor search azure
boab vendor add --vendor Microsoft --product Azure --pqc-status resistant \
  --target-date 2026-Q4 --source-url https://...
```

Customer additions go into `.boab/vendor-overrides.json` and merge on top
of the bundled registry. There is no outbound fetching.

## 7. Export reports

```sh
boab report --format pdf --title "Example Organisation" --output readiness.pdf
boab report --format json --output board-pack.json
boab report --format cbom --output bom.cdx.json
boab report --format sarif --output boab.sarif.json
boab report --format md --output readiness.md
boab report --format html --output readiness.html
boab report --format html --theme kimberley --output readiness-kimberley.html
```

HTML and PDF reports support six built-in themes via `--theme`: `auto`
(default: follows OS light/dark for HTML, or `kimberley` for PDF), `light`,
`dark`, `kimberley`, `ocean`, and `high-contrast`. See
[Reports & HTML Themes](reports.md) for previews.

The six formats:

- `pdf`: public-styled A4 executive PDF report featuring the embedded Boab
  tree logo, Kimberley default aesthetic, zero protective markings, clean
  `Page X of Y` pagination, and clickable attribution linking to the Boab
  repository. Supports `--title <TITLE>` and `--browser <PATH>` (or
  `BOAB_PDF_BROWSER`) to specify a local headless Chromium-family browser
  (Chrome, Edge, Chromium, Brave) or WeasyPrint.
- `json`: native Boab schema. Best for diffing across runs.
- `cbom`: CycloneDX 1.6 cryptographic BOM, JSON-encoded.
- `sarif`: OASIS SARIF 2.1.0 for CI code scanning platforms (such as GitHub
  Code Scanning), mapping non-compliant and unknown assets to rules
  `BOAB-PQC-001` through `BOAB-PQC-005`, with a result on each line of code
  where they are used.
- `md`: board-ready Markdown readiness report.
- `html`: a self-contained HTML report for executives and boards.
  It has an overall posture verdict, key figures, recommended actions,
  exposure and priority charts, ASD milestone status, top risks,
  per-system exposure, plans and vendor dependencies. The file loads
  nothing from the network, follows light or dark mode, and prints
  cleanly to PDF. When systems are registered, the highest
  classification among them is shown as the protective marking at the
  top and bottom of the report. Chromium-based browsers (Chrome, Edge)
  also repeat it in every printed page's header and footer with
  "Page X of Y". Confirm the marking before release.

Defaults land in `.boab/reports/` if `--output` is omitted.

To send the CBOM to a collection or evidence system from CI or on a
schedule, use `boab push` or `boab report --format cbom --push`. See
[push.md](./push.md) for configuration, the request format and a CI
example.

## Customising scoring weights

Boab scores every asset using the five-factor ASD LATICE rubric by default
(`0.30` algorithm vulnerability, `0.30` HNDL exposure, `0.15` data sensitivity,
`0.15` system criticality, `0.10` migration difficulty). Organisations with
different risk weightings can override the five weights atomically in
`.boab/config.toml` (all five weights must be between `0.0` and `1.0` and sum
to `1.0`):

```sh
boab config get scoring.weights
boab config set scoring.weights 0.40,0.20,0.15,0.15,0.10
boab config set scoring.weights default   # restore ASD LATICE defaults
```

## Air-gapped operation

Boab makes no outbound connections except for `boab scan tls` and
`boab push`, which only runs when you set `--url` or `BOAB_PUSH_URL`. If
you want to enforce that, leave `scanner.air_gapped = true` in `.boab/config.toml`
(the default) which also blocks `--probe-hsts`.

## Exit codes

- 0 success
- 1 failure: an error, an incomplete scan, an uninitialised workspace, or a
  failed `--fail-on` / `--fail-on-regression` gate
- 2 clap usage error
- 64 subcommand not yet implemented (reserved)
