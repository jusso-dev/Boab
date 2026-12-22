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

`boab system list`, `boab system edit`, and `boab system delete` round
out the system commands.

## 3. Run scanners

### Codebase

```sh
boab scan codebase ./services/payments
```

Boab walks the path with `.gitignore` semantics, applies per-language
pattern packs (Rust, Go, Python, JavaScript/TypeScript, Java/Kotlin,
.NET) plus generic algorithm-name patterns, and records every match as a
Finding. Cert and key files (`.pem`, `.crt`, `.cer`, `.der`, `.p12`,
`.pfx`, `.jks`, `.key`) are also picked up.

Use `--exclude` to skip more files or directories, and `--include` to scan
only matching files. These directories are skipped by default
(`node_modules`, `vendor`, `.venv`, `target`, `dist`, `build`, `.git`).

### TLS endpoints

```sh
boab scan tls www.example.com:443 api.example.com:443
```

Boab runs a TLS 1.3 handshake (falling back to 1.2), records the
negotiated cipher suite, certificate chain, and ALPN, and detects PQ
hybrid groups by codepoint (`0x11EC` for `X25519MLKEM768`).

Rate limit is 1 host/second by default. Override with `--rate-limit`.
HSTS probing (`--probe-hsts`) is forbidden when the workspace is in
air-gapped mode (the default).

### Certificate stores

```sh
boab scan certs ./certs/production
```

Walks for X.509 in PEM/DER, plus PKCS#12, JKS, and JCEKS keystores (with
`--password-file` if required). Private key bytes are never recorded or logged.

### Declarative targets, batch runs, and air-gapped imports

Save scan targets in `.boab/targets.toml` (or commit a `boab.toml` manifest at
your repo root) so you can re-scan everything with a single command:

```sh
boab target add --name app --kind codebase --value ./src --system "Payments"
boab target list
boab scan run --snapshot baseline --report
```

Every `boab scan` subcommand also accepts `--system <name-or-uuid>` to link
newly discovered assets straight to a registered business system.

For air-gapped relays, import exported scan records into an offline workspace:

```sh
boab scan import ./relay-scans/*.json --system "Perimeter"
```

## Quickstart and the NSA PQC check

```sh
boab quickstart [PATH] --system "Payments" --criticality mission_critical \
  [--endpoint host:443 ...] [--host-root /]
boab check [--format text|json] [--limit N] [--fail-on high|medium|low]
```

`quickstart` runs init, system registration, target setup, `scan run --report`
and `check` in one go. `check` maps the inventory to the six actions of NSA
advisory PP-26-4956 and rates each asset against CNSA 2.0. See
[NSA PQC immediate actions](nsa-pqc-immediate-actions.md).

## 4. Inspect, triage, snapshot, and diff

```sh
boab status
boab inventory list
boab inventory list --tier 1
boab inventory list --pqc-status vulnerable
boab inventory show <asset-id>
boab inventory edit <asset-id> --system "Payments" --status in_progress --notes "Migrating to ML-DSA-65"
```

Store tamper-evident baselines (SHA-256 checksummed) and compare progress over
time:

```sh
boab snapshot save baseline
boab snapshot list
boab snapshot verify baseline
boab diff baseline
boab diff baseline --fail-on-regression
```

See [workflows.md](./workflows.md) for CI gating and Git storage patterns, and
[security-assurance.md](./security-assurance.md) for security verification.

`inventory list` renders a Unicode table with priority, tier, PQC status,
and the system the asset is attached to. Filter by `--tier`, `--system`,
`--algorithm`, or `--pqc-status`.

`inventory show <id>` prints the full record and its scored values as
pretty-printed JSON.

## 5. Generate transition plans

```sh
boab plan generate --milestone 2028
boab plan generate --milestone 2030 --name "Long tail rollout"
boab plan list
boab plan show <plan-id>
boab plan regenerate <plan-id>
```

The 2028 plan only contains tier 1 and tier 2 assets. The 2030 plan
extends to tier 3 and tier 4.

User edits to `target_action`, `target_date`, `assignee`, `notes`, and
`status` are preserved across `boab plan regenerate <id>`, provided the
underlying `crypto_asset_id` is unchanged.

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
boab report --format md --output readiness.md
boab report --format html --output readiness.html
boab report --format html --theme kimberley --output readiness-kimberley.html
```

HTML and PDF reports support six built-in themes via `--theme`: `auto`
(default: follows OS light/dark for HTML, or `kimberley` for PDF), `light`,
`dark`, `kimberley`, `ocean`, and `high-contrast`. See
[Reports & HTML Themes](reports.md) for previews.

The five formats:

- `pdf`: public-styled A4 executive PDF report featuring the embedded Boab
  tree logo, Kimberley default aesthetic, zero protective markings, clean
  `Page X of Y` pagination, and clickable attribution linking to the Boab
  repository. Supports `--title <TITLE>` and `--browser <PATH>` (or
  `BOAB_PDF_BROWSER`) to specify a local headless Chromium-family browser
  (Chrome, Edge, Chromium, Brave) or WeasyPrint.
- `json`: native Boab schema. Best for diffing across runs.
- `cbom`: CycloneDX 1.6 cryptographic BOM, JSON-encoded.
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
