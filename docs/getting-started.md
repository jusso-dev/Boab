# Getting started with Boab

Go from zero to an ASD-aligned PQC inventory, tamper-evident baseline snapshot,
and executive HTML report in under five minutes.

## 1. Install Boab

Pick whichever fits your environment:

- **Rust binary (recommended):**
  ```sh
  cargo install boab
  # or build from a local checkout:
  cargo build --release
  ./target/release/boab --version
  ```
- **PowerShell 7.2+ (no compiler required):**
  ```powershell
  Import-Module ./powershell/Boab
  Invoke-Boab --version
  ```

## 2. One command: `boab quickstart`

From the root of your repository:

```sh
boab quickstart --system "Payments" --criticality mission_critical
```

This initialises `.boab/`, registers the system, saves certificate and code
targets, scans them, writes JSON, CBOM, SARIF, Markdown and HTML reports, saves a
`baseline` snapshot, and checks the results against the
[NSA PQC immediate actions](nsa-pqc-immediate-actions.md) (or `--guidance asd-pqc`
/ `--guidance nist-ir-8547`), listing your
high-value assets first. Add live TLS endpoints and a server's SSH/OpenSSL
config when you are ready:

```sh
boab quickstart --system "Payments" --endpoint api.example.com:443 --host-root /
```

Re-run it any time; it reuses the system and targets. The rest of this page
walks through the same steps one at a time.

## 2a. Try the 30-second offline quickstart

Before touching your own estate, run the tiny offline quickstart in
[`examples/quickstart/`](https://github.com/jusso-dev/Boab/tree/main/examples/quickstart)
(see [Examples & CI Templates](examples.md)). It needs **no internet
access** and **no OpenSSL**:

```sh
cd examples/quickstart
./run-quickstart.sh ../../target/release/boab
```

It initialises a workspace, registers a sample system, runs a declarative
`boab.toml` manifest, prints `boab status`, saves and verifies a baseline
snapshot, runs a diff, and writes an executive HTML report.

## 3. Scan your own project (3 commands)

From the root of your repository:

```sh
# 1. Initialise .boab/ (air-gapped by default)
boab init

# 2. Register the business system so LATICE risk scoring reflects your criticality
boab system add \
  --name "Payments" \
  --classification protected \
  --criticality mission_critical \
  --soci \
  --lifetime-years 20

# 3. Scan and link findings directly to that system
boab scan codebase . --system "Payments"
```

Check your posture immediately in the terminal:

```sh
boab status
```

Generate a public-styled executive A4 PDF or self-contained HTML report in your preferred theme
(`auto`, `light`, `dark`, `kimberley`, `ocean`, or `high-contrast`; see
[Reports & HTML Themes](reports.md)):

```sh
boab report --format pdf  --title "Payments" --output readiness.pdf
boab report --format html --theme kimberley  --output readiness.html
```

![Boab HTML Executive Report - Kimberley Theme](assets/screenshots/report-theme-kimberley.png){ .boab-shot }

## 4. Save scan targets so re-running is one command

Instead of remembering multiple `boab scan ...` flags every week, save your
targets once, either with the CLI or by committing a `boab.toml` file in your
repo root.

Using the CLI (writes `.boab/targets.toml`, or updates `boab.toml` if present):

```sh
boab target add --name app-code   --kind codebase --value ./src --system "Payments"
boab target add --name prod-certs --kind certs    --value ./certs --system "Payments"
boab target add --name api-tls    --kind tls      --value api.example.com:443 --system "Payments"
boab target list
```

Then run every target, save a baseline snapshot, and refresh all five report
formats (JSON, CBOM, SARIF, Markdown, and HTML) in one command:

```sh
boab scan run --snapshot baseline --report
```

See [`examples/targets/boab.toml`](https://github.com/jusso-dev/Boab/blob/main/examples/targets/boab.toml)
(and [Examples & CI Templates](examples.md)) for a
commented manifest covering all five scanners (`codebase`, `certs`, `tls`,
`host`, and `kms`).

## 5. Iterate, triage, and track progress

As your team migrates algorithms and certificates:

1. **Record triage decisions** (preserved across every future scan):
   ```sh
   boab inventory list --tier 1
   boab inventory edit <asset-id> \
     --status in_progress \
     --milestone 2028 \
     --notes "Upgrading JWT signing to ML-DSA-65 in Q3" \
     --tag jwt
   ```
2. **Re-scan and compare against your baseline:**
   ```sh
   boab scan run
   boab diff baseline
   ```
3. **Gate CI against regressions** (fails with exit code 1 if any new
   quantum-vulnerable/broken asset or tier regression appears):
   ```sh
   boab diff baseline --fail-on-regression
   ```
4. **Save a new milestone snapshot and verify its integrity:**
   ```sh
   boab snapshot save 2026-q4
   boab snapshot list
   boab snapshot verify 2026-q4
   ```

## Next reading

- [PQC guidance checks](nsa-pqc-immediate-actions.md): `boab check`
  (`nsa-pqc-2026`, `asd-pqc`, and `nist-ir-8547` profiles) and high-value asset ranking.
- [Workflows and iteration playbooks](workflows.md): Git storage, CI gates,
  air-gapped relay imports, and recurring schedules.
- [Security assurance & verification](security-assurance.md): Threat model,
  network boundaries, private-key guarantees, and assessor checklist.
- [Scanner reference](scanners.md): Exact coverage of codebase, TLS, certs,
  host crypto, and KMS scanners.
- [Usage guide](usage.md): Complete command reference.
- [Pushing CBOMs](push.md): Opt-in CBOM upload to an HTTPS collector.
