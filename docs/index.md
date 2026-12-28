---
hide:
  - navigation
  - toc
---

<div class="boab-hero" markdown="1">
  <div class="boab-hero-logo">
    <img src="assets/boab-logo.png" alt="Boab - Transitioning to Post-Quantum Security">
  </div>
  <h1>Post-Quantum Cryptography Readiness, Air-Gapped by Default</h1>
  <p>
    Scan codebases, TLS endpoints, certificate stores, host crypto configs, and cloud KMS exports.
    Score risk against ASD's 2026 / 2028 / 2030 milestones, gate regressions in CI, and export
    CycloneDX 1.6 CBOMs, OASIS SARIF 2.1.0, themed HTML, and styled executive PDF reports, with zero telemetry.
  </p>
  <div class="boab-hero-actions">
    <a href="https://jusso-dev.github.io/Boab/app/" class="md-button md-button--primary">Launch Browser Cert Scanner</a>
    <a href="getting-started/" class="md-button">Get Started in 5 Minutes</a>
    <a href="reports/" class="md-button">Explore Report Themes</a>
    <a href="assets/demos/readiness-kimberley.html" target="_blank" class="md-button">Open Live Demo Report</a>
    <a href="security-assurance/" class="md-button">Security Assurance</a>
  </div>
  <div class="boab-pills">
    <span class="boab-pill">Air-gapped by default</span>
    <span class="boab-pill">CycloneDX 1.6 CBOM</span>
    <span class="boab-pill">Styled A4 PDF + 6 HTML Themes</span>
    <span class="boab-pill">Rust + PowerShell 7 + .NET 11</span>
    <span class="boab-pill">SHA-256 Verified Snapshots</span>
  </div>
</div>

## Why Boab?

<div class="boab-grid">
  <div class="boab-card">
    <h3>5 Scanners, 1 Deduplicated Inventory</h3>
    <p>Source code, infrastructure code and settings in more than a dozen languages; web, mail, directory and database servers over TLS; certificates and keystores, also inside Kubernetes and Terraform files; Linux hosts (SSH, VPN, OpenSSL, web servers, databases and mail); and offline AWS, Azure and GCP KMS exports.</p>
  </div>
  <div class="boab-card">
    <h3>ASD &amp; SOCI Risk Rubric</h3>
    <p>Scores every asset on algorithm vulnerability, Harvest-Now-Decrypt-Later horizon, protective marking, SOCI criticality, and migration difficulty, immediately flagging classically broken primitives.</p>
  </div>
  <div class="boab-card">
    <h3>Built for Sensitive Enclaves</h3>
    <p>Zero telemetry, zero phone-home, read-only target scanning, private keys never recorded, atomic workspace writes, memory zeroisation, and air-gapped relay import via <code>boab scan import</code>.</p>
  </div>
  <div class="boab-card">
    <h3>Repeatable Iteration &amp; CI Gates</h3>
    <p>Define targets once in <code>boab.toml</code>, run everything with <code>boab scan run</code>, store SHA-256 checksummed baselines with <code>boab snapshot</code>, and fail PRs on regressions with <code>boab diff --fail-on-regression</code>.</p>
  </div>
  <div class="boab-card">
    <h3>PQC Guidance Checks (ASD ISM, NIST &amp; NSA)</h3>
    <p><code>boab quickstart</code> goes from zero to a scored inventory in one command, and <code>boab check</code> maps every asset against <code>asd-pqc</code> (with verified <code>ISM-*</code> control IDs), <code>nist-ir-8547</code>, or <code>nsa-pqc-2026</code>, with high-value assets ranked first.</p>
  </div>
  <div class="boab-card">
    <h3>Board-Ready PDF &amp; Themed HTML Reports</h3>
    <p>Generate styled A4 PDF reports directly via <code>boab report --format pdf</code> (Kimberley aesthetic, embedded Boab tree logo, no protective markings) or self-contained HTML in 6 themes (<code>auto</code>, <code>light</code>, <code>dark</code>, <code>kimberley</code>, <code>ocean</code>, <code>high-contrast</code>).</p>
  </div>
  <div class="boab-card">
    <h3>Rust, PowerShell 7, or .NET 11 C#</h3>
    <p>Deploy the compiled Rust CLI, the standalone PowerShell 7.2+ module, or the zero-NuGet self-contained .NET 11 single-file C# binary; all three read and write the same <code>.boab/</code> workspace.</p>
  </div>
</div>

## 60-Second Quickstart

=== "Rust CLI"

    ```sh
    # 1. Install
    cargo install boab

    # 2. Initialise an air-gapped workspace & register a business system
    boab init
    boab system add \
      --name "Payments API" \
      --classification protected \
      --criticality mission_critical \
      --soci \
      --lifetime-years 20

    # 3. Save scan targets and run everything + baseline snapshot + themed HTML report
    boab target add --name app-code --kind codebase --value ./src --system "Payments API"
    boab scan run --snapshot baseline --report --theme kimberley

    # 4. Inspect posture, check against the NSA PQC immediate actions, gate regressions
    boab status
    boab check
    boab diff baseline --fail-on-regression

    # Or do all of the above in one command:
    boab quickstart --system "Payments API" --criticality mission_critical
    ```

=== "PowerShell 7"

    ```powershell
    Import-Module ./powershell/Boab

    Invoke-Boab quickstart ./src --system "Payments API" --classification protected --criticality mission_critical --soci --guidance asd-pqc
    Invoke-Boab status --system "Payments API" --fail-on high
    Invoke-Boab report --format pdf --title "Payments API" -o readiness.pdf
    ```

=== ".NET 11 C# Binary"

    ```sh
    dotnet publish dotnet/src/Boab/Boab.csproj -c Release -r osx-arm64 --self-contained -o dotnet/publish/osx-arm64
    ./dotnet/publish/osx-arm64/boab init
    ./dotnet/publish/osx-arm64/boab scan codebase ./src
    ./dotnet/publish/osx-arm64/boab report --format pdf --title "Payments API" -o readiness.pdf
    ```

## See Boab in Action

### Executive HTML Reports: 6 Self-Contained Offline Themes

Every HTML report is a single self-contained file with inline CSS and SVG, a strict `Content-Security-Policy`, automatic Australian Government protective markings, and clean A4 PDF print pagination.

<figure markdown="1">
  ![Boab HTML Executive Report - Kimberley Theme](assets/screenshots/report-theme-kimberley.png){ .boab-shot }
  <figcaption>
    <strong>Kimberley theme</strong> (<code>boab report --format html --theme kimberley</code>):
    <a href="assets/demos/readiness-kimberley.html" target="_blank">Open interactive demo report &rarr;</a>
    &nbsp;&middot;&nbsp;
    <a href="reports/">Compare all 6 themes &rarr;</a>
  </figcaption>
</figure>

### Terminal Quickstart, Inventory &amp; CI Regression Gate

<figure markdown="1">
  ![Boab CLI Quickstart and Posture Dashboard](assets/screenshots/cli-quickstart-run.png){ .boab-shot }
  <figcaption><code>boab init</code>, <code>boab system add</code>, <code>boab scan run --snapshot baseline --report</code>, and <code>boab status</code> running 100% offline.</figcaption>
</figure>

<figure markdown="1">
  ![Boab CLI Diff and CI Regression Gate](assets/screenshots/cli-diff-regression.png){ .boab-shot }
  <figcaption>Verifying a baseline snapshot's SHA-256 digest and catching newly introduced <code>3DES</code> / <code>SHA-1</code> regressions with <code>boab diff baseline --fail-on-regression</code>.</figcaption>
</figure>

## End-to-End Pipeline

```mermaid
flowchart LR
  A["Define Targets<br/>(boab.toml)"] --> B["Scan Estate<br/>(Code / Certs / TLS / Host / KMS)"]
  B --> C["Deduplicate &amp; Score<br/>(ASD LATICE Rubric)"]
  C --> D["Triage &amp; Plan<br/>(inventory edit / plan generate)"]
  D --> E["Snapshot &amp; Diff<br/>(SHA-256 baseline / CI gate)"]
  E --> F["Export &amp; Share<br/>(PDF / HTML / CBOM / SARIF / MD / JSON / Push)"]
```

## Explore the Documentation

| Section | What you'll find |
| --- | --- |
| [**5-Minute Quickstart**](getting-started.md) | Zero-to-report walkthrough + 30-second offline quickstart script |
| [**.NET 11 C# Binary**](dotnet.md) | Zero-NuGet self-contained single-file .NET 11 binary for macOS, Windows, and Linux |
| [**PQC Guidance Checks**](nsa-pqc-immediate-actions.md) | `boab quickstart` and `boab check`: ASD ISM (`ISM-*` controls), NIST IR 8547, and NSA PP-26-4956 / CNSA 2.0 profiles |
| [**Reports &amp; HTML Themes**](reports.md) | Styled A4 PDF reports, screenshot gallery of all 6 HTML themes, live demos, CBOM, SARIF, Markdown, and JSON |
| [**Workflows &amp; Iteration**](workflows.md) | Declarative `boab.toml`, Git storage, snapshots, `boab diff` CI gates, and air-gapped relays |
| [**Security Assurance**](security-assurance.md) | Trust boundaries, exact network surface, private-key guarantees, and assessor verification |
| [**Examples &amp; CI Templates**](examples.md) | Copy-paste `boab.toml`, GitHub Actions, GitLab CI, and worked demos |
| [**Scanners Reference**](scanners.md) | Exact languages, patterns, X.509/keystore formats, host configs, and KMS parsers |
