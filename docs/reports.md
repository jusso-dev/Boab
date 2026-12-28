# Reports &amp; HTML Themes

Boab exports your workspace into six complementary formats so engineers, CI pipelines, supply-chain tools, and executive boards all work from the same canonical cryptographic inventory.

```sh
boab report --format pdf   --title "example.gov.au" -o readiness.pdf   # Styled executive A4 PDF
boab report --format html  --theme kimberley -o readiness.html         # Board-ready interactive HTML
boab report --format cbom  -o bom.cdx.json                             # CycloneDX 1.6 CBOM
boab report --format sarif -o boab.sarif.json                          # OASIS SARIF 2.1.0 for CI
boab report --format md    -o readiness.md                             # GitHub-flavoured Markdown
boab report --format json  -o report.json                              # Native Boab JSON (for diffing)
```

Or generate the core reports right after scanning:

```sh
boab scan run --report --theme ocean
```

## Public-Styled Executive PDF (`--format pdf`)

`boab report --format pdf` generates a print-ready A4 executive PDF directly from the CLI using Boab's Kimberley palette (by default), the embedded Boab tree logo, zero protective markings, clean pagination (`Page X of Y`), and clickable attribution linking back to [github.com/jusso-dev/Boab](https://github.com/jusso-dev/Boab).

```sh
boab report --format pdf -o readiness.pdf
boab report --format pdf --title "Example Agency" --theme kimberley -o example.pdf
boab report --format pdf --theme ocean --browser /path/to/chrome -o executive.pdf
```

- **Offline rendering:** Boab writes a strictly offline (`default-src 'none'`) HTML document with the Boab tree logo embedded as a `data:image/png;base64` URI and prints it locally via an installed Chromium-family browser (Google Chrome, Microsoft Edge, Chromium, Brave) or WeasyPrint.
- **Custom renderer path:** Override auto-detection with `--browser <PATH>` or the `BOAB_PDF_BROWSER` environment variable.
- **Themes:** Defaults to `kimberley` when `--theme` is omitted or `auto`; also supports `ocean`, `light`, and `high-contrast`.

## Built-in HTML Report Themes

Every HTML report is **100% self-contained** (inline CSS and SVG, zero external fonts, scripts, or images) with a strict `Content-Security-Policy` (`default-src 'none'`), automatic protective markings derived from the highest classification of systems in scope, and print-ready A4 PDF pagination (`Page X of Y`). Both the Rust binary and the PowerShell 7 module produce **byte-identical HTML** for every theme.

| Theme | Flag | Best for | Interactive Demo |
| --- | --- | --- | --- |
| **Auto** *(default)* | `--theme auto` | Adaptive light/dark matching the reader's OS setting | Matches Light/Dark below |
| **Kimberley** | `--theme kimberley` | Signature Boab editorial palette: warm sandstone, ochre &amp; eucalyptus teal | [Open Kimberley Demo](assets/demos/readiness-kimberley.html){ target="_blank" } |
| **Ocean** | `--theme ocean` | Executive Australian Government / cyber-navy briefing pack | [Open Ocean Demo](assets/demos/readiness-ocean.html){ target="_blank" } |
| **Light** | `--theme light` | Always-daylight crisp white paper (ignores OS dark mode) | [Open Light Demo](assets/demos/readiness-light.html){ target="_blank" } |
| **Dark** | `--theme dark` | Deep midnight command-centre slate (resets cleanly to white when printed) | [Open Dark Demo](assets/demos/readiness-dark.html){ target="_blank" } |
| **High Contrast** | `--theme high-contrast` | WCAG AAA maximum-contrast accessibility &amp; monochrome printouts | [Open High-Contrast Demo](assets/demos/readiness-high-contrast.html){ target="_blank" } |

### Theme Gallery

<div class="boab-theme-grid">
  <div class="boab-theme-card">
    <a href="../assets/demos/readiness-kimberley.html" target="_blank">
      <img src="../assets/screenshots/report-theme-kimberley.png" alt="Kimberley HTML report theme">
    </a>
    <div class="boab-theme-card-body">
      <h4>Kimberley (<code>--theme kimberley</code>)</h4>
      <p>Warm Kimberley sandstone paper, ochre-terracotta masthead, sunset gold KPI accents, and eucalyptus teal indicators.</p>
      <a href="../assets/demos/readiness-kimberley.html" target="_blank">Open interactive report &rarr;</a>
    </div>
  </div>

  <div class="boab-theme-card">
    <a href="../assets/demos/readiness-ocean.html" target="_blank">
      <img src="../assets/screenshots/report-theme-ocean.png" alt="Ocean HTML report theme">
    </a>
    <div class="boab-theme-card-body">
      <h4>Ocean (<code>--theme ocean</code>)</h4>
      <p>Deep Pacific navy header with crisp cobalt and sky-blue accents suited to government and enterprise steering committees.</p>
      <a href="../assets/demos/readiness-ocean.html" target="_blank">Open interactive report &rarr;</a>
    </div>
  </div>

  <div class="boab-theme-card">
    <a href="../assets/demos/readiness-light.html" target="_blank">
      <img src="../assets/screenshots/report-theme-light.png" alt="Light HTML report theme">
    </a>
    <div class="boab-theme-card-body">
      <h4>Light (<code>--theme light</code>)</h4>
      <p>Always-light executive paper with subtle elevation shadows and crisp slate typography, even on dark-mode devices.</p>
      <a href="../assets/demos/readiness-light.html" target="_blank">Open interactive report &rarr;</a>
    </div>
  </div>

  <div class="boab-theme-card">
    <a href="../assets/demos/readiness-dark.html" target="_blank">
      <img src="../assets/screenshots/report-theme-dark.png" alt="Dark HTML report theme">
    </a>
    <div class="boab-theme-card-body">
      <h4>Dark (<code>--theme dark</code>)</h4>
      <p>Elevated midnight slate cards with high-legibility status indicators on screen, automatically switching to crisp white paper when printed to PDF.</p>
      <a href="../assets/demos/readiness-dark.html" target="_blank">Open interactive report &rarr;</a>
    </div>
  </div>

  <div class="boab-theme-card">
    <a href="../assets/demos/readiness-high-contrast.html" target="_blank">
      <img src="../assets/screenshots/report-theme-high-contrast.png" alt="High Contrast HTML report theme">
    </a>
    <div class="boab-theme-card-body">
      <h4>High Contrast (<code>--theme high-contrast</code>)</h4>
      <p>WCAG AAA pure black-on-white contrast, bold 2px card borders, and underlined links for accessibility and laser printing.</p>
      <a href="../assets/demos/readiness-high-contrast.html" target="_blank">Open interactive report &rarr;</a>
    </div>
  </div>
</div>

### Inside the Report: ASD Milestones, Ranked Risks &amp; System Exposure

Scrolling down any themed HTML report surfaces ASD's 2026 / 2028 / 2030 milestone readiness, the top 10 highest-priority assets with *Broken today* tags and concrete remediation actions, per-system exposure (including SOCI badges), transition plans, vendor PQC dependencies, and collapsible appendices that automatically expand when printed.

![ASD milestones and highest-priority assets table in HTML report](assets/screenshots/report-html-tables.png){ .boab-shot }

!!! tip "Printing to A4 PDF"
    Open any generated `readiness.html` in Chrome or Edge and choose **Print &rarr; Save as PDF**. Collapsed appendices expand automatically via the CSP-pinned print script, and the protective marking repeats in every page header and footer alongside `Page X of Y`.

## Other Output Formats

### CycloneDX 1.6 CBOM (`--format cbom`)

Machine-readable supply-chain exchange format conforming to CycloneDX 1.6 `cryptographic-asset` components with `nistQuantumSecurityLevel`. See [CycloneDX 1.6 CBOM Reference](cbom.md) and [Pushing CBOMs](push.md).

### OASIS SARIF 2.1.0 (`--format sarif`)

Static Analysis Results Interchange Format (`boab.sarif.json`) for GitHub Code Scanning and CI security dashboards. All three editions write the same results.

| Rule | Reported for | Level |
| --- | --- | --- |
| `BOAB-PQC-001` | Classically broken cryptography, such as MD5, SHA-1, RC4, 3DES, and RSA or DH of 1024 bits | error |
| `BOAB-PQC-002` | Certificates that have expired, or are quantum-vulnerable and valid past 2030 | error |
| `BOAB-PQC-003` | Quantum-vulnerable assets in Tier 1 or 2 | error |
| `BOAB-PQC-004` | Other quantum-vulnerable assets | warning |
| `BOAB-PQC-005` | Hybrid or unclassified assets, and cryptographic libraries | note |

Findings in source code have one result for each file and line, with paths relative to the workspace, so GitHub shows them on the code and a pull request that adds another use of an algorithm raises an alert on that line. Create the workspace at the root of the repository. `properties.assetId` groups the results for one asset, and `properties.occurrences` counts them.

`partialFingerprints` has two SHA-256 values. `boab/snapshotKey/v1` identifies the asset, on any machine. `boab/occurrence/v1` identifies one use of it in a file, and stays the same when other lines are added or removed.

### Board-Ready Markdown (`--format md`)

GitHub-flavoured Markdown designed to paste directly into pull requests, Confluence, or SteerCo briefs, including executive summary, ASD LATICE phase status, top 25 assets, tier/status distributions, vendor dependencies, and methodology.

### Native JSON (`--format json`)

Complete workspace export including systems, scored inventory, scan summaries, plans, and vendor registry coverage. Works directly as an input to `boab diff <old-report.json> <new-report.json>`.
