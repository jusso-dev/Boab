# Boab Web - Browser TLS Certificate & Subdomain PQC Checker

A 100% static, zero-dependency GitHub Pages web app deployed at **`https://jusso-dev.github.io/Boab/app/`** alongside the Boab documentation site.

## Capabilities

- **Passive Certificate Transparency discovery:** Queries SSLMate's CORS-enabled CertSpotter CT API (`api.certspotter.com`) directly from the browser for a domain and its subdomains, returning full DER-encoded X.509 certificates.
- **`crt.sh` JSON import:** Provides a one-click `curl` command (matching `AGENTS.md`) and drag-and-drop / paste import for `crt.sh/?q=%.<domain>&output=json` exports (since `crt.sh` does not emit browser CORS headers).
- **Offline PEM / DER certificate inspection:** Drag-and-drop or paste `.pem`, `.crt`, `.cer`, or `.der` certificates with zero network calls. Any private key PEM blocks are stripped immediately and never parsed or stored.
- **Public DNS-over-HTTPS (DoH) verification:** Checks live `A`, `AAAA`, `CNAME` (including CDN/edge detection), `CAA`, `DS`, `DNSKEY` (DNSSEC), `MX`, `SPF`, and `_dmarc` via Cloudflare DoH (with Google DoH fallback).
- **ASD LATICE scoring & Boab branded reports:** Parses X.509 certificates in-browser (`js/x509.js`), scores them against the exact ASD 2026 / 2028 / 2030 LATICE rubric (`js/scoring.js`), and exports:
  - Branded A4 **PDF** reports (Kimberley, Ocean, Light, High-Contrast themes) via native browser print
  - Standalone **HTML** executive reports
  - **CycloneDX 1.6 CBOM** (`.cdx.json`)
  - **OASIS SARIF 2.1.0** (`.sarif.json`) with ASD ISM control tags for CI security dashboards
  - Formula-safe **CSV** certificate inventory (`.csv`) with ASD ISM controls and post-2030 deadline flags
  - Ready-to-run `boab scan tls` and `boab check --guidance asd-pqc` CLI commands for live TLS 1.3 and `X25519MLKEM768` verification

## Local preview & tests

```sh
# Run unit tests (Node.js 20+)
node --test web/tests/*.test.mjs

# Serve locally
python3 -m http.server -d web 8080
# Open http://localhost:8080
```
