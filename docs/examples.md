# Examples &amp; CI Templates

Runnable offline examples, starter target manifests, and copy-paste CI pipelines live under [`examples/`](https://github.com/jusso-dev/Boab/tree/main/examples) in the repository.

## 1. 30-Second Offline Quickstart

[`examples/quickstart/`](https://github.com/jusso-dev/Boab/tree/main/examples/quickstart) requires **no internet access** and **no OpenSSL**, only a built `boab` binary:

```sh
cargo build --release
./examples/quickstart/run-quickstart.sh ./target/release/boab
```

What it runs in a clean temporary workspace:

1. `boab init` (air-gapped defaults)
2. `boab system add` ("Quickstart API", PROTECTED, 15-year data lifetime)
3. `boab scan run --file boab.toml --snapshot baseline --report` (scans a sample Python service and a public X.509 certificate, saves a SHA-256 baseline snapshot, and writes JSON, CBOM, SARIF, Markdown, and HTML reports)
4. `boab status`
5. `boab snapshot verify baseline` and `boab diff baseline --fail-on-regression`
6. `boab check` (NSA PQC immediate actions; also supports `--guidance asd-pqc` and `--guidance nist-ir-8547`)
7. `boab plan generate --milestone 2028`

![Boab CLI Quickstart Output](assets/screenshots/cli-quickstart-run.png){ .boab-shot }

![Boab Deduplicated Inventory Table](assets/screenshots/cli-inventory-table.png){ .boab-shot }

## 2. Starter `boab.toml` Target Manifest

Copy [`examples/targets/boab.toml`](https://github.com/jusso-dev/Boab/blob/main/examples/targets/boab.toml) to your repository root, trim to the scanners you use, and run `boab scan run --snapshot baseline --report`:

```toml
schema_version = 1

[[target]]
name = "app-codebase"
kind = "codebase"
path = "./src"
system = "Payments"
exclude = ["testdata", "fixtures"]

[[target]]
name = "service-certs"
kind = "certs"
path = "./certs"
system = "Payments"
host = "payments-prod-01"

[[target]]
name = "public-tls"
kind = "tls"
endpoints = ["api.example.com:443", "auth.example.com:443"]
system = "Payments"
rate_limit = "2/second"
timeout_seconds = 10
probe_pqc = true

[[target]]
name = "bastion-host"
kind = "host"
root = "/mnt/bastion-etc"
host = "bastion-01"
system = "Payments"

[[target]]
name = "cloud-kms"
kind = "kms"
files = ["./exports/aws-describe.json", "./exports/azure-keys.json"]
system = "Payments"
```

## 3. Copy-Paste CI Pipelines

Both pipelines run declarative `boab.toml` targets, verify the committed baseline snapshot's SHA-256 digest, fail pull requests if any new vulnerable/broken algorithms are introduced, upload CBOM + HTML artefacts, and optionally push the CBOM on `main`.

=== "GitHub Actions"

    Source: [`examples/ci/github-actions.yml`](https://github.com/jusso-dev/Boab/blob/main/examples/ci/github-actions.yml)

    ```yaml
    name: PQC Readiness (Boab)

    on:
      push:
        branches: [main]
      pull_request:
      schedule:
        - cron: "0 18 * * 1"

    permissions:
      contents: read

    jobs:
      pqc-scan:
        runs-on: ubuntu-latest
        steps:
          - uses: actions/checkout@9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0 # v7.0.0
            with:
              persist-credentials: false

          - name: Install Boab
            run: cargo install --git https://github.com/jusso-dev/Boab --locked

          - name: Initialise & scan
            run: |
              boab init
              boab scan run --report --theme ocean
              boab status
              boab status --format md >> "$GITHUB_STEP_SUMMARY"
              boab check --guidance asd-pqc --limit 0   # add --fail-on high to fail on guidance gaps

          - name: Gate against regressions
            run: |
              boab snapshot verify .boab-baselines/baseline.json
              boab diff .boab-baselines/baseline.json --fail-on-regression

          - name: Upload reports
            if: always()
            uses: actions/upload-artifact@v4
            with:
              name: boab-reports
              path: .boab/reports/

          - name: Push CBOM (opt-in)
            if: ${{ github.ref == 'refs/heads/main' && vars.CBOM_PUSH_URL != '' }}
            env:
              BOAB_PUSH_URL: ${{ vars.CBOM_PUSH_URL }}
              BOAB_PUSH_TOKEN: ${{ secrets.CBOM_PUSH_TOKEN }}
              BOAB_PUSH_RUN_ID: ${{ github.repository }}#${{ github.run_number }}
            run: boab push
    ```

=== "GitLab CI"

    Source: [`examples/ci/gitlab-ci.yml`](https://github.com/jusso-dev/Boab/blob/main/examples/ci/gitlab-ci.yml)

    ```yaml
    pqc-readiness:
      stage: test
      image: rust:1.89-slim
      script:
        - cargo install --git https://github.com/jusso-dev/Boab --locked
        - boab init
        - boab scan run --report --theme ocean
        - boab status
        - boab check --guidance asd-pqc --limit 0   # add --fail-on high to fail on guidance gaps
        - |
          boab snapshot verify .boab-baselines/baseline.json
          boab diff .boab-baselines/baseline.json --fail-on-regression
      artifacts:
        when: always
        expire_in: 30 days
        paths:
          - .boab/reports/bom.cdx.json
          - .boab/reports/boab.sarif.json
          - .boab/reports/readiness.html
          - .boab/reports/readiness.md
          - .boab/reports/report.json
    ```

## 4. Full Worked Demo (with badssl.com TLS targets)

[`examples/demo/`](https://github.com/jusso-dev/Boab/tree/main/examples/demo) generates five weak certificates with OpenSSL, scans a Python + Go app, probes eight public `badssl.com` TLS endpoints, and produces complete JSON, CycloneDX 1.6 CBOM, Markdown, and HTML outputs:

```sh
cargo build --release
cd examples/demo
./run-demo.sh ../../target/release/boab
```
