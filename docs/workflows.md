# Workflows: storing results, targets, and iterating

Boab is designed around a repeatable loop: **define targets -> scan -> store
and verify results -> triage -> remediate -> diff**. This guide covers the
recommended ways to store Boab artefacts and iterate over time.

## 1. Define scan targets once (`boab.toml`)

Create a `boab.toml` at your repository root (or manage `.boab/targets.toml`
with `boab target add`):

```toml
schema_version = 1

[[target]]
name = "payments-api"
kind = "codebase"
path = "./services/payments"
system = "Payments"
exclude = ["testdata", "fixtures"]

[[target]]
name = "service-certs"
kind = "certs"
path = "./deploy/certs"
system = "Payments"
host = "payments-prod-01"

[[target]]
name = "public-endpoints"
kind = "tls"
endpoints = ["api.example.com:443", "auth.example.com:443"]
system = "Payments"
rate_limit = "2/second"
timeout_seconds = 10
```

Run all targets at once, or a single named target:

```sh
boab scan run --dry-run                         # validate manifest, systems, paths and air-gap rules without scanning
boab scan run                                   # runs all targets in boab.toml / .boab/targets.toml
boab scan run --target payments-api             # run one target
boab scan run --file ./infra/boab.toml --report # use a custom manifest and emit all reports
```

A setting that does nothing, such as a misspelt one or `probe_pqc` on a
codebase target, is reported as `ignored key` on stderr. The scan still runs.

Relative paths inside `boab.toml` resolve relative to the directory containing
`boab.toml`. Relative paths inside `.boab/targets.toml` resolve relative to the
workspace root.

## 2. Storing results cleanly

Boab separates **working state**, **point-in-time snapshots**, and **exchange
artefacts**:

| What to store | Location | Best use |
| --- | --- | --- |
| Target definitions | `boab.toml` | Commit to Git so every developer and CI runner scans the same scope. |
| Workspace state | `.boab/systems.json`, `.boab/inventory.json`, `.boab/plans/*.json`, `.boab/vendor-overrides.json` | Commit to a dedicated governance/security repo (or your app repo) to keep triage notes, system links, and plan edits under version control. |
| Raw scan records | `.boab/scans/*.json` | Keep internal / CI artefacts; codebase scans include 3-line source snippets. |
| Point-in-time baselines | `.boab/snapshots/<label>.json` | Commit milestone baselines (`baseline`, `2026-q4`, `release-2.0`) to Git or attach as CI artefacts. Each file carries a verifiable `content_sha256` digest. |
| Exchange & board packs | `.boab/reports/bom.cdx.json`, `boab.sarif.json`, `readiness.html`, `readiness.md`, `report.json` | Upload SARIF to CI code scanning, share CBOMs with supply-chain / GRC platforms (`boab push`), and share `readiness.html` with executives. |

### Recommended `.gitignore` when tracking workspace state in a public repo

If you commit `boab.toml` and snapshots to a public repository while keeping
raw source snippets private:

```gitignore
.boab/scans/
.boab/pending.json
.boab.lock
```

Upgrade both the Rust CLI and PowerShell module before sharing a workspace. Both
take the same lock and recover interrupted scan commits from `.boab/pending.json`.
Keep the journal, observations, collector ID and scan records together in private
workspace backups. The journal can contain raw source snippets. On Unix,
replacement files have owner-only permissions and retain stricter owner bits.

## 3. Iterating with `status`, `inventory edit`, `snapshot`, and `diff`

### Inspect posture at a glance

```sh
boab status                              # human-readable dashboard + suggested next steps
boab status --format json --fail-on high # machine-readable posture summary + CI gate
boab check --guidance asd-pqc            # ASD ISM / 2026-2030 roadmap check (or nsa-pqc-2026 / nist-ir-8547)
boab inventory list --format csv         # spreadsheet-ready export (formula-injection safe)
```

`boab check` supports three guidance profiles (`nsa-pqc-2026`, `asd-pqc`, and
`nist-ir-8547`) with official sources cited and high-value assets ranked first.
See [PQC guidance checks](nsa-pqc-immediate-actions.md).

### Triage and annotate assets (preserved on rescan)

```sh
# Link an asset to a system by name (or UUID) and track remediation state
boab inventory edit <asset-id> \
  --system "Payments" \
  --status in_progress \
  --difficulty medium \
  --milestone 2028 \
  --retention-year 2045 \
  --notes "Replaced MD5 checksum with SHA-256 in PR #412" \
  --tag sprint-14
```

Re-running `boab scan run` updates `last_seen_at` and refreshes scanner-owned
fields on host/keystore/KMS assets while preserving every field set by
`boab inventory edit`.

A successful, unfiltered codebase rescan removes missing occurrences from the
active inventory. Boab keeps their UUIDs and annotations for reappearance.
Filtered, partial and legacy scans supply positive evidence only. A source scan
can collect up to 16,384 findings. Reaching that limit marks coverage incomplete.
A codebase occurrence belongs to its collector and target directory.

### Save, verify, and compare snapshots

```sh
# Capture a named baseline
boab snapshot save baseline

# Also write a copy outside .boab/ (e.g. for a release bundle)
boab snapshot save 2026-q4 --output ./audit/boab-2026-q4.json

# List all saved snapshots with integrity status
boab snapshot list

# Verify a snapshot has not been modified since capture
boab snapshot verify baseline

# Compare baseline against the live workspace
boab diff baseline

# Compare two snapshots (or two native report.json files)
boab diff baseline 2026-q4
boab diff ./old/report.json ./new/report.json --format json
boab diff baseline --format md   # Markdown summary for pull request comments
```

## 4. CI regression gate

For a fresh checkout, commit a reviewed schema-2 snapshot outside the working
state. Capture it once with `boab snapshot save baseline --output .boab-baselines/baseline.json`.
The hidden directory keeps this report out of default codebase scans. When
upgrading a schema-1 codebase baseline, review the inventory after rescanning,
then capture its replacement. Both versions support checksum verification.

Prevent new classically broken or quantum-vulnerable algorithms from creeping
back into a repository:

```sh
boab scan run
boab snapshot verify .boab-baselines/baseline.json
boab diff .boab-baselines/baseline.json --fail-on-regression
```

`--fail-on-regression` exits with code `1` if any of the following occurred
since the baseline:

- current assessment coverage is missing or incomplete,
- a new `vulnerable`, `unknown`, or classically broken asset was added,
- an existing asset moved to a more urgent triage tier (e.g. Tier 3 -> Tier 1),
- an asset regressed from `resistant` / `hybrid` / `symmetric_ok` to
  `vulnerable` or `unknown`, or
- an asset became classically broken.

A newer version of Boab can find more in code that has not changed, and those
findings count as regressions against an old baseline. After upgrading, review
the diff once and save a new baseline.

For code, `diff` and `check` say which files and lines each finding is about,
such as `at src/pay.py:42`. An asset that has been removed shows the folder it
was in. JSON output lists every place under `locations`.

To also fail on workspace posture severity or any asset that is outside your
chosen guidance profile (not just new regressions), add:

```sh
boab status --fail-on high
boab check --guidance asd-pqc --fail-on high
boab report --format sarif --output boab.sarif.json
```

Ready-to-use CI templates live in [Examples & CI Templates](examples.md)
([`examples/ci/github-actions.yml`](https://github.com/jusso-dev/Boab/blob/main/examples/ci/github-actions.yml)
and [`examples/ci/gitlab-ci.yml`](https://github.com/jusso-dev/Boab/blob/main/examples/ci/gitlab-ci.yml)).

![Boab Snapshot Verification and CI Regression Gate](assets/screenshots/cli-diff-regression.png){ .boab-shot }

## 5. Air-gapped relay import workflow

Collection time orders observations from the same source. Keep relay clocks
synchronised and retain the collector ID across runs. Reimporting an older
record preserves its history. A retry with the same scan ID must carry the same
evidence. Legacy codebase certificate records without a digest use a
target-and-path identity until collected again.

When your authoritative workspace lives in an offline network:

```sh
# 1. On the internet-facing relay or bastion host:
boab init
boab scan tls api.example.com:443
boab scan host / --host bastion-01
# Copy .boab/scans/*.json across your approved transfer mechanism.

# 2. Inside the offline workspace:
boab scan import ./incoming-scans/*.json --system "Perimeter"
boab status
boab plan regenerate <plan-id>
boab snapshot save monthly-$(date +%Y-%m)
boab report --format html --output readiness.html
```
