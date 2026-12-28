# LATICE Scoring Rubric

Boab scores every deduplicated cryptographic asset on five axes (each `0–10`) aligned to Australian Signals Directorate (ASD) post-quantum guidance and the Security of Critical Infrastructure Act 2018 (SOCI).

## Priority Formula

```text
priority = round(
    algo_vuln  * 0.30 +
    hndl       * 0.30 +
    data_sens  * 0.15 +
    sys_crit   * 0.15 +
    mig_diff   * 0.10,
    1
)
```

## Five Scoring Axes

### 1. Algorithm Vulnerability (`30%`)

| Score | Algorithm Class | Examples |
| ---: | --- | --- |
| **10** | Classically broken (*Broken today*) | `MD5`, `SHA-1` (incl. `sha1WithRSAEncryption`, `HMAC-SHA1`), `RSA-1024`, `DSA-1024`, `DH-1024`, `3DES`, `DES`, `RC4`, SSH `none`, and SSL 3.0, TLS 1.0 or TLS 1.1 allowed in code or configuration |
| **9** | Quantum-vulnerable classical asymmetric | `RSA-2048`, `ECDSA P-256`, `DH-2048`, `ECDH P-256`, unsized RSA/ECDSA/DSA |
| **8** | Stronger classical asymmetric (still broken by Shor) | `RSA-3072`, `RSA-4096`, `ECDSA P-384/P-521`, `X25519`, `Ed25519`, `X448`, `Ed448` |
| **7** | Unknown / unclassified *(conservative default)* | Unrecognised algorithm strings, bare library imports |
| **5** | PQ/T Hybrid | `X25519MLKEM768`, `sntrup761x25519-sha512`, `X-Wing` |
| **1** | NIST Post-Quantum Standard | `ML-KEM` (FIPS 203), `ML-DSA` (FIPS 204), `SLH-DSA` (FIPS 205), `Kyber`, `Dilithium`, `Falcon`, `HQC` |
| **0** | Quantum-safe symmetric / modern hash | `AES-256`, `SHA-256`, `SHA-384`, `SHA-512`, `SHA3-*`, `ChaCha20-Poly1305`, `HMAC-SHA256+` |

### 2. Harvest-Now-Decrypt-Later Exposure (`30%`)

Derived from the asset's `data_retention_horizon_year` (set via `boab inventory edit --retention-year`) or the linked business system's `--lifetime-years`:

| Years Remaining | Score |
| --- | ---: |
| `>= 15` years | 10 |
| `10–14` years | 8 |
| `5–9` years | 6 |
| `2–4` years | 3 |
| `< 2` years | 0 |
| Unspecified *(default)* | 5 |

### 3. Data Sensitivity (`15%`)

Mapped to the Australian Government Protective Security Policy Framework (PSPF) / ASD ISM protective markings:

| Classification | Score |
| --- | ---: |
| `top_secret` | 10 |
| `secret` | 8 |
| `protected` | 6 |
| `official_sensitive` | 4 |
| `official` | 2 |
| `unofficial` / unset | 0 |

This is the asset's own classification, set with `boab inventory edit <id> --classification`.
The linked system's classification does not change the score.

### 4. System Criticality (`15%`)

| System Criticality | Score |
| --- | ---: |
| `mission_critical` **or** `--soci` flagged | 10 |
| `essential` | 7 |
| `standard` *(or unlinked default)* | 4 |
| `low` | 1 |

### 5. Migration Difficulty (`10%`)

| Difficulty | Score |
| --- | ---: |
| `hardware_locked` | 10 |
| `high` | 8 |
| `medium` | 6 |
| `low` | 3 |
| `trivial` | 1 |

## Triage Tiers &amp; ASD Milestones

| Tier | Rule | ASD Milestone Window |
| --- | --- | --- |
| **Tier 1** | `(priority >= 7.0 || algo_vuln == 10)` and `mig_diff <= 6` | **Migrate before 2028** *(classically broken algorithms are flagged **Broken today** for immediate replacement)* |
| **Tier 2** | `priority >= 6.0` or (`mig_diff >= 7` and `algo_vuln >= 8`) | **Inside 2028 window** (harder / hardware-locked assets) |
| **Tier 3** | `algo_vuln >= 7` | **2029–2030 rollout window** |
| **Tier 4** | All other assets (`symmetric_ok`, `resistant`, low-risk hybrids) | **Monitor** |

!!! info "ASD Headline Obligations"
    - **End of 2026:** Refined PQC transition plan on file.
    - **By 2028:** Implementation underway for Tier 1 and Tier 2 assets.
    - **By 2030:** Classical asymmetric primitives retired across in-scope systems.

## Customising Weights

Organisations that weight HNDL exposure, algorithm vulnerability, or system criticality differently from the default ASD LATICE rubric can override the five weights in `.boab/config.toml` across the Rust, PowerShell 7, and .NET 11 editions:

```sh
boab config get scoring.weights
boab config set scoring.weights 0.40,0.20,0.15,0.15,0.10
boab config set scoring.weights default   # restore ASD LATICE defaults
```

All five weights must be finite numbers between `0.0` and `1.0` summing to `1.0`. When set to the default values (`0.30, 0.30, 0.15, 0.15, 0.10`), Boab omits the `[scoring]` table from `.boab/config.toml`.
