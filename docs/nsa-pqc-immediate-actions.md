# PQC guidance checks (`boab check`)

`boab check` maps your workspace inventory onto published government post-quantum cryptography guidance with cited primary sources. Three profiles are built in:

- `nsa-pqc-2026` (default; aliases `nsa`, `pp-26-4956`): NSA Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push Toward Post-Quantum* (December 2026, Ver 1.0, [PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)), rated against CNSA 2.0 with CNSA 1.0 as the interim floor.
- `asd-pqc` (aliases `asd`, `asd-ism`, `acsc`, `latice`): Australian Signals Directorate (ASD) Information Security Manual (ISM) *Guidelines for Cryptography* and the LATICE transition framework (2026 transition plan, 2028 implementation, end of 2030 traditional asymmetric cessation).
- `nist-ir-8547` (aliases `nist`, `nist-pqc`, `ir-8547`): NIST IR 8547 *Transition to Post-Quantum Cryptography Standards* (2030 deprecation, 2035 disallowance) with FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA), and SP 800-208 (LMS/XMSS).

The NSA advisory orders its actions "to emphasize quick wins with the broadest reach
first": gain visibility, update TLS and trust/signing dependencies, enable
capabilities through updates, then contain what cannot yet be remediated.

Each asset is rated against the advisory's appendix (CNSA 2.0 and CNSA 1.0,
from CNSS Policy 15):

| Use | CNSA 2.0 | CNSA 1.0 (interim) |
| --- | --- | --- |
| Key establishment | ML-KEM-1024 (FIPS 203) | ECDH P-384; DH or RSA with a 3072-bit minimum modulus |
| Digital signatures, including firmware and software signing | ML-DSA-87 (FIPS 204) | ECDSA P-384; RSA 3072-bit minimum |
| Firmware and software signing only | LMS or XMSS (SP 800-208; LMS SHA-256/192 recommended) | |
| Symmetric encryption | AES-256 | AES-256 |
| Hashing | SHA-384 or SHA-512; SHA3-384/512 only for internal hardware integrity (e.g. boot checks) | SHA-384 |

The advisory's inventory step calls out these as not approved in CNSA 2.0 or
1.0: DSA, elliptic curves other than P-384 or P-521 for ECDH or ECDSA, EdDSA,
deprecated Diffie-Hellman groups, and pairing-based cryptography. So X25519,
Ed25519 and P-256 rate HIGH. `X25519MLKEM768` is post-quantum (Boab treats it
as hybrid for ASD purposes) but not CNSA 2.0, so `boab check` rates it MEDIUM.

Boab is aligned to Australian (ASD) guidance. Use this check alongside the
ASD 2026/2028/2030 milestones in `boab plan`, not instead of them.

## Get started

```sh
boab quickstart --system "Payments" --criticality mission_critical \
  --endpoint api.example.com:443 --host-root /
```

`quickstart` initialises `.boab/`, creates the system if it is new, saves
certificate, host, TLS and code targets to `.boab/targets.toml`, runs them,
writes JSON, CBOM, SARIF, Markdown and HTML reports, saves a `baseline`
snapshot the first time, and prints the check. It is safe to re-run. Only
`--endpoint` opens network connections.

On an existing workspace, run the check directly:

```sh
boab check                                # NSA PP-26-4956 (top 5 items per action)
boab check --guidance asd-pqc             # ASD ISM & LATICE (2026/2028/2030)
boab check --guidance asd-pqc --system "Payments"  # scope to one business system
boab check --guidance nist-ir-8547        # NIST IR 8547 (2030/2035)
boab check --limit 0                      # everything
boab check --format json                  # for dashboards and tickets (includes sources)
boab check --format md -o check.md        # Markdown report for PR comments or job summaries
boab check --fail-on high                 # CI gate: exit 1 on any HIGH item
```

## How assets map to the actions

| Advisory action | What Boab puts there |
| --- | --- |
| 1. Inventory where cryptography is currently used | Coverage of TLS, certificates, SSH/OpenSSL config, KMS and code, plus cert/key files found by the code scan that no certificate scan has read |
| 2. Move TLS services to TLS 1.3 with approved crypto profiles | Every scanned TLS endpoint: version, cipher suite and negotiated key exchange group |
| 3. Stand up PQC Certificate Authorities and roots of trust | Self-signed (root) certificates |
| 4. Replace or reconfigure certificates, PKI, and code signing | Leaf and intermediate certificates, keystore entries, SSH host and user keys, and KMS keys (signing keys are flagged high value) |
| 5. Update and upgrade software and firmware to enable PQC | sshd algorithm lists, web server TLS settings, VPN connections, OpenSSL config, crypto-policies, crypto libraries, and algorithms used in source code |
| 6. Triage non-upgradable systems and add live detection for residual weak cryptography | Anything you mark `--difficulty hardware_locked` that does not yet meet CNSA 2.0 |

Assets marked `--status migrated` or `--status not_applicable` are counted as
accepted and not listed.

## High-value assets

The advisory says to flag "systems with data needing long term protection that
are mission critical, internet-facing, or widely depended on by others" and to
remediate them first. Within each action, items are sorted by severity, then
high-value first, then by the Boab priority score. An item is high value when
any of these apply:

- its system is `mission_critical` or `essential`, or flagged `--soci`
- its data lives past 2030 (`--lifetime-years` on the system or
  `--retention-year` on the asset): the harvest-now-decrypt-later window
- its data is PROTECTED or above
- it is a network-facing TLS endpoint, a root of trust, or a KMS signing key

Register your crown-jewel systems with `boab system add` (or
`boab quickstart --system`) so the ranking reflects them.

## Severity

| Severity | Meaning |
| --- | --- |
| HIGH | Not approved in CNSA 2.0 or 1.0 (DSA, EdDSA, X25519, P-256, pairing-based, RSA/DH below 3072), classically broken, or TLS below 1.2 |
| MEDIUM | Meets CNSA 1.0 only (including TLS 1.2), or post-quantum but below CNSA 2.0 (ML-DSA-44/65, X25519MLKEM768), or a size Boab could not read |
| LOW | Needs a look: unclassified algorithm, library in use, unread certificate file, SHA-3 outside hardware integrity |
| OK | Meets CNSA 2.0 |

TLS details:

- TLS 1.2 is MEDIUM: the advisory allows it under CNSA 1.0 only where TLS 1.3
  is not possible. Anything older is HIGH and belongs in the mitigation plan.
- The cipher suite must use AES-256 and SHA-384 (for TLS 1.3,
  `TLS_AES_256_GCM_SHA384`).
- In TLS 1.3 the key establishment group is configured separately from the
  suite. CNSA 2.0 needs ML-KEM-1024; hybrids follow RFC 10024 (for example
  `SecP384r1MLKEM1024`).

Algorithm references found in source code are capped at MEDIUM unless the
algorithm is classically broken, because code matches are pattern-based and
less certain than parsed configuration.

## ASD ISM control mapping

When running `boab check --guidance asd-pqc` (and in SARIF 2.1.0 rule tags), Boab attaches verified ASD Information Security Manual (ISM) *Guidelines for Cryptography* control identifiers to each finding category:

| ISM Control | Scope in Boab |
| --- | --- |
| `ISM-0469` | ASD-Approved Cryptographic Protocols (AACPs) for data in transit (TLS, SSH, host policies) |
| `ISM-0471` | ASD-Approved Cryptographic Algorithms (AACAs) for certificates, keys, and application code |
| `ISM-0472` | Diffie-Hellman (DH) minimum modulus (>= 2048 bits, prefer 3072 bits; cease by end of 2030) |
| `ISM-0474` | ECDH key agreement (prefer NIST P-384; cease by end of 2030) |
| `ISM-1139` | Use only the latest version of TLS (TLS 1.3) |
| `ISM-1766`, `ISM-1767` | SHA-2 hashing (prefer SHA-384 or SHA-512) |
| `ISM-1769` | AES symmetric encryption (AES-128 and AES-192 not approved beyond 2030; migrate to AES-256) |
| `ISM-1917` | PQC transition planning and 2030 support for ML-DSA-87, ML-KEM-1024, AES-256, and SHA-384/512 |
| `ISM-1990` | Prefer FIPS 140-3 validated implementations for ML-DSA and ML-KEM |
| `ISM-1991` | ML-DSA-65 or ML-DSA-87 for digital signatures (ML-DSA-87 preferred; ML-DSA-65 not approved beyond 2030) |
| `ISM-1995` | ML-KEM-768 or ML-KEM-1024 for key encapsulation (ML-KEM-1024 preferred; ML-KEM-768 not approved beyond 2030) |

For `--guidance nist-ir-8547`, findings map to `NIST IR 8547`, `FIPS 203`, `FIPS 204`, `FIPS 205`, `SP 800-208`, `SP 800-131A`, and `SP 800-52r2`. For `--guidance nsa-pqc-2026`, findings map to `NSA PP-26-4956 Action 1-6`, `CNSA 2.0`, and `CNSA 1.0`.

## Limits

- **TLS probe.** Boab's TLS client offers x25519, secp256r1 and secp384r1
  only, so a classical result does not prove the server lacks post-quantum
  groups. Add `--probe-pqc` to check: it reports the ML-KEM group the server
  picks when offered nothing else. It does not list every group the server
  supports.
- **Certificate key sizes and expiry.** Both `boab scan certs` and `boab scan tls`
  record RSA, EC, DSA, Ed25519 and Ed448 key sizes plus certificate validity
  timestamps, so expired certificates and undersized keys are flagged directly.
- **VPNs.** `boab scan host` reads strongSwan, Libreswan and WireGuard settings on
  Linux and Unix hosts. VPN appliances and Windows VPN settings are not read.
- **Not covered:** Wi-Fi, firmware images and HSMs. Add these to
  your inventory by hand (`boab inventory edit` notes and tags) or from vendor
  CBOMs. For products without PQC updates, the advisory points to ASD's ACSC,
  CISA and NSA guide
  [*Post-quantum questions to ask your vendors*](https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors);
  track the answers with `boab vendor add`.
- **Make/model/patch level and owners.** The advisory's inventory asks for
  these. Record them with `boab inventory edit --notes` and `--tag` until Boab
  has dedicated fields.
- **Live traffic detection** (action 6) is outside Boab. Feed what your network
  monitoring finds back into the inventory and use `boab diff` to confirm that
  remediation is taking effect.
- `boab check` and `boab quickstart` run natively in the Rust and PowerShell 7
  editions with matching output. The .NET 11 edition ships `boab check`.

## References

- ASD, *Information Security Manual (ISM): Guidelines for Cryptography*, <https://www.cyber.gov.au/resources-business-and-government/essential-cyber-security/ism/cyber-security-guidelines/guidelines-cryptography>.
- ASD, *Planning for post-quantum cryptography (LATICE framework)*, <https://www.cyber.gov.au/resources-business-and-government/governance-and-user-education/governance/planning-post-quantum-cryptography>.
- ASD's ACSC, CISA, NSA, *Post-quantum questions to ask your vendors*, <https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors>.
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards*, <https://csrc.nist.gov/pubs/ir/8547/ipd>.
- NIST FIPS 203 (*ML-KEM*), FIPS 204 (*ML-DSA*), FIPS 205 (*SLH-DSA*), and SP 800-208 (*LMS/XMSS*).
- CNSS Policy 15, *Use of Public Standards for Secure Information Sharing*, March 2025.
- NSA, *CNSA 2.0 and Quantum Computing FAQ*, October 2026.
- CISA, NSA, NIST, *Strategy for Migrating to Automated Post-Quantum Cryptography Discovery and Inventory Tools*, 2023.
- IETF Internet-Draft, *CNSA Suite 2.0 Profile for TLS 1.3* (draft-becker-cnsa2-tls-profile), 2026.
- IETF RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms for TLS 1.3*.
