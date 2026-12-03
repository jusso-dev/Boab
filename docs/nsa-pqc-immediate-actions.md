# NSA PQC immediate actions check

`boab check` maps your inventory onto the six actions in NSA Cybersecurity
Advisory PP-26-4956, *Immediate Actions to Push Toward Post-Quantum*
(December 2026,
[PDF](https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF)).
Each asset is rated against CNSA 2.0, with CNSA 1.0 as the interim floor:

| Use | CNSA 2.0 target | CNSA 1.0 interim |
| --- | --- | --- |
| Key establishment | ML-KEM-1024 (TLS: `SecP384r1MLKEM1024`; SSH: `mlkem1024nistp384-sha384`) | ECDH P-384, DH/RSA 3072+ |
| Signatures, PKI | ML-DSA-87 | ECDSA P-384/P-521, RSA 3072+ |
| Firmware and software signing | LMS/XMSS (SP 800-208) or ML-DSA-87 | |
| Symmetric, hashing | AES-256, SHA-384/512 | |

X25519, Ed25519, P-256, DSA, EdDSA and `X25519MLKEM768` all fall outside CNSA.
Boab still treats `X25519MLKEM768` as post-quantum for ASD purposes; `boab check`
flags it as MEDIUM because it is not CNSA 2.0.

Boab is aligned to Australian (ASD) guidance. Use this check alongside the
ASD milestones in `boab plan`, not instead of them.

## Get started

```sh
boab quickstart --system "Payments" --criticality mission_critical \
  --endpoint api.example.com:443 --host-root /
```

`quickstart` initialises `.boab/`, creates the system if it is new, saves
certificate, host, TLS and code targets to `.boab/targets.toml`, runs them,
writes all four reports, saves a `baseline` snapshot the first time, and prints
the check. It is safe to re-run. Only `--endpoint` opens network connections.

On an existing workspace, run the check directly:

```sh
boab check                    # top 5 items per action
boab check --limit 0          # everything
boab check --format json      # for dashboards and tickets
boab check --fail-on high     # CI gate: exit 1 on any HIGH item
```

## How assets map to the actions

| Action | What Boab puts there |
| --- | --- |
| 1. Inventory cryptography use | Coverage: which of TLS, certificates, SSH/OpenSSL config, KMS and code have been scanned, plus cert/key files found by the code scan that no certificate scan has read |
| 2. TLS 1.3 with approved profiles | Every scanned TLS endpoint: version, suite (`TLS_AES_256_GCM_SHA384`) and negotiated group |
| 3. Post-quantum CAs and roots of trust | Self-signed (root) certificates |
| 4. Replace certificates, PKI and code signing | Leaf and intermediate certificates, keystore entries, SSH host keys and KMS keys (signing keys are flagged high value) |
| 5. Update software and firmware | sshd algorithm lists, OpenSSL config, crypto-policies, crypto libraries, and algorithms used in source code |
| 6. Triage legacy systems | Anything you mark `--difficulty hardware_locked` that is not yet CNSA 2.0 |

Assets marked `--status migrated` or `--status not_applicable` are counted as
accepted and not listed.

## High-value assets

Within each action, items are sorted by severity, then high-value first, then
by the Boab priority score. An item is high value when any of these apply:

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
| HIGH | Below CNSA 1.0, outside CNSA entirely (EdDSA, P-256, X25519, DSA), classically broken, or TLS below 1.3 |
| MEDIUM | Meets CNSA 1.0 only, or post-quantum but below CNSA 2.0 (ML-DSA-44/65, X25519MLKEM768), or a size Boab could not read |
| LOW | Needs a look: unclassified algorithm, library in use, unread certificate file |
| OK | Meets CNSA 2.0 |

Algorithm references found in source code are capped at MEDIUM unless the
algorithm is classically broken, because code matches are lower-confidence and
custom applications have until 2033.

## Limits

- **TLS probe.** Boab's TLS client offers x25519, secp256r1 and secp384r1
  only, so a classical result does not prove the server lacks post-quantum
  groups. Confirm with a PQ-capable client, for example
  `openssl s_client -groups SecP384r1MLKEM1024 -connect host:443` (OpenSSL 3.5+).
- **Certificate key sizes.** Certificates from `boab scan certs` do not yet
  record RSA key size, so RSA certificates show as MEDIUM ("key size not
  recorded") rather than HIGH for RSA-2048. Certificates from `boab scan tls`
  do record it.
- **Not covered:** IPsec/IKE, Wi-Fi, firmware images and HSMs. Add these to
  your inventory by hand (`boab inventory edit` notes and tags) or from vendor
  CBOMs, and ask vendors about their PQC roadmaps (`boab vendor search`).
- **Wire monitoring** (action 6) is outside Boab. The advisory suggests Zeek
  `ssl.log`, captures of the TLS `supported_groups`/`key_share` extensions,
  and IKE logs of negotiated DH groups.
- `quickstart` and `check` are not yet in the PowerShell port; they exit 64
  there.
