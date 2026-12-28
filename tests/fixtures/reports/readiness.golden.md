# Boab PQC Readiness Report


## Executive summary

- Scan coverage: **unassessed** (0 assessed, 0 incomplete)
- Total inventory: **48** assets
- Quantum-vulnerable or unknown: **31 (64.6%)**
- Systems in scope: **0**
- Plans on file: **0**

## ASD LATICE phase status

| Milestone | Year | Status |
|-----------|------|--------|
| Refined transition plan | 2026 | plan outstanding |
| Implementation begins | 2028 | plan outstanding |
| Implementation complete | 2030 | plan outstanding |

## Top 25 priority assets

| # | Name | Algorithm | PQC | Priority | Tier | Recommended action |
|---|------|-----------|-----|----------|------|--------------------|
| 1 | SHA-1 (app/crypto.py) | SHA-1 | vulnerable | 5.7 | 1 | Replace now: classically broken; use SHA-256+, AES-GCM or a NIST FIPS 203/204/205 algorithm |
| 2 | SHA-1 (codebase/python) | SHA-1 | vulnerable | 5.7 | 1 | Replace now: classically broken; use SHA-256+, AES-GCM or a NIST FIPS 203/204/205 algorithm |
| 3 | web01.example.internal sshd HostKeyAlgorithms: ssh-rsa | RSA-SHA-1 | vulnerable | 5.7 | 1 | Replace now: classically broken; use SHA-256+, AES-GCM or a NIST FIPS 203/204/205 algorithm |
| 4 | web01.example.internal:/etc/ssh/ssh_host_dsa_key | DSA | vulnerable | 5.7 | 1 | Rotate now: key material is classically broken; move to ML-KEM-768 or ML-DSA-65 |
| 5 | web01.example.internal crypto-policies DEFAULT:SHA1 | crypto-policies:DEFAULT:SHA1 | vulnerable | 5.7 | 1 | Disable the broken cipher or protocol version now; migrate to TLS 1.3 with a PQ hybrid KEM |
| 6 | web01.example.internal sshd HostKeyAlgorithms: ecdsa-sha2-nistp256 | ECDSA-P256 | vulnerable | 5.4 | 3 | Plan replacement during the 2029 to 2030 rollout window |
| 7 | arn:aws:kms:ap-southeast-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab | RSA | vulnerable | 5.4 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 8 | /srv/app/tests/fixtures/keystores/app.jks\|CN=p521.example, O=Boab Test, C=AU | ecdsa-with-SHA256 | vulnerable | 5.4 | 3 | Track certificate for replacement during the 2029 to 2030 rollout window |
| 9 | /srv/certs/secp256k1.crt\|DC=au, DC=gov, O=Example, "Quoted" Org, OU=A + OU=B, CN=odd ✓, Email=a@example.com, title=T, OID(2.5.4.97)=X | ecdsa-with-SHA256 | vulnerable | 5.4 | 3 | Track certificate for replacement during the 2029 to 2030 rollout window |
| 10 | /srv/app/tests/fixtures/keystores/app.jks\|partner-ca | ECDSA-P256 | vulnerable | 5.4 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 11 | RSA (codebase/js) | RSA | vulnerable | 5.4 | 3 | Plan replacement during the 2029 to 2030 rollout window |
| 12 | /srv/app/tests/fixtures/jceks/secrets.jceks\|zz-partner | ECDSA-P256 | vulnerable | 5.4 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 13 | projects/example-project/locations/australia-southeast1/keyRings/app-ring/cryptoKeys/token-signing | ECDSA-P256 | vulnerable | 5.4 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 14 | vpn01.example.internal:/etc/swanctl/swanctl.conf:branch | DH | vulnerable | 5.4 | 3 | Plan replacement during the 2029 to 2030 rollout window |
| 15 | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384@127.0.0.1 | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | vulnerable | 5.4 | 3 | Plan TLS 1.3 hybrid KEM rollout for 2029-2030 |
| 16 | /srv/app/tests/fixtures/keystores/app.jks\|tomcat | RSA | vulnerable | 5.4 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 17 | Unplaced key | RSA | vulnerable | 5.4 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 18 | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384@not-supported.127.0.0.1 | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | vulnerable | 5.4 | 3 | Plan TLS 1.3 hybrid KEM rollout for 2029-2030 |
| 19 | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384@inconclusive.127.0.0.1 | TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | vulnerable | 5.4 | 3 | Plan TLS 1.3 hybrid KEM rollout for 2029-2030 |
| 20 | arn:aws:kms:ap-southeast-2:111122223333:key/mrk-1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d | ECDSA-P384 | vulnerable | 5.1 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 21 | web01.example.internal:/etc/ssh/ssh_host_rsa_key.pub | RSA | vulnerable | 5.1 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 22 | vpn01.example.internal:/etc/wireguard/wg0.conf:wg0 | X25519 | vulnerable | 5.1 | 3 | Plan replacement during the 2029 to 2030 rollout window |
| 23 | https://example-vault.vault.azure.net/keys/payments-signing | RSA | vulnerable | 5.1 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 24 | https://example-vault.vault.azure.net/keys/legacy-ec | unknown | unknown | 4.8 | 3 | Track key for rotation during the 2029 to 2030 rollout window |
| 25 | web01.example.internal:/etc/pki/tls/openssl.cnf | OpenSSL MinProtocol TLSv1.2 | vulnerable | 4.8 | 3 | Plan TLS 1.3 hybrid KEM rollout for 2029-2030 |

## Triage tier distribution

| Tier | Count |
|------|-------|
| 1 | 5 |
| 3 | 26 |
| 4 | 17 |

## PQC status distribution

| Status | Count |
|--------|-------|
| hybrid | 5 |
| resistant | 5 |
| symmetric_ok | 7 |
| unknown | 7 |
| vulnerable | 24 |

## Vendor PQC dependency summary

| Vendor | Product | PQC | Target |
|--------|---------|-----|--------|
| Apache | httpd | unknown | - |
| Apache | Tomcat | unknown | - |
| AWS | ACM | unknown | - |
| AWS | KMS | hybrid | 2024 (hybrid TLS in s2n) |
| AWS | TLS | hybrid | 2024 (s2n-tls) |
| BoringSSL | BoringSSL | hybrid | 2024 |
| BouncyCastle | Java | resistant | 1.78+ |
| Cisco | ASA | unknown | - |
| Cisco | Firepower | unknown | - |
| Cisco | IOS XE | unknown | - |
| Citrix | NetScaler | unknown | - |
| CyberArk | PAM | unknown | - |
| Entrust | nShield | hybrid | Firmware roadmap |
| F5 | BIG-IP | unknown | - |
| Fortinet | FortiOS | unknown | - |
| Google | Cloud | hybrid | 2024 (BoringSSL) |
| HashiCorp | Vault | unknown | - |
| Microsoft | Azure | unknown | 2026 onwards |
| Microsoft | M365 | unknown | - |
| Microsoft | Windows | unknown | 2026 onwards |
| nginx | nginx | unknown | - |
| OpenSSL | OpenSSL | hybrid | 3.5 (planned) |
| Oracle | Database | unknown | - |
| Oracle | WebLogic | unknown | - |
| Palo Alto Networks | PAN-OS | unknown | - |
| Thales | Luna HSM | hybrid | Firmware roadmap |

## Plans on file

(no plans generated yet)

## Methodology

Boab uses the ASD LATICE rubric. The priority score is computed as:

priority = round(algo_vuln * 0.30 + hndl * 0.30 + data_sens * 0.15 + sys_crit * 0.15 + mig_diff * 0.10, 1)

Triage tier 1 indicates an asset that must be migrated within the 2028 milestone window. Tier 2 fits comfortably inside the 2028 milestone, tier 3 within the 2029 to 2030 window, and tier 4 requires monitoring only.

Run `boab check --guidance asd-pqc` for findings mapped to ASD Information Security Manual control IDs.

---

Generated by Boab 0.1.0.
