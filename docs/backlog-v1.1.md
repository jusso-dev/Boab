# Boab v1.1 backlog

Items explicitly deferred from v1, captured here so they are not lost.

## Scanners

- Live KMS scanners for AWS KMS, Azure Key Vault, GCP KMS. (Offline
  import of exported listings ships as `boab scan kms`.)
- Kubernetes secret enumeration (TLS secrets, sealed secrets).
- GPG key inventory, and SSH user keys (`authorized_keys`). (SSH host
  keys and sshd_config ship as `boab scan host`.)

## NSA PQC immediate actions (`boab check`)

- Record RSA key size on `boab scan certs` certificates so RSA-2048
  certificates rate HIGH instead of "key size not recorded". Changes
  scoring, so regenerate the PowerShell golden fixtures with it.
- Offer ML-KEM groups in the TLS probe (rustls `aws-lc-rs` provider) so
  a classical result means the server really lacks PQ support.
- IPsec/IKE and Wi-Fi configuration scanners.
- Product make/model/patch level and owner fields on inventory entries
  (asked for by the advisory's inventory step; notes and tags for now).
- Port `boab quickstart` and `boab check` to the PowerShell module.

## Vendor registry

- Live fetching of vendor PQC roadmaps (currently strictly offline).
- Vendor entry approval workflow with `last_verified_by`.

## Reporting

- ISM control mapping (specific control IDs per finding category).
- Scoring weight overrides via `.boab/config.toml`.

## Operations

- Daemon and watch mode.
- Multi-machine federation for cross-business-unit rollouts.
- Automatic remediation (e.g. opening PRs against scanned repositories).
