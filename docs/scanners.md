# Scanner reference

Boab ships five scanners, each producing the same shape of `Finding`
records that flow through a shared dedup pipeline into the canonical
inventory. Only `boab scan tls` makes network connections. The host and
KMS scanners read local files or files you export; they make no cloud or
network calls.

## Codebase scanner

Implementation: `src/scanners/codebase.rs`.

Walks the target path with the `ignore` crate (the same engine ripgrep
uses), respecting `.gitignore`, `.ignore`, and hidden file rules.
Default excludes added on top: `node_modules`, `vendor`, `.venv`,
`venv`, `target`, `dist`, `build`, `.git`. `--include` limits the scan to
matching files. `--exclude` takes file or directory globs and wins over
`--include`.

UTF-8, UTF-16 (with a byte order mark) and Latin-1 sources are read; other
binary files are skipped. Private key blocks inside a stored snippet are
replaced with `[REDACTED PRIVATE KEY]`.

In Markdown files (`.md`, `.mdx`, `.markdown`), only fenced code blocks are
searched. "SHA-1 is not accepted" is not a use of SHA-1, but `openssl genrsa
1024` in a runbook's code block is. Cryptography that is only described in prose
is therefore not in the inventory.

Per-language pattern packs live in
`src/scanners/codebase/patterns/mod.rs`. The .NET and PowerShell editions use
the same patterns, exported to `data/codebase-patterns.json`.
`tests/fixtures/crypto-calls.txt` lists about 380 spellings that all three
editions must find. The packs detect
both:

- Algorithm names in literal strings (`"RSA-2048"`, `"ECDSA-P-521"`,
  `"Ed448"`, `"X448"`, `"DSA-2048"`, `"SHA3-256"`, `"sha1"`, PQC/hybrid
  names such as `"ML-KEM"`, `"ML-DSA"`, `"SLH-DSA"`, `"FN-DSA"`, `"XMSS"`,
  `"X25519MLKEM768"`, `"SecP256r1MLKEM768"`, `"SecP384r1MLKEM1024"`, and JWT
  `alg` tokens `RS256/384/512`, `PS256/384/512`, `ES256/384/512`,
  `HS256/384/512`). Curve names (`secp256r1`, `prime256v1`, `secp256k1`) and
  spellings such as `DESede`, `ARCFOUR`, `X-Wing`, `HSS/LMS` and `Falcon-512`
  count too.
- The ways libraries, configuration and command lines spell an algorithm. For
  example, `Signature.getInstance("SHA256withRSA")`,
  `Cipher.getInstance("DES/ECB/PKCS5Padding")`, `EVP_sha1()`, `MD5_Init`,
  `new RSACryptoServiceProvider()`, `crypto.createDiffieHellman()`,
  `elliptic.P256()`, `algorithm="RS256"`, `algorithm: RSA`,
  `ssh-keygen -t rsa`, `openssl genrsa` and cipher suites such as
  `ECDHE-RSA-AES128-GCM-SHA256` or `TLS_RSA_WITH_RC4_128_SHA`. The key size is
  recorded when it is part of the name, an argument of the call, or a setting
  beside it, as in `rsa.GenerateKey(rand.Reader, 1024)`, `RSA.Create(2048)`,
  `modulusLength: 2048`, `openssl genrsa 1024` and `rsa_bits = 2048`. It decides
  the urgency: RSA-1024 is broken today, and RSA-2048 is not. A size held in a
  variable is not recorded. `tests/fixtures/key-sizes.txt` lists the forms.
- ML-KEM and ML-DSA with their parameter set (`ML-KEM-768`, `ML-DSA-65`),
  because guidance depends on it. Library spellings count, such as
  `NID_ML_KEM_768`, `MLKEM768PrivateKey`, `mlkem.GenerateKey768()`,
  `OQS_SIG_alg_ml_dsa_65` and `crypto_kem_mlkem768_keypair`. A use with no
  parameter set is recorded as `ML-KEM` or `ML-DSA` only in a file that names
  none.
- Keys that Terraform, CloudFormation, Vault and SDK calls create in AWS KMS,
  Google Cloud KMS and Azure Key Vault, such as `ECC_NIST_P256`,
  `RSA_SIGN_PKCS1_2048_SHA256` and `EC_SIGN_P384_SHA384`, with their size.
- Native interfaces: PKCS#11, which hardware security modules use
  (`CKM_RSA_PKCS_KEY_PAIR_GEN`, `CKM_ECDSA_SHA256`), Windows CNG and CryptoAPI
  (`BCRYPT_ECDH_P256_ALGORITHM`, `CALG_RSA_KEYX`), mbedTLS, PSA, wolfSSL and
  libgcrypt.
- VPN proposals and groups in strongSwan files and in AWS and Azure
  infrastructure code, such as `aes256-sha256-modp2048`, `DHGroup2` and
  `phase1_dh_group_numbers`. WireGuard files are left to `boab scan host`,
  because their private key sits beside the text that would be quoted.
- TLS version settings that need changing: SSL 3.0, TLS 1.0 or TLS 1.1 allowed,
  or a TLS 1.2 maximum, which rules out post-quantum key exchange. They are read
  from Terraform and other infrastructure files (`min_tls_version`,
  `minimum_protocol_version`, API Gateway, OpenSearch and CloudFront policies),
  Kubernetes, ingress-nginx, Envoy, Traefik, Caddy, HAProxy, nginx, Apache,
  OpenSSL, PostgreSQL, MySQL, Kafka, Elasticsearch, RabbitMQ and Spring settings,
  and code in Go, .NET, Python, Node.js, Java, C and PowerShell. Each is a
  `protocol_endpoint` asset named after the version, such as `TLS 1.0`, with
  `parameter_set.kind` = `tls_setting`. Settings of TLS 1.2 or later are not
  reported.
- AWS load balancer policies (`ELBSecurityPolicy-...`). One with `PQ` in its name
  has ML-KEM key exchange and is `hybrid`. Others are `vulnerable`, and are
  recorded as `TLS 1.0`, `TLS 1.1` or `TLS 1.2 maximum` when that is what they
  allow. A listener with no policy is not reported, although AWS then uses
  `ELBSecurityPolicy-2016-08`, which allows TLS 1.0, unless it was made in the
  console.
- Crypto library imports in Rust, Go, Python, JavaScript and TypeScript, Java,
  Kotlin, Scala and Groovy, C#, F# and VB, C, C++ and Objective-C, Ruby, PHP,
  Swift, Dart, Perl and PowerShell. For example, `use ring`,
  `from cryptography`, `"crypto/sha256"`, `require('node:crypto')`,
  `import org.bouncycastle`, `#include <openssl/evp.h>` and
  `import CryptoKit`. `tests/fixtures/crypto-imports.txt` lists them. Password
  hashing libraries such as bcrypt are left out, because they are not part of a
  post-quantum migration.
- Certificate/keystore extensions
  (`.pem`, `.crt`, `.cer`, `.der`, `.p12`, `.pfx`, `.jks`, `.jceks`, `.key`).

### Library versions

An import shows that a library is used. Whether it can do post-quantum
cryptography depends on its version, so the scan also reads the versions that
these files pin: `Cargo.lock`, `go.mod`, `package-lock.json`, `yarn.lock`,
`pnpm-lock.yaml`, `requirements*.txt` (`==` only), `poetry.lock`, `uv.lock`,
`pdm.lock`, `Pipfile.lock`, `pom.xml`, `build.gradle`, `gradle.lockfile`, .NET
project files, `Directory.Packages.props`, `packages.config`,
`packages.lock.json` and `Gemfile.lock`.

| Library | First version | What it added |
| --- | --- | --- |
| aws-lc-rs (`aws-lc-rs`) | [1.10.0](https://github.com/aws/aws-lc-rs/blob/v1.10.0/aws-lc-rs/src/kem.rs) | ML-KEM |
| rustls (`rustls`) | [0.23.22](https://github.com/rustls/rustls/blob/v/0.23.22/rustls/Cargo.toml) | X25519MLKEM768 key exchange |
| Go (`go`) | [1.24](https://go.dev/doc/go1.24) | X25519MLKEM768 key exchange in crypto/tls |
| golang.org/x/crypto (`golang.org/x/crypto`) | [0.38.0](https://github.com/golang/crypto/blob/v0.38.0/ssh/mlkem.go) | mlkem768x25519-sha256 key exchange in ssh |
| Bouncy Castle (`bcprov-jdk15to18`, `bcprov-jdk18on`) | [1.79](https://github.com/bcgit/bc-java/blob/main/docs/releasenotes.md) | ML-KEM, ML-DSA and SLH-DSA |
| jose (`jose`) | [6.1.0](https://github.com/panva/jose/blob/main/CHANGELOG.md) | ML-DSA signatures |
| Bouncy Castle (`BouncyCastle.Cryptography`) | [2.5.0](https://www.bouncycastle.org/resources/nist-pqc-support-and-more-bouncy-castle-c-net-2-5-0/) | ML-KEM, ML-DSA and SLH-DSA |
| cryptography (`cryptography`) | [48.0.0](https://github.com/pyca/cryptography/blob/main/CHANGELOG.rst) | ML-KEM and ML-DSA in its published wheels |
| paramiko (`paramiko`) | [5.1.0](https://github.com/paramiko/paramiko/blob/main/sites/www/changelog.rst) | mlkem768x25519-sha256 key exchange |
| PyCryptodome (`pycryptodome`, `pycryptodomex`) | [4.2.0](https://github.com/Legrandin/pycryptodome/blob/master/Changelog.rst) | ML-KEM and ML-DSA |
| net-ssh (`net-ssh`) | [8.3.0](https://github.com/net-ssh/net-ssh/blob/master/CHANGES.txt) | mlkem768x25519-sha256 key exchange |

Each library in each file is one `library_dependency` asset, such as
`rustls 0.21.12`. If the file pins several versions, the oldest decides:
`vulnerable` before the first version above, and `unknown` from it on, because
having the algorithms is not the same as using them. `parameter_set.pqc_reason`
says which. An upgrade updates the asset rather than adding another. The version
of Go is reported only when Go source in the same scan uses cryptography.

`data/library-support.json` holds the table, with a source for each version.
Files that a package manager writes are not searched for algorithm names: their
hashes check downloads, and are not the project's own cryptography. No text from
package files is stored, because they can hold addresses with credentials.

Confidence rubric:

- High: explicit named algorithm string or a parameterised constructor
  with literal arguments, or a pinned library version.
- Medium: a crypto library import, which does not say which algorithm is used.
- Low: cert/key files matched by extension.

## TLS endpoint scanner

Implementation: `src/scanners/tls.rs`. Async via `tokio` and `tokio-rustls`.

Per target:

- TLS 1.3 handshake attempted first; falls back to TLS 1.2.
- Captures the certificate chain (subject, issuer, signature algorithm,
  public key algorithm and approximate size, validity window, SHA-256
  fingerprint).
- Negotiated cipher suite, ALPN.
- `starttls`: the protocol Boab used to reach TLS, when there was one.
- `certificate_trusted`: whether the chain verifies against public roots.
  Self-signed, expired and internal-CA certificates are recorded with
  `false`, not treated as a failed scan. Boab sends no data to the endpoint.
- Rate limit from `scanner.default_rate_limit` (1 host/second) or
  `--rate-limit`, as `N/second` or `N/minute`. Anything else is an error.
- Connection timeout from `scanner.tls_timeout_seconds` (10) or
  `--timeout-seconds` (validated in `1..=600`, enforced as one shared
  deadline across TCP connect, TLS handshake, and optional HSTS probe).
- `--targets-file` reads are bounded to 4 MiB, duplicate endpoints are
  deduplicated before probing, and pre-TLS failures (DNS, TCP refused,
  timeouts) skip the TLS 1.2 retry.

Mail, directory and database servers start in plain text and then turn to TLS.
Boab asks for TLS in the protocol that the port usually speaks:

| Protocol | Ports | Prefix |
| --- | --- | --- |
| SMTP | 25, 587 | `smtp://` |
| IMAP | 143 | `imap://` |
| POP3 | 110 | `pop3://` |
| FTP | 21 | `ftp://` |
| LDAP | 389 | `ldap://` |
| PostgreSQL | 5432 | `postgres://` |
| MySQL, MariaDB | 3306 | `mysql://` |
| TLS from the first byte | any other | `https://`, `tls://`, `ldaps://`, `imaps://`, `pop3s://`, `smtps://`, `ftps://` |

```sh
boab scan tls --probe-pqc mail.example.com:25 db.example.com:5432 postgres://db2.example.com:6432
```

A target can be a host, `host:port` or a URL. Without a port, Boab uses the
first one listed for the prefix, or 443. The path of a URL is ignored. Use a
prefix when a server has an unusual port, or `tls://host:port` when it expects
TLS from the first byte on one of the ports above. This works on the command
line, in a targets file and in saved targets. Results always show plain
`host:port`. Boab never logs in, and it refuses a target with a user name or
password in it. A server that does not offer TLS is reported as a failed scan,
with the reason.

MySQL and MariaDB count connections that never log in, and block a host after
100 in a row by default (`max_connect_errors`). A successful login from the same
host resets the count. If you scan often, run Boab from a host that no
application shares.

Hybrid and pure PQ groups are recognised by IANA codepoint:

- `0x11EC` -> `X25519MLKEM768` (`hybrid`)
- `0x11EB` -> `SecP256r1MLKEM768` (`hybrid`)
- `0x11ED` -> `SecP384r1MLKEM1024` (`hybrid`)
- `0x6399` -> `X25519Kyber768Draft00` (`hybrid`)
- `0x0200` / `0x0201` / `0x0202` -> `MLKEM512` / `MLKEM768` / `MLKEM1024` (`resistant`)

Boab's own client offers only classical groups, so a plain scan cannot show
that a server supports post-quantum key exchange. Add `--probe-pqc` (or
`probe_pqc = true` on a saved target) to find out. Boab opens one more
connection to the same endpoint, sends a TLS 1.3 ClientHello that offers only
ML-KEM groups with no key share, reads the first reply and disconnects. RFC
8446 section 4.2.8 requires a server that supports one of the groups to name it
in a HelloRetryRequest. The handshake never completes, no application data is
sent, and the probe is allowed in air-gapped mode. It adds to the endpoint:

- `pqc_probe`: `supported`, `not_supported`, or `inconclusive` (timeout, closed
  connection or an unexpected reply; the scan still completes).
- When supported, `negotiated_group` is the group a post-quantum capable client
  gets, and `classical_group` is what older clients still get. The endpoint
  counts as `hybrid` or `resistant`.
  The .NET edition cannot see the classical group and records `null`.

To probe on every TLS scan in a workspace, including `boab scan run` and
`boab quickstart`, turn it on once:

```sh
boab config set scanner.probe_pqc true
```

It is off by default. A later scan that does not probe, or gets no clear answer,
records the classical group again. `boab diff` marks that change
`post-quantum probe not repeated` and does not count it as a regression. If the
server now refuses every ML-KEM group (`not_supported`), it is a regression.

HSTS probing requires `--probe-hsts` and is forbidden when
`scanner.air_gapped = true` in `.boab/config.toml` (when enabled, Boab sends
a single `HEAD /` request over the verified TLS connection and records a
sanitised `Strict-Transport-Security` header).

## Certificate store scanner

Implementation: `src/scanners/cert_store.rs`.

Walks a directory for files with extensions `.pem`, `.crt`, `.cer`,
`.der`, `.p7b`, `.p12`, `.pfx`, `.jks`, `.jceks`. Parses with
`x509-parser` for X.509, and in-tree readers for PKCS#12
(`src/scanners/pkcs12.rs`), JKS and JCEKS (`src/scanners/jks.rs`).

PEM and DER are both accepted for `.pem`, `.crt`, `.cer` and `.p7b`, including
PKCS#7 bundles. A certificate that cannot be read is reported and the scan
exits 1; the readable ones are still recorded.

Certificates inside other text files are found too: `.yaml`, `.yml`, `.json`,
`.conf`, `.kubeconfig`, `.tf`, `.tfstate` and `.ovpn`. That covers Kubernetes
Secrets, `caBundle` and kubeconfig files, where a certificate is in base64,
Terraform state, and OpenVPN profiles. To take stock of a whole cluster, export
it first:

```sh
kubectl get secrets,configmaps --all-namespaces -o json > cluster.json
boab scan certs cluster.json
rm cluster.json
```

The export holds every secret in the cluster, so keep it private and delete it
afterwards. Boab decodes only the certificates in it, never the keys. A file that
you name, such as `~/.kube/config`, needs no particular extension. Placeholders
that are not real certificates are ignored, and so are text files over 32 MiB.

A certificate counts as `resistant` only when both its key and its signature
are post-quantum. RSA and DSA keys of 1024 bits or fewer score as classically
broken, whatever the signature.

Every certificate in a keystore is recorded as a certificate asset, as
before. In addition, each keystore alias becomes a `keystore_entry` key
asset:

| Field (`parameter_set`) | Meaning |
| --- | --- |
| `host` | `--host`, or this machine's host name |
| `location` | Keystore file path |
| `store_type` | `PKCS12`, `JKS` or `JCEKS` |
| `alias` | Entry alias |
| `entry_type` | `private_key`, `trusted_certificate` or `secret_key` |
| `key_size_bits` | From the entry certificate's public key |
| `public_key_algorithm`, `public_key_algorithm_oid`, `signature_algorithm`, `subject`, `issuer`, `not_before_unix`, `not_after_unix`, `certificate_sha256` | From the leaf certificate |
| `integrity_verified` | `true` when the password matched the store's integrity check, `false` when it did not, `null` with no password |

`algorithm_name` is `RSA`, `ECDSA-P256`, `ECDSA-P384`, `ECDSA-P521`,
`Ed25519` or `Ed448`, from the certificate public key only. EC sizes come
from the named curve.

Private key bytes are never recorded or logged, and encrypted keys are never
decrypted. For JKS and JCEKS the protected key blob is skipped by length. For
PKCS#12 the password opens only the part that holds the certificates; a key is
listed by its name. Every certificate in a PKCS#12 file is recorded, also when the
file has no keys. Secret keys, such as an AES key that `keytool -genseckey` made,
are listed with an unknown algorithm.

`integrity_verified` is `true` only when an integrity check actually ran
and passed: the JKS keyed digest, or the PKCS#12 MAC. A PKCS#12 without a
MAC gives `null`. A JKS or JCEKS store with a wrong password is still listed,
with `integrity_verified = false` and a warning. A PKCS#12 store cannot be read
without its password: the scan reports the file, records the rest and exits 1.

JCEKS secret key entries are Java-serialised `SealedObject`s. Boab walks
the serialisation only to find where each entry ends (the sealed bytes
are skipped unread), so later aliases are still listed. Secret key
entries are recorded with `algorithm_name = unknown`, no `primitive`,
and `seal_algorithm` (the algorithm protecting the key, e.g.
`PBEWithMD5AndTripleDES`, not the key's own algorithm).

Passwords are read from `--password-file` if needed. Boab never stores or
logs the password.

## Host crypto scanner

Implementation: `src/scanners/host.rs`.

```sh
boab scan host /                         # this machine
boab scan host /mnt/web01 --host web01   # a mounted image or a copied /etc tree
```

Reads files under a root directory. Every recorded path is the path on
the scanned host, so `/mnt/web01/etc/ssh/sshd_config` is recorded as
`/etc/ssh/sshd_config`. The host label is `--host`, else
`<root>/etc/hostname`, else (for `/`) the local host name.

Symlinks are resolved inside the root: an absolute target is read from
under the root, and `..` cannot climb above it, so a mounted image is
never mixed with the scanning machine's own files. A path that exists
but cannot be read (permissions, I/O error) is listed in the scan
record's `config.collection_errors`, `error_message` says the inventory
may be incomplete, and a warning is logged. Missing optional files are
not errors.

What it reads:

| Source | Files | Asset kind |
| --- | --- | --- |
| SSH host public keys | `/etc/ssh/ssh_host_*_key.pub`, `*-cert.pub`, and `HostKey` paths from sshd_config with `.pub` appended | `ssh_host_key` (`key`) |
| SSH private host keys | Names only, from the directory listing. Never opened. Recorded only when no `.pub` sits beside them | `ssh_host_key` (`key`) |
| SSH user keys | Each account's `AuthorizedKeysFile` (default `.ssh/authorized_keys` and `.ssh/authorized_keys2`; `%h`, `%u`, `%U` and `%%` are expanded). Accounts come from `/etc/passwd`, plus `/root` and every directory in `/home` and `/Users`. Settings inside `Match` blocks and keys from `AuthorizedKeysCommand` are not read | `ssh_authorized_key` (`key`), one per key per file |
| sshd algorithm lists | `/etc/ssh/sshd_config`, its `Include` files (wildcards supported), then `/etc/crypto-policies/back-ends/opensshserver.config` for directives sshd_config leaves unset. `Match` blocks are skipped. First value wins, as in sshd | `ssh_config_algorithm` (`algorithm`), one per entry of `HostKeyAlgorithms`, `KexAlgorithms`, `Ciphers`, `MACs`. When `KexAlgorithms` is not set, or only adds to or removes from the defaults, one more entry named `default` says what sshd offers |
| RHEL/Fedora crypto policy | `/etc/crypto-policies/state/current`, else `/etc/crypto-policies/config`; the back-end file list; TLS settings from `back-ends/opensslcnf.config` | `os_crypto_policy` (`protocol_endpoint`) |
| OpenSSL config | `/etc/ssl/openssl.cnf`, `/etc/pki/tls/openssl.cnf`, `/usr/lib/ssl/openssl.cnf`, `/usr/local/ssl/openssl.cnf`, `/etc/openssl/openssl.cnf`, following `.include`. Settings come only from the section OpenSSL applies system-wide (`openssl_conf` -> `ssl_conf` -> `system_default`, recorded as `ssl_section`); a later assignment in that section replaces an earlier one. Without that chain nothing is recorded and `allowed_protocols` is `null` (OpenSSL defaults) | `openssl_config` (`protocol_endpoint`) |
| Installed OpenSSL, OpenSSH, Postfix, MySQL and MariaDB | The `libssl`, `openssh-server`, `postfix`, `mysql-server` and `mariadb-server` records in `/var/lib/dpkg/status`, `/var/lib/dpkg/status.d` and the apk database (`/lib/apk/db/installed`), and versions in library file names such as `/usr/lib64/libssl.so.3.5.1` (RHEL, Fedora, SUSE). Not used for software under `/usr/local`, which can have its own copy | `installed_openssl` on the OpenSSL config and web server assets, `installed_openssh` on the default sshd key exchange |
| VPN connections | strongSwan `swanctl.conf` and `ipsec.conf`, and Libreswan `ipsec.conf`, under `/etc`, `/etc/strongswan` and `/usr/local/etc`, following includes, section references, `also=` and `conn %default`. WireGuard: the names of `/etc/wireguard/*.conf`, which are never opened because they hold the private key. `ipsec.secrets` is never opened | `vpn_connection` (`algorithm`), one per connection |
| Web servers | nginx (`nginx.conf` under `/etc/nginx`, `/usr/local/nginx/conf`, `/usr/local/etc/nginx` and `/opt/homebrew/etc/nginx`), Apache httpd (`/etc/httpd/conf/httpd.conf`, `/etc/apache2/apache2.conf` or `httpd.conf`, `/usr/local/apache2/conf/httpd.conf`) and HAProxy (`haproxy.cfg` under `/etc/haproxy` and `/usr/local/etc/haproxy`), following includes and applying outer settings to each server. Only TLS versions, ciphers, groups and server names are kept. Certificate, key and password files that they name are never opened | `tls_server_config` (`protocol_endpoint`), one per TLS server |
| Databases and mail servers | MySQL and MariaDB (`/etc/mysql/my.cnf` and `/etc/my.cnf`, with their includes; names of the server programs in `/usr/sbin`, `/usr/libexec` and `/usr/bin` say which it is), PostgreSQL (`postgresql.conf` under `/etc/postgresql/<version>/<cluster>`, `/var/lib/pgsql` or `/var/lib/postgresql`, with its includes, and `postgresql.auto.conf` from the data directory), Redis and Valkey (`/etc/redis/redis.conf`, `/etc/redis.conf` and `/etc/valkey/valkey.conf`, with their includes), Postfix (`/etc/postfix/main.cf`) and Dovecot (`/etc/dovecot/dovecot.conf`, with its includes). Overrides in Postfix `master.cf` and settings inside Dovecot blocks are not read | `tls_server_config` (`protocol_endpoint`), one per server with TLS turned on |

SSH key comments (often `user@host`) and `authorized_keys` options (which can
hold commands and addresses) are never recorded. The account name and file path
are. The same key in two files is two assets, because both have to be updated;
match them by `fingerprint_sha256`.

Reading other accounts' keys, PostgreSQL's data directory or `redis.conf` on a live host needs root. Without it the scan is
reported as incomplete and exits 1. Use `--skip-user-keys` (or
`skip_user_keys = true` on a saved target) to leave these files out. Keys
recorded by an earlier scan then stay in the inventory.

A `.pub` file
that cannot be parsed does not hide its private key file: the key is
still recorded from the private key file's name, with
`public_key_available = false`. SSH key sizes
come from the public key blob (RSA and DSA modulus length, ECDSA curve).

PQC status:

- Host keys and host key algorithms: RSA, DSA, ECDSA, Ed25519, Ed448 are
  `vulnerable`.
- KEX: `sntrup761x25519-sha512`, `mlkem768x25519-sha256` and other ML-KEM
  hybrids are `hybrid`; classical ECDH, X25519 and DH are `vulnerable`.
- KEX defaults: `hybrid` from OpenSSH 8.9 (sntrup761) and 9.9 (ML-KEM), unless
  the configuration removes them, `vulnerable` before that, and `unknown` when
  the installed version is not known. Not recorded when part of the sshd
  configuration could not be read.
- Ciphers and MACs: AES, ChaCha20-Poly1305, HMAC-SHA2 and UMAC-128 are
  `symmetric_ok`; 3DES, Blowfish, CAST-128, RC4, HMAC-SHA1 and HMAC-MD5
  are `vulnerable`.
- VPN connections: the weakest key exchange a connection accepts decides, because
  the other end can always pick it. `hybrid` or `resistant` only when every IKE
  proposal includes ML-KEM. A connection with no proposals of its own uses the
  software's defaults, which are classical. WireGuard is always `vulnerable`.
  A post-quantum preshared key (RFC 8784) is recorded in `pqc_reason` but does
  not change the status: the key exchange still has to be migrated.
- Web servers: `hybrid` when the server's groups (`ssl_ecdh_curve`,
  `SSLOpenSSLConfCmd Groups` or `curves`) include an ML-KEM group and TLS 1.3 is
  enabled, and `vulnerable` when they do not or it is not. A packaged server with
  no groups of its own uses those in `openssl.cnf`.
  `boab scan tls --probe-pqc` shows what a running server accepts.
- Databases and mail servers: decided by `ssl_groups`, `tls_eecdh_auto_curves`,
  `ssl_curve_list` or `tls-groups` in the same way, but a new OpenSSL is not always enough when
  they are not set. PostgreSQL's own default is classical, and before version 18
  it takes only one curve. Postfix offers ML-KEM by default from 3.11. Dovecot,
  Redis and MariaDB use the OpenSSL default. MySQL has a fixed classical list up
  to 9.7, which no setting changes.
- OpenSSL config: decided by `Groups` in the same way.
- When neither sets any groups, or the list is `DEFAULT`, the installed OpenSSL
  decides (`installed_openssl`). Version 3.5 and later offer X25519MLKEM768 by
  default, so the status is `hybrid`; with only earlier versions it is
  `vulnerable`. It is `unknown` when the version is not known, when versions on
  both sides of 3.5 are installed, or when ML-KEM is configured but the
  installed OpenSSL has none built in (a provider such as oqsprovider can add it).
- Crypto policy: `hybrid` when the policy's `Groups` include an ML-KEM or Kyber
  group, otherwise `vulnerable`. If the policy's OpenSSL settings are missing, a
  policy or subpolicy name containing `PQ` counts, except `NO-PQ`.

`parameter_set.pqc_reason` says which setting or version decided it.

TLS settings recorded on crypto policy, OpenSSL and web server assets: `min_protocol`,
`max_protocol`, `allowed_protocols` (the TLS versions between them, or
`null` when MinProtocol is unset and OpenSSL defaults apply),
`cipher_string`, `ciphersuites`, `groups`, `signature_algorithms`.
`TLS.`-prefixed keys from crypto-policies are read; `DTLS.` keys are
ignored.

## KMS listing scanner

Implementation: `src/scanners/kms.rs`.

```sh
aws kms list-keys > aws-list.json
for k in $(aws kms list-keys --query 'Keys[].KeyId' --output text); do
  aws kms describe-key --key-id "$k"
done > aws-describe.json
az keyvault key list --vault-name myvault > azure-list.json
az keyvault key show --vault-name myvault --name mykey > azure-show.json
gcloud kms keys list --keyring ring --location loc --format=json > gcp.json
gcloud kms keys versions list --key k --keyring ring --location loc \
  --format=json > gcp-versions.json

boab scan kms aws-list.json aws-describe.json azure-list.json azure-show.json gcp.json
```

Boab does not call any cloud API; you run the export and pass the files.
Each file may hold one JSON document, a JSON array, or several documents
back to back, in UTF-8 or in the UTF-16 that `>` writes in Windows
PowerShell. The provider is detected from the shape; pass
`--provider aws|azure|gcp` to force it. The same key seen in a listing
and a describe/show export is merged. Keys are identified by their full
reference (AWS ARN), so related multi-Region AWS keys, which share a
KeyId, stay separate per region.

GCP omits `primary` for asymmetric keys. `versionTemplate` only describes
future versions, so it is recorded as `template_algorithm` and never
used to classify the key. Without a versions export such a key is
`unknown`; with one, the enabled versions decide (`version_algorithms`),
and the weakest wins.

Recorded per key (`kms_key`, asset type `key`): `provider`, `key_id`,
`key_ref` (AWS ARN, versionless Azure key URI, GCP key resource name),
`key_spec`, `key_usage`, `key_state`, `enabled`, `protection_level`,
`key_manager`, `origin`, `created`, `expires`, `key_version`, `curve`,
`symmetric`, `listing_sources`, and for GCP `template_algorithm` and
`version_algorithms`. `host` is the account scope:
`aws:<account>:<region>`, `azure:<vault>`, or
`gcp:<project>/<location>/<keyRing>`. `location` is `key_ref`.

Metadata only. Descriptions, tags, labels and policies are not recorded.
Azure `key show` includes the public key (`n`, `e`, `x`, `y`); Boab uses
the modulus or curve length to work out the key size and drops the
values.

Key specs map to Boab algorithms: `RSA_2048` and friends to `RSA` with
the size (primitive `pke` for encrypt, decrypt, wrapKey and unwrapKey
usage), `ECC_NIST_P256`, `EC_SIGN_P256_SHA256` and `EC` with `P-256`
to `ECDSA-P256` (or `ECDH-P256` for key agreement), Azure `P-256K` and
AWS `ECC_SECG_P256K1` to `ECDSA-secp256k1`, `ECC_NIST_EDWARDS25519` to
`Ed25519`, `ECC_NIST_EDWARDS448` to `Ed448`, `SYMMETRIC_DEFAULT` and
`GOOGLE_SYMMETRIC_ENCRYPTION` to `AES-256-GCM`, `HMAC_*` (including
`HMAC_SHA3_*`) to `HMAC-SHA*` / `HMAC-SHA3-*`, `ML_DSA_*`, `ML_KEM_*`,
`SLH_DSA_*` (preserving SHA2/SHAKE and 128/192/256 s/f parameter sets),
`FN_DSA_*`, and `LMS`/`HSS`/`XMSS` to their canonical post-quantum names
(`resistant`, or `hybrid` for composite/hybrid specs), and `KEM_XWING`
to `X-Wing` (`hybrid`).

## Dedup pipeline

Implementation: `src/dedup.rs`. Runs at the end of every scan via
`promote_into_workspace`.

Dedup keys:

- Algorithms and library imports: `(algorithm_name, normalised key size,
  source root)`.
- Cert/keystore files in a codebase scan: `sha256(file bytes)`.
- TLS certificates: `sha256(DER)`.
- TLS endpoints: `target + cipher suite`.
- TLS supported groups: `target + group name`.
- Host crypto, keystore and KMS assets: `parameter_set.asset_key`, built
  from stable fields only:
  - `ssh_host_key:<host>:<fingerprint_sha256 or location>`
  - `ssh_authorized_key:<host>:<location>:<fingerprint_sha256>`
  - `ssh_alg:<host>:<directive>:<ssh_name>`
  - `crypto_policy:<host>`
  - `openssl_config:<host>:<location>`
  - `vpn:<host>:<location>:<connection>`
  - `keystore:<host>:<location>:<alias>`
  - `kms:<provider>:<key_ref>`

Host crypto, keystore and KMS assets are identified by where they live,
so on a rescan the scanner-owned fields (algorithm, size, status,
`parameter_set`, name) are refreshed from the new finding, for example
when a keystore alias is reissued with a different key.

Promotion is idempotent. Re-running the same scan does not add duplicate
inventory entries and preserves user-set fields on existing assets:
`notes`, `migration_status`, `target_milestone`, `system_id`,
`data_retention_horizon_year`, `description`, `tags`.
