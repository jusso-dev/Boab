# Generated from the Rust binary's clap output (non-tty, 100 columns). Do not edit by hand.
$script:BoabCliHelp = @{
    '' = @{
        Usage = 'boab [OPTIONS] <COMMAND>'
        Help  = @'
PQC readiness CLI for ASD-aligned transition planning

Usage: boab [OPTIONS] <COMMAND>

Commands:
  init        Initialise a Boab workspace in the current directory
  quickstart  One command to get started: init, discover targets, scan, report, and check
  status      Show a quick summary of workspace posture and next steps
  check       Check the inventory against published PQC guidance (nsa-pqc-2026, asd-pqc, or
              nist-ir-8547)
  system      Manage business systems
  target      Manage saved scan targets in boab.toml or .boab/targets.toml
  inventory   Manage the deduplicated cryptographic inventory
  scan        Scan codebases, TLS endpoints, or certificate stores
  snapshot    Save, list, and verify tamper-evident inventory snapshots
  diff        Compare two snapshots, JSON reports, or a baseline against the current workspace
  plan        Generate and inspect transition plans
  vendor      Inspect the bundled vendor PQC registry and customer overrides
  report      Export the workspace state as JSON, CycloneDX 1.6 CBOM, Markdown, HTML, styled PDF, or
              SARIF 2.1.0
  push        Upload a CycloneDX CBOM to an HTTPS endpoint you configure
  config      Get or set workspace configuration values
  help        Print this message or the help of the given subcommand(s)

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'init' = @{
        Usage = 'boab init [OPTIONS]'
        Help  = @'
Initialise a Boab workspace in the current directory

Usage: boab init [OPTIONS]

Options:
      --force                  Remove and recreate the workspace if it exists. Requires --yes
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --yes                    Confirm destructive operations
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'quickstart' = @{
        Usage = 'boab quickstart [OPTIONS] [PATH]'
        Help  = @'
One command to get started: init, discover targets, scan, report, and check

Usage: boab quickstart [OPTIONS] [PATH]

Arguments:
  [PATH]  Directory to inventory for code and certificates (default: the workspace root)

Options:
      --endpoint <HOST:PORT>
          TLS endpoint to probe, as host:port. Repeatable. The only option that opens network
          connections
      --workspace <WORKSPACE>
          Workspace root directory (default: current directory) [default: .]
      --host-root <PATH>
          Filesystem root to read SSH and OpenSSL config from (/ for this machine, or a mounted
          image)
      --verbose
          Increase log verbosity to DEBUG
      --quiet
          Reduce log verbosity to ERROR
      --system <SYSTEM>
          Business system to link findings to. Created if it does not exist
      --classification <CLASSIFICATION>
          ASD ISM classification for a newly created system: unofficial, official,
          official_sensitive, protected, secret, top_secret [default: official]
      --no-progress
          Disable progress bars and spinners
      --criticality <CRITICALITY>
          Criticality for a newly created system: low, standard, essential, mission_critical
          [default: standard]
      --soci
          Flag a newly created system as a SOCI critical asset
      --guidance <GUIDANCE>
          Guidance profile for the final check: nsa-pqc-2026, asd-pqc, or nist-ir-8547 [default:
          nsa-pqc-2026]
  -h, --help
          Print help
  -V, --version
          Print version
'@
    }
    'status' = @{
        Usage = 'boab status [OPTIONS]'
        Help  = @'
Show a quick summary of workspace posture and next steps

Usage: boab status [OPTIONS]

Options:
      --system <SYSTEM>        Scope the status summary to a single business system (UUID or name)
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --format <FORMAT>        Output format: text, json, or md [default: text]
      --verbose                Increase log verbosity to DEBUG
      --fail-on <POSTURE>      Exit with code 1 if posture meets or exceeds this threshold (or
                               coverage is incomplete): critical, high, moderate, or low
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'check' = @{
        Usage = 'boab check [OPTIONS]'
        Help  = @'
Check the inventory against published PQC guidance (nsa-pqc-2026, asd-pqc, or nist-ir-8547)

Usage: boab check [OPTIONS]

Options:
      --guidance <GUIDANCE>    Guidance profile to check against: nsa-pqc-2026, asd-pqc, or
                               nist-ir-8547 [default: nsa-pqc-2026]
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --system <SYSTEM>        Scope the check to a single business system (UUID or name)
      --verbose                Increase log verbosity to DEBUG
      --format <FORMAT>        Output format: text, json, or md [default: text]
      --quiet                  Reduce log verbosity to ERROR
      --limit <LIMIT>          Items shown per action in text and Markdown output (0 shows all)
                               [default: 5]
      --no-progress            Disable progress bars and spinners
  -o, --output <PATH>          Write output to a file instead of stdout
      --fail-on <SEVERITY>     Exit with code 1 if any asset needs attention at this severity or
                               above: high, medium, or low
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'system' = @{
        Usage = 'boab system [OPTIONS] <COMMAND>'
        Help  = @'
Manage business systems

Usage: boab system [OPTIONS] <COMMAND>

Commands:
  add     Add a new system
  list    List all systems
  show    Show a single system and its linked cryptographic exposure
  edit    Edit fields on an existing system
  delete  Delete a system by id
  help    Print this message or the help of the given subcommand(s)

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'system add' = @{
        Usage = 'boab system add [OPTIONS] --name <NAME>'
        Help  = @'
Add a new system

Usage: boab system add [OPTIONS] --name <NAME>

Options:
      --name <NAME>
          Human-readable name
      --workspace <WORKSPACE>
          Workspace root directory (default: current directory) [default: .]
      --description <DESCRIPTION>
          Free-text description
      --verbose
          Increase log verbosity to DEBUG
      --classification <CLASSIFICATION>
          ASD ISM classification: unofficial, official, official_sensitive, protected, secret,
          top_secret [default: official]
      --quiet
          Reduce log verbosity to ERROR
      --criticality <CRITICALITY>
          Business criticality: low, standard, essential, mission_critical [default: standard]
      --no-progress
          Disable progress bars and spinners
      --soci
          Flag the system as a SOCI critical asset
      --lifetime-years <LIFETIME_YEARS>
          Expected data lifetime in years (used for HNDL scoring)
  -h, --help
          Print help
  -V, --version
          Print version
'@
    }
    'system list' = @{
        Usage = 'boab system list [OPTIONS]'
        Help  = @'
List all systems

Usage: boab system list [OPTIONS]

Options:
      --format <FORMAT>        Output format: table, json, or csv [default: table]
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'system show' = @{
        Usage = 'boab system show [OPTIONS] <SYSTEM>'
        Help  = @'
Show a single system and its linked cryptographic exposure

Usage: boab system show [OPTIONS] <SYSTEM>

Arguments:
  <SYSTEM>  System UUID or name

Options:
      --format <FORMAT>        Output format: text or json [default: text]
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'system edit' = @{
        Usage = 'boab system edit [OPTIONS] --id <ID>'
        Help  = @'
Edit fields on an existing system

Usage: boab system edit [OPTIONS] --id <ID>

Options:
      --id <ID>
          System id to edit
      --workspace <WORKSPACE>
          Workspace root directory (default: current directory) [default: .]
      --name <NAME>
          
      --verbose
          Increase log verbosity to DEBUG
      --description <DESCRIPTION>
          
      --quiet
          Reduce log verbosity to ERROR
      --classification <CLASSIFICATION>
          
      --no-progress
          Disable progress bars and spinners
      --criticality <CRITICALITY>
          
      --soci <SOCI>
          [possible values: true, false]
      --lifetime-years <LIFETIME_YEARS>
          
  -h, --help
          Print help
  -V, --version
          Print version
'@
    }
    'system delete' = @{
        Usage = 'boab system delete [OPTIONS] <ID>'
        Help  = @'
Delete a system by id

Usage: boab system delete [OPTIONS] <ID>

Arguments:
  <ID>  System id to delete

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'target' = @{
        Usage = 'boab target [OPTIONS] <COMMAND>'
        Help  = @'
Manage saved scan targets in boab.toml or .boab/targets.toml

Usage: boab target [OPTIONS] <COMMAND>

Commands:
  add     Add or update a saved scan target
  list    List saved scan targets
  remove  Remove a saved scan target by name
  help    Print this message or the help of the given subcommand(s)

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'target add' = @{
        Usage = 'boab target add [OPTIONS] --name <NAME> --kind <KIND>'
        Help  = @'
Add or update a saved scan target

Usage: boab target add [OPTIONS] --name <NAME> --kind <KIND>

Options:
      --name <NAME>
          Unique name for the scan target
      --workspace <WORKSPACE>
          Workspace root directory (default: current directory) [default: .]
      --kind <KIND>
          Scanner kind: codebase, tls, certs, host, or kms
      --verbose
          Increase log verbosity to DEBUG
      --quiet
          Reduce log verbosity to ERROR
      --value <VALUE>
          Target path, root, host:port endpoint, or KMS export file. Repeatable for tls and kms
      --no-progress
          Disable progress bars and spinners
      --system <SYSTEM>
          Business system name or UUID to link discovered assets to
      --host <HOST>
          Host label (for certs and host targets)
      --provider <PROVIDER>
          KMS provider override: aws, azure, or gcp
      --password-file <PASSWORD_FILE>
          Password file path (for certs targets with PKCS#12/JKS stores)
      --targets-file <TARGETS_FILE>
          File containing TLS host:port lines (for tls targets)
      --include <INCLUDE>
          Scan only files matching these globs (for codebase targets)
      --exclude <EXCLUDE>
          Additional exclude globs or TLS endpoints
      --rate-limit <RATE_LIMIT>
          TLS rate limit, e.g. "1/second"
      --timeout-seconds <TIMEOUT_SECONDS>
          TLS connection timeout in seconds
      --probe-hsts
          Probe HSTS on TLS targets (requires scanner.air_gapped = false)
      --probe-pqc
          Check TLS targets for post-quantum key exchange (default: scanner.probe_pqc)
      --skip-user-keys
          Do not read authorized_keys files on host targets
  -f, --file <FILE>
          Manifest file to edit (defaults to boab.toml if present, then .boab/targets.toml)
  -h, --help
          Print help
  -V, --version
          Print version
'@
    }
    'target list' = @{
        Usage = 'boab target list [OPTIONS]'
        Help  = @'
List saved scan targets

Usage: boab target list [OPTIONS]

Options:
  -f, --file <FILE>            Manifest file to read (defaults to boab.toml, then
                               .boab/targets.toml)
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --format <FORMAT>        Output format: table, json, or csv [default: table]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'target remove' = @{
        Usage = 'boab target remove [OPTIONS] <NAME>'
        Help  = @'
Remove a saved scan target by name

Usage: boab target remove [OPTIONS] <NAME>

Arguments:
  <NAME>  Name of the target to remove

Options:
  -f, --file <FILE>            Manifest file to edit (defaults to boab.toml if present, then
                               .boab/targets.toml)
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'inventory' = @{
        Usage = 'boab inventory [OPTIONS] <COMMAND>'
        Help  = @'
Manage the deduplicated cryptographic inventory

Usage: boab inventory [OPTIONS] <COMMAND>

Commands:
  list  List inventory entries with optional filters
  show  Show a single inventory entry by id
  edit  Annotate or triage an inventory entry (preserved across rescans)
  help  Print this message or the help of the given subcommand(s)

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'inventory list' = @{
        Usage = 'boab inventory list [OPTIONS]'
        Help  = @'
List inventory entries with optional filters

Usage: boab inventory list [OPTIONS]

Options:
      --pqc-status <PQC_STATUS>  Filter by PQC status: vulnerable, hybrid, resistant, symmetric_ok,
                                 unknown
      --workspace <WORKSPACE>    Workspace root directory (default: current directory) [default: .]
      --tier <TIER>              Filter by triage tier (1-4)
      --verbose                  Increase log verbosity to DEBUG
      --quiet                    Reduce log verbosity to ERROR
      --system <SYSTEM>          Filter by business system UUID or name
      --no-progress              Disable progress bars and spinners
      --unassigned               Show only assets not linked to any business system
      --algorithm <ALGORITHM>    Filter by substring match on algorithm name
      --status <STATUS>          Filter by migration status: not_started, planned, in_progress,
                                 migrated, not_applicable
      --asset-type <ASSET_TYPE>  Filter by asset type: algorithm, certificate, key,
                                 library_dependency, protocol_endpoint
      --tag <TAG>                Filter by exact tag name (case-insensitive)
      --broken-only              Show only classically broken assets (MD5, SHA-1, RC4, 3DES, DES,
                                 RSA/DSA <= 1024)
      --expired                  Show only expired certificates
      --expiring-within <DAYS>   Show only certificates expiring within this many days
      --valid-past-2030          Show only quantum-vulnerable or unknown certificates valid past
                                 ASD's end-of-2030 deadline
      --sort <SORT>              Sort rows by: priority, tier, name, algorithm, or last_seen
      --format <FORMAT>          Output format: table, json, or csv [default: table]
  -h, --help                     Print help
  -V, --version                  Print version
'@
    }
    'inventory show' = @{
        Usage = 'boab inventory show [OPTIONS] <ID>'
        Help  = @'
Show a single inventory entry by id

Usage: boab inventory show [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'inventory edit' = @{
        Usage = 'boab inventory edit [OPTIONS] <ID>'
        Help  = @'
Annotate or triage an inventory entry (preserved across rescans)

Usage: boab inventory edit [OPTIONS] <ID>

Arguments:
  <ID>  Inventory asset id to edit

Options:
      --system <SYSTEM>
          Link asset to a business system by UUID or name
      --workspace <WORKSPACE>
          Workspace root directory (default: current directory) [default: .]
      --clear-system
          Unlink asset from its current business system
      --verbose
          Increase log verbosity to DEBUG
      --quiet
          Reduce log verbosity to ERROR
      --status <STATUS>
          Migration status: not_started, planned, in_progress, migrated, not_applicable
      --difficulty <DIFFICULTY>
          Migration difficulty: trivial, low, medium, high, hardware_locked
      --no-progress
          Disable progress bars and spinners
      --classification <CLASSIFICATION>
          Data classification: unofficial, official, official_sensitive, protected, secret,
          top_secret
      --milestone <MILESTONE>
          Target ASD milestone: 2026, 2028, or 2030
      --retention-year <RETENTION_YEAR>
          Data retention horizon year (e.g. 2040) for HNDL scoring
      --notes <NOTES>
          Free-text triage notes (pass empty string "" to clear)
      --tag <TAGS>
          Add a tag to the asset. Repeatable
      --remove-tag <REMOVE_TAGS>
          Remove a tag from the asset (case-insensitive). Repeatable
  -h, --help
          Print help
  -V, --version
          Print version
'@
    }
    'scan' = @{
        Usage = 'boab scan [OPTIONS] <COMMAND>'
        Help  = @'
Scan codebases, TLS endpoints, or certificate stores

Usage: boab scan [OPTIONS] <COMMAND>

Commands:
  codebase  Scan a codebase directory or git repository
  tls       Scan one or more TLS endpoints
  certs     Scan a directory of certificate files
  host      Scan SSH keys, crypto policy, OpenSSL, web server and VPN config under a root
  kms       Import exported AWS, Azure or Google Cloud KMS key listings (metadata only)
  run       Run all saved targets from boab.toml or .boab/targets.toml
  import    Import one or more saved scan JSON files (e.g. from an air-gapped relay)
  help      Print this message or the help of the given subcommand(s)

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'scan codebase' = @{
        Usage = 'boab scan codebase [OPTIONS] [PATH]'
        Help  = @'
Scan a codebase directory or git repository

Usage: boab scan codebase [OPTIONS] [PATH]

Arguments:
  [PATH]  Path to scan. Ignored when --git is provided

Options:
      --git <GIT>              Clone and scan this git URL into a temporary directory
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --include <INCLUDE>      Scan only files matching these globs
      --verbose                Increase log verbosity to DEBUG
      --exclude <EXCLUDE>      File or directory globs to exclude (in addition to defaults). Wins
                               over --include
      --quiet                  Reduce log verbosity to ERROR
      --name <NAME>            Name for the scan record
      --no-progress            Disable progress bars and spinners
      --system <SYSTEM>        Link unassigned assets found by this scan to a business system (UUID
                               or name)
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'scan tls' = @{
        Usage = 'boab scan tls [OPTIONS] [TARGETS]...'
        Help  = @'
Scan one or more TLS endpoints

Usage: boab scan tls [OPTIONS] [TARGETS]...

Arguments:
  [TARGETS]...  Targets as a host, host:port, or URL such as https://host or postgres://host. The
                port is 443 unless the protocol has its own. May be given multiple times

Options:
      --targets-file <TARGETS_FILE>
          File containing target host:port lines
      --workspace <WORKSPACE>
          Workspace root directory (default: current directory) [default: .]
      --rate-limit <RATE_LIMIT>
          Rate limit, e.g. "1/second"
      --verbose
          Increase log verbosity to DEBUG
      --quiet
          Reduce log verbosity to ERROR
      --timeout-seconds <TIMEOUT_SECONDS>
          Connection timeout in seconds (default: scanner.tls_timeout_seconds)
      --no-progress
          Disable progress bars and spinners
      --probe-hsts
          Probe HSTS via an HTTP GET. Forbidden in air-gapped mode
      --probe-pqc
          Check for post-quantum key exchange with an extra handshake (default: scanner.probe_pqc)
      --exclude <EXCLUDE>
          Targets to exclude (host:port)
      --name <NAME>
          Name for the scan record
      --system <SYSTEM>
          Link unassigned assets found by this scan to a business system (UUID or name)
  -h, --help
          Print help
  -V, --version
          Print version
'@
    }
    'scan certs' = @{
        Usage = 'boab scan certs [OPTIONS] <PATH>'
        Help  = @'
Scan a directory of certificate files

Usage: boab scan certs [OPTIONS] <PATH>

Arguments:
  <PATH>  Directory containing certificate files

Options:
      --password-file <PASSWORD_FILE>  Path to a file containing the keystore password
      --workspace <WORKSPACE>          Workspace root directory (default: current directory)
                                       [default: .]
      --name <NAME>                    Name for the scan record
      --verbose                        Increase log verbosity to DEBUG
      --host <HOST>                    Host label recorded on keystore entries (default: this
                                       machine's host name)
      --quiet                          Reduce log verbosity to ERROR
      --no-progress                    Disable progress bars and spinners
      --system <SYSTEM>                Link unassigned assets found by this scan to a business
                                       system (UUID or name)
  -h, --help                           Print help
  -V, --version                        Print version
'@
    }
    'scan host' = @{
        Usage = 'boab scan host [OPTIONS] [ROOT]'
        Help  = @'
Scan SSH keys, crypto policy, OpenSSL, web server and VPN config under a root

Usage: boab scan host [OPTIONS] [ROOT]

Arguments:
  [ROOT]  Filesystem root to read (/ for this machine, or a mounted image or copied /etc tree)
          [default: /]

Options:
      --host <HOST>            Host label recorded on every asset (default: <root>/etc/hostname)
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --skip-user-keys         Do not read authorized_keys files, which need root on a live host
      --verbose                Increase log verbosity to DEBUG
      --name <NAME>            Name for the scan record
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
      --system <SYSTEM>        Link unassigned assets found by this scan to a business system (UUID
                               or name)
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'scan kms' = @{
        Usage = 'boab scan kms [OPTIONS] <FILES>...'
        Help  = @'
Import exported AWS, Azure or Google Cloud KMS key listings (metadata only)

Usage: boab scan kms [OPTIONS] <FILES>...

Arguments:
  <FILES>...  Exported listing files (aws kms list-keys/describe-key, az keyvault key list/show,
              gcloud kms keys list --format=json)

Options:
      --provider <PROVIDER>    Provider of the listings: aws, azure, or gcp (default: detect from
                               each file)
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --name <NAME>            Name for the scan record
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --system <SYSTEM>        Link unassigned assets found by this scan to a business system (UUID
                               or name)
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'scan run' = @{
        Usage = 'boab scan run [OPTIONS]'
        Help  = @'
Run all saved targets from boab.toml or .boab/targets.toml

Usage: boab scan run [OPTIONS]

Options:
  -f, --file <FILE>            Manifest file to run (defaults to boab.toml, then .boab/targets.toml)
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --target <TARGET>        Run only the named target from the manifest
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --report                 Write json, cbom, sarif, md and html reports to .boab/reports/ after
                               scanning
      --no-progress            Disable progress bars and spinners
      --theme <THEME>          Theme for the HTML report when --report is set: auto, light, dark,
                               kimberley, ocean, or high-contrast [default: auto]
      --snapshot <SNAPSHOT>    Save an inventory snapshot with this label after scanning
      --dry-run                Validate the manifest, targets, systems, and paths without scanning
                               or opening network connections
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'scan import' = @{
        Usage = 'boab scan import [OPTIONS] <FILES>...'
        Help  = @'
Import one or more saved scan JSON files (e.g. from an air-gapped relay)

Usage: boab scan import [OPTIONS] <FILES>...

Arguments:
  <FILES>...  Scan JSON files to import into the workspace inventory

Options:
      --system <SYSTEM>        Link newly discovered assets to a business system (UUID or name)
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'snapshot' = @{
        Usage = 'boab snapshot [OPTIONS] <COMMAND>'
        Help  = @'
Save, list, and verify tamper-evident inventory snapshots

Usage: boab snapshot [OPTIONS] <COMMAND>

Commands:
  save    Save a tamper-evident snapshot of the current inventory
  list    List saved snapshots in .boab/snapshots/
  verify  Verify the SHA-256 content digest of a snapshot
  help    Print this message or the help of the given subcommand(s)

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'snapshot save' = @{
        Usage = 'boab snapshot save [OPTIONS] [LABEL]'
        Help  = @'
Save a tamper-evident snapshot of the current inventory

Usage: boab snapshot save [OPTIONS] [LABEL]

Arguments:
  [LABEL]  Optional label for the snapshot (default: UTC timestamp)

Options:
  -o, --output <OUTPUT>        Optional extra path to also write the snapshot JSON to
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'snapshot list' = @{
        Usage = 'boab snapshot list [OPTIONS]'
        Help  = @'
List saved snapshots in .boab/snapshots/

Usage: boab snapshot list [OPTIONS]

Options:
      --format <FORMAT>        Output format: table, json, or csv [default: table]
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'snapshot verify' = @{
        Usage = 'boab snapshot verify [OPTIONS] <TARGET>'
        Help  = @'
Verify the SHA-256 content digest of a snapshot

Usage: boab snapshot verify [OPTIONS] <TARGET>

Arguments:
  <TARGET>  Snapshot label in .boab/snapshots/ or path to a snapshot JSON file

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'diff' = @{
        Usage = 'boab diff [OPTIONS] <FROM> [TO]'
        Help  = @'
Compare two snapshots, JSON reports, or a baseline against the current workspace

Usage: boab diff [OPTIONS] <FROM> [TO]

Arguments:
  <FROM>  Baseline snapshot label, snapshot JSON file, or native Boab JSON report
  [TO]    Target snapshot label, file, or report. Omit to compare against the live workspace

Options:
      --format <FORMAT>        Output format: text, json, or md [default: text]
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --fail-on-regression     Exit with code 1 if any new exposed/broken assets or tier regressions
                               are found
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'plan' = @{
        Usage = 'boab plan [OPTIONS] <COMMAND>'
        Help  = @'
Generate and inspect transition plans

Usage: boab plan [OPTIONS] <COMMAND>

Commands:
  generate    Generate a transition plan for a milestone
  list        List plans in the workspace
  show        Show a plan by id
  edit        Edit a transition plan item (edits are preserved on regenerate)
  regenerate  Regenerate a plan, preserving user edits where assets are unchanged
  help        Print this message or the help of the given subcommand(s)

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'plan generate' = @{
        Usage = 'boab plan generate [OPTIONS] --milestone <MILESTONE>'
        Help  = @'
Generate a transition plan for a milestone

Usage: boab plan generate [OPTIONS] --milestone <MILESTONE>

Options:
      --milestone <MILESTONE>  Target ASD milestone year: 2026, 2028, or 2030
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --name <NAME>            Optional plan name
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'plan list' = @{
        Usage = 'boab plan list [OPTIONS]'
        Help  = @'
List plans in the workspace

Usage: boab plan list [OPTIONS]

Options:
      --format <FORMAT>        Output format: table, json, or csv [default: table]
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'plan show' = @{
        Usage = 'boab plan show [OPTIONS] <ID>'
        Help  = @'
Show a plan by id

Usage: boab plan show [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --format <FORMAT>        Output format: json, table, md, or csv [default: json]
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'plan edit' = @{
        Usage = 'boab plan edit [OPTIONS] <PLAN_ID> <ITEM_ID>'
        Help  = @'
Edit a transition plan item (edits are preserved on regenerate)

Usage: boab plan edit [OPTIONS] <PLAN_ID> <ITEM_ID>

Arguments:
  <PLAN_ID>  Plan UUID
  <ITEM_ID>  Plan item UUID or crypto_asset_id UUID

Options:
      --status <STATUS>            Status: pending, in_progress, complete, deferred, or
                                   not_applicable
      --workspace <WORKSPACE>      Workspace root directory (default: current directory) [default:
                                   .]
      --assignee <ASSIGNEE>        Assignee owner or team (pass empty string "" to clear)
      --verbose                    Increase log verbosity to DEBUG
      --quiet                      Reduce log verbosity to ERROR
      --target-date <TARGET_DATE>  Target completion date as YYYY-MM-DD (pass empty string "" to
                                   clear)
      --action <ACTION>            Custom target action text
      --no-progress                Disable progress bars and spinners
      --notes <NOTES>              Notes for this plan item (pass empty string "" to clear)
  -h, --help                       Print help
  -V, --version                    Print version
'@
    }
    'plan regenerate' = @{
        Usage = 'boab plan regenerate [OPTIONS] <ID>'
        Help  = @'
Regenerate a plan, preserving user edits where assets are unchanged

Usage: boab plan regenerate [OPTIONS] <ID>

Arguments:
  <ID>  

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'vendor' = @{
        Usage = 'boab vendor [OPTIONS] <COMMAND>'
        Help  = @'
Inspect the bundled vendor PQC registry and customer overrides

Usage: boab vendor [OPTIONS] <COMMAND>

Commands:
  list    List the merged vendor registry
  add     Add or override a vendor entry
  search  Search the vendor registry
  help    Print this message or the help of the given subcommand(s)

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'vendor list' = @{
        Usage = 'boab vendor list [OPTIONS]'
        Help  = @'
List the merged vendor registry

Usage: boab vendor list [OPTIONS]

Options:
      --format <FORMAT>        Output format: table, json, or csv [default: table]
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'vendor add' = @{
        Usage = 'boab vendor add [OPTIONS] --vendor <VENDOR> --product <PRODUCT> --pqc-status <PQC_STATUS>'
        Help  = @'
Add or override a vendor entry

Usage: boab vendor add [OPTIONS] --vendor <VENDOR> --product <PRODUCT> --pqc-status <PQC_STATUS>

Options:
      --vendor <VENDOR>            
      --workspace <WORKSPACE>      Workspace root directory (default: current directory) [default:
                                   .]
      --product <PRODUCT>          
      --verbose                    Increase log verbosity to DEBUG
      --pqc-status <PQC_STATUS>    
      --quiet                      Reduce log verbosity to ERROR
      --no-progress                Disable progress bars and spinners
      --target-date <TARGET_DATE>  
      --source-url <SOURCE_URL>    
      --source-note <SOURCE_NOTE>  
  -h, --help                       Print help
  -V, --version                    Print version
'@
    }
    'vendor search' = @{
        Usage = 'boab vendor search [OPTIONS] <TERM>'
        Help  = @'
Search the vendor registry

Usage: boab vendor search [OPTIONS] <TERM>

Arguments:
  <TERM>  

Options:
      --format <FORMAT>        Output format: table, json, or csv [default: table]
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'report' = @{
        Usage = 'boab report [OPTIONS] --format <FORMAT>'
        Help  = @'
Export the workspace state as JSON, CycloneDX 1.6 CBOM, Markdown, HTML, styled PDF, or SARIF 2.1.0

Usage: boab report [OPTIONS]

Options:
      --format <FORMAT>
          Output format: json, cbom, md, html, pdf, or sarif (default: reporting.default_format)
      --workspace <WORKSPACE>
          Workspace root directory (default: current directory) [default: .]
  -o, --output <OUTPUT>
          Output path. Defaults to .boab/reports/
      --verbose
          Increase log verbosity to DEBUG
      --quiet
          Reduce log verbosity to ERROR
      --theme <THEME>
          Visual theme for HTML and PDF reports: auto, light, dark, kimberley, ocean, or
          high-contrast [default: auto]
      --no-progress
          Disable progress bars and spinners
      --title <TITLE>
          Optional report subject/title prefix for PDF reports (e.g. "example.gov.au")
      --browser <PATH>
          Path to a headless Chromium browser or weasyprint executable (for --format pdf) [env:
          BOAB_PDF_BROWSER]
      --push
          After writing a CBOM, push it to --url (requires --format cbom)
      --url <URL>
          Endpoint to POST the CBOM to. Nothing is sent unless a URL is set [env: BOAB_PUSH_URL]
      --token <TOKEN>
          Bearer token or API key for the Authorization header. Prefer BOAB_PUSH_TOKEN [env:
          BOAB_PUSH_TOKEN]
      --header <KEY=VALUE>
          Extra request header as key=value. Repeatable
      --run-id <ID>
          Run identifier sent in the X-Boab-Run-Id header [env: BOAB_PUSH_RUN_ID]
      --insecure
          Allow plain http:// URLs
      --connect-timeout-seconds <CONNECT_TIMEOUT_SECONDS>
          Seconds allowed to connect (and complete the TLS handshake) [default: 10]
      --push-timeout-seconds <PUSH_TIMEOUT_SECONDS>
          Seconds allowed for each attempt, from connect to full response [default: 60]
      --retries <RETRIES>
          Retries after a network error, timeout, or 5xx response [default: 3]
      --retry-delay-ms <RETRY_DELAY_MS>
          Delay before the first retry in milliseconds; doubles on each retry [default: 1000]
  -h, --help
          Print help
  -V, --version
          Print version
'@
    }
    'push' = @{
        Usage = 'boab push [OPTIONS]'
        Help  = @'
Upload a CycloneDX CBOM to an HTTPS endpoint you configure

Usage: boab push [OPTIONS]

Options:
  -f, --file <FILE>
          CBOM to upload, or `-` for stdin. Defaults to .boab/reports/bom.cdx.json
      --workspace <WORKSPACE>
          Workspace root directory (default: current directory) [default: .]
      --url <URL>
          Endpoint to POST the CBOM to. Nothing is sent unless a URL is set [env: BOAB_PUSH_URL]
      --verbose
          Increase log verbosity to DEBUG
      --quiet
          Reduce log verbosity to ERROR
      --token <TOKEN>
          Bearer token or API key for the Authorization header. Prefer BOAB_PUSH_TOKEN [env:
          BOAB_PUSH_TOKEN]
      --header <KEY=VALUE>
          Extra request header as key=value. Repeatable
      --no-progress
          Disable progress bars and spinners
      --run-id <ID>
          Run identifier sent in the X-Boab-Run-Id header [env: BOAB_PUSH_RUN_ID]
      --insecure
          Allow plain http:// URLs
      --connect-timeout-seconds <CONNECT_TIMEOUT_SECONDS>
          Seconds allowed to connect (and complete the TLS handshake) [default: 10]
      --push-timeout-seconds <PUSH_TIMEOUT_SECONDS>
          Seconds allowed for each attempt, from connect to full response [default: 60]
      --retries <RETRIES>
          Retries after a network error, timeout, or 5xx response [default: 3]
      --retry-delay-ms <RETRY_DELAY_MS>
          Delay before the first retry in milliseconds; doubles on each retry [default: 1000]
  -h, --help
          Print help
  -V, --version
          Print version
'@
    }
    'config' = @{
        Usage = 'boab config [OPTIONS] <COMMAND>'
        Help  = @'
Get or set workspace configuration values

Usage: boab config [OPTIONS] <COMMAND>

Commands:
  get   Get a config value by dotted key
  set   Set a config value by dotted key
  help  Print this message or the help of the given subcommand(s)

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'config get' = @{
        Usage = 'boab config get [OPTIONS] <KEY>'
        Help  = @'
Get a config value by dotted key

Usage: boab config get [OPTIONS] <KEY>

Arguments:
  <KEY>  

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'config set' = @{
        Usage = 'boab config set [OPTIONS] <KEY> <VALUE>'
        Help  = @'
Set a config value by dotted key

Usage: boab config set [OPTIONS] <KEY> <VALUE>

Arguments:
  <KEY>    
  <VALUE>  

Options:
      --workspace <WORKSPACE>  Workspace root directory (default: current directory) [default: .]
      --verbose                Increase log verbosity to DEBUG
      --quiet                  Reduce log verbosity to ERROR
      --no-progress            Disable progress bars and spinners
  -h, --help                   Print help
  -V, --version                Print version
'@
    }
    'help' = @{
        Usage = ''
        Help  = @'

'@
    }
}