# .NET 11 C# Self-Contained Single-File Edition

Boab ships a zero-NuGet-dependency **.NET 11 (`net11.0`) C#** edition under `dotnet/` that compiles to a **self-contained single-file executable** (`boab` / `boab.exe`) and reads and writes the same `.boab/` workspace format as the Rust CLI and PowerShell 7 module.

## Why Use the .NET 11 Edition?

- **Zero third-party NuGet dependencies:** Built purely on the .NET 11 Base Class Library (`System.Text.Json`, `System.Security.Cryptography`, `System.Net.Security`), keeping your software supply chain auditable and offline-buildable.
- **Self-contained single-file binary:** Publishes a standalone executable containing the .NET 11 runtime, bundled vendor PQC registry (`data/vendor-pqc-registry.json`), and Boab tree banner (`assets/boab-logo-banner.png`), ready to drop onto air-gapped Windows, Linux, or macOS hosts without installing a runtime.
- **Workspace interoperability:** Workspaces created or updated by the `.NET` binary open directly in the Rust CLI and PowerShell module (and vice versa), and all three share one workspace lock. Snapshots and JSON reports are shared too: any edition can verify or `boab diff` one that another saved. Snapshots from older .NET versions still open here, but not in the other editions, so save a new baseline to share.
- **TLS key exchange:** .NET does not report the negotiated key exchange group, so TLS endpoints are recorded as `unknown`. Use the Rust CLI to see the group.
- **Same HTML and PDF reports:** `report --format html` writes the same page, byte for byte, as the Rust CLI and PowerShell module, apart from when it was generated. PDF reports are printed from the same page as the Rust CLI's.
- **All 6 report formats:** Supports `json`, `cbom` (CycloneDX 1.6), `sarif` (OASIS SARIF 2.1.0 with verified `ISM-*` rule tags), `md`, `html` (all 6 themes), and public-styled `pdf` (`--theme`, `--title`, `--browser`).
- **Quickstart:** `boab quickstart` scans certificates and code (and `--host-root` or `--endpoint` if given), saves them as targets, takes a baseline snapshot, writes every report, and runs `boab check`, as in the Rust CLI.
- **Systems, plans, and vendors:** `system add|list|show|edit|delete`, `plan generate|list|show|edit|regenerate`, and `vendor list|add|search` take the same options and print the same JSON, CSV, and Markdown as the Rust CLI. Terminal tables have the same columns without borders.
- **Triage, guidance, and scoring parity:** Supports `boab check` (`asd-pqc`, `nist-ir-8547`, `nsa-pqc-2026`, `--system`, `ISM-*` control IDs), certificate lifecycle filters (`--expired`, `--expiring-within`, `--valid-past-2030`), `--tag` / `--remove-tag` inventory triage, CSV exports (`inventory list`, `plan show`, `vendor list`/`search`), and customisable `[scoring]` weights in `.boab/config.toml`.

## Build & Test

```sh
dotnet build dotnet/Boab.sln
dotnet run --project dotnet/tests/Boab.Tests/Boab.Tests.csproj
```

## Publish Self-Contained Single-File Binaries

=== "macOS (Apple Silicon)"

    ```sh
    dotnet publish dotnet/src/Boab/Boab.csproj -c Release -r osx-arm64 --self-contained -o dotnet/publish/osx-arm64
    ./dotnet/publish/osx-arm64/boab --version
    ```

=== "Windows (x64)"

    ```powershell
    dotnet publish dotnet/src/Boab/Boab.csproj -c Release -r win-x64 --self-contained -o dotnet/publish/win-x64
    .\dotnet\publish\win-x64\boab.exe --version
    ```

=== "Linux (x64)"

    ```sh
    dotnet publish dotnet/src/Boab/Boab.csproj -c Release -r linux-x64 --self-contained -o dotnet/publish/linux-x64
    ./dotnet/publish/linux-x64/boab --version
    ```

## Quick Workflow

```sh
./dotnet/publish/osx-arm64/boab init
./dotnet/publish/osx-arm64/boab system add --name "Public Portal" --criticality essential
./dotnet/publish/osx-arm64/boab scan tls example.com:443 --system "Public Portal"
./dotnet/publish/osx-arm64/boab scan codebase ./src --system "Public Portal"
./dotnet/publish/osx-arm64/boab target add --name portal --kind codebase --value ./src --system "Public Portal"
./dotnet/publish/osx-arm64/boab scan run --snapshot baseline --report
./dotnet/publish/osx-arm64/boab status --system "Public Portal" --format md
./dotnet/publish/osx-arm64/boab check --guidance asd-pqc --system "Public Portal"
./dotnet/publish/osx-arm64/boab report --format sarif -o boab.sarif.json
./dotnet/publish/osx-arm64/boab report --format pdf --title "Public Portal" -o readiness.pdf
./dotnet/publish/osx-arm64/boab report --format cbom --push --url https://grc.example.com/cbom
```

The scanners record the same evidence as the Rust edition, with one exception:
.NET cannot read PKCS#12 aliases on every platform, so `.p12` and `.pfx` files
produce their certificates but no `keystore_entry` assets. JKS and JCEKS stores
produce both.
