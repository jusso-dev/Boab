# Boab (.NET 11 C# Self-Contained Binary)

A zero-NuGet-dependency **.NET 11 (`net11.0`) C#** implementation of Boab that compiles to a **self-contained single-file executable** (`boab` / `boab.exe`) and reads/writes the exact same `.boab/` workspace format as the Rust CLI and PowerShell 7 module.

## Why a .NET 11 Single-File Edition?

- **Zero external NuGet dependencies:** Built 100% on the .NET 11 Base Class Library (`System.Text.Json`, `System.Security.Cryptography`, `System.Net.Security`), so it builds cleanly in air-gapped or strictly audited enterprise environments.
- **Self-contained single-file binary:** Publish a standalone executable with the .NET 11 runtime, bundled vendor PQC registry (`data/vendor-pqc-registry.json`), and Boab tree banner (`assets/boab-logo-banner.png`) baked inside, with no runtime installation required on target servers.
- **Workspace interoperability:** Workspaces (`.boab/config.toml`, `systems.json`, `inventory.json`, `scans/*.json`, `plans/*.json`) interoperate directly with the Rust binary and PowerShell module, and all three share one workspace lock. Snapshots are shared too: any edition can verify or diff a snapshot another one saved. Saving a file changes only the lines that changed, so a workspace kept in Git stays readable when a team mixes editions.
- **All 6 report formats included:** `json`, `cbom` (CycloneDX 1.6), `sarif` (OASIS SARIF 2.1.0 with verified `ISM-*` rule tags), `md`, `html` (all 6 themes), and public-styled `pdf` (`--theme`, `--title`, `--browser`).
- **Guidance, triage, and scoring parity:** Supports `boab check` (`asd-pqc`, `nist-ir-8547`, `nsa-pqc-2026`, `--system`), certificate lifecycle filters (`--expired`, `--expiring-within`, `--valid-past-2030`), `--tag` / `--remove-tag`, CSV exports (`inventory list`, `plan show`, `vendor list`/`search`), and configurable `[scoring]` weight overrides via `.boab/config.toml`.

## Build & Run

```sh
# Build and run the test suite (zero NuGet restore required)
dotnet build dotnet/Boab.sln
dotnet run --project dotnet/tests/Boab.Tests/Boab.Tests.csproj

# Run directly via dotnet
dotnet run --project dotnet/src/Boab/Boab.csproj -- --help
```

## Publish Self-Contained Single-File Binaries

```sh
# macOS Apple Silicon (osx-arm64)
dotnet publish dotnet/src/Boab/Boab.csproj -c Release -r osx-arm64 --self-contained -o dotnet/publish/osx-arm64

# macOS Intel (osx-x64)
dotnet publish dotnet/src/Boab/Boab.csproj -c Release -r osx-x64 --self-contained -o dotnet/publish/osx-x64

# Windows x64 (win-x64)
dotnet publish dotnet/src/Boab/Boab.csproj -c Release -r win-x64 --self-contained -o dotnet/publish/win-x64

# Windows ARM64 (win-arm64)
dotnet publish dotnet/src/Boab/Boab.csproj -c Release -r win-arm64 --self-contained -o dotnet/publish/win-arm64

# Linux x64 (linux-x64)
dotnet publish dotnet/src/Boab/Boab.csproj -c Release -r linux-x64 --self-contained -o dotnet/publish/linux-x64
```

Each output directory contains a single standalone `boab` (or `boab.exe`) binary ready to copy onto air-gapped hosts, Windows servers, or CI runners.

## Example Usage

```sh
./dotnet/publish/osx-arm64/boab init
./dotnet/publish/osx-arm64/boab system add --name "Public Portal" --criticality essential
./dotnet/publish/osx-arm64/boab scan tls example.com:443 --system "Public Portal"
./dotnet/publish/osx-arm64/boab scan codebase ./src --system "Public Portal"
./dotnet/publish/osx-arm64/boab status --system "Public Portal" --format md
./dotnet/publish/osx-arm64/boab check --guidance asd-pqc --system "Public Portal"
./dotnet/publish/osx-arm64/boab report --format sarif -o boab.sarif.json
./dotnet/publish/osx-arm64/boab report --format pdf --title "Example Portal" -o readiness.pdf
```
