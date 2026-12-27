# PowerShell 7 Module

Boab ships a standalone **PowerShell 7.2+** port under [`powershell/`](https://github.com/jusso-dev/Boab/tree/main/powershell) for Windows, macOS, and Linux environments where installing a Rust compiler or running unsigned native binaries is restricted.

- **Zero external dependencies:** runs on stock `pwsh` 7.2+.
- **Shared workspace:** reads and writes the exact same `.boab/` directory as the Rust `boab` binary.
- **Byte-identical outputs:** produces identical JSON, CycloneDX 1.6 CBOM, OASIS SARIF 2.1.0, Markdown, and themed HTML reports (verified on every commit by `Parity.Tests.ps1` across Linux, macOS, and Windows).

## Install &amp; Load

```powershell
# Load directly from a repository checkout
Import-Module ./powershell/Boab
Get-Command -Module Boab
```

To install for the current user, copy `powershell/Boab` into a directory on `$env:PSModulePath` (such as `~/Documents/PowerShell/Modules/Boab` on Windows or `~/.local/share/powershell/Modules/Boab` on Linux/macOS) and run `Import-Module Boab`.

## Drop-in CLI (`Invoke-Boab` &amp; `boab.ps1`)

`Invoke-Boab` accepts the same arguments as the Rust `boab` binary:

```powershell
Invoke-Boab init
Invoke-Boab system add --name "Payments" --classification protected --criticality mission_critical --soci --lifetime-years 25
Invoke-Boab scan codebase ./src
Invoke-Boab scan certs ./certs
Invoke-Boab scan tls api.example.com:443 --timeout-seconds 5
Invoke-Boab inventory list --tier 1
Invoke-Boab plan generate --milestone 2028
Invoke-Boab report --format html --theme kimberley -o readiness.html
```

For shell scripts and CI pipelines, use `powershell/boab.ps1`:

```sh
pwsh ./powershell/boab.ps1 init
pwsh ./powershell/boab.ps1 report --format html --theme ocean -o readiness.html
```

## Idiomatic PowerShell Cmdlets

Every cmdlet accepts `-Workspace <path>` (default `.`) and supports `-WhatIf` / `-Confirm` for state-changing operations:

| Cmdlet | Equivalent CLI command |
| --- | --- |
| `Initialize-BoabWorkspace [-Path] [-Force]` | `boab init [--force --yes]` |
| `Get-BoabConfig [-Key]` / `Set-BoabConfig -Key -Value` | `boab config get/set` |
| `Add-BoabSystem` / `Get-BoabSystem` / `Set-BoabSystem` / `Remove-BoabSystem` | `boab system add/list/edit/delete` |
| `Get-BoabInventory [-Id] [-PqcStatus] [-Tier] [-SystemId] [-Algorithm]` | `boab inventory list/show` |
| `Start-BoabCodebaseScan` / `Start-BoabTlsScan` / `Start-BoabCertificateScan` | `boab scan codebase/tls/certs` |
| `Import-BoabScan -Path <scan.json>` | `boab scan import <file>` |
| `New-BoabPlan` / `Get-BoabPlan` / `Update-BoabPlan` | `boab plan generate/list,show/regenerate` |
| `Get-BoabVendor [-Search]` / `Add-BoabVendor` | `boab vendor list,search/add` |
| `Export-BoabReport -Format json\|cbom\|sarif\|md\|html\|pdf [-Theme auto\|light\|dark\|kimberley\|ocean\|high-contrast] [-OutputPath]` | `boab report` |

## Running the Pester Test Suite

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser -Force
Invoke-Pester ./powershell/tests -Output Detailed
```

!!! note "Rust binary features"
    `boab status`, `boab check` (`asd-pqc`, `nist-ir-8547`, `nsa-pqc-2026`), `boab target` (`add`, `list`, `remove`), `boab snapshot` (`save`, `list`, `verify`), `boab diff`, `boab system show`, `boab inventory edit`, and `boab plan edit` now run natively in the PowerShell module with SHA-256, TOML, and output parity against the Rust binary. `boab push`, `boab scan host`, `boab scan kms`, `boab scan run`, and `boab quickstart` remain Rust-binary commands (exiting 64 in PowerShell). Both editions share `.boab/` seamlessly, so you can manage targets, scan, check guidance, snapshot, and diff with PowerShell on locked-down Windows hosts and run scheduled batch scans or push CBOMs with the Rust binary.
