function Complete-BoabScanImport {
    # Promote a scan's findings into the inventory and persist the scan record.
    param([hashtable]$Workspace, $Scan, [switch]$Local)
    $inventory = Invoke-BoabPromotion -Workspace $Workspace -Scan $Scan -Local:$Local
    [pscustomobject]@{
        ScanId         = $Scan.id
        Name           = $Scan.name
        ScanType       = $Scan.scan_type
        Status         = $Scan.status
        Target         = $Scan.target
        FindingCount   = @($Scan.findings).Count
        InventoryCount = $inventory.Count
        Scan           = $Scan
    }
}

function Start-BoabCodebaseScan {
    <#
    .SYNOPSIS
    Scan a source tree and fold the findings into the inventory - equivalent of
    `boab scan codebase <path>`.

    .EXAMPLE
    Start-BoabCodebaseScan -Path ./src -Exclude 'vendor/**'
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [string[]]$Include,
        [string[]]$Exclude,
        [string]$Name,
        [string]$Workspace = '.'
    )
    $ws = Open-BoabWorkspace -Root $Workspace
    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabCodebaseScan'
    $splat = @{ Path = $Path }
    if ($Include) { $splat.Include = $Include }
    if ($Exclude) { $splat.Exclude = $Exclude }
    if ($Name) { $splat.Name = $Name }
    if ($PSCmdlet.ShouldProcess($Path, 'Scan codebase')) {
        $scan = & $scanner @splat
        Complete-BoabScanImport -Workspace $ws -Scan $scan -Local
        if ($scan.error_message) { throw (New-BoabException $scan.error_message) }
    }
}

function Start-BoabHostScan {
    <#
    .SYNOPSIS
    Scan SSH keys and settings, the crypto policy and OpenSSL config of a host and
    fold the findings into the inventory - equivalent of `boab scan host <root>`.
    .DESCRIPTION
    Reading other accounts' authorized_keys on a live host needs root. Without it
    the scan is reported as incomplete; use -SkipUserKeys to leave them out.

    .EXAMPLE
    Start-BoabHostScan -Root /mnt/web01 -HostLabel web01
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0)][string]$Root = '/',
        [string]$HostLabel,
        [switch]$SkipUserKeys,
        [string]$Name,
        [string]$Workspace = '.'
    )
    $ws = Open-BoabWorkspace -Root $Workspace
    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabHostScan'
    $splat = @{ Root = $Root; SkipUserKeys = [bool]$SkipUserKeys }
    if ($HostLabel) { $splat.HostLabel = $HostLabel }
    if ($Name) { $splat.Name = $Name }
    if ($PSCmdlet.ShouldProcess($Root, 'Scan host')) {
        $scan = & $scanner @splat
        Complete-BoabScanImport -Workspace $ws -Scan $scan -Local
        if ($scan.error_message) { throw (New-BoabException $scan.error_message) }
    }
}

function Start-BoabKmsScan {
    <#
    .SYNOPSIS
    Import exported AWS, Azure or Google Cloud KMS key listings (metadata only) and
    fold the findings into the inventory - equivalent of `boab scan kms <files>`.
    .DESCRIPTION
    Reads JSON you exported with the cloud's own CLI. Makes no cloud calls.

    .EXAMPLE
    Start-BoabKmsScan -Path aws-list.json, aws-describe.json
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0)][string[]]$Path,
        [ValidateSet('aws', 'azure', 'gcp')][string]$Provider,
        [string]$Name,
        [string]$Workspace = '.'
    )
    $ws = Open-BoabWorkspace -Root $Workspace
    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabKmsScan'
    if ($PSCmdlet.ShouldProcess(($Path -join ', '), 'Import KMS listings')) {
        $scan = & $scanner -Files $Path -Provider $Provider -Name $Name
        Complete-BoabScanImport -Workspace $ws -Scan $scan -Local
    }
}

function Start-BoabTlsScan {
    <#
    .SYNOPSIS
    Probe TLS endpoints and fold the findings into the inventory - equivalent of
    `boab scan tls host:port ...`.

    .EXAMPLE
    Start-BoabTlsScan -Target example.com:443 -TimeoutSeconds 5
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Position = 0)][string[]]$Target = @(),
        [string]$TargetsFile,
        [string]$RateLimit,
        [ValidateRange(0, [long]::MaxValue)][long]$TimeoutSeconds,
        [switch]$ProbeHsts,
        [switch]$ProbePqc,
        [string[]]$Exclude,
        [string]$Name,
        [string]$Workspace = '.'
    )
    $ws = Open-BoabWorkspace -Root $Workspace
    $cfg = Read-BoabConfig -Workspace $ws
    $targets = New-BoabList $Target
    if ($TargetsFile) {
        $file = Resolve-BoabFullPath -Path $TargetsFile
        $raw = Read-BoabTextFile -Path $file
        foreach ($line in ($raw -split "`n")) {
            $l = $line.Trim()
            if ($l.Length -gt 0 -and -not $l.StartsWith('#')) { $targets.Add($l) }
        }
    }
    if ($targets.Count -eq 0) { throw (New-BoabException 'no TLS targets specified; pass host:port or --targets-file') }
    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabTlsScan'
    $splat = @{ Targets = [string[]]$targets; TimeoutSeconds = $cfg.scanner.tls_timeout_seconds; RateLimit = $cfg.scanner.default_rate_limit; ProbeHsts = [bool]$ProbeHsts; ProbePqc = ([bool]$ProbePqc -or [bool]$cfg.scanner.probe_pqc); AirGapped = [bool]$cfg.scanner.air_gapped }
    if ($PSBoundParameters.ContainsKey('TimeoutSeconds')) { $splat.TimeoutSeconds = $TimeoutSeconds }
    if ($RateLimit) { $splat.RateLimit = $RateLimit }
    if ($Exclude) { $splat.Exclude = $Exclude }
    if ($Name) { $splat.Name = $Name }
    if ($PSCmdlet.ShouldProcess(($targets -join ', '), 'Scan TLS endpoints')) {
        $completed = 0
        $failed = 0
        foreach ($scan in (& $scanner @splat)) {
            Complete-BoabScanImport -Workspace $ws -Scan $scan -Local
            if ($scan.status -ceq 'completed' -and !$scan.error_message) { $completed++ } else { $failed++ }
        }
        if ($failed -or !$completed) { throw (New-BoabException "TLS collection incomplete ($completed completed, $failed failed)") }
    }
}

function Start-BoabCertificateScan {
    <#
    .SYNOPSIS
    Scan a directory of certificate / keystore files - equivalent of
    `boab scan certs <path>`. -HostLabel names the host recorded on keystore
    entries; it defaults to this machine.

    .EXAMPLE
    Start-BoabCertificateScan -Path ./certs
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Path,
        [string]$PasswordFile,
        [string]$HostLabel,
        [string]$Name,
        [string]$Workspace = '.'
    )
    $ws = Open-BoabWorkspace -Root $Workspace
    $scanner = Get-BoabScannerCommand -Name 'Invoke-BoabCertStoreScan'
    $splat = @{ Path = $Path }
    if ($PasswordFile) { $splat.PasswordFile = $PasswordFile }
    if ($HostLabel) { $splat.HostLabel = $HostLabel }
    if ($Name) { $splat.Name = $Name }
    if ($PSCmdlet.ShouldProcess($Path, 'Scan certificate store')) {
        $scan = & $scanner @splat
        Complete-BoabScanImport -Workspace $ws -Scan $scan -Local
        if ($scan.error_message) { throw (New-BoabException $scan.error_message) }
    }
}

function Import-BoabScan {
    <#
    .SYNOPSIS
    Import an existing scan JSON file (e.g. one written by the Rust binary) into
    the workspace: findings are deduplicated into the inventory exactly as the
    scan commands do, and the scan record is saved under .boab/scans/.

    .EXAMPLE
    Get-ChildItem ../other/.boab/scans/*.json | Import-BoabScan
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory, Position = 0, ValueFromPipeline, ValueFromPipelineByPropertyName)][Alias('FullName')][string]$Path,
        [switch]$ResetAssetLinks,
        [string]$Workspace = '.'
    )
    begin { $ws = Open-BoabWorkspace -Root $Workspace }
    process {
        $full = Resolve-BoabFullPath -Path $Path
        $scan = Read-BoabJsonFile -Path $full -Converter 'ConvertTo-BoabScanFromJson'
        if ($ResetAssetLinks) { foreach ($f in $scan.findings) { $f.crypto_asset_id = $null } }
        if ($PSCmdlet.ShouldProcess($Path, 'Import scan')) {
            Complete-BoabScanImport -Workspace $ws -Scan $scan
        }
    }
}
