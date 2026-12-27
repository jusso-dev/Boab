function Export-BoabReport {
    <#
    .SYNOPSIS
    Export the workspace as native JSON, CycloneDX 1.6 CBOM, Markdown or a
    self-contained HTML readiness report -
    equivalent of `boab report --format <fmt> [-o <path>]`.

    .DESCRIPTION
    Output is byte-for-byte the same shape as the Rust tool (serde_json pretty
    printing, same key order, same float formatting). Without -OutputPath the file
    is written to .boab/reports/ (report.json, bom.cdx.json, readiness.md or
    readiness.html).

    .EXAMPLE
    Export-BoabReport -Format cbom -OutputPath ./bom.cdx.json

    .EXAMPLE
    Export-BoabReport -Format html -OutputPath ./readiness.html
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([System.IO.FileInfo])]
    param(
        [Parameter(Mandatory, Position = 0)][ValidateSet('json', 'cbom', 'md', 'html', 'pdf')][string]$Format,
        [Alias('Output')][string]$OutputPath,
        [string]$Theme = 'auto',
        [string]$Title,
        [string]$Browser,
        [string]$Workspace = '.'
    )
    $ws = Open-BoabWorkspace -Root $Workspace
    $guard = Enter-BoabWorkspaceLock $ws
    try {
        $display = if ($OutputPath) { $OutputPath } else { 'reports/' + (Get-BoabReportDefaultName -Format (ConvertTo-BoabAsciiLower $Format)) }
        if ($PSCmdlet.ShouldProcess($display, "Write $Format report")) {
            $r = Export-BoabReportFile -Workspace $ws -Format $Format -OutputPath $OutputPath -Theme $Theme -Title $Title -Browser $Browser
            Get-Item -LiteralPath $r.FullPath
        }
    } finally { $guard.Dispose() }
}

function Send-BoabCbom {
    <#
    .SYNOPSIS
    Send the CycloneDX CBOM to an HTTPS endpoint - equivalent of `boab push`.
    .DESCRIPTION
    One authenticated POST to -Url and nowhere else. Redirects are not followed.
    Network errors, timeouts and 5xx responses are retried. Server certificates
    are checked against this machine's trust store.
    .PARAMETER Path
    CBOM file. Defaults to .boab/reports/bom.cdx.json in the workspace.
    .PARAMETER Header
    Extra request headers.

    .EXAMPLE
    Send-BoabCbom -Url https://grc.example.com/cbom -Token (Read-Host -AsSecureString)
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([string])]
    param(
        [Parameter(Mandatory, Position = 0)][string]$Url,
        [string]$Path,
        [securestring]$Token,
        [hashtable]$Header = @{},
        [string]$RunId,
        [ValidateRange(1, 3600)][int]$ConnectTimeoutSeconds = 10,
        [ValidateRange(1, 86400)][int]$TimeoutSeconds = 60,
        [ValidateRange(0, 100)][int]$Retries = 3,
        [string]$Workspace = '.'
    )
    $request = New-BoabPushRequest -Url $Url -Token $(if ($Token) { ConvertFrom-SecureString -SecureString $Token -AsPlainText }) -RunId $(if ($RunId) { $RunId } else { $null }) `
        -Header ([string[]]@(foreach ($name in $Header.get_Keys()) { "$name=$($Header[$name])" })) -ConnectTimeoutSeconds $ConnectTimeoutSeconds -TimeoutSeconds $TimeoutSeconds -Retries $Retries
    if (-not $Path) { $Path = [System.IO.Path]::Combine((Get-BoabWorkspacePath -Workspace (Open-BoabWorkspace -Root $Workspace) -Kind Reports), 'bom.cdx.json') }
    $payload = Read-BoabCbomPayload $Path
    if ($PSCmdlet.ShouldProcess($request.Endpoint.Display, 'Send CBOM')) { Send-BoabPush -Request $request -Payload $payload }
}
