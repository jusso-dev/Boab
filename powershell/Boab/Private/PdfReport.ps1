# Public-styled PDF readiness report for the PowerShell Boab port.
# Uses the trimmed Boab tree banner PNG, Boab Kimberley (or chosen) theme, zero
# protective markings, and GitHub repository attribution, rendered offline via
# a local headless Chromium-family browser or WeasyPrint.

$script:BoabPdfRepoUrl = 'https://github.com/jusso-dev/Boab'
$script:BoabPdfRepoLabel = 'github.com/jusso-dev/Boab'

function Get-BoabPdfLogoDataUri {
    $dataPath = Join-Path $PSScriptRoot '..\Data\boab-logo-banner.png'
    $bytes = [System.IO.File]::ReadAllBytes($dataPath)
    return 'data:image/png;base64,' + [Convert]::ToBase64String($bytes)
}

function Resolve-BoabPdfTheme {
    param([string]$Theme = 'auto')
    $resolved = Resolve-BoabHtmlTheme -Theme $Theme
    switch -CaseSensitive ($resolved) {
        'auto' { return 'kimberley' }
        'dark' { return 'light' }
        default { return $resolved }
    }
}

function Find-BoabPdfEngine {
    param([AllowNull()][string]$ExplicitBrowser)
    $candidates = [System.Collections.Generic.List[string]]::new()
    if ($ExplicitBrowser) {
        $candidates.Add($ExplicitBrowser)
    }
    elseif ($env:BOAB_PDF_BROWSER -and $env:BOAB_PDF_BROWSER.Trim()) {
        $candidates.Add($env:BOAB_PDF_BROWSER.Trim())
    }
    else {
        if ($IsMacOS) {
            foreach ($p in @(
                '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
                '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge',
                '/Applications/Brave Browser.app/Contents/MacOS/Brave Browser',
                '/Applications/Chromium.app/Contents/MacOS/Chromium'
            )) { $candidates.Add($p) }
        }
        elseif ($IsWindows) {
            foreach ($envKey in @('PROGRAMFILES', 'PROGRAMFILES(X86)', 'LOCALAPPDATA')) {
                $base = [Environment]::GetEnvironmentVariable($envKey)
                if ($base) {
                    $candidates.Add((Join-Path $base 'Google\Chrome\Application\chrome.exe'))
                    $candidates.Add((Join-Path $base 'Microsoft\Edge\Application\msedge.exe'))
                    $candidates.Add((Join-Path $base 'BraveSoftware\Brave-Browser\Application\brave.exe'))
                }
            }
        }
        foreach ($cmd in @('google-chrome', 'google-chrome-stable', 'chromium', 'chromium-browser', 'microsoft-edge', 'msedge', 'brave-browser', 'chrome', 'weasyprint')) {
            $candidates.Add($cmd)
        }
    }

    foreach ($c in $candidates) {
        if ([System.IO.Path]::IsPathRooted($c) -or $c.Contains('/') -or $c.Contains('\')) {
            if ([System.IO.File]::Exists($c)) {
                $kind = if (([System.IO.Path]::GetFileName($c)).ToLowerInvariant().Contains('weasyprint')) { 'weasyprint' } else { 'chromium' }
                return @{ Path = $c; Kind = $kind }
            }
        }
        else {
            $found = Get-Command -Name $c -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($found) {
                $kind = if ($c.ToLowerInvariant().Contains('weasyprint')) { 'weasyprint' } else { 'chromium' }
                return @{ Path = $found.Source; Kind = $kind }
            }
        }
    }

    if ($ExplicitBrowser) {
        throw (New-BoabException ("specified PDF browser/renderer not found or not executable: {0}" -f $ExplicitBrowser))
    }
    if ($env:BOAB_PDF_BROWSER -and $env:BOAB_PDF_BROWSER.Trim()) {
        throw (New-BoabException ("BOAB_PDF_BROWSER points to a missing executable: {0}" -f $env:BOAB_PDF_BROWSER.Trim()))
    }
    throw (New-BoabException 'no supported PDF renderer found. Install Google Chrome, Microsoft Edge, Chromium, Brave, or WeasyPrint, or pass --browser <path> (or set BOAB_PDF_BROWSER). Alternatively, generate HTML with `boab report --format html --theme kimberley`.')
}

function ConvertTo-BoabPublicPdfHtml {
    param(
        [Parameter(Mandatory)][hashtable]$Workspace,
        [string]$Theme = 'auto',
        [AllowNull()][string]$Title
    )
    $pdfTheme = Resolve-BoabPdfTheme -Theme $Theme
    # Start from the canonical HTML report with the resolved theme, then apply the
    # public-styled PDF presentation (real Boab tree logo, no protective markings,
    # and repository links in header/footer).
    $html = New-BoabHtmlReport -Workspace $Workspace -Theme $pdfTheme
    $logoUri = Get-BoabPdfLogoDataUri
    $today = [datetime]::UtcNow.ToString('d MMMM yyyy', [System.Globalization.CultureInfo]::InvariantCulture)
    $titleText = if ($Title -and $Title.Trim()) { "{0} - Post-Quantum Cryptography Readiness Report" -f $Title.Trim() } else { 'Post-Quantum Cryptography Readiness Report' }
    $titleEsc = [System.Net.WebUtility]::HtmlEncode($titleText)

    # Strip protective markings on screen and in @page print rules.
    $html = [regex]::Replace($html, '<style>@media print\{@page\{@top-center\{content:"[^"]*"\}@bottom-center\{content:"[^"]*"\}\}\}</style>\n?', '')
    $html = [regex]::Replace($html, '<div class="marking">[^<]*</div>\n?', '')

    # Allow inline data: images in CSP for the embedded Boab tree logo.
    $html = $html.Replace("default-src 'none'; style-src 'unsafe-inline';", "default-src 'none'; style-src 'unsafe-inline'; img-src data:;")

    # Replace masthead with the crisp white Boab tree banner + themed title strip.
    $brandBar = @"
<div class="boab-pdf-brand"><a href="$script:BoabPdfRepoUrl"><img class="boab-pdf-logo" src="$logoUri" alt="Boab - Transitioning to Post-Quantum Security"></a><div class="boab-pdf-meta"><strong>Post-Quantum Readiness Assessment</strong>Prepared $today &middot; Aligned to ASD 2026, 2028 &amp; 2030<br>Generated with Boab 0.1.0 &middot; <a href="$script:BoabPdfRepoUrl">$script:BoabPdfRepoLabel</a></div></div>
"@
    $html = [regex]::Replace($html, '<div class="brand">.*?</div>\n', '')
    $html = $html.Replace('<header class="masthead">', $brandBar + '<header class="masthead">')
    $html = $html.Replace('<h1>Post-Quantum Cryptography Readiness Report</h1>', "<h1>$titleEsc</h1>")
    $html = $html.Replace('<title>Post-Quantum Cryptography Readiness Report</title>', "<title>$titleEsc</title>")

    # Inject clean print CSS + running repo attribution footer.
    $extraCss = @"
<style>
.boab-pdf-brand{background:#ffffff;padding:10px 18px 8px;display:flex;align-items:center;justify-content:space-between;gap:16px;border:1px solid var(--line);border-bottom:0;border-radius:10px 10px 0 0}
.boab-pdf-logo{height:56px;width:auto;display:block}
.boab-pdf-meta{text-align:right;color:var(--muted);font-size:9.3px;line-height:1.45}
.boab-pdf-meta strong{display:block;color:var(--brand);font-size:11px}
.boab-pdf-meta a{color:var(--brand-2);text-decoration:none;font-weight:600}
.masthead{border-radius:0 0 10px 10px}
@media print{@page{size:A4 portrait;margin:13mm 12mm 14mm 12mm;@bottom-left{content:"Generated with Boab 0.1.0 ($script:BoabPdfRepoUrl) \00b7 $today";font:8pt system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--muted)}@bottom-right{content:"Page " counter(page) " of " counter(pages);font:600 8pt system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink-2)}}@page :first{margin-top:9mm}}
</style>
</head>
"@
    $html = $html.Replace('</head>', $extraCss)
    return $html
}

function Test-BoabCompletePdfBytes {
    param([byte[]]$Bytes)
    if ($null -eq $Bytes -or $Bytes.Length -lt 16) { return $false }
    if ([System.Text.Encoding]::ASCII.GetString($Bytes, 0, 5) -cne '%PDF-') { return $false }
    $tailStart = [Math]::Max(0, $Bytes.Length - 1024)
    $tail = [System.Text.Encoding]::ASCII.GetString($Bytes, $tailStart, $Bytes.Length - $tailStart)
    return $tail.Contains('%%EOF')
}

function Export-BoabPdfReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][hashtable]$Workspace,
        [Parameter(Mandatory)][string]$Path,
        [string]$Theme = 'auto',
        [AllowNull()][string]$Title,
        [AllowNull()][string]$Browser
    )
    $engine = Find-BoabPdfEngine -ExplicitBrowser $Browser
    $html = ConvertTo-BoabPublicPdfHtml -Workspace $Workspace -Theme $Theme -Title $Title

    $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("boab-pdf-" + [guid]::NewGuid().ToString())
    [void][System.IO.Directory]::CreateDirectory($tmpDir)
    try {
        $htmlPath = Join-Path $tmpDir 'report.html'
        $pdfPath = Join-Path $tmpDir 'report.pdf'
        $profileDir = Join-Path $tmpDir 'chrome-profile'
        [System.IO.File]::WriteAllText($htmlPath, $html, [System.Text.UTF8Encoding]::new($false))

        if ($engine.Kind -eq 'weasyprint') {
            & $engine.Path $htmlPath $pdfPath 2>$null | Out-Null
            if ($LASTEXITCODE -ne 0 -or -not [System.IO.File]::Exists($pdfPath)) {
                throw (New-BoabException ("weasyprint failed to render PDF at {0}" -f $engine.Path))
            }
        }
        else {
            # Not a cast: `[System.Uri]'/tmp/x'` is a relative address, with no AbsoluteUri, on macOS and Linux.
            $fileUri = [System.Uri]::new($htmlPath).AbsoluteUri
            $ok = $false
            $attempt = 0
            foreach ($flag in @('--headless=new', '--headless')) {
                $attemptProfile = Join-Path $profileDir ("attempt-$attempt")
                $attempt++
                $argsList = @(
                    $flag,
                    '--disable-gpu',
                    '--no-first-run',
                    '--no-default-browser-check',
                    '--disable-background-networking',
                    '--disable-component-update',
                    '--disable-crash-reporter',
                    '--disable-extensions',
                    '--disable-sync',
                    '--no-pdf-header-footer',
                    "--user-data-dir=$attemptProfile",
                    "--print-to-pdf=$pdfPath",
                    $fileUri
                )
                if ($IsLinux) { $argsList = @('--no-sandbox') + $argsList }
                & $engine.Path @argsList 2>$null | Out-Null
                # Chromium on macOS occasionally triggers its teardown watchdog after
                # writing a complete PDF; accept when the output passes %PDF-/%%EOF checks.
                if ([System.IO.File]::Exists($pdfPath) -and (Test-BoabCompletePdfBytes ([System.IO.File]::ReadAllBytes($pdfPath)))) {
                    $ok = $true
                    break
                }
            }
            if (-not $ok) {
                throw (New-BoabException ("headless browser PDF render failed ({0})" -f $engine.Path))
            }
        }

        $bytes = [System.IO.File]::ReadAllBytes($pdfPath)
        if (-not (Test-BoabCompletePdfBytes $bytes)) {
            throw (New-BoabException ("PDF renderer at {0} did not produce a valid, complete PDF" -f $engine.Path))
        }
        $parent = [System.IO.Path]::GetDirectoryName($Path)
        if ($parent -and -not [System.IO.Directory]::Exists($parent)) {
            [void][System.IO.Directory]::CreateDirectory($parent)
        }
        $stagePath = "$Path.boab-tmp-" + [guid]::NewGuid().ToString('N')
        [System.IO.File]::WriteAllBytes($stagePath, $bytes)
        try {
            [System.IO.File]::Move($stagePath, $Path, $true)
        }
        catch {
            if ([System.IO.File]::Exists($stagePath)) { [System.IO.File]::Delete($stagePath) }
            throw
        }
    }
    finally {
        Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
