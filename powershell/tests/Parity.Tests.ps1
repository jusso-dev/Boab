#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Live parity check: runs the same command sequence through the Rust `boab`
# binary and through Invoke-BoabCli in two temporary workspaces, then diffs
# stdout, stderr, exit codes and every workspace/report file after normalising
# UUIDs, timestamps and absolute paths.
#
# Scans: the Rust binary performs the real scans; the PowerShell side replays the
# exact scan JSON the Rust binary produced (via scanner stubs), so this compares
# everything downstream of the scanners (dedup, storage, scoring, plans, reports,
# console output).
#
# The Rust binary is located via $env:BOAB_RUST_BIN, then target/release/boab and
# target/debug/boab under the repository root. When none exists the tests are skipped.

BeforeDiscovery {
    $root = (Resolve-Path (Join-Path $PSScriptRoot '..' '..')).ProviderPath
    $exe = if ($IsWindows) { 'boab.exe' } else { 'boab' }
    $script:RustBin = @($env:BOAB_RUST_BIN, (Join-Path $root 'target' 'release' $exe), (Join-Path $root 'target' 'debug' $exe)) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
}

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-BoabTestModule
    Install-BoabScannerStub
    $exe = if ($IsWindows) { 'boab.exe' } else { 'boab' }
    $script:Bin = @($env:BOAB_RUST_BIN, (Join-Path $script:RepoRoot 'target' 'release' $exe), (Join-Path $script:RepoRoot 'target' 'debug' $exe)) |
        Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1

    function script:Invoke-RustBoab {
        param([string[]]$Argv)
        $psi = [System.Diagnostics.ProcessStartInfo]::new($script:Bin)
        foreach ($a in $Argv) { $psi.ArgumentList.Add($a) }
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError = $true
        $psi.UseShellExecute = $false
        $psi.StandardOutputEncoding = [System.Text.UTF8Encoding]::new($false)
        $psi.StandardErrorEncoding = [System.Text.UTF8Encoding]::new($false)
        $psi.WorkingDirectory = (Get-Location).ProviderPath
        $p = [System.Diagnostics.Process]::Start($psi)
        $p.StandardInput.Close()
        $outTask = $p.StandardOutput.ReadToEndAsync()
        $errTask = $p.StandardError.ReadToEndAsync()
        $p.WaitForExit()
        # clap prints the executable file name in usage lines (`boab.exe` on Windows).
        $out = $outTask.Result -replace '\bboab\.exe\b', 'boab'
        $err = $errTask.Result -replace '\bboab\.exe\b', 'boab'
        [pscustomobject]@{ ExitCode = $p.ExitCode; StdOut = $out; StdErr = $err }
    }

    function script:Get-SideToken {
        # Resolve {system0}, {asset0}, {plan2030} ... against one side's workspace.
        param([string]$Ws, [string]$Token)
        $dir = Join-Path $Ws '.boab'
        switch -Regex ($Token) {
            '^\{system(\d+)\}$' { return @(Get-Content -Raw (Join-Path $dir 'systems.json') | ConvertFrom-Json)[[int]$Matches[1]].id }
            '^\{asset(\d+)\}$' { return @(Get-Content -Raw (Join-Path $dir 'inventory.json') | ConvertFrom-Json)[[int]$Matches[1]].id }
            '^\{plan(\d{4})\}$' {
                foreach ($f in Get-ChildItem -LiteralPath (Join-Path $dir 'plans') -Filter '*.json') {
                    if ((Get-Content -Raw $f.FullName | ConvertFrom-Json).milestone -eq "y$($Matches[1])") { return $f.BaseName }
                }
                return 'missing-plan'
            }
            '^\{ws\}(.*)$' { return $Ws + $Matches[1] }
            '^\{repo\}(.*)$' { return $script:RepoRoot + $Matches[1] }
        }
        $Token
    }

    function script:Get-ScanFileSet {
        param([string]$Ws)
        $d = Join-Path $Ws '.boab' 'scans'
        if (-not (Test-Path -LiteralPath $d)) { return @() }
        @(Get-ChildItem -LiteralPath $d -Filter '*.json' | ForEach-Object Name)
    }

    function script:Get-ScanStart {
        # When a stored scan began, as text that sorts by time. ConvertFrom-Json turns
        # a timestamp into a date only when it has at most seven fraction digits, so on
        # Linux, which records nine, about one in a hundred would sort out of order.
        param([string]$Path)
        $null = [System.IO.File]::ReadAllText($Path) -match '"started_at"\s*:\s*"([^".]+)(?:\.(\d+))?Z"'
        '{0}.{1}' -f $Matches[1], ([string]$Matches[2]).PadRight(9, '0')
    }

    function script:Invoke-ParityStep {
        param([string[]]$Argv, [switch]$Scan, [switch]$Table)
        $rustArgv = @('--workspace', $script:RustWs) + @($Argv | ForEach-Object { Get-SideToken -Ws $script:RustWs -Token $_ })
        $psArgv = @('--workspace', $script:PsWs) + @($Argv | ForEach-Object { Get-SideToken -Ws $script:PsWs -Token $_ })
        $before = Get-ScanFileSet -Ws $script:RustWs
        $rust = Invoke-RustBoab -Argv $rustArgv
        if ($Scan) {
            # Feed the scans the Rust binary just wrote to the PowerShell scanner stub.
            $new = @(Get-ScanFileSet -Ws $script:RustWs | Where-Object { $before -notcontains $_ })
            $files = @($new | ForEach-Object { Join-Path $script:RustWs '.boab' 'scans' $_ } |
                    Sort-Object { Get-ScanStart $_ })
            if ($files.Count) { Add-BoabQueuedScan -Path $files }
        }
        $ps = Invoke-BoabCli -ArgumentList $psArgv -PassThru
        $label = $Argv -join ' '
        $ps.ExitCode | Should -Be $rust.ExitCode -Because "exit code of '$label'"
        $replace = Get-ParityReplacement
        $eOut = ConvertTo-NormalizedText -Text $rust.StdOut -Replace $replace -Table:$Table
        $aOut = ConvertTo-NormalizedText -Text $ps.StdOut -Replace $replace -Table:$Table
        $aOut | Should -BeExactly $eOut -Because "stdout of '$label'"
        $eErr = ConvertTo-NormalizedText -Text $rust.StdErr -Replace $replace
        $aErr = ConvertTo-NormalizedText -Text $ps.StdErr -Replace $replace
        $aErr | Should -BeExactly $eErr -Because "stderr of '$label'"
    }

    function script:Get-ParityReplacement {
        $r = @{}
        foreach ($p in @($script:RustWs, $script:PsWs, $script:RustWsCanonical, $script:PsWsCanonical)) {
            if ($p) {
                $r[$p] = '<ws>'
                $r[$p.Replace('\', '\\')] = '<ws>'
            }
        }
        $r[$script:RepoRoot] = '<repo>'
        $r[$script:RepoRoot.Replace('\', '\\')] = '<repo>'
        $r
    }

    function script:Assert-ParityFile {
        param([string]$Relative)
        $e = Read-TestText (Join-Path $script:RustWs $Relative)
        $a = Read-TestText (Join-Path $script:PsWs $Relative)
        $replace = Get-ParityReplacement
        (ConvertTo-NormalizedText -Text $a -Replace $replace) | Should -BeExactly (ConvertTo-NormalizedText -Text $e -Replace $replace) -Because $Relative
    }

    if ($script:Bin) {
        $script:RustWs = New-BoabTestDirectory
        $script:PsWs = New-BoabTestDirectory
        $script:RustWsCanonical = InModuleScope Boab -Parameters @{ P = $script:RustWs } { param($P) Resolve-BoabCanonicalPath -Path $P }
        $script:PsWsCanonical = InModuleScope Boab -Parameters @{ P = $script:PsWs } { param($P) Resolve-BoabCanonicalPath -Path $P }
    }
}

AfterAll {
    Uninstall-BoabScannerStub
    foreach ($d in @($script:RustWs, $script:PsWs)) {
        if ($d) { Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

Describe 'Rust binary vs PowerShell module' -Skip:(-not $script:RustBin) {
    It 'init / system management' {
        Invoke-ParityStep @('init')
        Invoke-ParityStep @('init')
        Invoke-ParityStep @('status')
        Invoke-ParityStep @('status', '--format', 'json')
        Invoke-ParityStep @('status', '--format', 'md')
        Invoke-ParityStep @('status', '--fail-on', 'low')
        Invoke-ParityStep @('status', '--fail-on', 'bogus')
        Invoke-ParityStep @('status', '--format', 'yaml')
        Invoke-ParityStep @('init', '--force')
        Invoke-ParityStep @('report', '--format', 'html', '-o', '{ws}/empty.html')
        Assert-ParityFile 'empty.html'
        Invoke-ParityStep @('system', 'add', '--name', 'Demo Payments', '--classification', 'protected', '--criticality', 'mission_critical', '--soci', '--lifetime-years', '25')
        Invoke-ParityStep @('system', 'add', '--name', 'HR | People', '--description', 'a "quoted" thing', '--classification', 'official-sensitive', '--criticality', 'essential')
        Invoke-ParityStep @('system', 'list') -Table
        Invoke-ParityStep @('system', 'list', '--format', 'json')
        Invoke-ParityStep @('system', 'edit', '--id', '{system1}', '--soci', 'true', '--lifetime-years', '7')
        Invoke-ParityStep @('system', 'list') -Table
        Invoke-ParityStep @('system', 'list', '--format', 'json')
        Invoke-ParityStep @('system', 'list', '--format', 'csv')
        Invoke-ParityStep @('system', 'show', 'Demo Payments') -Table
        Invoke-ParityStep @('system', 'show', '{system0}', '--format', 'json')
        Invoke-ParityStep @('system', 'show', 'NoSuchSystem')
        Invoke-ParityStep @('system', 'show', '{system0}', '--format', 'xml')
        Invoke-ParityStep @('system', 'add', '--name', 'x', '--classification', 'nope')
        Invoke-ParityStep @('system', 'delete', '00000000-0000-0000-0000-000000000000')
        Assert-ParityFile '.boab/systems.json'
    }

    It 'config' {
        Invoke-ParityStep @('config', 'get', 'scanner.air_gapped')
        Invoke-ParityStep @('config', 'set', 'scanner.default_rate_limit', 'a"b')
        Invoke-ParityStep @('config', 'get', 'scanner.default_rate_limit')
        Invoke-ParityStep @('config', 'set', 'scanner.tls_timeout_seconds', '30')
        Invoke-ParityStep @('config', 'set', 'scanner.air_gapped', 'maybe')
        Invoke-ParityStep @('config', 'set', 'scanner.probe_pqc', 'true')
        Invoke-ParityStep @('config', 'get', 'scanner.probe_pqc')
        Invoke-ParityStep @('config', 'set', 'scanner.probe_pqc', 'maybe')
        Invoke-ParityStep @('config', 'get', 'nope')
        Invoke-ParityStep @('config', 'get', 'scoring.weights')
        Invoke-ParityStep @('config', 'set', 'scoring.weights', '0.5,0.2,0.1,0.1,0.1')
        Invoke-ParityStep @('config', 'get', 'scoring.algo_vuln_weight')
        Invoke-ParityStep @('config', 'set', 'scoring.weights', '0.5,0.5,0.5,0.0,0.0')
        Invoke-ParityStep @('config', 'set', 'scoring.algo_vuln_weight', '0.9')
        Assert-ParityFile '.boab/config.toml'
        Invoke-ParityStep @('config', 'set', 'scoring.weights', 'default')
        Assert-ParityFile '.boab/config.toml'
    }

    It 'targets' {
        Invoke-ParityStep @('target', 'list')
        Invoke-ParityStep @('target', 'add', '--name', 'app', '--kind', 'codebase', '--value', './src', '--system', 'Demo Payments', '--exclude', 'fixtures', '--exclude', 'dist')
        Invoke-ParityStep @('target', 'add', '--name', 'edge', '--kind', 'tls', '--value', 'api.example.com:443', '--value', 'web.example.com:443', '--timeout-seconds', '15', '--probe-pqc')
        Invoke-ParityStep @('target', 'add', '--name', '=formula', '--kind', 'certs', '--value', './certs')
        Assert-ParityFile '.boab/targets.toml'
        Invoke-ParityStep @('target', 'list') -Table
        Invoke-ParityStep @('target', 'list', '--format', 'json')
        Invoke-ParityStep @('target', 'list', '--format', 'csv')
        Invoke-ParityStep @('target', 'add', '--name', 'APP', '--kind', 'codebase', '--value', './backend', '--system', 'Demo Payments')
        Invoke-ParityStep @('scan', 'run', '--dry-run', '--snapshot', 'dry-snap', '--report')
        Invoke-ParityStep @('target', 'remove', 'edge')
        Invoke-ParityStep @('target', 'remove', '=formula')
        Assert-ParityFile '.boab/targets.toml'
        Invoke-ParityStep @('target', 'remove', 'app')
        Invoke-ParityStep @('target', 'remove', 'missing')
    }

    It 'scans, dedup and inventory' {
        Invoke-ParityStep @('scan', 'codebase', '{repo}/tests/fixtures/codebase') -Scan
        Invoke-ParityStep @('scan', 'certs', '{repo}/tests/fixtures/certs') -Scan
        Invoke-ParityStep @('scan', 'codebase', '{repo}/examples/demo/app') -Scan
        Invoke-ParityStep @('scan', 'certs', '{repo}/examples/demo/certs') -Scan
        Invoke-ParityStep @('scan', 'codebase', '{repo}/examples/demo/app') -Scan
        Invoke-ParityStep @('scan', 'codebase', '--git', 'https://example.com/x.git')
        Assert-ParityFile '.boab/inventory.json'
        foreach ($f in Get-ScanFileSet -Ws $script:RustWs) { Assert-ParityFile ".boab/scans/$f" }
        Invoke-ParityStep @('inventory', 'list') -Table
        Invoke-ParityStep @('inventory', 'list', '--tier', '3') -Table
        Invoke-ParityStep @('inventory', 'list', '--pqc-status', 'vulnerable', '--algorithm', 'rsa') -Table
        Invoke-ParityStep @('inventory', 'list', '--pqc-status', 'symmetricok') -Table
        Invoke-ParityStep @('inventory', 'list', '--system', '{system0}')
        Invoke-ParityStep @('inventory', 'list', '--unassigned', '--sort', 'name', '--format', 'json')
        Invoke-ParityStep @('inventory', 'list', '--unassigned', '--system', '{system0}')
        Invoke-ParityStep @('inventory', 'list', '--broken-only', '--sort', 'priority', '--format', 'json')
        Invoke-ParityStep @('inventory', 'list', '--broken-only', '--sort', 'priority', '--format', 'csv')
        Invoke-ParityStep @('inventory', 'list', '--expired', '--format', 'json')
        Invoke-ParityStep @('inventory', 'list', '--expiring-within', '30', '--format', 'json')
        Invoke-ParityStep @('inventory', 'list', '--valid-past-2030', '--format', 'json')
        Invoke-ParityStep @('inventory', 'list', '--expired', '--expiring-within', '30')
        Invoke-ParityStep @('inventory', 'show', '{asset0}')
        Invoke-ParityStep @('inventory', 'show', '{asset40}')
        Invoke-ParityStep @('inventory', 'show', '00000000-0000-0000-0000-000000000000')
        Invoke-ParityStep @('inventory', 'edit', '{asset0}', '--system', 'Demo Payments', '--tag', 'internet-facing', '--tag', 'owner:payments', '--notes', 'Tracked note')
        Invoke-ParityStep @('inventory', 'list', '--tag', 'INTERNET-FACING', '--format', 'json')
        Invoke-ParityStep @('inventory', 'edit', '{asset0}', '--remove-tag', 'Internet-Facing', '--notes', '')
        Invoke-ParityStep @('inventory', 'show', '{asset0}')
        Invoke-ParityStep @('inventory', 'edit', '{asset0}', '--remove-tag', 'owner:payments')
        Invoke-ParityStep @('system', 'show', 'demo payments') -Table
        Invoke-ParityStep @('system', 'show', '{system0}', '--format', 'json')
        Invoke-ParityStep @('check', '--guidance', 'asd-pqc', '--system', 'Demo Payments', '--format', 'json')
        Invoke-ParityStep @('check', '--guidance', 'asd-pqc', '--system', 'HR | People', '--format', 'text')
        Invoke-ParityStep @('status', '--system', 'Demo Payments')
        Invoke-ParityStep @('status', '--system', 'Demo Payments', '--format', 'json')
        Invoke-ParityStep @('status', '--system', 'Demo Payments', '--format', 'md')
        Invoke-ParityStep @('status', '--system', 'Demo Payments', '--fail-on', 'low')
        Invoke-ParityStep @('status', '--system', 'HR | People')
        Invoke-ParityStep @('status', '--system', 'HR | People', '--fail-on', 'moderate')
        Invoke-ParityStep @('status', '--system', 'NoSuchSystem')
        Invoke-ParityStep @('inventory', 'edit', '{asset0}', '--clear-system')
        Invoke-ParityStep @('status')
        Invoke-ParityStep @('status', '--format', 'json')
        Invoke-ParityStep @('status', '--format', 'md')
        Invoke-ParityStep @('status', '--fail-on', 'critical')
        Invoke-ParityStep @('snapshot', 'list')
        # Save snapshots on both sides and verify SHA-256 cross-edition compatibility!
        $rustSave = Invoke-RustBoab -Argv @('--workspace', $script:RustWs, 'snapshot', 'save', 'baseline')
        $rustSave.ExitCode | Should -Be 0
        $psSave = Invoke-BoabCli -ArgumentList @('--workspace', $script:PsWs, 'snapshot', 'save', 'baseline') -PassThru
        $psSave.ExitCode | Should -Be 0
        $rustSnapPath = Join-Path $script:RustWs '.boab' 'snapshots' 'baseline.json'
        $psSnapPath = Join-Path $script:PsWs '.boab' 'snapshots' 'baseline.json'
        $psVerifyRust = Invoke-BoabCli -ArgumentList @('--workspace', $script:PsWs, 'snapshot', 'verify', $rustSnapPath) -PassThru
        $psVerifyRust.ExitCode | Should -Be 0 -Because 'PowerShell must verify Rust snapshot SHA-256'
        $rustVerifyPs = Invoke-RustBoab -Argv @('--workspace', $script:RustWs, 'snapshot', 'verify', $psSnapPath)
        $rustVerifyPs.ExitCode | Should -Be 0 -Because 'Rust must verify PowerShell snapshot SHA-256'
        Invoke-ParityStep @('snapshot', 'list') -Table
        Invoke-ParityStep @('inventory', 'edit', '{asset0}', '--status', 'migrated')
        Invoke-ParityStep @('diff', 'baseline')
        Invoke-ParityStep @('diff', 'baseline', '--format', 'json')
        Invoke-ParityStep @('diff', 'baseline', '--format', 'md')
        Invoke-ParityStep @('inventory', 'edit', '{asset0}', '--status', 'not_started')
        Invoke-ParityStep @('check')
        Invoke-ParityStep @('check', '--guidance', 'asd-pqc', '--format', 'json')
        Invoke-ParityStep @('check', '--guidance', 'asd-pqc', '--format', 'md', '--limit', '0')
        Invoke-ParityStep @('check', '--guidance', 'nist-ir-8547', '--format', 'text')
        Invoke-ParityStep @('check', '--guidance', 'nsa-pqc-2026', '--fail-on', 'high')
        Invoke-ParityStep @('check', '--guidance', 'asd-pqc', '--format', 'md', '-o', '{ws}/check-asd.md')
        Assert-ParityFile 'check-asd.md'
        Invoke-ParityStep @('check', '--guidance', 'bogus')
        Invoke-ParityStep @('check', '--fail-on', 'bogus')
        Invoke-ParityStep @('config', 'set', 'scoring.weights', '0.5,0.2,0.1,0.1,0.1')
        Invoke-ParityStep @('inventory', 'list', '--sort', 'priority', '--format', 'json')
        Invoke-ParityStep @('config', 'set', 'scoring.weights', 'default')
    }

    It 'plans' {
        Invoke-ParityStep @('plan', 'list')
        Invoke-ParityStep @('plan', 'generate', '--milestone', '2030', '--name', 'Demo rollout')
        Invoke-ParityStep @('plan', 'generate', '--milestone', '2028')
        Invoke-ParityStep @('plan', 'generate', '--milestone', '2027')
        Invoke-ParityStep @('plan', 'list') -Table
        Invoke-ParityStep @('plan', 'list', '--format', 'csv')
        Invoke-ParityStep @('plan', 'show', '{plan2030}')
        foreach ($ws in $script:RustWs, $script:PsWs) {
            $file = Join-Path $ws '.boab' 'plans' ((Get-SideToken -Ws $ws -Token '{plan2030}') + '.json')
            $plan = InModuleScope Boab -Parameters @{ P = $file } { param($P) ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText($P)) }
            $plan.items[0].assignee = 'payments-team'
            $plan.items[0].notes = 'Owned by Sue'
            $plan.items[1].status = 'deferred'
            $plan.items[1].target_date = '+002029-01-01T00:00:00.000000000Z'
            [System.IO.File]::WriteAllText($file, (ConvertTo-BoabJson -InputObject $plan))
        }
        Invoke-ParityStep @('plan', 'regenerate', '{plan2030}')
        Invoke-ParityStep @('plan', 'show', '{plan2030}')
        Invoke-ParityStep @('plan', 'edit', '{plan2030}', '{asset0}', '--status', 'in_progress', '--assignee', 'crypto-team', '--target-date', '2027-06-15', '--notes', 'Tracked via CLI')
        Invoke-ParityStep @('plan', 'regenerate', '{plan2030}')
        Invoke-ParityStep @('plan', 'show', '{plan2030}', '--format', 'table') -Table
        Invoke-ParityStep @('plan', 'show', '{plan2030}', '--format', 'md')
        Invoke-ParityStep @('plan', 'show', '{plan2030}', '--format', 'csv')
        Invoke-ParityStep @('plan', 'show', '00000000-0000-0000-0000-000000000000')
        foreach ($m in '2028', '2030') {
            $rel = '.boab/plans/' + (Get-SideToken -Ws $script:RustWs -Token "{plan$m}") + '.json'
            $relPs = '.boab/plans/' + (Get-SideToken -Ws $script:PsWs -Token "{plan$m}") + '.json'
            $e = ConvertTo-NormalizedText -Text (Read-TestText (Join-Path $script:RustWs $rel))
            $a = ConvertTo-NormalizedText -Text (Read-TestText (Join-Path $script:PsWs $relPs))
            $a | Should -BeExactly $e -Because "plan $m"
        }
    }

    It 'vendors' {
        Invoke-ParityStep @('vendor', 'list') -Table
        Invoke-ParityStep @('vendor', 'list', '--format', 'csv')
        Invoke-ParityStep @('vendor', 'search', 'azure') -Table
        Invoke-ParityStep @('vendor', 'search', 'azure', '--format', 'json')
        Invoke-ParityStep @('vendor', 'search', 'azure', '--format', 'csv')
        Invoke-ParityStep @('vendor', 'add', '--vendor', 'Microsoft', '--product', 'Azure', '--pqc-status', 'resistant', '--target-date', '2026-Q4')
        Invoke-ParityStep @('vendor', 'add', '--vendor', 'Acme', '--product', 'Widget', '--pqc-status', 'HYBRID', '--source-url', 'https://example.com')
        Invoke-ParityStep @('vendor', 'add', '--vendor', '<b>Evil</b> & "co"', '--product', "it's", '--pqc-status', 'unknown', '--source-url', 'javascript:alert(1)', '--source-note', '</td><script>x</script>')
        Invoke-ParityStep @('vendor', 'search', 'a') -Table
        Invoke-ParityStep @('vendor', 'search', 'zzz')
        Assert-ParityFile '.boab/vendor-overrides.json'
    }

    It 'reports' {
        Invoke-ParityStep @('report', '--format', 'json')
        Invoke-ParityStep @('report', '--format', 'cbom')
        Invoke-ParityStep @('report', '--format', 'md')
        Invoke-ParityStep @('report', '--format', 'JSON', '-o', '{ws}/out.json')
        Invoke-ParityStep @('report', '--format', 'html')
        Invoke-ParityStep @('report', '--format', 'html', '--theme', 'kimberley', '-o', '{ws}/kimberley.html')
        Invoke-ParityStep @('report', '--format', 'html', '--theme', 'dark', '-o', '{ws}/dark.html')
        Invoke-ParityStep @('report', '--format', 'pdf')
        Invoke-ParityStep @('report', '--format', 'sarif')
        Invoke-ParityStep @('report', '--format', 'xml')
        Assert-ParityFile '.boab/reports/report.json'
        Assert-ParityFile '.boab/reports/readiness.html'
        Assert-ParityFile 'kimberley.html'
        Assert-ParityFile 'dark.html'
        Assert-ParityFile '.boab/reports/bom.cdx.json'
        Assert-ParityFile '.boab/reports/readiness.md'
        Assert-ParityFile '.boab/reports/boab.sarif.json'
        Assert-ParityFile 'out.json'
        Invoke-ParityStep @('config', 'set', 'scoring.weights', '0.5,0.2,0.1,0.1,0.1')
        Invoke-ParityStep @('report', '--format', 'json', '-o', '{ws}/custom.json')
        Invoke-ParityStep @('report', '--format', 'md', '-o', '{ws}/custom.md')
        Invoke-ParityStep @('report', '--format', 'html', '-o', '{ws}/custom.html')
        Assert-ParityFile 'custom.json'
        Assert-ParityFile 'custom.md'
        Assert-ParityFile 'custom.html'
        Invoke-ParityStep @('config', 'set', 'scoring.weights', 'default')
    }

    It 'sarif flags only vulnerable or unknown certificates past 2030' {
        $cert = {
            param($Id, $Name, $Status, $NotAfter)
            [ordered]@{
                id = "00000000-0000-4000-8000-00000000000$Id"; asset_type = 'certificate'; algorithm_name = 'RSA-3072'
                algorithm_oid = $null; primitive = 'signature'; parameter_set = [ordered]@{ not_after_unix = $NotAfter }
                pqc_status = $Status; quantum_vulnerable = $true; name = $Name; description = $null; system_id = $null
                data_classification = $null; data_retention_horizon_year = $null; migration_difficulty = 'medium'
                migration_status = 'not_started'; target_milestone = $null; tags = @()
                first_seen_at = '2026-01-01T00:00:00Z'; last_seen_at = '2026-01-01T00:00:00Z'; notes = $null
            }
        }
        $json = ConvertTo-Json -Depth 8 -InputObject @(
            (& $cert 1 'CN=vulnerable.example' 'vulnerable' 1924992000)
            (& $cert 2 'CN=unknown.example' 'unknown' 1924992000)
            (& $cert 3 'CN=hybrid.example' 'hybrid' 1924992000)
            (& $cert 4 'CN=hybrid-expired.example' 'hybrid' 1717200000)
        )
        $saved = @{}
        foreach ($ws in $script:RustWs, $script:PsWs) {
            $path = Join-Path $ws '.boab' 'inventory.json'
            $saved[$path] = [System.IO.File]::ReadAllBytes($path)
            [System.IO.File]::WriteAllText($path, $json)
        }
        try {
            Invoke-ParityStep @('report', '--format', 'sarif', '-o', '{ws}/deadline.sarif.json')
            Assert-ParityFile 'deadline.sarif.json'
            $results = (Get-Content -Raw (Join-Path $script:PsWs 'deadline.sarif.json') | ConvertFrom-Json).runs[0].results
            $rules = @{}
            foreach ($r in $results) { $rules[$r.locations[0].logicalLocations[0].name] = $r.ruleId }
            $rules['CN=vulnerable.example'] | Should -Be 'BOAB-PQC-002'
            $rules['CN=unknown.example'] | Should -Be 'BOAB-PQC-002'
            $rules['CN=hybrid.example'] | Should -Be 'BOAB-PQC-005'
            $rules['CN=hybrid-expired.example'] | Should -Be 'BOAB-PQC-002'
        }
        finally {
            foreach ($path in $saved.Keys) { [System.IO.File]::WriteAllBytes($path, $saved[$path]) }
        }
    }

    It 'diff does not count an unrepeated post-quantum probe as a regression' {
        $endpoint = {
            param($Status, $Probe)
            $ps = [ordered]@{ target = 'portal.example.gov.au:443'; tls_version = 'TLSv1.3' }
            if ($Probe) { $ps['pqc_probe'] = $Probe }
            ConvertTo-Json -Depth 8 -InputObject @([ordered]@{
                    id = '00000000-0000-4000-8000-000000000001'; asset_type = 'protocol_endpoint'; algorithm_name = 'TLS13_AES_256_GCM_SHA384'
                    algorithm_oid = $null; primitive = $null; parameter_set = $ps; pqc_status = $Status; quantum_vulnerable = $true
                    name = 'portal.example.gov.au:443'; description = $null; system_id = $null; data_classification = $null
                    data_retention_horizon_year = $null; migration_difficulty = 'medium'; migration_status = 'not_started'; target_milestone = $null
                    tags = @(); first_seen_at = '2026-01-01T00:00:00Z'; last_seen_at = '2026-01-01T00:00:00Z'; notes = $null
                })
        }
        $saved = @{}
        foreach ($ws in $script:RustWs, $script:PsWs) { $f = Join-Path $ws '.boab' 'inventory.json'; $saved[$f] = [System.IO.File]::ReadAllBytes($f) }
        $write = { param($Text) foreach ($f in $saved.Keys) { [System.IO.File]::WriteAllText($f, $Text) } }
        try {
            & $write (& $endpoint 'hybrid' 'supported')
            # Digests cover system ids, which differ between the two workspaces.
            foreach ($command in 'save', 'verify') {
                (Invoke-RustBoab -Argv @('--workspace', $script:RustWs, 'snapshot', $command, 'probed')).ExitCode | Should -Be 0
                (Invoke-BoabCli -ArgumentList @('--workspace', $script:PsWs, 'snapshot', $command, 'probed') -PassThru).ExitCode | Should -Be 0
            }
            # The added probe field must hash the same way in both editions.
            $cross = Join-Path $script:RustWs '.boab' 'snapshots' 'probed.json'
            (Invoke-BoabCli -ArgumentList @('--workspace', $script:PsWs, 'snapshot', 'verify', $cross) -PassThru).ExitCode | Should -Be 0
            foreach ($probe in $null, 'inconclusive', 'not_supported') {
                & $write (& $endpoint 'vulnerable' $probe)
                foreach ($format in 'json', 'text', 'md') { Invoke-ParityStep @('diff', 'probed', '--format', $format) }
                $r = Invoke-BoabCli -ArgumentList @('--workspace', $script:PsWs, 'diff', 'probed', '--format', 'json') -PassThru
                ($r.StdOut | ConvertFrom-Json).regression_count | Should -Be $(if ($probe -eq 'not_supported') { 1 } else { 0 })
            }
        }
        finally {
            foreach ($f in $saved.Keys) { [System.IO.File]::WriteAllBytes($f, $saved[$f]) }
            foreach ($ws in $script:RustWs, $script:PsWs) { Remove-Item -LiteralPath (Join-Path $ws '.boab' 'snapshots' 'probed.json') -ErrorAction SilentlyContinue }
        }
    }

    It 'scan run and --system linking' {
        # Dry-run catches missing system before it is registered
        Invoke-ParityStep @('scan', 'run', '--file', '{repo}/examples/quickstart/boab.toml', '--dry-run')
        Invoke-ParityStep @('system', 'add', '--name', 'Quickstart API', '--classification', 'protected', '--criticality', 'essential')
        Invoke-ParityStep @('scan', 'run', '--file', '{repo}/examples/quickstart/boab.toml', '--dry-run', '--snapshot', 'quick-base', '--report')
        Invoke-ParityStep @('scan', 'run', '--file', '{repo}/examples/quickstart/boab.toml', '--report') -Scan
        Assert-ParityFile '.boab/run-failures.json'
        Assert-ParityFile '.boab/reports/readiness.md'
        Invoke-ParityStep @('inventory', 'list', '--system', 'Quickstart API', '--format', 'json')
        # Verify scan run --snapshot creates mutually verifiable SHA-256 snapshots across runtimes
        $rustSnapRun = Invoke-RustBoab -Argv @('--workspace', $script:RustWs, 'scan', 'run', '--file', (Join-Path $script:RepoRoot 'examples' 'quickstart' 'boab.toml'), '--target', 'quickstart-certs', '--snapshot', 'quick-base')
        $rustSnapRun.ExitCode | Should -Be 0
        $newScans = @(Get-ScanFileSet -Ws $script:RustWs | ForEach-Object { Join-Path $script:RustWs '.boab' 'scans' $_ } | Sort-Object { Get-ScanStart $_ })
        Add-BoabQueuedScan -Path $newScans[-1]
        $psSnapRun = Invoke-BoabCli -ArgumentList @('--workspace', $script:PsWs, 'scan', 'run', '--file', (Join-Path $script:RepoRoot 'examples' 'quickstart' 'boab.toml'), '--target', 'quickstart-certs', '--snapshot', 'quick-base') -PassThru
        $psSnapRun.ExitCode | Should -Be 0
        $psSnapRun.StdOut | Should -Match "saved snapshot 'quick-base'"
        (Invoke-BoabCli -ArgumentList @('--workspace', $script:PsWs, 'snapshot', 'verify', (Join-Path $script:RustWs '.boab' 'snapshots' 'quick-base.json')) -PassThru).ExitCode | Should -Be 0
        (Invoke-RustBoab -Argv @('--workspace', $script:RustWs, 'snapshot', 'verify', (Join-Path $script:PsWs '.boab' 'snapshots' 'quick-base.json'))).ExitCode | Should -Be 0
        # Quickstart end-to-end parity (workspace already has snapshots, so no non-deterministic baseline sha256 line)
        Invoke-ParityStep @('quickstart', '--system', ' ')
        Invoke-ParityStep @('quickstart', '{repo}/examples/quickstart', '--system', 'Quickstart API', '--guidance', 'asd-pqc') -Scan
        Assert-ParityFile '.boab/targets.toml'
    }

    It 'host scans' {
        # A real scan on both sides: the port has its own implementation.
        Invoke-ParityStep @('scan', 'host', '{repo}/tests/fixtures/host/rhel9')
        Assert-ParityFile '.boab/inventory.json'
        Invoke-ParityStep @('scan', 'host', '{repo}/tests/fixtures/host/vpn01')
        Invoke-ParityStep @('scan', 'host', '{repo}/tests/fixtures/host/web01')
        Assert-ParityFile '.boab/inventory.json'
        foreach ($profile in 'asd-pqc', 'nist-ir-8547', 'nsa-pqc-2026') { Invoke-ParityStep @('check', '--guidance', $profile, '--format', 'json') }
        $dir = New-BoabTestDirectory
        try {
            $write = {
                param([string]$Rel, [string]$Text)
                $path = Join-Path $dir $Rel
                [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($path))
                [System.IO.File]::WriteAllText($path, $Text)
            }
            # Throwaway public keys; the private halves were never kept.
            & $write 'etc/passwd' "root:x:0:0::/root:/bin/sh`ntoor:x:0:0::/root:/bin/sh`nx:x:9:9::/dev/null:/bin/false`nalice:x:5:5::/home/alice/:/bin/sh`n"
            & $write 'etc/ssh/sshd_config' "kexalgorithms=+mlkem768x25519-sha256,kex-strict-s-v00@openssh.com`nInclude conf.d/?0-*.conf`nMatch User a`nMACs hmac-md5`nMatch all`nMACs ^hmac-sha1-etm@openssh.com,umac-64@openssh.com # c`nHostKey `"/opt/keys/hk`"`n"
            & $write 'etc/ssh/conf.d/10-a.conf' "Ciphers aes128-cbc`nAuthorizedKeysFile %h/.ssh/authorized_keys /etc/keys/%u-%U`n"
            & $write 'etc/ssh/conf.d/x0.conf' "Ciphers none`n"
            & $write 'opt/keys/hk' 'PRIVATE'
            & $write 'opt/keys/hk.pub' 'ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBA/IFrcIiBCKK8Z7ClONYPpP1MQP7NE9DrhkZkqLUb/yopw4g7HXT+I4qdwTSt0zeKZpp9xhmvBSUaHGtuuwsEcU6yFEvprJoNIaUp9X48dSFEddNpyzf082+tDn/hXzNw=='
            & $write 'etc/ssh/ssh_host_mldsa65_key' 'PRIVATE'
            & $write 'etc/crypto-policies/config' "FUTURE:TEST-PQ`n"
            & $write 'etc/crypto-policies/back-ends/opensshserver.config' "CRYPTO_POLICY='-oCiphers=aes256-ctr -oHostKeyAlgorithms=ssh-ed25519,weird'`n"
            & $write 'etc/crypto-policies/back-ends/opensslcnf.config' "TLS.MinProtocol = TLSv1.3`nDTLS.MinProtocol = DTLSv1.2`nGroups = X25519MLKEM768:x25519`n"
            & $write 'usr/lib/ssl/openssl.cnf' "openssl_conf = oi`n.include inc`n[oi]`nssl_conf = ss`n[ss]`nsystem_default = sd`n[sd]`nMinProtocol = TLSv1`nMaxProtocol = TLSv1.2`n"
            & $write 'usr/lib/ssl/inc/a.cnf' "[sd]`nCiphersuites = A:B`n"
            & $write 'root/.ssh/authorized_keys' "cert-authority ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDMLr8+Er9ap4CTPH/tQpQzTUG1wblBmGQnz8HQR6hHWEtXVrhqD4qKOkjg7FZJXuIuO9huzbAK1XvNil3RWC48BAbLep68HZgJNSNc/GvMTn6+Bxl3FuMyHO68Y6bz4GU0wuFGt7INck0a/TQhEGc9dqyB3TuUoK6I12laSw5rXw==`n"
            & $write 'home/alice/.ssh/authorized_keys' "command=`"/bin/x --token hunter2, y`",no-pty ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDZoVEWzBP6S5l9ZgUifUhRlsOVWINMH4tj8JCtC6j8TpRK3AT2vwHlSXHDT6NRN6uXhXsuafMhOAA75pehdBV7xhhQksLWdvN25n0avY1xP9F2BG8GaVOrTLSye5CZ1O2aJT2Hi2kqlffP61ueeJMIlRU07IsOh4+Jy6gUKGSSsW+I2EqWxyMAzSHyTUzFOz9FrjeJjMTGpNyT/W5A90rAgG9GMbDerc/4ordoMimB0D8iMJdycIQDkhsfyHJeXcAm/scvs1aa6x41c/R8i+7qWQTIRDxAVL0icocJ1F5hnFMgppWQO6pCPIMdsZDZ6IGgvh1DVbjojSzAmIKPvwYCQqIyufLdYYhmgsqYQPqN6fQY4gIrnFJg40YgbJ61O6Mk4krN09jkP53c4IQYbxETnjDZ5ayJbuIuItr7A8sdKnqrLK3+Bm50D47/l6sODeDJj8SYhQ2wN+Lm2/W5mPmdjtIyhcOjezLmGyxosjkUZyJYQk9zV+qHMDq7m5w+A00= alice@laptop`nssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPl1Ly+EiBrlSsTZcf2NEfVtTBh1RSB/m88xYf7eI2RT`n"
            & $write 'etc/keys/alice-5' 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPl1Ly+EiBrlSsTZcf2NEfVtTBh1RSB/m88xYf7eI2RT'
            Invoke-ParityStep @('scan', 'host', $dir, '--host', 'edge02')
            Assert-ParityFile '.boab/inventory.json'
            [System.IO.File]::ReadAllText((Join-Path $script:PsWs '.boab' 'inventory.json')) | Should -Not -MatchExactly 'hunter2|laptop|PRIVATE'
            # Skipping user keys keeps them; removing one drops it on the next full scan.
            Invoke-ParityStep @('scan', 'host', $dir, '--host', 'edge02', '--skip-user-keys')
            Assert-ParityFile '.boab/inventory.json'
            [System.IO.File]::Delete((Join-Path $dir 'etc' 'keys' 'alice-5'))
            Invoke-ParityStep @('scan', 'host', $dir, '--host', 'edge02')
            Assert-ParityFile '.boab/inventory.json'
            Invoke-ParityStep @('target', 'add', '--name', 'edge host', '--kind', 'host', '--value', $dir, '--host', 'edge02', '--skip-user-keys')
            Invoke-ParityStep @('scan', 'run', '--target', 'edge host')
            Invoke-ParityStep @('target', 'remove', 'edge host')
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'keystores' {
        $stores = '{repo}/tests/fixtures/keystores'
        $dir = New-BoabTestDirectory
        $password = Join-Path $dir 'password.txt'
        [System.IO.File]::Copy((Join-Path $script:RepoRoot 'tests' 'fixtures' 'keystores' 'password.txt'), $password)
        if (-not $IsWindows) { [System.IO.File]::SetUnixFileMode($password, 'UserRead, UserWrite') }
        # The real certificate scanner, not the replaying stub.
        Uninstall-BoabScannerStub
        try {
            Invoke-ParityStep @('scan', 'certs', $stores, '--host', 'app01', '--password-file', $password)
            Invoke-ParityStep @('scan', 'certs', '{repo}/tests/fixtures/jceks', '--host', 'app01', '--password-file', $password)
            Invoke-ParityStep @('scan', 'certs', '{repo}/tests/fixtures/pkcs12-nomac', '--host', 'app01')
            Assert-ParityFile '.boab/inventory.json'
            Invoke-ParityStep @('target', 'add', '--name', 'stores', '--kind', 'certs', '--value', $stores, '--host', 'app02', '--password-file', $password)
            Invoke-ParityStep @('scan', 'run', '--target', 'stores')
            Invoke-ParityStep @('target', 'remove', 'stores')
            Assert-ParityFile '.boab/inventory.json'
        }
        finally {
            Install-BoabScannerStub
            Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'KMS listings' {
        $files = 'aws-list-keys', 'aws-describe-key', 'azure-key-list', 'azure-key-show', 'gcp-keys-list' | ForEach-Object { "{repo}/tests/fixtures/kms/$_.json" }
        Invoke-ParityStep (@('scan', 'kms') + $files)
        Assert-ParityFile '.boab/inventory.json'
        Invoke-ParityStep @('scan', 'kms', $files[4], '--provider', 'Google', '--name', 'gcp keys')
        Invoke-ParityStep @('scan', 'kms', $files[0], '--provider', 'oracle')
        Invoke-ParityStep @('target', 'add', '--name', 'cloud keys', '--kind', 'kms', '--value', $files[1], '--value', $files[3])
        Invoke-ParityStep @('scan', 'run', '--target', 'cloud keys')
        Invoke-ParityStep @('target', 'remove', 'cloud keys')
        Assert-ParityFile '.boab/inventory.json'
        $dir = New-BoabTestDirectory
        try {
            foreach ($case in @('empty.json', ''), @('other.json', '{"hello": 1}')) {
                $path = Join-Path $dir $case[0]
                [System.IO.File]::WriteAllText($path, $case[1])
                Invoke-ParityStep @('scan', 'kms', $path)
            }
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'imported host scans with SSH user keys' {
        $dir = New-BoabTestDirectory
        try {
            $root = Join-Path $dir 'root'
            [void][System.IO.Directory]::CreateDirectory((Join-Path $root 'root' '.ssh'))
            [void][System.IO.Directory]::CreateDirectory((Join-Path $root 'etc' 'ssh'))
            # Throwaway public keys; the private halves were never kept.
            $hostKey = Join-Path $root 'etc' 'ssh' 'ssh_host_ed25519_key.pub'
            [System.IO.File]::WriteAllText($hostKey, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPl1Ly+EiBrlSsTZcf2NEfVtTBh1RSB/m88xYf7eI2RT')
            [System.IO.File]::WriteAllText((Join-Path $root 'root' '.ssh' 'authorized_keys'), 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDMLr8+Er9ap4CTPH/tQpQzTUG1wblBmGQnz8HQR6hHWEtXVrhqD4qKOkjg7FZJXuIuO9huzbAK1XvNil3RWC48BAbLep68HZgJNSNc/GvMTn6+Bxl3FuMyHO68Y6bz4GU0wuFGt7INck0a/TQhEGc9dqyB3TuUoK6I12laSw5rXw==')
            $relay = Join-Path $dir 'relay'
            [void][System.IO.Directory]::CreateDirectory($relay)
            (Invoke-RustBoab -Argv @('--workspace', $relay, 'init')).ExitCode | Should -Be 0
            $scanHost = {
                param([string[]]$Extra)
                $before = Get-ScanFileSet -Ws $relay
                (Invoke-RustBoab -Argv (@('--workspace', $relay, 'scan', 'host', $root, '--host', 'bastion01') + $Extra)).ExitCode | Should -Be 0
                Join-Path $relay '.boab' 'scans' (Get-ScanFileSet -Ws $relay | Where-Object { $before -notcontains $_ })
            }
            $userKeys = {
                @(Get-Content -Raw (Join-Path $script:PsWs '.boab' 'inventory.json') | ConvertFrom-Json | Where-Object { $_.parameter_set.kind -ceq 'ssh_authorized_key' -and $_.parameter_set.host -ceq 'bastion01' }).Count
            }
            Invoke-ParityStep @('scan', 'import', (& $scanHost @()))
            & $userKeys | Should -Be 1
            foreach ($profile in 'asd-pqc', 'nist-ir-8547', 'nsa-pqc-2026') { Invoke-ParityStep @('check', '--guidance', $profile, '--format', 'json') }
            Invoke-ParityStep @('report', '--format', 'cbom', '-o', '{ws}/user-keys.cdx.json')
            Assert-ParityFile 'user-keys.cdx.json'
            # A scan that skips user keys keeps them, and still retires a removed host key.
            [System.IO.File]::Delete($hostKey)
            Invoke-ParityStep @('scan', 'import', (& $scanHost @('--skip-user-keys')))
            & $userKeys | Should -Be 1
            Assert-ParityFile '.boab/inventory.json'
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'help, version and usage errors' {
        Invoke-ParityStep @('--help')
        Invoke-ParityStep @('-V')
        Invoke-ParityStep @('system')
        Invoke-ParityStep @('system', 'show', '--help')
        Invoke-ParityStep @('system', 'list', '--help')
        Invoke-ParityStep @('plan', 'list', '--help')
        Invoke-ParityStep @('vendor', 'list', '--help')
        Invoke-ParityStep @('snapshot', 'list', '--help')
        Invoke-ParityStep @('scan', 'tls', '--help')
        Invoke-ParityStep @('report', '--help')
        Invoke-ParityStep @('push', '--help')
        # Nothing is sent: each of these is refused, or has no CBOM to send.
        Invoke-ParityStep @('push')
        Invoke-ParityStep @('push', '--url', 'http://example.com/in?key=s3cret')
        Invoke-ParityStep @('push', '--url', 'https://example.com:99999')
        Invoke-ParityStep @('push', '--url', 'https://example.com', '--header', 'bad name=x')
        Invoke-ParityStep @('push', '--url', 'https://example.com', '--header', 'Host=x')
        Invoke-ParityStep @('push', '--url', 'https://example.com', '--run-id', '')
        Invoke-ParityStep @('push', '--url', 'https://example.com', '--file', '{ws}/nothing.json')
        Invoke-ParityStep @('report', '--format', 'md', '--push', '--url', 'https://example.com')
        Invoke-ParityStep @('quickstart', '--help')
        Invoke-ParityStep @('check', '--help')
        Invoke-ParityStep @('status', '--help')
        Invoke-ParityStep @('inventory', 'list', '--help')
        Invoke-ParityStep @('inventory', 'edit', '--help')
        Invoke-ParityStep @('vendor', 'search', '--help')
        Invoke-ParityStep @('target', 'list', '--help')
        Invoke-ParityStep @('scan', 'run', '--help')
        Invoke-ParityStep @('scan', 'host', '--help')
        Invoke-ParityStep @('scan', '--help')
        Invoke-ParityStep @('target', 'add', '--help')
        Invoke-ParityStep @('plan', '--help')
        Invoke-ParityStep @('plan', 'show', '--help')
        Invoke-ParityStep @('plan', 'edit', '--help')
        Invoke-ParityStep @('help', 'vendor', 'add')
        Invoke-ParityStep @('frob')
        Invoke-ParityStep @('system', 'lst')
        Invoke-ParityStep @('system', 'add', '--nam', 'x')
        Invoke-ParityStep @('inventory', 'list', '--tier', '300')
        Invoke-ParityStep @('system', 'delete', 'not-a-uuid')
        Invoke-ParityStep @('--verbose', '--quiet', 'init')
    }
}
