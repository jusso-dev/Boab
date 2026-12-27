#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Ports of tests/end_to_end.rs, tests/plan_and_vendor.rs and tests/reports.rs.
# Scanners are replaced by stubs that replay scan JSON produced by the Rust
# binary (fixtures/scans), so these tests exercise everything downstream of the
# scanners: dedup, persistence, scoring, plans and reports.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-BoabTestModule
    Install-BoabScannerStub
    $script:CodebaseFixture = Join-Path $script:RepoRoot 'tests' 'fixtures' 'codebase'
    $script:CertFixture = Join-Path $script:RepoRoot 'tests' 'fixtures' 'certs'

    function script:Initialize-ScannedWorkspace {
        param([string]$Milestone)
        $tmp = New-BoabTestDirectory
        (Invoke-BoabTest --workspace $tmp init).ExitCode | Should -Be 0
        Add-BoabQueuedScan -Path (Get-BoabFixtureScan '01-codebase-fixtures.json')
        $r = Invoke-BoabTest --workspace $tmp scan codebase $script:CodebaseFixture
        $r.ExitCode | Should -Be 0
        if ($Milestone) {
            (Invoke-BoabTest --workspace $tmp plan generate --milestone $Milestone).ExitCode | Should -Be 0
        }
        $tmp
    }
}

AfterAll {
    Uninstall-BoabScannerStub
}

Describe 'end_to_end.rs' {
    It 'runs the full happy path' {
        $tmp = New-BoabTestDirectory
        (Invoke-BoabTest --workspace $tmp init).ExitCode | Should -Be 0
        (Invoke-BoabTest --workspace $tmp system add --name Payments --classification protected --criticality mission_critical --soci --lifetime-years 25).ExitCode | Should -Be 0

        Add-BoabQueuedScan -Path (Get-BoabFixtureScan '01-codebase-fixtures.json')
        $r = Invoke-BoabTest --workspace $tmp scan codebase $script:CodebaseFixture
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -Match '^scan [0-9a-f-]{36} complete: 55 findings, inventory 40 entries\n$'

        Add-BoabQueuedScan -Path (Get-BoabFixtureScan '02-certs-fixtures.json')
        $r = Invoke-BoabTest --workspace $tmp scan certs $script:CertFixture
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -Match '^cert scan [0-9a-f-]{36} complete: 1 findings, inventory 41 entries\n$'

        $r = Invoke-BoabTest --workspace $tmp plan generate --milestone 2028
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -Match '^plan [0-9a-f-]{36} generated for 2028: \d+ items\n$'

        foreach ($fmt in 'json', 'cbom', 'md') {
            (Invoke-BoabTest --workspace $tmp report --format $fmt).ExitCode | Should -Be 0
        }
        $reports = Join-Path $tmp '.boab' 'reports'
        Test-Path -LiteralPath (Join-Path $reports 'report.json') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $reports 'bom.cdx.json') -PathType Leaf | Should -BeTrue
        Test-Path -LiteralPath (Join-Path $reports 'readiness.md') -PathType Leaf | Should -BeTrue

        # Scans are persisted with findings linked to inventory assets.
        $scanFiles = @(Get-ChildItem -LiteralPath (Join-Path $tmp '.boab' 'scans') -Filter '*.json')
        $scanFiles.Count | Should -Be 2
        $inventoryIds = @((Get-Content -Raw (Join-Path $tmp '.boab' 'inventory.json') | ConvertFrom-Json) | ForEach-Object id)
        foreach ($f in $scanFiles) {
            $scan = Get-Content -Raw -LiteralPath $f.FullName | ConvertFrom-Json
            foreach ($finding in $scan.findings) { $inventoryIds | Should -Contain $finding.crypto_asset_id }
        }
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'does not duplicate inventory entries when the same scan is repeated' {
        $tmp = Initialize-ScannedWorkspace
        Add-BoabQueuedScan -Path (Get-BoabFixtureScan '01-codebase-fixtures.json')
        $r = Invoke-BoabTest --workspace $tmp scan codebase $script:CodebaseFixture
        $r.StdOut | Should -Match 'complete: 55 findings, inventory 40 entries'
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'saves the assets seen by each scan in a stable order' {
        $tmp = Initialize-ScannedWorkspace
        $state = Get-Content -Raw (Join-Path $tmp '.boab' 'observations.json') | ConvertFrom-Json -AsHashtable
        $members = [string[]]@(@($state['sources'].get_Values())[0]['members'])
        $members.Length | Should -BeGreaterThan 20
        $sorted = [string[]]$members.Clone()
        [Array]::Sort($sorted, [StringComparer]::Ordinal)
        ($members -join ',') | Should -BeExactly ($sorted -join ',')
    }

    It 'passes CLI options through to the scanners' {
        $tmp = New-BoabTestDirectory
        Invoke-BoabTest --workspace $tmp init | Out-Null
        Add-BoabQueuedScan -Path (Get-BoabFixtureScan '01-codebase-fixtures.json')
        (Invoke-BoabTest --workspace $tmp scan codebase ./src --include '*.go' --include '*.rs' --exclude vendor --name my-scan).ExitCode | Should -Be 0
        $call = InModuleScope Boab { $script:BoabTestScannerCalls[$script:BoabTestScannerCalls.Count - 1] }
        $call.Scanner | Should -Be 'codebase'
        $call.Bound.Path | Should -BeExactly './src'
        @($call.Bound.Include) | Should -Be @('*.go', '*.rs')
        @($call.Bound.Exclude) | Should -Be @('vendor')
        $call.Bound.Name | Should -BeExactly 'my-scan'
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'runs TLS scans per target and reports the inventory size' {
        $tmp = New-BoabTestDirectory
        Invoke-BoabTest --workspace $tmp init | Out-Null
        $targets = Join-Path $tmp 'targets.txt'
        Set-Content -LiteralPath $targets -Value "# comment`n`nb.example:443`n" -NoNewline
        Add-BoabQueuedScan -Path (Get-BoabFixtureScan '02-certs-fixtures.json'), (Get-BoabFixtureScan '04-certs-demo.json')
        $r = Invoke-BoabTest --workspace $tmp scan tls a.example:443 --targets-file $targets --timeout-seconds 3
        $r.ExitCode | Should -Be 0
        $lines = $r.StdOut.TrimEnd("`n").Split("`n")
        $lines.Count | Should -Be 3
        $lines[0] | Should -Match '^tls scan [0-9a-f-]{36} target=\S+ status=Completed findings=1$'
        $lines[1] | Should -Match '^tls scan [0-9a-f-]{36} target=\S+ status=Completed findings=5$'
        $lines[2] | Should -BeExactly 'inventory now has 6 entries'
        $call = InModuleScope Boab { $script:BoabTestScannerCalls[$script:BoabTestScannerCalls.Count - 1] }
        @($call.Bound.Targets) | Should -Be @('a.example:443', 'b.example:443')
        $call.Bound.TimeoutSeconds | Should -Be 3
        [bool]$call.Bound.AirGapped | Should -BeTrue
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }
}

Describe 'plan_and_vendor.rs' {
    It 'plan generate 2028 contains only tier 1 and 2 items' {
        $tmp = Initialize-ScannedWorkspace -Milestone 2028
        $plans = @(Get-ChildItem -LiteralPath (Join-Path $tmp '.boab' 'plans') -Filter '*.json')
        $plans.Count | Should -Be 1
        $plan = Get-Content -Raw -LiteralPath $plans[0].FullName | ConvertFrom-Json
        $plan.milestone | Should -BeExactly 'y2028'
        foreach ($item in $plan.items) { $item.triage_tier | Should -BeLessOrEqual 2 }
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'plan generate 2030 includes lower tiers and appears in plan list' {
        $tmp = Initialize-ScannedWorkspace -Milestone 2030
        $r = Invoke-BoabTest --workspace $tmp plan list
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -Match '2030'
        $r.StdOut | Should -Match 'PQC transition plan 2030'
        $plan = Get-BoabPlan -Workspace $tmp
        @($plan.items | Where-Object { $_.triage_tier -ge 3 }).Count | Should -BeGreaterThan 0
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'plan items are ordered by priority desc, migration difficulty asc, then name' {
        $tmp = Initialize-ScannedWorkspace -Milestone 2030
        $plan = Get-BoabPlan -Workspace $tmp
        $inv = @{}
        foreach ($a in (Get-BoabInventory -Workspace $tmp)) { $inv[$a.id] = $a }
        $items = @($plan.items)
        for ($i = 1; $i -lt $items.Count; $i++) {
            $prev = $items[$i - 1]; $cur = $items[$i]
            [double]$prev.priority | Should -BeGreaterOrEqual ([double]$cur.priority)
            if ([double]$prev.priority -eq [double]$cur.priority) {
                $pm = $inv[$prev.crypto_asset_id].RiskScore.migration_difficulty
                $cm = $inv[$cur.crypto_asset_id].RiskScore.migration_difficulty
                $pm | Should -BeLessOrEqual $cm
                if ($pm -eq $cm) { [string]::CompareOrdinal($prev.asset_name, $cur.asset_name) | Should -BeLessOrEqual 0 }
            }
        }
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'plan regenerate preserves user edits' {
        $tmp = Initialize-ScannedWorkspace -Milestone 2030
        $planFile = @(Get-ChildItem -LiteralPath (Join-Path $tmp '.boab' 'plans') -Filter '*.json')[0].FullName
        $plan = InModuleScope Boab -Parameters @{ P = $planFile } { param($P) ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText($P)) }
        $planId = $plan.id
        $plan.items[0].assignee = 'payments-team'
        $plan.items[0].notes = 'Owned by Sue'
        $plan.items[0].target_action = 'Custom action'
        $plan.items[0].status = 'in_progress'
        [System.IO.File]::WriteAllText($planFile, (ConvertTo-BoabJson -InputObject $plan))

        $r = Invoke-BoabTest --workspace $tmp plan regenerate $planId
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -Match "^plan $planId regenerated: \d+ items \(user edits preserved\)\n$"
        $updated = Get-Content -Raw -LiteralPath $planFile | ConvertFrom-Json
        $first = $updated.items[0]
        $first.assignee | Should -BeExactly 'payments-team'
        $first.notes | Should -BeExactly 'Owned by Sue'
        $first.target_action | Should -BeExactly 'Custom action'
        $first.status | Should -BeExactly 'in_progress'
        $updated.id | Should -BeExactly $planId
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'plan show prints the stored plan JSON' {
        $tmp = Initialize-ScannedWorkspace -Milestone 2028
        $planFile = @(Get-ChildItem -LiteralPath (Join-Path $tmp '.boab' 'plans') -Filter '*.json')[0]
        $r = Invoke-BoabTest --workspace $tmp plan show $planFile.BaseName
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -BeExactly ([System.IO.File]::ReadAllText($planFile.FullName) + "`n")
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'vendor list shows bundled entries' {
        $tmp = New-BoabTestDirectory
        Invoke-BoabTest --workspace $tmp init | Out-Null
        $r = Invoke-BoabTest --workspace $tmp vendor list
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -Match 'Microsoft'
        $r.StdOut | Should -Match '│ VENDOR'
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'vendor override takes precedence' {
        $tmp = New-BoabTestDirectory
        Invoke-BoabTest --workspace $tmp init | Out-Null
        $r = Invoke-BoabTest --workspace $tmp vendor add --vendor Microsoft --product Azure --pqc-status resistant --target-date 2026-Q4
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -BeExactly "vendor override saved`n"
        $r = Invoke-BoabTest --workspace $tmp vendor search Azure
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -Match 'resistant'
        $r.StdOut | Should -Match '2026-Q4'
        $azure = @(Get-BoabVendor -Search azure -Workspace $tmp)
        $azure.Count | Should -Be 1
        $azure[0].pqc_status | Should -BeExactly 'resistant'
        $azure[0].last_verified_at | Should -Match '^\d{4}-\d{2}-\d{2}T'
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }
}

Describe 'reports.rs' {
    BeforeAll {
        $script:ReportWs = Initialize-ScannedWorkspace -Milestone 2030
    }
    AfterAll {
        Remove-Item -LiteralPath $script:ReportWs -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'JSON report round-trips' {
        $out = Join-Path $script:ReportWs 'report.json'
        $r = Invoke-BoabTest --workspace $script:ReportWs report --format json -o $out
        $r.ExitCode | Should -Be 0
        $r.StdOut | Should -BeExactly "wrote json report to $out`n"
        $text = [System.IO.File]::ReadAllText($out)
        $text.EndsWith("`n") | Should -BeFalse
        $v = $text | ConvertFrom-Json
        $v.metadata.tool | Should -BeExactly 'boab'
        $v.metadata.version | Should -BeExactly '0.1.0'
        @($v.inventory).Count | Should -BeGreaterThan 5
        @($v.vendor_registry.entries).Count | Should -BeGreaterOrEqual 20
        $v.inventory[0].risk_score | Should -Not -BeNullOrEmpty
        $v.inventory[0].snapshot_key | Should -Not -BeNullOrEmpty
        $v.vendor_coverage.total | Should -Be @($v.vendor_registry.entries).Count
    }

    It 'CBOM validates against the CycloneDX 1.6 subset schema' {
        $out = Join-Path $script:ReportWs 'bom.cdx.json'
        (Invoke-BoabTest --workspace $script:ReportWs report --format cbom -o $out).ExitCode | Should -Be 0
        $bom = [System.IO.File]::ReadAllText($out)
        $obj = $bom | ConvertFrom-Json
        $obj.bomFormat | Should -BeExactly 'CycloneDX'
        $obj.specVersion | Should -BeExactly '1.6'
        $obj.serialNumber | Should -Match '^urn:uuid:[0-9a-f-]{36}$'
        $schemaText = [System.IO.File]::ReadAllText((Join-Path $script:RepoRoot 'tests' 'fixtures' 'cyclonedx-1.6.schema.json'))
        $schemaText = $schemaText -replace '"\$schema":\s*"[^"]*",', '' -replace '"\$id":\s*"[^"]*",', ''
        $errs = $null
        $valid = Test-Json -Json $bom -Schema $schemaText -ErrorAction SilentlyContinue -ErrorVariable errs
        $valid | Should -BeTrue -Because (($errs | ForEach-Object { $_.ToString() }) -join '; ')
    }

    It 'Markdown report contains the executive summary' {
        $out = Join-Path $script:ReportWs 'readiness.md'
        (Invoke-BoabTest --workspace $script:ReportWs report --format md -o $out).ExitCode | Should -Be 0
        $md = [System.IO.File]::ReadAllText($out)
        $md | Should -Match '# Boab PQC Readiness Report'
        $md | Should -Match 'Executive summary'
        $md | Should -Match 'ASD LATICE phase status'
        $md | Should -Match 'Methodology'
        $md.EndsWith("Generated by Boab 0.1.0.`n") | Should -BeTrue
    }

    It 'HTML report is a self-contained page' {
        $out = Join-Path $script:ReportWs 'readiness.html'
        (Invoke-BoabTest --workspace $script:ReportWs report --format html -o $out).ExitCode | Should -Be 0
        $html = [System.IO.File]::ReadAllText($out)
        $html.StartsWith("<!DOCTYPE html>`n") | Should -BeTrue
        $html.EndsWith("</html>`n") | Should -BeTrue
        foreach ($section in 'Overall posture', 'Recommended actions', 'ASD transition milestones', 'Highest-priority assets', 'Vendor PQC dependencies', 'Methodology') {
            $html | Should -Match ([regex]::Escape($section))
        }
        $html | Should -Match ([regex]::Escape("default-src 'none'"))
        $html | Should -Not -Match '<link|src="http|url\(|@import'
    }

    It 'HTML report carries the highest system classification as its protective marking' {
        $ws = New-BoabTestDirectory
        (Invoke-BoabTest --workspace $ws init).ExitCode | Should -Be 0
        $out = Join-Path $ws 'readiness.html'
        (Invoke-BoabTest --workspace $ws report --format html -o $out).ExitCode | Should -Be 0
        [System.IO.File]::ReadAllText($out) | Should -Not -Match 'class="marking"'
        (Invoke-BoabTest --workspace $ws system add --name A --classification official --criticality low).ExitCode | Should -Be 0
        (Invoke-BoabTest --workspace $ws system add --name B --classification official_sensitive --criticality low).ExitCode | Should -Be 0
        (Invoke-BoabTest --workspace $ws report --format html -o $out).ExitCode | Should -Be 0
        $html = [System.IO.File]::ReadAllText($out)
        ([regex]::Matches($html, '<div class="marking">OFFICIAL: Sensitive</div>')).Count | Should -Be 2
        $html | Should -Match ([regex]::Escape('@top-center{content:"OFFICIAL: Sensitive"}'))
        $html | Should -Match ([regex]::Escape('counter(pages)'))
    }

    It 'protective marking is the highest classification in any order (<Expected>)' -ForEach @(
        @{ Levels = @('unofficial'); Expected = 'UNOFFICIAL' }
        @{ Levels = @('unofficial', 'official'); Expected = 'OFFICIAL' }
        @{ Levels = @('official_sensitive', 'official'); Expected = 'OFFICIAL: Sensitive' }
        @{ Levels = @('official', 'protected', 'official_sensitive'); Expected = 'PROTECTED' }
        @{ Levels = @('secret', 'protected', 'unofficial'); Expected = 'SECRET' }
        @{ Levels = @('protected', 'top_secret', 'secret'); Expected = 'TOP SECRET' }
        @{ Levels = @('top_secret', 'unofficial'); Expected = 'TOP SECRET' }
    ) {
        InModuleScope Boab -Parameters @{ Levels = $Levels; Expected = $Expected } {
            param($Levels, $Expected)
            $systems = @($Levels | ForEach-Object { @{ classification = $_ } })
            Get-BoabHtmlProtectiveMarking -Systems $systems | Should -BeExactly $Expected
            Get-BoabHtmlProtectiveMarking -Systems @() | Should -BeNullOrEmpty
        }
    }

    It 'writes reports under a culture with linguistic string matching (th-TH)' {
        $saved = [System.Globalization.CultureInfo]::CurrentCulture
        try {
            [System.Globalization.CultureInfo]::CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('th-TH')
            foreach ($fmt in 'html', 'md', 'json') {
                (Invoke-BoabTest --workspace $script:ReportWs report --format $fmt -o (Join-Path $script:ReportWs "thai.$fmt")).ExitCode | Should -Be 0 -Because $fmt
            }
        }
        finally { [System.Globalization.CultureInfo]::CurrentCulture = $saved }
    }

    It 'Export-BoabReport writes readiness.html by default' {
        $f = Export-BoabReport -Format html -Workspace $script:ReportWs
        $f.Name | Should -BeExactly 'readiness.html'
    }

    It 'gives the browser the report to print as a PDF' -Skip:$IsWindows {
        # Without an address Chrome prints its new tab page, which looks like success.
        $tmp = Initialize-ScannedWorkspace
        $browser = Join-Path $tmp 'browser'
        $seen = Join-Path $tmp 'seen.html'
        $script = @(
            '#!/bin/sh'
            'for a in "$@"; do case "$a" in --print-to-pdf=*) out="${a#*=}" ;; file://*) page="${a#file://}" ;; esac; done'
            ('cp "$page" "{0}"' -f $seen)
            'printf "%%PDF-1.4\n0123456789\n%%%%EOF\n" > "$out"'
        )
        [System.IO.File]::WriteAllText($browser, ($script -join "`n") + "`n")
        chmod +x $browser
        $pdf = Join-Path $tmp 'out.pdf'
        $r = Invoke-BoabTest --workspace $tmp report --format pdf --title 'Payments' --browser $browser -o $pdf
        $r.ExitCode | Should -Be 0 -Because $r.StdErr
        [System.IO.File]::Exists($pdf) | Should -BeTrue
        [System.IO.File]::ReadAllText($seen) | Should -Match 'Post-Quantum Cryptography Readiness Report'
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }

    It 'rejects an invalid format' {
        $r = Invoke-BoabTest --workspace $script:ReportWs report --format xml
        $r.ExitCode | Should -Be 1
        $r.StdErr | Should -Match 'unknown report format'
    }

    It 'Export-BoabReport writes to the reports directory by default' {
        $f = Export-BoabReport -Format md -Workspace $script:ReportWs
        $f.Name | Should -BeExactly 'readiness.md'
        $f.Directory.Name | Should -BeExactly 'reports'
    }
}

Describe 'Public cmdlets' {
    It 'support the core workflow without Invoke-Boab' {
        $tmp = New-BoabTestDirectory
        $ws = Initialize-BoabWorkspace -Path $tmp
        $ws.Existed | Should -BeFalse
        (Initialize-BoabWorkspace -Path $tmp).Existed | Should -BeTrue
        $sys = Add-BoabSystem -Name Payments -Classification protected -Criticality mission_critical -Soci -LifetimeYears 25 -Workspace $tmp
        $sys.id | Should -Match '^[0-9a-f-]{36}$'
        Set-BoabSystem -SystemId $sys.id -Criticality essential -Workspace $tmp | Out-Null
        (Get-BoabSystem -Workspace $tmp).criticality | Should -BeExactly 'essential'
        $imported = Import-BoabScan -Path (Get-BoabFixtureScan '03-codebase-demo.json') -ResetAssetLinks -Workspace $tmp
        $imported.FindingCount | Should -Be 12
        @(Get-BoabInventory -Workspace $tmp).Count | Should -Be $imported.InventoryCount
        @(Get-BoabInventory -Workspace $tmp -PqcStatus vulnerable) | ForEach-Object { $_.pqc_status | Should -BeExactly 'vulnerable' }
        $plan = New-BoabPlan -Milestone 2030 -Workspace $tmp
        $plan.name | Should -BeExactly 'PQC transition plan 2030'
        (Update-BoabPlan -PlanId $plan.id -Workspace $tmp).id | Should -BeExactly $plan.id
        Set-BoabConfig -Key scanner.air_gapped -Value false -Workspace $tmp
        Get-BoabConfig -Key scanner.air_gapped -Workspace $tmp | Should -BeExactly 'false'
        Add-BoabVendor -Vendor Acme -Product Widget -PqcStatus hybrid -Workspace $tmp | Out-Null
        (Get-BoabVendor -Search widget -Workspace $tmp).pqc_status | Should -BeExactly 'hybrid'
        Remove-BoabSystem -SystemId $sys.id -Workspace $tmp -Confirm:$false
        @(Get-BoabSystem -Workspace $tmp).Count | Should -Be 0
        Remove-Item -LiteralPath $tmp -Recurse -Force
    }
}

Describe 'status and unported commands' {
    It 'renders status in text, json, and md and enforces --fail-on' {
        $ws = Initialize-ScannedWorkspace -Milestone 2030
        try {
            $txt = Invoke-BoabTest --workspace $ws status
            $txt.ExitCode | Should -Be 0
            $txt.StdOut | Should -Match 'Posture:\s+CRITICAL'
            $txt.StdOut | Should -Match 'Next steps:'

            $js = Invoke-BoabTest --workspace $ws status --format json
            $js.ExitCode | Should -Be 0
            $obj = $js.StdOut | ConvertFrom-Json
            $obj.summary.posture | Should -BeExactly 'critical'
            $obj.summary.total_assets | Should -BeGreaterThan 0

            $md = Invoke-BoabTest --workspace $ws status --format md
            $md.ExitCode | Should -Be 0
            $md.StdOut | Should -Match '## Boab PQC Readiness Status'

            $gate = Invoke-BoabTest --workspace $ws status --fail-on critical
            $gate.ExitCode | Should -Be 1
            $gate.StdErr | Should -Match "meets or exceeds --fail-on 'critical'"

            # End-to-end quickstart on a fresh workspace creates workspace, system, targets, baseline snapshot, reports, and check output
            $qsWs = New-BoabTestDirectory
            try {
                Add-BoabQueuedScan -Path (Join-Path $script:RepoRoot 'powershell' 'tests' 'fixtures' 'scans' '04-certs-demo.json')
                Add-BoabQueuedScan -Path (Join-Path $script:RepoRoot 'powershell' 'tests' 'fixtures' 'scans' '03-codebase-demo.json')
                $qs = Invoke-BoabTest --workspace $qsWs quickstart (Join-Path $script:RepoRoot 'examples' 'quickstart') --system 'Payments' --classification protected --criticality mission_critical --soci --guidance asd-pqc
                $qs.ExitCode | Should -Be 0
                $qs.StdOut | Should -Match '\[1/4\] workspace initialised'
                $qs.StdOut | Should -Match '\[2/4\] added system Payments \(mission_critical,'
                $qs.StdOut | Should -Match '\[3/4\] saved 2 target\(s\)'
                $qs.StdOut | Should -Match "saved snapshot 'baseline'"
                $qs.StdOut | Should -Match '\[4/4\] ASD post-quantum cryptography readiness check'
                Test-Path -LiteralPath (Join-Path $qsWs '.boab' 'reports' 'readiness.html') | Should -BeTrue
                Test-Path -LiteralPath (Join-Path $qsWs '.boab' 'snapshots' 'baseline.json') | Should -BeTrue
            }
            finally {
                Remove-Item -LiteralPath $qsWs -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        finally {
            Remove-Item -LiteralPath $ws -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'adds, lists (table/json/csv), updates, and removes saved scan targets' {
        $ws = Initialize-ScannedWorkspace -Milestone 2030
        try {
            $empty = Invoke-BoabTest --workspace $ws target list
            $empty.ExitCode | Should -Be 0
            $empty.StdOut | Should -Match '\(no scan targets configured\)'

            $addCode = Invoke-BoabTest --workspace $ws target add --name app --kind codebase --value ./src --system Payments --exclude fixtures
            $addCode.ExitCode | Should -Be 0
            $addCode.StdOut | Should -Match "added target 'app'"

            $addTls = Invoke-BoabTest --workspace $ws target add --name edge --kind tls --value api.example.com:443 --value web.example.com:443 --timeout-seconds 15
            $addTls.ExitCode | Should -Be 0
            $addTls.StdOut | Should -Match "added target 'edge'"

            $listJson = Invoke-BoabTest --workspace $ws target list --format json
            $listJson.ExitCode | Should -Be 0
            $arr = $listJson.StdOut | ConvertFrom-Json
            $arr.Count | Should -Be 2
            $arr[1].endpoints.Count | Should -Be 2
            $arr[1].timeout_seconds | Should -Be 15

            $listCsv = Invoke-BoabTest --workspace $ws target list --format csv
            $listCsv.ExitCode | Should -Be 0
            $listCsv.StdOut | Should -Match '^name,kind,target,system'
            $listCsv.StdOut | Should -Match 'app,codebase,\./src,Payments'

            $upd = Invoke-BoabTest --workspace $ws target add --name APP --kind codebase --value ./backend
            $upd.ExitCode | Should -Be 0
            $upd.StdOut | Should -Match "updated target 'APP'"

            $rm = Invoke-BoabTest --workspace $ws target remove edge
            $rm.ExitCode | Should -Be 0
            $rm.StdOut | Should -Match "removed target 'edge'"

            $rmMissing = Invoke-BoabTest --workspace $ws target remove nope
            $rmMissing.ExitCode | Should -Be 1
            $rmMissing.StdErr | Should -Match "no scan target named 'nope'"
        }
        finally {
            Remove-Item -LiteralPath $ws -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'runs PQC guidance checks across asd-pqc, nist-ir-8547, and nsa-pqc-2026 with --system and --fail-on' {
        $ws = Initialize-ScannedWorkspace -Milestone 2030
        try {
            $asd = Invoke-BoabTest --workspace $ws check --guidance asd-pqc --format json
            $asd.ExitCode | Should -Be 0
            $asdObj = $asd.StdOut | ConvertFrom-Json
            $asdObj.guidance | Should -BeExactly 'asd-pqc'
            $asdItems = @($asdObj.actions | ForEach-Object { $_.items })
            $asdItems.Count | Should -BeGreaterThan 0
            ($asdItems[0].controls -join ',') | Should -Match 'ISM-'

            $nist = Invoke-BoabTest --workspace $ws check --guidance nist-ir-8547 --format md
            $nist.ExitCode | Should -Be 0
            $nist.StdOut | Should -Match 'NIST IR 8547'
            $nist.StdOut | Should -Match '\| Controls \|'

            $nsa = Invoke-BoabTest --workspace $ws check --guidance nsa-pqc-2026 --fail-on high
            $nsa.ExitCode | Should -Be 1
            $nsa.StdOut | Should -Match 'NSA post-quantum immediate actions check'

            $sysAdd = Invoke-BoabTest --workspace $ws system add --name 'Core Payments' --classification protected --criticality mission_critical
            $sysAdd.ExitCode | Should -Be 0
            $inv = (Invoke-BoabTest --workspace $ws inventory list --format json).StdOut | ConvertFrom-Json
            $firstId = $inv[0].asset.id
            (Invoke-BoabTest --workspace $ws inventory edit $firstId --system 'Core Payments').ExitCode | Should -Be 0

            $scoped = Invoke-BoabTest --workspace $ws check --guidance asd-pqc --system 'Core Payments' --format json
            $scoped.ExitCode | Should -Be 0
            $scopedObj = $scoped.StdOut | ConvertFrom-Json
            $scopedObj.system | Should -BeExactly 'Core Payments'
            ($scopedObj.totals.high + $scopedObj.totals.medium + $scopedObj.totals.low + $scopedObj.totals.ok + $scopedObj.accepted + $scopedObj.not_in_scope) | Should -Be 1

            $mdOut = Join-Path $ws 'asd-check.md'
            $wrote = Invoke-BoabTest --workspace $ws check --guidance asd-pqc --format md -o $mdOut
            $wrote.ExitCode | Should -Be 0
            Test-Path -LiteralPath $mdOut | Should -BeTrue
            [System.IO.File]::ReadAllText($mdOut) | Should -Match 'ISM-'

            $badProf = Invoke-BoabTest --workspace $ws check --guidance bogus
            $badProf.ExitCode | Should -Be 1
            $badProf.StdErr | Should -Match 'unknown guidance profile'

            $badSev = Invoke-BoabTest --workspace $ws check --fail-on nope
            $badSev.ExitCode | Should -Be 1
            $badSev.StdErr | Should -Match 'unknown severity'
        }
        finally {
            Remove-Item -LiteralPath $ws -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'saves, lists, verifies snapshots and diffs against baselines and native reports' {
        $ws = Initialize-ScannedWorkspace -Milestone 2030
        try {
            $bad = Invoke-BoabTest --workspace $ws snapshot save '../escape'
            $bad.ExitCode | Should -Be 1
            $bad.StdErr | Should -Match 'snapshot label'

            $save = Invoke-BoabTest --workspace $ws snapshot save baseline
            $save.ExitCode | Should -Be 0
            $save.StdOut | Should -Match "saved snapshot 'baseline'"

            $listCsv = Invoke-BoabTest --workspace $ws snapshot list --format csv
            $listCsv.ExitCode | Should -Be 0
            $listCsv.StdOut | Should -Match '^label,created_at,total_assets,vulnerable,tier1,classically_broken,posture,integrity_ok,content_sha256'
            $listCsv.StdOut | Should -Match 'baseline,.*,true,'

            $listJson = Invoke-BoabTest --workspace $ws snapshot list --format json
            $listJson.ExitCode | Should -Be 0
            ($listJson.StdOut | ConvertFrom-Json)[0].integrity_ok | Should -BeTrue

            $ver = Invoke-BoabTest --workspace $ws snapshot verify baseline
            $ver.ExitCode | Should -Be 0
            $ver.StdOut | Should -Match "snapshot 'baseline' integrity OK"

            # Diff against unchanged live workspace
            $d0 = Invoke-BoabTest --workspace $ws diff baseline --format json
            $d0.ExitCode | Should -Be 0
            $d0Obj = $d0.StdOut | ConvertFrom-Json
            $d0Obj.regression_count | Should -Be 0
            $d0Obj.added.Count | Should -Be 0

            # Diff against native JSON report
            $repOut = Join-Path $ws 'report.json'
            (Invoke-BoabTest --workspace $ws report --format json -o $repOut).ExitCode | Should -Be 0
            $dRep = Invoke-BoabTest --workspace $ws diff $repOut --format md
            $dRep.ExitCode | Should -Be 0
            $dRep.StdOut | Should -Match '## Boab PQC Diff:'

            # Tampering with snapshot fails verify cleanly with exit 1
            $snapFile = Join-Path $ws '.boab' 'snapshots' 'baseline.json'
            $raw = [System.IO.File]::ReadAllText($snapFile)
            [System.IO.File]::WriteAllText($snapFile, $raw.Replace('"posture": "critical"', '"posture": "low"'))
            $tampered = Invoke-BoabTest --workspace $ws snapshot verify baseline
            $tampered.ExitCode | Should -Be 1
            $tampered.StdErr | Should -Match 'integrity check FAILED'
        }
        finally {
            Remove-Item -LiteralPath $ws -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'canonical paths resolve forward slashes, dot segments and symlinks on every platform' {
        $dir = New-BoabTestDirectory
        try {
            [void][System.IO.Directory]::CreateDirectory((Join-Path $dir 'real' 'sub'))
            [System.IO.File]::WriteAllText((Join-Path $dir 'real' 'boab.toml'), '')
            $canonical = { param($P) Resolve-BoabCanonicalPath -Path $P }
            $expected = InModuleScope Boab -Parameters @{ P = (Join-Path $dir 'real' 'boab.toml') } $canonical
            InModuleScope Boab -Parameters @{ P = "$dir/real/./sub/../boab.toml" } $canonical | Should -BeExactly $expected
            if (-not $IsWindows) {
                # Creating symlinks on Windows needs elevation or developer mode.
                [void][System.IO.Directory]::CreateSymbolicLink((Join-Path $dir 'link'), (Join-Path $dir 'real'))
                InModuleScope Boab -Parameters @{ P = "$dir/link/boab.toml" } $canonical | Should -BeExactly $expected
            }
        }
        finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    }

    It 'executes declarative targets with scan run (--dry-run, --target, --snapshot, --report), scan import, and --system' {
        $ws = New-BoabTestDirectory
        try {
            (Invoke-BoabTest --workspace $ws init).ExitCode | Should -Be 0
            (Invoke-BoabTest --workspace $ws system add --name 'Quickstart API' --classification protected --criticality essential).ExitCode | Should -Be 0

            $qsManifest = Join-Path $script:RepoRoot 'examples' 'quickstart' 'boab.toml'

            # Dry run reports valid targets and planned actions without writing scans
            $dry = Invoke-BoabTest --workspace $ws scan run --file $qsManifest --dry-run --snapshot baseline --report
            $dry.ExitCode | Should -Be 0
            $dry.StdOut | Should -Match '\[ok\] quickstart-app \(codebase\):'
            $dry.StdOut | Should -Match '\[ok\] quickstart-certs \(certs\):'
            $dry.StdOut | Should -Match "\[plan\] would save snapshot 'baseline'"
            $dry.StdOut | Should -Match 'dry run summary: 2 valid, 0 invalid, 0 network target\(s\)'

            # Execute single target with --target, --snapshot, and --report
            Add-BoabQueuedScan -Path (Join-Path $script:RepoRoot 'powershell' 'tests' 'fixtures' 'scans' '03-codebase-demo.json')
            $runOne = Invoke-BoabTest --workspace $ws scan run --file $qsManifest --target quickstart-app --snapshot baseline --report
            $runOne.ExitCode | Should -Be 0
            $runOne.StdOut | Should -Match '\[ok\] quickstart-app \(codebase\):'
            $runOne.StdOut | Should -Match 'run complete: 1 succeeded, 0 failed'
            $runOne.StdOut | Should -Match "saved snapshot 'baseline'"
            $runOne.StdOut | Should -Match 'wrote json, cbom, sarif, md and html reports'
            Test-Path -LiteralPath (Join-Path $ws '.boab' 'reports' 'boab.sarif.json') | Should -BeTrue
            Test-Path -LiteralPath (Join-Path $ws '.boab' 'run-failures.json') | Should -BeTrue

            # Every asset promoted by quickstart-app should be linked to Quickstart API
            $inv = (Invoke-BoabTest --workspace $ws inventory list --system 'Quickstart API' --format json).StdOut | ConvertFrom-Json
            $inv.Count | Should -BeGreaterThan 0

            # Missing target in manifest fails cleanly
            $missing = Invoke-BoabTest --workspace $ws scan run --file $qsManifest --target nope
            $missing.ExitCode | Should -Be 1
            $missing.StdErr | Should -Match "no target named 'nope'"

            # Add a broken local target so scan run records a failure, then verify target remove clears run-failures.json
            (Invoke-BoabTest --workspace $ws target add --name 'broken' --kind codebase --value './does-not-exist' --system 'NoSuchSys').ExitCode | Should -Be 0
            $failRun = Invoke-BoabTest --workspace $ws scan run
            $failRun.ExitCode | Should -Be 1
            $failRun.StdErr | Should -Match "target 'broken' failed:"
            (Invoke-BoabTest --workspace $ws target remove broken).ExitCode | Should -Be 0
            $rfJson = [System.IO.File]::ReadAllText((Join-Path $ws '.boab' 'run-failures.json')) | ConvertFrom-Json
            @($rfJson.PSObject.Properties | Where-Object { $_.Name -like '*"broken"*' }).Count | Should -Be 0

            # scan import promotes a standalone scan record and links it with --system
            $ws2 = New-BoabTestDirectory
            try {
                (Invoke-BoabTest --workspace $ws2 init).ExitCode | Should -Be 0
                (Invoke-BoabTest --workspace $ws2 system add --name 'Imported Sys' --classification official --criticality standard).ExitCode | Should -Be 0
                $imp = Invoke-BoabTest --workspace $ws2 scan import (Join-Path $script:RepoRoot 'powershell' 'tests' 'fixtures' 'scans' '04-certs-demo.json') --system 'Imported Sys'
                $imp.ExitCode | Should -Be 0
                $imp.StdOut | Should -Match '^imported 1 scan\(s\):'
                $impInv = (Invoke-BoabTest --workspace $ws2 inventory list --system 'Imported Sys' --format json).StdOut | ConvertFrom-Json
                $impInv.Count | Should -BeGreaterThan 0
            }
            finally {
                Remove-Item -LiteralPath $ws2 -Recurse -Force -ErrorAction SilentlyContinue
            }
        }
        finally {
            Remove-Item -LiteralPath $ws -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}
