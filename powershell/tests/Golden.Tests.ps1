#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

# Byte-level parity against outputs produced by the Rust implementation:
#  1. fixtures/golden/workspace - built by powershell/tools/golden-gen (Rust library)
#     from the scan JSON in fixtures/scans.
#  2. examples/demo - the committed demo run (reports/*.json|md|html and inventory.txt).
# UUIDs and timestamps are normalised before comparing; everything else must match.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-BoabTestModule
    $script:GoldenWs = Join-Path $PSScriptRoot 'fixtures' 'golden' 'workspace'
    $script:DemoDir = Join-Path $script:RepoRoot 'examples' 'demo'

    function script:Assert-SameNormalized {
        param([string]$Expected, [string]$Actual, [string]$Label, [switch]$Table)
        $e = ConvertTo-NormalizedText -Text $Expected -Table:$Table
        $a = ConvertTo-NormalizedText -Text $Actual -Table:$Table
        if ($a -cne $e) {
            $el = $e.Split("`n"); $al = $a.Split("`n")
            $n = [math]::Max($el.Count, $al.Count)
            for ($i = 0; $i -lt $n; $i++) {
                $x = if ($i -lt $el.Count) { $el[$i] } else { '<eof>' }
                $y = if ($i -lt $al.Count) { $al[$i] } else { '<eof>' }
                if ($x -cne $y) { throw "$Label differs at line $($i + 1):`n  expected: $x`n  actual:   $y" }
            }
        }
    }
}

Describe 'Golden workspace built by the Rust library' {
    BeforeAll {
        $script:Ws = New-BoabTestDirectory
        Initialize-BoabWorkspace -Path $script:Ws | Out-Null
        Copy-Item -LiteralPath (Join-Path $script:GoldenWs 'systems.json') -Destination (Join-Path $script:Ws '.boab' 'systems.json') -Force
        $scanFiles = Get-BoabFixtureScan
        InModuleScope Boab -Parameters @{ Root = $script:Ws; Scans = $scanFiles } {
            param($Root, $Scans)
            $ws = Open-BoabWorkspace -Root $Root
            foreach ($file in $Scans) {
                $scan = Read-BoabJsonFile -Path $file -Converter 'ConvertTo-BoabScanFromJson'
                foreach ($f in $scan.findings) { $f.crypto_asset_id = $null }
                [void](Invoke-BoabPromotion -Workspace $ws -Scan $scan)
                Save-BoabStoredScan -Workspace $ws -Scan $scan
            }
            # Same edits as golden-gen's workspace() function.
            $systems = Get-BoabStoredSystem -Workspace $ws
            $inv = Get-BoabStoredInventory -Workspace $ws
            $inv[0].system_id = $systems[0].id
            $inv[1].data_classification = 'secret'
            $inv[2].data_retention_horizon_year = [long]2060
            $inv[3].system_id = $systems[1].id
            $inv[4].data_retention_horizon_year = [long]2020
            $inv[5].migration_difficulty = 'hardware_locked'
            $inv[6].notes = 'Owned by | payments'
            Save-BoabStoredInventory -Workspace $ws -Inventory $inv

            [void](Add-BoabVendorOverrideEntry -Workspace $ws -Vendor 'Microsoft' -Product 'Azure' -PqcStatus 'resistant' -TargetDate '2026-Q4' -SourceNote 'override')
            [void](Add-BoabVendorOverrideEntry -Workspace $ws -Vendor 'Acme' -Product 'Widget' -PqcStatus 'hybrid' -SourceUrl 'https://example.com')
            $ov = Get-BoabStoredVendorOverride -Workspace $ws
            $ov.entries[1].last_verified_at = $null
            Save-BoabStoredVendorOverride -Workspace $ws -Registry $ov

            Save-BoabStoredPlan -Workspace $ws -Plan (New-BoabTransitionPlan -Workspace $ws -Milestone 'y2028' -Name $null)
            Start-Sleep -Milliseconds 5
            Save-BoabStoredPlan -Workspace $ws -Plan (New-BoabTransitionPlan -Workspace $ws -Milestone 'y2030' -Name 'Demo rollout')

            $reports = Get-BoabWorkspacePath -Workspace $ws -Kind Reports
            Export-BoabJsonReport -Workspace $ws -Path (Join-Path $reports 'report.json')
            Export-BoabCbomReport -Workspace $ws -Path (Join-Path $reports 'bom.cdx.json')
            Export-BoabMarkdownReport -Workspace $ws -Path (Join-Path $reports 'readiness.md')
            Export-BoabHtmlReport -Workspace $ws -Path (Join-Path $reports 'readiness.html')
        }
        $script:Ps = Join-Path $script:Ws '.boab'
    }
    AfterAll {
        Remove-Item -LiteralPath $script:Ws -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'inventory.json matches' {
        Assert-SameNormalized -Label 'inventory.json' -Expected (Read-TestText (Join-Path $script:GoldenWs 'inventory.json')) -Actual (Read-TestText (Join-Path $script:Ps 'inventory.json'))
    }

    It 'saved scan <_> matches (findings linked to assets)' -ForEach @(
        '5ba16e0d-4644-4332-8c39-c7fab7366600.json', '6d5042c7-58ba-47d2-b754-c50f25b30431.json',
        '798d1d4c-7a86-4d52-9104-f08c815cd3b9.json', 'ae9f5cee-e49c-4aa1-b22a-f4bffc2c5bcb.json'
    ) {
        Assert-SameNormalized -Label $_ -Expected (Read-TestText (Join-Path $script:GoldenWs 'scans' $_)) -Actual (Read-TestText (Join-Path $script:Ps 'scans' $_))
    }

    It 'vendor-overrides.json matches' {
        Assert-SameNormalized -Label 'vendor-overrides.json' -Expected (Read-TestText (Join-Path $script:GoldenWs 'vendor-overrides.json')) -Actual (Read-TestText (Join-Path $script:Ps 'vendor-overrides.json'))
    }

    It 'plans match' {
        $byMilestone = {
            param($dir)
            $h = @{}
            foreach ($f in Get-ChildItem -LiteralPath (Join-Path $dir 'plans') -Filter '*.json') {
                $text = Read-TestText $f.FullName
                $h[($text | ConvertFrom-Json).milestone] = $text
            }
            $h
        }
        $expected = & $byMilestone $script:GoldenWs
        $actual = & $byMilestone $script:Ps
        @($actual.Keys | Sort-Object) | Should -Be @($expected.Keys | Sort-Object)
        foreach ($k in $expected.Keys) { Assert-SameNormalized -Label "plan $k" -Expected $expected[$k] -Actual $actual[$k] }
    }

    It 'report <_> matches' -ForEach @('report.json', 'bom.cdx.json', 'readiness.md', 'readiness.html') {
        Assert-SameNormalized -Label $_ -Expected (Read-TestText (Join-Path $script:GoldenWs 'reports' $_)) -Actual (Read-TestText (Join-Path $script:Ps 'reports' $_))
    }
}

Describe 'Committed demo outputs (examples/demo)' {
    BeforeAll {
        $script:DemoWs = New-BoabTestDirectory
        Initialize-BoabWorkspace -Path $script:DemoWs | Out-Null
        $reportPath = Join-Path $script:DemoDir 'reports' 'inventory.json'
        # Rebuild the demo workspace state from the committed JSON report.
        InModuleScope Boab -Parameters @{ Root = $script:DemoWs; ReportPath = $reportPath } {
            param($Root, $ReportPath)
            $ws = Open-BoabWorkspace -Root $Root
            $report = ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText($ReportPath))
            Save-BoabStoredSystem -Workspace $ws -Systems (ConvertTo-BoabRecordList -Parsed $report.systems -Converter 'ConvertTo-BoabSystemRecord')
            $inv = New-BoabList
            foreach ($a in $report.inventory) {
                $copy = [ordered]@{}
                foreach ($k in $a.Keys) { if ($k -cne 'risk_score') { $copy[$k] = $a[$k] } }
                $inv.Add((ConvertTo-BoabCryptoAssetRecord -InputObject $copy))
            }
            Save-BoabStoredInventory -Workspace $ws -Inventory $inv
            foreach ($p in $report.plans) { Save-BoabStoredPlan -Workspace $ws -Plan (ConvertTo-BoabPlanRecord -InputObject $p) }
            foreach ($s in $report.scans) {
                $findings = New-BoabList
                for ($i = 0; $i -lt $s.finding_count; $i++) {
                    $findings.Add([ordered]@{
                            id = New-BoabUuid; scan_id = $s.id; crypto_asset_id = $null; source_type = 'host'
                            source_location = $s.target; evidence = [ordered]@{}; confidence = 'low'; status = 'new'
                            discovered_at = $s.started_at
                        })
                }
                Save-BoabStoredScan -Workspace $ws -Scan ([ordered]@{
                        id = $s.id; name = $s.name; scan_type = $s.scan_type; status = $s.status; target = $s.target
                        config = [ordered]@{}; started_at = $s.started_at; completed_at = $null; findings = $findings; error_message = $null
                    })
            }
        }
    }
    AfterAll {
        Remove-Item -LiteralPath $script:DemoWs -Recurse -Force -ErrorAction SilentlyContinue
    }

    It 'regenerates reports/inventory.json' {
        $out = Join-Path $script:DemoWs 'inventory.json'
        (Invoke-BoabTest --workspace $script:DemoWs report --format json --output $out).ExitCode | Should -Be 0
        Assert-SameNormalized -Label 'inventory.json' -Expected (Read-TestText (Join-Path $script:DemoDir 'reports' 'inventory.json')) -Actual (Read-TestText $out)
    }

    It 'regenerates reports/cbom.cdx.json' {
        $out = Join-Path $script:DemoWs 'cbom.cdx.json'
        (Invoke-BoabTest --workspace $script:DemoWs report --format cbom --output $out).ExitCode | Should -Be 0
        Assert-SameNormalized -Label 'cbom.cdx.json' -Expected (Read-TestText (Join-Path $script:DemoDir 'reports' 'cbom.cdx.json')) -Actual (Read-TestText $out)
    }

    It 'regenerates reports/readiness.md' {
        $out = Join-Path $script:DemoWs 'readiness.md'
        (Invoke-BoabTest --workspace $script:DemoWs report --format md --output $out).ExitCode | Should -Be 0
        Assert-SameNormalized -Label 'readiness.md' -Expected (Read-TestText (Join-Path $script:DemoDir 'reports' 'readiness.md')) -Actual (Read-TestText $out)
    }

    It 'regenerates reports/readiness.html' {
        $out = Join-Path $script:DemoWs 'readiness.html'
        (Invoke-BoabTest --workspace $script:DemoWs report --format html --output $out).ExitCode | Should -Be 0
        Assert-SameNormalized -Label 'readiness.html' -Expected (Read-TestText (Join-Path $script:DemoDir 'reports' 'readiness.html')) -Actual (Read-TestText $out)
    }

    It 'reproduces inventory.txt (inventory list table) exactly' {
        $r = Invoke-BoabTest --workspace $script:DemoWs inventory list
        $r.ExitCode | Should -Be 0
        $expected = (Read-TestText (Join-Path $script:DemoDir 'inventory.txt')) -replace "`r`n", "`n"
        $r.StdOut | Should -BeExactly $expected
    }
}

Describe 'KMS listings' {
    It 'matches the golden findings shared with the Rust and .NET suites' {
        InModuleScope Boab -Parameters @{ Fixtures = (Join-Path $script:RepoRoot 'tests' 'fixtures') } {
            param($Fixtures)
            $golden = ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText((Join-Path $Fixtures 'kms.golden.json')))
            $files = 'aws-describe-key', 'aws-list-keys', 'azure-key-list', 'azure-key-show', 'gcp-keys-list' | ForEach-Object { Join-Path $Fixtures 'kms' "$_.json" }
            $scan = Invoke-BoabKmsScan -Files $files
            $scan.findings.Count | Should -Be $golden.Count
            for ($i = 0; $i -lt $golden.Count; $i++) {
                foreach ($field in 'evidence', 'confidence', 'source_location', 'source_type') {
                    $actual = ConvertTo-BoabJson $scan.findings[$i].$field
                    Test-BoabJsonEqual (ConvertFrom-BoabJson -Json (ConvertTo-BoabJson @($scan.findings[$i].$field))) (ConvertFrom-BoabJson -Json (ConvertTo-BoabJson @($golden[$i].$field))) | Should -BeTrue -Because "$field of key $i ($actual)"
                }
            }
        }
    }
}

Describe 'Certificates and keystores' {
    It 'match the golden findings shared with the Rust and .NET suites' {
        InModuleScope Boab -Parameters @{ Fixtures = (Join-Path $script:RepoRoot 'tests' 'fixtures') } {
            param($Fixtures)
            $Fixtures = Resolve-BoabCanonicalPath -Path $Fixtures
            $golden = ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText((Join-Path $Fixtures 'certificates.golden.json')))
            $password = Join-Path $Fixtures 'keystores' 'password.txt'
            $findings = @(foreach ($path in (Join-Path 'keystores' 'app.jks'), 'jceks', 'certs', 'certs-modern', 'certs-embedded', (Join-Path 'certs-embedded' 'config'), (Join-Path 'keystores' 'truststore.p12'), 'pkcs12') {
                    (Invoke-BoabCertStoreScan -Path (Join-Path $Fixtures $path) -PasswordFile $password -HostLabel 'fixture').findings
                })
            $findings.Count | Should -Be $golden.Count
            if ($IsWindows) { return } # Paths inside the evidence use the platform separator.
            for ($i = 0; $i -lt $golden.Count; $i++) {
                foreach ($field in 'evidence', 'confidence', 'source_location', 'source_type') {
                    $actual = (ConvertTo-BoabJson @($findings[$i].$field)).Replace($Fixtures, '<ROOT>')
                    Test-BoabJsonEqual (ConvertFrom-BoabJson -Json $actual) (ConvertFrom-BoabJson -Json (ConvertTo-BoabJson @($golden[$i].$field))) | Should -BeTrue -Because "$field of finding $i ($actual)"
                }
            }
        }
    }

    It 'warn when other users can read the password file' -Skip:$IsWindows {
        InModuleScope Boab -Parameters @{ Fixtures = (Join-Path $script:RepoRoot 'tests' 'fixtures'); Dir = $TestDrive } {
            param($Fixtures, $Dir)
            $password = Join-Path $Dir 'password.txt'
            [System.IO.File]::Copy((Join-Path $Fixtures 'keystores' 'password.txt'), $password)
            foreach ($case in @('UserRead, UserWrite', 0), @('UserRead, UserWrite, GroupRead, OtherRead', 1)) {
                [System.IO.File]::SetUnixFileMode($password, $case[0])
                $warnings = @()
                [void](Invoke-BoabCertStoreScan -Path (Join-Path $Fixtures 'keystores') -PasswordFile $password -HostLabel 'fixture' -WarningVariable warnings -WarningAction SilentlyContinue)
                $warnings.Count | Should -Be $case[1]
                if ($warnings.Count) { "$warnings" | Should -Match 'password.txt has permissive mode 0644; recommend' }
            }
        }
    }

    It 'list a damaged Java keystore instead of failing' {
        InModuleScope Boab -Parameters @{ Fixtures = (Join-Path $script:RepoRoot 'tests' 'fixtures'); Dir = $TestDrive } {
            param($Fixtures, $Dir)
            $bytes = [System.IO.File]::ReadAllBytes((Join-Path $Fixtures 'jceks' 'secrets.jceks'))
            foreach ($length in 5, 11, 40, [int]($bytes.Length / 2), ($bytes.Length - 21)) {
                $file = Join-Path $Dir "cut-$length.jceks"
                [System.IO.File]::WriteAllBytes($file, $bytes[0..($length - 1)])
                $scan = Invoke-BoabCertStoreScan -Path $file -HostLabel 'fixture'
                @($scan.findings | ForEach-Object { $_.evidence.kind }) | Should -Be @('cert_or_keystore_file') -Because "$length bytes"
            }
        }
    }
}

Describe 'Text files written by Windows tools' {
    It 'are read as <_>' -ForEach 'utf8BOM', 'unicode', 'bigendianunicode' {
        InModuleScope Boab -Parameters @{ Fixtures = (Join-Path $script:RepoRoot 'tests' 'fixtures'); File = (Join-Path $TestDrive "$_.txt"); Encoding = $_ } {
            param($Fixtures, $File, $Encoding)
            Get-Content -Raw (Join-Path $Fixtures 'kms' 'aws-list-keys.json') | Set-Content -LiteralPath $File -Encoding $Encoding
            (Invoke-BoabKmsScan -Files $File).findings.Count | Should -Be 3
            Get-Content -Raw (Join-Path $Fixtures 'keystores' 'password.txt') | Set-Content -LiteralPath $File -Encoding $Encoding
            (Invoke-BoabCertStoreScan -Path (Join-Path $Fixtures 'keystores') -PasswordFile $File 3>$null).error_message | Should -BeNullOrEmpty
            '# office', 'example.com:443' | Set-Content -LiteralPath $File -Encoding $Encoding
            @(Read-BoabTlsTargetsFile -Path $File) | Should -Be 'example.com:443'
            '[[target]]', 'name = "café"', 'kind = "codebase"', 'path = "src"' | Set-Content -LiteralPath $File -Encoding $Encoding
            (Read-BoabTargetManifest -Path $File).targets[0].name | Should -BeExactly "caf$([char]0xE9)"
        }
    }

    It 'are refused when they are neither UTF-8 nor UTF-16' {
        InModuleScope Boab -Parameters @{ File = (Join-Path $TestDrive 'latin1.txt') } {
            param($File)
            [System.IO.File]::WriteAllBytes($File, [byte[]](0x63, 0xE9))
            { Read-BoabTlsTargetsFile -Path $File } | Should -Throw '*is not valid UTF-8 or UTF-16 text'
        }
    }
}

Describe 'Host scans' {
    It 'match the golden inventory shared with the Rust and .NET suites (<_>)' -ForEach 'rhel9', 'vpn01', 'web01', 'debian13', 'alpine318', 'db01', 'db02' {
        InModuleScope Boab -Parameters @{ Root = (Join-Path $script:RepoRoot 'tests' 'fixtures' 'host' $_); Dir = (Join-Path $TestDrive $_) } {
            param($Root, $Dir)
            $golden = ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText("$Root.golden.json"))
            [void][System.IO.Directory]::CreateDirectory($Dir)
            $ws = (Initialize-BoabWorkspaceLayout -Root $Dir).Workspace
            [void](Invoke-BoabPromotion -Workspace $ws -Scan (Invoke-BoabHostScan -Root $Root) -Local)
            $text = [System.IO.File]::ReadAllText((Join-Path $Dir '.boab' 'inventory.json'))
            $text | Should -Not -Match 'NOT-A-REAL-SECRET'
            $assets = @{}
            foreach ($asset in (ConvertFrom-BoabJson -Json $text)) { $assets[$asset.parameter_set.asset_key] = $asset }
            $assets.Count | Should -Be $golden.Count
            foreach ($expected in $golden) {
                $key = $expected.parameter_set.asset_key
                foreach ($field in $expected.get_Keys()) {
                    Test-BoabJsonEqual (, $assets[$key][$field]) (, $expected[$field]) | Should -BeTrue -Because "$field of $key"
                }
            }
        }
    }
}

Describe 'Advice for algorithms in code' {
    It 'matches the file shared with the Rust and .NET suites' {
        InModuleScope Boab -Parameters @{ Path = (Join-Path $script:RepoRoot 'tests' 'fixtures' 'code-advice.json') } {
            param($Path)
            $names = 'ok', 'low', 'medium', 'high'
            foreach ($row in (ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText($Path)))) {
                $asset = New-BoabCryptoAssetRecord -AssetType 'algorithm' -AlgorithmName $row.name -Name $row.name -PqcStatus $row.status -MigrationDifficulty 'medium'
                $asset.primitive = $row.primitive
                $asset.parameter_set = [ordered]@{ key_size_bits = $row.bits }
                foreach ($profileName in $row.advice.Keys) {
                    $want = $row.advice[$profileName]
                    $found = Invoke-BoabAssessAsset -Profile $profileName -Asset $asset -Today ([datetimeoffset]::UtcNow)
                    $because = "$profileName, $($row.name) $($row.bits)"
                    $found.Recommendation | Should -BeExactly $want.recommendation -Because $because
                    $names[$found.Severity] | Should -BeExactly $want.severity -Because $because
                    (Get-BoabGuidanceControls -Profile $profileName -Action $found.Action -Asset $asset) -join ', ' | Should -BeExactly ($want.controls -join ', ') -Because $because
                }
            }
        }
    }
}

Describe 'CBOM and SARIF reports' {
    It 'match the golden file shared with the Rust and .NET suites' {
        InModuleScope Boab -Parameters @{ Fixtures = (Join-Path $script:RepoRoot 'tests' 'fixtures' 'reports'); Dir = (Join-Path $TestDrive 'cbom') } {
            param($Fixtures, $Dir)
            [void][System.IO.Directory]::CreateDirectory($Dir)
            $ws = (Initialize-BoabWorkspaceLayout -Root $Dir).Workspace
            [System.IO.File]::Copy((Join-Path $Fixtures 'inventory.json'), (Get-BoabWorkspacePath -Workspace $ws -Kind Inventory), $true)
            $path = Join-Path $Dir 'bom.json'
            # Code findings are listed line by line, so they need a scan.
            $codeScan = Join-Path (Get-BoabWorkspacePath -Workspace $ws -Kind Scans) '00000000-0000-4000-8000-00000000c001.json'
            [System.IO.File]::Copy((Join-Path $Fixtures 'code-scan.json'), $codeScan)
            Export-BoabCbomReport -Workspace $ws -Path $path
            $actual = (ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText($path))).components
            $golden = ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText((Join-Path $Fixtures 'cbom.golden.json')))
            $actual.Count | Should -Be $golden.Count
            for ($i = 0; $i -lt $golden.Count; $i++) {
                Test-BoabJsonEqual $actual[$i] $golden[$i] | Should -BeTrue -Because (ConvertTo-BoabJson $actual[$i] -Compress)
            }

            Export-BoabSarifReport -Workspace $ws -Path $path
            [System.IO.File]::Delete($codeScan)
            $summary = Join-Path $Dir '.boab' 'scan-summaries' '00000000-0000-4000-8000-00000000c001.json'
            if ([System.IO.File]::Exists($summary)) { [System.IO.File]::Delete($summary) }
            $run = (ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText($path))).runs[0]
            $run['invocations'] = $null
            $golden = ConvertFrom-BoabJson -Json ([System.IO.File]::ReadAllText((Join-Path $Fixtures 'sarif.golden.json')))
            $run.results.Count | Should -Be $golden.results.Count
            for ($i = 0; $i -lt $golden.results.Count; $i++) {
                Test-BoabJsonEqual $run.results[$i] $golden.results[$i] | Should -BeTrue -Because (ConvertTo-BoabJson $run.results[$i] -Compress)
            }
            Test-BoabJsonEqual $run $golden | Should -BeTrue

            Export-BoabHtmlReport -Workspace $ws -Path $path
            $page = [System.IO.File]::ReadAllText($path)
            $from = $page.IndexOf("<style>`n", [StringComparison]::Ordinal)
            $to = $page.IndexOf("</style>`n", [StringComparison]::Ordinal)
            $page.Substring($from + 8, $to - $from - 8) | Should -BeExactly ([System.IO.File]::ReadAllText((Join-Path $Fixtures '..' '..' '..' 'assets' 'report' 'base.css')).Replace("`r`n", "`n"))
            $html = @(($page.Substring(0, $from) + $page.Substring($to + 9)).Split("`n").Where({ -not $_.Contains('Prepared ') -and -not $_.StartsWith('<footer', [StringComparison]::Ordinal) }))
            $golden = [System.IO.File]::ReadAllText((Join-Path $Fixtures 'readiness.golden.html')).Replace("`r`n", "`n").Split("`n")
            for ($i = 0; $i -lt $golden.Count; $i++) { $html[$i] | Should -BeExactly $golden[$i] }
            $html.Count | Should -Be $golden.Count
        }
    }
}

Describe 'Saved snapshots' {
    It 'still verify when another edition saved them' {
        InModuleScope Boab -Parameters @{ Shared = (Join-Path $script:RepoRoot 'tests' 'fixtures' 'reports' 'snapshot.json'); Dir = (Join-Path $TestDrive 'snapshots') } {
            param($Shared, $Dir)
            [void][System.IO.Directory]::CreateDirectory($Dir)
            $ws = (Initialize-BoabWorkspaceLayout -Root $Dir).Workspace
            $snapshot = Read-BoabSnapshotForDiff -Workspace $ws -Spec $Shared
            @($snapshot.assets).Count | Should -Be $snapshot.summary.total_assets
            $tampered = Join-Path $Dir 'tampered.json'
            [System.IO.File]::WriteAllText($tampered, [System.IO.File]::ReadAllText($Shared).Replace('"triage_tier": 1', '"triage_tier": 2'))
            { Read-BoabSnapshotForDiff -Workspace $ws -Spec $tampered } | Should -Throw 'snapshot integrity check FAILED*'
        }
    }
}
