#requires -Version 7.2
# `boab push` against a local mock server. Mirrors tests/push.rs.

BeforeAll {
    . (Join-Path $PSScriptRoot 'TestHelpers.ps1')
    Import-BoabTestModule
    $script:Secret = 'tok-secret-0d6f1c2a9b'
    $script:Cbom = '{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}'
    $script:Servers = [System.Collections.Generic.List[object]]::new()

    function Start-MockServer {
        # Answers one connection per reply, in order. `Hang` reads and never answers.
        param([string[]]$Reply)
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start()
        $requests = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
        $worker = [powershell]::Create()
        [void]$worker.AddScript({
                param($Listener, $Reply, $Requests)
                $open = @()
                foreach ($text in $Reply) {
                    $client = $Listener.AcceptTcpClient()
                    $stream = $client.GetStream()
                    $stream.ReadTimeout = 5000
                    $raw = [System.IO.MemoryStream]::new()
                    $chunk = [byte[]]::new(65536)
                    do {
                        $read = $stream.Read($chunk, 0, $chunk.Length)
                        $raw.Write($chunk, 0, $read)
                        $seen = [System.Text.Encoding]::UTF8.GetString($raw.ToArray())
                        $split = $seen.IndexOf("`r`n`r`n")
                        $length = if ($seen -match '(?i)content-length: (\d+)') { [int]$Matches[1] } else { 0 }
                    } while ($read -gt 0 -and ($split -lt 0 -or $raw.Length -lt $split + 4 + $length))
                    $Requests.Enqueue($seen)
                    if ($text -eq 'Hang') { $open += $client; continue }
                    $bytes = [System.Text.Encoding]::UTF8.GetBytes($text)
                    $stream.Write($bytes, 0, $bytes.Length)
                    $client.Dispose()
                }
            }).AddArgument($listener).AddArgument($Reply).AddArgument($requests)
        $server = @{ Url = "http://127.0.0.1:$($listener.LocalEndpoint.Port)/ingest/cbom"; Requests = $requests; Listener = $listener; Worker = $worker }
        [void]$worker.BeginInvoke()
        $script:Servers.Add($server)
        $server
    }

    function Get-Reply {
        param([string]$Status, [string]$Body = '', [string[]]$Header = @())
        "HTTP/1.1 $Status`r`nContent-Length: $([System.Text.Encoding]::UTF8.GetByteCount($Body))`r`nConnection: close`r`n$(($Header | ForEach-Object { "$_`r`n" }) -join '')`r`n$Body"
    }

    function Invoke-TestPush {
        param([string]$Url, [string[]]$Extra = @(), [string]$File = $script:File)
        Invoke-BoabCli -ArgumentList (@('push', '--file', $File, '--url', $Url, '--insecure', '--retry-delay-ms', '10') + $Extra) -PassThru 3>$null
    }
}

AfterAll {
    foreach ($server in $script:Servers) { $server.Listener.Stop(); $server.Worker.Dispose() }
}

Describe 'boab push' {
    BeforeEach {
        # Setting a variable to $null can leave it empty instead of unset.
        Remove-Item Env:BOAB_PUSH_* -ErrorAction SilentlyContinue
        $env:BOAB_PUSH_TOKEN = $script:Secret
        $script:File = Join-Path $TestDrive 'bom.cdx.json'
        [System.IO.File]::WriteAllText($script:File, $script:Cbom)
    }
    AfterEach { Remove-Item Env:BOAB_PUSH_* -ErrorAction SilentlyContinue }

    It 'posts the CBOM with authorization and content type' {
        $mock = Start-MockServer (Get-Reply '201 Created' '{"id":"x"}' 'X-Request-Id: req-7f3a')
        $r = Invoke-TestPush "$($mock.Url)?key=a%2Fb" '--run-id', 'pipeline-42', '--header', 'X-Team=platform', '--header', 'X-Query: a=1&b=2'
        $r.StdErr | Should -BeExactly ''
        $r.StdOut | Should -BeExactly "pushed CBOM: HTTP 201 Created, request id req-7f3a`n"
        $r.ExitCode | Should -Be 0
        $request = @($mock.Requests)[0]
        $request | Should -BeLike "POST /ingest/cbom?key=a%2Fb HTTP/1.1*"
        foreach ($line in "Authorization: Bearer $script:Secret", 'Content-Type: application/vnd.cyclonedx+json; version=1.6', 'Accept: application/json', 'User-Agent: boab/0.1.0', 'X-Boab-Run-Id: pipeline-42', 'X-Team: platform', 'X-Query: a=1&b=2') {
            $request | Should -Match "(?m)^$([regex]::Escape($line))\r$"
        }
        $request | Should -Match '(?m)^Idempotency-Key: [0-9a-f-]{36}\r$'
        $request.Substring($request.IndexOf("`r`n`r`n") + 4) | Should -BeExactly $script:Cbom
    }

    It 'does not retry <Status>, and shows the response' -ForEach @{ Status = '400 Bad Request' }, @{ Status = '302 Found' } {
        $mock = Start-MockServer (Get-Reply $Status 'specVersion must be 1.6' 'Location: http://127.0.0.1:1/'), (Get-Reply '201 Created')
        $r = Invoke-TestPush $mock.Url
        $r.ExitCode | Should -Be 1
        $r.StdErr | Should -BeExactly "error: push to $($mock.Url) rejected: HTTP ${Status}: specVersion must be 1.6`n"
        $mock.Requests.Count | Should -Be 1
    }

    It 'retries 5xx with the same idempotency key' {
        $mock = Start-MockServer (Get-Reply '503 Service Unavailable'), (Get-Reply '200 OK' '{"requestId":"req-2"}')
        (Invoke-TestPush $mock.Url).StdOut | Should -BeExactly "pushed CBOM: HTTP 200 OK, request id req-2 (after 2 attempts)`n"
        $keys = @($mock.Requests | ForEach-Object { [regex]::Match($_, 'Idempotency-Key: (\S+)').Groups[1].Value })
        $keys.Count | Should -Be 2
        $keys[0] | Should -BeExactly $keys[1]
    }

    It 'gives up after the retry budget' {
        $mock = Start-MockServer (, (Get-Reply '500 Internal Server Error' 'boom') * 3)
        $r = Invoke-TestPush $mock.Url '--retries', '2'
        $r.ExitCode | Should -Be 1
        $r.StdErr | Should -BeExactly "error: push to $($mock.Url) failed after 3 attempt(s): HTTP 500 Internal Server Error: boom`n"
        $mock.Requests.Count | Should -Be 3
    }

    It 'times out, retries and fails' {
        $mock = Start-MockServer 'Hang', 'Hang'
        $r = Invoke-TestPush $mock.Url '--retries', '1', '--push-timeout-seconds', '1'
        $r.StdErr | Should -BeExactly "error: push to $($mock.Url) failed after 2 attempt(s): request timed out after 1s`n"
        $mock.Requests.Count | Should -Be 2
    }

    It 'reports network errors' {
        $listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0)
        $listener.Start(); $port = $listener.LocalEndpoint.Port; $listener.Stop()
        $r = Invoke-TestPush "http://127.0.0.1:$port/x" '--retries', '1'
        $r.ExitCode | Should -Be 1
        $r.StdErr | Should -BeLike "error: push to http://127.0.0.1:$port/x failed after 2 attempt(s): send request: *"
    }

    It 'never prints the token, even when a server echoes it' {
        $mock = Start-MockServer (Get-Reply '401 Unauthorized' "bad token $script:Secret"), (Get-Reply '500 Oops' "bad token $script:Secret"), (Get-Reply '200 OK' '' "X-Request-Id: $script:Secret")
        $denied = Invoke-TestPush $mock.Url
        $denied.StdErr | Should -BeLike '*bad token `[REDACTED`]*'
        $output = Invoke-BoabCli -ArgumentList '--verbose', 'push', '--file', $script:File, '--url', $mock.Url, '--insecure', '--retry-delay-ms', '10' -PassThru -Verbose -Debug *>&1 | Out-String
        $output | Should -Match 'REDACTED'
        "$output$($denied.StdErr)" | Should -Not -Match $script:Secret
    }

    It 'refuses <Name> without sending anything' -ForEach @(
        @{ Name = 'plain HTTP'; Argv = @('--url', 'http://127.0.0.1:9/x?key=s3cret'); Expected = 'refusing to push over plain HTTP to http://127.0.0.1:9/x; use https:// or pass --insecure' }
        @{ Name = 'a missing URL'; Argv = @(); Expected = 'no push URL configured; pass --url or set BOAB_PUSH_URL' }
        @{ Name = 'other schemes'; Argv = @('--url', 'ftp://example.com'); Expected = 'push URL must start with https:// (or http:// with --insecure)' }
        @{ Name = 'credentials in the URL'; Argv = @('--url', 'https://user:pw@example.com'); Expected = 'push URL must not contain credentials; use --token or BOAB_PUSH_TOKEN' }
        @{ Name = 'port 0'; Argv = @('--url', 'https://example.com:0'); Expected = 'invalid port in push URL: 0' }
        @{ Name = 'a reserved header'; Argv = @('--url', 'https://example.com', '--header', 'Authorization=x'); Expected = 'header Authorization is set by boab and cannot be overridden with --header' }
        @{ Name = 'a header that injects another'; Argv = @('--url', 'https://example.com', '--header', "X-A=1`r`nX-B: 2"); Expected = 'header X-A has a value with invalid control characters' }
        @{ Name = 'a bad run id'; Argv = @('--url', 'https://example.com', '--run-id', "a`nb"); Expected = '--run-id must be 1-200 printable ASCII characters' }
        @{ Name = 'a token with a line break'; Argv = @('--url', 'https://example.com', '--token', "a`nb"); Expected = 'push token contains control characters; check BOAB_PUSH_TOKEN or --token' }
    ) {
        $r = Invoke-BoabCli -ArgumentList (@('push', '--file', $script:File) + $Argv) -PassThru
        $r.ExitCode | Should -Be 1
        $r.StdErr | Should -BeExactly "error: $Expected`n"
    }

    It 'refuses files that are not CycloneDX' {
        foreach ($case in @('{}', 'CBOM must have "bomFormat": "CycloneDX"'), @('{"bomFormat":"CycloneDX"}', 'CBOM has no valid specVersion'), @("{`"bomFormat`":`"CycloneDX`",`"specVersion`":`"1.6\r\nX: y`"}", 'CBOM has no valid specVersion'), @('nope', 'CBOM is not valid JSON*')) {
            [System.IO.File]::WriteAllText($script:File, $case[0])
            (Invoke-TestPush 'http://127.0.0.1:9/').StdErr | Should -BeLike "error: $($case[1].Replace('[', '`['))*"
        }
        (Invoke-TestPush 'http://127.0.0.1:9/' -File (Join-Path $TestDrive 'missing.json')).StdErr | Should -BeLike 'error: read CBOM *missing.json (run `boab report --format cbom` first, or pass --file): read *'.Replace('`', '``')
    }

    It 'report --push sends the file it wrote, and nothing without --push' {
        $ws = Join-Path $TestDrive 'ws'
        [void][System.IO.Directory]::CreateDirectory($ws)
        (Invoke-BoabCli -ArgumentList '--workspace', $ws, 'init' -PassThru).ExitCode | Should -Be 0
        $mock = Start-MockServer (Get-Reply '201 Created'), (Get-Reply '202 Accepted')
        $env:BOAB_PUSH_URL = $mock.Url
        (Invoke-BoabCli -ArgumentList '--workspace', $ws, 'report', '--format', 'cbom' -PassThru).ExitCode | Should -Be 0
        (Invoke-BoabCli -ArgumentList '--workspace', $ws, 'report', '--format', 'json', '--push', '--insecure' -PassThru).StdErr | Should -BeExactly "error: --push requires --format cbom`n"
        $mock.Requests.Count | Should -Be 0
        $r = Invoke-BoabCli -ArgumentList '--workspace', $ws, 'report', '--format', 'cbom', '--push', '--insecure' -PassThru
        $r.StdOut | Should -BeLike "wrote cbom report to *bom.cdx.json`npushed CBOM: HTTP 201 Created`n"
        $request = @($mock.Requests)[0]
        $request.Substring($request.IndexOf("`r`n`r`n") + 4) | Should -BeExactly ([System.IO.File]::ReadAllText((Join-Path $ws '.boab' 'reports' 'bom.cdx.json')))
        # Without --file, push sends the report in the workspace.
        (Invoke-BoabCli -ArgumentList '--workspace', $ws, 'push', '--insecure' -PassThru).StdOut | Should -BeExactly "pushed CBOM: HTTP 202 Accepted`n"
    }
}
