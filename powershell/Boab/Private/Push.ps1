# `boab push`: send a CycloneDX CBOM to an HTTPS endpoint the user configures.
# Port of src/push.rs.
#
# Nothing here runs unless a push URL is given. The request is one authenticated
# POST with the CBOM as the body; redirects are not followed. The token is only
# written into the Authorization header. It is never logged, never part of an
# error message, and redacted from any response text that Boab prints.

$script:BoabMaxCbomBytes = 67108864
$script:BoabMaxPushResponseBytes = 1048576
# Response bodies are shown in error messages up to this many characters.
$script:BoabMaxPushBodyShown = 2048
# Headers Boab sets itself; --header may not override them.
$script:BoabReservedPushHeaders = 'host', 'content-length', 'content-type', 'transfer-encoding', 'connection', 'authorization'

function ConvertFrom-BoabPushPort {
    param([string]$Text)
    $port = [uint16]0
    if (-not [uint16]::TryParse($Text, [System.Globalization.NumberStyles]::None, $script:BoabInvariant, [ref]$port) -or $port -eq 0) {
        throw (New-BoabException "invalid port in push URL: $Text")
    }
    [int]$port
}

function ConvertFrom-BoabPushUrl {
    # Endpoint::parse: @{ Https; Host; Port; Path; Authority; Display }. Display has
    # no query string, which may carry secrets.
    param([string]$Url)
    if ($Url.StartsWith('https://', [System.StringComparison]::Ordinal)) { $https = $true; $rest = $Url.Substring(8) }
    elseif ($Url.StartsWith('http://', [System.StringComparison]::Ordinal)) { $https = $false; $rest = $Url.Substring(7) }
    else { throw (New-BoabException 'push URL must start with https:// (or http:// with --insecure)') }
    $rest = $rest.Split('#')[0]
    $at = $rest.IndexOfAny([char[]]'/?')
    $authority = if ($at -lt 0) { $rest } else { $rest.Substring(0, $at) }
    $path = if ($at -lt 0) { '/' } elseif ($rest[$at] -eq '/') { $rest.Substring($at) } else { '/' + $rest.Substring($at) }
    if ($authority.Contains('@')) { throw (New-BoabException 'push URL must not contain credentials; use --token or BOAB_PUSH_TOKEN') }
    $defaultPort = if ($https) { 443 } else { 80 }
    $port = $defaultPort
    if ($authority.StartsWith('[')) {
        $end = $authority.IndexOf(']')
        if ($end -lt 0) { throw (New-BoabException 'invalid IPv6 host in push URL') }
        $hostName = $authority.Substring(1, $end - 1)
        $after = $authority.Substring($end + 1)
        if ($after) {
            if (-not $after.StartsWith(':')) { throw (New-BoabException "invalid port in push URL: $after") }
            $port = ConvertFrom-BoabPushPort $after.Substring(1)
        }
    }
    else {
        $colon = $authority.LastIndexOf(':')
        $hostName = if ($colon -lt 0) { $authority } else { $authority.Substring(0, $colon) }
        if ($colon -ge 0) { $port = ConvertFrom-BoabPushPort $authority.Substring($colon + 1) }
    }
    if (-not $hostName -or $hostName -match '[\p{Cc}\s]') { throw (New-BoabException 'push URL has no valid host') }
    if ($path -match '[\p{Cc} ]') { throw (New-BoabException 'push URL path contains invalid characters') }
    $name = if ($hostName.Contains(':')) { "[$hostName]" } else { $hostName }
    if ($port -ne $defaultPort) { $name = "${name}:$port" }
    $scheme = if ($https) { 'https' } else { 'http' }
    @{ Https = $https; Host = $hostName; Port = $port; Path = $path; Url = "${scheme}://$name$path"; Display = "${scheme}://$name$($path.Split('?')[0])" }
}

function ConvertFrom-BoabPushHeader {
    # parse_header: `key=value` or `key: value` as @(name, value).
    param([string]$Raw)
    $at = $Raw.IndexOfAny([char[]]'=:')
    if ($at -lt 0) { throw (New-BoabException '--header must be key=value') }
    $name = $Raw.Substring(0, $at).Trim()
    $value = $Raw.Substring($at + 1).Trim()
    if ($name -cnotmatch '^[A-Za-z0-9!#$%&''*+\-.^_`|~]+\z') { throw (New-BoabException "invalid header name in --header: `"$($name -replace '\p{Cc}', '?')`"") }
    if ($value -cmatch '[\x00-\x08\x0A-\x1F\x7F]') { throw (New-BoabException "header $name has a value with invalid control characters") }
    if ($script:BoabReservedPushHeaders -ccontains $name.ToLowerInvariant()) { throw (New-BoabException "header $name is set by boab and cannot be overridden with --header") }
    , @($name, $value)
}

function New-BoabPushRequest {
    # Check every option before anything is read or sent.
    param([AllowNull()][string]$Url, [AllowNull()][string]$Token, [string[]]$Header, $RunId, [bool]$Insecure, [long]$ConnectTimeoutSeconds = 10, [long]$TimeoutSeconds = 60, [long]$Retries = 3, [long]$RetryDelayMs = 1000)
    if ([string]::IsNullOrWhiteSpace($Url)) { throw (New-BoabException 'no push URL configured; pass --url or set BOAB_PUSH_URL') }
    $endpoint = ConvertFrom-BoabPushUrl $Url.Trim()
    if (-not $endpoint.Https -and -not $Insecure) {
        throw (New-BoabException "refusing to push over plain HTTP to $($endpoint.Display); use https:// or pass --insecure")
    }
    $headers = @(foreach ($raw in $Header) { , (ConvertFrom-BoabPushHeader $raw) })
    if ($null -ne $RunId -and [string]$RunId -cnotmatch '^[\x20-\x7E]{1,200}\z') { throw (New-BoabException '--run-id must be 1-200 printable ASCII characters') }
    # Secrets pasted from files or CI settings often carry a trailing newline. A
    # control character would also break (or inject into) the Authorization header.
    $secret = "$Token".Trim()
    if ($secret -cmatch '[\x00-\x1F\x7F]') { throw (New-BoabException 'push token contains control characters; check BOAB_PUSH_TOKEN or --token') }
    @{
        Endpoint = $endpoint; Token = $secret; Headers = $headers; RunId = $RunId; Retries = $Retries; RetryDelayMs = $RetryDelayMs
        ConnectTimeoutSeconds = $ConnectTimeoutSeconds; TimeoutSeconds = $TimeoutSeconds
    }
}

function Read-BoabCbomPayload {
    # load_cbom: @{ Bytes; SpecVersion }. `-` reads standard input.
    param([string]$Path)
    if ($Path -ceq '-') {
        $buffer = [System.IO.MemoryStream]::new()
        $chunk = [byte[]]::new(65536)
        $stream = [Console]::OpenStandardInput()
        while (($read = $stream.Read($chunk, 0, $chunk.Length)) -gt 0) {
            $buffer.Write($chunk, 0, $read)
            if ($buffer.Length -gt $script:BoabMaxCbomBytes) { throw (New-BoabException "CBOM from stdin exceeds $script:BoabMaxCbomBytes byte limit") }
        }
        $bytes = $buffer.ToArray()
    }
    else {
        $full = Resolve-BoabFullPath -Path $Path
        try {
            if ([System.IO.FileInfo]::new($full).Length -gt $script:BoabMaxCbomBytes) { throw (New-BoabException "$Path exceeds maximum size of $script:BoabMaxCbomBytes bytes") }
            $bytes = [System.IO.File]::ReadAllBytes($full)
        }
        catch {
            $reason = Get-BoabIoErrorText -Exception $_ -Path $full
            if (-not $reason.StartsWith($Path)) { $reason = "read ${Path}: $reason" }
            throw (New-BoabException "read CBOM $Path (run ``boab report --format cbom`` first, or pass --file): $reason")
        }
    }
    try { $document = ConvertFrom-BoabJson -Json ([System.Text.UTF8Encoding]::new($false, $true).GetString($bytes)) }
    catch { throw (New-BoabException "CBOM is not valid JSON: $(Get-BoabErrorMessage $_)") }
    if ((Get-BoabJsonStr (Get-BoabJsonField $document 'bomFormat')) -cne 'CycloneDX') { throw (New-BoabException 'CBOM must have "bomFormat": "CycloneDX"') }
    $version = Get-BoabJsonStr (Get-BoabJsonField $document 'specVersion')
    if ($version -cnotmatch '^[0-9.]+\z') { throw (New-BoabException 'CBOM has no valid specVersion') }
    @{ Bytes = $bytes; SpecVersion = $version }
}

function Send-BoabPushOnce {
    # One attempt: @{ Status; Reason; RequestId; Body }. Throws on network errors.
    param([System.Net.Http.HttpClient]$Client, [hashtable]$Request, [hashtable]$Payload, [string]$IdempotencyKey)
    # Keep the path exactly as given.
    $options = [System.UriCreationOptions]::new()
    $options.DangerousDisablePathAndQueryCanonicalization = $true
    $message = [System.Net.Http.HttpRequestMessage]::new([System.Net.Http.HttpMethod]::Post, [uri]::new($Request.Endpoint.Url, [ref]$options))
    $cancel = [System.Threading.CancellationTokenSource]::new([timespan]::FromSeconds($Request.TimeoutSeconds))
    $response = $null
    try {
        $message.Content = [System.Net.Http.ByteArrayContent]::new($Payload.Bytes)
        [void]$message.Content.Headers.TryAddWithoutValidation('Content-Type', "application/vnd.cyclonedx+json; version=$($Payload.SpecVersion)")
        $headers = @(@('User-Agent', "boab/$script:BoabVersion"), @('Accept', 'application/json'), @('Idempotency-Key', $IdempotencyKey))
        if ($Request.Token) { $headers += , @('Authorization', "Bearer $($Request.Token)") }
        if ($null -ne $Request.RunId) { $headers += , @('X-Boab-Run-Id', [string]$Request.RunId) }
        foreach ($header in $headers + $Request.Headers) {
            if (-not $message.Headers.TryAddWithoutValidation($header[0], [string]$header[1])) { [void]$message.Content.Headers.TryAddWithoutValidation($header[0], [string]$header[1]) }
        }
        try {
            $response = $Client.Send($message, [System.Net.Http.HttpCompletionOption]::ResponseHeadersRead, $cancel.Token)
            $stream = $response.Content.ReadAsStream($cancel.Token)
            $body = [System.IO.MemoryStream]::new()
            $chunk = [byte[]]::new(8192)
            while ($body.Length -lt $script:BoabMaxPushResponseBytes -and ($read = $stream.ReadAsync($chunk, 0, $chunk.Length, $cancel.Token).GetAwaiter().GetResult()) -gt 0) { $body.Write($chunk, 0, $read) }
        }
        catch {
            $cause = $_.Exception
            while ($null -ne $cause.InnerException) {
                if ($cause -is [System.OperationCanceledException] -and $cause.InnerException -is [System.TimeoutException]) { throw (New-BoabException "connection timed out after $($Request.ConnectTimeoutSeconds)s") }
                $cause = $cause.InnerException
            }
            if ($cancel.IsCancellationRequested) { throw (New-BoabException "request timed out after $($Request.TimeoutSeconds)s") }
            throw (New-BoabException "send request: $($cause.Message)")
        }
        $text = [System.Text.Encoding]::UTF8.GetString($body.ToArray())
        $id = $null
        foreach ($name in 'X-Request-Id', 'Request-Id', 'X-Correlation-Id') {
            $values = $null
            if ($null -eq $id -and $response.Headers.TryGetValues($name, [ref]$values)) { $id = @($values | Where-Object { $_ })[0] }
        }
        if ($null -eq $id) {
            try { $json = ConvertFrom-BoabJson -Json $text } catch { $json = $null }
            foreach ($name in 'requestId', 'request_id', 'id') { if ($null -eq $id) { $id = Get-BoabJsonStr (Get-BoabJsonField $json $name) } }
        }
        @{ Status = [int]$response.StatusCode; Reason = [string]$response.ReasonPhrase; RequestId = $id; Body = $text.Trim() }
    }
    finally {
        if ($null -ne $response) { $response.Dispose() }
        $message.Dispose()
        $cancel.Dispose()
    }
}

function Send-BoabPush {
    # Post the CBOM, retrying network errors, timeouts and 5xx responses.
    # Returns the line to print.
    param([hashtable]$Request, [hashtable]$Payload)
    $redact = { param([string]$Text) if ($Request.Token) { $Text.Replace($Request.Token, '[REDACTED]') } else { $Text } }
    $describe = {
        param([hashtable]$Reply)
        $text = "HTTP $($Reply.Status) $($Reply.Reason)".Trim()
        if ($null -ne $Reply.RequestId) { $text += " (request id: $($Reply.RequestId))" }
        if ($Reply.Body) {
            $text += ': ' + $Reply.Body.Substring(0, [Math]::Min($Reply.Body.Length, $script:BoabMaxPushBodyShown))
            if ($Reply.Body.Length -gt $script:BoabMaxPushBodyShown) { $text += ' [truncated]' }
        }
        & $redact $text
    }
    $handler = [System.Net.Http.SocketsHttpHandler]::new()
    $handler.AllowAutoRedirect = $false
    $handler.UseCookies = $false
    $handler.ConnectTimeout = [timespan]::FromSeconds([Math]::Max(1, $Request.ConnectTimeoutSeconds))
    $handler.SslOptions.EnabledSslProtocols = [System.Security.Authentication.SslProtocols]'Tls12, Tls13'
    $client = [System.Net.Http.HttpClient]::new($handler)
    $client.Timeout = [System.Threading.Timeout]::InfiniteTimeSpan
    # One key for every attempt, so a receiver can drop duplicates if an attempt
    # succeeded but its response was lost.
    $key = [guid]::NewGuid().ToString()
    $attempts = $Request.Retries + 1
    $target = $Request.Endpoint.Display
    try {
        for ($attempt = 1; ; $attempt++) {
            try {
                $reply = Send-BoabPushOnce -Client $client -Request $Request -Payload $Payload -IdempotencyKey $key
                $failure = & $describe $reply
            }
            catch {
                $reply = $null
                $failure = & $redact (Get-BoabErrorMessage $_)
            }
            if ($null -ne $reply -and $reply.Status -ge 200 -and $reply.Status -lt 300) {
                $line = "pushed CBOM: HTTP $($reply.Status) $($reply.Reason)".TrimEnd()
                if ($null -ne $reply.RequestId) { $line += ", request id $($reply.RequestId)" }
                if ($attempt -gt 1) { $line += " (after $attempt attempts)" }
                return (& $redact $line)
            }
            # 4xx and other statuses that a retry cannot fix.
            if ($null -ne $reply -and $reply.Status -lt 500) { throw (New-BoabException "push to $target rejected: $failure") }
            if ($attempt -ge $attempts) { throw (New-BoabException "push to $target failed after $attempts attempt(s): $failure") }
            $delay = $Request.RetryDelayMs * (1 -shl [Math]::Min($attempt - 1, 5))
            Write-Warning ('push attempt {0}/{1} failed: {2}; retrying in {3}s' -f $attempt, $attempts, $failure, ($delay / 1000).ToString('0.0', $script:BoabInvariant))
            Start-Sleep -Milliseconds $delay
        }
    }
    finally { $client.Dispose() }
}
