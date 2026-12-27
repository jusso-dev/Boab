using System.Globalization;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Authentication;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Boab.Reports;

namespace Boab.Core;

/// <summary>
/// `boab push`: one authenticated POST of a CycloneDX CBOM to the endpoint the user configures, and
/// nowhere else. Port of the Rust edition's `src/push.rs`. Redirects are not followed. The token is only
/// written into the Authorization header: it is never logged, never part of an error message, and is
/// redacted from any response text that Boab prints.
/// </summary>
internal sealed partial class CbomPush
{
    private const long MaxCbomBytes = 64 * 1024 * 1024;
    private const int MaxResponseBytes = 1024 * 1024;
    /// <summary>Response bodies are shown in error messages up to this many characters.</summary>
    private const int MaxBodyShown = 2048;
    /// <summary>Headers Boab sets itself; `--header` may not override them.</summary>
    private static readonly string[] ReservedHeaders = ["host", "content-length", "content-type", "transfer-encoding", "connection", "authorization"];

    [GeneratedRegex(@"^[A-Za-z0-9!#$%&'*+\-.^_`|~]+\z")]
    private static partial Regex HeaderName();
    [GeneratedRegex(@"^[\x20-\x7E]{1,200}\z")]
    private static partial Regex ValidRunId();
    [GeneratedRegex(@"^[0-9.]+\z")]
    private static partial Regex ValidSpecVersion();

    private readonly Uri _url;
    /// <summary>The URL without its query string, which may carry secrets.</summary>
    private readonly string _display;
    private readonly string _token;
    private readonly List<(string Name, string Value)> _headers;
    private readonly string? _runId;

    public int ConnectTimeoutSeconds { get; init; } = 10;
    public int TimeoutSeconds { get; init; } = 60;
    public int Retries { get; init; } = 3;
    public int RetryDelayMs { get; init; } = 1000;

    /// <summary>Checks every option before anything is read or sent.</summary>
    public CbomPush(string? url, string? token, IEnumerable<string> headers, string? runId, bool insecure)
    {
        if (string.IsNullOrWhiteSpace(url)) throw new InvalidOperationException("no push URL configured; pass --url or set BOAB_PUSH_URL");
        (_url, _display) = ParseUrl(url.Trim());
        if (_url.Scheme != Uri.UriSchemeHttps && !insecure)
            throw new InvalidOperationException($"refusing to push over plain HTTP to {_display}; use https:// or pass --insecure");
        _headers = headers.Select(ParseHeader).ToList();
        if (runId is not null && !ValidRunId().IsMatch(runId)) throw new InvalidOperationException("--run-id must be 1-200 printable ASCII characters");
        _runId = runId;
        // Secrets pasted from files or CI settings often carry a trailing newline. A control character
        // would also break (or inject into) the Authorization header.
        _token = (token ?? "").Trim();
        if (_token.Any(char.IsControl)) throw new InvalidOperationException("push token contains control characters; check BOAB_PUSH_TOKEN or --token");
    }

    private static (Uri Url, string Display) ParseUrl(string url)
    {
        if (!url.StartsWith("https://", StringComparison.Ordinal) && !url.StartsWith("http://", StringComparison.Ordinal))
            throw new InvalidOperationException("push URL must start with https:// (or http:// with --insecure)");
        var text = url.Split('#')[0];
        var authority = text[(text.IndexOf("//", StringComparison.Ordinal) + 2)..].Split('/', '?')[0];
        if (authority.Contains('@')) throw new InvalidOperationException("push URL must not contain credentials; use --token or BOAB_PUSH_TOKEN");
        if (authority.Length == 0 || text.Any(c => char.IsControl(c) || c == ' ')) throw new InvalidOperationException("push URL has no valid host, or contains invalid characters");
        // Keep the path exactly as given.
        if (!Uri.TryCreate(text, new UriCreationOptions { DangerousDisablePathAndQueryCanonicalization = true }, out var parsed) || parsed.Port == 0)
            throw new InvalidOperationException("invalid host or port in push URL");
        return (parsed, $"{parsed.Scheme}://{parsed.Authority}{parsed.PathAndQuery.Split('?')[0]}");
    }

    /// <summary>`key=value` or `key: value`.</summary>
    private static (string Name, string Value) ParseHeader(string raw)
    {
        var at = raw.IndexOfAny(['=', ':']);
        if (at < 0) throw new InvalidOperationException("--header must be key=value");
        var (name, value) = (raw[..at].Trim(), raw[(at + 1)..].Trim());
        if (!HeaderName().IsMatch(name)) throw new InvalidOperationException("invalid header name in --header");
        if (value.Any(c => char.IsControl(c) && c != '\t')) throw new InvalidOperationException($"header {name} has a value with invalid control characters");
        if (ReservedHeaders.Contains(name.ToLowerInvariant())) throw new InvalidOperationException($"header {name} is set by boab and cannot be overridden with --header");
        return (name, value);
    }

    /// <summary>Reads and checks a CBOM. `-` is standard input.</summary>
    public static (byte[] Bytes, string SpecVersion) LoadCbom(string path)
    {
        byte[] bytes;
        try
        {
            using var source = path == "-" ? Console.OpenStandardInput() : File.OpenRead(path);
            bytes = ReadUpTo(source, MaxCbomBytes + 1, CancellationToken.None);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"read CBOM {path} (run `boab report --format cbom` first, or pass --file): {ex.Message}");
        }
        if (bytes.Length > MaxCbomBytes) throw new InvalidOperationException($"CBOM {path} exceeds {MaxCbomBytes} byte limit");
        JsonNode? document;
        try { document = JsonNode.Parse(bytes); }
        catch (JsonException ex) { throw new InvalidOperationException($"CBOM is not valid JSON: {ex.Message}"); }
        if (Text(document, "bomFormat") != "CycloneDX") throw new InvalidOperationException("CBOM must have \"bomFormat\": \"CycloneDX\"");
        var version = Text(document, "specVersion");
        return version is not null && ValidSpecVersion().IsMatch(version) ? (bytes, version) : throw new InvalidOperationException("CBOM has no valid specVersion");
    }

    private static string? Text(JsonNode? node, string name) =>
        node is JsonObject o && o[name] is JsonValue v && v.TryGetValue<string>(out var text) ? text : null;

    private static byte[] ReadUpTo(Stream source, long limit, CancellationToken cancel)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[65536];
        int read;
        while (buffer.Length < limit && (read = source.ReadAsync(chunk, cancel).AsTask().GetAwaiter().GetResult()) > 0) buffer.Write(chunk, 0, read);
        return buffer.ToArray();
    }

    private sealed record Reply(int Status, string Reason, string? RequestId, string Body);

    /// <summary>Posts the CBOM, retrying network errors, timeouts and 5xx responses. Returns the line to print.</summary>
    public string Send(byte[] cbom, string specVersion)
    {
        using var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            ConnectTimeout = TimeSpan.FromSeconds(ConnectTimeoutSeconds),
            SslOptions = new SslClientAuthenticationOptions { EnabledSslProtocols = SslProtocols.Tls12 | SslProtocols.Tls13 }
        };
        using var client = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
        // One key for every attempt, so a receiver can drop duplicates if an attempt succeeded but its
        // response was lost.
        var key = Guid.NewGuid().ToString();
        var attempts = Retries + 1;
        for (var attempt = 1; ; attempt++)
        {
            string failure;
            try
            {
                var reply = SendOnce(client, cbom, specVersion, key);
                if (reply.Status is >= 200 and < 300)
                {
                    var line = $"pushed CBOM: HTTP {reply.Status} {reply.Reason}".TrimEnd();
                    if (reply.RequestId is not null) line += $", request id {reply.RequestId}";
                    return Redact(attempt > 1 ? $"{line} (after {attempt} attempts)" : line);
                }
                failure = Redact(Describe(reply));
                // 4xx and other statuses that a retry cannot fix.
                if (reply.Status < 500) throw new InvalidOperationException($"push to {_display} rejected: {failure}");
            }
            catch (HttpRequestException ex) { failure = Redact($"send request: {ex.GetBaseException().Message}"); }
            catch (IOException ex) { failure = Redact($"read response: {ex.Message}"); }
            catch (TimeoutException ex) { failure = ex.Message; }
            if (attempt >= attempts) throw new InvalidOperationException($"push to {_display} failed after {attempts} attempt(s): {failure}");
            var delay = TimeSpan.FromMilliseconds((double)RetryDelayMs * (1 << Math.Min(attempt - 1, 5)));
            Console.Error.WriteLine($"warning: push attempt {attempt}/{attempts} failed: {failure}; retrying in {delay.TotalSeconds.ToString("0.0", CultureInfo.InvariantCulture)}s");
            Thread.Sleep(delay);
        }
    }

    private Reply SendOnce(HttpClient client, byte[] cbom, string specVersion, string idempotencyKey)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, _url) { Content = new ByteArrayContent(cbom) };
        request.Content.Headers.ContentType = MediaTypeHeaderValue.Parse($"application/vnd.cyclonedx+json; version={specVersion}");
        var headers = new List<(string Name, string Value)> { ("User-Agent", $"boab/{ReportWriters.Version}"), ("Accept", "application/json"), ("Idempotency-Key", idempotencyKey) };
        if (_token.Length > 0) headers.Add(("Authorization", $"Bearer {_token}"));
        if (_runId is not null) headers.Add(("X-Boab-Run-Id", _runId));
        foreach (var (name, value) in headers.Concat(_headers))
            if (!request.Headers.TryAddWithoutValidation(name, value)) request.Content.Headers.TryAddWithoutValidation(name, value);

        using var cancel = new CancellationTokenSource(TimeSpan.FromSeconds(TimeoutSeconds));
        try
        {
            using var response = client.Send(request, HttpCompletionOption.ResponseHeadersRead, cancel.Token);
            using var stream = response.Content.ReadAsStream(cancel.Token);
            var body = Encoding.UTF8.GetString(ReadUpTo(stream, MaxResponseBytes, cancel.Token)).Trim();
            return new Reply((int)response.StatusCode, response.ReasonPhrase ?? "", RequestId(response, body), body);
        }
        catch (OperationCanceledException ex)
        {
            throw new TimeoutException(cancel.IsCancellationRequested || ex.InnerException is not TimeoutException
                ? $"request timed out after {TimeoutSeconds}s"
                : $"connection timed out after {ConnectTimeoutSeconds}s");
        }
    }

    /// <summary>From a common response header, or a JSON field.</summary>
    private static string? RequestId(HttpResponseMessage response, string body)
    {
        foreach (var name in new[] { "X-Request-Id", "Request-Id", "X-Correlation-Id" })
            if (response.Headers.TryGetValues(name, out var values) && values.FirstOrDefault(v => v.Length > 0) is { } id) return id;
        try
        {
            var json = JsonNode.Parse(body);
            return Text(json, "requestId") ?? Text(json, "request_id") ?? Text(json, "id");
        }
        catch (JsonException) { return null; }
    }

    private static string Describe(Reply reply)
    {
        var text = $"HTTP {reply.Status} {reply.Reason}".Trim();
        if (reply.RequestId is not null) text += $" (request id: {reply.RequestId})";
        if (reply.Body.Length > 0) text += $": {(reply.Body.Length > MaxBodyShown ? reply.Body[..MaxBodyShown] + " [truncated]" : reply.Body)}";
        return text;
    }

    /// <summary>Removes the token from text that came from the network, in case a server echoes it.</summary>
    private string Redact(string text) => _token.Length > 0 ? text.Replace(_token, "[REDACTED]", StringComparison.Ordinal) : text;
}
