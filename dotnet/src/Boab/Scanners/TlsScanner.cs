using System.Buffers.Binary;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

public sealed class TlsScanOptions
{
    public string? RateLimit { get; set; }
    public int TimeoutSeconds { get; set; } = 10;
    public bool ProbeHsts { get; set; }
    /// <summary>Make one extra handshake offering only post-quantum groups.</summary>
    public bool ProbePqc { get; set; }
    public HashSet<string> Exclude { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string? Name { get; set; }
    public bool AirGapped { get; set; } = true;
}

/// <summary>
/// Non-intrusive TLS endpoint scanner using .NET SslStream. Performs a single
/// TLS 1.3/1.2 handshake per target, plus one more with --probe-pqc (zero HTTP
/// traffic), and records negotiated
/// version, cipher suite, key exchange info, ALPN, and full X.509 cert chain.
/// </summary>
public static class TlsScanner
{
    // The default macOS backend stops at TLS 1.2, so TLS 1.3-only endpoints would fail to scan.
    // Other platforms ignore this switch.
    static TlsScanner() => AppContext.SetSwitch("System.Net.Security.UseNetworkFramework", true);

    public static async Task<List<Scan>> ScanTargetsAsync(IEnumerable<string> targets, TlsScanOptions options)
    {
        if (options.ProbeHsts && options.AirGapped)
            throw new InvalidOperationException("--probe-hsts is not allowed in air-gapped mode");

        var delay = string.IsNullOrWhiteSpace(options.RateLimit)
            ? TimeSpan.FromSeconds(1)
            : ParseRateLimit(options.RateLimit)
                ?? throw new InvalidOperationException($"invalid rate limit '{options.RateLimit}' (expected N/second or N/minute, N at least 1)");
        if (options.TimeoutSeconds is < 1 or > MaxTimeoutSeconds)
            throw new InvalidOperationException($"invalid timeout_seconds {options.TimeoutSeconds} (expected 1..={MaxTimeoutSeconds})");
        var scans = new List<Scan>();
        var list = ActiveTargets(targets, options.Exclude);

        for (int i = 0; i < list.Count; i++)
        {
            scans.Add(await ScanOneAsync(list[i], options));
            if (i + 1 < list.Count && delay > TimeSpan.Zero)
                await Task.Delay(delay);
        }
        return scans;
    }

    /// <summary>Upper bound that keeps a stalled endpoint from hanging a batch or CI run.</summary>
    public const int MaxTimeoutSeconds = 600;
    private const long MaxTargetsFileBytes = 4 * 1024 * 1024;

    /// <summary>Endpoints to scan: trimmed, without excluded ones, and each once.</summary>
    public static List<string> ActiveTargets(IEnumerable<string> targets, HashSet<string> exclude)
    {
        // Someone may paste a database URL. Results and messages must not repeat its password.
        targets = targets.ToList();
        if (targets.Any(t => t.Contains('@')))
            throw new InvalidOperationException("a TLS target contains '@': give host:port without a user name or password");
        static string Address(string target) => StartTls.SplitTarget(target.Trim()).Address;
        var excluded = exclude.Select(Address).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return targets.Select(t => t.Trim()).Where(t => t.Length > 0 && !excluded.Contains(Address(t)))
            .DistinctBy(Address, StringComparer.OrdinalIgnoreCase).ToList();
    }

    /// <summary>One endpoint per line; blank lines and `#` comments are ignored.</summary>
    public static List<string> ReadTargetsFile(string path)
    {
        if (!File.Exists(path)) throw new InvalidOperationException($"TLS targets file not found: {path}");
        if (new FileInfo(path).Length > MaxTargetsFileBytes) throw new InvalidOperationException($"TLS targets file {path} exceeds maximum size of {MaxTargetsFileBytes} bytes");
        return BoabWorkspace.ReadText(path).Split('\n').Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')).ToList();
    }

    public static TimeSpan? ParseRateLimit(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var parts = raw.Split('/', 2);
        if (parts.Length != 2) return null;
        if (!uint.TryParse(parts[0].Trim(), out var n) || n == 0) return null;
        return parts[1].Trim().ToLowerInvariant() switch
        {
            "second" or "sec" or "s" => TimeSpan.FromMilliseconds(1000.0 / n),
            "minute" or "min" => TimeSpan.FromMilliseconds(60_000.0 / n),
            _ => null
        };
    }

    public static (string Host, int Port) ParseTarget(string target)
    {
        if (target.Contains("://", StringComparison.Ordinal))
            throw new InvalidOperationException($"unknown prefix in {target}: use host:port, https:// or a protocol such as postgres://");
        string host, portStr;
        if (target.StartsWith('['))
        {
            var sep = target.IndexOf("]:", StringComparison.Ordinal);
            if (sep < 0) throw new InvalidOperationException($"target must be host:port, got {target}");
            host = target[1..sep];
            portStr = target[(sep + 2)..];
        }
        else
        {
            var sep = target.LastIndexOf(':');
            if (sep < 0) throw new InvalidOperationException($"target must be host:port, got {target}");
            host = target[..sep];
            portStr = target[(sep + 1)..];
        }
        if (string.IsNullOrWhiteSpace(host) || !int.TryParse(portStr, out var port) || port is < 1 or > 65535)
            throw new InvalidOperationException($"invalid host:port target {target}");
        return (host, port);
    }

    private static async Task<Scan> ScanOneAsync(string given, TlsScanOptions options)
    {
        var (target, protocol) = StartTls.SplitTarget(given);
        var scan = new Scan
        {
            Name = options.Name ?? $"tls:{target}",
            ScanType = ScanType.TlsEndpoint,
            Status = ScanStatus.Running,
            Target = target
        };

        var stage = "TCP connect";
        try
        {
            var (host, port) = ParseTarget(target);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(options.TimeoutSeconds));
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, cts.Token);
            if (protocol is not null)
            {
                stage = $"{protocol} STARTTLS";
                try
                {
                    await StartTls.NegotiateAsync(protocol, tcp.GetStream(), cts.Token);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    throw new InvalidOperationException($"{stage}: {ex.Message}", ex);
                }
            }
            stage = "TLS handshake";

            var chainDer = new List<byte[]>();
            SslPolicyErrors? policyErrors = null;

            using var ssl = new SslStream(tcp.GetStream(), leaveInnerStreamOpen: false, (_, cert, chain, errors) =>
            {
                policyErrors = errors;
                if (chain != null && chain.ChainElements.Count > 0)
                {
                    foreach (var el in chain.ChainElements)
                        chainDer.Add(el.Certificate.RawData);
                }
                else if (cert != null)
                {
                    chainDer.Add(cert.GetRawCertData());
                }
                // Recorded, not enforced: Boab inventories what an endpoint presents and sends it no
                // data, so an internal CA or an expired certificate is a result, not a failure.
                return true;
            });

            var authOpts = new SslClientAuthenticationOptions
            {
                TargetHost = host,
                EnabledSslProtocols = SslProtocols.Tls13 | SslProtocols.Tls12,
                // Chain building must not fetch issuers or revocation lists: only the target is contacted.
                CertificateChainPolicy = new X509ChainPolicy
                {
                    RevocationMode = X509RevocationMode.NoCheck,
                    DisableCertificateDownloads = true
                }
            };

            await ssl.AuthenticateAsClientAsync(authOpts, cts.Token);

            var version = ssl.SslProtocol switch
            {
                SslProtocols.Tls13 => "TLSv1.3",
                SslProtocols.Tls12 => "TLSv1.2",
                _ => ssl.SslProtocol.ToString()
            };
            var cipher = ssl.NegotiatedCipherSuite.ToString();
            // SslStream does not report the key exchange group. TLS 1.2 only has classical groups; for
            // TLS 1.3 the group may be a PQ hybrid, so it is recorded as unknown rather than guessed.
            var pqcStatus = ssl.SslProtocol == SslProtocols.Tls12 ? "vulnerable" : "unknown";

            var alpn = ssl.NegotiatedApplicationProtocol.Protocol.Length > 0
                ? System.Text.Encoding.UTF8.GetString(ssl.NegotiatedApplicationProtocol.Protocol.Span)
                : null;
            // Finish with this connection first, so a target never sees two at once.
            await ssl.DisposeAsync();
            tcp.Dispose();

            // Probe even after TLS 1.2: the platform TLS policy may not have offered TLS 1.3.
            var probe = options.ProbePqc ? await ProbePqcAsync(host, port, protocol, options.TimeoutSeconds) : null;

            var epEvidence = new JsonObject
            {
                ["kind"] = "tls_endpoint",
                ["target"] = target,
                ["tls_version"] = version,
                ["cipher_suite"] = cipher,
                ["negotiated_group"] = null,
                ["certificate_trusted"] = policyErrors == SslPolicyErrors.None,
                ["alpn"] = alpn,
                ["pqc_status"] = pqcStatus
            };
            if (protocol is not null) epEvidence["starttls"] = protocol;
            if (probe is not null)
            {
                // Record what a post-quantum capable client negotiates.
                var group = probe.Group is { } code ? PqcProbeGroups.First(g => g.Code == code) : default;
                if (probe.Group is not null)
                {
                    epEvidence["negotiated_group"] = group.Name;
                    epEvidence["negotiated_group_codepoint"] = group.Code;
                    epEvidence["pqc_status"] = group.Status;
                }
                else if (probe.Outcome == "not_supported")
                {
                    epEvidence["pqc_status"] = "vulnerable"; // every post-quantum group was refused
                }
                epEvidence["pqc_probe"] = probe.Outcome;
                epEvidence["classical_group"] = null; // SslStream does not report it
            }

            scan.Findings.Add(new Finding
            {
                ScanId = scan.Id,
                SourceType = SourceType.Host,
                SourceLocation = target,
                Evidence = epEvidence,
                Confidence = Confidence.High
            });

            foreach (var der in chainDer)
            {
                try
                {
                    using var x509 = X509CertificateLoader.LoadCertificate(der);
                    scan.Findings.Add(CertificateFinding.Create(scan.Id, target, x509, der));
                }
                catch { /* skip malformed chain element */ }
            }

            scan.Status = ScanStatus.Completed;
        }
        catch (Exception ex)
        {
            scan.Status = ScanStatus.Failed;
            scan.ErrorMessage = $"TLS handshake failed: {(ex is OperationCanceledException ? $"{stage} timeout" : ex.Message)}";
        }

        scan.Config["coverage_complete"] = scan.Status == ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    /// <summary>IANA name of a key exchange group, or `unknown`.</summary>
    internal static string GroupName(int codepoint) => codepoint switch
    {
        0x0017 => "secp256r1",
        0x0018 => "secp384r1",
        0x0019 => "secp521r1",
        0x001D => "x25519",
        0x001E => "x448",
        0x0100 => "ffdhe2048",
        0x0101 => "ffdhe3072",
        0x0102 => "ffdhe4096",
        0x0103 => "ffdhe6144",
        0x0104 => "ffdhe8192",
        0x0200 => "MLKEM512",
        0x0201 => "MLKEM768",
        0x0202 => "MLKEM1024",
        0x11EB => "SecP256r1MLKEM768",
        0x11EC => "X25519MLKEM768",
        0x11ED => "SecP384r1MLKEM1024",
        0x6399 => "X25519Kyber768Draft00",
        _ => "unknown"
    };

    public sealed record PqcProbe(string Outcome, int? Group);

    /// <summary>Finalised post-quantum groups offered by --probe-pqc, strongest hybrid first.</summary>
    private static readonly (int Code, string Name, string Status)[] PqcProbeGroups =
    [
        (0x11ED, "SecP384r1MLKEM1024", "hybrid"),
        (0x11EC, "X25519MLKEM768", "hybrid"),
        (0x11EB, "SecP256r1MLKEM768", "hybrid"),
        (0x0202, "MLKEM1024", "resistant"),
        (0x0201, "MLKEM768", "resistant")
    ];

    /// <summary>The fixed ServerHello.random that marks a HelloRetryRequest (RFC 8446, 4.1.3).</summary>
    private static readonly byte[] HelloRetryRandom =
        Convert.FromHexString("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C");

    /// <summary>
    /// Offer only post-quantum groups with an empty key share. RFC 8446 (4.2.8) makes a server that
    /// supports one name it in a HelloRetryRequest, so support is proven without implementing ML-KEM.
    /// </summary>
    private static async Task<PqcProbe> ProbePqcAsync(string host, int port, string? protocol, int timeoutSeconds)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(timeoutSeconds));
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, cts.Token);
            var stream = tcp.GetStream();
            if (protocol is not null) await StartTls.NegotiateAsync(protocol, stream, cts.Token);
            await stream.WriteAsync(PqcProbeClientHello(host), cts.Token);
            var header = new byte[5];
            await stream.ReadExactlyAsync(header, cts.Token);
            var length = BinaryPrimitives.ReadUInt16BigEndian(header.AsSpan(3));
            if (length > 16 * 1024) return new PqcProbe("inconclusive", null);
            var body = new byte[length];
            await stream.ReadExactlyAsync(body, cts.Token);
            return ClassifyPqcProbeReply(header[0], body);
        }
        catch (Exception ex) when (ex is IOException or SocketException or OperationCanceledException or InvalidOperationException)
        {
            return new PqcProbe("inconclusive", null);
        }
    }

    private static byte[] PqcProbeClientHello(string host)
    {
        static byte[] U16(int v) => [(byte)(v >> 8), (byte)v];
        static byte[] U16List(params int[] values) => [.. U16(values.Length * 2), .. values.SelectMany(U16)];
        static byte[] Extension(int code, byte[] data) => [.. U16(code), .. U16(data.Length), .. data];

        byte[] sni = [];
        if (!System.Net.IPAddress.TryParse(host, out _))
        {
            var name = System.Text.Encoding.ASCII.GetBytes(host.TrimEnd('.'));
            sni = Extension(0x0000, [.. U16(name.Length + 3), 0, .. U16(name.Length), .. name]);
        }
        byte[] extensions =
        [
            .. sni,
            .. Extension(0x002B, [2, 0x03, 0x04]), // supported_versions: TLS 1.3
            .. Extension(0x000A, U16List([.. PqcProbeGroups.Select(g => g.Code)])),
            .. Extension(0x000D, U16List(0x0403, 0x0503, 0x0603, 0x0807, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601, 0x0904, 0x0905, 0x0906)),
            .. Extension(0x0033, [0, 0]) // key_share: none, please choose a group
        ];
        byte[] hello =
        [
            0x03, 0x03, .. RandomNumberGenerator.GetBytes(32),
            32, .. RandomNumberGenerator.GetBytes(32), // legacy_session_id, for middlebox compatibility
            .. U16List(0x1302, 0x1301, 0x1303), 1, 0,
            .. U16(extensions.Length), .. extensions
        ];
        return [22, 0x03, 0x01, .. U16(hello.Length + 4), 1, 0, .. U16(hello.Length), .. hello];
    }

    /// <summary>Interpret the first TLS record sent in reply to the probe.</summary>
    public static PqcProbe ClassifyPqcProbeReply(byte contentType, ReadOnlySpan<byte> body)
    {
        // handshake_failure, protocol_version and insufficient_security all mean the server found
        // nothing acceptable in a post-quantum-only offer.
        if (contentType == 21 && body.Length == 2 && body[1] is 40 or 70 or 71)
            return new PqcProbe("not_supported", null);
        if (contentType == 22 && HelloRetryGroup(body) is { } group && PqcProbeGroups.Any(g => g.Code == group))
            return new PqcProbe("supported", group);
        return new PqcProbe("inconclusive", null);
    }

    private static int? HelloRetryGroup(ReadOnlySpan<byte> body)
    {
        if (body.Length < 39 || body[0] != 2 || !body.Slice(6, 32).SequenceEqual(HelloRetryRandom)) return null;
        // session id, then cipher suite (2), compression (1) and extensions length (2)
        var offset = 39 + body[38] + 5;
        while (offset + 4 <= body.Length)
        {
            var code = BinaryPrimitives.ReadUInt16BigEndian(body[offset..]);
            var length = BinaryPrimitives.ReadUInt16BigEndian(body[(offset + 2)..]);
            offset += 4;
            if (offset + length > body.Length) return null;
            if (code == 0x0033) return length == 2 ? BinaryPrimitives.ReadUInt16BigEndian(body[offset..]) : null;
            offset += length;
        }
        return null;
    }
}
