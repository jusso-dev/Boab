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
    public HashSet<string> Exclude { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public string? Name { get; set; }
    public bool AirGapped { get; set; } = true;
}

/// <summary>
/// Non-intrusive TLS endpoint scanner using .NET SslStream. Performs a single
/// TLS 1.3/1.2 handshake per target (zero HTTP traffic) and records negotiated
/// version, cipher suite, key exchange info, ALPN, and full X.509 cert chain.
/// </summary>
public static class TlsScanner
{
    public static async Task<List<Scan>> ScanTargetsAsync(IEnumerable<string> targets, TlsScanOptions options)
    {
        if (options.ProbeHsts && options.AirGapped)
            throw new InvalidOperationException("--probe-hsts is not allowed in air-gapped mode");

        var delay = string.IsNullOrWhiteSpace(options.RateLimit)
            ? TimeSpan.FromSeconds(1)
            : ParseRateLimit(options.RateLimit)
                ?? throw new InvalidOperationException($"invalid rate limit '{options.RateLimit}' (expected N/second or N/minute, N at least 1)");
        var scans = new List<Scan>();
        var list = targets.Where(t => !options.Exclude.Contains(t)).ToList();

        for (int i = 0; i < list.Count; i++)
        {
            scans.Add(await ScanOneAsync(list[i], options));
            if (i + 1 < list.Count && delay > TimeSpan.Zero)
                await Task.Delay(delay);
        }
        return scans;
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

    private static async Task<Scan> ScanOneAsync(string target, TlsScanOptions options)
    {
        var scan = new Scan
        {
            Name = options.Name ?? $"tls:{target}",
            ScanType = ScanType.TlsEndpoint,
            Status = ScanStatus.Running,
            Target = target
        };

        try
        {
            var (host, port) = ParseTarget(target);
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(options.TimeoutSeconds));
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(host, port, cts.Token);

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

            var epEvidence = new JsonObject
            {
                ["kind"] = "tls_endpoint",
                ["target"] = target,
                ["tls_version"] = version,
                ["cipher_suite"] = cipher,
                ["negotiated_group"] = null,
                ["certificate_trusted"] = policyErrors == SslPolicyErrors.None,
                ["alpn"] = ssl.NegotiatedApplicationProtocol.Protocol.Length > 0
                    ? System.Text.Encoding.UTF8.GetString(ssl.NegotiatedApplicationProtocol.Protocol.Span)
                    : null,
                ["pqc_status"] = pqcStatus
            };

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
                    scan.Findings.Add(BuildCertFinding(scan.Id, target, x509, der));
                }
                catch { /* skip malformed chain element */ }
            }

            scan.Status = ScanStatus.Completed;
        }
        catch (Exception ex)
        {
            scan.Status = ScanStatus.Failed;
            scan.ErrorMessage = $"TLS handshake failed: {ex.Message}";
        }

        scan.Config["coverage_complete"] = scan.Status == ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    public static Finding BuildCertFinding(Guid scanId, string locationPrefix, X509Certificate2 cert, byte[] der)
    {
        var sigAlg = CertificateAlgorithms.SignatureName(cert.SignatureAlgorithm.Value ?? "unknown");
        var pkOid = cert.PublicKey.Oid.Value ?? "";
        var pkName = CertificateAlgorithms.KeyName(pkOid);
        int? keyBits = null;
        string? nonNistCurve = null;
        try
        {
            if (cert.GetRSAPublicKey() is { } rsa) keyBits = rsa.KeySize;
            else if (cert.GetECDsaPublicKey() is { } ec)
            {
                keyBits = ec.KeySize;
                try
                {
                    var curveOid = ec.ExportParameters(false).Curve.Oid?.Value;
                    nonNistCurve = CertificateAlgorithms.NonNistCurveName(curveOid);
                }
                catch { /* unsupported curve export */ }
            }
            else if (cert.GetDSAPublicKey() is { } dsa) keyBits = dsa.KeySize;
        }
        catch { /* non-standard key */ }

        var fp = BoabWorkspace.Sha256Hex(der);
        var pqc = CertificateAlgorithms.Status(sigAlg, pkName);
        var ev = new JsonObject
        {
            ["kind"] = "tls_certificate",
            ["target"] = locationPrefix,
            ["subject"] = cert.Subject,
            ["issuer"] = cert.Issuer,
            ["signature_algorithm"] = sigAlg,
            ["signature_algorithm_oid"] = cert.SignatureAlgorithm.Value ?? "",
            ["public_key_algorithm"] = pkName,
            ["public_key_algorithm_oid"] = pkOid,
            ["public_key_bits"] = keyBits,
            ["not_before_unix"] = new DateTimeOffset(cert.NotBefore.ToUniversalTime()).ToUnixTimeSeconds(),
            ["not_after_unix"] = new DateTimeOffset(cert.NotAfter.ToUniversalTime()).ToUnixTimeSeconds(),
            ["fingerprint_sha256"] = fp,
            ["pqc_status"] = pqc.WireName()
        };
        if (nonNistCurve != null) ev["public_key_curve"] = nonNistCurve;

        return new Finding
        {
            ScanId = scanId,
            SourceType = SourceType.CertSubject,
            SourceLocation = $"{locationPrefix}|{cert.Subject}",
            Evidence = ev,
            Confidence = Confidence.High
        };
    }
}
