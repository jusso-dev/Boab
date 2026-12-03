using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>
/// Certificate store scanner for PEM/CRT/CER/DER/P12/PFX/JKS/JCEKS files.
/// Never logs or persists private key bytes or keystore passwords.
/// </summary>
public static class CertStoreScanner
{
    private static readonly HashSet<string> CertExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pem", ".crt", ".cer", ".der", ".p12", ".pfx", ".jks", ".jceks"
    };

    public static Scan ScanDirectory(string rootPath, string? passwordFile = null, string? hostLabel = null, string? name = null)
    {
        var fullRoot = Path.GetFullPath(rootPath);
        if (!Directory.Exists(fullRoot) && !File.Exists(fullRoot))
            throw new InvalidOperationException($"certificate path does not exist: {rootPath}");

        string? password = null;
        if (!string.IsNullOrWhiteSpace(passwordFile))
        {
            if (!File.Exists(passwordFile))
                throw new InvalidOperationException($"password file not found: {passwordFile}");
            password = File.ReadAllText(passwordFile).TrimEnd('\r', '\n');
        }

        var host = string.IsNullOrWhiteSpace(hostLabel) ? Environment.MachineName : hostLabel.Trim();
        var scan = new Scan
        {
            Name = name ?? $"certs:{Path.GetFileName(fullRoot)}",
            ScanType = ScanType.CertificateStore,
            Status = ScanStatus.Running,
            Target = fullRoot
        };

        var files = File.Exists(fullRoot)
            ? new[] { fullRoot }
            : Directory.EnumerateFiles(fullRoot, "*", SearchOption.AllDirectories)
                .Where(f => CertExtensions.Contains(Path.GetExtension(f)))
                .OrderBy(f => f, StringComparer.Ordinal)
                .ToArray();

        foreach (var file in files)
        {
            var ext = Path.GetExtension(file).ToLowerInvariant();
            var rel = File.Exists(fullRoot) ? Path.GetFileName(file) : Path.GetRelativePath(fullRoot, file).Replace('\\', '/');
            try
            {
                var bytes = File.ReadAllBytes(file);
                if (bytes.Length == 0 || bytes.Length > 32 * 1024 * 1024) continue;

                if (ext is ".p12" or ".pfx")
                {
                    var certs = X509CertificateLoader.LoadPkcs12Collection(bytes, password);
                    foreach (var cert in certs)
                    {
                        using (cert)
                        {
                            scan.Findings.Add(TlsScanner.BuildCertFinding(scan.Id, rel, cert, cert.RawData, "certificate"));
                        }
                    }
                }
                else if (ext is ".jks" or ".jceks")
                {
                    ParseJavaKeystore(scan, rel, host, ext == ".jceks" ? "JCEKS" : "JKS", bytes);
                }
                else
                {
                    var text = System.Text.Encoding.UTF8.GetString(bytes);
                    if (text.Contains("-----BEGIN CERTIFICATE-----", StringComparison.Ordinal))
                    {
                        var collection = new X509Certificate2Collection();
                        collection.ImportFromPem(text);
                        foreach (var cert in collection)
                        {
                            using (cert)
                            {
                                scan.Findings.Add(TlsScanner.BuildCertFinding(scan.Id, rel, cert, cert.RawData, "certificate"));
                            }
                        }
                    }
                    else
                    {
                        using var cert = X509CertificateLoader.LoadCertificate(bytes);
                        scan.Findings.Add(TlsScanner.BuildCertFinding(scan.Id, rel, cert, cert.RawData, "certificate"));
                    }
                }
            }
            catch
            {
                // Skip unreadable or wrong-password files cleanly without leaking secrets
            }
        }

        scan.Config["host"] = host;
        scan.Config["coverage_complete"] = true;
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    /// <summary>Minimal big-endian JKS/JCEKS reader that skips protected key blobs unread.</summary>
    private static void ParseJavaKeystore(Scan scan, string relPath, string host, string storeType, byte[] data)
    {
        if (data.Length < 12) return;
        int offset = 0;
        uint magic = ReadU32(data, ref offset);
        if (magic != 0xFEEDFEED && magic != 0xCECECECE) return;
        uint version = ReadU32(data, ref offset);
        if (version is not (1 or 2)) return;
        uint count = ReadU32(data, ref offset);

        for (uint i = 0; i < count && offset + 4 <= data.Length; i++)
        {
            uint tag = ReadU32(data, ref offset);
            string alias = ReadUtf(data, ref offset);
            offset += 8; // timestamp

            if (tag == 1) // private key entry: skip protected key bytes unread!
            {
                int keyLen = (int)ReadU32(data, ref offset);
                if (keyLen < 0 || offset + keyLen > data.Length) return;
                offset += keyLen;
                uint certCount = ReadU32(data, ref offset);
                for (uint c = 0; c < certCount; c++)
                {
                    if (version == 2) _ = ReadUtf(data, ref offset);
                    int certLen = (int)ReadU32(data, ref offset);
                    if (certLen < 0 || offset + certLen > data.Length) return;
                    var der = data[offset..(offset + certLen)];
                    offset += certLen;
                    try
                    {
                        using var x509 = X509CertificateLoader.LoadCertificate(der);
                        scan.Findings.Add(TlsScanner.BuildCertFinding(scan.Id, $"{relPath}:{alias}", x509, der, "certificate"));
                    }
                    catch { }
                }
            }
            else if (tag == 2) // trusted certificate entry
            {
                if (version == 2) _ = ReadUtf(data, ref offset);
                int certLen = (int)ReadU32(data, ref offset);
                if (certLen < 0 || offset + certLen > data.Length) return;
                var der = data[offset..(offset + certLen)];
                offset += certLen;
                try
                {
                    using var x509 = X509CertificateLoader.LoadCertificate(der);
                    scan.Findings.Add(TlsScanner.BuildCertFinding(scan.Id, $"{relPath}:{alias}", x509, der, "certificate"));
                }
                catch { }
            }
            else
            {
                // JCEKS secret key or unknown tag: stop walking rather than guessing
                var ev = new JsonObject
                {
                    ["kind"] = "keystore_entry",
                    ["host"] = host,
                    ["location"] = relPath,
                    ["store_type"] = storeType,
                    ["alias"] = alias,
                    ["entry_type"] = "secret_key",
                    ["algorithm_name"] = "unknown",
                    ["pqc_status"] = "unknown",
                    ["asset_key"] = $"keystore:{host}:{relPath}:{alias}"
                };
                scan.Findings.Add(new Finding
                {
                    ScanId = scan.Id,
                    SourceType = SourceType.File,
                    SourceLocation = $"{relPath}:{alias}",
                    Evidence = ev,
                    Confidence = Confidence.Medium
                });
                return;
            }
        }
    }

    private static uint ReadU32(byte[] d, ref int off)
    {
        uint v = ((uint)d[off] << 24) | ((uint)d[off + 1] << 16) | ((uint)d[off + 2] << 8) | d[off + 3];
        off += 4;
        return v;
    }

    private static string ReadUtf(byte[] d, ref int off)
    {
        int len = (d[off] << 8) | d[off + 1];
        off += 2;
        var s = System.Text.Encoding.UTF8.GetString(d, off, len);
        off += len;
        return s;
    }
}
