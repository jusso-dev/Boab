using System.Security.Cryptography;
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
        ".pem", ".crt", ".cer", ".der", ".p7b", ".p12", ".pfx", ".jks", ".jceks"
    };

    public static Scan ScanDirectory(string rootPath, string? passwordFile = null, string? hostLabel = null, string? name = null)
    {
        var fullRoot = Path.GetFullPath(rootPath);
        if (!Directory.Exists(fullRoot) && !File.Exists(fullRoot))
            throw new InvalidOperationException($"certificate path does not exist: {rootPath}");

        const long MaxPasswordFileBytes = 64 * 1024;
        const long MaxCertFileBytes = 32 * 1024 * 1024;

        string? password = null;
        if (!string.IsNullOrWhiteSpace(passwordFile))
        {
            if (!File.Exists(passwordFile))
                throw new InvalidOperationException($"password file not found: {passwordFile}");
            if (new FileInfo(passwordFile).Length > MaxPasswordFileBytes)
                throw new InvalidOperationException($"password file exceeds the 64 KiB limit: {passwordFile}");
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
            // Hidden entries and symlinks are skipped, as in the Rust edition.
            : Directory.EnumerateFiles(fullRoot, "*", new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = false,
                    AttributesToSkip = FileAttributes.Hidden | FileAttributes.ReparsePoint
                })
                .Where(f => CertExtensions.Contains(Path.GetExtension(f)))
                .OrderBy(f => f, StringComparer.Ordinal)
                .ToArray();

        var errors = new List<string>();
        foreach (var file in files)
        {
            var ext = Path.GetExtension(file).ToLowerInvariant();
            var rel = File.Exists(fullRoot) ? Path.GetFileName(file) : Path.GetRelativePath(fullRoot, file).Replace('\\', '/');
            try
            {
                if (new FileInfo(file).Length > MaxCertFileBytes)
                    throw new InvalidDataException("file exceeds the 32 MiB limit");
                var bytes = File.ReadAllBytes(file);

                void Add(X509Certificate2Collection certs)
                {
                    foreach (var cert in certs)
                    {
                        using (cert) scan.Findings.Add(TlsScanner.BuildCertFinding(scan.Id, rel, cert, cert.RawData));
                    }
                }

                var isJavaStore = bytes.Length >= 4 && bytes[0] is 0xFE or 0xCE;
                if (ext is ".jks" or ".jceks" && isJavaStore)
                {
                    ParseJavaKeystore(scan, rel, host, ext == ".jceks" ? "JCEKS" : "JKS", bytes);
                }
                else if (ext is ".p12" or ".pfx" or ".jks" or ".jceks")
                {
                    // Java 9+ writes PKCS#12 into .jks files by default.
                    Add(X509CertificateLoader.LoadPkcs12Collection(bytes, password));
                }
                else
                {
                    ParsePemOrDer(bytes, Add);
                }
            }
            catch (Exception ex)
            {
                // The reason never includes the password or key bytes.
                errors.Add($"{rel}: {ex.Message}");
            }
        }

        if (errors.Count > 0)
            scan.ErrorMessage = $"incomplete certificate collection: {string.Join("; ", errors)}";

        if (!string.IsNullOrWhiteSpace(hostLabel)) scan.Config["host"] = host;
        // coverage_complete stays unset, as in the Rust edition: a store that could not be read must
        // never retire certificates found by an earlier scan.
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    /// <summary>PEM bundles (certificates and PKCS#7) or one DER certificate or PKCS#7 bundle. Keys and requests are ignored.</summary>
    private static void ParsePemOrDer(byte[] bytes, Action<X509Certificate2Collection> add)
    {
        var text = System.Text.Encoding.Latin1.GetString(bytes);
        if (!text.Contains("-----BEGIN ", StringComparison.Ordinal))
        {
            add(LoadDer(bytes));
            return;
        }
        Exception? failure = null;
        var rest = text.AsSpan();
        var blocks = 0;
        while (PemEncoding.TryFind(rest, out var pem))
        {
            blocks++;
            var label = rest[pem.Label].ToString();
            if (label is "CERTIFICATE" or "X509 CERTIFICATE" or "TRUSTED CERTIFICATE" or "PKCS7" or "PKCS #7 SIGNED DATA" or "CMS")
            {
                try { add(LoadDer(Convert.FromBase64String(rest[pem.Base64Data].ToString()))); }
                catch (Exception ex) { failure = ex; }
            }
            rest = rest[pem.Location.End..];
        }
        if (blocks == 0) throw new InvalidDataException("malformed PEM");
        if (failure != null) throw failure;
    }

    private static X509Certificate2Collection LoadDer(byte[] der)
    {
        if (X509Certificate2.GetCertContentType(der) != X509ContentType.Pkcs7)
            return new X509Certificate2Collection(X509CertificateLoader.LoadCertificate(der));
        var bundle = new X509Certificate2Collection();
#pragma warning disable SYSLIB0057 // X509CertificateLoader has no PKCS#7 replacement; the content type was checked above.
        bundle.Import(der);
#pragma warning restore SYSLIB0057
        return bundle;
    }

    /// <summary>Minimal big-endian JKS/JCEKS reader that skips protected key blobs unread.</summary>
    private static void ParseJavaKeystore(Scan scan, string relPath, string host, string storeType, byte[] data)
    {
        if (data.Length < 12) throw new InvalidDataException("truncated keystore");
        int offset = 0;
        uint magic = ReadU32(data, ref offset);
        if (magic != 0xFEEDFEED && magic != 0xCECECECE) throw new InvalidDataException("unrecognised keystore format");
        uint version = ReadU32(data, ref offset);
        if (version is not (1 or 2)) throw new InvalidDataException($"unsupported keystore version {version}");
        uint count = ReadU32(data, ref offset);

        for (uint i = 0; i < count && offset + 4 <= data.Length; i++)
        {
            uint tag = ReadU32(data, ref offset);
            string alias = ReadUtf(data, ref offset);
            offset += 8; // timestamp

            if (tag == 1) // private key entry: skip protected key bytes unread!
            {
                int keyLen = (int)ReadU32(data, ref offset);
                if (keyLen < 0 || keyLen > data.Length - offset) throw new InvalidDataException("truncated keystore entry");
                offset += keyLen;
                uint certCount = ReadU32(data, ref offset);
                for (uint c = 0; c < certCount; c++)
                {
                    if (version == 2) _ = ReadUtf(data, ref offset);
                    int certLen = (int)ReadU32(data, ref offset);
                    if (certLen < 0 || certLen > data.Length - offset) throw new InvalidDataException("truncated keystore certificate");
                    var der = data[offset..(offset + certLen)];
                    offset += certLen;
                    try
                    {
                        using var x509 = X509CertificateLoader.LoadCertificate(der);
                        scan.Findings.Add(TlsScanner.BuildCertFinding(scan.Id, $"{relPath}:{alias}", x509, der));
                    }
                    catch { }
                }
            }
            else if (tag == 2) // trusted certificate entry
            {
                if (version == 2) _ = ReadUtf(data, ref offset);
                int certLen = (int)ReadU32(data, ref offset);
                if (certLen < 0 || certLen > data.Length - offset) throw new InvalidDataException("truncated keystore certificate");
                var der = data[offset..(offset + certLen)];
                offset += certLen;
                try
                {
                    using var x509 = X509CertificateLoader.LoadCertificate(der);
                    scan.Findings.Add(TlsScanner.BuildCertFinding(scan.Id, $"{relPath}:{alias}", x509, der));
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
                if (i + 1 < count) throw new InvalidDataException("entries after a secret key were not read; use the Rust edition for this store");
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
