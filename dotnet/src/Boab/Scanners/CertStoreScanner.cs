using System.Security.Cryptography.X509Certificates;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>
/// Scanner for certificate files, PKCS#7 bundles and PKCS#12, JKS and JCEKS keystores. Follows the Rust
/// edition's `src/scanners/cert_store.rs`. Never records private key bytes or passwords.
/// </summary>
public static class CertStoreScanner
{
    private const long MaxPasswordFileBytes = 64 * 1024;
    private const long MaxFileBytes = 32 * 1024 * 1024;

    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".pem", ".crt", ".cer", ".der", ".p7b", ".p12", ".pfx", ".jks", ".jceks"
    };

    /// <summary>
    /// Text files that can hold certificates among other settings: Kubernetes manifests and
    /// kubeconfigs, Terraform files and state, and OpenVPN profiles.
    /// </summary>
    private static readonly HashSet<string> TextExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".yaml", ".yml", ".json", ".conf", ".kubeconfig", ".tf", ".tfstate", ".ovpn"
    };

    // Start of a certificate in PEM, and the same text in base64, which is how Kubernetes stores it.
    // Nothing else is decoded, and so no private key is.
    private const string PemStart = "-----BEGIN ";
    private const string PemStartBase64 = "LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t";

    // JSON escapes a new line, twice in `kubectl.kubernetes.io/last-applied-configuration`.
    private static readonly Regex Block = new(
        @"-----BEGIN (?:X509 )?CERTIFICATE-----((?:[A-Za-z0-9+/= \t\r\n]|\\+[nr])*)-----END |(" + PemStartBase64 + "[A-Za-z0-9+/]+=*)", RegexOptions.CultureInvariant);
    private static readonly Regex Escape = new(@"\\+[nr]|\s", RegexOptions.CultureInvariant);

    public static Scan ScanDirectory(string rootPath, string? passwordFile = null, string? hostLabel = null, string? name = null)
    {
        if (!Directory.Exists(rootPath) && !File.Exists(rootPath))
            throw new InvalidOperationException($"certificate path does not exist: {rootPath}");
        var root = BoabWorkspace.CanonicalPath(rootPath);
        var password = string.IsNullOrWhiteSpace(passwordFile) ? null : ReadPassword(passwordFile);
        var host = string.IsNullOrWhiteSpace(hostLabel) ? HostScanner.LocalHostLabel() : hostLabel.Trim();
        var scan = new Scan
        {
            Name = name ?? $"certs:{root}",
            ScanType = ScanType.CertificateStore,
            Status = ScanStatus.Running,
            Target = root
        };
        scan.Config["password_provided"] = password is not null;

        var files = File.Exists(root)
            ? [root]
            // Hidden entries and symlinks are skipped, as in the Rust edition.
            : Directory.EnumerateFiles(root, "*", new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = false,
                    AttributesToSkip = FileAttributes.Hidden | FileAttributes.ReparsePoint
                })
                .Where(f => Extensions.Contains(Path.GetExtension(f)) || TextExtensions.Contains(Path.GetExtension(f)))
                .OrderBy(f => f.Replace(Path.DirectorySeparatorChar, '\0'), StringComparer.Ordinal).ToArray();

        var errors = new List<string>();
        foreach (var file in files)
        {
            if (!Extensions.Contains(Path.GetExtension(file)))
            {
                // Most text files hold no certificate, so one that cannot be read says nothing,
                // unless it was named. That one, such as ~/.kube/config, needs no extension.
                try { AddFromText(scan, file); }
                catch (Exception ex) when (file != root && ex is IOException or UnauthorizedAccessException or InvalidDataException) { }
                catch (Exception ex) { errors.Add($"{file}: {ex.Message}"); }
                continue;
            }
            // The reason never includes the password or key bytes.
            try { ScanFile(scan, file, host, password); }
            catch (Exception ex) { errors.Add($"{file}: {ex.Message}"); }
        }
        if (errors.Count > 0)
        {
            foreach (var error in errors) Console.Error.WriteLine($"warning: certificate collection error: {error}");
            scan.ErrorMessage = errors.Count == 1
                ? $"incomplete certificate collection: {errors[0]}"
                : $"incomplete certificate collection ({errors.Count} errors; first: {errors[0]})";
            scan.Config["collection_errors"] = HostAsset.Strings(errors);
        }
        if (!string.IsNullOrWhiteSpace(hostLabel)) scan.Config["host"] = host;
        // coverage_complete stays unset, as in the Rust edition: a store that could not be read must
        // never retire certificates found by an earlier scan.
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    private static string ReadPassword(string path)
    {
        if (!File.Exists(path)) throw new InvalidOperationException($"password file not found: {path}");
        if (new FileInfo(path).Length > MaxPasswordFileBytes)
            throw new InvalidOperationException($"password file exceeds the 64 KiB limit: {path}");
        if (!OperatingSystem.IsWindows())
        {
            var mode = (int)File.GetUnixFileMode(path) & 0x1FF;
            if ((mode & 0x3F) != 0)
                Console.Error.WriteLine($"warning: password file {path} has permissive mode {Convert.ToString(mode, 8).PadLeft(4, '0')}; recommend `chmod 600`");
        }
        return BoabWorkspace.ReadText(path).Trim();
    }

    private static byte[] ReadBounded(string file) =>
        new FileInfo(file).Length > MaxFileBytes ? throw new InvalidDataException("file exceeds the 32 MiB limit") : File.ReadAllBytes(file);

    /// <summary>
    /// Certificates inside a text file, each once. A block that is not a real certificate is likely to
    /// be an example, so it is not an error.
    /// </summary>
    private static void AddFromText(Scan scan, string file)
    {
        var bytes = ReadBounded(file);
        var encoding = bytes switch
        {
            [0xFF, 0xFE, ..] => System.Text.Encoding.Unicode,
            [0xFE, 0xFF, ..] => System.Text.Encoding.BigEndianUnicode,
            _ => System.Text.Encoding.Latin1
        };
        var text = encoding.GetString(bytes);
        if (!text.Contains(PemStart, StringComparison.Ordinal) && !text.Contains(PemStartBase64, StringComparison.Ordinal)) return;
        var seen = new HashSet<string>();
        void Search(string part, bool nested)
        {
            foreach (Match found in Block.Matches(part))
            {
                var isPem = found.Groups[1].Success;
                if (!isPem && nested) continue;
                byte[] decoded;
                try { decoded = Convert.FromBase64String(isPem ? Escape.Replace(found.Groups[1].Value, "") : found.Groups[2].Value); }
                catch (FormatException) { continue; }
                if (!isPem) Search(System.Text.Encoding.Latin1.GetString(decoded), nested: true);
                else if (seen.Add(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(decoded))))
                {
                    try
                    {
                        using var certificate = X509CertificateLoader.LoadCertificate(decoded);
                        scan.Findings.Add(CertificateFinding.Create(scan.Id, file, certificate, decoded));
                    }
                    catch (System.Security.Cryptography.CryptographicException) { }
                }
            }
        }
        Search(text, nested: false);
    }

    private static void ScanFile(Scan scan, string file, string host, string? password)
    {
        var bytes = ReadBounded(file);
        void Add(X509Certificate2Collection certificates)
        {
            foreach (var certificate in certificates)
                using (certificate) scan.Findings.Add(CertificateFinding.Create(scan.Id, file, certificate, certificate.RawData));
        }

        switch (Path.GetExtension(file).ToLowerInvariant())
        {
            case ".p12" or ".pfx":
                AddPkcs12(scan, file, host, Pkcs12Store.Parse(bytes, password));
                break;
            case ".jks" or ".jceks":
                try
                {
                    if (JavaKeystore.IsJavaKeystore(bytes)) AddJavaKeystore(scan, file, host, JavaKeystore.Parse(bytes, password));
                    else AddPkcs12(scan, file, host, Pkcs12Store.Parse(bytes, password)); // Java 9+ writes PKCS#12 into .jks files
                }
                catch (Exception ex) when (ex is InvalidDataException or System.Security.Cryptography.CryptographicException or OverflowException)
                {
                    // Listed, so an unreadable store still shows up in the inventory.
                    scan.Findings.Add(new Finding
                    {
                        ScanId = scan.Id,
                        SourceType = SourceType.File,
                        SourceLocation = file,
                        Evidence = new JsonObject
                        {
                            ["kind"] = "cert_or_keystore_file",
                            ["store_type"] = "JKS (could not be parsed; convert to PKCS12 with keytool)"
                        },
                        Confidence = Confidence.Low
                    });
                }
                break;
            default:
                AddPemOrDer(bytes, Add);
                break;
        }
    }

    /// <summary>PEM bundles (certificates and PKCS#7) or one DER certificate or PKCS#7 bundle. Keys and requests are ignored.</summary>
    private static void AddPemOrDer(byte[] bytes, Action<X509Certificate2Collection> add)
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
        while (System.Security.Cryptography.PemEncoding.TryFind(rest, out var pem))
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

    private static void AddPkcs12(Scan scan, string file, string host, Pkcs12Store store)
    {
        foreach (var der in store.Certificates.DistinctBy(Convert.ToHexString))
        {
            using var certificate = X509CertificateLoader.LoadCertificate(der);
            scan.Findings.Add(CertificateFinding.Create(scan.Id, file, certificate, der));
        }
        foreach (var entry in store.Entries)
        {
            var chain = new JavaKeystore.Entry(entry.Alias, entry.Type, [.. entry.Chain.Select(i => store.Certificates[i])], null);
            scan.Findings.Add(KeystoreEntry(file, host, "PKCS12", store.IntegrityVerified, chain).ToFinding(scan.Id, SourceType.File, Confidence.High));
        }
    }

    private static void AddJavaKeystore(Scan scan, string file, string host, JavaKeystore store)
    {
        if (store.IntegrityVerified == false)
            Console.Error.WriteLine($"warning: keystore integrity check failed for {file} (wrong password or tampered file); entries listed unverified");
        foreach (var entry in store.Entries)
        {
            foreach (var der in entry.Certificates)
            {
                try
                {
                    using var certificate = X509CertificateLoader.LoadCertificate(der);
                    scan.Findings.Add(CertificateFinding.Create(scan.Id, file, certificate, der));
                }
                catch (System.Security.Cryptography.CryptographicException) { /* the entry below still lists it */ }
            }
            scan.Findings.Add(KeystoreEntry(file, host, store.StoreType, store.IntegrityVerified, entry).ToFinding(scan.Id, SourceType.File, Confidence.High));
        }
    }

    /// <summary>
    /// One key per alias, with algorithm and size from the leaf certificate. A secret key has no
    /// certificate, and its own type is inside the sealed bytes, so its algorithm is unknown.
    /// </summary>
    private static HostAsset KeystoreEntry(string file, string host, string storeType, bool? integrityVerified, JavaKeystore.Entry entry)
    {
        var extra = new JsonObject
        {
            ["store_type"] = storeType,
            ["alias"] = entry.Alias,
            ["entry_type"] = entry.Type,
            ["chain_length"] = entry.Certificates.Count,
            ["integrity_verified"] = integrityVerified
        };
        if (entry.SealAlgorithm is not null) extra["seal_algorithm"] = entry.SealAlgorithm;
        CertificateFinding.Details? leaf = null;
        if (entry.Certificates.Count > 0)
        {
            try
            {
                using var certificate = X509CertificateLoader.LoadCertificate(entry.Certificates[0]);
                leaf = CertificateFinding.Read(certificate, entry.Certificates[0]);
            }
            catch (System.Security.Cryptography.CryptographicException) { }
        }
        var (algorithm, status, primitive) = ("unknown", "unknown", (string?)null);
        if (leaf is not null)
        {
            (algorithm, var keyStatus, primitive) = CertificateAlgorithms.ClassifyKey(leaf.Key, leaf.KeyBits, leaf.Curve);
            status = keyStatus.WireName();
            extra["public_key_algorithm"] = leaf.Key;
            extra["public_key_algorithm_oid"] = leaf.KeyOid;
            if (leaf.NonNistCurve is { } curve) extra["public_key_curve"] = curve;
            extra["signature_algorithm"] = leaf.Signature;
            extra["subject"] = leaf.Subject;
            extra["issuer"] = leaf.Issuer;
            extra["not_before_unix"] = leaf.NotBefore;
            extra["not_after_unix"] = leaf.NotAfter;
            extra["certificate_sha256"] = leaf.Sha256;
        }
        return new HostAsset("keystore_entry", host, file, $"{file}|{entry.Alias}", algorithm, status, primitive, leaf?.KeyBits, extra);
    }
}
