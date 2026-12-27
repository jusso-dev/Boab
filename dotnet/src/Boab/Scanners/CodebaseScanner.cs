using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

public sealed record CryptoPattern(Regex Regex, string Algorithm, int? KeyBits, PqcStatus Status, Confidence Confidence, string Kind = "algorithm_match", string? Language = null);

/// <summary>Multi-language static codebase scanner for cryptographic algorithms and library imports.</summary>
public static class CodebaseScanner
{
    private static readonly HashSet<string> DefaultExcludedDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        "node_modules", "vendor", ".venv", "venv", "target", "dist", "build", ".git", ".boab", "bin", "obj"
    };

    private static readonly Dictionary<string, string> ExtensionLanguage = new(StringComparer.OrdinalIgnoreCase)
    {
        [".rs"] = "Rust", [".go"] = "Go", [".py"] = "Python",
        [".js"] = "JavaScript", [".ts"] = "TypeScript", [".mjs"] = "JavaScript", [".cjs"] = "JavaScript",
        [".java"] = "Java", [".kt"] = "Kotlin",
        [".cs"] = "DotNet", [".vb"] = "DotNet", [".fs"] = "DotNet",
        [".c"] = "C", [".h"] = "C", [".cpp"] = "Cpp", [".cc"] = "Cpp", [".hpp"] = "Cpp",
        [".rb"] = "Ruby", [".php"] = "PHP", [".swift"] = "Swift",
        [".yaml"] = "Config", [".yml"] = "Config", [".toml"] = "Config", [".json"] = "Config", [".conf"] = "Config", [".cnf"] = "Config"
    };

    private static readonly List<CryptoPattern> Patterns = new()
    {
        // Classically broken algorithms
        new(new(@"\bMD5\b|md5\.New|hashlib\.md5|MessageDigest\.getInstance\(""MD5""\)|MD5\.Create", RegexOptions.IgnoreCase | RegexOptions.Compiled), "MD5", null, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bSHA-?1\b|sha1\.New|hashlib\.sha1|SHA1\.Create|sha1WithRSA", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA-1", null, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\b3DES\b|\bTripleDES\b|\bDESede\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "3DES", 168, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bRC4\b|\bARC4\b|\bARCFOUR\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "RC4", null, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bRSA[-_]?1024\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "RSA", 1024, PqcStatus.Vulnerable, Confidence.High),

        // Quantum-vulnerable asymmetric algorithms
        new(new(@"\bRSA[-_]?2048\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "RSA", 2048, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bRSA[-_]?3072\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "RSA", 3072, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bRSA[-_]?4096\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "RSA", 4096, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bRS256\b|\bRS384\b|\bRS512\b|\bPS256\b|\bPS384\b|\bPS512\b|RSA\.Create|rsa\.GenerateKey", RegexOptions.Compiled), "RSA", 2048, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bDSA[-_]?1024\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "DSA", 1024, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bDSA[-_]?2048\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "DSA", 2048, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bECDSA[-_]?P?-?256\b|\bsecp256r1\b|\bprime256v1\b|\bES256\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ECDSA-P256", 256, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bsecp256k1\b|\bES256K\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ECDSA-secp256k1", 256, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bECDSA[-_]?P?-?384\b|\bsecp384r1\b|\bES384\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ECDSA-P384", 384, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bECDSA[-_]?P?-?521\b|\bsecp521r1\b|\bES512\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ECDSA-P521", 521, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bEd25519\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Ed25519", 256, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bEd448\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Ed448", 456, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bEdDSA\b", RegexOptions.Compiled), "EdDSA", null, PqcStatus.Vulnerable, Confidence.Medium),
        new(new(@"\bX25519\b(?!MLKEM)", RegexOptions.IgnoreCase | RegexOptions.Compiled), "X25519", 256, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bX448\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "X448", 448, PqcStatus.Vulnerable, Confidence.High),

        // Post-quantum hybrid and pure algorithms
        new(new(@"\bX25519MLKEM768\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "X25519MLKEM768", null, PqcStatus.Hybrid, Confidence.High),
        new(new(@"\bSecP256r1MLKEM768\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SecP256r1MLKEM768", null, PqcStatus.Hybrid, Confidence.High),
        new(new(@"\bSecP384r1MLKEM1024\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SecP384r1MLKEM1024", null, PqcStatus.Hybrid, Confidence.High),
        new(new(@"\bX-?Wing\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "X-Wing", null, PqcStatus.Hybrid, Confidence.High),
        new(new(@"\bML-?KEM[-_]?512\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ML-KEM-512", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bML-?KEM[-_]?768\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ML-KEM-768", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bML-?KEM[-_]?1024\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ML-KEM-1024", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bML-?DSA[-_]?44\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ML-DSA-44", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bML-?DSA[-_]?65\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ML-DSA-65", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bML-?DSA[-_]?87\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ML-DSA-87", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bSLH-?DSA\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SLH-DSA", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bFN-?DSA[-_]?512\b|\bFalcon[-_]?512\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "FN-DSA-512", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bFN-?DSA[-_]?1024\b|\bFalcon[-_]?1024\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "FN-DSA-1024", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bHSS[-_]?LMS\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "HSS-LMS", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bXMSS(?:MT)?\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "XMSS", null, PqcStatus.Resistant, Confidence.High),

        // Quantum-safe symmetric / hashes
        new(new(@"\bAES[-_]?128[-_]?(GCM|CBC|CTR)?\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "AES-128", 128, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bAES[-_]?192[-_]?(GCM|CBC|CTR)?\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "AES-192", 192, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bAES[-_]?256[-_]?(GCM|CBC|CTR)?\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "AES-256", 256, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bChaCha20[-_]?Poly1305\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ChaCha20-Poly1305", 256, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bSHA-?256\b|SHA256\.Create|hashlib\.sha256", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA-256", 256, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bSHA-?384\b|SHA384\.Create|hashlib\.sha384", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA-384", 384, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bSHA-?512\b|SHA512\.Create|hashlib\.sha512", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA-512", 512, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bSHA3[-_]?256\b|SHA3_256|hashlib\.sha3_256", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA3-256", 256, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bSHA3[-_]?384\b|SHA3_384|hashlib\.sha3_384", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA3-384", 384, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bSHA3[-_]?512\b|SHA3_512|hashlib\.sha3_512", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA3-512", 512, PqcStatus.SymmetricOk, Confidence.High),

        // Crypto library imports
        new(new(@"\busing\s+System\.Security\.Cryptography\b", RegexOptions.Compiled), "System.Security.Cryptography", null, PqcStatus.Unknown, Confidence.Medium, "library_import", "DotNet"),
        new(new(@"\buse\s+(ring|rustls|openssl|rsa|ed25519_dalek)\b", RegexOptions.Compiled), "rust-crypto", null, PqcStatus.Unknown, Confidence.Medium, "library_import", "Rust"),
        new(new(@"\bfrom\s+cryptography\b|\bimport\s+cryptography\b|\bimport\s+hashlib\b", RegexOptions.Compiled), "python-cryptography", null, PqcStatus.Unknown, Confidence.Medium, "library_import", "Python"),
        new(new(@"require\(['""](?:node:)?crypto['""]\)|from\s+['""](?:node:)?crypto['""]", RegexOptions.Compiled), "node:crypto", null, PqcStatus.Unknown, Confidence.Medium, "library_import", "JavaScript"),
        new(new(@"\bimport\s+javax\.crypto\b|\bimport\s+java\.security\b", RegexOptions.Compiled), "javax.crypto", null, PqcStatus.Unknown, Confidence.Medium, "library_import", "Java"),
        new(new(@"""crypto/(?:rsa|ecdsa|tls|sha256|aes|x509)""", RegexOptions.Compiled), "go-stdlib-crypto", null, PqcStatus.Unknown, Confidence.Medium, "library_import", "Go"),
    };

    public static Scan ScanDirectory(string rootPath, string? name = null, IEnumerable<string>? extraExcludes = null)
    {
        var fullRoot = BoabWorkspace.CanonicalPath(rootPath);
        var singleFile = File.Exists(fullRoot);
        if (!singleFile && !Directory.Exists(fullRoot))
            throw new InvalidOperationException($"codebase path does not exist: {rootPath}");

        var extraExcludeList = extraExcludes?.ToList() ?? new List<string>();
        var excludes = extraExcludeList.Select(ExcludeGlob).ToList();

        var scan = new Scan
        {
            Name = name ?? $"codebase:{fullRoot}",
            ScanType = ScanType.Codebase,
            Status = ScanStatus.Running,
            Target = fullRoot
        };

        int filesScanned = 0;
        const long MaxBytes = 4 * 1024 * 1024;

        var unreadable = 0;
        var files = singleFile ? new[] { fullRoot } : EnumerateFiles(fullRoot, fullRoot, excludes, () => unreadable++);
        foreach (var file in files)
        {
            var ext = Path.GetExtension(file);
            if (!ExtensionLanguage.TryGetValue(ext, out var lang)) continue;
            FileInfo fi;
            try { fi = new FileInfo(file); }
            catch { unreadable++; continue; }
            if (fi.Length == 0 || fi.Length > MaxBytes) continue;

            filesScanned++;
            string[] lines;
            try { lines = File.ReadAllLines(file); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { unreadable++; continue; }

            var rel = singleFile ? Path.GetFileName(file) : Path.GetRelativePath(fullRoot, file).Replace('\\', '/');
            var sourceRoot = rel.Contains('/') ? rel[..rel.IndexOf('/')] : rel;

            for (int lineIdx = 0; lineIdx < lines.Length; lineIdx++)
            {
                var line = lines[lineIdx];
                foreach (var pat in Patterns)
                {
                    if (!pat.Regex.IsMatch(line)) continue;
                    var paramSet = new JsonObject();
                    if (pat.KeyBits.HasValue)
                        paramSet["key_size_bits"] = pat.KeyBits.Value;

                    var ev = new JsonObject
                    {
                        ["kind"] = pat.Kind,
                        ["language"] = pat.Language ?? lang,
                        ["source_root"] = sourceRoot,
                        ["pqc_status"] = pat.Status.WireName(),
                        ["parameter_set"] = paramSet,
                        ["snippet"] = Snippet(line)
                    };
                    if (pat.Kind == "library_import")
                    {
                        ev["library_name"] = pat.Algorithm;
                        ev["library"] = pat.Algorithm;
                    }
                    else
                    {
                        ev["algorithm_name"] = pat.Algorithm;
                        ev["algorithm"] = pat.Algorithm;
                    }
                    if (pat.KeyBits.HasValue)
                        ev["key_size_bits"] = pat.KeyBits.Value;

                    scan.Findings.Add(new Finding
                    {
                        ScanId = scan.Id,
                        SourceType = SourceType.File,
                        SourceLocation = $"{rel}:{lineIdx + 1}",
                        Evidence = ev,
                        Confidence = pat.Confidence
                    });
                }
            }
        }

        var includeArr = new JsonArray();
        var excludeArr = new JsonArray();
        foreach (var ex in extraExcludeList) excludeArr.Add(ex);
        scan.Config["include"] = includeArr;
        scan.Config["exclude"] = excludeArr;
        scan.Config["files_scanned"] = filesScanned;
        if (unreadable > 0) scan.ErrorMessage = $"incomplete collection: {unreadable} unreadable entries";
        scan.Config["coverage_complete"] = unreadable == 0;
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    private static readonly Regex PrivateKey = new(
        @"-----BEGIN [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----|\z)", RegexOptions.Singleline | RegexOptions.Compiled);
    private static readonly Regex PrivateKeyTail = new(
        @"\A.*-----END [A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----", RegexOptions.Singleline | RegexOptions.Compiled);
    private static readonly Regex AgeSecretKey = new(
        @"AGE-SECRET-KEY-1[A-Z0-9]{16,}", RegexOptions.Compiled);

    /// <summary>Snippets are stored in the workspace, so private key material is removed before they are cut to length.</summary>
    private static string Snippet(string line)
    {
        var text = PrivateKey.Replace(line.Trim(), "[REDACTED PRIVATE KEY]");
        text = PrivateKeyTail.Replace(text, "[REDACTED PRIVATE KEY]");
        text = AgeSecretKey.Replace(text, "[REDACTED PRIVATE KEY]");
        return text.Length > 180 ? text[..180] : text;
    }

    /// <summary>--exclude takes a file or directory name, or a glob, matched against the name and the path from the scan root.</summary>
    private static Regex ExcludeGlob(string raw)
    {
        var glob = raw.StartsWith("./", StringComparison.Ordinal) ? raw[2..] : raw;
        glob = glob.TrimEnd('/');
        if (glob.Length == 0) throw new InvalidOperationException($"invalid exclude pattern '{raw}'");
        var body = Regex.Escape(glob).Replace(@"\*\*/", "(?:.*/)?").Replace(@"\*\*", ".*").Replace(@"\*", "[^/]*").Replace(@"\?", "[^/]");
        return new Regex($"^(?:.*/)?{body}$", RegexOptions.CultureInvariant);
    }

    private static IEnumerable<string> EnumerateFiles(string root, string dir, List<Regex> excludes, Action onUnreadable)
    {
        bool Excluded(string path)
        {
            var rel = Path.GetRelativePath(root, path).Replace('\\', '/');
            return excludes.Any(e => e.IsMatch(rel));
        }

        FileSystemInfo[] entries;
        try { entries = new DirectoryInfo(dir).GetFileSystemInfos(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { onUnreadable(); yield break; }
        // Symlinks are not followed: they can leave the tree or loop.
        var ordered = entries.Where(e => e.LinkTarget == null && !Excluded(e.FullName)).OrderBy(e => e.Name, StringComparer.Ordinal).ToList();
        foreach (var f in ordered.OfType<FileInfo>())
            yield return f.FullName;
        foreach (var sub in ordered.OfType<DirectoryInfo>())
        {
            if (DefaultExcludedDirs.Contains(sub.Name) || sub.Name.StartsWith('.')) continue;
            foreach (var f in EnumerateFiles(root, sub.FullName, excludes, onUnreadable))
                yield return f;
        }
    }
}
