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
        new(new(@"\bRS256\b|\bRS384\b|\bRS512\b|\bPS256\b|RSA\.Create|rsa\.GenerateKey", RegexOptions.Compiled), "RSA", 2048, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bECDSA[-_]?P?-?256\b|\bsecp256r1\b|\bprime256v1\b|\bES256\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ECDSA-P256", 256, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bECDSA[-_]?P?-?384\b|\bsecp384r1\b|\bES384\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ECDSA-P384", 384, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bECDSA[-_]?P?-?521\b|\bsecp521r1\b|\bES512\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ECDSA-P521", 521, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bEd25519\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "Ed25519", 256, PqcStatus.Vulnerable, Confidence.High),
        new(new(@"\bX25519\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "X25519", 256, PqcStatus.Vulnerable, Confidence.High),

        // Post-quantum algorithms
        new(new(@"\bML-?KEM[-_]?(512|768|1024)\b|\bX25519MLKEM768\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ML-KEM-768", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bML-?DSA[-_]?(44|65|87)\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ML-DSA-65", null, PqcStatus.Resistant, Confidence.High),
        new(new(@"\bSLH-?DSA\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SLH-DSA", null, PqcStatus.Resistant, Confidence.High),

        // Quantum-safe symmetric / hashes
        new(new(@"\bAES[-_]?256[-_]?(GCM|CBC|CTR)?\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "AES-256", 256, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bChaCha20[-_]?Poly1305\b", RegexOptions.IgnoreCase | RegexOptions.Compiled), "ChaCha20-Poly1305", 256, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bSHA-?256\b|SHA256\.Create|hashlib\.sha256", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA-256", 256, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bSHA-?384\b|SHA384\.Create|hashlib\.sha384", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA-384", 384, PqcStatus.SymmetricOk, Confidence.High),
        new(new(@"\bSHA-?512\b|SHA512\.Create|hashlib\.sha512", RegexOptions.IgnoreCase | RegexOptions.Compiled), "SHA-512", 512, PqcStatus.SymmetricOk, Confidence.High),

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
        if (!Directory.Exists(fullRoot))
            throw new InvalidOperationException($"codebase path does not exist: {rootPath}");

        var extraExcludeList = extraExcludes?.ToList() ?? new List<string>();
        var excludes = new HashSet<string>(DefaultExcludedDirs, StringComparer.OrdinalIgnoreCase);
        foreach (var e in extraExcludeList) excludes.Add(e);

        var scan = new Scan
        {
            Name = name ?? $"codebase:{fullRoot}",
            ScanType = ScanType.Codebase,
            Status = ScanStatus.Running,
            Target = fullRoot
        };

        int filesScanned = 0;
        int skipped = 0;
        const long MaxBytes = 4 * 1024 * 1024;

        foreach (var file in EnumerateFilesSafe(fullRoot, excludes, () => skipped++))
        {
            var ext = Path.GetExtension(file);
            if (!ExtensionLanguage.TryGetValue(ext, out var lang)) continue;
            FileInfo fi;
            try { fi = new FileInfo(file); }
            catch { skipped++; continue; }
            if (fi.Length == 0 || fi.Length > MaxBytes) continue;

            filesScanned++;
            string[] lines;
            try { lines = File.ReadAllLines(file); }
            catch { skipped++; continue; }

            var rel = Path.GetRelativePath(fullRoot, file).Replace('\\', '/');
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
                        ["snippet"] = line.Trim().Length > 180 ? line.Trim()[..180] : line.Trim()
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
        if (skipped > 0)
            scan.ErrorMessage = $"incomplete collection: {skipped} unreadable entries";
        scan.Config["include"] = includeArr;
        scan.Config["exclude"] = excludeArr;
        scan.Config["files_scanned"] = filesScanned;
        scan.Config["coverage_complete"] = skipped == 0;
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    private static IEnumerable<string> EnumerateFilesSafe(string dir, HashSet<string> excludes, Action onError)
    {
        string[] files;
        try { files = Directory.GetFiles(dir); }
        catch { onError(); yield break; }
        foreach (var f in files.OrderBy(x => x, StringComparer.Ordinal))
            yield return f;

        string[] subdirs;
        try { subdirs = Directory.GetDirectories(dir); }
        catch { onError(); yield break; }
        foreach (var sub in subdirs.OrderBy(x => x, StringComparer.Ordinal))
        {
            var leaf = Path.GetFileName(sub);
            if (excludes.Contains(leaf) || leaf.StartsWith('.')) continue;
            foreach (var f in EnumerateFilesSafe(sub, excludes, onError))
                yield return f;
        }
    }
}
