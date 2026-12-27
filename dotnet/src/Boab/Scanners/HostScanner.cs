using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>
/// Host cryptography scanner for /etc/ssh/*.pub, authorized_keys, sshd_config, RHEL crypto-policies,
/// and OpenSSL configuration. Private SSH host keys are NEVER opened. Key comments and
/// authorized_keys options are never recorded.
/// </summary>
public static class HostScanner
{
    public static Scan ScanHost(string rootPath = "/", string? hostLabel = null, string? name = null, bool skipUserKeys = false)
    {
        var fullRoot = Path.GetFullPath(rootPath);
        if (!Directory.Exists(fullRoot))
            throw new InvalidOperationException($"host root does not exist: {rootPath}");

        var host = hostLabel;
        if (string.IsNullOrWhiteSpace(host))
        {
            var hnPath = Path.Combine(fullRoot, "etc", "hostname");
            if (File.Exists(hnPath))
                try { host = File.ReadAllText(hnPath).Trim(); } catch { }
        }
        if (string.IsNullOrWhiteSpace(host)) host = Environment.MachineName;

        var scan = new Scan
        {
            Name = name ?? $"host:{host}",
            ScanType = ScanType.HostCrypto,
            Status = ScanStatus.Running,
            Target = fullRoot
        };

        const long MaxHostConfigBytes = 2 * 1024 * 1024;
        var unread = new List<string>();

        // 1. SSH host public keys (/etc/ssh/ssh_host_*_key.pub)
        var sshDir = Path.Combine(fullRoot, "etc", "ssh");
        if (Directory.Exists(sshDir))
        {
            foreach (var pub in Directory.EnumerateFiles(sshDir, "ssh_host_*_key.pub").OrderBy(x => x, StringComparer.Ordinal))
            {
                try
                {
                    if (new FileInfo(pub).Length > MaxHostConfigBytes) { unread.Add(Path.GetFileName(pub)); continue; }
                    var parts = File.ReadAllText(pub).Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length < 2) continue;
                    var keyType = parts[0];
                    // OpenSSH form, over the key blob: the same identity the Rust edition records.
                    var fp = "SHA256:" + Convert.ToBase64String(SHA256.HashData(Convert.FromBase64String(parts[1]))).TrimEnd('=');
                    var (algo, pqcStatus) = ClassifySshHostKeyType(keyType);
                    var logicalPath = "/etc/ssh/" + Path.GetFileName(pub);
                    var ev = new JsonObject
                    {
                        ["kind"] = "ssh_host_key",
                        ["host"] = host,
                        ["location"] = logicalPath,
                        ["algorithm_name"] = algo,
                        ["fingerprint_sha256"] = fp,
                        ["pqc_status"] = pqcStatus,
                        ["name"] = $"{algo} SSH host key ({host})",
                        ["asset_key"] = $"ssh_host_key:{host}:{fp}"
                    };
                    scan.Findings.Add(new Finding
                    {
                        ScanId = scan.Id,
                        SourceType = SourceType.Host,
                        SourceLocation = logicalPath,
                        Evidence = ev,
                        Confidence = Confidence.High
                    });
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException) { unread.Add(Path.GetFileName(pub)); }
            }

            // 2. sshd_config algorithm lists
            var sshdCfg = Path.Combine(sshDir, "sshd_config");
            if (File.Exists(sshdCfg))
            {
                try
                {
                    if (new FileInfo(sshdCfg).Length > MaxHostConfigBytes)
                        throw new IOException("sshd_config exceeds the 2 MiB limit");
                    foreach (var raw in File.ReadAllLines(sshdCfg))
                    {
                        var line = raw.Trim();
                        if (string.IsNullOrEmpty(line) || line.StartsWith('#')) continue;
                        var toks = line.Split([' ', '\t'], 2, StringSplitOptions.RemoveEmptyEntries);
                        if (toks.Length < 2) continue;
                        var dir = toks[0];
                        if (dir is not ("KexAlgorithms" or "Ciphers" or "MACs" or "HostKeyAlgorithms")) continue;
                        foreach (var alg in toks[1].Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                        {
                            var pqc = ClassifySshConfigStatus(dir, alg);
                            var ev = new JsonObject
                            {
                                ["kind"] = "ssh_config_algorithm",
                                ["host"] = host,
                                ["directive"] = dir,
                                ["algorithm_name"] = alg,
                                ["pqc_status"] = pqc,
                                ["asset_key"] = $"ssh_alg:{host}:{dir}:{alg}"
                            };
                            scan.Findings.Add(new Finding
                            {
                                ScanId = scan.Id,
                                SourceType = SourceType.Host,
                                SourceLocation = "/etc/ssh/sshd_config",
                                Evidence = ev,
                                Confidence = Confidence.High
                            });
                        }
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException) { unread.Add(Path.GetFileName(sshdCfg)); }
            }
        }

        // SSH user keys (authorized_keys)
        if (skipUserKeys) scan.Config["user_keys_skipped"] = true;
        else ScanAuthorizedKeys(scan, fullRoot, host, unread);

        // 3. RHEL/Fedora system crypto-policies
        var policyFile = Path.Combine(fullRoot, "etc", "crypto-policies", "state", "current");
        if (!File.Exists(policyFile)) policyFile = Path.Combine(fullRoot, "etc", "crypto-policies", "config");
        if (File.Exists(policyFile))
        {
            try
            {
                if (new FileInfo(policyFile).Length > MaxHostConfigBytes)
                    throw new IOException("crypto-policies file exceeds the 2 MiB limit");
                var policy = File.ReadAllText(policyFile).Trim();
                var pqc = policy.Contains("PQ", StringComparison.OrdinalIgnoreCase) ? "hybrid" : "vulnerable";
                var ev = new JsonObject
                {
                    ["kind"] = "os_crypto_policy",
                    ["host"] = host,
                    ["policy"] = policy,
                    ["algorithm_name"] = $"crypto-policy:{policy}",
                    ["pqc_status"] = pqc,
                    ["name"] = $"OS crypto policy ({policy}) on {host}",
                    ["asset_key"] = $"crypto_policy:{host}"
                };
                scan.Findings.Add(new Finding
                {
                    ScanId = scan.Id,
                    SourceType = SourceType.Host,
                    SourceLocation = "/etc/crypto-policies/state/current",
                    Evidence = ev,
                    Confidence = Confidence.High
                });
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or FormatException) { unread.Add(Path.GetFileName(policyFile)); }
        }

        if (unread.Count > 0) scan.ErrorMessage = $"incomplete host collection: could not read {string.Join(", ", unread)}";
        scan.Config["host"] = host;
        scan.Config["coverage_complete"] = unread.Count == 0;
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    private sealed record Account(string Name, string? Uid, string Home);

    private static void ScanAuthorizedKeys(Scan scan, string root, string host, List<string> unread)
    {
        var patterns = AuthorizedKeysPatterns(root);
        // Accounts can share a home directory, so read each file once.
        var visited = new HashSet<string>(StringComparer.Ordinal);
        foreach (var account in Accounts(root, unread))
        {
            foreach (var pattern in patterns)
            {
                if (pattern.Equals("none", StringComparison.OrdinalIgnoreCase)) continue;
                if (ExpandTokens(pattern, account) is not { } expanded) continue;
                var logical = expanded.StartsWith('/') ? expanded : account.Home.TrimEnd('/') + "/" + expanded;
                try
                {
                    var path = Path.Combine(root, logical.TrimStart('/'));
                    // File.Exists hides permission errors, so ask for the attributes instead.
                    try { if (File.GetAttributes(path).HasFlag(FileAttributes.Directory)) continue; }
                    catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { continue; }
                    var real = BoabWorkspace.CanonicalPath(path);
                    // A link out of a mounted image points at the scanning machine's own files.
                    var realRoot = BoabWorkspace.CanonicalPath(root);
                    if (!real.StartsWith(realRoot.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar, StringComparison.Ordinal))
                        throw new IOException("link leaves the scanned root");
                    if (!visited.Add(real)) continue;
                    if (new FileInfo(real).Length > 4 * 1024 * 1024) throw new IOException("file exceeds the 4 MiB limit");
                    AddAuthorizedKeys(scan, host, logical, account.Name, File.ReadAllLines(real));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { unread.Add(logical); }
            }
        }
    }

    private static void AddAuthorizedKeys(Scan scan, string host, string location, string user, string[] lines)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        var unreadable = 0;
        foreach (var line in lines.Select(l => l.Trim()))
        {
            if (line.Length == 0 || line.StartsWith('#')) continue;
            var certAuthority = false;
            var key = ParsePublicKey(line);
            if (key is null && SplitKeyOptions(line) is { } split)
            {
                key = ParsePublicKey(split.Key);
                certAuthority = split.Options.Any(o => o.Equals("cert-authority", StringComparison.OrdinalIgnoreCase));
            }
            if (key is not { } parsed) { unreadable++; continue; }
            if (!seen.Add(parsed.Fingerprint)) continue;
            var (algo, pqcStatus) = ClassifySshHostKeyType(parsed.Type);
            scan.Findings.Add(new Finding
            {
                ScanId = scan.Id,
                SourceType = SourceType.Host,
                SourceLocation = location,
                Evidence = new JsonObject
                {
                    ["kind"] = "ssh_authorized_key",
                    ["host"] = host,
                    ["location"] = location,
                    ["algorithm_name"] = algo,
                    ["key_size_bits"] = parsed.Bits,
                    ["ssh_key_type"] = parsed.Type,
                    ["fingerprint_sha256"] = parsed.Fingerprint,
                    ["user"] = user,
                    ["cert_authority"] = certAuthority,
                    ["pqc_status"] = pqcStatus,
                    ["name"] = $"{host}:{location} {parsed.Fingerprint}"
                },
                Confidence = Confidence.High
            });
        }
        if (unreadable > 0) Console.Error.WriteLine($"warning: {location}: {unreadable} line(s) are not readable SSH public keys");
    }

    /// <summary>The global AuthorizedKeysFile setting from sshd_config, or sshd's default.</summary>
    private static string[] AuthorizedKeysPatterns(string root)
    {
        string[] defaults = [".ssh/authorized_keys", ".ssh/authorized_keys2"];
        string[] lines;
        try { lines = File.ReadAllLines(Path.Combine(root, "etc", "ssh", "sshd_config")); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return defaults; } // reported by the sshd_config step
        foreach (var line in lines)
        {
            var parts = line.Trim().Split([' ', '\t', '='], StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2) continue;
            if (parts[0].Equals("Match", StringComparison.OrdinalIgnoreCase)) break; // conditional settings do not apply globally
            if (parts[0].Equals("AuthorizedKeysFile", StringComparison.OrdinalIgnoreCase))
                return parts.Skip(1).TakeWhile(p => !p.StartsWith('#')).Select(p => p.Trim('"')).ToArray();
        }
        return defaults;
    }

    /// <summary>/etc/passwd entries, then home directories found on disk for accounts from a directory service.</summary>
    private static List<Account> Accounts(string root, List<string> unread)
    {
        var accounts = new List<Account>();
        try
        {
            foreach (var line in File.ReadAllLines(Path.Combine(root, "etc", "passwd")))
            {
                var f = line.Split(':');
                if (line.StartsWith('#') || line.StartsWith('+') || line.StartsWith('-') || f.Length < 6 || !f[5].StartsWith('/')) continue;
                accounts.Add(new Account(f[0], f[2], f[5]));
            }
        }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { unread.Add("/etc/passwd"); }

        var found = new List<(string Name, string Home)> { ("root", "/root") };
        foreach (var parent in new[] { "home", "Users" })
        {
            try
            {
                found.AddRange(Directory.EnumerateDirectories(Path.Combine(root, parent)).Select(d => Path.GetFileName(d)!)
                    .OrderBy(n => n, StringComparer.Ordinal).Select(n => (n, $"/{parent}/{n}")));
            }
            catch (DirectoryNotFoundException) { }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { unread.Add("/" + parent); }
        }
        foreach (var (name, home) in found)
            if (!accounts.Any(a => a.Name == name || a.Home.TrimEnd('/') == home))
                accounts.Add(new Account(name, null, home));
        return accounts;
    }

    private static string? ExpandTokens(string pattern, Account account)
    {
        var sb = new System.Text.StringBuilder();
        for (var i = 0; i < pattern.Length; i++)
        {
            if (pattern[i] != '%') { sb.Append(pattern[i]); continue; }
            if (++i >= pattern.Length) return null;
            var value = pattern[i] switch { '%' => "%", 'h' => account.Home, 'u' => account.Name, 'U' => account.Uid, _ => null };
            if (value is null) return null;
            sb.Append(value);
        }
        return sb.ToString();
    }

    /// <summary>Split options from the rest of the line; spaces and commas inside double quotes belong to the option.</summary>
    private static (List<string> Options, string Key)? SplitKeyOptions(string line)
    {
        var options = new List<string>();
        int start = 0;
        bool quoted = false, escaped = false;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (c == '"' && !escaped) quoted = !quoted;
            else if (c == ',' && !quoted) { options.Add(line[start..i]); start = i + 1; }
            else if (char.IsWhiteSpace(c) && !quoted) { options.Add(line[start..i]); return (options, line[i..].TrimStart()); }
            escaped = c == '\\' && !escaped;
        }
        return null;
    }

    /// <summary>Parse `type base64 [comment]`. The comment is ignored and never recorded.</summary>
    private static (string Type, int? Bits, string Fingerprint)? ParsePublicKey(string line)
    {
        var parts = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2) return null;
        byte[] blob;
        try { blob = Convert.FromBase64String(parts[1]); }
        catch (FormatException) { return null; }
        var offset = 0;
        byte[]? Next()
        {
            if (blob.Length - offset < 4) return null;
            var length = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(offset));
            if (length > blob.Length - offset - 4) return null;
            var value = blob.AsSpan(offset + 4, (int)length).ToArray();
            offset += 4 + (int)length;
            return value;
        }
        static int? MpintBits(byte[]? m) => m is null ? null : (int)new System.Numerics.BigInteger(m, isUnsigned: true, isBigEndian: true).GetBitLength();

        if (Next() is not { } declared || System.Text.Encoding.UTF8.GetString(declared) != parts[0]) return null;
        var type = parts[0];
        const string CertSuffix = "-cert-v01@openssh.com";
        var baseType = type.EndsWith(CertSuffix, StringComparison.Ordinal) ? type[..^CertSuffix.Length] : type;
        if (baseType != type) Next(); // nonce
        int? bits = null;
        if (baseType == "ssh-rsa")
        {
            Next(); // e
            bits = MpintBits(Next());
            if (bits is null) return null;
        }
        else if (baseType == "ssh-dss")
        {
            bits = MpintBits(Next());
            if (bits is null) return null;
        }
        else if (baseType is "ssh-ed25519" or "sk-ssh-ed25519" or "sk-ssh-ed25519@openssh.com") bits = 256;
        else if (baseType == "ssh-ed448") bits = 456;
        else if (baseType.Contains("nistp256")) bits = 256;
        else if (baseType.Contains("nistp384")) bits = 384;
        else if (baseType.Contains("nistp521")) bits = 521;
        return (type, bits, "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('='));
    }

    private static (string Algo, string PqcStatus) ClassifySshHostKeyType(string keyType)
    {
        var baseName = keyType.EndsWith("-cert-v01@openssh.com", StringComparison.OrdinalIgnoreCase)
            ? keyType[..^"-cert-v01@openssh.com".Length]
            : keyType;
        var lower = baseName.ToLowerInvariant();
        if (lower.Contains("mldsa") || lower.Contains("ml-dsa"))
        {
            var ml = lower.Contains("44") ? "ML-DSA-44" : lower.Contains("65") ? "ML-DSA-65" : lower.Contains("87") ? "ML-DSA-87" : "ML-DSA";
            return (ml, "resistant");
        }
        if (lower.Contains("slhdsa") || lower.Contains("slh-dsa"))
            return ("SLH-DSA", "resistant");
        return baseName switch
        {
            "ssh-rsa" => ("RSA", "vulnerable"),
            "ssh-ed25519" or "sk-ssh-ed25519" or "sk-ssh-ed25519@openssh.com" => ("Ed25519", "vulnerable"),
            "ssh-ed448" => ("Ed448", "vulnerable"),
            "ecdsa-sha2-nistp256" or "sk-ecdsa-sha2-nistp256@openssh.com" => ("ECDSA-P256", "vulnerable"),
            "ecdsa-sha2-nistp384" => ("ECDSA-P384", "vulnerable"),
            "ecdsa-sha2-nistp521" => ("ECDSA-P521", "vulnerable"),
            "ssh-dss" => ("DSA", "vulnerable"),
            _ => (keyType, "unknown")
        };
    }

    private static string ClassifySshConfigStatus(string directive, string alg)
    {
        var lower = alg.ToLowerInvariant();
        if (directive == "KexAlgorithms")
        {
            if (lower.StartsWith("mlkem768x25519", StringComparison.Ordinal)
                || lower.StartsWith("mlkem768nistp256", StringComparison.Ordinal)
                || lower.StartsWith("mlkem1024nistp384", StringComparison.Ordinal)
                || lower.StartsWith("mlkem512", StringComparison.Ordinal)
                || lower.StartsWith("sntrup", StringComparison.Ordinal)
                || lower.StartsWith("xwing", StringComparison.Ordinal)
                || lower.StartsWith("x-wing", StringComparison.Ordinal))
                return "hybrid";
            if (lower.Contains("ml-kem") || lower.Contains("mlkem"))
                return "resistant";
            return "vulnerable";
        }
        if (directive == "HostKeyAlgorithms")
        {
            if (lower.Contains("mldsa") || lower.Contains("ml-dsa") || lower.Contains("slhdsa") || lower.Contains("slh-dsa"))
                return "resistant";
            return "vulnerable";
        }
        return lower.Contains("sha1") || lower.Contains("md5") || lower.Contains("3des") || lower.Contains("arcfour")
            ? "vulnerable"
            : "symmetric_ok";
    }
}
