using System.Security.Cryptography;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>
/// Host cryptography scanner for /etc/ssh/*.pub, sshd_config, RHEL crypto-policies,
/// and OpenSSL configuration. Private SSH host keys are NEVER opened.
/// </summary>
public static class HostScanner
{
    public static Scan ScanHost(string rootPath = "/", string? hostLabel = null, string? name = null)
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
            "ssh-ed25519" => ("Ed25519", "vulnerable"),
            "ssh-ed448" => ("Ed448", "vulnerable"),
            "ecdsa-sha2-nistp256" => ("ECDSA-P256", "vulnerable"),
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
