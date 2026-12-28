using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>
/// Host cryptography scanner: SSH host keys, authorized_keys, sshd algorithm lists, RHEL/Fedora
/// crypto-policies, OpenSSL configuration and VPN connections. Port of the Rust edition's `src/scanners/host.rs`.
/// Private SSH host keys are NEVER opened. Key comments and authorized_keys options are never recorded.
/// </summary>
public static class HostScanner
{
    private static readonly string[] SshDirectives = ["HostKeyAlgorithms", "KexAlgorithms", "Ciphers", "MACs"];

    private static readonly string[] OpenSslConfigPaths =
    [
        "/etc/ssl/openssl.cnf",
        "/etc/pki/tls/openssl.cnf",
        "/usr/lib/ssl/openssl.cnf",
        "/usr/local/ssl/openssl.cnf",
        "/etc/openssl/openssl.cnf"
    ];

    public static Scan ScanHost(string rootPath = "/", string? hostLabel = null, string? name = null, bool skipUserKeys = false)
    {
        if (!Directory.Exists(rootPath))
            throw new InvalidOperationException($"host root does not exist: {rootPath}");
        var files = new HostRoot(rootPath);
        var host = string.IsNullOrWhiteSpace(hostLabel) ? HostLabel(files) : hostLabel;
        var scan = new Scan
        {
            Name = name ?? $"host:{host}",
            ScanType = ScanType.HostCrypto,
            Status = ScanStatus.Running,
            Target = files.Root
        };
        scan.Config["host"] = host;

        var collector = new Collector(files, host, scan);
        var ssh = SshConfig.Load(files);
        collector.SshHostKeys(ssh);
        if (skipUserKeys) scan.Config["user_keys_skipped"] = true;
        else collector.SshAuthorizedKeys(ssh);
        collector.SshAlgorithmLists(ssh);
        collector.CryptoPolicy();
        var openSsl = collector.OpenSslConfigs();
        foreach (var asset in VpnScanner.Connections(files, host).Concat(WebServerScanner.Servers(files, host, openSsl, collector.Packages)))
            scan.Findings.Add(asset.ToFinding(scan.Id, SourceType.Host, Confidence.High));

        if (files.Errors.Count > 0)
        {
            foreach (var error in files.Errors) Console.Error.WriteLine($"warning: host scan could not read {error}");
            scan.ErrorMessage = $"{files.Errors.Count} path(s) under {files.Root} could not be read; inventory for this host may be incomplete";
            scan.Config["collection_errors"] = HostAsset.Strings(files.Errors);
        }
        scan.Config["coverage_complete"] = scan.ErrorMessage is null;
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    /// <summary>
    /// This machine's name, found as the other editions find it, because it is part of what identifies a keystore
    /// entry. .NET's own name for the machine leaves out the domain on Linux and macOS.
    /// </summary>
    internal static string LocalHostLabel()
    {
        foreach (var name in new[] { "HOSTNAME", "COMPUTERNAME" })
            if (Environment.GetEnvironmentVariable(name)?.Trim() is { Length: > 0 } value) return value;
        foreach (var path in new[] { "/etc/hostname", "/proc/sys/kernel/hostname" })
        {
            try
            {
                if (File.ReadLines(path).Select(l => l.Trim()).FirstOrDefault(l => l.Length > 0 && l[0] != '#') is { } line) return line;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        }
        return "localhost";
    }

    private static string HostLabel(HostRoot files)
    {
        var label = files.ReadLines("/etc/hostname")?.FirstOrDefault(l => l.Length > 0 && !l.StartsWith('#'));
        if (label is not null) return label;
        return files.Root == Path.GetPathRoot(files.Root) ? LocalHostLabel() : files.Root;
    }

    internal static string StripComment(string line)
    {
        var hash = line.IndexOf('#');
        return (hash < 0 ? line : line[..hash]).Trim();
    }

    /// <summary>Split `Key value` or `Key=value`, as sshd does.</summary>
    private static (string Key, string Value)? SplitSshLine(string raw)
    {
        var line = StripComment(raw);
        var end = 0;
        while (end < line.Length && !char.IsWhiteSpace(line[end]) && line[end] != '=') end++;
        if (end == line.Length) return null;
        var start = end;
        while (start < line.Length && (char.IsWhiteSpace(line[start]) || line[start] == '=')) start++;
        return (line[..end].ToLowerInvariant(), line[start..].Trim().Trim('"'));
    }

    private sealed class SshConfig
    {
        /// <summary>Lower-cased directive to its value and file. sshd uses the first value it reads.</summary>
        public Dictionary<string, (string Value, string Location)> Directives { get; } = new(StringComparer.Ordinal);
        public List<string> HostKeys { get; } = [];
        /// <summary>Real paths of every config file read, so each is read once.</summary>
        public HashSet<string> Visited { get; } = new(StringComparer.Ordinal);
        /// <summary>Part of the configuration could not be read, so settings may be missing.</summary>
        public bool Unreadable { get; private set; }

        public static SshConfig Load(HostRoot files)
        {
            var config = new SshConfig();
            var errors = files.Errors.Count;
            config.Read(files, "/etc/ssh/sshd_config", 0);
            config.Unreadable = files.Errors.Count > errors;
            return config;
        }

        private void Read(HostRoot files, string path, int depth)
        {
            if (depth > 16 || files.RealPath(path) is not { } real || !Visited.Add(real)) return;
            if (files.ReadLines(path) is not { } lines) return;
            var inMatch = false;
            foreach (var line in lines)
            {
                if (SplitSshLine(line) is not var (key, value)) continue;
                if (key == "match")
                {
                    // Conditional block: its settings do not apply globally.
                    inMatch = !value.Equals("all", StringComparison.OrdinalIgnoreCase);
                    continue;
                }
                if (inMatch) continue;
                if (key == "include")
                {
                    foreach (var pattern in value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                        foreach (var included in ExpandInclude(files, pattern))
                            Read(files, included, depth + 1);
                }
                else if (key == "hostkey") HostKeys.Add(value);
                else Directives.TryAdd(key, (value, HostRoot.Normalise(path)));
            }
        }

        /// <summary>Relative patterns are under /etc/ssh. Wildcards work in the last path component.</summary>
        private static IEnumerable<string> ExpandInclude(HostRoot files, string pattern)
        {
            var full = pattern.StartsWith('/') ? pattern : "/etc/ssh/" + pattern;
            var slash = full.LastIndexOf('/');
            var file = full[(slash + 1)..];
            if (!file.Contains('*') && !file.Contains('?')) return [full];
            var directory = full[..(slash + 1)];
            return files.List(directory)
                .Where(n => System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(file, n, ignoreCase: false))
                .Select(n => directory + n);
        }
    }

    private sealed record PublicKey(string Type, int? Bits, string Fingerprint);

    private sealed record Account(string Name, string? Uid, string Home);

    private sealed class Collector(HostRoot files, string host, Scan scan)
    {
        public HostPackages Packages { get; } = new(files);

        private void Add(string kind, string location, string assetName, string algorithm, string status, string? primitive, int? bits, JsonObject extra) =>
            scan.Findings.Add(new HostAsset(kind, host, location, assetName, algorithm, status, primitive, bits, extra).ToFinding(scan.Id, SourceType.Host, Confidence.High));

        // --- SSH host keys ---------------------------------------------------

        public void SshHostKeys(SshConfig ssh)
        {
            // Private key files are identified by name from the directory listing only.
            var privateFiles = new SortedSet<string>(StringComparer.Ordinal);
            var publicFiles = new SortedSet<string>(StringComparer.Ordinal);
            foreach (var name in files.List("/etc/ssh").Where(n => n.StartsWith("ssh_host_", StringComparison.Ordinal)))
            {
                if (name.EndsWith("_key.pub", StringComparison.Ordinal) || name.EndsWith("_key-cert.pub", StringComparison.Ordinal))
                    publicFiles.Add("/etc/ssh/" + name);
                else if (name.EndsWith("_key", StringComparison.Ordinal))
                    privateFiles.Add("/etc/ssh/" + name);
            }
            foreach (var path in ssh.HostKeys.Select(HostRoot.Normalise))
            {
                if (files.IsFile(path + ".pub")) publicFiles.Add(path + ".pub");
                if (files.Exists(path)) privateFiles.Add(path);
            }

            // Only a public key that was read and parsed stands in for its private key file.
            var parsed = new HashSet<string>(StringComparer.Ordinal);
            foreach (var path in publicFiles)
            {
                if (files.ReadLines(path) is not { } lines) continue;
                var line = lines.FirstOrDefault(l => l.Length > 0 && !l.StartsWith('#'));
                if (line is null || ParsePublicKey(line) is not { } key)
                {
                    Console.Error.WriteLine($"warning: {path} is not a readable SSH public key");
                    continue;
                }
                var privatePath = path[..^".pub".Length];
                AddHostKey(path, key.Type, key.Bits, key.Fingerprint, !privatePath.EndsWith("-cert", StringComparison.Ordinal) && files.Exists(privatePath));
                parsed.Add(path);
            }

            // No readable `.pub`: record the algorithm the file name implies, without opening the file.
            foreach (var path in privateFiles.Where(p => !parsed.Contains(p + ".pub")))
            {
                var name = path[(path.LastIndexOf('/') + 1)..];
                if (!name.StartsWith("ssh_host_", StringComparison.Ordinal) || !name.EndsWith("_key", StringComparison.Ordinal) || name.Length < 14) continue;
                (string Type, int? Bits)? implied = name["ssh_host_".Length..^"_key".Length] switch
                {
                    "rsa" => ("ssh-rsa", null),
                    "dsa" => ("ssh-dss", 1024), // OpenSSH only generates 1024-bit DSA host keys
                    "ecdsa" => ("ecdsa-sha2", null),
                    "ed25519" => ("ssh-ed25519", 256),
                    "ed448" => ("ssh-ed448", 456),
                    "mldsa44" or "ml-dsa-44" => ("ssh-mldsa44", null),
                    "mldsa65" or "ml-dsa-65" => ("ssh-mldsa65", null),
                    "mldsa87" or "ml-dsa-87" => ("ssh-mldsa87", null),
                    _ => null
                };
                if (implied is var (type, bits)) AddHostKey(path, type, bits, null, true);
            }
        }

        private void AddHostKey(string location, string type, int? bits, string? fingerprint, bool privatePresent)
        {
            var (algorithm, status) = SshAlgorithms.ClassifyKeyType(type);
            var extra = new JsonObject { ["ssh_key_type"] = type };
            if (fingerprint is not null) extra["fingerprint_sha256"] = fingerprint;
            extra["public_key_available"] = fingerprint is not null;
            extra["private_key_present"] = privatePresent;
            extra["certificate"] = SshAlgorithms.TrimCertSuffix(type) != type;
            Add("ssh_host_key", location, $"{host}:{location}", algorithm, status, "signature", bits, extra);
        }

        // --- SSH user keys (authorized_keys) ----------------------------------

        public void SshAuthorizedKeys(SshConfig ssh)
        {
            if (ssh.Directives.TryGetValue("authorizedkeyscommand", out var command) && !command.Value.Equals("none", StringComparison.OrdinalIgnoreCase))
                Console.Error.WriteLine($"warning: sshd on {host} also gets user keys from AuthorizedKeysCommand; those are not inventoried");
            var patterns = (ssh.Directives.TryGetValue("authorizedkeysfile", out var setting) ? setting.Value : ".ssh/authorized_keys .ssh/authorized_keys2")
                .Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
                .Select(p => p.Trim('"')).Where(p => !p.Equals("none", StringComparison.OrdinalIgnoreCase)).ToList();
            // Accounts can share a home directory, so read each file once.
            var visited = new HashSet<string>(StringComparer.Ordinal);
            foreach (var account in Accounts())
            {
                foreach (var pattern in patterns)
                {
                    if (ExpandTokens(pattern, account) is not { } path) continue;
                    if (!path.StartsWith('/'))
                    {
                        if (!files.IsDirectory(account.Home)) continue; // no such home, or a placeholder such as /dev/null
                        path = account.Home + "/" + path;
                    }
                    if (files.RealPath(path) is not { } real || !visited.Add(real)) continue;
                    // Comments can be in any encoding, and are not used.
                    if (files.ReadBytes(path) is { } bytes)
                        AuthorizedKeysIn(HostRoot.Normalise(path), Encoding.UTF8.GetString(bytes), account.Name);
                }
            }
        }

        private void AuthorizedKeysIn(string location, string text, string user)
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            var unreadable = 0;
            foreach (var line in text.Split('\n').Select(l => l.Trim()))
            {
                if (line.Length == 0 || line.StartsWith('#')) continue;
                var certAuthority = false;
                var key = ParsePublicKey(line);
                if (key is null && SplitKeyOptions(line) is var (options, rest))
                {
                    key = ParsePublicKey(rest);
                    certAuthority = options.Any(o => o.Equals("cert-authority", StringComparison.OrdinalIgnoreCase));
                }
                if (key is null) { unreadable++; continue; }
                if (!seen.Add(key.Fingerprint)) continue;
                var (algorithm, status) = SshAlgorithms.ClassifyKeyType(key.Type);
                Add("ssh_authorized_key", location, $"{host}:{location} {key.Fingerprint}", algorithm, status, "signature", key.Bits, new JsonObject
                {
                    ["ssh_key_type"] = key.Type,
                    ["fingerprint_sha256"] = key.Fingerprint,
                    ["user"] = user,
                    ["cert_authority"] = certAuthority
                });
            }
            if (unreadable > 0) Console.Error.WriteLine($"warning: {location}: {unreadable} line(s) are not readable SSH public keys");
        }

        /// <summary>/etc/passwd entries, then home directories found on disk for accounts from a directory service.</summary>
        private List<Account> Accounts()
        {
            var accounts = new List<Account>();
            foreach (var line in files.ReadLines("/etc/passwd") ?? [])
            {
                var f = line.Split(':');
                if (line.StartsWith('#') || line.StartsWith('+') || line.StartsWith('-') || f.Length < 6 || !f[5].StartsWith('/')) continue;
                accounts.Add(new Account(f[0], f[2], f[5]));
            }
            var found = new List<(string Name, string Home)> { ("root", "/root") };
            foreach (var parent in new[] { "/home", "/Users" })
                found.AddRange(files.List(parent).Select(n => (n, $"{parent}/{n}")));
            foreach (var (name, home) in found)
                if (!accounts.Any(a => a.Name == name || a.Home.TrimEnd('/') == home))
                    accounts.Add(new Account(name, null, home));
            return accounts;
        }

        // --- sshd algorithm lists --------------------------------------------

        public void SshAlgorithmLists(SshConfig ssh)
        {
            var directives = new Dictionary<string, (string Value, string Location)>(ssh.Directives, StringComparer.Ordinal);
            // On RHEL/Fedora the crypto policy back-end supplies the lists sshd_config does not set.
            const string Backend = "/etc/crypto-policies/back-ends/opensshserver.config";
            if (files.RealPath(Backend) is { } real && !ssh.Visited.Contains(real))
                foreach (var (key, value) in ParseBackend(files.ReadLines(Backend) ?? []))
                    directives.TryAdd(key, (value, Backend));

            if (!ssh.Unreadable) DefaultKeyExchange(directives.TryGetValue("kexalgorithms", out var kex) ? kex : null);
            foreach (var directive in SshDirectives)
            {
                if (!directives.TryGetValue(directive.ToLowerInvariant(), out var setting)) continue;
                var (value, location) = setting;
                if (value.StartsWith('-')) continue; // removals from the default list: nothing is enabled
                var modifier = value.StartsWith('+') ? "append" : value.StartsWith('^') ? "prepend" : "replace";
                foreach (var name in (modifier == "replace" ? value : value[1..]).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
                {
                    if (SshAlgorithms.Classify(directive, name) is not { } algorithm) continue;
                    Add("ssh_config_algorithm", location, $"{host} sshd {directive}: {name}", algorithm.Name, algorithm.Status, algorithm.Primitive, algorithm.Bits, new JsonObject
                    {
                        ["directive"] = directive,
                        ["ssh_name"] = name,
                        ["list_modifier"] = modifier
                    });
                }
            }
        }

        /// <summary>
        /// What sshd offers when its key exchange list is not set, or is only added to or removed from. The installed
        /// OpenSSH version decides.
        /// </summary>
        private void DefaultKeyExchange((string Value, string Location)? setting)
        {
            const string Directive = "KexAlgorithms", Classical = "curve25519-sha256", Main = "/etc/ssh/sshd_config";
            if (setting is null && !files.IsFile(Main)) return;
            var (value, location) = setting ?? ("", Main);
            if (value.Length > 0 && value[0] is not ('+' or '-' or '^')) return;
            var removed = value.StartsWith('-') ? value[1..].Split(',', StringSplitOptions.TrimEntries) : [];
            var versions = Packages.OpenSsh;
            var installed = string.Join(", ", versions);
            // The hybrid methods in the default list, and the release that added each.
            var hybrids = new[] { ("mlkem768x25519-sha256", (9, 9)), ("sntrup761x25519-sha512", (9, 9)), ("sntrup761x25519-sha512@openssh.com", (8, 9)) }
                .Where(h => versions.Length > 0 && versions.Min(HostPackages.MajorMinor).CompareTo(h.Item2) >= 0).Select(h => h.Item1).ToList();
            var kept = hybrids.FirstOrDefault(h => !removed.Any(p => System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(p, h, ignoreCase: false)));
            var (name, reason) =
                versions.Length == 0 ? (null, "sshd's default key exchange applies: OpenSSH 8.9 and later offer a post-quantum hybrid, earlier versions do not")
                : kept is not null ? (kept, $"sshd's default key exchange applies, and the installed OpenSSH ({installed}) offers {kept}")
                : hybrids.Count == 0 ? (Classical, $"sshd's default key exchange applies, and the installed OpenSSH ({installed}) has no post-quantum method in it: version 8.9 is the first that does")
                : (Classical, "the configuration removes post-quantum key exchange from sshd's defaults");
            var algorithm = name is null ? null : SshAlgorithms.Classify(Directive, name);
            Add("ssh_config_algorithm", location, $"{host} sshd {Directive}: default", algorithm?.Name ?? "unknown", algorithm?.Status ?? "unknown", algorithm?.Primitive ?? "key_agreement", algorithm?.Bits, new JsonObject
            {
                ["directive"] = Directive,
                ["ssh_name"] = "default",
                ["list_modifier"] = "default",
                ["installed_openssh"] = HostAsset.Strings(versions),
                ["pqc_reason"] = reason
            });
        }

        /// <summary>sshd_config lines (RHEL 9 and later) or a `CRYPTO_POLICY='-oKey=value ...'` line (RHEL 8).</summary>
        private static IEnumerable<(string Key, string Value)> ParseBackend(string[] lines)
        {
            const string Prefix = "CRYPTO_POLICY=";
            foreach (var line in lines)
            {
                if (line.StartsWith(Prefix, StringComparison.Ordinal))
                {
                    foreach (var token in line[Prefix.Length..].Trim('\'', '"').Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries))
                    {
                        var eq = token.IndexOf('=');
                        if (token.StartsWith("-o", StringComparison.Ordinal) && eq > 2) yield return (token[2..eq].ToLowerInvariant(), token[(eq + 1)..]);
                    }
                }
                else if (SplitSshLine(line) is { } entry) yield return entry;
            }
        }

        // --- RHEL/Fedora crypto policy ---------------------------------------

        public void CryptoPolicy()
        {
            const string Base = "/etc/crypto-policies/";
            string? FirstValue(string path) => files.ReadLines(path)?.Select(StripComment).FirstOrDefault(l => l.Length > 0);
            var location = Base + "state/current";
            var policy = FirstValue(location);
            if (policy is null) policy = FirstValue(location = Base + "config");
            if (policy is null) return;
            var parts = policy.Split(':');
            var extra = new JsonObject
            {
                ["policy"] = policy,
                ["base_policy"] = parts[0],
                ["subpolicies"] = HostAsset.Strings(parts.Skip(1)),
                ["backends"] = HostAsset.Strings(files.List(Base + "back-ends").Where(n => n.EndsWith(".config", StringComparison.Ordinal)))
            };
            // The back-end is the body of the policy's SSL section, a flat list.
            var tls = new OpenSslSettings();
            foreach (var line in (files.ReadLines(Base + "back-ends/opensslcnf.config") ?? []).Select(StripComment))
            {
                var eq = line.IndexOf('=');
                if (eq >= 0) tls.Set(line[..eq].Trim(), line[(eq + 1)..].Trim());
            }
            tls.WriteInto(extra);
            // The groups the policy sets are the evidence. Its name is the next best.
            var hybrid = tls.Groups.Length > 0 ? tls.HasHybridGroup
                : parts.Any(p => p.Contains("PQ", StringComparison.OrdinalIgnoreCase) && !p.StartsWith("NO-", StringComparison.OrdinalIgnoreCase));
            extra["pqc_reason"] = hybrid ? "policy enables post-quantum hybrid key exchange" : "policy allows classical key exchange only";
            Add("os_crypto_policy", location, $"{host} crypto-policies {policy}", $"crypto-policies:{policy}", hybrid ? "hybrid" : "vulnerable", null, null, extra);
        }

        // --- OpenSSL configuration -------------------------------------------

        public SystemOpenSsl OpenSslConfigs()
        {
            var system = SystemOpenSsl.Find(files, Packages);
            // Distro symlinks often point several of these at one file.
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var path in OpenSslConfigPaths)
            {
                if (!files.IsFile(path) || !seen.Add(files.RealPath(path)!)) continue;
                var config = new OpenSslConfig();
                var read = new List<string>();
                ReadOpenSslFile(path, config, read, new HashSet<string>(StringComparer.Ordinal), 0);
                var (settings, section) = config.SystemDefault();
                var extra = new JsonObject();
                settings.WriteInto(extra);
                extra["config_files"] = HostAsset.Strings(read);
                extra["ssl_section"] = section;
                // A copy built under /usr/local is not the packaged one.
                var packaged = !path.StartsWith("/usr/local/", StringComparison.Ordinal);
                var versions = packaged ? system.Versions : [];
                var (status, reason) = SystemOpenSsl.KeyExchange(settings.Groups, settings.HasTls13, versions);
                extra["installed_openssl"] = HostAsset.Strings(versions);
                extra["pqc_reason"] = reason;
                Add("openssl_config", path, $"{host}:{path}", $"OpenSSL MinProtocol {settings.MinProtocol ?? "default"}", status, null, null, extra);
                if (packaged) system.Config ??= (settings, path);
            }
            return system;
        }

        /// <summary>Read a config file, splicing `.include` files in where they appear, as OpenSSL does.</summary>
        private void ReadOpenSslFile(string path, OpenSslConfig config, List<string> read, HashSet<string> visited, int depth)
        {
            if (depth > 8 || files.RealPath(path) is not { } real || !visited.Add(real)) return;
            if (files.ReadLines(path) is not { } lines) return;
            read.Add(HostRoot.Normalise(path));
            foreach (var line in lines.Select(StripComment))
            {
                if (!line.StartsWith(".include", StringComparison.Ordinal))
                {
                    config.Line(line);
                    continue;
                }
                var target = line[".include".Length..].TrimStart(' ', '\t', '=').Trim().Trim('"');
                if (!target.StartsWith('/')) target = path[..(path.LastIndexOf('/') + 1)] + target;
                if (files.IsDirectory(target))
                {
                    foreach (var name in files.List(target).Where(n => n.EndsWith(".cnf", StringComparison.Ordinal) || n.EndsWith(".conf", StringComparison.Ordinal)))
                        ReadOpenSslFile(target.TrimEnd('/') + "/" + name, config, read, visited, depth + 1);
                }
                else ReadOpenSslFile(target, config, read, visited, depth + 1);
            }
        }
    }

    /// <summary>Expand the tokens sshd accepts in AuthorizedKeysFile. Null when one has no value for this account.</summary>
    private static string? ExpandTokens(string pattern, Account account)
    {
        var sb = new StringBuilder();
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
        var start = 0;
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
    private static PublicKey? ParsePublicKey(string line)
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
            var length = BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(offset));
            if (length > blob.Length - offset - 4) return null;
            var value = blob.AsSpan(offset + 4, (int)length).ToArray();
            offset += 4 + (int)length;
            return value;
        }
        int? NextMpintBits() => Next() is { } m ? (int)new BigInteger(m, isUnsigned: true, isBigEndian: true).GetBitLength() : null;

        var type = parts[0];
        if (Next() is not { } declared || Encoding.UTF8.GetString(declared) != type) return null;
        var baseType = SshAlgorithms.TrimCertSuffix(type);
        if (baseType != type && Next() is null) return null; // nonce
        int? bits = null;
        switch (baseType)
        {
            case "ssh-rsa":
                if (Next() is null || (bits = NextMpintBits()) is null) return null; // e, then n
                break;
            case "ssh-dss":
                if ((bits = NextMpintBits()) is null) return null;
                break;
            case "ssh-ed25519" or "sk-ssh-ed25519" or "sk-ssh-ed25519@openssh.com":
                bits = 256;
                break;
            case "ssh-ed448":
                bits = 456;
                break;
            case var t when t.Contains("ecdsa-sha2-"):
                if (Next() is not { } curve) return null;
                bits = Encoding.UTF8.GetString(curve) switch { "nistp256" => 256, "nistp384" => 384, "nistp521" => 521, _ => null };
                break;
        }
        return new PublicKey(type, bits, "SHA256:" + Convert.ToBase64String(SHA256.HashData(blob)).TrimEnd('='));
    }
}
