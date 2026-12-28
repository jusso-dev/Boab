namespace Boab.Scanners;

/// <summary>
/// TLS settings of PostgreSQL, MySQL, MariaDB, Redis, Postfix and Dovecot. Port of the Rust edition's `src/scanners/host/services.rs`.
/// PostgreSQL and older Postfix versions set their own classical groups, so a new OpenSSL is not enough to make
/// them hybrid.
/// </summary>
internal static class ServiceScanner
{
    /// <summary>Includes can nest, and can be circular.</summary>
    private const int MaxDepth = 16;
    private static readonly char[] Separators = [' ', '\t', ',', ':'];

    /// <summary>Cut a comment that is not inside quotes, and trim.</summary>
    private static string WithoutComment(string line)
    {
        char? quote = null;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quote is null && c == '#') return line[..i].Trim();
            if (quote is null && c is '\'' or '"') quote ??= c;
            else if (quote == c) quote = null;
        }
        return line.Trim();
    }

    private static string Unquoted(string value)
    {
        value = value.Trim();
        return value.Length >= 2 && value[0] is '\'' or '"' && value[^1] == value[0] ? value[1..^1] : value;
    }

    /// <summary>
    /// Debian and Ubuntu keep `postgresql.conf` under `/etc/postgresql/17/main`. Red Hat, SUSE and container
    /// images keep it with the data.
    /// </summary>
    public static IEnumerable<string> PostgreSqlConfigs(HostRoot files)
    {
        foreach (var version in files.List("/etc/postgresql").Select(n => $"/etc/postgresql/{n}").Where(files.IsDirectory))
            foreach (var cluster in files.List(version))
                yield return $"{version}/{cluster}/postgresql.conf";
        foreach (var (home, data) in new[] { ("/var/lib/pgsql", "data"), ("/var/lib/postgresql", "data"), ("/var/lib/postgresql", "docker") })
        {
            yield return $"{home}/{data}/postgresql.conf";
            // One directory for each version, such as `/var/lib/pgsql/16/data`.
            foreach (var version in files.List(home).Where(n => char.IsAsciiDigit(n[0])))
                yield return $"{home}/{version}/{data}/postgresql.conf";
        }
    }

    public static IEnumerable<WebServerScanner.Server> PostgreSql(HostRoot files, string path)
    {
        var settings = new Dictionary<string, string>(StringComparer.Ordinal);
        ReadPostgreSql(files, path, settings, new HashSet<string>(StringComparer.Ordinal), 0);
        var location = HostRoot.Normalise(path);
        var data = settings.GetValueOrDefault("data_directory") is { } directory && directory.StartsWith('/') ? directory : path[..path.LastIndexOf('/')];
        // What `ALTER SYSTEM` sets beats every other file.
        ReadPostgreSql(files, data + "/postgresql.auto.conf", settings, new HashSet<string>(StringComparer.Ordinal), 0);
        if (settings.GetValueOrDefault("ssl", "").ToLowerInvariant() is not ("on" or "true" or "yes" or "1")) yield break;
        var parts = location.Split('/');
        var version = location.StartsWith("/etc/postgresql/", StringComparison.Ordinal)
            ? parts[^3]
            : files.ReadLines(data + "/PG_VERSION")?.Select(HostScanner.StripComment).FirstOrDefault(l => l.Length > 0);
        var tls = new OpenSslSettings();
        if (OpenSslSettings.Version(settings.GetValueOrDefault("ssl_min_protocol_version", "")) is { } min) tls.Set("MinProtocol", min);
        if (OpenSslSettings.Version(settings.GetValueOrDefault("ssl_max_protocol_version", "")) is { } max) tls.Set("MaxProtocol", max);
        if (settings.TryGetValue("ssl_ciphers", out var ciphers)) tls.Set("CipherString", ciphers);
        tls.Set("Ciphersuites", settings.GetValueOrDefault("ssl_tls13_ciphers", ""));
        // `ssl_ecdh_curve` is the older name, and still works.
        tls.Set("Groups", settings.GetValueOrDefault("ssl_groups") ?? settings.GetValueOrDefault("ssl_ecdh_curve", ""));
        var reason = uint.TryParse(version?.Split('.')[0], out var major) && major < 18
            ? $"PostgreSQL {version} takes one classical curve, whatever OpenSSL offers: 18 is the first version that takes a hybrid group"
            : "PostgreSQL's own default groups are classical, whatever OpenSSL offers: ssl_groups has to name a hybrid group";
        yield return new("PostgreSQL", location, version is null ? parts[^2] : $"{version}/{parts[^2]}", tls, new("vulnerable", reason));
    }

    /// <summary>`name = value` or `name value`. The last value wins.</summary>
    private static void ReadPostgreSql(HostRoot files, string path, Dictionary<string, string> settings, HashSet<string> visited, int depth)
    {
        if (depth > MaxDepth || files.RealPath(path) is not { } real || !visited.Add(real)) return;
        foreach (var line in (files.ReadLines(path) ?? []).Select(WithoutComment))
        {
            var end = 0;
            while (end < line.Length && line[end] != '=' && !char.IsWhiteSpace(line[end])) end++;
            var name = line[..end].ToLowerInvariant();
            var value = line[end..].TrimStart();
            value = Unquoted(value.StartsWith('=') ? value[1..] : value);
            var pattern = name switch
            {
                "include" or "include_if_exists" => value,
                "include_dir" => value.TrimEnd('/') + "/*.conf",
                _ => null
            };
            if (pattern is not null)
                foreach (var file in VpnScanner.IncludedFiles(files, path, pattern)) ReadPostgreSql(files, file, settings, visited, depth + 1);
            else if (name.Length > 0) settings[name] = value;
        }
    }

    public static IEnumerable<WebServerScanner.Server> Postfix(HostRoot files, string path, HostPackages packages)
    {
        var settings = new Dictionary<string, string>(StringComparer.Ordinal);
        string? current = null;
        foreach (var line in (files.ReadText(path) ?? "").Split('\n'))
        {
            if (line.Trim() is not { Length: > 0 } text || text[0] == '#') continue;
            // A line that starts with a space continues the one before.
            if (line[0] is ' ' or '\t')
            {
                if (current is not null) settings[current] += " " + text;
            }
            else if (line.IndexOf('=') is var eq and >= 0)
            {
                current = line[..eq].Trim();
                settings[current] = line[(eq + 1)..].Trim();
            }
        }

        // Settings can name one another: `smtpd_tls_mandatory_protocols = $smtpd_tls_protocols`.
        string? Get(string key)
        {
            if (settings.GetValueOrDefault(key) is not { } value || !value.StartsWith('$')) return settings.GetValueOrDefault(key);
            return settings.GetValueOrDefault(value.StartsWith("${", StringComparison.Ordinal) && value.EndsWith('}') ? value[2..^1] : value[1..]);
        }

        var level = Get("smtpd_tls_security_level") ?? "";
        var mandatory = level == "encrypt" || (level.Length == 0 && Get("smtpd_enforce_tls") == "yes");
        if (!mandatory && level != "may" && !(level.Length == 0 && Get("smtpd_use_tls") == "yes")) yield break;
        var prefix = mandatory ? "smtpd_tls_mandatory" : "smtpd_tls";
        var tls = new OpenSslSettings();
        if (Get($"{prefix}_protocols") is { } protocols) tls.SetProtocols(PostfixProtocols(protocols));
        if (Get($"{prefix}_ciphers") is { } ciphers) tls.Set("CipherString", ciphers);
        var curves = Get("tls_eecdh_auto_curves");
        tls.Set("Groups", string.Join(':', (curves ?? "").Split(Separators, StringSplitOptions.RemoveEmptyEntries)));
        var versions = packages.Postfix;
        WebServerScanner.Fallback? fallback =
            curves is not null ? null // An empty value leaves the choice to OpenSSL.
            : versions.Length == 0 ? new("unknown", "Postfix's own default curves apply: 3.11 and later offer X25519MLKEM768 with OpenSSL 3.5, earlier versions do not")
            : versions.Min(HostPackages.MajorMinor).CompareTo((3, 11)) >= 0 ? WebServerScanner.Fallback.BuiltIn
            : new("vulnerable", $"the default curves of Postfix {string.Join(", ", versions)} are classical, whatever OpenSSL offers: 3.11 is the first version that offers X25519MLKEM768");
        yield return new("Postfix", HostRoot.Normalise(path), "smtpd", tls, fallback);
    }

    /// <summary>`&gt;=TLSv1.2`, `!SSLv2, !SSLv3, !TLSv1` or `TLSv1.2 TLSv1.3`.</summary>
    private static IEnumerable<string> PostfixProtocols(string value)
    {
        string[] all = ["TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];
        int? At(string v) => Array.IndexOf(all, OpenSslSettings.Version(v)) is var i and >= 0 ? i : null;
        var (low, high) = (0, all.Length - 1);
        var (named, removed) = (new HashSet<int>(), new HashSet<int>());
        foreach (var word in value.Split(Separators, StringSplitOptions.RemoveEmptyEntries))
        {
            if (word.StartsWith(">=", StringComparison.Ordinal)) low = At(word[2..]) ?? low;
            else if (word.StartsWith("<=", StringComparison.Ordinal)) high = At(word[2..]) ?? high;
            else if (word[0] == '!') { if (At(word[1..]) is { } i) removed.Add(i); }
            else if (At(word) is { } i) named.Add(i);
        }
        return all.Where((_, i) => i >= low && i <= high && (named.Count == 0 || named.Contains(i)) && !removed.Contains(i));
    }

    /// <summary>MySQL and MariaDB share a configuration format, so the program that is installed says which one it is.</summary>
    public static IEnumerable<WebServerScanner.Server> MySql(HostRoot files, string path, HostPackages packages)
    {
        bool Installed(string name) => new[] { "/usr/sbin", "/usr/libexec", "/usr/bin" }.Any(d => files.IsFile($"{d}/{name}"));
        var maria = Installed("mariadbd");
        if (!maria && !Installed("mysqld")) yield break;
        var settings = new Dictionary<string, string>(StringComparer.Ordinal);
        ReadMySql(files, path, settings, new HashSet<string>(StringComparer.Ordinal), 0);
        var versions = maria ? packages.MariaDb : packages.MySql;
        (int, int)? oldest = versions.Length > 0 ? versions.Min(HostPackages.MajorMinor) : null;
        // MySQL makes its own certificate, and so does MariaDB from 11.4.
        var automatic = !maria || oldest?.CompareTo((11, 4)) >= 0;
        if (settings.GetValueOrDefault("ssl") is "0" or "off" or "OFF" || settings.ContainsKey("skip_ssl") || settings.GetValueOrDefault("tls_version") == ""
            || !(automatic || settings.GetValueOrDefault("ssl_cert", "").Length > 0)) yield break;
        var tls = new OpenSslSettings();
        var allowed = settings.GetValueOrDefault("tls_version", "").Split(',', StringSplitOptions.TrimEntries).Select(OpenSslSettings.Version).OfType<string>().ToList();
        if (allowed.Count > 0) tls.SetProtocols(allowed);
        if (settings.TryGetValue("ssl_cipher", out var ciphers)) tls.Set("CipherString", ciphers);
        tls.Set("Ciphersuites", settings.GetValueOrDefault("tls_ciphersuites", ""));
        WebServerScanner.Fallback? fallback = maria ? null
            : oldest?.CompareTo((9, 7)) <= 0 ? new("vulnerable", $"MySQL {string.Join(", ", versions)} has a fixed list of classical groups, whatever OpenSSL offers, and no setting changes it")
            : new("unknown", "MySQL 9.7 and earlier have a fixed list of classical groups, whatever OpenSSL offers");
        yield return new(maria ? "MariaDB" : "MySQL", HostRoot.Normalise(path), maria ? "mariadb" : "mysql", tls, fallback);
    }

    /// <summary>Settings in the sections that the server reads. The last value wins, and `tls-version` is the same as `tls_version`.</summary>
    private static void ReadMySql(HostRoot files, string path, Dictionary<string, string> settings, HashSet<string> visited, int depth)
    {
        if (depth > MaxDepth || files.RealPath(path) is not { } real || !visited.Add(real)) return;
        var read = false;
        foreach (var line in (files.ReadLines(path) ?? []).Select(WithoutComment))
        {
            var pattern = line.StartsWith("!includedir", StringComparison.Ordinal) ? line["!includedir".Length..].Trim().TrimEnd('/') + "/*.cnf"
                : line.StartsWith("!include", StringComparison.Ordinal) ? line["!include".Length..].Trim() : null;
            if (pattern is not null)
                foreach (var file in VpnScanner.IncludedFiles(files, path, pattern)) ReadMySql(files, file, settings, visited, depth + 1);
            else if (line.StartsWith('[')) read = line[1..].TrimEnd(']') is "mysqld" or "server" or "mariadb" or "mariadbd";
            else if (read && line.Length > 0 && line[0] != ';')
            {
                var parts = line.Split('=', 2);
                settings[parts[0].Trim().Replace('-', '_')] = Unquoted(parts.Length > 1 ? parts[1] : "1");
            }
        }
    }

    /// <summary>Redis and its fork Valkey. The file can hold passwords, so nothing but the TLS settings is kept.</summary>
    public static IEnumerable<WebServerScanner.Server> Redis(HostRoot files, string path)
    {
        var settings = new Dictionary<string, string>(StringComparer.Ordinal);
        ReadRedis(files, path, settings, new HashSet<string>(StringComparer.Ordinal), 0);
        if (settings.GetValueOrDefault("tls-port", "") is "" or "0") yield break;
        var tls = new OpenSslSettings();
        var versions = settings.GetValueOrDefault("tls-protocols", "").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries).Select(OpenSslSettings.Version).OfType<string>().ToList();
        if (versions.Count > 0) tls.SetProtocols(versions);
        if (settings.TryGetValue("tls-ciphers", out var ciphers)) tls.Set("CipherString", ciphers);
        tls.Set("Ciphersuites", settings.GetValueOrDefault("tls-ciphersuites", ""));
        tls.Set("Groups", settings.GetValueOrDefault("tls-groups", ""));
        var location = HostRoot.Normalise(path);
        var valkey = location.Contains("valkey", StringComparison.Ordinal);
        yield return new(valkey ? "Valkey" : "Redis", location, valkey ? "valkey" : "redis", tls);
    }

    /// <summary>`name value`. The last value wins.</summary>
    private static void ReadRedis(HostRoot files, string path, Dictionary<string, string> settings, HashSet<string> visited, int depth)
    {
        if (depth > MaxDepth || files.RealPath(path) is not { } real || !visited.Add(real)) return;
        foreach (var line in files.ReadLines(path) ?? [])
        {
            var parts = line.Split([' ', '\t'], 2);
            var (name, value) = (parts[0].ToLowerInvariant(), Unquoted(parts.Length > 1 ? parts[1] : ""));
            if (name == "include")
                foreach (var file in VpnScanner.IncludedFiles(files, path, value)) ReadRedis(files, file, settings, visited, depth + 1);
            else if (name.StartsWith("tls-", StringComparison.Ordinal)) settings[name] = value;
        }
    }

    public static IEnumerable<WebServerScanner.Server> Dovecot(HostRoot files, string path)
    {
        var settings = new Dictionary<string, string>(StringComparer.Ordinal);
        ReadDovecot(files, path, settings, new HashSet<string>(StringComparer.Ordinal), 0);
        // TLS is on unless it is turned off, but only works with a certificate.
        var certificate = new[] { "ssl_server_cert_file", "ssl_cert", "ssl_cert_file" }.Any(k => settings.GetValueOrDefault(k, "").Length > 0);
        if (settings.GetValueOrDefault("ssl") == "no" || !certificate) yield break;
        var tls = new OpenSslSettings();
        if (OpenSslSettings.Version(settings.GetValueOrDefault("ssl_min_protocol", "")) is { } min) tls.Set("MinProtocol", min);
        if (settings.TryGetValue("ssl_cipher_list", out var ciphers)) tls.Set("CipherString", ciphers);
        tls.Set("Ciphersuites", settings.GetValueOrDefault("ssl_cipher_suites", ""));
        tls.Set("Groups", settings.GetValueOrDefault("ssl_curve_list", ""));
        yield return new("Dovecot", HostRoot.Normalise(path), "dovecot", tls);
    }

    /// <summary>Settings outside every block. The last value wins.</summary>
    private static void ReadDovecot(HostRoot files, string path, Dictionary<string, string> settings, HashSet<string> visited, int depth)
    {
        if (depth > MaxDepth || files.RealPath(path) is not { } real || !visited.Add(real)) return;
        var blocks = 0;
        foreach (var line in (files.ReadLines(path) ?? []).Select(WithoutComment))
        {
            var include = new[] { "!include_try", "!include" }.FirstOrDefault(p => line.StartsWith(p, StringComparison.Ordinal));
            if (include is not null)
                foreach (var file in VpnScanner.IncludedFiles(files, path, Unquoted(line[include.Length..]))) ReadDovecot(files, file, settings, visited, depth + 1);
            else if (line.EndsWith('{')) blocks++;
            else if (line == "}") blocks = Math.Max(0, blocks - 1);
            else if (blocks == 0 && line.IndexOf('=') is var eq and >= 0) settings[line[..eq].Trim()] = Unquoted(line[(eq + 1)..]);
        }
    }
}
