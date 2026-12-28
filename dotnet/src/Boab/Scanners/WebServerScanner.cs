using System.Text;
using System.Text.Json.Nodes;

namespace Boab.Scanners;

/// <summary>
/// TLS settings of nginx, Apache httpd and HAProxy. Port of the Rust edition's `src/scanners/host/web.rs`. A web
/// server's own settings override openssl.cnf, and this is where hybrid post-quantum key exchange is turned on
/// for most sites. One asset for each TLS server, with the settings it ends up with after inheritance.
/// </summary>
internal static class WebServerScanner
{
    private static readonly string[] NginxPaths = ["/etc/nginx/nginx.conf", "/usr/local/nginx/conf/nginx.conf", "/usr/local/etc/nginx/nginx.conf", "/opt/homebrew/etc/nginx/nginx.conf"];
    private static readonly string[] ApachePaths = ["/etc/httpd/conf/httpd.conf", "/etc/apache2/apache2.conf", "/etc/apache2/httpd.conf", "/usr/local/apache2/conf/httpd.conf"];
    private static readonly string[] HaproxyPaths = ["/etc/haproxy/haproxy.cfg", "/usr/local/etc/haproxy/haproxy.cfg"];

    /// <summary>Includes can nest, and can be circular.</summary>
    private const int MaxDepth = 16;
    /// <summary>Hosting servers can have thousands of sites with the same settings.</summary>
    private const int MaxServers = 1000;

    /// <param name="Fallback">Which groups it uses when its settings name none: null for those in openssl.cnf and then the library.</param>
    internal sealed record Server(string Software, string Location, string Name, OpenSslSettings Tls, Fallback? Fallback = null);

    /// <summary>A server's own default groups, with their status and why.</summary>
    internal sealed record Fallback(string Status, string Reason)
    {
        /// <summary>Those built into the library, whatever openssl.cnf says.</summary>
        public static readonly Fallback BuiltIn = new("", "");
    }

    public static IEnumerable<HostAsset> Servers(HostRoot files, string host, SystemOpenSsl openSsl, HostPackages packages)
    {
        var seen = new HashSet<string>(StringComparer.Ordinal);
        bool FirstTime(string path) => files.IsFile(path) && seen.Add(files.RealPath(path)!);
        // Software built under /usr/local can have its own OpenSSL.
        IEnumerable<(Server Server, SystemOpenSsl? OpenSsl)> Read(string[] paths, Func<HostRoot, string, IEnumerable<Server>> read) =>
            paths.Where(FirstTime).SelectMany(p => read(files, p).Select(s => (s, p.StartsWith("/etc/", StringComparison.Ordinal) || p.StartsWith("/var/", StringComparison.Ordinal) ? openSsl : null)));
        var servers = Read(NginxPaths, Nginx).Concat(Read(ApachePaths, Apache)).Concat(Read(HaproxyPaths, Haproxy))
            .Concat(Read(["/etc/postfix/main.cf"], (f, p) => ServiceScanner.Postfix(f, p, packages)))
            .Concat(Read(["/etc/dovecot/dovecot.conf"], ServiceScanner.Dovecot))
            .Concat(Read(["/etc/redis/redis.conf", "/etc/redis.conf", "/etc/valkey/valkey.conf"], ServiceScanner.Redis))
            .Concat(Read(["/etc/mysql/my.cnf", "/etc/my.cnf"], (f, p) => ServiceScanner.MySql(f, p, packages)))
            .Concat(Read(ServiceScanner.PostgreSqlConfigs(files).ToArray(), ServiceScanner.PostgreSql));
        // A name used twice in one file is one site, such as IPv4 and IPv6.
        return servers.DistinctBy(s => (s.Server.Location, s.Server.Name)).Take(MaxServers).Select(s => Asset(host, s.Server, s.OpenSsl));
    }

    private static HostAsset Asset(string host, Server server, SystemOpenSsl? openSsl)
    {
        var tls = server.Tls;
        var versions = openSsl?.Versions ?? [];
        // A server with no groups of its own takes those in openssl.cnf.
        var inherited = server.Fallback is null && tls.Groups.Length == 0 && openSsl?.Config is { } config && config.Settings.Groups.Length > 0 ? config : default;
        var own = tls.Groups.Length == 0 ? server.Fallback : null;
        var (status, reason) = own is not null && own != Fallback.BuiltIn && tls.HasTls13
            ? (own.Status, own.Reason)
            : SystemOpenSsl.KeyExchange(own == Fallback.BuiltIn ? ["DEFAULT"] : inherited.Settings?.Groups ?? tls.Groups, tls.HasTls13, versions);
        if (inherited.Path is { } path) reason += $" (groups from {path})";
        var extra = new JsonObject { ["server_software"] = server.Software, ["server_name"] = server.Name };
        tls.WriteInto(extra);
        extra["installed_openssl"] = HostAsset.Strings(versions);
        extra["pqc_reason"] = reason;
        return new HostAsset("tls_server_config", host, server.Location, $"{host}:{server.Location}:{server.Name}", $"{server.Software} MinProtocol {tls.MinProtocol ?? "default"}", status, null, null, extra);
    }

    // --- nginx -----------------------------------------------------------------

    private sealed class Block(bool isServer, string location)
    {
        public readonly OpenSslSettings Tls = new();
        public readonly List<Server> Servers = [];
        private readonly List<string> _names = [];
        private string? _listen;
        private bool _usesTls;

        public void Set(List<string> words)
        {
            var values = words[1..];
            switch (words[0])
            {
                case "listen":
                    _usesTls |= values.Contains("ssl") || values.Contains("quic");
                    _listen ??= values.FirstOrDefault();
                    break;
                case "ssl": _usesTls |= values.FirstOrDefault() == "on"; break;
                case "server_name": _names.AddRange(values); break;
                case "ssl_protocols": Tls.SetProtocols(values.Select(OpenSslSettings.Version).OfType<string>()); break;
                case "ssl_ciphers" when values.Count > 0: Tls.Set("CipherString", values[0]); break;
                case "ssl_ecdh_curve" when values.Count > 0: Tls.Set("Groups", values[0] == "auto" ? "" : values[0]); break;
                // Passed to OpenSSL, after everything above.
                case "ssl_conf_command" when values.Count > 1: Tls.Set(values[0], values[1]); break;
            }
        }

        /// <summary>
        /// The TLS servers in a finished block. A setting applies to all of its block wherever it is, so what
        /// servers inherit is known only now.
        /// </summary>
        public List<Server> Close()
        {
            foreach (var server in Servers) server.Tls.Inherit(Tls);
            if (isServer && _usesTls) Servers.Add(new Server("nginx", location, _names.FirstOrDefault(n => n is not ("" or "_")) ?? _listen ?? "default", Tls));
            return Servers;
        }
    }

    private static List<Server> Nginx(HostRoot files, string path)
    {
        var blocks = new Stack<Block>([new Block(false, "")]);
        void Read(string file, int depth)
        {
            if (depth > MaxDepth || files.ReadLines(file) is not { } lines) return;
            var words = new List<string>();
            foreach (var (token, quoted) in Tokens(string.Join('\n', lines)))
            {
                switch (quoted ? "" : token)
                {
                    case "{":
                        blocks.Push(new Block(words.FirstOrDefault() == "server", HostRoot.Normalise(file)));
                        words = [];
                        break;
                    case "}":
                        if (blocks.Count > 1)
                        {
                            var closed = blocks.Pop().Close();
                            blocks.Peek().Servers.AddRange(closed);
                        }
                        words = [];
                        break;
                    case ";":
                        // Relative includes start at the directory of nginx.conf, whichever file they are in.
                        if (words is ["include", var pattern, ..])
                            foreach (var included in VpnScanner.IncludedFiles(files, path, pattern)) Read(included, depth + 1);
                        else if (words.Count > 0) blocks.Peek().Set(words);
                        words = [];
                        break;
                    default:
                        words.Add(token);
                        break;
                }
            }
        }
        Read(path, 0);
        while (blocks.Count > 1)
        {
            var closed = blocks.Pop().Close();
            blocks.Peek().Servers.AddRange(closed);
        }
        return blocks.Pop().Close();
    }

    /// <summary>Words, quoted strings and `{`, `}` and `;` as nginx reads them.</summary>
    internal static IEnumerable<(string Text, bool Quoted)> Tokens(string raw)
    {
        var word = new StringBuilder();
        var inWord = false;
        for (var i = 0; i < raw.Length; i++)
        {
            var c = raw[i];
            if (c == '#' && !inWord)
            {
                while (i + 1 < raw.Length && raw[i + 1] != '\n') i++;
            }
            else if (c is '"' or '\'' && !inWord)
            {
                var text = new StringBuilder();
                for (i++; i < raw.Length && raw[i] != c; i++)
                {
                    if (raw[i] == '\\' && i + 1 < raw.Length) i++;
                    text.Append(raw[i]);
                }
                yield return (text.ToString(), true);
            }
            // `${name}` is a variable, not a block.
            else if (c == '{' && word.Length > 0 && word[^1] == '$')
            {
                word.Append(c);
                while (++i < raw.Length)
                {
                    word.Append(raw[i]);
                    if (raw[i] == '}') break;
                }
            }
            else if (c is '{' or '}' or ';' || char.IsWhiteSpace(c))
            {
                if (inWord) yield return (word.ToString(), false);
                word.Clear();
                inWord = false;
                if (!char.IsWhiteSpace(c)) yield return (c.ToString(), false);
            }
            else
            {
                inWord = true;
                if (c == '\\' && i + 1 < raw.Length) c = raw[++i];
                word.Append(c);
            }
        }
        if (inWord) yield return (word.ToString(), false);
    }

    // --- Apache httpd ------------------------------------------------------------

    private sealed class VirtualHost
    {
        public string Location = "", Address = "";
        public string? Name;
        public bool? Engine;
        public readonly OpenSslSettings Tls = new();

        public void Set(string directive, List<string> values)
        {
            if (values.Count == 0) return;
            switch (directive)
            {
                case "servername": Name = values[0]; break;
                case "sslengine": Engine = !values[0].Equals("off", StringComparison.OrdinalIgnoreCase); break;
                case "sslprotocol": Tls.SetProtocols(ApacheProtocols(values)); break;
                case "sslciphersuite":
                    if (values.Count > 1 && values[0].Equals("TLSv1.3", StringComparison.OrdinalIgnoreCase)) Tls.Set("Ciphersuites", values[1]);
                    else Tls.Set("CipherString", values.Count > 1 && values[0].Equals("SSL", StringComparison.OrdinalIgnoreCase) ? values[1] : values[0]);
                    break;
                case "sslopensslconfcmd" when values.Count > 1: Tls.Set(values[0], values[1]); break;
            }
        }
    }

    /// <summary>`all -TLSv1 +TLSv1.2`. SSLv3 is not part of `all` since 2.4.</summary>
    internal static HashSet<string> ApacheProtocols(IEnumerable<string> words)
    {
        var allowed = new HashSet<string>(StringComparer.Ordinal);
        foreach (var word in words)
        {
            var name = word.TrimStart('+', '-');
            var versions = name.Equals("all", StringComparison.OrdinalIgnoreCase) ? OpenSslSettings.TlsVersions[1..] : OpenSslSettings.Version(name) is { } v ? [v] : [];
            if (word.StartsWith('-')) allowed.ExceptWith(versions);
            else allowed.UnionWith(versions);
        }
        return allowed;
    }

    private static List<Server> Apache(HostRoot files, string path)
    {
        // Debian keeps no ServerRoot in apache2.conf: it is built in.
        var directory = path[..path.LastIndexOf('/')];
        var serverRoot = path.EndsWith("/conf/httpd.conf", StringComparison.Ordinal) ? directory[..directory.LastIndexOf('/')] : directory;
        var main = new VirtualHost();
        var hosts = new List<VirtualHost>();
        var inside = false;
        void Read(string file, int depth)
        {
            if (depth > MaxDepth || files.ReadLines(file) is not { } lines) return;
            foreach (var line in string.Join('\n', lines).Replace("\\\n", " ", StringComparison.Ordinal).Split('\n').Select(l => l.Trim()).Where(l => !l.StartsWith('#')))
            {
                if (Words(line) is not [var first, .. var values]) continue;
                switch (first.ToLowerInvariant())
                {
                    case "<virtualhost":
                        inside = true;
                        hosts.Add(new VirtualHost { Location = HostRoot.Normalise(file), Address = string.Join(' ', values).TrimEnd('>') });
                        break;
                    case "</virtualhost>": inside = false; break;
                    case "serverroot" when values.Count > 0: serverRoot = values[0].TrimEnd('/'); break;
                    case "include" or "includeoptional" when values.Count > 0:
                        foreach (var included in VpnScanner.IncludedFiles(files, serverRoot + "/x", values[0])) Read(included, depth + 1);
                        break;
                    case var directive: (inside ? hosts[^1] : main).Set(directive, values); break;
                }
            }
        }
        Read(path, 0);
        var servers = new List<Server>();
        foreach (var host in hosts.Where(h => h.Engine ?? main.Engine ?? false))
        {
            host.Tls.Inherit(main.Tls);
            servers.Add(new Server("Apache httpd", host.Location, host.Name ?? host.Address, host.Tls));
        }
        return servers;
    }

    /// <summary>Words split on white space, except inside double or single quotes.</summary>
    private static List<string> Words(string line)
    {
        var words = new List<string>();
        var word = new StringBuilder();
        char? quote = null;
        var started = false;
        foreach (var c in line)
        {
            if (quote is not null)
            {
                if (c == quote) quote = null;
                else word.Append(c);
            }
            else if (c is '"' or '\'') (quote, started) = (c, true);
            else if (!char.IsWhiteSpace(c))
            {
                started = true;
                word.Append(c);
            }
            else if (started)
            {
                words.Add(word.ToString());
                word.Clear();
                started = false;
            }
        }
        if (started) words.Add(word.ToString());
        return words;
    }

    // --- HAProxy -----------------------------------------------------------------

    private static List<Server> Haproxy(HostRoot files, string path)
    {
        var servers = new List<Server>();
        var defaults = new OpenSslSettings();
        var (section, name) = ("", "");
        foreach (var line in files.ReadLines(path) ?? [])
        {
            if (Words(HostScanner.StripComment(line)) is not [var first, .. var values]) continue;
            if (first is "global" or "defaults" or "frontend" or "listen" or "backend" or "userlist" or "peers" or "resolvers" or "program" or "cache")
                (section, name) = (first, values.FirstOrDefault() ?? "");
            else if (first == "bind" && section is ("frontend" or "listen"))
            {
                if (!values.Contains("ssl")) continue;
                var tls = new OpenSslSettings();
                tls.Inherit(defaults);
                HaproxyOptions(tls, values.Skip(1).ToList());
                servers.Add(new Server("HAProxy", HostRoot.Normalise(path), name, tls));
            }
            else if (section == "global")
            {
                switch (first)
                {
                    case "ssl-default-bind-ciphers": defaults.Set("CipherString", string.Join(' ', values)); break;
                    case "ssl-default-bind-ciphersuites": defaults.Set("Ciphersuites", string.Join(' ', values)); break;
                    case "ssl-default-bind-curves": defaults.Set("Groups", string.Join(' ', values)); break;
                    case "ssl-default-bind-options": HaproxyOptions(defaults, values); break;
                }
            }
        }
        return servers;
    }

    /// <summary>Options of a `bind` line or of `ssl-default-bind-options`.</summary>
    internal static void HaproxyOptions(OpenSslSettings tls, List<string> words)
    {
        for (var i = 0; i < words.Count; i++)
        {
            string? Next() => ++i < words.Count ? words[i] : null;
            switch (words[i])
            {
                case "ssl-min-ver": if (OpenSslSettings.Version(Next() ?? "") is { } min) tls.Set("MinProtocol", min); break;
                case "ssl-max-ver": if (OpenSslSettings.Version(Next() ?? "") is { } max) tls.Set("MaxProtocol", max); break;
                case "ciphers": tls.Set("CipherString", Next() ?? ""); break;
                case "ciphersuites": tls.Set("Ciphersuites", Next() ?? ""); break;
                case "curves" or "ecdhe": tls.Set("Groups", Next() ?? ""); break;
                case "no-sslv3": tls.Excluded.Add("SSLv3"); break;
                case "no-tlsv10": tls.Excluded.Add("TLSv1"); break;
                case "no-tlsv11": tls.Excluded.Add("TLSv1.1"); break;
                case "no-tlsv12": tls.Excluded.Add("TLSv1.2"); break;
                case "no-tlsv13": tls.Excluded.Add("TLSv1.3"); break;
            }
        }
        // Turning off old versions is another way to set the lowest.
        if (tls.MinProtocol is null && tls.Excluded.Count > 0 && OpenSslSettings.TlsVersions.FirstOrDefault(v => !tls.Excluded.Contains(v)) is { } lowest)
            tls.Set("MinProtocol", lowest);
    }
}
