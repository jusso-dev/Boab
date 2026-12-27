using System.Text;
using System.Text.Json.Nodes;

namespace Boab.Scanners;

/// <summary>
/// VPN key exchange: strongSwan (`swanctl.conf` and `ipsec.conf`), Libreswan (`ipsec.conf`) and WireGuard.
/// Port of the Rust edition's `src/scanners/host/vpn.rs`. One asset per connection, and the weakest key
/// exchange it accepts decides its status, because the other end can always pick it. `ipsec.secrets` and
/// WireGuard files are never opened, and only the settings listed here are kept from `swanctl.conf`.
/// </summary>
internal static class VpnScanner
{
    private static readonly string[] SwanctlPaths = ["/etc/swanctl/swanctl.conf", "/etc/strongswan/swanctl/swanctl.conf", "/usr/local/etc/swanctl/swanctl.conf"];
    private static readonly string[] IpsecPaths = ["/etc/ipsec.conf", "/etc/strongswan/ipsec.conf", "/usr/local/etc/ipsec.conf"];
    private static readonly string[] SwanctlSettings = ["version", "proposals", "esp_proposals", "ah_proposals", "ppk_id", "ppk_required"];
    private static readonly string[] IpsecSettings = ["ike", "esp", "phase2alg", "ah", "keyexchange", "ikev2", "ppk", "type", "authby", "auto"];

    /// <summary>Nested includes, sections and references deeper than this are not followed.</summary>
    private const int MaxDepth = 16;

    // --- Key exchange methods ------------------------------------------------

    private enum Family { Classical, Draft, MlKem }

    /// <param name="Strength">Classical security in bits, or the ML-KEM parameter set.</param>
    private sealed record KeyExchange(string Name, Family Family, int? Bits, int Strength);

    /// <summary>A strongSwan or Libreswan key exchange keyword, or null for any other algorithm.</summary>
    private static KeyExchange? Method(string keyword)
    {
        static KeyExchange Dh(int bits, int strength) => new("DH", Family.Classical, bits, strength);
        static KeyExchange Ec(string name, int bits, int strength) => new(name, Family.Classical, bits, strength);
        return keyword switch
        {
            "modp768" or "dh1" => Dh(768, 60),
            "modp1024" or "modp1024s160" or "dh2" or "dh22" => Dh(1024, 80),
            "modp1536" or "dh5" => Dh(1536, 90),
            "modp2048" or "modp2048s224" or "modp2048s256" or "dh14" or "dh23" or "dh24" => Dh(2048, 112),
            "modp3072" or "dh15" => Dh(3072, 128),
            "modp4096" or "dh16" => Dh(4096, 152),
            "modp6144" or "dh17" => Dh(6144, 176),
            "modp8192" or "dh18" => Dh(8192, 200),
            "ecp192" or "dh25" => Ec("ECDH-P192", 192, 96),
            "ecp224" or "dh26" => Ec("ECDH-P224", 224, 112),
            "ecp256" or "ecp_256" or "dh19" => Ec("ECDH-P256", 256, 128),
            "ecp384" or "ecp_384" or "dh20" => Ec("ECDH-P384", 384, 192),
            "ecp521" or "ecp_521" or "dh21" => Ec("ECDH-P521", 521, 256),
            "ecp224bp" or "dh27" => Ec("ECDH-brainpoolP224r1", 224, 112),
            "ecp256bp" or "dh28" => Ec("ECDH-brainpoolP256r1", 256, 128),
            "ecp384bp" or "dh29" => Ec("ECDH-brainpoolP384r1", 384, 192),
            "ecp512bp" or "dh30" => Ec("ECDH-brainpoolP512r1", 512, 256),
            "curve25519" or "x25519" or "dh31" => Ec("X25519", 256, 128),
            "curve448" or "x448" or "dh32" => Ec("X448", 448, 224),
            "mlkem512" or "ml_kem_512" => new("ML-KEM-512", Family.MlKem, null, 512),
            "mlkem768" or "ml_kem_768" => new("ML-KEM-768", Family.MlKem, null, 768),
            "mlkem1024" or "ml_kem_1024" => new("ML-KEM-1024", Family.MlKem, null, 1024),
            _ => new[] { "ntru", "newhope", "kyber", "frodo", "bike", "hqc" }.Any(p => keyword.StartsWith(p, StringComparison.Ordinal))
                ? new(keyword, Family.Draft, null, 0)
                : null
        };
    }

    /// <summary>
    /// Key exchange methods of one IKE proposal. strongSwan writes `aes256-sha384-ecp384-ke1_mlkem1024`,
    /// Libreswan `aes256-sha2_512-dh20;addke1=ml_kem_1024`. `+` separates alternatives.
    /// </summary>
    private sealed class Proposal
    {
        private readonly List<KeyExchange> _initial = [];
        /// <summary>Additional rounds (RFC 9370). Null lets the peer skip the round.</summary>
        private readonly SortedDictionary<int, List<KeyExchange?>> _additional = [];

        public Proposal(string text)
        {
            foreach (var raw in text.Split('-', ';'))
            {
                var token = raw.Trim().ToLowerInvariant();
                if ((Round(token, "addke", '=') ?? Round(token, "ke", '_')) is var (round, list))
                {
                    if (!_additional.TryGetValue(round, out var methods)) _additional[round] = methods = [];
                    methods.AddRange(list.Split('+').Select(m => Method(m.Trim())));
                    continue;
                }
                if (token.StartsWith("ke=", StringComparison.Ordinal)) token = token[3..];
                _initial.AddRange(token.Split('+').Select(m => Method(m.Trim())).OfType<KeyExchange>());
            }
        }

        private static (int Round, string List)? Round(string token, string prefix, char separator)
        {
            var at = token.IndexOf(separator);
            return at == prefix.Length + 1 && token.StartsWith(prefix, StringComparison.Ordinal) && token[prefix.Length] is >= '1' and <= '7'
                ? (token[prefix.Length] - '0', token[(at + 1)..])
                : null;
        }

        /// <summary>The best family that every way of completing this proposal includes.</summary>
        public Family Family
        {
            get
            {
                var stages = _additional.Values.Select(r => r.Min(k => k?.Family ?? Family.Classical));
                if (_initial.Count > 0) stages = stages.Append(_initial.Min(k => k.Family));
                return stages.DefaultIfEmpty(Family.Classical).Max();
            }
        }

        public IEnumerable<KeyExchange> Methods => _initial.Concat(_additional.Values.SelectMany(r => r).OfType<KeyExchange>());

        public KeyExchange? Weakest(Family family) => Methods.Where(k => k.Family == family).MinBy(k => k.Strength);
    }

    // --- Assessment ----------------------------------------------------------

    /// <param name="Ppk">`required` or `optional` post-quantum preshared key (RFC 8784).</param>
    private sealed record Connection(string Name, string Location, string Format, string? IkeVersion, List<string> IkeProposals, List<string> EspProposals, string? Ppk);

    private static HostAsset Assess(string host, Connection connection)
    {
        var parsed = connection.IkeProposals.Select(p => new Proposal(p)).ToList();
        var proposals = parsed.Where(p => p.Methods.Any()).ToList();
        // None at all, `default`, or a proposal that leaves the key exchange to the software.
        var usesDefaults = parsed.Count == 0 || proposals.Count < parsed.Count;
        var weakestFamily = usesDefaults ? Family.Classical : proposals.Min(p => p.Family);
        var weakest = proposals.Where(p => p.Family == weakestFamily).ToList();

        string algorithm, status, reason;
        int? bits = null;
        switch (weakestFamily)
        {
            case Family.Classical:
                var classical = weakest.Select(p => p.Weakest(Family.Classical)).OfType<KeyExchange>().MinBy(k => k.Strength);
                (algorithm, bits, status) = (classical?.Name ?? "ECDH", classical?.Bits, "vulnerable");
                reason = proposals.Any(p => p.Family == Family.MlKem) ? "ML-KEM is offered, but a classical key exchange is still accepted"
                    : classical is null ? "the built-in default proposals have no post-quantum key exchange"
                    : "no post-quantum key exchange configured";
                break;
            case Family.Draft:
                algorithm = weakest.Select(p => p.Weakest(Family.Draft)).OfType<KeyExchange>().First().Name;
                (status, reason) = ("unknown", "uses a post-quantum key exchange from before the NIST standards");
                break;
            default:
                var proposal = weakest.MinBy(p => p.Weakest(Family.MlKem)!.Strength)!;
                var kem = proposal.Weakest(Family.MlKem)!.Name;
                (algorithm, status, reason) = proposal.Weakest(Family.Classical) is { } partner
                    ? ($"{partner.Name}+{kem}", "hybrid", "every proposal combines a classical key exchange with ML-KEM")
                    : (kem, "resistant", "every proposal uses ML-KEM");
                break;
        }
        if (connection.IkeVersion == "IKEv1") reason += "; IKEv1 has no post-quantum key exchange, so move to IKEv2";
        reason += connection.Ppk switch
        {
            null => "",
            "required" => "; a post-quantum preshared key is required (RFC 8784)",
            _ => "; a post-quantum preshared key is used if the peer has one"
        };
        return Asset(host, connection.Location, connection.Name, algorithm, status, bits, new JsonObject
        {
            ["protocol"] = "ipsec",
            ["connection"] = connection.Name,
            ["config_format"] = connection.Format,
            ["ike_version"] = connection.IkeVersion,
            ["ike_proposals"] = HostAsset.Strings(connection.IkeProposals),
            ["esp_proposals"] = HostAsset.Strings(connection.EspProposals),
            ["key_exchanges"] = HostAsset.Strings(proposals.SelectMany(p => p.Methods).Select(k => k.Name == "DH" ? $"DH-{k.Bits}" : k.Name).Distinct()),
            ["uses_default_proposals"] = usesDefaults,
            ["post_quantum_preshared_key"] = connection.Ppk,
            ["pqc_reason"] = reason
        });
    }

    private static HostAsset Asset(string host, string location, string connection, string algorithm, string status, int? bits, JsonObject extra) =>
        new("vpn_connection", host, location, $"{host}:{location}:{connection}", algorithm, status, status == "vulnerable" ? "key_agreement" : "kem", bits, extra);

    public static IEnumerable<HostAsset> Connections(HostRoot files, string host)
    {
        // Several of these can be links to one file.
        var seen = new HashSet<string>(StringComparer.Ordinal);
        bool FirstTime(string path) => files.IsFile(path) && seen.Add(files.RealPath(path)!);
        var connections = SwanctlPaths.Where(FirstTime).SelectMany(p => SwanctlConnections(files, p)).ToList();
        connections.AddRange(IpsecPaths.Where(FirstTime).SelectMany(p => IpsecConnections(files, p)));
        foreach (var connection in connections) yield return Assess(host, connection);

        foreach (var name in files.List("/etc/wireguard").Where(n => n.Length > 5 && n.EndsWith(".conf", StringComparison.Ordinal)))
        {
            yield return Asset(host, $"/etc/wireguard/{name}", name[..^5], "X25519", "vulnerable", 256, new JsonObject
            {
                ["protocol"] = "wireguard",
                ["connection"] = name[..^5],
                ["config_format"] = "wireguard",
                ["key_exchanges"] = HostAsset.Strings(["X25519"]),
                ["pqc_reason"] = "WireGuard only has X25519 key exchange; the file holds a private key, so it was not opened to look for a preshared key"
            });
        }
    }

    /// <summary>Files an `include` names. Relative patterns start at the including file's directory.</summary>
    internal static IEnumerable<string> IncludedFiles(HostRoot files, string from, string pattern)
    {
        var full = pattern.StartsWith('/') ? pattern : from[..(from.LastIndexOf('/') + 1)] + pattern;
        var directory = full[..(full.LastIndexOf('/') + 1)];
        var last = full[directory.Length..];
        if (last.IndexOfAny(['*', '?']) < 0) return [full];
        // As in a shell, a wildcard does not match a hidden file.
        return files.List(directory)
            .Where(n => !n.StartsWith('.') && System.IO.Enumeration.FileSystemName.MatchesSimpleExpression(last.Replace("\\", "\\\\", StringComparison.Ordinal), n, ignoreCase: false))
            .Select(n => directory + n);
    }

    /// <summary>`!` only stops strongSwan adding its defaults.</summary>
    private static List<string> Proposals(string? value) =>
        (value ?? "").Split(',').Select(p => p.Trim().TrimEnd('!').TrimEnd()).Where(p => p.Length > 0).ToList();

    // --- swanctl.conf --------------------------------------------------------

    private sealed class Section
    {
        /// <summary>The file that opened this section first.</summary>
        public string File = "";
        /// <summary>Sections this one inherits from, as dotted paths from the top.</summary>
        public List<string> Parents = [];
        public Dictionary<string, string> Settings = new(StringComparer.Ordinal);
        public List<(string Name, Section Section)> Sections = [];

        public Section? Child(string name) => Sections.FirstOrDefault(s => s.Name == name).Section;

        private Section Copy() => new()
        {
            File = File,
            Parents = Parents,
            Settings = new(Settings, StringComparer.Ordinal),
            Sections = Sections.Select(s => (s.Name, s.Section.Copy())).ToList()
        };

        /// <summary>Add what <paramref name="other"/> has and this section does not.</summary>
        private void Inherit(Section other)
        {
            foreach (var (key, value) in other.Settings) Settings.TryAdd(key, value);
            foreach (var (name, section) in other.Sections)
            {
                if (Child(name) is { } own) own.Inherit(section);
                else Sections.Add((name, section.Copy()));
            }
        }

        /// <summary>This section with everything it inherits filled in.</summary>
        public Section Resolved(Section top, int depth)
        {
            var result = Copy();
            if (depth > MaxDepth) return result;
            result.Sections = result.Sections.Select(s => (s.Name, s.Section.Resolved(top, depth + 1))).ToList();
            foreach (var parent in Parents)
                if (parent.Split('.').Aggregate((Section?)top, (section, name) => section?.Child(name)) is { } found)
                    result.Inherit(found.Resolved(top, depth + 1));
            return result;
        }
    }

    private static IEnumerable<Connection> SwanctlConnections(HostRoot files, string path)
    {
        var top = new Section();
        ReadSettings(files, path, top, 0);
        if (top.Child("connections") is not { } connections) yield break;
        foreach (var (name, section) in connections.Resolved(top, 0).Sections)
        {
            var esp = (section.Child("children")?.Sections ?? [])
                .SelectMany(c => new[] { "esp_proposals", "ah_proposals" }.SelectMany(k => Proposals(c.Section.Settings.GetValueOrDefault(k))))
                .Distinct().ToList();
            var version = section.Settings.GetValueOrDefault("version") switch { "1" => "IKEv1", "0" => "IKEv1 or IKEv2", _ => "IKEv2" };
            var ppk = section.Settings.GetValueOrDefault("ppk_required") is "yes" or "true" or "enabled" or "1" ? "required"
                : section.Settings.GetValueOrDefault("ppk_id") is { Length: > 0 } ? "optional"
                : null;
            yield return new Connection(name, section.File, "swanctl.conf", version, Proposals(section.Settings.GetValueOrDefault("proposals")), esp, ppk);
        }
    }

    private static void ReadSettings(HostRoot files, string path, Section section, int depth)
    {
        if (depth <= MaxDepth && files.ReadLines(path) is { } lines) new SettingsReader(files, path, string.Join('\n', lines)).Statements(section, depth);
    }

    /// <summary>Reads one settings file, following strongSwan's `settings_lexer.l`.</summary>
    private sealed class SettingsReader(HostRoot files, string path, string text)
    {
        private int _at;

        private char Peek => _at < text.Length ? text[_at] : '\0';
        private bool AtEnd => _at >= text.Length;

        private bool Take(char c)
        {
            if (AtEnd || text[_at] != c) return false;
            _at++;
            return true;
        }

        private void SkipBlanks()
        {
            while (!AtEnd)
            {
                if (Peek == '#') while (!AtEnd && Peek != '\n') _at++;
                else if (char.IsWhiteSpace(Peek)) _at++;
                else break;
            }
        }

        /// <summary>Characters up to white space or one of <paramref name="stop"/>.</summary>
        private string Word(string stop)
        {
            var start = _at;
            while (!AtEnd && !char.IsWhiteSpace(Peek) && !stop.Contains(Peek)) _at++;
            return text[start.._at];
        }

        private string Name() => Word("#{}:,=\"");

        /// <summary>Words and quoted strings up to the end of the line, `#` or `}`.</summary>
        private string Value()
        {
            var words = new List<string>();
            while (!AtEnd && Peek is not ('\n' or '#' or '}'))
            {
                if (Peek == '"') words.Add(Quoted());
                else if (char.IsWhiteSpace(Peek)) _at++;
                else words.Add(Word("#}\""));
            }
            return string.Join(' ', words);
        }

        private string Quoted()
        {
            var value = new StringBuilder();
            _at++;
            while (!AtEnd)
            {
                var c = text[_at++];
                if (c == '"') break;
                if (c != '\\') { value.Append(c); continue; }
                if (AtEnd) break;
                var escaped = text[_at++];
                if (escaped != '\n') value.Append(escaped switch { 'n' => '\n', 'r' => '\r', 't' => '\t', _ => escaped });
            }
            return value.ToString();
        }

        /// <summary>Statements up to the `}` that closes the section, or the end of the file.</summary>
        public void Statements(Section section, int depth)
        {
            while (true)
            {
                SkipBlanks();
                var name = Name();
                if (name.Length == 0)
                {
                    if (AtEnd || text[_at++] == '}') return;
                    continue;
                }
                var blank = Peek is ' ' or '\t';
                while (Peek is ' ' or '\t') _at++;
                if (name == "include" && blank && Peek != '=')
                {
                    foreach (var file in IncludedFiles(files, path, Value())) ReadSettings(files, file, section, depth + 1);
                    continue;
                }
                SkipBlanks();
                if (Take('='))
                {
                    var value = Value();
                    if (SwanctlSettings.Contains(name)) section.Settings[name] = value;
                    continue;
                }
                var parents = new List<string>();
                if (Take(':'))
                {
                    do
                    {
                        SkipBlanks();
                        parents.Add(Name());
                        SkipBlanks();
                    } while (Take(','));
                }
                if (!Take('{')) continue;
                if (section.Child(name) is not { } inner)
                {
                    inner = new Section { File = HostRoot.Normalise(path) };
                    section.Sections.Add((name, inner));
                }
                inner.Parents.AddRange(parents);
                if (depth >= MaxDepth) return;
                Statements(inner, depth + 1);
            }
        }
    }

    // --- ipsec.conf ----------------------------------------------------------

    private sealed record Conn(string Name, string File)
    {
        public List<string> Also { get; } = [];
        public Dictionary<string, string> Settings { get; } = new(StringComparer.Ordinal);
    }

    private static IEnumerable<Connection> IpsecConnections(HostRoot files, string path)
    {
        var conns = new List<Conn>();
        ReadIpsec(files, path, conns, 0);
        // A conn that others include and that never starts by itself is a template.
        var templates = conns.SelectMany(c => c.Also)
            .Where(name => conns.Find(c => c.Name == name) is { } conn && !conn.Settings.ContainsKey("auto"))
            .ToHashSet(StringComparer.Ordinal);
        foreach (var conn in conns)
        {
            if (conn.Name == "%default" || templates.Contains(conn.Name)) continue;
            string? Get(string key) => Setting(conns, conn.Name, key, 0) ?? Setting(conns, "%default", key, 0);
            // These never negotiate keys.
            if (Get("type") is "passthrough" or "pass" or "drop" or "reject" || Get("authby") == "never") continue;
            var version = (Get("keyexchange"), Get("ikev2")) switch
            {
                ("ikev1", _) or (_, "no" or "never") => "IKEv1",
                ("ikev2", _) or (_, "insist" or "yes") => "IKEv2",
                _ => null
            };
            var ppk = Get("ppk") switch { "insist" => "required", "yes" or "propose" or "permit" => "optional", _ => null };
            yield return new Connection(conn.Name, conn.File, "ipsec.conf", version, Proposals(Get("ike")), Proposals(Get("esp") ?? Get("phase2alg") ?? Get("ah")), ppk);
        }
    }

    /// <summary>A setting of a conn, or of the conns it includes with `also`.</summary>
    private static string? Setting(List<Conn> conns, string name, string key, int depth)
    {
        if (conns.Find(c => c.Name == name) is not { } conn) return null;
        if (conn.Settings.TryGetValue(key, out var value)) return value;
        return depth > MaxDepth ? null : conn.Also.Select(other => Setting(conns, other, key, depth + 1)).FirstOrDefault(v => v is not null);
    }

    private static void ReadIpsec(HostRoot files, string path, List<Conn> conns, int depth)
    {
        if (depth > MaxDepth || files.ReadLines(path) is not { } lines) return;
        // `config setup` and `ca` sections have no conn.
        Conn? current = null;
        foreach (var raw in lines)
        {
            // A comment starts the line or follows a blank.
            var end = Enumerable.Range(0, raw.Length).FirstOrDefault(i => raw[i] == '#' && (i == 0 || raw[i - 1] is ' ' or '\t'), raw.Length);
            var line = raw[..end].Trim();
            var equals = line.IndexOf('=');
            if (equals >= 0)
            {
                if (current is null) continue;
                var key = line[..equals].Trim().ToLowerInvariant();
                var value = line[(equals + 1)..].Trim().Trim('"').Trim();
                if (key == "also") current.Also.Add(value);
                else if (IpsecSettings.Contains(key)) current.Settings[key] = value;
                continue;
            }
            var words = line.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            switch (words)
            {
                case ["conn", var name, ..]:
                    current = conns.Find(c => c.Name == name);
                    if (current is null) conns.Add(current = new Conn(name, HostRoot.Normalise(path)));
                    break;
                case ["config" or "ca", ..]:
                    current = null;
                    break;
                case ["include", var pattern, ..]:
                    foreach (var file in IncludedFiles(files, path, pattern.Trim('"'))) ReadIpsec(files, file, conns, depth + 1);
                    break;
            }
        }
    }
}
