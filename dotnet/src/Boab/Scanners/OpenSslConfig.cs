using System.Text.Json.Nodes;

namespace Boab.Scanners;

/// <summary>TLS settings from an OpenSSL config section or a crypto-policies back-end.</summary>
internal sealed class OpenSslSettings
{
    internal static readonly string[] TlsVersions = ["SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"];

    public string? MinProtocol { get; private set; }
    private string? _maxProtocol;
    private string? _cipherString;
    private string[] _cipherSuites = [];
    private string[] _groups = [];
    private string[] _signatureAlgorithms = [];
    /// <summary>Versions turned off between the lowest and the highest allowed.</summary>
    public HashSet<string> Excluded { get; private set; } = [];

    /// <summary>`TLSv1.2` for any spelling of a version that a web server takes, or null.</summary>
    public static string? Version(string text) =>
        text == "TLSv1.0" ? "TLSv1" : TlsVersions.FirstOrDefault(v => v.Equals(text, StringComparison.OrdinalIgnoreCase));

    /// <summary>Allow exactly these versions.</summary>
    public void SetProtocols(IEnumerable<string> versions)
    {
        var allowed = TlsVersions.Intersect(versions).ToList();
        Excluded = [];
        (MinProtocol, _maxProtocol) = (allowed.FirstOrDefault(), allowed.LastOrDefault());
        Excluded = [.. (Allowed ?? []).Except(allowed)];
    }

    /// <summary>Hybrid key exchange needs TLS 1.3. True when the default applies.</summary>
    public bool HasTls13 => Allowed is { } allowed ? allowed.Contains("TLSv1.3") : (_maxProtocol ?? "TLSv1.3") == "TLSv1.3";

    /// <summary>Take whatever is not set here from the settings around it.</summary>
    public void Inherit(OpenSslSettings from)
    {
        if (MinProtocol is null && _maxProtocol is null)
            (Excluded, MinProtocol, _maxProtocol) = ([.. from.Excluded], from.MinProtocol, from._maxProtocol);
        _cipherString ??= from._cipherString;
        if (_cipherSuites.Length == 0) _cipherSuites = from._cipherSuites;
        if (_groups.Length == 0) _groups = from._groups;
    }

    public bool HasGroups => _groups.Length > 0;

    /// <summary>Later assignments replace earlier ones, as in OpenSSL config sections.</summary>
    public void Set(string key, string value)
    {
        string[] List() => value.Split([':', ','], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        key = key.ToLowerInvariant();
        // crypto-policies writes `TLS.MinProtocol` and `DTLS.MinProtocol`; Boab records TLS.
        if (key.StartsWith("dtls.", StringComparison.Ordinal)) return;
        switch (key.StartsWith("tls.", StringComparison.Ordinal) ? key[4..] : key)
        {
            case "minprotocol": MinProtocol = value; break;
            case "maxprotocol": _maxProtocol = value; break;
            case "cipherstring": _cipherString = value; break;
            case "ciphersuites": _cipherSuites = List(); break;
            case "groups" or "curves": _groups = List(); break;
            case "signaturealgorithms": _signatureAlgorithms = List(); break;
        }
    }

    public bool HasHybridGroup => _groups.Any(g =>
        g.Contains("mlkem", StringComparison.OrdinalIgnoreCase) ||
        g.Contains("ml-kem", StringComparison.OrdinalIgnoreCase) ||
        g.Contains("kyber", StringComparison.OrdinalIgnoreCase));

    /// <summary>TLS versions allowed, or null when MinProtocol is not set and OpenSSL's defaults apply.</summary>
    public List<string>? Allowed
    {
        get
        {
            static int Index(string? v) => Array.FindIndex(TlsVersions, t => t.Equals(v, StringComparison.OrdinalIgnoreCase));
            var min = Index(MinProtocol);
            if (min < 0) return null;
            var max = Index(_maxProtocol);
            if (max < 0) max = TlsVersions.Length - 1;
            return [.. TlsVersions[min..(Math.Max(min, max) + 1)].Except(Excluded)];
        }
    }

    public void WriteInto(JsonObject o)
    {
        o["min_protocol"] = MinProtocol;
        o["max_protocol"] = _maxProtocol;
        o["allowed_protocols"] = Allowed is { } allowed ? HostAsset.Strings(allowed) : null;
        o["cipher_string"] = _cipherString;
        o["ciphersuites"] = HostAsset.Strings(_cipherSuites);
        o["groups"] = HostAsset.Strings(_groups);
        o["signature_algorithms"] = HostAsset.Strings(_signatureAlgorithms);
    }
}

/// <summary>An OpenSSL config file split into sections.</summary>
internal sealed class OpenSslConfig
{
    private readonly Dictionary<string, List<(string Key, string Value)>> _sections = new(StringComparer.Ordinal);
    private string _current = "";

    public void Line(string line)
    {
        if (line.StartsWith('[') && line.EndsWith(']'))
        {
            _current = line[1..^1].Trim();
            return;
        }
        var eq = line.IndexOf('=');
        if (eq < 0) return;
        if (!_sections.TryGetValue(_current, out var entries)) _sections[_current] = entries = [];
        entries.Add((line[..eq].Trim().ToLowerInvariant(), line[(eq + 1)..].Trim()));
    }

    /// <summary>Last value of a key in a section, OpenSSL's precedence.</summary>
    private string? Get(string? section, string key) =>
        section is not null && _sections.TryGetValue(section, out var entries)
            ? entries.LastOrDefault(e => e.Key == key).Value
            : null;

    /// <summary>
    /// Settings OpenSSL applies to every TLS context: the section named by `system_default` in the
    /// `ssl_conf` module that `openssl_conf` selects. A null section means OpenSSL's defaults apply.
    /// </summary>
    public (OpenSslSettings Settings, string? Section) SystemDefault()
    {
        var settings = new OpenSslSettings();
        var init = Get("", "openssl_conf") ?? Get("default", "openssl_conf");
        var section = Get(Get(init, "ssl_conf"), "system_default");
        if (section is not null && _sections.TryGetValue(section, out var entries))
            foreach (var (key, value) in entries) settings.Set(key, value);
        return (settings, section);
    }
}
