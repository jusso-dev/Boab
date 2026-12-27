using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace Boab.Scanners;

/// <summary>
/// The OpenSSL that packaged software on a host uses, and which key exchange TLS software ends up with. Port of
/// the Rust edition's `src/scanners/host/openssl.rs`. A server with no groups of its own uses those in
/// openssl.cnf, and without those the list built into the library, which has a post-quantum hybrid group from
/// version 3.5.
/// </summary>
/// <param name="Versions">Installed versions, such as `3.0.13`. Empty when they are not known.</param>
internal sealed partial record SystemOpenSsl(string[] Versions)
{
    /// <summary>The one hybrid group in OpenSSL's built-in list.</summary>
    private const string DefaultHybridGroup = "x25519mlkem768";

    /// <summary>Settings from openssl.cnf and the path of that file.</summary>
    public (OpenSslSettings Settings, string Path)? Config { get; set; }

    public enum GroupChoice { Hybrid, Classical, LibraryDefault }

    /// <summary>
    /// What a group list leaves enabled. OpenSSL 3.5 takes `?NAME` (ignore it if not known), `*NAME` (send a key
    /// share), `-NAME` (remove), `DEFAULT` and `/` between groups of equal strength.
    /// </summary>
    public static GroupChoice Choice(IReadOnlyCollection<string> groups)
    {
        if (groups.Count == 0) return GroupChoice.LibraryDefault;
        var hybrids = new HashSet<string>(StringComparer.Ordinal);
        var usesDefault = false;
        foreach (var item in groups.SelectMany(g => g.Split('/')))
        {
            var name = item.Trim().ToLowerInvariant();
            if (name.StartsWith('-'))
            {
                hybrids.Remove(name[1..]);
                usesDefault &= name[1..] != DefaultHybridGroup;
                continue;
            }
            name = name.TrimStart('?', '*');
            if (name == "default") usesDefault = true;
            else if (new[] { "mlkem", "ml-kem", "kyber" }.Any(k => name.Contains(k, StringComparison.Ordinal))) hybrids.Add(name);
        }
        return hybrids.Count > 0 ? GroupChoice.Hybrid : usesDefault ? GroupChoice.LibraryDefault : GroupChoice.Classical;
    }

    /// <summary>True when every installed version has post-quantum key exchange, false when none has, else null.</summary>
    private static bool? BuiltInHybrid(string[] versions)
    {
        var has = versions.Select(v => v.Split('.')).Select(p => (int.Parse(p[0]), int.TryParse(p[1], out var minor) ? minor : 0).CompareTo((3, 5)) >= 0).Distinct().ToList();
        return has.Count == 1 ? has[0] : null;
    }

    /// <summary>The status of a TLS configuration, and why.</summary>
    public static (string Status, string Reason) KeyExchange(IReadOnlyCollection<string> groups, bool hasTls13, string[] versions)
    {
        var installed = string.Join(", ", versions);
        return (Choice(groups), hasTls13, BuiltInHybrid(versions)) switch
        {
            (GroupChoice.Hybrid, false, _) => ("vulnerable", "a post-quantum hybrid group is configured, but it needs TLS 1.3, which is not enabled"),
            (GroupChoice.Hybrid, true, false) => ("unknown", $"a post-quantum hybrid group is configured, but the installed OpenSSL ({installed}) has none built in: check that a provider such as oqsprovider adds it"),
            (GroupChoice.Hybrid, true, _) => ("hybrid", "the configured groups include a post-quantum hybrid group"),
            (GroupChoice.Classical, _, _) => ("vulnerable", "the configured groups are all classical"),
            (_, false, _) => ("vulnerable", "TLS 1.3 is not enabled, and post-quantum key exchange needs it"),
            (_, true, true) => ("hybrid", $"the TLS library's default groups apply, and the installed OpenSSL ({installed}) offers X25519MLKEM768 by default"),
            (_, true, false) => ("vulnerable", $"the TLS library's default groups apply, and the installed OpenSSL ({installed}) has no post-quantum key exchange: version 3.5 is the first that does"),
            _ => ("unknown", "the TLS library's default groups apply: OpenSSL 3.5 and later offer X25519MLKEM768, earlier versions do not")
        };
    }

    /// <summary>`3.0.13` from `1:3.0.13-0ubuntu3.5`. OpenSSL has a single digit major version; LibreSSL library files start at 40 or so.</summary>
    [GeneratedRegex(@"^(?:[0-9]*:)?([0-9](?:\.[0-9]+){1,2}(?![0-9]|\.[0-9.])(?:[a-z](?![A-Za-z0-9]))?)")]
    private static partial Regex Upstream();

    /// <summary>`libssl3`, `libssl3t64` or `libssl1.1`, but not `libssl-dev`.</summary>
    [GeneratedRegex(@"^libssl[0-9][A-Za-z0-9.]*\z")]
    private static partial Regex Package();

    [GeneratedRegex(@"^libssl\.so\.([0-9]\.[0-9]+\.[0-9]+[a-z]?)\z")]
    private static partial Regex Library();

    public static SystemOpenSsl Find(HostRoot files)
    {
        var found = new SortedSet<string>(StringComparer.Ordinal);
        const string Distroless = "/var/lib/dpkg/status.d";
        foreach (var path in files.List(Distroless).Where(n => Package().IsMatch(n)).Select(n => $"{Distroless}/{n}").Prepend("/var/lib/dpkg/status"))
            Packaged(files.ReadLines(path), "Package:", "Version:", found);
        foreach (var path in new[] { "/lib/apk/db/installed", "/usr/lib/apk/db/installed" })
            Packaged(files.ReadLines(path), "P:", "V:", found);
        // RHEL, Fedora and SUSE name the library file after its full version. Reading that avoids opening the RPM database.
        foreach (var dir in new[] { "/usr/lib64", "/usr/lib", "/lib64", "/lib" })
            found.UnionWith(files.List(dir).Select(n => Library().Match(n)).Where(m => m.Success).Select(m => m.Groups[1].Value));
        return new SystemOpenSsl([.. found]);
    }

    /// <summary>OpenSSL versions in a dpkg (`Package:`) or apk (`P:`) database.</summary>
    private static void Packaged(string[]? lines, string nameKey, string versionKey, SortedSet<string> found)
    {
        string? name = null, version = null, status = null;
        foreach (var line in (lines ?? []).Append(""))
        {
            if (line.Length == 0)
            {
                // A removed package can leave its record behind.
                if (name is not null && version is not null && Package().IsMatch(name) && status?.EndsWith(" installed", StringComparison.Ordinal) != false && Upstream().Match(version) is { Success: true } match)
                    found.Add(match.Groups[1].Value);
                (name, version, status) = (null, null, null);
            }
            else if (line.StartsWith(nameKey, StringComparison.Ordinal)) name ??= line[nameKey.Length..].Trim();
            else if (line.StartsWith(versionKey, StringComparison.Ordinal)) version ??= line[versionKey.Length..].Trim();
            else if (line.StartsWith("Status:", StringComparison.Ordinal)) status ??= line["Status:".Length..].Trim();
        }
    }
}
