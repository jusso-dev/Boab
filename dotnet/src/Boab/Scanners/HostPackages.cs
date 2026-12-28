using System.Text.RegularExpressions;

namespace Boab.Scanners;

/// <summary>
/// Name and version of the installed packages that decide what a host's defaults are, such as `openssh-server`
/// and `9.6`. Port of the Rust edition's `src/scanners/host/packages.rs`.
/// </summary>
internal sealed partial class HostPackages
{
    private readonly SortedSet<(string Name, string Version)> _installed = new(Comparer<(string Name, string Version)>.Create((a, b) =>
        string.CompareOrdinal(a.Name, b.Name) is var order and not 0 ? order : string.CompareOrdinal(a.Version, b.Version)));

    /// <summary>`3.0.13` from `1:3.0.13-0ubuntu3.5`. OpenSSL 1.1.1k has a patch letter; 3.5.0beta1 and 9.6p1 do not.</summary>
    [GeneratedRegex(@"^(?:[0-9]*:)?([0-9]+(?:\.[0-9]+){1,2}(?![0-9]|\.[0-9.])(?:[a-z](?![A-Za-z0-9]))?)")]
    private static partial Regex Upstream();

    /// <summary>`libssl3`, `libssl3t64` or `libssl1.1`, but not `libssl-dev`.</summary>
    [GeneratedRegex(@"^libssl[0-9][A-Za-z0-9.]*\z")]
    private static partial Regex OpenSslPackage();

    private static bool IsOpenSsl(string name) => OpenSslPackage().IsMatch(name);
    private static bool IsOpenSsh(string name) => name == "openssh-server";
    /// <summary>`mysql-server-8.0`, or `mysql-community-server` from Oracle.</summary>
    private static bool IsMySql(string name) => name == "mysql-community-server" || name.StartsWith("mysql-server-8", StringComparison.Ordinal) || name.StartsWith("mysql-server-9", StringComparison.Ordinal);
    private static bool IsMariaDb(string name) => name is "mariadb-server" or "mariadb";
    private static bool IsPostfix(string name) => name == "postfix";
    private static bool IsWanted(string name) => IsOpenSsl(name) || IsOpenSsh(name) || IsPostfix(name) || IsMySql(name) || IsMariaDb(name);

    public HostPackages(HostRoot files)
    {
        // Distroless images have one file for each package.
        const string Distroless = "/var/lib/dpkg/status.d";
        foreach (var path in files.List(Distroless).Where(IsWanted).Select(n => $"{Distroless}/{n}").Prepend("/var/lib/dpkg/status"))
            Add(files.ReadLines(path), "Package:", "Version:");
        foreach (var path in new[] { "/lib/apk/db/installed", "/usr/lib/apk/db/installed" })
            Add(files.ReadLines(path), "P:", "V:");
    }

    public IEnumerable<string> OpenSsl => Versions(IsOpenSsl);
    public string[] OpenSsh => [.. Versions(IsOpenSsh)];
    public string[] MySql => [.. Versions(IsMySql)];
    public string[] MariaDb => [.. Versions(IsMariaDb)];
    public string[] Postfix => [.. Versions(IsPostfix)];

    private IEnumerable<string> Versions(Func<string, bool> isNamed) =>
        _installed.Where(p => isNamed(p.Name)).Select(p => p.Version).Distinct().Order(StringComparer.Ordinal);

    /// <summary>`(3, 5)` from `3.5.4`.</summary>
    public static (int, int) MajorMinor(string version)
    {
        var parts = version.Split('.');
        return (int.TryParse(parts[0], out var major) ? major : 0, int.TryParse(parts[1], out var minor) ? minor : 0);
    }

    /// <summary>Add what is installed according to a dpkg (`Package:`) or apk (`P:`) database.</summary>
    private void Add(string[]? lines, string nameKey, string versionKey)
    {
        string? name = null, version = null, status = null;
        foreach (var line in (lines ?? []).Append(""))
        {
            if (line.Length == 0)
            {
                // A removed package can leave its record behind.
                if (name is not null && version is not null && IsWanted(name) && status?.EndsWith(" installed", StringComparison.Ordinal) != false && Upstream().Match(version) is { Success: true } match)
                    _installed.Add((name, match.Groups[1].Value));
                (name, version, status) = (null, null, null);
            }
            else if (line.StartsWith(nameKey, StringComparison.Ordinal)) name ??= line[nameKey.Length..].Trim();
            else if (line.StartsWith(versionKey, StringComparison.Ordinal)) version ??= line[versionKey.Length..].Trim();
            else if (line.StartsWith("Status:", StringComparison.Ordinal)) status ??= line["Status:".Length..].Trim();
        }
    }
}
