using System.Globalization;
using System.Text;
using System.Text.Json.Nodes;
using Boab.Models;

namespace Boab.Core;

/// <summary>
/// Where in source code each asset was found. Code findings are named after their algorithm, so on its own
/// "MD5" tells nobody what to change.
/// </summary>
public static class CodePlaces
{
    /// <summary>
    /// Every place each asset was found by the newest code scan that saw it, with paths relative to the
    /// workspace, which is normally the repository. Paths in a folder outside the workspace stay relative to
    /// that folder.
    /// </summary>
    public static Dictionary<Guid, List<(string Path, long? Line)>> Find(BoabWorkspace ws, IEnumerable<Scan> scans)
    {
        var places = new Dictionary<Guid, List<(string Path, long? Line)>>();
        var root = ws.Root.Replace('\\', '/').TrimEnd('/');
        foreach (var scan in scans.Where(s => s.ScanType == ScanType.Codebase).OrderBy(s => s.StartedAt).ThenBy(s => s.Id))
        {
            var target = scan.Target.Replace('\\', '/');
            var folder = target == root ? "" : target.StartsWith(root + "/", StringComparison.Ordinal) ? target[(root.Length + 1)..] : null;
            string PathOf(string file) => file.Length == 0
                ? folder ?? target[(target.LastIndexOf('/') + 1)..] // the target is one file
                : string.IsNullOrEmpty(folder) ? file : $"{folder}/{file}";
            foreach (var found in scan.Findings.Where(f => f.CryptoAssetId is not null).GroupBy(f => f.CryptoAssetId!.Value))
                places[found.Key] = found.Select(f =>
                {
                    var line = f.Evidence["line"] is JsonValue v && v.TryGetValue<long>(out var n) ? n : (long?)null;
                    var file = f.SourceLocation.Replace('\\', '/');
                    return (Path: PathOf(line is not null && file.EndsWith($":{line}", StringComparison.Ordinal) ? file[..file.LastIndexOf(':')] : file), Line: line);
                }).Distinct().OrderBy(p => p.Path, StringComparer.Ordinal).ThenBy(p => p.Line ?? 0).ToList();
        }
        return places;
    }

    public static List<string> Text(IEnumerable<(string Path, long? Line)> places) =>
        places.Select(p => p.Line is { } line ? $"{p.Path}:{line}" : p.Path).ToList();

    /// <summary>The first few places, such as `src/a.py:2, src/b.py:9 (+4 more)`.</summary>
    public static string Summary(List<string> places) =>
        string.Join(", ", places.Take(3)) + (places.Count > 3 ? $" (+{places.Count - 3} more)" : "");

    /// <summary>
    /// The folder in a code finding's snapshot key, such as `payments/src` from
    /// `codebase:10:./payments:algo:md5:_:src`. Used when no scan is at hand to say more, as for an asset that
    /// has since been removed.
    /// </summary>
    public static string? FolderOfKey(string key)
    {
        // The length counts UTF-8 bytes.
        if (key.Split(':', 3) is not ["codebase", var text, var tail] || !int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var length)) return null;
        var rest = Encoding.UTF8.GetBytes(tail);
        if (length + 1 > rest.Length) return null;
        var target = Encoding.UTF8.GetString(rest, 0, length).Replace('\\', '/');
        var root = Encoding.UTF8.GetString(rest, length + 1, rest.Length - length - 1).Split(':')[^1];
        // Outside the workspace only the last part means anything elsewhere.
        target = target.StartsWith("./", StringComparison.Ordinal) ? target[2..].TrimEnd('/') : target.TrimEnd('/').Split('/')[^1];
        var folder = string.Join('/', new[] { target, root }.Where(p => p is not ("" or "_" or "." or "/")));
        return folder.Length > 0 ? folder : null;
    }
}
