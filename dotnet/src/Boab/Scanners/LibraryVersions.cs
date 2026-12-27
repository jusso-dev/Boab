using System.Reflection;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>
/// Versions of cryptographic libraries in lock files and project files. Port of the Rust edition's
/// `src/scanners/codebase/manifests.rs`; the data comes from the same file. An import shows that a library is
/// used. Whether it can do post-quantum cryptography depends on the version, so this compares the one a project
/// pins with the first that could.
/// </summary>
internal static class LibraryVersions
{
    /// <param name="OnlyWith">Report it only if this language's source uses cryptography: every Go project names a version of Go.</param>
    private sealed record Library(string Ecosystem, string Package, string Name, string Since, string Adds, string? OnlyWith);
    private sealed record Check(string[] Files, Library Library, Regex Regex);

    private static readonly Lazy<(List<Check> Checks, HashSet<string> LockFiles)> Data = new(Load);

    private static (List<Check>, HashSet<string>) Load()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Boab.Data.library-support.json")
            ?? throw new InvalidOperationException("embedded library support data is missing");
        using var doc = JsonDocument.Parse(stream);
        static string Text(JsonElement e, string name) => e.GetProperty(name).GetString()!;
        var libraries = doc.RootElement.GetProperty("libraries").EnumerateArray().Select(e => new Library(
            Text(e, "ecosystem"), Text(e, "package"), Text(e, "library"), Text(e, "since"), Text(e, "adds"),
            e.TryGetProperty("only_with", out var language) ? language.GetString() : null)).ToList();
        var checks = (from manifest in doc.RootElement.GetProperty("manifests").EnumerateArray()
                from library in libraries
                where library.Ecosystem == Text(manifest, "ecosystem")
                select new Check(
                    manifest.GetProperty("files").EnumerateArray().Select(f => f.GetString()!).ToArray(), library,
                    new Regex(Text(manifest, "pattern").Replace("{package}", Regex.Escape(library.Package)), RegexOptions.CultureInvariant))).ToList();
        return (checks, doc.RootElement.GetProperty("lock_files").EnumerateArray().Select(f => f.GetString()!).ToHashSet(StringComparer.Ordinal));
    }

    /// <summary>
    /// Whether a package manager wrote this file. Its hashes check downloads, and say nothing about the
    /// cryptography that the project uses.
    /// </summary>
    public static bool IsLockFile(string fileName) => Data.Value.LockFiles.Contains(fileName);

    /// <summary>`requirements*.txt` matches `requirements-dev.txt`. There is at most one star.</summary>
    private static bool IsNamed(string pattern, string name) => pattern.Split('*') is [var start, var end]
        ? name.Length >= start.Length + end.Length && name.StartsWith(start, StringComparison.Ordinal) && name.EndsWith(end, StringComparison.Ordinal)
        : pattern == name;

    /// <summary>Compare dotted numbers: 0.9 comes before 0.10, and 1.24 equals 1.24.0.</summary>
    private static int Compare(string a, string b)
    {
        static ulong Part(string[] parts, int i) => i < parts.Length && ulong.TryParse(parts[i], out var n) ? n : 0;
        var (x, y) = (a.Split('.'), b.Split('.'));
        for (var i = 0; i < Math.Max(x.Length, y.Length); i++)
            if (Part(x, i).CompareTo(Part(y, i)) is var order and not 0) return order;
        return 0;
    }

    /// <summary>Libraries pinned by one file, each at the offset of its oldest version.</summary>
    public static IEnumerable<(int Offset, JsonObject Evidence)> Find(string fileName, string content)
    {
        foreach (var check in Data.Value.Checks.Where(c => c.Files.Any(f => IsNamed(f, fileName))))
        {
            var found = check.Regex.Matches(content).Select(m => m.Groups[1])
                .Order(Comparer<Group>.Create((a, b) => Compare(a.Value, b.Value) is var order and not 0 ? order
                    : string.CompareOrdinal(a.Value, b.Value) is var text and not 0 ? text : a.Index.CompareTo(b.Index)))
                .DistinctBy(g => g.Value).ToList();
            if (found.Count == 0) continue;
            var (ecosystem, package, library, since, adds, _) = check.Library;
            var oldest = found[0].Value;
            // Having the algorithms is not the same as using them.
            var old = Compare(oldest, since) < 0;
            yield return (found[0].Index, new JsonObject
            {
                ["kind"] = "library_version",
                ["algorithm_name"] = library,
                ["asset_name"] = $"{library} {string.Join(", ", found.Select(g => g.Value))}",
                ["pqc_status"] = old ? "vulnerable" : "unknown",
                ["parameter_set"] = new JsonObject
                {
                    ["ecosystem"] = ecosystem,
                    ["package"] = package,
                    ["library_version"] = oldest,
                    ["library_versions"] = HostAsset.Strings(found.Select(g => g.Value)),
                    ["post_quantum_since"] = since,
                    ["pqc_reason"] = old ? $"{library} {oldest} does not have {adds}, which arrived in {since}" : $"{library} {oldest} has {adds}: check that it is used"
                }
            });
        }
    }

    /// <summary>Remove libraries that only matter to code this scan did not find.</summary>
    public static void DropIrrelevant(List<Finding> findings)
    {
        static string? Text(JsonNode? node) => node is JsonValue v && v.TryGetValue<string>(out var text) ? text : null;
        foreach (var library in Data.Value.Checks.Select(c => c.Library).Where(l => l.OnlyWith is not null).Distinct())
            if (!findings.Any(f => Text(f.Evidence["language"]) == library.OnlyWith))
                findings.RemoveAll(f => Text((f.Evidence["parameter_set"] as JsonObject)?["package"]) == library.Package);
    }
}
