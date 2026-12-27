using System.Text;
using System.Text.RegularExpressions;

namespace Boab.Scanners;

/// <summary>
/// One set of gitignore-style globs. Follows the rules of the `ignore` and `globset` crates the Rust
/// edition uses, so both editions read the same files.
/// </summary>
internal sealed class IgnoreRules(string root)
{
    public enum Decision { None, Ignore, Whitelist }

    private sealed record Rule(Regex Regex, bool Whitelist, bool DirectoryOnly);

    private readonly string _root = root.Replace('\\', '/').TrimEnd('/');
    private readonly List<Rule> _rules = [];

    /// <summary>Read an ignore file, or null when there is none. Invalid lines are skipped, as git does.</summary>
    public static IgnoreRules? Load(string root, string file)
    {
        string[] lines;
        try
        {
            if (!File.Exists(file)) return null;
            lines = File.ReadAllLines(file);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return null; }
        var rules = new IgnoreRules(root);
        foreach (var line in lines)
        {
            try { rules.Add(line); }
            catch (FormatException) { /* not a valid glob */ }
        }
        return rules;
    }

    /// <summary>Add one gitignore line. Throws FormatException for an invalid glob.</summary>
    public void Add(string line)
    {
        if (line.StartsWith('#')) return;
        if (!line.EndsWith("\\ ", StringComparison.Ordinal)) line = line.TrimEnd();
        if (line.Length == 0) return;
        bool whitelist = false, directoryOnly = false, anchored;
        if (line.StartsWith("\\!", StringComparison.Ordinal) || line.StartsWith("\\#", StringComparison.Ordinal))
        {
            line = line[1..];
            anchored = false;
        }
        else
        {
            if (line.StartsWith('!')) { whitelist = true; line = line[1..]; }
            anchored = line.StartsWith('/');
            if (anchored) line = line[1..];
        }
        if (line.EndsWith('/'))
        {
            directoryOnly = true;
            line = line[..^1];
            if (line.EndsWith('\\')) line = line[..^1];
        }
        var glob = line;
        if (!anchored && !line.Contains('/') && glob != "**") glob = "**/" + glob;
        if (glob.EndsWith("/**", StringComparison.Ordinal)) glob += "/*";
        _rules.Add(new Rule(new Regex(GlobToRegex(glob), RegexOptions.Singleline | RegexOptions.CultureInvariant), whitelist, directoryOnly));
    }

    /// <summary>The last matching rule wins. Directory-only rules do not match files.</summary>
    public Decision Match(string path, bool isDirectory)
    {
        if (_rules.Count == 0) return Decision.None;
        var p = path.Replace('\\', '/');
        if (p.StartsWith(_root + "/", StringComparison.Ordinal)) p = p[(_root.Length + 1)..];
        for (var i = _rules.Count - 1; i >= 0; i--)
        {
            var rule = _rules[i];
            if ((isDirectory || !rule.DirectoryOnly) && rule.Regex.IsMatch(p))
                return rule.Whitelist ? Decision.Whitelist : Decision.Ignore;
        }
        return Decision.None;
    }

    /// <summary>
    /// Match as command-line overrides: a plain glob includes and `!glob` excludes. With any include
    /// present, files matching none of them are ignored.
    /// </summary>
    public Decision MatchOverride(string path, bool isDirectory) => Match(path, isDirectory) switch
    {
        Decision.Ignore => Decision.Whitelist,
        Decision.Whitelist => Decision.Ignore,
        _ => !isDirectory && _rules.Any(r => !r.Whitelist) ? Decision.Ignore : Decision.None
    };

    // --- Globs -------------------------------------------------------------------

    /// <summary>`*` and `?` stop at `/`; `**` as a whole path component crosses directories.</summary>
    public static string GlobToRegex(string glob)
    {
        if (glob == "**") return @"^.*\z";
        var position = 0;
        var body = Sequence(glob, ref position, depth: 0);
        return $@"^{body}\z";
    }

    private static string Sequence(string g, ref int i, int depth)
    {
        var sb = new StringBuilder();
        var start = i;
        while (i < g.Length)
        {
            var c = g[i];
            if (depth > 0 && c is ',' or '}' && depth > 0) break;
            switch (c)
            {
                case '?': sb.Append("[^/]"); i++; break;
                case '*': Star(g, ref i, start, depth, sb); break;
                case '[': Class(g, ref i, sb); break;
                case '{': Alternates(g, ref i, depth, sb); break;
                case '}': throw new FormatException("unopened alternates");
                case '\\':
                    if (i + 1 >= g.Length) throw new FormatException("dangling escape");
                    sb.Append(Regex.Escape(g[i + 1].ToString()));
                    i += 2;
                    break;
                default: sb.Append(Regex.Escape(c.ToString())); i++; break;
            }
        }
        return sb.ToString();
    }

    private static void Star(string g, ref int i, int start, int depth, StringBuilder sb)
    {
        if (i + 1 >= g.Length || g[i + 1] != '*')
        {
            sb.Append("[^/]*");
            i++;
            return;
        }
        var after = i + 2;
        bool atStart = i == start, afterSlash = i > start && g[i - 1] == '/';
        var atEnd = after >= g.Length || (depth > 0 && g[after] is ',' or '}');
        var beforeSlash = after < g.Length && g[after] == '/';
        if (atStart && (atEnd || beforeSlash))
        {
            // `**/rest`: any number of leading directories.
            sb.Append("(?:/?|.*/)");
            i = beforeSlash ? after + 1 : after;
        }
        else if (afterSlash && atEnd)
        {
            // `dir/**`: everything below. The slash is already written.
            sb.Append(".*");
            i = after;
        }
        else if (afterSlash && beforeSlash)
        {
            // `a/**/b`: any number of directories in between.
            sb.Append("(?:|.*/)");
            i = after + 1;
        }
        else
        {
            sb.Append("[^/]*[^/]*");
            i = after;
        }
    }

    private static void Class(string g, ref int i, StringBuilder sb)
    {
        var p = i + 1;
        var negated = p < g.Length && g[p] is '!' or '^';
        if (negated) p++;
        var ranges = new List<(char Low, char High)>();
        bool first = true, inRange = false, closed = false;
        for (; p < g.Length; p++, first = false)
        {
            var c = g[p];
            if (c == ']' && !first) { closed = true; break; }
            if (c == '-' && !first && !inRange) { inRange = true; continue; }
            if (inRange)
            {
                var low = ranges[^1].Low;
                if (c < low) throw new FormatException("invalid range");
                ranges[^1] = (low, c);
                inRange = false;
            }
            else ranges.Add((c, c));
        }
        if (!closed)
        {
            // An unclosed class is a literal bracket.
            sb.Append(@"\[");
            i++;
            return;
        }
        if (inRange) ranges.Add(('-', '-'));
        sb.Append(negated ? "[^" : "[");
        foreach (var (low, high) in ranges) sb.Append($@"\u{(int)low:X4}-\u{(int)high:X4}");
        sb.Append(']');
        i = p + 1;
    }

    private static void Alternates(string g, ref int i, int depth, StringBuilder sb)
    {
        var branches = new List<string>();
        do
        {
            i++; // `{` or `,`
            var branch = Sequence(g, ref i, depth + 1);
            if (branch.Length > 0) branches.Add(branch);
            if (i >= g.Length) throw new FormatException("unclosed alternates");
        } while (g[i] == ',');
        i++; // `}`
        if (branches.Count > 0) sb.Append("(?:").AppendJoin('|', branches).Append(')');
    }
}

/// <summary>
/// Walks a tree like the Rust edition: honours .ignore, .gitignore (also outside a repository and in
/// parent directories), .git/info/exclude and the user's global excludes, and skips hidden entries.
/// </summary>
internal sealed class SourceTree
{
    public static readonly string[] DefaultExcludes = ["node_modules", "vendor", ".venv", "venv", "target", "dist", "build", ".git"];

    private sealed record Level(IgnoreRules? DotIgnore, IgnoreRules? GitIgnore, IgnoreRules? Exclude);

    private readonly string _root;
    private readonly IgnoreRules _overrides;
    private readonly IgnoreRules? _global;

    /// <summary>Directories that could not be listed.</summary>
    public int Unreadable { get; private set; }

    public SourceTree(string root, IReadOnlyList<string> includes, IReadOnlyList<string> excludes)
    {
        _root = root;
        // The last matching glob wins: an include can bring back a default exclude, and an
        // exclude beats an include.
        _overrides = new IgnoreRules(root);
        foreach (var name in DefaultExcludes)
        {
            _overrides.Add($"!{name}/");
            _overrides.Add($"!**/{name}/**");
        }
        foreach (var include in includes) AddOverride(include, include);
        foreach (var raw in excludes)
        {
            var glob = raw;
            while (glob.StartsWith("./", StringComparison.Ordinal)) glob = glob[2..];
            glob = glob.TrimEnd('/');
            if (glob.Length == 0) throw new InvalidOperationException($"invalid exclude pattern '{raw}'");
            // Without a trailing slash the glob matches files as well as directories.
            AddOverride($"!{glob}", raw);
            AddOverride($"!**/{glob}/**", raw);
        }
        _global = GlobalExcludes() is { } path ? IgnoreRules.Load(Directory.GetCurrentDirectory(), path) : null;
    }

    private void AddOverride(string glob, string given)
    {
        try { _overrides.Add(glob); }
        catch (FormatException) { throw new InvalidOperationException($"invalid include or exclude pattern '{given}'"); }
    }

    public IEnumerable<string> Files()
    {
        var chain = new List<Level>();
        for (var dir = _root; dir is not null; dir = Path.GetDirectoryName(dir)) chain.Add(Load(dir));
        return Walk(_root, chain);
    }

    private static Level Load(string dir) => new(
        IgnoreRules.Load(dir, Path.Combine(dir, ".ignore")),
        IgnoreRules.Load(dir, Path.Combine(dir, ".gitignore")),
        IgnoreRules.Load(dir, Path.Combine(dir, ".git", "info", "exclude")));

    /// <param name="chain">Ignore files that apply, closest directory first.</param>
    private IEnumerable<string> Walk(string dir, List<Level> chain)
    {
        FileSystemInfo[] entries;
        try { entries = new DirectoryInfo(dir).GetFileSystemInfos(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { Unreadable++; yield break; }
        foreach (var entry in entries.OrderBy(e => e.Name, StringComparer.Ordinal))
        {
            if (entry.LinkTarget is not null) continue; // links can leave the tree or loop
            var isDirectory = entry is DirectoryInfo;
            if (Skipped(entry, isDirectory, chain)) continue;
            if (isDirectory)
            {
                foreach (var file in Walk(entry.FullName, [Load(entry.FullName), .. chain])) yield return file;
            }
            else yield return entry.FullName;
        }
    }

    private bool Skipped(FileSystemInfo entry, bool isDirectory, List<Level> chain)
    {
        var path = entry.FullName;
        var decision = _overrides.MatchOverride(path, isDirectory);
        if (decision == IgnoreRules.Decision.None) decision = First(chain.Select(l => l.DotIgnore));
        if (decision == IgnoreRules.Decision.None) decision = First(chain.Select(l => l.GitIgnore));
        if (decision == IgnoreRules.Decision.None) decision = First(chain.Select(l => l.Exclude));
        if (decision == IgnoreRules.Decision.None) decision = First([_global]);
        return decision switch
        {
            IgnoreRules.Decision.Ignore => true,
            IgnoreRules.Decision.Whitelist => false,
            _ => entry.Name.StartsWith('.') || (OperatingSystem.IsWindows() && entry.Attributes.HasFlag(FileAttributes.Hidden))
        };

        IgnoreRules.Decision First(IEnumerable<IgnoreRules?> rules) => rules
            .Select(r => r?.Match(path, isDirectory) ?? IgnoreRules.Decision.None)
            .FirstOrDefault(d => d != IgnoreRules.Decision.None);
    }

    /// <summary>core.excludesFile from the user's git config, or git's default location.</summary>
    private static string? GlobalExcludes()
    {
        var home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var config = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME") is { Length: > 0 } xdg ? xdg : Path.Combine(home, ".config");
        foreach (var file in new[] { Path.Combine(home, ".gitconfig"), Path.Combine(config, "git", "config") })
        {
            string text;
            try { text = File.ReadAllText(file); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { continue; }
            var match = Regex.Match(text, @"^\s*excludesfile\s*=\s*""?\s*(\S+?)\s*""?\s*$", RegexOptions.IgnoreCase | RegexOptions.Multiline);
            if (match.Success) return match.Groups[1].Value.Replace("~", home);
        }
        return Path.Combine(config, "git", "ignore");
    }
}
