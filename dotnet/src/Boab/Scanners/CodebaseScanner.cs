using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;
using Boab.Core;
using Boab.Models;

namespace Boab.Scanners;

/// <summary>
/// Static scanner for algorithm names, crypto library imports and certificate or key files. Port of the
/// Rust edition's `src/scanners/codebase.rs`; the patterns come from the same file.
/// </summary>
public static class CodebaseScanner
{
    private sealed record AlgorithmPattern(Regex Regex, string Name, string Status, Confidence Confidence, string? Primitive, int? KeyBits, string? Unless, string? ProtocolVersion);
    private sealed record LibraryPattern(Regex Regex, string Name, string Language, Confidence Confidence);
    private sealed record PatternPack(List<AlgorithmPattern> Algorithms, List<LibraryPattern> Libraries, Dictionary<string, string> Extensions);

    /// <summary>
    /// Places listed for each scan. Past this, only the first use of each algorithm in each top-level folder
    /// is, so the inventory stays complete however large the repository is.
    /// </summary>
    private const int ListedFindings = 16_384;
    /// <summary>Where a scan stops, to bound memory.</summary>
    private const int MaxFindings = 262_144;
    private const long MaxSourceBytes = 4 * 1024 * 1024;
    private const long MaxHashedBytes = 32 * 1024 * 1024;

    /// <summary>Recorded as certificate or key files, without reading them as text.</summary>
    private static readonly HashSet<string> CertificateExtensions = ["pem", "crt", "cer", "der", "p7b", "p12", "pfx", "jks", "jceks", "key"];

    private static readonly Lazy<PatternPack> Patterns = new(LoadPatterns);

    private static PatternPack LoadPatterns()
    {
        using var stream = Assembly.GetExecutingAssembly().GetManifestResourceStream("Boab.Data.codebase-patterns.json")
            ?? throw new InvalidOperationException("embedded codebase patterns are missing");
        using var doc = JsonDocument.Parse(stream);
        static Regex Compile(JsonElement e) => new(e.GetProperty("regex").GetString()!, RegexOptions.CultureInvariant | RegexOptions.Compiled);
        static string Text(JsonElement e, string name) => e.GetProperty(name).GetString()!;
        static Confidence Level(JsonElement e) => Enum.Parse<Confidence>(Text(e, "confidence"), ignoreCase: true);
        return new PatternPack(
            doc.RootElement.GetProperty("algorithms").EnumerateArray().Select(e => new AlgorithmPattern(
                Compile(e), Text(e, "algorithm_name"), Text(e, "pqc_status"), Level(e), e.GetProperty("primitive").GetString(),
                e.GetProperty("key_size_bits") is { ValueKind: JsonValueKind.Number } bits ? bits.GetInt32() : null, e.GetProperty("unless").GetString(), e.GetProperty("protocol_version").GetString())).ToList(),
            doc.RootElement.GetProperty("libraries").EnumerateArray().Select(e => new LibraryPattern(
                Compile(e), Text(e, "library_name"), Text(e, "language"), Level(e))).ToList(),
            doc.RootElement.GetProperty("extensions").EnumerateObject().ToDictionary(p => p.Name, p => p.Value.GetString()!));
    }

    public static Scan ScanDirectory(string rootPath, string? name = null, IEnumerable<string>? extraExcludes = null, IEnumerable<string>? includes = null)
    {
        var root = BoabWorkspace.CanonicalPath(rootPath);
        var singleFile = File.Exists(root);
        if (!singleFile && !Directory.Exists(root))
            throw new InvalidOperationException($"codebase path does not exist: {rootPath}");
        var include = includes?.ToList() ?? [];
        var exclude = extraExcludes?.ToList() ?? [];

        var scan = new Scan
        {
            Name = name ?? $"codebase:{root}",
            ScanType = ScanType.Codebase,
            Status = ScanStatus.Running,
            Target = root
        };
        scan.Config["include"] = HostAsset.Strings(include);
        scan.Config["exclude"] = HostAsset.Strings(exclude);
        scan.Config["default_excludes"] = HostAsset.Strings(SourceTree.DefaultExcludes);

        var tree = new SourceTree(root, include, exclude);
        int unreadable = 0, clipped = 0;
        var recorder = new Recorder(scan);
        foreach (var file in singleFile ? [root] : tree.Files())
        {
            if (recorder.Full) break;
            var relative = singleFile ? "" : Path.GetRelativePath(root, file);
            try { ScanFile(scan, recorder, file, relative, ref clipped); }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { unreadable++; }
        }
        unreadable += tree.Unreadable;
        LibraryVersions.DropIrrelevant(scan.Findings);

        if (recorder.Full) scan.ErrorMessage = $"incomplete collection: more than {MaxFindings} findings";
        else if (unreadable > 0) scan.ErrorMessage = $"incomplete collection: {unreadable} file(s) or folder(s) could not be read";
        if (recorder.Omitted > 0) scan.Config["omitted_findings"] = recorder.Omitted;
        if (clipped > 0) scan.Config["clipped_snippets"] = clipped;
        scan.Config["coverage_complete"] = scan.ErrorMessage is null;
        scan.Status = ScanStatus.Completed;
        scan.CompletedAt = DateTimeOffset.UtcNow;
        return scan;
    }

    private sealed class Recorder(Scan scan)
    {
        /// <summary>Name, key size and top-level folder of what has been recorded, which is what makes an asset distinct.</summary>
        private readonly HashSet<(string Name, int? Bits, string Folder)> _seen = [];
        public int Omitted { get; private set; }
        public bool Full => scan.Findings.Count >= MaxFindings;

        /// <summary>Whether to record another use, given whether it is the first of its kind in this file.</summary>
        public bool Wants(bool first, string name, int? bits, string folder)
        {
            if ((first && _seen.Add((name, bits, folder))) || scan.Findings.Count < ListedFindings) return true;
            Omitted++;
            return false;
        }
    }

    private static void ScanFile(Scan scan, Recorder recorder, string file, string relative, ref int clipped)
    {
        void Add(string location, JsonObject evidence, Confidence confidence) => scan.Findings.Add(new Finding
        {
            ScanId = scan.Id,
            SourceType = SourceType.File,
            SourceLocation = location,
            Evidence = evidence,
            Confidence = confidence
        });

        // Pipes, sockets and devices also report no length. Opening one could block, so never do.
        var size = new FileInfo(file).Length;
        var extension = Path.GetExtension(file).TrimStart('.').ToLowerInvariant();
        if (CertificateExtensions.Contains(extension))
        {
            var evidence = new JsonObject { ["kind"] = "cert_or_keystore_file", ["extension"] = extension, ["size_bytes"] = size };
            if (size <= MaxHashedBytes)
            {
                using Stream stream = size == 0 ? Stream.Null : File.OpenRead(file);
                evidence["fingerprint_sha256"] = Convert.ToHexStringLower(SHA256.HashData(stream));
            }
            Add(relative, evidence, Confidence.Low);
            return;
        }

        if (size is 0 or > MaxSourceBytes) return;
        if (Decode(File.ReadAllBytes(file)) is not { } content) return;
        var language = Patterns.Value.Extensions.GetValueOrDefault(extension, "Generic");
        var source = new SourceText(content);
        var folder = relative.Split('/', '\\')[0];

        // "SHA-1 is not accepted" is not a use of SHA-1, but a command in a runbook is.
        var searched = extension is "md" or "mdx" or "markdown" ? FencedCode(content) : content;
        // Where two patterns match the same text for the same algorithm, the first, which may know the key size, wins.
        var taken = new Dictionary<string, List<(int Start, int End)>>(StringComparer.Ordinal);
        // `X25519_MLKEM768` is not a use of ML-KEM alone.
        var hybrids = new List<(int Start, int End)>();
        foreach (var pattern in LibraryVersions.IsLockFile(Path.GetFileName(file)) ? [] : Patterns.Value.Algorithms)
        {
            // A name with its parameter set says more.
            if (pattern.Unless is { } prefix && taken.Keys.Any(k => k.StartsWith(prefix, StringComparison.Ordinal))) continue;
            List<(int Start, int End)> earlier = [.. taken.GetValueOrDefault(pattern.Name, []).Union(hybrids).Order()];
            var matches = new List<Match>();
            var next = 0;
            foreach (Match match in pattern.Regex.Matches(searched))
            {
                while (next < earlier.Count && earlier[next].End <= match.Index) next++;
                if (next == earlier.Count || earlier[next].Start >= match.Index + match.Length) matches.Add(match);
            }
            if (matches.Count == 0) continue;
            taken[pattern.Name] = [.. earlier.Concat(matches.Select(m => (m.Index, m.Index + m.Length))).Order()];
            if (pattern.Status == "hybrid") hybrids.AddRange(matches.Select(m => (m.Index, m.Index + m.Length)));
            foreach (var (n, match) in matches.Index())
            {
                if (recorder.Full) return;
                if (!recorder.Wants(n == 0, pattern.Name, pattern.KeyBits, folder)) continue;
                var (line, snippet) = source.LineAndSnippet(match.Index, ref clipped);
                var parameters = new JsonObject();
                if (pattern.KeyBits is { } bits) parameters["key_size_bits"] = bits;
                if (pattern.Primitive is { } primitive) parameters["primitive"] = primitive;
                if (pattern.ProtocolVersion is { } version)
                {
                    parameters["kind"] = "tls_setting";
                    parameters["protocol_version"] = version;
                }
                Add($"{relative}:{line}", new JsonObject
                {
                    ["kind"] = "algorithm_match",
                    ["algorithm_name"] = pattern.Name,
                    ["pqc_status"] = pattern.Status,
                    ["parameter_set"] = parameters,
                    ["language"] = language,
                    ["match"] = match.Value,
                    ["line"] = line,
                    ["snippet"] = snippet
                }, pattern.Confidence);
            }
        }
        // Versions that a lock file or project file pins. No snippet is kept: package files can hold addresses
        // with credentials in them.
        foreach (var (offset, evidence) in LibraryVersions.Find(Path.GetFileName(file), content))
        {
            if (recorder.Full) return;
            var line = source.LineAt(offset);
            evidence["line"] = line;
            Add($"{relative}:{line}", evidence, Confidence.High);
        }
        foreach (var pattern in Patterns.Value.Libraries.Where(p => p.Language == language))
        {
            foreach (var (n, match) in pattern.Regex.Matches(content).Index())
            {
                if (recorder.Full) return;
                if (!recorder.Wants(n == 0, pattern.Name, null, folder)) continue;
                var (line, snippet) = source.LineAndSnippet(match.Index, ref clipped);
                Add($"{relative}:{line}", new JsonObject
                {
                    ["kind"] = "library_import",
                    ["library_name"] = pattern.Name,
                    ["language"] = language,
                    ["match"] = match.Value,
                    ["line"] = line,
                    ["snippet"] = snippet
                }, pattern.Confidence);
            }
        }
    }

    /// <summary>
    /// A code fence, which can be in a quote or at the start of a list item. The groups are the fence and what
    /// follows it.
    /// </summary>
    private static readonly Regex Fence = new(@"^[ \t>]*(?:(?:[-*+]|[0-9]+[.)])[ \t]+)?(`{3,}|~{3,})(.*)$", RegexOptions.Singleline | RegexOptions.Compiled);

    /// <summary>
    /// The fenced code blocks of a Markdown file, with everything else blanked out so that offsets and line
    /// numbers stay the same.
    /// </summary>
    private static string FencedCode(string content)
    {
        var text = new StringBuilder(content.Length);
        string? open = null;
        var lines = content.Split('\n');
        foreach (var (i, line) in lines.Index())
        {
            var match = Fence.Match(line);
            var (fence, rest) = (match.Groups[1].Value, match.Groups[2].Value);
            var keep = open is not null;
            if (match.Success && open is null && (fence[0] == '~' || !rest.Contains('`'))) open = fence;
            else if (match.Success && open is not null && fence.StartsWith(open, StringComparison.Ordinal) && string.IsNullOrWhiteSpace(rest)) (open, keep) = (null, false);
            if (keep) text.Append(line);
            else text.Append(' ', line.Length);
            if (i < lines.Length - 1) text.Append('\n');
        }
        return text.ToString();
    }

    /// <summary>
    /// Source text, or null for binary content. Older Windows and legacy sources are often UTF-16 or
    /// Latin-1; skipping them would hide their cryptography.
    /// </summary>
    private static string? Decode(byte[] bytes)
    {
        try { return new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes); }
        catch (DecoderFallbackException) { }
        var units = (bytes.Length - 2) / 2 * 2;
        if (bytes is [0xFF, 0xFE, ..]) return Encoding.Unicode.GetString(bytes, 2, units);
        if (bytes is [0xFE, 0xFF, ..]) return Encoding.BigEndianUnicode.GetString(bytes, 2, units);
        return bytes.Contains((byte)0) ? null : Encoding.UTF8.GetString(bytes);
    }

    private sealed class SourceText(string content)
    {
        private readonly int[] _starts = [0, .. Enumerable.Range(0, content.Length).Where(i => content[i] == '\n').Select(i => i + 1)];

        /// <summary>The 1-based line of an offset.</summary>
        public int LineAt(int start)
        {
            var index = Array.BinarySearch(_starts, start);
            return index >= 0 ? index + 1 : ~index;
        }

        /// <summary>The 1-based line of a match, and that line with its neighbours, cut to a bounded window.</summary>
        public (int Line, string Snippet) LineAndSnippet(int start, ref int clipped)
        {
            var line = LineAt(start);
            var low = _starts[Math.Max(line - 2, 0)];
            var high = line + 1 < _starts.Length ? _starts[line + 1] : content.Length;
            // The window is 1024 UTF-8 bytes from at most 512 before the match. Encode only the
            // characters that could be in it.
            var from = Math.Max(low, start - 512);
            var to = Math.Min(high, start + 1024);
            if (from > low && char.IsLowSurrogate(content[from])) from++;
            if (to < high && char.IsLowSurrogate(content[to])) to--;
            var bytes = Encoding.UTF8.GetBytes(content[from..to]);
            var left = Math.Max(0, Encoding.UTF8.GetByteCount(content.AsSpan(from, start - from)) - 512);
            var right = Math.Min(bytes.Length, left + 1024);
            while (left < bytes.Length && (bytes[left] & 0xC0) == 0x80) left++;
            while (right < bytes.Length && (bytes[right] & 0xC0) == 0x80) right--;
            if (from != low || to != high || left > 0 || right < bytes.Length) clipped++;
            var text = Encoding.UTF8.GetString(bytes, left, right - left).Replace("\r\n", "\n");
            return (line, RedactPrivateKeys(text.EndsWith('\n') ? text[..^1] : text));
        }
    }

    private const string KeyLabel = "[A-Z0-9 -]*PRIVATE KEY(?: BLOCK)?-----";
    private static readonly Regex PrivateKey = new($@"-----BEGIN {KeyLabel}.*?(?:-----END {KeyLabel}|\z)", RegexOptions.Singleline | RegexOptions.Compiled);
    /// <summary>A snippet window that opens part way through a key.</summary>
    private static readonly Regex PrivateKeyTail = new($@"\A.*-----END {KeyLabel}", RegexOptions.Singleline | RegexOptions.Compiled);
    private static readonly Regex AgeSecretKey = new("AGE-SECRET-KEY-1[A-Z0-9]{16,}", RegexOptions.Compiled);

    /// <summary>Snippets are stored in the workspace, so private key material must not go with them.</summary>
    private static string RedactPrivateKeys(string snippet)
    {
        const string Marker = "[REDACTED PRIVATE KEY]";
        return AgeSecretKey.Replace(PrivateKeyTail.Replace(PrivateKey.Replace(snippet, Marker), Marker), Marker);
    }
}
