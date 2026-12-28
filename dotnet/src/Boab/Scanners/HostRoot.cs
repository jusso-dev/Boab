using System.Text;
using Boab.Core;

namespace Boab.Scanners;

/// <summary>
/// Files under a scanned host root, addressed by their path on that host (`/etc/ssh/sshd_config`).
/// Symlinks are resolved inside the root: an absolute target is read from under the root and `..`
/// cannot climb above it, so a mounted image is never mixed with the scanning machine's own files.
/// </summary>
internal sealed class HostRoot(string root)
{
    private const int MaxSymlinkHops = 40;
    private const long MaxFileBytes = 32 * 1024 * 1024;

    public string Root { get; } = BoabWorkspace.CanonicalPath(root);

    /// <summary>`path: error` for everything that exists but could not be read.</summary>
    public List<string> Errors { get; } = [];

    /// <summary>Normalise `.` and `..` for display.</summary>
    public static string Normalise(string hostPath)
    {
        var parts = new List<string>();
        foreach (var part in Components(hostPath))
        {
            if (part != "..") parts.Add(part);
            else if (parts.Count > 0) parts.RemoveAt(parts.Count - 1);
        }
        return "/" + string.Join('/', parts);
    }

    /// <summary>The real path inside the root. Throws when it is missing or cannot be reached.</summary>
    private string Resolve(string hostPath)
    {
        var pending = new LinkedList<string>(Components(hostPath));
        var current = new List<string>();
        var hops = 0;
        while (pending.First is { } node)
        {
            pending.RemoveFirst();
            if (node.Value == "..")
            {
                if (current.Count > 0) current.RemoveAt(current.Count - 1);
                continue;
            }
            var candidate = Path.Combine([Root, .. current, node.Value]);
            var attributes = File.GetAttributes(candidate);
            var target = attributes.HasFlag(FileAttributes.ReparsePoint) ? new FileInfo(candidate).LinkTarget : null;
            if (target is null)
            {
                current.Add(node.Value);
                continue;
            }
            if (++hops > MaxSymlinkHops) throw new IOException("too many levels of symbolic links");
            if (Path.IsPathRooted(target))
            {
                current.Clear();
                target = target[(Path.GetPathRoot(target)?.Length ?? 0)..];
            }
            foreach (var part in Components(target).AsEnumerable().Reverse()) pending.AddFirst(part);
        }
        return Path.Combine([Root, .. current]);
    }

    private static List<string> Components(string path) =>
        path.Split(OperatingSystem.IsWindows() ? ['/', '\\'] : ['/'], StringSplitOptions.RemoveEmptyEntries)
            .Where(p => p != ".").ToList();

    /// <summary>Run a file operation; missing paths give the default and other failures are recorded.</summary>
    private T? Try<T>(string hostPath, Func<string, T> read)
    {
        try { return read(Resolve(hostPath)); }
        catch (Exception ex) when (ex is FileNotFoundException or DirectoryNotFoundException) { return default; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or DecoderFallbackException)
        {
            var reason = ex switch
            {
                UnauthorizedAccessException => "permission denied",
                DecoderFallbackException => "not valid UTF-8",
                _ => ex.Message
            };
            var message = $"{Normalise(hostPath)}: {reason}";
            if (!Errors.Contains(message)) Errors.Add(message);
            return default;
        }
    }

    /// <summary>The resolved path, or null when missing or unreadable.</summary>
    public string? RealPath(string hostPath) => Try(hostPath, real => real);

    public bool Exists(string hostPath) => RealPath(hostPath) is not null;

    public bool IsFile(string hostPath) =>
        Try(hostPath, real => !File.GetAttributes(real).HasFlag(FileAttributes.Directory));

    public bool IsDirectory(string hostPath) =>
        Try(hostPath, real => File.GetAttributes(real).HasFlag(FileAttributes.Directory));

    public byte[]? ReadBytes(string hostPath) => Try(hostPath, real =>
    {
        if (File.GetAttributes(real).HasFlag(FileAttributes.Directory)) throw new IOException("not a regular file");
        if (new FileInfo(real).Length > MaxFileBytes) throw new IOException($"file exceeds {MaxFileBytes} byte limit");
        return File.ReadAllBytes(real);
    });

    /// <summary>Trimmed lines of a UTF-8 file, or null when missing or unreadable.</summary>
    public string[]? ReadLines(string hostPath) => ReadText(hostPath)?.Split('\n').Select(l => l.Trim()).ToArray();

    /// <summary>A UTF-8 file, or null when missing or unreadable.</summary>
    public string? ReadText(string hostPath) => ReadBytes(hostPath) is { } bytes
        ? Try(hostPath, _ => new UTF8Encoding(false, throwOnInvalidBytes: true).GetString(bytes))
        : null;

    /// <summary>Entry names in a directory, sorted. Empty when it is missing or unreadable.</summary>
    public List<string> List(string hostPath) =>
        Try(hostPath, real => Directory.EnumerateFileSystemEntries(real, "*", new EnumerationOptions { AttributesToSkip = 0, IgnoreInaccessible = false })
            .Select(e => Path.GetFileName(e)!).Order(StringComparer.Ordinal).ToList()) ?? [];
}
