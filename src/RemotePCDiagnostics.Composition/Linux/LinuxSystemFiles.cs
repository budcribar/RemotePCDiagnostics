using System.Globalization;
using System.IO;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// The kernel's files the Linux readers read (<c>/sys</c>, <c>/proc</c>, <c>/run/udev</c>), under one root so tests can hand them a folder
/// of sample files instead of this computer's. Every read answers null (or nothing) when the file isn't there or can't be read: many of
/// these files are readable by root only, and the readers carry on without them. Nothing here writes.
/// </summary>
public sealed class LinuxSystemFiles(string root = "/")
{
    public static LinuxSystemFiles Live { get; } = new();

    public string Root { get; } = root;

    /// <summary>The path under <see cref="Root"/> for an absolute Linux path such as <c>/sys/class/power_supply</c>.</summary>
    public string Path(string linuxPath)
    {
        var relative = linuxPath.TrimStart('/');
        // Windows forbids ':' in path segments (Linux PCI/udev paths like pci0000:00 and b8:0), so tests on Windows map ':' to '_'.
        if (OperatingSystem.IsWindows())
            relative = relative.Replace(':', '_');
        return System.IO.Path.Combine(Root, relative);
    }

    /// <summary>The file's text, trimmed; null when it is missing, unreadable or empty.</summary>
    public string? Text(string linuxPath)
    {
        try
        {
            var text = File.ReadAllText(Path(linuxPath)).Trim();
            return text.Length > 0 ? text : null;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }

    /// <summary>The file's bytes (efivars), or null when it can't be read.</summary>
    public byte[]? Bytes(string linuxPath)
    {
        try { return File.ReadAllBytes(Path(linuxPath)); }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException) { return null; }
    }

    /// <summary>The file's lines; empty when it can't be read.</summary>
    public IReadOnlyList<string> Lines(string linuxPath) => Text(linuxPath) is { } t ? t.Split('\n') : [];

    /// <summary>The file's whole number (sysfs values such as <c>energy_full</c>), or null.</summary>
    public long? Long(string linuxPath) =>
        long.TryParse(Text(linuxPath), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;

    public bool Exists(string linuxPath) => File.Exists(Path(linuxPath)) || Directory.Exists(Path(linuxPath));

    /// <summary>The names of the entries in a folder (sysfs links count), sorted; empty when it can't be listed.</summary>
    public IReadOnlyList<string> Names(string linuxPath)
    {
        try
        {
            return Directory.EnumerateFileSystemEntries(Path(linuxPath)).Select(p => System.IO.Path.GetFileName(p)).Order(StringComparer.Ordinal).ToList();
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return [];
        }
    }

    /// <summary>The last part of where a sysfs link points (<c>device/driver</c> to the driver's name), or null.</summary>
    public string? LinkName(string linuxPath) => LinkTarget(linuxPath) is { } target ? System.IO.Path.GetFileName(target.TrimEnd('/', '\\')) : null;

    /// <summary>Where a sysfs link points, as the link says it (often relative: <c>../devices/pci0000:00/…</c>), or null.</summary>
    public string? LinkTarget(string linuxPath)
    {
        try
        {
            var path = Path(linuxPath);
            var target = new FileInfo(path).LinkTarget ?? new DirectoryInfo(path).LinkTarget;
            return OperatingSystem.IsWindows() ? target?.Replace('\\', '/') : target;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return null;
        }
    }

    /// <summary>
    /// The "key=value" lines of a file such as <c>/run/udev/data/b8:0</c> (udev's database, lines <c>E:ID_SERIAL=…</c>) or
    /// <c>/etc/os-release</c>. <paramref name="prefix"/> is stripped first (udev's "E:"); lines without it are skipped.
    /// </summary>
    public IReadOnlyDictionary<string, string> KeyValues(string linuxPath, string prefix = "")
    {
        var values = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var raw in Lines(linuxPath))
        {
            if (!raw.StartsWith(prefix, StringComparison.Ordinal)) continue;
            var line = raw[prefix.Length..];
            var eq = line.IndexOf('=');
            if (eq <= 0) continue;
            values[line[..eq].Trim()] = Unquote(line[(eq + 1)..].Trim());
        }
        return values;
    }

    /// <summary>The "Key: value" lines of <c>/proc/meminfo</c> or one <c>/proc/cpuinfo</c> block.</summary>
    public static Dictionary<string, string> ColonValues(IEnumerable<string> lines)
    {
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var line in lines)
        {
            var colon = line.IndexOf(':');
            if (colon <= 0) continue;
            values.TryAdd(line[..colon].Trim(), line[(colon + 1)..].Trim());
        }
        return values;
    }

    private static string Unquote(string s) => s.Length >= 2 && s[0] == s[^1] && s[0] is '"' or '\'' ? s[1..^1] : s;
}
