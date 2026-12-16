using System.Security.Cryptography;
using System.Text;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// Names and paths of an installed MSIX package, as Windows lays them out under <c>Program Files\WindowsApps</c>.
/// The Agent's service pipe uses these to let the Store edition of the app in, and no other packaged app.
/// </summary>
public static class StorePackageIdentity
{
    public const string HostExeName = "RemotePCDiagnostics.Host.exe";

    /// <summary>A package full name or install folder name: <c>Name_Version_Arch_ResourceId_PublisherId</c>.</summary>
    public sealed record FullName(string Name, Version Version, string Architecture, string PublisherId)
    {
        public string FamilyName => Family(Name, PublisherId);
    }

    public static string Family(string name, string publisherId) => $"{name}_{publisherId}";

    public static FullName? ParseFullName(string? packageFullName)
    {
        if (string.IsNullOrWhiteSpace(packageFullName)) return null;
        var parts = packageFullName.Trim().Split('_');
        if (parts.Length != 5) return null;
        if (parts[0].Length == 0 || parts[4].Length != 13 || !Version.TryParse(parts[1], out var version)) return null;
        return new FullName(parts[0], version, parts[2], parts[4]);
    }

    /// <summary>
    /// The 13-character publisher ID Windows derives from a manifest's Publisher (<c>CN=…</c>): the first 8 bytes of the
    /// SHA-256 of its UTF-16 text, written 5 bits at a time in Crockford's base 32.
    /// </summary>
    public static string PublisherId(string publisher)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(publisher);
        const string alphabet = "0123456789abcdefghjkmnpqrstvwxyz";
        var hash = SHA256.HashData(Encoding.Unicode.GetBytes(publisher));
        ulong bits = 0;
        for (var i = 0; i < 8; i++) bits = (bits << 8) | hash[i];
        var sb = new StringBuilder(13);
        // 64 bits plus one zero bit make 13 groups of 5.
        for (var i = 0; i < 13; i++)
        {
            var shift = 64 - 5 * (i + 1);
            var group = shift >= 0 ? (int)((bits >> shift) & 0x1F) : (int)((bits << -shift) & 0x1F);
            sb.Append(alphabet[group]);
        }
        return sb.ToString();
    }

    /// <summary>
    /// True when <paramref name="exePath"/> is the app's Host directly inside an install folder of the package family
    /// <paramref name="familyName"/> under <paramref name="appsRoot"/> (<c>Program Files\WindowsApps</c>). Only the
    /// system installs packages there, so the folder name is the package's real identity.
    /// </summary>
    public static bool IsStoreHostPath(string? exePath, string? appsRoot, string? familyName)
    {
        if (string.IsNullOrWhiteSpace(exePath) || string.IsNullOrWhiteSpace(appsRoot) || string.IsNullOrWhiteSpace(familyName))
            return false;
        string full, root;
        try
        {
            full = Path.GetFullPath(exePath);
            root = Path.TrimEndingDirectorySeparator(Path.GetFullPath(appsRoot));
        }
        catch
        {
            return false;
        }
        if (!string.Equals(Path.GetFileName(full), HostExeName, StringComparison.OrdinalIgnoreCase))
            return false;
        var packageDir = Path.GetDirectoryName(full);
        if (packageDir is null || !string.Equals(Path.GetDirectoryName(packageDir), root, StringComparison.OrdinalIgnoreCase))
            return false;
        var parsed = ParseFullName(Path.GetFileName(packageDir));
        return parsed is not null && string.Equals(parsed.FamilyName, familyName, StringComparison.OrdinalIgnoreCase);
    }
}
