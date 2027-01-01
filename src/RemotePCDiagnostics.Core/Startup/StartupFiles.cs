using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.Bios;

namespace RemotePCDiagnostics.Core.Startup;

/// <summary>One file in a Startup folder: the shortcut's own name and the command it runs.</summary>
public sealed record StartupFolderItem(string FileName, bool AllUsers, string Command);

/// <summary>A Store app's sign-in task, as Task Manager lists it. <see cref="Target"/> is <c>{package family}\{task}</c>.</summary>
public sealed record StartupStoreApp(string Target, bool Enabled);

/// <summary>What Windows knows about the program a startup command runs. Null means it wasn't read.</summary>
/// <param name="Command">The command as Windows stores it (what the fact is looked up by).</param>
/// <param name="Signed">The file has a valid Authenticode signature of its own.</param>
/// <param name="Signer">The organization that signed it.</param>
/// <param name="InWindowsFolder">The file is under the Windows folder, where files are often signed by a catalog instead.</param>
public sealed record StartupProgramFact(string Command, string? Path, bool Exists, string? Company, string? Description, bool? Signed, string? Signer, bool InWindowsFolder);

/// <summary>The Startup folders, the Store apps' sign-in tasks, and the programs the startup commands run.</summary>
public sealed record StartupFilesSnapshot(IReadOnlyList<StartupFolderItem> Folder, IReadOnlyList<StartupStoreApp> StoreApps, IReadOnlyList<StartupProgramFact> Programs, string? Error = null)
{
    public static StartupFilesSnapshot Unavailable(string reason) => new([], [], [], reason);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    public static StartupFilesSnapshot FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return Unavailable("No startup answer.");
        try
        {
            return JsonSerializer.Deserialize<StartupFilesSnapshot>(json, Json) is { } s
                ? s with { Folder = s.Folder ?? [], StoreApps = s.StoreApps ?? [], Programs = s.Programs ?? [] }
                : Unavailable("No startup answer.");
        }
        catch (JsonException ex) { return Unavailable(Localization.CoreText.L("Core.Startup.AnswerUnreadable", ex.Message)); }
    }
}

/// <summary>Reads what the registry and WMI don't give for the startup list, in the app (no administrator rights needed).</summary>
public interface IStartupFilesSource
{
    /// <param name="commands">The commands from the Run keys, tasks and services; the Startup folders' own are added.</param>
    Task<StartupFilesSnapshot> ReadAsync(IReadOnlyList<string> commands, CancellationToken ct = default);
}

/// <summary>This PC's Startup folders and startup programs.</summary>
[Simulation.HardwareAccess]
public sealed class WindowsStartupFilesSource(ILogger? log = null, IBiosSignatureVerifier? signatures = null) : IStartupFilesSource
{
    private const string StoreAppsKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";

    private readonly IBiosSignatureVerifier _signatures = signatures ?? WinVerifyTrustSignatureVerifier.Instance;

    public async Task<StartupFilesSnapshot> ReadAsync(IReadOnlyList<string> commands, CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows()) return StartupFilesSnapshot.Unavailable(Localization.CoreText.L("Core.Startup.WindowsOnly"));
        try
        {
            var folder = new List<StartupFolderItem>();
            foreach (var (path, allUsers) in new[]
                     { (Environment.GetFolderPath(Environment.SpecialFolder.Startup), false), (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), true) })
                folder.AddRange(await Task.Run(() => OperatingSystem.IsWindows() ? ReadFolder(path, allUsers) : [], ct).ConfigureAwait(false));

            var programs = new List<StartupProgramFact>();
            var byPath = new Dictionary<string, StartupProgramFact>(StringComparer.OrdinalIgnoreCase);
            foreach (var command in commands.Concat(folder.Select(f => f.Command)).Where(c => c.Length > 0).Distinct(StringComparer.Ordinal))
            {
                ct.ThrowIfCancellationRequested();
                var path = Locate(StartupCommand.ProgramOf(Environment.ExpandEnvironmentVariables(command)));
                if (!byPath.TryGetValue(path, out var fact)) byPath[path] = fact = await DescribeAsync(path, ct).ConfigureAwait(false);
                programs.Add(fact with { Command = command });
            }
            return new(folder, ReadStoreApps(), programs);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.Warn($"Startup programs unreadable: {ex.GetType().Name}: {ex.Message}");
            return StartupFilesSnapshot.Unavailable(Localization.CoreText.L("Core.Startup.FoldersUnreadable", ex.Message));
        }
    }

    private static readonly string[] SystemFolders = [Environment.GetFolderPath(Environment.SpecialFolder.System), Environment.GetFolderPath(Environment.SpecialFolder.Windows)];

    /// <summary>A program named without its folder is looked for where Windows looks first.</summary>
    private static string Locate(string program)
    {
        if (program.Length == 0 || Path.IsPathRooted(program)) return program;
        return SystemFolders.Select(f => Path.Combine(f, program)).FirstOrDefault(File.Exists) ?? program;
    }

    private async Task<StartupProgramFact> DescribeAsync(string path, CancellationToken ct)
    {
        if (!Path.IsPathRooted(path) || !File.Exists(path)) return new("", path, false, null, null, null, null, false);
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var inWindows = path.StartsWith(windows + "\\", StringComparison.OrdinalIgnoreCase);
        string? company = null, description = null, signer = null;
        bool? signed = null;
        try
        {
            var version = FileVersionInfo.GetVersionInfo(path);
            (company, description) = (version.CompanyName?.Trim(), version.FileDescription?.Trim());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        try
        {
            signed = await _signatures.VerifyAuthenticodeAsync(path, ct).ConfigureAwait(false);
            if (signed == true) signer = SignerOf(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return new("", path, true, company, description, signed, signer, inWindows);
    }

    private static string? SignerOf(string path)
    {
        try
        {
#pragma warning disable SYSLIB0057 // No loader replacement exists for reading the signer of an Authenticode-signed file.
            using var signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(path));
#pragma warning restore SYSLIB0057
            return WinVerifyTrustSignatureVerifier.OrganizationOf(signer.SubjectName);
        }
        catch (System.Security.Cryptography.CryptographicException) { return null; }
    }

    [SupportedOSPlatform("windows")]
    private List<StartupFolderItem> ReadFolder(string folder, bool allUsers)
    {
        var items = new List<StartupFolderItem>();
        if (folder.Length == 0 || !Directory.Exists(folder)) return items;
        foreach (var file in Directory.EnumerateFiles(folder))
        {
            var name = Path.GetFileName(file);
            if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
            items.Add(new(name, allUsers, name.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase) ? ShortcutCommand(file) : "\"" + file + "\""));
        }
        return items;
    }

    /// <summary>The command a shortcut runs; empty when it can't be read or opens something that isn't a file (a Store app).</summary>
    [SupportedOSPlatform("windows")]
    private string ShortcutCommand(string file)
    {
        object? shell = null, shortcut = null;
        try
        {
            if (Type.GetTypeFromProgID("WScript.Shell") is not { } type) return "";
            shell = Activator.CreateInstance(type);
            shortcut = ((dynamic)shell!).CreateShortcut(file);
            string target = ((dynamic)shortcut!).TargetPath ?? "";
            string arguments = ((dynamic)shortcut!).Arguments ?? "";
            return target.Length == 0 ? "" : ("\"" + target + "\" " + arguments).TrimEnd();
        }
        catch (Exception ex) when (ex is System.Runtime.InteropServices.COMException or IOException or UnauthorizedAccessException)
        {
            log.Warn($"Startup shortcut unreadable: {ex.Message}");
            return "";
        }
        finally
        {
            foreach (var o in new[] { shortcut, shell })
                if (o is not null && System.Runtime.InteropServices.Marshal.IsComObject(o)) System.Runtime.InteropServices.Marshal.FinalReleaseComObject(o);
        }
    }

    /// <summary>State 2 = on, 1 = turned off by the person; other values are apps that never asked to start (or a policy decides).</summary>
    [SupportedOSPlatform("windows")]
    private static List<StartupStoreApp> ReadStoreApps()
    {
        var apps = new List<StartupStoreApp>();
        using var root = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(StoreAppsKey);
        foreach (var package in root?.GetSubKeyNames() ?? [])
        {
            using var key = root!.OpenSubKey(package);
            foreach (var task in key?.GetSubKeyNames() ?? [])
            {
                using var state = key!.OpenSubKey(task);
                if (state?.GetValue("State") is int s && s is 1 or 2) apps.Add(new($"{package}\\{task}", s == 2));
            }
        }
        return apps;
    }
}

/// <summary>Reads a startup command line. Plain string handling only.</summary>
public static class StartupCommand
{
    /// <summary>
    /// The program a command runs. For <c>rundll32</c> it's the DLL it loads, since rundll32 itself says nothing about who made it.
    /// </summary>
    public static string ProgramOf(string command)
    {
        var (program, rest) = Split(command);
        if (!FileNameOf(program).Equals("rundll32.exe", StringComparison.OrdinalIgnoreCase) && !FileNameOf(program).Equals("rundll32", StringComparison.OrdinalIgnoreCase)) return program;
        if (rest.StartsWith('"')) return Split(rest).Program;
        var dll = rest.IndexOf(".dll", StringComparison.OrdinalIgnoreCase);
        return dll > 0 ? rest[..(dll + 4)] : program;
    }

    private static (string Program, string Arguments) Split(string command)
    {
        var c = command.Trim();
        if (c.StartsWith('"'))
        {
            var end = c.IndexOf('"', 1);
            return end > 0 ? (c[1..end].Trim(), c[(end + 1)..].Trim()) : (c[1..].Trim(), "");
        }
        var exe = c.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        var cut = exe > 0 ? exe + 4 : c.IndexOf(' ');
        return cut > 0 ? (c[..cut], c[cut..].Trim()) : (c, "");
    }

    /// <summary>The file name of a Windows path, on any OS.</summary>
    public static string FileNameOf(string path) => path[(path.LastIndexOfAny(['\\', '/']) + 1)..];

    private static readonly HashSet<string> Hosts = new(StringComparer.OrdinalIgnoreCase)
        { "cmd.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe", "msiexec.exe", "explorer.exe", "conhost.exe", "schtasks.exe", "rundll32.exe", "regsvr32.exe" };

    /// <summary>The program is part of Windows but runs something else (a script, a command), so its own publisher says nothing.</summary>
    public static bool IsHost(string program) => Hosts.Contains(FileNameOf(program));
}
