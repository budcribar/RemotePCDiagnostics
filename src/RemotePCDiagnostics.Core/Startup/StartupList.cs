using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Localization;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Platform;

namespace RemotePCDiagnostics.Core.Startup;

public enum StartupPlace { Run, RunOnce, Folder, StoreApp, Task, Service }

/// <summary>One thing that starts by itself.</summary>
/// <param name="FixTarget">What <see cref="RemediationKind.DisableStartupItem"/> takes to turn it off (<see cref="StartupFixTarget"/>); null = only listed.</param>
/// <param name="Uninstall">The program it belongs to, when this app can uninstall it.</param>
public sealed record StartupItem(StartupPlace Place, string Name, string Command, bool Enabled, bool AllUsers, StartupPublisher Publisher,
    BloatRule? Bloat, StartupImpact Impact, string? Where = null, string? FixTarget = null, RemovableProgram? Uninstall = null);

public enum ImpactLevel { Unknown, None, Low, Medium, High }

/// <summary>What an entry costs, estimated from the memory its program is using now: Windows' own measure isn't readable by apps.</summary>
public sealed record StartupImpact(ImpactLevel Level, long? Bytes = null)
{
    public const long HighFrom = 200L << 20, MediumFrom = 50L << 20;

    public static StartupImpact Off { get; } = new(ImpactLevel.None);
    public static StartupImpact Unknown { get; } = new(ImpactLevel.Unknown);

    public static StartupImpact FromMemory(long bytes) =>
        new(bytes >= HighFrom ? ImpactLevel.High : bytes >= MediumFrom ? ImpactLevel.Medium : ImpactLevel.Low, bytes);

    public string Text => Level switch
    {
        ImpactLevel.None => "None (off)",
        ImpactLevel.Unknown => "Unknown",
        _ when Bytes is null or 0 => $"{Level} (not running now)",
        _ => $"{Level} ({MemoryText.Size(Bytes.Value)} in use)",
    };
}

/// <summary>Everything the check read, before it's put together. A null list couldn't be read.</summary>
public sealed record StartupReadings(
    IReadOnlyList<StartupRunEntry> Run, StartupFilesSnapshot Files, IReadOnlyList<Session.StartupTaskFact>? Tasks, string? TasksError,
    IReadOnlyList<StartupServiceEntry>? Services, IReadOnlyDictionary<string, long>? MemoryByProgram, IReadOnlyDictionary<string, bool> FolderEnabled,
    IReadOnlyList<string> Unreadable, IReadOnlyList<UninstallEntry> Installed);

/// <param name="ApprovedName">The entry as <c>IMemorySystem.SetStartupApproved</c> names it.</param>
public sealed record StartupRunEntry(string Name, string Command, bool Once, bool AllUsers, bool Enabled, string ApprovedName);

public sealed record StartupServiceEntry(string Name, string DisplayName, string Command, bool Running);

/// <summary>Reads the startup list: the registry, the Startup folders and Store apps, and through the Agent the tasks, services and processes.</summary>
public sealed class StartupReader(IRegistrySource registry, IWmiSource wmi, IStartupFilesSource files)
{
    private const string CurrentVersion = @"Software\Microsoft\Windows\CurrentVersion\";
    private const string Approved = CurrentVersion + @"Explorer\StartupApproved\";
    public const string ServicesSql = "SELECT Name, DisplayName, State, PathName FROM Win32_Service WHERE StartMode = 'Auto'";

    public async Task<StartupReadings> ReadAsync(IProgress<string>? progress, CancellationToken ct)
    {
        var unreadable = new List<string>();
        progress.ReportStep(1, 3, CoreText.L("Progress.Startup.Keys"));

        var run = new List<StartupRunEntry>();
        foreach (var (root, view32, prefix, approvedKey, label) in new[]
                 {
                     (RegistryRoot.CurrentUser, false, "", "Run", "this account's Run key"),
                     (RegistryRoot.LocalMachine, false, "hklm:", "Run", "the PC's Run key"),
                     (RegistryRoot.LocalMachine, true, "hklm32:", "Run32", "the PC's 32-bit Run key"),
                 })
        {
            var allUsers = root == RegistryRoot.LocalMachine;
            var entries = await ValuesAsync(root, CurrentVersion + "Run", view32, ct).ConfigureAwait(false);
            if (entries is null) unreadable.Add(label);
            // Read only when there's something to look up; the StartupApproved keys are in the 64-bit view, also for 32-bit entries.
            var approved = entries is { Count: > 0 } ? await SwitchesAsync(root, approvedKey, ct).ConfigureAwait(false) : [];
            run.AddRange((entries ?? []).Select(e => new StartupRunEntry(e.Name, e.Value, false, allUsers, approved.GetValueOrDefault(e.Name, true), prefix + e.Name)));
            run.AddRange((await ValuesAsync(root, CurrentVersion + "RunOnce", view32, ct).ConfigureAwait(false) ?? [])
                .Select(e => new StartupRunEntry(e.Name, e.Value, true, allUsers, true, "")));
        }

        var folder = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        foreach (var root in new[] { RegistryRoot.CurrentUser, RegistryRoot.LocalMachine })
            foreach (var (name, on) in await SwitchesAsync(root, "StartupFolder", ct).ConfigureAwait(false))
                folder[(root == RegistryRoot.LocalMachine ? StartupFolderName.AllUsers : StartupFolderName.User) + name] = on;

        var installed = await InstalledAsync(ct).ConfigureAwait(false);

        var tasks = await wmi.QueryAsync(StartupTaskList.Namespace, StartupTaskList.Query, ct).ConfigureAwait(false);
        var services = await wmi.QueryAsync(WmiHardwareInventorySource.Cimv2, ServicesSql, ct).ConfigureAwait(false);
        var taskFacts = tasks.Rows?.Select(StartupTaskList.FromRow).ToList();
        var serviceEntries = services.Rows?.Select(r => new StartupServiceEntry(r.Str("Name"), r.Str("DisplayName"), r.Str("PathName"),
            r.Str("State").Equals("Running", StringComparison.OrdinalIgnoreCase))).ToList();

        progress.ReportStep(2, 3, CoreText.L("Progress.Startup.Programs"));
        var commands = run.Select(r => r.Command).Concat(taskFacts?.Select(t => t.Command) ?? []).Concat(serviceEntries?.Select(s => s.Command) ?? []).ToList();
        var snapshot = await files.ReadAsync(commands, ct).ConfigureAwait(false);
        if (snapshot.Error is not null) unreadable.Add("the Startup folders and Store apps");

        progress.ReportStep(3, 3, CoreText.L("Progress.Startup.Memory"));
        var processes = await wmi.QueryAsync(WmiHardwareInventorySource.Cimv2, WmiResourceHogsSource.ProcessesSql, ct).ConfigureAwait(false);
        var memory = processes.Rows?.GroupBy(r => r.Str("Name"), StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.Sum(r => r.Long("PrivatePageCount") ?? 0), StringComparer.OrdinalIgnoreCase);
        return new(run, snapshot, taskFacts, tasks.Error, serviceEntries, memory, folder, unreadable, installed);
    }

    /// <summary>The PC's installed programs that this app can uninstall. Unreadable = none, so the check only lists.</summary>
    private async Task<List<UninstallEntry>> InstalledAsync(CancellationToken ct)
    {
        var list = new List<UninstallEntry>();
        foreach (var view32 in new[] { false, true })
        {
            var read = await registry.ReadAsync(new(RegistryRoot.LocalMachine, CurrentVersion + "Uninstall",
                ["DisplayName", "Publisher", "QuietUninstallString", "UninstallString", "WindowsInstaller"], SubKeys: true, View32: view32), ct).ConfigureAwait(false);
            list.AddRange((read.Rows ?? []).Select(r => new UninstallEntry(view32 ? "HKLM32" : "HKLM64", r.Str(RegistryRead.KeyColumn), r.Str("DisplayName"), r.Str("Publisher"),
                r.Str("QuietUninstallString"), r.Str("UninstallString"), r.Long("WindowsInstaller") == 1)).Where(e => AppRemoval.Programs.Any(p => p.Matches(e))));
        }
        return list;
    }

    private async Task<List<(string Name, string Value)>?> ValuesAsync(RegistryRoot root, string path, bool view32, CancellationToken ct)
    {
        var read = await registry.ReadAsync(RegistryRead.Every(root, path, view32), ct).ConfigureAwait(false);
        return read.Rows?.Select(r => (r.Str(RegistryRead.NameColumn), r.Str(RegistryRead.ValueColumn))).Where(e => e.Item2.Length > 0).ToList();
    }

    /// <summary>Task Manager's on/off switches in one StartupApproved key, by value name.</summary>
    private async Task<Dictionary<string, bool>> SwitchesAsync(RegistryRoot root, string key, CancellationToken ct)
    {
        var read = await registry.ReadAsync(RegistryRead.Every(root, Approved + key), ct).ConfigureAwait(false);
        var switches = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        foreach (var r in read.Rows ?? [])
        {
            var bytes = new byte[64];
            if (Convert.TryFromBase64String(r.Str(RegistryRead.BinaryColumn), bytes, out var n) && n > 0) switches[r.Str(RegistryRead.NameColumn)] = StartupParsing.IsEnabled(bytes[..n]);
        }
        return switches;
    }
}

/// <summary>Puts the readings together as one list.</summary>
public static class StartupList
{
    public static IReadOnlyList<StartupItem> Build(StartupReadings r)
    {
        var facts = r.Files.Programs.GroupBy(p => p.Command, StringComparer.Ordinal).ToDictionary(g => g.Key, g => g.First(), StringComparer.Ordinal);
        StartupProgramFact? Fact(string command) => facts.GetValueOrDefault(command);

        StartupImpact Impact(string program, bool enabled)
        {
            if (!enabled) return StartupImpact.Off;
            if (r.MemoryByProgram is null || program.Length == 0 || StartupCommand.IsHost(program)) return StartupImpact.Unknown;
            return StartupImpact.FromMemory(r.MemoryByProgram.GetValueOrDefault(StartupCommand.FileNameOf(program)));
        }

        // The program that keeps running, not a launcher such as Squirrel's Update.exe.
        static string Runs(string command) => StartupParsing.ExeName(command) is { Length: > 0 } exe ? exe + ".exe" : "";

        // rawName is the entry's own name when `name` is a friendlier one: the rules know the entries by either.
        StartupItem Item(StartupPlace place, string name, string command, bool enabled, bool allUsers, string where, string? target, BloatRule? bloat = null, string? rawName = null)
        {
            var fact = Fact(command);
            var program = StartupCommand.ProgramOf(command);
            rawName ??= name;
            bloat ??= StartupBloatware.Match(rawName, command, where) ?? StartupBloatware.Match(name, command, where);
            var protectedEntry = IsOwnOrWindowsSecurity(rawName, command) || IsOwnOrWindowsSecurity(name, command) || bloat?.Security == true;
            return new(place, name, command, enabled, allUsers, StartupPublisher.Of(fact), bloat,
                Impact(StartupCommand.IsHost(program) ? program : Runs(command), enabled), where, enabled && !protectedEntry ? target : null);
        }

        var items = new List<StartupItem>();
        items.AddRange(r.Run.Select(e => Item(e.Once ? StartupPlace.RunOnce : StartupPlace.Run, FriendlyName(e.Name, e.Command, Fact(e.Command)), e.Command, e.Enabled, e.AllUsers,
            (e.AllUsers ? "Run key, everyone" : "Run key, this account") + (e.Once ? " (once)" : ""), e.Once ? null : StartupFixTarget.App(e.ApprovedName), rawName: e.Name)));

        items.AddRange(r.Files.Folder.Select(f =>
        {
            var approved = (f.AllUsers ? StartupFolderName.AllUsers : StartupFolderName.User) + f.FileName;
            var dot = f.FileName.LastIndexOf('.');
            return Item(StartupPlace.Folder, dot > 0 ? f.FileName[..dot] : f.FileName, f.Command, r.FolderEnabled.GetValueOrDefault(approved, true), f.AllUsers,
                f.AllUsers ? "Startup folder, everyone" : "Startup folder, this account", StartupFixTarget.App(approved));
        }));

        items.AddRange(r.Files.StoreApps.Select(a =>
        {
            var name = StartupParsing.UwpAppName("", a.Target);
            var bloat = StartupBloatware.Match(a.Target);
            return new StartupItem(StartupPlace.StoreApp, MemoryText.FriendlyAppName(name), "", a.Enabled, false, StartupPublisher.OfPackage(a.Target.Split('\\')[0]), bloat,
                Impact(name + ".exe", a.Enabled), "Store app", a.Enabled && bloat?.Security != true ? StartupFixTarget.App("uwp:" + a.Target) : null);
        }));

        items.AddRange((r.Tasks ?? []).Select(t => Item(StartupPlace.Task, DeviceWake.ShortTaskName(t.Path), t.Command, t.Enabled, true, t.Path,
            ScheduledTaskAllowlist.IsAllowed(t.Path) ? StartupFixTarget.Task(t.Path) : null) with { Where = t.Path }));

        // Windows' own services (svchost and Microsoft's) are the Services check's: only what was added to the PC is listed here.
        items.AddRange((r.Services ?? []).Select(s => Item(StartupPlace.Service, s.DisplayName.Length > 0 ? s.DisplayName : s.Name, s.Command, true, true, s.Name,
                StartupFixTarget.CanChangeService(s.Name) ? StartupFixTarget.Service(s.Name) : null, StartupBloatware.ForService(s.Name)) with { Where = s.Name })
            .Where(i => i.Publisher.Class != PublisherClass.Microsoft && !IsWindowsService(i.Command)));
        return [.. items.Select(i => i.Bloat is null ? i : i with { Uninstall = StartupUninstall.For(r.Installed, i.Name, i.Command, i.Where ?? "") })];
    }

    private static bool IsWindowsService(string command) =>
        StartupCommand.FileNameOf(StartupCommand.ProgramOf(command)) is { } exe
        && (exe.Equals("svchost.exe", StringComparison.OrdinalIgnoreCase) || exe.Equals("lsass.exe", StringComparison.OrdinalIgnoreCase));

    /// <summary>Windows Security's tray icon and this app's own entries: listed, never turned off from here.</summary>
    public static bool IsOwnOrWindowsSecurity(string name, string command) =>
        name.Equals("SecurityHealth", StringComparison.OrdinalIgnoreCase) || name.Equals("Windows Security notification icon", StringComparison.OrdinalIgnoreCase)
        || ServiceProtection.IsSelfComponent(name) || ServiceProtection.IsSelfComponent(command);

    private const string ElectronPrefix = "electron.app.", MicrosoftPrefix = "Microsoft.";

    /// <summary>
    /// The name a person knows the entry by. Many Run values are named by the program for itself ("electron.app.Grok Bot",
    /// "RtkAudUService", "I19E", "GoogleChromeAutoLaunch_5F3A…"): a known app gets its product name, and the others the file's own
    /// description, which is what Task Manager shows. A name of words, or of one plain word ("Teams"), stays as it is.
    /// </summary>
    public static string FriendlyName(string name, string command, StartupProgramFact? fact)
    {
        if (name.Equals("SecurityHealth", StringComparison.OrdinalIgnoreCase)) return "Windows Security notification icon";
        if (name.StartsWith(ElectronPrefix, StringComparison.OrdinalIgnoreCase) && name.Length > ElectronPrefix.Length)
            return MemoryText.FriendlyAppName(name[ElectronPrefix.Length..]); // what follows is the app's own product name
        var hasId = name.Contains("AutoLaunch_", StringComparison.OrdinalIgnoreCase) || name.Contains('{');
        if (!hasId && !IsCodeName(name)) return name;
        if (!hasId && MemoryText.KnownAppName(name) is { } known) return known;
        if (!hasId && name.StartsWith(MicrosoftPrefix, StringComparison.OrdinalIgnoreCase) && name.Length > MicrosoftPrefix.Length)
            return "Microsoft " + name[MicrosoftPrefix.Length..].Replace('.', ' '); // "Microsoft.Lists" runs a file that calls itself SharePoint
        return Description(command, fact) ?? name;
    }

    /// <summary>One word with a digit, a dot or underscore, or capitals inside it: written for the program, not for a person.</summary>
    private static bool IsCodeName(string name) =>
        !name.Contains(' ') && name.Where((c, i) => char.IsDigit(c) || c is '.' or '_' || (i > 0 && char.IsUpper(c) && char.IsLower(name[i - 1]))).Any();

    /// <summary>The program's own description, unless it's a launcher's (cmd, rundll32, an updater) or no better than a file name.</summary>
    private static string? Description(string command, StartupProgramFact? fact)
    {
        var program = StartupCommand.ProgramOf(command);
        var file = StartupCommand.FileNameOf(program);
        if (StartupCommand.IsHost(program) || file.Equals("Update.exe", StringComparison.OrdinalIgnoreCase)) return null;
        var text = fact?.Description?.Trim();
        return text is { Length: > 2 and <= 80 } && !text.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? text : null;
    }
}
