using System.Globalization;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.OutlookBench;

namespace RemotePCDiagnostics.Core.Office;

/// <summary>When Office loads an add-in (its LoadBehavior value).</summary>
public enum AddinLoad { AtStart, WhenNeeded, Off }

/// <summary>What the organization's "List of managed add-ins" policy says about an add-in.</summary>
public enum AddinPolicy { None, AlwaysOn, Blocked }

/// <param name="App">"Outlook", "Word", "Excel" or "PowerPoint" (<see cref="OfficeAddins.Apps"/>).</param>
/// <param name="UserLoadBehavior">This account's value; it wins over <paramref name="MachineLoadBehavior"/>.</param>
/// <param name="LoadTimesMs">The app's own record of the add-in's last load times (up to five).</param>
/// <param name="KeptOn">The user told Office to always keep the add-in on ("DoNotDisableAddinList"), so Office won't turn it off itself.</param>
public sealed record OfficeAddin(string App, string ProgId, string Name, int? UserLoadBehavior, int? MachineLoadBehavior,
    IReadOnlyList<int> LoadTimesMs, AddinPolicy Policy = AddinPolicy.None, bool KeptOn = false)
{
    /// <summary>A median at or over this is slow. Outlook itself turns add-ins off for a median of over a second at start-up.</summary>
    public const int SlowMs = 1000;

    /// <summary>One slow start (the first after an update, a busy disk) says little.</summary>
    public const int MinSamples = 3;

    public int? LoadBehavior => UserLoadBehavior ?? MachineLoadBehavior;

    /// <summary>3 = at start-up; 9 = when needed; 16 = once, then when needed; 0, 1, 2 and 8 = not loaded.</summary>
    public AddinLoad Load =>
        Policy == AddinPolicy.Blocked ? AddinLoad.Off
        : Policy == AddinPolicy.AlwaysOn ? AddinLoad.AtStart
        : LoadBehavior switch { 3 => AddinLoad.AtStart, 9 or 16 => AddinLoad.WhenNeeded, _ => AddinLoad.Off };

    public int? MedianMs
    {
        get
        {
            if (LoadTimesMs.Count == 0) return null;
            var s = LoadTimesMs.Order().ToList();
            return s.Count % 2 == 1 ? s[s.Count / 2] : (s[s.Count / 2 - 1] + s[s.Count / 2]) / 2;
        }
    }

    public bool IsSlow => Load == AddinLoad.AtStart && LoadTimesMs.Count >= MinSamples && MedianMs >= SlowMs;

    /// <summary>The policy would turn it on again, so there is nothing to offer.</summary>
    public bool CanTurnOff => Load == AddinLoad.AtStart && Policy != AddinPolicy.AlwaysOn && OfficeAddins.IsSafeProgId(ProgId);
}

/// <summary>Outlook's Cached Exchange Mode settings for the default profile. A null means "not set" or unreadable.</summary>
/// <param name="SyncMonths">Months of mail kept on the PC; 0 = all of it.</param>
/// <param name="SyncDays">Used instead of the months when it isn't 0 (3 days, 1 or 2 weeks).</param>
/// <param name="HeadersOnly">Only the organization's setting is known; Outlook's own menu choice isn't documented.</param>
public sealed record OutlookCache(bool Cached, bool? SharedFolders, int? SyncMonths, int? SyncDays, bool HeadersOnly)
{
    public bool KeepsAllMail => SyncMonths == 0 && (SyncDays ?? 0) == 0;
}

/// <param name="Apps">The installed Office 16 desktop apps. Empty = none.</param>
/// <param name="Cache">Null when there is no Exchange or Microsoft 365 account in the default profile.</param>
/// <param name="DataFileLimitBytes">The size at which Outlook stops adding to a data file (50 GB unless set otherwise).</param>
/// <param name="Error">Set when the registry couldn't be read: nothing else is known.</param>
public sealed record OfficeAddinReading(IReadOnlyList<string> Apps, IReadOnlyList<OfficeAddin> Addins, OutlookCache? Cache,
    long DataFileLimitBytes, string? Error = null);

/// <summary>
/// COM add-ins of classic Outlook, Word, Excel and PowerPoint (Office 16.x: 2016 and later, Microsoft 365), as Office keeps them in the
/// registry. Read as the signed-in user; no administrator rights are needed, not even to turn one off: this account's LoadBehavior
/// overrides the one an installer wrote for everyone, which is also what Office's own COM Add-ins dialog writes.
/// </summary>
public static class OfficeAddins
{
    public const string Outlook = "Outlook";
    public static readonly IReadOnlyList<string> Apps = [Outlook, "Word", "Excel", "PowerPoint"];

    /// <summary>LoadBehavior for "don't load".</summary>
    public const int Off = 2;
    public const string LoadBehaviorName = "LoadBehavior";
    public const long DefaultDataFileLimitBytes = 50L << 30;

    private const string OfficeKey = @"Software\Microsoft\Office\";
    private const string Office16Key = OfficeKey + @"16.0\";
    private const string Policy16Key = @"Software\Policies\Microsoft\Office\16.0\";
    private const string ClickToRunKey = @"SOFTWARE\Microsoft\Office\ClickToRun\";
    private const string AppPathsKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\";

    // The Exchange account's section of an Outlook profile, by MAPI property tag.
    private const string ConfigFlags = "00036601"; // PR_PROFILE_CONFIG_FLAGS
    private const string SyncMonths = "00036649", SyncDays = "0003665a";
    private const int CachePrivateFlag = 0x180, SharedFoldersFlag = 0x800;

    private static string Exe(string app) => app switch { "Word" => "WINWORD.EXE", "Excel" => "EXCEL.EXE", "PowerPoint" => "POWERPNT.EXE", _ => "OUTLOOK.EXE" };

    private static string AddinsKey(string app) => OfficeKey + app + @"\Addins";

    // ---- the fix's target and the one registry value it may write ----

    /// <summary>"Outlook|Vendor.Addin".</summary>
    public static string Target(OfficeAddin a) => a.App + "|" + a.ProgId;

    /// <summary>The app and ProgID of a fix target; false when it isn't one.</summary>
    public static bool TryParseTarget(string? target, out string app, out string progId)
    {
        app = progId = "";
        var parts = (target ?? "").Split('|');
        if (parts.Length != 2 || Apps.FirstOrDefault(a => a.Equals(parts[0], StringComparison.OrdinalIgnoreCase)) is not { } known || !IsSafeProgId(parts[1])) return false;
        (app, progId) = (known, parts[1]);
        return true;
    }

    /// <summary>A single registry key name: letters, digits and the punctuation ProgIDs use. No backslash, so it can't lead to another key.</summary>
    public static bool IsSafeProgId(string? s) =>
        s is { Length: > 0 and <= 255 } && s.Trim() == s && s.All(c => char.IsLetterOrDigit(c) || c is '.' or '_' or '-' or ' ' or '{' or '}' or '(' or ')' or '+' or '&');

    /// <summary>This account's LoadBehavior of one add-in.</summary>
    public static RegistrySetting Setting(string app, string progId) =>
        new(Changes.RegistryRoot.CurrentUser, AddinsKey(app) + "\\" + progId, LoadBehaviorName);

    /// <summary>The setting a journal target names ("HKCU\Software\Microsoft\Office\Outlook\Addins\Vendor.Addin|LoadBehavior"), or null when
    /// it isn't exactly an add-in's LoadBehavior in this account.</summary>
    public static RegistrySetting? FindSetting(string? target)
    {
        if (target is null) return null;
        foreach (var app in Apps)
        {
            var prefix = @"HKCU\" + AddinsKey(app) + "\\";
            const string suffix = "|" + LoadBehaviorName;
            if (target.Length <= prefix.Length + suffix.Length || !target.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                || !target.EndsWith(suffix, StringComparison.OrdinalIgnoreCase)) continue;
            var progId = target[prefix.Length..^suffix.Length];
            return IsSafeProgId(progId) ? Setting(app, progId) : null;
        }
        return null;
    }

    /// <summary>An add-in's own key, or one of the keys above it: what undo may delete again when it's empty.</summary>
    public static bool IsAddinKeyOrParent(string key)
    {
        foreach (var app in Apps)
        {
            var parent = AddinsKey(app);
            if (parent.Equals(key, StringComparison.OrdinalIgnoreCase) || parent.StartsWith(key + "\\", StringComparison.OrdinalIgnoreCase)) return true;
            if (key.StartsWith(parent + "\\", StringComparison.OrdinalIgnoreCase) && IsSafeProgId(key[(parent.Length + 1)..])) return true;
        }
        return false;
    }

    // ---- reading ----

    public static async Task<OfficeAddinReading> ReadAsync(IRegistrySource registry, CancellationToken ct)
    {
        var apps = new List<string>();
        string? path = null, error = null;
        var answered = false;
        foreach (var app in Apps)
        {
            var r = await registry.ReadAsync(new RegistryRead(DataSources.RegistryRoot.LocalMachine, AppPathsKey + Exe(app), ["Path"]), ct).ConfigureAwait(false);
            if (!r.Success) { error ??= r.Error; continue; }
            answered = true;
            var p = r.Rows is { Count: > 0 } rows ? rows[0].Str("Path") : "";
            if (!Optimizations.OfficeStartScreen.IsOffice16Path(p)) continue;
            apps.Add(app);
            path ??= p;
        }
        if (!answered) return new([], [], null, DefaultDataFileLimitBytes, error ?? "The registry gave no answer.");
        if (apps.Count == 0) return new([], [], null, DefaultDataFileLimitBytes);

        var c2r = await RowAsync(registry, DataSources.RegistryRoot.LocalMachine, ClickToRunKey + "Configuration", ["Platform"], ct).ConfigureAwait(false);
        var is32 = c2r?.Str("Platform") is { Length: > 0 } platform
            ? platform.Equals("x86", StringComparison.OrdinalIgnoreCase)
            : path!.Contains("(x86)", StringComparison.OrdinalIgnoreCase);

        var addins = new List<OfficeAddin>();
        foreach (var app in apps) addins.AddRange(await ReadAppAsync(registry, app, is32, ct).ConfigureAwait(false));

        if (!apps.Contains(Outlook)) return new(apps, addins, null, DefaultDataFileLimitBytes);
        return new(apps, addins, await ReadCacheAsync(registry, ct).ConfigureAwait(false), await ReadLimitAsync(registry, ct).ConfigureAwait(false));
    }

    private static async Task<IReadOnlyList<OfficeAddin>> ReadAppAsync(IRegistrySource registry, string app, bool is32, CancellationToken ct)
    {
        string[] values = ["FriendlyName", LoadBehaviorName];
        var user = await KeysAsync(registry, new(DataSources.RegistryRoot.CurrentUser, AddinsKey(app), values, SubKeys: true), ct).ConfigureAwait(false);
        // An app only loads add-ins registered for its own bitness. Click-to-Run Office also has a private copy of the machine's keys.
        var machine = await KeysAsync(registry, new(DataSources.RegistryRoot.LocalMachine, AddinsKey(app), values, SubKeys: true, View32: is32), ct).ConfigureAwait(false);
        var virtualKey = ClickToRunKey + @"REGISTRY\MACHINE\Software\" + (is32 ? @"Wow6432Node\" : "") + @"Microsoft\Office\" + app + @"\Addins";
        foreach (var (id, row) in await KeysAsync(registry, new(DataSources.RegistryRoot.LocalMachine, virtualKey, values, SubKeys: true), ct).ConfigureAwait(false))
            machine.TryAdd(id, row);

        var ids = machine.Keys.Concat(user.Keys).Distinct(StringComparer.OrdinalIgnoreCase).Order(StringComparer.OrdinalIgnoreCase).ToList();
        if (ids.Count == 0) return [];

        var times = await RowAsync(registry, new(DataSources.RegistryRoot.CurrentUser, Office16Key + app + @"\AddInLoadTimes", ids, Binary: true), ct).ConfigureAwait(false);
        var kept = await RowAsync(registry, DataSources.RegistryRoot.CurrentUser, Office16Key + app + @"\Resiliency\DoNotDisableAddinList", ids, ct).ConfigureAwait(false);
        var policy = await RowAsync(registry, DataSources.RegistryRoot.CurrentUser, Policy16Key + app + @"\Resiliency\AddinList", ids, ct).ConfigureAwait(false);

        var list = new List<OfficeAddin>();
        foreach (var id in ids)
        {
            var u = user.GetValueOrDefault(id);
            var m = machine.GetValueOrDefault(id);
            var userLoad = Int(u, LoadBehaviorName);
            var machineLoad = Int(m, LoadBehaviorName);
            if (userLoad is null && machineLoad is null) continue; // left behind by an uninstall
            list.Add(new(app, id, Name(m) ?? Name(u) ?? id, userLoad, machineLoad, OutlookBenchMath.ParseLoadTimes(Bytes(times, id)),
                policy?.Str(id) switch { "0" => AddinPolicy.Blocked, "1" => AddinPolicy.AlwaysOn, _ => AddinPolicy.None },
                KeptOn: kept?.Has(id) == true));
        }
        return list;
    }

    /// <summary>The add-in's own name; null for none, or for a pointer to a text in a DLL ("@addin.dll,-101").</summary>
    private static string? Name(WmiRow? row) => row?.Str("FriendlyName") is { Length: > 0 } n && !n.StartsWith('@') ? n : null;

    private static async Task<OutlookCache?> ReadCacheAsync(IRegistrySource registry, CancellationToken ct)
    {
        const string profiles = Office16Key + @"Outlook\Profiles";
        var outlook = await RowAsync(registry, DataSources.RegistryRoot.CurrentUser, Office16Key + "Outlook", ["DefaultProfile"], ct).ConfigureAwait(false);
        var profile = outlook?.Str("DefaultProfile");
        if (string.IsNullOrEmpty(profile)) return null;

        var sections = await KeysAsync(registry, new(DataSources.RegistryRoot.CurrentUser, profiles + "\\" + profile, [ConfigFlags, SyncMonths, SyncDays],
            SubKeys: true, Binary: true), ct).ConfigureAwait(false);
        var accounts = sections.Values.Where(s => s.Has(ConfigFlags)).ToList();
        if (accounts.Count == 0) return null;

        var cached = accounts.Where(s => (LittleEndian(s, ConfigFlags) & CachePrivateFlag) == CachePrivateFlag).ToList();
        var policy = await RowAsync(registry, DataSources.RegistryRoot.CurrentUser, Policy16Key + @"Outlook\Cached Mode",
            ["Enable", "CachedExchangeMode", "CacheOthersMail", "DownloadSharedFolders", "SyncWindowSetting", "SyncWindowSettingDays"], ct).ConfigureAwait(false);

        var shared = cached.Any(s => (LittleEndian(s, ConfigFlags) & SharedFoldersFlag) != 0);
        // Either policy at 0 keeps other people's mail folders off this PC.
        if (Int(policy, "CacheOthersMail") == 0 || Int(policy, "DownloadSharedFolders") == 0) shared = false;
        var policyMonths = Int(policy, "SyncWindowSetting");
        var policyDays = Int(policy, "SyncWindowSettingDays");
        var fromPolicy = policyMonths is not null || policyDays is not null;
        var set = cached.FirstOrDefault(s => s.Has(SyncMonths));
        return new(Int(policy, "Enable") switch { 0 => false, 1 => true, _ => cached.Count > 0 },
            shared,
            fromPolicy ? policyMonths : LittleEndian(set, SyncMonths),
            fromPolicy ? policyDays : LittleEndian(set, SyncDays),
            HeadersOnly: Int(policy, "CachedExchangeMode") == 1);
    }

    private static async Task<long> ReadLimitAsync(IRegistrySource registry, CancellationToken ct)
    {
        foreach (var root in new[] { Policy16Key, Office16Key })
        {
            var row = await RowAsync(registry, DataSources.RegistryRoot.CurrentUser, root + @"Outlook\PST", ["MaxLargeFileSize"], ct).ConfigureAwait(false);
            if (Int(row, "MaxLargeFileSize") is > 0 and var mb) return (long)mb << 20;
        }
        return DefaultDataFileLimitBytes;
    }

    private static Task<WmiRow?> RowAsync(IRegistrySource registry, DataSources.RegistryRoot root, string key, IReadOnlyList<string> values, CancellationToken ct) =>
        RowAsync(registry, new(root, key, values), ct);

    private static async Task<WmiRow?> RowAsync(IRegistrySource registry, RegistryRead read, CancellationToken ct) =>
        (await registry.ReadAsync(read, ct).ConfigureAwait(false)).Rows is { Count: > 0 } rows ? rows[0] : null;

    private static async Task<Dictionary<string, WmiRow>> KeysAsync(IRegistrySource registry, RegistryRead read, CancellationToken ct)
    {
        var d = new Dictionary<string, WmiRow>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in (await registry.ReadAsync(read, ct).ConfigureAwait(false)).Rows ?? [])
            if (row.Str(RegistryRead.KeyColumn) is { Length: > 0 } name) d.TryAdd(name, row);
        return d;
    }

    private static int? Int(WmiRow? row, string name) => row?.Long(name) is { } v and >= int.MinValue and <= int.MaxValue ? (int)v : null;

    private static byte[]? Bytes(WmiRow? row, string name)
    {
        if (row?.Str(name) is not { Length: > 0 } hex) return null;
        try { return Convert.FromHexString(hex); }
        catch (FormatException) { return null; }
    }

    private static int? LittleEndian(WmiRow? row, string name) =>
        Bytes(row, name) is { Length: >= 4 } b ? System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(b) : null;

    /// <summary>"0.4 s", "2.1 s"; under a tenth of a second reads "under 0.1 s".</summary>
    public static string Seconds(int ms) => ms < 100 ? "under 0.1 s" : (ms / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + " s";
}
