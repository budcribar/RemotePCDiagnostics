using System.Diagnostics;
using EnumerationOptions = System.IO.EnumerationOptions;
using System.Management;
using System.IO;
using System.Runtime.InteropServices;
using System.Xml.Linq;
using Microsoft.Win32;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Projects;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Storage;
using RemotePCDiagnostics.Core.Startup;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// Windows probes and actions for memory suggestions. Per-user changes only (HKCU startup, the user's browser profile),
/// except service start-up type, which the user explicitly clicks and can undo. Nothing here runs without a UI click.
/// </summary>
/// <param name="admin">Makes the changes that need administrator rights (machine-wide startup apps, service start types, hibernation):
/// the Agent, over the admin pipe. Without it those changes fail with what to do (the app never runs as administrator).</param>
/// <param name="machine">Makes the machine-wide changes (HKLM policy values, extension blocklists, the page file, Defender exclusions): the Agent too.</param>
/// <param name="agent">Removes apps for every account, runs uninstallers and changes system tasks (<see cref="AppRemovalAgent"/>): the Agent too.</param>
public sealed partial class WindowsMemorySystem(ILogger? log = null, IAdminSettingsBackend? admin = null, IMachineTweaks? machine = null,
    IElevatedCommandBridge? agent = null) : IMemorySystem
{
    private readonly IAdminSettingsBackend _admin = admin ?? new AgentAdminSettings(null);
    private readonly IMachineTweaks _machine = machine ?? new AgentMachineTweaks(null, log);

    private const string RunKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string Run32Key = @"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    private const string ApprovedKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run";
    private const string ApprovedFolderKey = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder";
    private const string Approved32Key = @"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32";
    private const string UwpStartupKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\SystemAppData";
    private const int SM_DIGITIZER = 94;
    private const int NID_INTEGRATED_PEN = 0x04, NID_EXTERNAL_PEN = 0x08;
    [DllImport("user32.dll")] private static extern int GetSystemMetrics(int nIndex);
    private ILogger? Logger => log; // for helpers that take the logger itself (all partial files)
    private void Log(string m) => log.Info("[memory] " + m);
    private void LogWarn(string m) => log.Warn("[memory] " + m);

    [StructLayout(LayoutKind.Sequential)]
    private struct MEMORYSTATUSEX
    {
        public uint dwLength, dwMemoryLoad;
        public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX m);

    public MemoryReading ReadMemory()
    {
        var m = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
        if (!GlobalMemoryStatusEx(ref m)) throw new InvalidOperationException("GlobalMemoryStatusEx failed");
        return new((long)m.ullTotalPhys, (long)m.ullAvailPhys, (long)(m.ullTotalPageFile - m.ullAvailPageFile), (long)m.ullTotalPageFile);
    }

    private static string LocalAppData => Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

    private static string LocalStatePath(BrowserKind k) => Path.Combine(LocalAppData,
        k == BrowserKind.Chrome ? @"Google\Chrome\User Data\Local State" : @"Microsoft\Edge\User Data\Local State");

    private static readonly string[] SelfNames = [Process.GetCurrentProcess().ProcessName];

    public Task<MemorySnapshot> CaptureAsync(IReadOnlyList<ServiceInfo> services, CancellationToken ct) => CaptureAsync(services, null, ct);

    public async Task<MemorySnapshot> CaptureAsync(IReadOnlyList<ServiceInfo> services, IProgress<string>? progress, CancellationToken ct)
    {
        progress.ReportStep(1, 4, "Reading memory and running processes…");
        var mem = ReadMemory();

        // Service PIDs (from the service control manager, as the signed-in user), so service-hosting processes are never offered as
        // "Close app" and services get their process memory.
        var svcPid = RunningServicePids();
        var servicePids = svcPid.Values.ToHashSet();

        var procs = Process.GetProcesses();
        var byPid = new Dictionary<int, long>();
        var groups = new Dictionary<string, (int n, long bytes, bool win, bool svc, DateTime? start)>(StringComparer.OrdinalIgnoreCase);
        foreach (var p in procs)
        {
            try
            {
                if (p.Id <= 4) continue;
                var ws = p.WorkingSet64;
                byPid[p.Id] = ws;
                bool win = false; DateTime? start = null;
                try { win = p.MainWindowHandle != IntPtr.Zero; } catch { }
                try { start = p.StartTime; } catch { }
                var name = p.ProcessName;
                groups.TryGetValue(name, out var g);
                groups[name] = (g.n + 1, g.bytes + ws, g.win || win, g.svc || servicePids.Contains(p.Id),
                    g.start is null ? start : start is null ? g.start : (start < g.start ? start : g.start));
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
            finally { p.Dispose(); }
        }
        var apps = groups.Select(kv => new AppUsage(kv.Key, kv.Value.n, kv.Value.bytes, kv.Value.win && !SelfNames.Contains(kv.Key, StringComparer.OrdinalIgnoreCase), kv.Value.svc,
            kv.Value.start is { } st ? DateTime.Now - st : null)).ToList();

        var pidCounts = svcPid.Values.GroupBy(v => v).ToDictionary(g => g.Key, g => g.Count());
        var svcUsage = services.Where(s => s.IsRunning || s.IsAutomatic).Select(s =>
            svcPid.TryGetValue(s.Name, out var pid) ? new ServiceUsage(s, byPid.TryGetValue(pid, out var b) ? b : null, pidCounts[pid]) : new ServiceUsage(s, null))
            .Select(u => AiVmServices.Is(u.Info.Name) ? u with { UsersCanStart = ReadUsersCanStart(u.Info.Name) } : u).ToList();

        progress.ReportStep(2, 4, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.ProgressBrowsers"));
        var browsers = new List<BrowserInfo>();
        var backgrounds = new List<BrowserBackgroundInfo>();
        foreach (var k in new[] { BrowserKind.Chrome, BrowserKind.Edge })
        {
            var path = LocalStatePath(k);
            if (!File.Exists(path)) continue;
            string? json = null;
            try { json = await File.ReadAllTextAsync(path, ct).ConfigureAwait(false); } catch (IOException ex) { LogWarn($"Read {k} Local State failed: {ex.Message}"); }
            browsers.Add(new(k, true, IsBrowserRunning(k), BrowserPrefs.ReadMemorySaver(json, k), json is not null && BrowserPrefs.EnableMemorySaver(json, k) is not null));
            backgrounds.Add(ReadBrowserBackground(k, json));
        }

        progress.ReportStep(3, 4, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.ProgressPageFile"));
        var (autoPageFile, slots) = await Task.Run(MemoryProbe.Read, ct).ConfigureAwait(false);
        progress.ReportStep(4, 4, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.ProgressStartup"));
        return new(mem, apps, TimeSpan.FromMilliseconds(Environment.TickCount64), ReadFastStartup(), browsers, ReadVisualStudio(), ReadStartup(), svcUsage, ReadDevices(),
            GetTransparency(), autoPageFile, slots, ReadDefaultBrowser(), ReadFeeds(), ReadHibernate(), ReadOfficeStart(), ReadDefaultPrinter(), ReadOfficePrivacy(), ReadExtensions(ct), backgrounds, ReadRemovableApps());
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SYSTEM_POWER_STATUS { public byte ACLineStatus, BatteryFlag, BatteryLifePercent, SystemStatusFlag; public int BatteryLifeTime, BatteryFullLifeTime; }
    [DllImport("kernel32.dll")] private static extern bool GetSystemPowerStatus(out SYSTEM_POWER_STATUS s);

    /// <summary>Hibernation type, custom size, hiberfil.sys size, Fast Startup and whether the PC has a battery. Null = couldn't read.</summary>
    public HibernateInfo? ReadHibernate()
    {
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(Hibernation.PowerKey);
            if (k is null) return null;
            var path = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:", "hiberfil.sys");
            long? bytes = null;
            try { var fi = new FileInfo(path); if (fi.Exists) bytes = fi.Length; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
            var enabled = k.GetValue("HibernateEnabled") is int e ? e != 0 && bytes is > 0 : bytes is > 0;
            bool? battery = null;
            try { if (GetSystemPowerStatus(out var ps)) battery = ps.BatteryFlag switch { 128 => false, 255 => null, _ => true }; } catch (Exception ex) { Log("power status: " + ex.Message); }
            return new(enabled, Hibernation.IsReduced(k.GetValue("HiberFileType") as int?, bytes, ReadMemory().TotalBytes),
                Hibernation.IsCustomSize(k.GetValue("HiberFileSizePercent") as int?), bytes, ReadFastStartup(), battery);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { LogWarn("Hibernation read failed: " + ex.Message); return null; }
    }

    public IReadOnlyDictionary<string, int?>? ReadHibernateValues()
    {
        using var k = Registry.LocalMachine.OpenSubKey(Hibernation.PowerKey);
        if (k is null) return null;
        return Hibernation.TrackedValues.ToDictionary(n => n, n => k.GetValue(n) as int?);
    }

    /// <summary>Only HiberFileType / HibernateEnabled, after undo's powercfg /h /type full added them.</summary>
    public void DeleteHibernateValue(string name)
    {
        if (!Hibernation.IsTracked(name)) throw new InvalidOperationException($"{name} isn't a hibernation value this app removes.");
        _admin.DeleteHibernateValue(name);
        Log($@"HKLM\{Hibernation.PowerKey}\{name} removed by the Agent (it wasn't there before)");
    }

    /// <summary>The Agent runs System32\powercfg.exe /h /type reduced|full (it needs administrator rights).</summary>
    public async Task<ActionOutcome> SetHibernateTypeAsync(bool reduced, CancellationToken ct)
    {
        try
        {
            await Task.Run(() => _admin.SetHibernateType(reduced), ct).ConfigureAwait(false);
            return new(true, reduced ? "Hibernation file reduced." : "Hibernation file full size.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            LogWarn("powercfg /h /type: " + ex.Message);
            return new(false, ex is InvalidOperationException ? ex.Message : "Couldn't change the hibernation file.");
        }
    }

    private const string PackagesKey = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
    private const string WidgetsPackage = "MicrosoftWindows.Client.WebExperience_";

    /// <summary>Widgets / Search highlights state: registry reads only. Null when it couldn't be read (nothing is offered then).</summary>
    private WindowsFeedsInfo? ReadFeeds()
    {
        try
        {
            bool installed = false;
            using (var pk = Registry.CurrentUser.OpenSubKey(PackagesKey))
                installed = pk?.GetSubKeyNames().Any(n => n.StartsWith(WidgetsPackage, StringComparison.OrdinalIgnoreCase)) == true;
            int? taskbarDa = Registry.GetValue(@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "TaskbarDa", null) as int?;
            return new(Environment.OSVersion.Version.Build, ReadDword(RegistryAllowlist.WidgetsPolicy), installed, taskbarDa,
                ReadDword(RegistryAllowlist.SearchHighlightsPolicy), ReadDword(RegistryAllowlist.SearchHighlightsToggle), ReadUcpdBlocks());
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn("Widgets/Search highlights read failed: " + ex.Message); return null; }
    }

    /// <summary>The User Choice Protection Driver blocks the Widgets policy: its Start value (registry) and whether it's running (service manager).</summary>
    private bool ReadUcpdBlocks()
    {
        int? start = null;
        try
        {
            using var k = Registry.LocalMachine.OpenSubKey(WindowsFeeds.UcpdServiceKey);
            start = k is null ? null : k.GetValue("Start") as int? ?? -1;
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { LogWarn("UCPD Start read failed: " + ex.Message); start = -1; }
        bool? running = null;
        if (start is not null)
        {
            try
            {
                using var sc = new System.ServiceProcess.ServiceController(WindowsFeeds.UcpdService);
                running = sc.Status == System.ServiceProcess.ServiceControllerStatus.Running;
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { LogWarn("UCPD state read failed: " + ex.Message); }
        }
        var blocked = WindowsFeeds.PolicyBlockedByUcpd(start, running);
        if (blocked) Log($"UCPD is {(running == true ? "running" : "enabled")} (Start {start}): the Widgets policy isn't offered");
        return blocked;
    }

    /// <summary>
    /// #23: the installed Office 16.x apps (Word, Excel, PowerPoint) and this account's start screen setting, from the registry only.
    /// An app counts as installed when its App Paths entry points into an Office16 folder, its MSI 16.0 InstallRoot is set, or a
    /// 16.x Click-to-Run product includes it (64- and 32-bit views). Null = couldn't read (nothing is offered then).
    /// </summary>
    private OfficeStartInfo? ReadOfficeStart()
    {
        try
        {
            var apps = new List<OfficeStartApp>();
            foreach (var app in OfficeStartScreen.AppNames)
            {
                if (!IsOffice16AppInstalled(app) || OfficeStartScreen.Setting(app) is not { } setting) continue;
                try { apps.Add(new(app, ReadDword(setting))); }
                catch (Exception ex) when (ex is InvalidOperationException or UnauthorizedAccessException or System.Security.SecurityException or IOException)
                { LogWarn($"{app} start screen setting read failed: {ex.Message}"); } // not a DWORD or unreadable: leave this app alone
            }
            return new(apps);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn("Office start screen read failed: " + ex.Message); return null; }
    }

    /// <summary>
    /// #18: whether Office 16.x (Word, Excel or PowerPoint) is installed, and this account's Office privacy policy values, from the registry only.
    /// DisconnectedState is only read here (it's not on the allowlist). Null = couldn't read or not DWORDs (nothing is offered then).
    /// </summary>
    private OfficePrivacyInfo? ReadOfficePrivacy()
    {
        try
        {
            var installed = OfficeStartScreen.AppNames.Any(IsOffice16AppInstalled);
            if (!installed) return new(false, null, null);
            int? disconnected = null;
            var policyManaged = false;
            foreach (var root in new[] { Registry.LocalMachine, Registry.CurrentUser })
            {
                using var pk = root.OpenSubKey(OfficePrivacy.PolicyKey);
                if (pk is null) continue;
                if (pk.GetValue(OfficePrivacy.Setting.Name) is not null) policyManaged = true;
                if (pk.GetValue(OfficePrivacy.DisconnectedStateName) is { } pv)
                {
                    if (pk.GetValueKind(OfficePrivacy.DisconnectedStateName) != RegistryValueKind.DWord || pv is not int pi) return null;
                    disconnected = pi;
                }
            }
            using (var uk = Registry.CurrentUser.OpenSubKey(OfficePrivacy.UserKey))
                if (disconnected is null && uk?.GetValue(OfficePrivacy.DisconnectedStateName) is { } uv)
                {
                    if (uk.GetValueKind(OfficePrivacy.DisconnectedStateName) != RegistryValueKind.DWord || uv is not int ui) return null;
                    disconnected = ui;
                }
            return new(true, ReadDword(OfficePrivacy.Setting), disconnected, policyManaged);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn("Office privacy read failed: " + ex.Message); return null; }
    }

    /// <summary>
    /// #19: background_mode.enabled from the Local State JSON already read for the memory saver card, the BackgroundModeEnabled policy
    /// (HKLM, else HKCU) and, for Edge, the StartupBoostEnabled policy in HKLM and HKCU. Registry reads only.
    /// </summary>
    private BrowserBackgroundInfo ReadBrowserBackground(BrowserKind kind, string? localState)
    {
        var ok = BrowserBackground.TryReadBackgroundMode(localState, out var pref);
        var policyKey = kind == BrowserKind.Chrome ? @"SOFTWARE\Policies\Google\Chrome" : @"SOFTWARE\Policies\Microsoft\Edge";
        var bgPolicy = PolicyDword(Registry.LocalMachine, policyKey, "BackgroundModeEnabled") ?? PolicyDword(Registry.CurrentUser, policyKey, "BackgroundModeEnabled");
        int? boostLm = null, boostCu = null;
        if (kind == BrowserKind.Edge)
        {
            boostLm = PolicyDword(Registry.LocalMachine, policyKey, "StartupBoostEnabled");
            boostCu = PolicyDword(Registry.CurrentUser, policyKey, "StartupBoostEnabled");
        }
        return new(kind, ok, pref, bgPolicy, boostLm, boostCu);
    }

    /// <summary>A browser policy value (read only). A value that exists but isn't a DWORD, or can't be read, counts as set (-1), so nothing is changed.</summary>
    private int? PolicyDword(RegistryKey root, string key, string name)
    {
        try
        {
            using var k = root.OpenSubKey(key);
            if (k?.GetValue(name) is not { } v) return null;
            return k.GetValueKind(name) == RegistryValueKind.DWord && v is int i ? i : -1;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
        { LogWarn($"Read {key}\\{name} failed: {ex.Message}"); return -1; }
    }

    private static bool IsOffice16AppInstalled(string app)
    {
        foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
            using (var appPath = hklm.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{OfficeStartScreen.Exe(app)}"))
                if (OfficeStartScreen.IsOffice16Path(appPath?.GetValue(null) as string ?? appPath?.GetValue("Path") as string)) return true;
            using (var msi = hklm.OpenSubKey($@"SOFTWARE\Microsoft\Office\16.0\{app}\InstallRoot"))
                if (msi?.GetValue("Path") is string p && p.Length > 0) return true;
            using var c2r = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Office\ClickToRun\Configuration");
            if (c2r is not null && OfficeStartScreen.IsOffice16Version(c2r.GetValue("VersionToReport") as string)
                && OfficeStartScreen.InClickToRun(app, c2r.GetValue("ProductReleaseIds") as string, id => c2r.GetValue(id + ".ExcludedApps") as string))
                return true;
        }
        return false;
    }

    [DllImport("winspool.drv", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "SetDefaultPrinterW")]
    private static extern bool SetDefaultPrinterNative(string pszPrinter);

    /// <summary>
    /// #24: this account's default printer (HKCU ...\Windows NT\CurrentVersion\Windows\Device = "name,winspool,port"), its real port from
    /// HKLM ...\Print\Printers\&lt;name&gt;\Port (the Device value's port is a placeholder like "Ne01:"), LegacyDefaultPrinterMode, and whether
    /// Microsoft Print to PDF is installed. Registry only. Null = couldn't read (nothing is offered then).
    /// </summary>
    public DefaultPrinterInfo? ReadDefaultPrinter()
    {
        try
        {
            using var w = Registry.CurrentUser.OpenSubKey(DefaultPrinter.WindowsKey);
            var name = DefaultPrinter.ParseDevice(w?.GetValue("Device") as string);
            int? mode = null;
            try { mode = ReadDword(RegistryAllowlist.LegacyDefaultPrinterMode); }
            catch (InvalidOperationException ex) { Log("LegacyDefaultPrinterMode: " + ex.Message); return null; } // not a DWORD: leave it alone
            using var printers = Registry.LocalMachine.OpenSubKey(DefaultPrinter.PrintersKey);
            string? port = null;
            if (name is not null && !name.Contains('\\') && printers is not null)
            {
                using var pk = printers.OpenSubKey(name);
                port = pk?.GetValue("Port") as string;
            }
            bool pdf;
            using (var pdfKey = printers?.OpenSubKey(DefaultPrinter.PdfPrinter)) pdf = pdfKey is not null;
            return new(name, port, mode, pdf);
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn("Default printer read failed: " + ex.Message); return null; }
    }

    /// <summary>An installed local printer (HKLM Print\Printers subkey) or a \\server\printer connection (HKCU Printers\Connections). Only safe names.</summary>
    public bool PrinterExists(string name)
    {
        if (!DefaultPrinter.IsSafeName(name)) return false;
        if (DefaultPrinter.IsConnectionName(name))
        {
            using var c = Registry.CurrentUser.OpenSubKey(DefaultPrinter.ConnectionsKey);
            if (c?.GetSubKeyNames().Any(n => n.Equals(DefaultPrinter.ConnectionKeyName(name), StringComparison.OrdinalIgnoreCase)) == true) return true;
        }
        using var p = Registry.LocalMachine.OpenSubKey(DefaultPrinter.PrintersKey);
        return p?.GetSubKeyNames().Any(n => n.Equals(name, StringComparison.OrdinalIgnoreCase)) == true;
    }

    /// <summary>winspool SetDefaultPrinter for this account, only for an installed printer with a safe name (Microsoft Print to PDF, or the journaled previous default).</summary>
    public ActionOutcome SetDefaultPrinter(string name)
    {
        if (!PrinterExists(name)) return new(false, $"\"{name}\" isn't installed on this PC.");
        if (SetDefaultPrinterNative(name)) { Log($"Default printer set to {name}"); return new(true, $"{name} is the default printer."); }
        LogWarn($"SetDefaultPrinter({name}) failed: Win32 error {Marshal.GetLastWin32Error()}");
        return new(false, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.DefaultPrinterDenied"));
    }

    private static string UserDataDir(BrowserKind k) => Path.Combine(LocalAppData, k == BrowserKind.Chrome ? @"Google\Chrome\User Data" : @"Microsoft\Edge\User Data");

    /// <summary>Reads a profile file the browser may have open (it replaces files atomically, so sharing is enough). Null = unreadable.</summary>
    private string? ReadShared(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var r = new StreamReader(fs);
            return r.ReadToEnd();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { LogWarn($"Read {path} failed: {ex.Message}"); return null; }
    }

    private static long FolderBytes(string path)
    {
        long sum = 0;
        foreach (var f in Directory.EnumerateFiles(path, "*", new EnumerationOptions { RecurseSubdirectories = true, IgnoreInaccessible = true }))
            try { sum += new FileInfo(f).Length; } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
        return sum;
    }

    /// <summary>
    /// #22: allowlisted extensions installed in any Chrome / Edge profile of this account (folders with a Preferences file:
    /// Default, Profile 1, …), plus both machine blocklists. File reads only. An extension counts when its
    /// <c>Extensions\&lt;id&gt;\&lt;version&gt;</c> folder exists and, when the profile's (Secure) Preferences lists extensions,
    /// it's registered there too (a leftover folder after an uninstall doesn't count). Null = couldn't read.
    /// </summary>
    private BrowserExtensionsInfo? ReadExtensions(CancellationToken ct)
    {
        try
        {
            var found = new List<FoundExtension>();
            foreach (var k in new[] { BrowserKind.Chrome, BrowserKind.Edge })
            {
                var userData = UserDataDir(k);
                if (!Directory.Exists(userData)) continue;
                var names = BrowserExtensions.ProfileNames(ReadShared(Path.Combine(userData, "Local State")));
                var byId = new Dictionary<string, (List<string> Profiles, long Bytes)>(StringComparer.OrdinalIgnoreCase);
                foreach (var dir in Directory.EnumerateDirectories(userData))
                {
                    ct.ThrowIfCancellationRequested();
                    if (!File.Exists(Path.Combine(dir, "Preferences"))) continue;
                    var known = BrowserExtensions.KnownFor(k).Where(e => HasVersionFolder(Path.Combine(dir, "Extensions", e.Id))).ToList();
                    if (known.Count == 0) continue;
                    var registered = BrowserExtensions.IdsInPreferences(ReadShared(Path.Combine(dir, "Secure Preferences")), ReadShared(Path.Combine(dir, "Preferences")));
                    var folder = Path.GetFileName(dir);
                    foreach (var e in known)
                    {
                        if (registered is not null && !registered.Contains(e.Id)) continue;
                        if (!byId.TryGetValue(e.Id, out var acc)) acc = ([], 0);
                        acc.Profiles.Add(names.GetValueOrDefault(folder, folder));
                        try { acc.Bytes += FolderBytes(Path.Combine(dir, "Extensions", e.Id)); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }
                        byId[e.Id] = acc;
                    }
                }
                found.AddRange(byId.Select(kv => new FoundExtension(k, kv.Key, kv.Value.Profiles, kv.Value.Bytes > 0 ? kv.Value.Bytes : null)));
            }
            return new(found, SafeBlocklist(BrowserKind.Chrome), SafeBlocklist(BrowserKind.Edge));
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn("Browser extensions read failed: " + ex.Message); return null; }
    }

    private static bool HasVersionFolder(string extensionDir)
    {
        try { return Directory.Exists(extensionDir) && Directory.EnumerateDirectories(extensionDir).Any(); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { return false; }
    }

    private IReadOnlyList<BlocklistEntry>? SafeBlocklist(BrowserKind k)
    {
        try { return ReadExtensionBlocklist(k); }
        catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn($"{k} extension blocklist read failed: {ex.Message}"); return null; }
    }

    private static RegistryKey Hklm64() => RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);

    public IReadOnlyList<BlocklistEntry>? ReadExtensionBlocklist(BrowserKind browser)
    {
        using var hklm = Hklm64();
        using var key = hklm.OpenSubKey(BrowserExtensions.BlocklistKey(browser));
        if (key is null) return [];
        return key.GetValueNames().Select(n => new BlocklistEntry(n, key.GetValueKind(n) == RegistryValueKind.String ? key.GetValue(n) as string : null)).ToList();
    }

    /// <summary>Only allowlisted IDs, only as a new numbered value; never overwrites an existing value.</summary>
    public void AddExtensionBlock(BrowserKind browser, string valueName, string extensionId)
    {
        if (BrowserExtensions.Known(browser, extensionId) is null) throw new InvalidOperationException($"{extensionId} isn't an extension this app may block.");
        if (!BrowserExtensions.IsEntryName(valueName)) throw new InvalidOperationException($"'{valueName}' isn't a blocklist entry name.");
        _machine.AddExtensionBlock(browser, valueName, extensionId);
        Log($"{browser} blocklist {valueName} = {extensionId} added by the Agent");
    }

    /// <summary>Deletes the value only while it still holds this allowlisted ID; other entries are never touched or renumbered.</summary>
    public void RemoveExtensionBlock(BrowserKind browser, string valueName, string extensionId)
    {
        if (BrowserExtensions.Known(browser, extensionId) is null) throw new InvalidOperationException($"{extensionId} isn't an extension this app may block.");
        if (!BrowserExtensions.IsEntryName(valueName)) throw new InvalidOperationException($"'{valueName}' isn't a blocklist entry name.");
        _machine.RemoveExtensionBlock(browser, valueName, extensionId);
        Log($"{browser} blocklist {valueName} ({extensionId}) removed by the Agent");
    }

    /// <summary>Only values on <see cref="RegistryAllowlist"/>; the allowlisted entry's own key and name are used, never the caller's.</summary>
    private static RegistrySetting Allowed(RegistrySetting setting) =>
        RegistryAllowlist.Find(setting.Target) ?? throw new InvalidOperationException($"{setting.Target} isn't a registry value this app may change.");

    private static RegistryKey OpenBase(RegistrySetting s) => RegistryKey.OpenBaseKey(
        s.Root == RegistryRoot.LocalMachine ? Microsoft.Win32.RegistryHive.LocalMachine : Microsoft.Win32.RegistryHive.CurrentUser, RegistryView.Registry64);

    public int? ReadDword(RegistrySetting setting)
    {
        var s = Allowed(setting);
        using var root = OpenBase(s);
        using var k = root.OpenSubKey(s.Key);
        if (k?.GetValue(s.Name) is not { } v) return null;
        if (k.GetValueKind(s.Name) != RegistryValueKind.DWord || v is not int i) throw new InvalidOperationException($"{s.Target} isn't a DWORD.");
        return i;
    }

    /// <summary>
    /// Creates the key if needed and writes the value. If the write fails (UCPD, access denied) the keys this call created are deleted again,
    /// deepest first and only while empty, so a refused write leaves nothing behind; if Windows refuses that too, it's logged and the original error is thrown.
    /// </summary>
    public void WriteDword(RegistrySetting setting, int value)
    {
        var s = Allowed(setting);
        if (s.Root == RegistryRoot.LocalMachine) { _machine.WriteDword(s, value); Log($"{s.Target} set to {value} by the Agent"); return; }
        using var root = OpenBase(s);
        var created = RegistryKeyCleanup.TopmostMissing(s.Key, path => KeyExists(root, path));
        var k = root.CreateSubKey(s.Key, writable: true) ?? throw new UnauthorizedAccessException($"Can't open {s.Key}.");
        try
        {
            using (k)
            {
                k.SetValue(s.Name, value, RegistryValueKind.DWord);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            RemoveCreatedKeys(root, s.Root, s.Key, created);
            throw;
        }
        Log($"{s.Target} set to {value}" + (created is null ? "" : $" (created {created})"));
    }

    /// <summary>A key that can't be opened for reading counts as existing (never recorded as created, so never deleted).</summary>
    private static bool KeyExists(RegistryKey root, string key)
    {
        try { using var k = root.OpenSubKey(key); return k is not null; }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return true; }
    }

    /// <summary>After a failed write: deletes the keys this call created, deepest first, only while empty. Logs instead of throwing.</summary>
    private void RemoveCreatedKeys(RegistryKey root, RegistryRoot hive, string key, string? created)
    {
        foreach (var k in RegistryKeyCleanup.DeleteOrder(key, created))
        {
            try { if (!DeleteKeyIfEmpty(root, hive, k)) break; }
            catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException or InvalidOperationException or ArgumentException)
            {
                LogWarn($"Couldn't remove the key {k} created by a refused write: {ex.Message}");
                break;
            }
        }
    }

    public bool RegistryKeyExists(RegistryRoot root, string key)
    {
        using var b = OpenBase(root);
        return KeyExists(b, key);
    }

    public bool DeleteRegistryKeyIfEmpty(RegistryRoot root, string key)
    {
        if (root == RegistryRoot.LocalMachine) return _machine.DeleteKeyIfEmpty(key);
        using var b = OpenBase(root);
        return DeleteKeyIfEmpty(b, root, key);
    }

    /// <summary>Only keys <see cref="RegistryKeyCleanup.IsCleanupKey"/> allows; true = deleted or already gone, false = kept (values or subkeys).</summary>
    private bool DeleteKeyIfEmpty(RegistryKey root, RegistryRoot hive, string key)
    {
        if (!RegistryKeyCleanup.IsCleanupKey(hive, key)) { Log($"{key} isn't a key this app may remove"); return false; }
        var path = RegistryKeyCleanup.Chain(key)[^1];
        using (var k = root.OpenSubKey(path))
        {
            if (k is null) return true;
            if (k.SubKeyCount > 0 || k.ValueCount > 0) return false;
        }
        var cut = path.LastIndexOf('\\');
        using var parent = root.OpenSubKey(path[..cut], writable: true);
        if (parent is null) return true;
        parent.DeleteSubKey(path[(cut + 1)..], throwOnMissingSubKey: false);
        Log($"{(hive == RegistryRoot.LocalMachine ? "HKLM" : "HKCU")}\\{path} removed (empty; created by this app)");
        return true;
    }

    private static RegistryKey OpenBase(RegistryRoot r) => RegistryKey.OpenBaseKey(
        r == RegistryRoot.LocalMachine ? Microsoft.Win32.RegistryHive.LocalMachine : Microsoft.Win32.RegistryHive.CurrentUser, RegistryView.Registry64);

    public void DeleteDword(RegistrySetting setting)
    {
        var s = Allowed(setting);
        if (s.Root == RegistryRoot.LocalMachine) { _machine.DeleteDword(s); Log($"{s.Target} deleted by the Agent"); return; }
        using var root = OpenBase(s);
        using var k = root.OpenSubKey(s.Key, writable: true);
        k?.DeleteValue(s.Name, throwOnMissingValue: false);
        Log($"{s.Target} deleted");
    }

    public Task<bool> RemoveDefenderExclusionsAsync(IReadOnlyList<string> folders, IReadOnlyList<string> processes, CancellationToken ct) =>
        _machine.RemoveDefenderExclusionsAsync(folders, processes, ct);

    // One cache for the whole app: several WindowsMemorySystem instances exist (memory page, benchmarks, --undo-all).
    private static StorageCleanupCache? s_cleanupCache;
    private static readonly AsyncLocal<(WindowsMemorySystem Self, IProgress<string>? Progress)?> s_cleanupCaller = new();
    private static readonly object s_cleanupGate = new();

    public Task<IReadOnlyList<StorageCleanupItem>> ScanStorageCleanupsAsync(bool refresh, CancellationToken ct) => ScanStorageCleanupsAsync(refresh, null, ct);

    public async Task<IReadOnlyList<StorageCleanupItem>> ScanStorageCleanupsAsync(bool refresh, IProgress<string>? progress, CancellationToken ct)
    {
        var cache = GetOrCreateCleanupCache();
        var prior = s_cleanupCaller.Value;
        s_cleanupCaller.Value = (this, progress);
        try { return await cache.GetAsync(refresh, ct).ConfigureAwait(false); }
        finally { s_cleanupCaller.Value = prior; }
    }

    private static StorageCleanupCache GetOrCreateCleanupCache()
    {
        lock (s_cleanupGate)
        {
            return s_cleanupCache ??= new(async c =>
            {
                var caller = s_cleanupCaller.Value;
                var p = caller?.Progress;
                var logger = caller?.Self.Logger;
                var total = StorageCleanupCatalog.All.Count + 3;
                p.ReportStep(1, total, "Finding developer projects…");
                var roots = (await DevProjects.FindAsync(logger, c).ConfigureAwait(false)).Select(r => r.Path).ToList();
                return await Task.Run(() => ScanStorageCleanups(caller?.Self.ReadDevices(), logger, c, roots, p, 1, total), c).ConfigureAwait(false);
            });
        }
    }

    private const string PersonalizeKey = @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize";

    public bool? GetTransparency()
    {
        try { return Registry.GetValue(PersonalizeKey, "EnableTransparency", null) is int v ? v != 0 : null; }
        catch (Exception ex) { LogWarn("Transparency read failed: " + ex.Message); return null; }
    }

    /// <summary>Same value the Settings toggle writes (current user only); Explorer picks it up within a few seconds.</summary>
    public void SetTransparency(bool on) => Registry.SetValue(PersonalizeKey, "EnableTransparency", on ? 1 : 0, RegistryValueKind.DWord);

    /// <summary>The Agent switches the page file to "managed by Windows" (it needs administrator rights).</summary>
    public async Task<ActionOutcome> EnableAutoPageFileAsync(CancellationToken ct)
    {
        var o = await _machine.EnableAutoPageFileAsync(ct).ConfigureAwait(false);
        Log("Enable automatic page file (Agent): " + o.Message);
        return o;
    }

    /// <summary>The custom page file sizes (Win32_PageFileSetting, readable without administrator rights) in <see cref="PageFileSettings"/>'
    /// format, the one the change journal keeps; null when Windows manages the size (no settings).</summary>
    public Task<string?> ReadPageFileSettingsAsync(CancellationToken ct) => Task.Run(() =>
    {
        try
        {
            var rows = new List<PageFileSettings.Size>();
            using var searcher = new ManagementObjectSearcher("SELECT Name, InitialSize, MaximumSize FROM Win32_PageFileSetting");
            using var results = searcher.Get();
            foreach (ManagementBaseObject o in results)
                using (o) rows.Add(new((string)o["Name"], Convert.ToUInt32(o["InitialSize"] ?? 0u), Convert.ToUInt32(o["MaximumSize"] ?? 0u)));
            return rows.Count == 0 ? null : PageFileSettings.Encode(rows);
        }
        catch (Exception ex) when (ex is ManagementException or UnauthorizedAccessException or COMException)
        {
            LogWarn($"Read page file settings: {ex.Message}");
            return null;
        }
    }, ct);

    /// <summary>The Agent puts the saved sizes back (it checks they are page files in the journal's format first).</summary>
    public async Task<ActionOutcome> RestorePageFileAsync(string settings, CancellationToken ct)
    {
        if (PageFileSettings.TryDecode(settings) is null) return new ActionOutcome(false, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.PageFileUnreadable"));
        var o = await _machine.RestorePageFileAsync(settings, ct).ConfigureAwait(false);
        Log("Restore page file (Agent): " + o.Message);
        return o;
    }

    /// <summary>Runs one of this class's fixed PowerShell scripts (never user input) and returns its output.</summary>
    private async Task<(int ExitCode, string Output, string Error)> RunPowerShellAsync(string script, CancellationToken ct, TimeSpan? limit = null)
    {
        var psi = new ProcessStartInfo(RemotePCDiagnostics.Core.Areas.SystemCommandRunner.PowerShell)
        { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in RemotePCDiagnostics.Core.Areas.SystemCommandRunner.PowerShellArgs(script)) psi.ArgumentList.Add(a);

        try
        {
            using var p = Process.Start(psi)!;
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(limit ?? TimeSpan.FromSeconds(30));
            try
            {
                var outTask = p.StandardOutput.ReadToEndAsync(timeout.Token);
                var errTask = p.StandardError.ReadToEndAsync(timeout.Token);
                await p.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
                return (p.ExitCode, await outTask.ConfigureAwait(false), await errTask.ConfigureAwait(false));
            }
            catch (OperationCanceledException)
            {
                try { p.Kill(entireProcessTree: true); } catch { }
                throw;
            }
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or OperationCanceledException or InvalidOperationException)
        {
            LogWarn("PowerShell probe failed: " + ex.Message);
            return (-1, "", ex.Message);
        }
    }

    private bool? ReadFastStartup()
    {
        try { return Registry.GetValue(@"HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\Session Manager\Power", "HiberbootEnabled", null) is int v ? v == 1 : null; }
        catch (Exception ex) { LogWarn("Fast Startup read failed: " + ex.Message); return null; }
    }

    private VisualStudioInfo? ReadVisualStudio()
    {
        try
        {
            var exts = new List<VsExtension>();
            var root = Path.Combine(LocalAppData, @"Microsoft\VisualStudio");
            var liveShare = false;
            if (Directory.Exists(root))
                foreach (var inst in Directory.EnumerateDirectories(root))
                {
                    var extDir = Path.Combine(inst, "Extensions");
                    if (!Directory.Exists(extDir)) continue;
                    foreach (var manifest in Directory.EnumerateFiles(extDir, "extension.vsixmanifest", SearchOption.AllDirectories))
                    {
                        var dir = Path.GetDirectoryName(manifest)!;
                        var name = ManifestName(manifest) ?? Path.GetFileName(dir);
                        if (name.Contains("Live Share", StringComparison.OrdinalIgnoreCase)) liveShare = true;
                        long size = 0;
                        try { size = Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories).Sum(f => new FileInfo(f).Length); } catch (IOException) { }
                        exts.Add(new(name, size));
                    }
                }
            foreach (var pf in new[] { Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86) })
            {
                var vsRoot = Path.Combine(pf, "Microsoft Visual Studio");
                if (!Directory.Exists(vsRoot)) continue;
                foreach (var ide in Directory.EnumerateDirectories(vsRoot, "IDE", new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 4, IgnoreInaccessible = true }))
                    if (Directory.Exists(Path.Combine(ide, @"Extensions\Microsoft\LiveShare"))) liveShare = true;
            }
            var deduped = exts
                .GroupBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                .Select(g => g.OrderByDescending(x => x.SizeBytes).First())
                .ToList();
            return new(liveShare, deduped);
        }
        catch (Exception ex) { LogWarn("Visual Studio probe failed: " + ex.Message); return null; }
    }

    private static string? ManifestName(string path)
    {
        try { return XDocument.Load(path).Descendants().FirstOrDefault(e => e.Name.LocalName == "DisplayName")?.Value.Trim(); }
        catch (Exception) { return null; }
    }

    public int? ReadEnabledStartupCount() => ReadStartup()?.Count(e => e.Enabled);

    private List<StartupEntry>? ReadStartup()
    {
        var list = new List<StartupEntry>();
        try
        {
            using (var run = Registry.CurrentUser.OpenSubKey(RunKey))
                if (run is not null)
                    foreach (var n in run.GetValueNames())
                        if (run.GetValue(n) is string cmd)
                            list.Add(new(n, cmd, StartupParsing.IsEnabled(GetStartupApproved(n)), StartupScope.CurrentUser));

            using (var runLm = Registry.LocalMachine.OpenSubKey(RunKey))
            using (var appLm = Registry.LocalMachine.OpenSubKey(ApprovedKey))
                if (runLm is not null)
                    foreach (var n in runLm.GetValueNames())
                        if (runLm.GetValue(n) is string cmd && !n.Equals("SecurityHealth", StringComparison.OrdinalIgnoreCase))
                            list.Add(new($"hklm:{n}", cmd, StartupParsing.IsEnabled(appLm?.GetValue(n) as byte[]), StartupScope.LocalMachine));

            using (var run32 = Registry.LocalMachine.OpenSubKey(Run32Key))
            using (var app32 = Registry.LocalMachine.OpenSubKey(Approved32Key))
                if (run32 is not null)
                    foreach (var n in run32.GetValueNames())
                        if (run32.GetValue(n) is string cmd)
                            list.Add(new($"hklm32:{n}", cmd, StartupParsing.IsEnabled(app32?.GetValue(n) as byte[]), StartupScope.LocalMachine32));

            using (var uwpRoot = Registry.CurrentUser.OpenSubKey(UwpStartupKey))
                if (uwpRoot is not null)
                    foreach (var pkg in uwpRoot.GetSubKeyNames())
                    {
                        using var pkgKey = uwpRoot.OpenSubKey(pkg);
                        if (pkgKey is null) continue;
                        foreach (var task in pkgKey.GetSubKeyNames())
                        {
                            using var taskKey = pkgKey.OpenSubKey(task);
                            if (taskKey?.GetValue("State") is int state && state is 1 or 2)
                                list.Add(new($"uwp:{pkg}\\{task}", $"{pkg}\\{task}", state == 2, StartupScope.PackagedUwp));
                        }
                    }
        }
        catch (Exception ex) { LogWarn("Startup read failed: " + ex.Message); return null; }
        return list;
    }

    private BrowserKind? ReadDefaultBrowser()
    {
        try
        {
            using var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice");
            var progId = k?.GetValue("ProgId") as string;
            if (progId is not null)
            {
                if (progId.Contains("Chrome", StringComparison.OrdinalIgnoreCase)) return BrowserKind.Chrome;
                if (progId.Contains("MSEdge", StringComparison.OrdinalIgnoreCase)) return BrowserKind.Edge;
            }
        }
        catch (Exception ex) { LogWarn("Default browser read failed: " + ex.Message); }
        return null;
    }

    private DeviceFacts ReadDevices()
    {
        bool? printer = null, bt = null, bio = null, pen = null, crossDevice = null, netPrinter = null, pdfPrinter = null;
        try
        {
            using var p = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Print\Printers");
            if (p is not null)
            {
                var names = p.GetSubKeyNames();
                printer = names.Any(n => !n.Contains("PDF", StringComparison.OrdinalIgnoreCase) && !n.Contains("XPS", StringComparison.OrdinalIgnoreCase)
                    && !n.Contains("OneNote", StringComparison.OrdinalIgnoreCase) && !n.Equals("Fax", StringComparison.OrdinalIgnoreCase));
                pdfPrinter = names.Any(n => n.Contains("Microsoft Print to PDF", StringComparison.OrdinalIgnoreCase) || n.Contains("XPS", StringComparison.OrdinalIgnoreCase));
                netPrinter = names.Any(n =>
                {
                    using var pk = p.OpenSubKey(n);
                    var port = pk?.GetValue("Port") as string ?? "";
                    return port.StartsWith("WSD", StringComparison.OrdinalIgnoreCase) || port.StartsWith("IP_", StringComparison.OrdinalIgnoreCase) || port.StartsWith(@"\\", StringComparison.Ordinal);
                });
            }
            using var b = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices");
            bt = b is not null && b.SubKeyCount > 0;
            using var f = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{53D29EF7-377C-4D14-864B-EB3A85769359}");
            bio = f is not null && f.GetSubKeyNames().Any(n => int.TryParse(n, out _));
            var dig = GetSystemMetrics(SM_DIGITIZER);
            pen = (dig & (NID_INTEGRATED_PEN | NID_EXTERNAL_PEN)) != 0;
            var cdDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "CrossDevice");
            crossDevice = Directory.Exists(cdDir) && Directory.EnumerateDirectories(cdDir).Any();
        }
        catch (Exception ex) { LogWarn("Device probe failed: " + ex.Message); }
        return new(printer, bt, bio, pen, crossDevice, netPrinter, pdfPrinter, ReadClassicOutlook());
    }

    /// <summary>
    /// Classic Outlook (OUTLOOK.EXE) installed, from the registry only: its App Paths entry, an MSI Office Outlook InstallRoot, or a
    /// Click-to-Run product that includes Outlook (64- and 32-bit views). New Outlook (olk.exe) doesn't use the Windows Search index,
    /// so it doesn't count. Null = couldn't read (treated as "may be installed").
    /// </summary>
    private bool? ReadClassicOutlook()
    {
        try
        {
            foreach (var view in new[] { RegistryView.Registry64, RegistryView.Registry32 })
            {
                using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, view);
                using var appPath = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\OUTLOOK.EXE");
                if (appPath is not null) return true;
                foreach (var ver in new[] { "16.0", "15.0", "14.0" })
                {
                    using var msi = hklm.OpenSubKey($@"SOFTWARE\Microsoft\Office\{ver}\Outlook\InstallRoot");
                    if (msi?.GetValue("Path") is string p && p.Length > 0) return true;
                }
                using var c2r = hklm.OpenSubKey(@"SOFTWARE\Microsoft\Office\ClickToRun\Configuration");
                if (c2r is not null && ClassicOutlook.InClickToRun(c2r.GetValue("ProductReleaseIds") as string, id => c2r.GetValue(id + ".ExcludedApps") as string))
                    return true;
            }
            return false;
        }
        catch (Exception ex) { LogWarn("Outlook probe failed: " + ex.Message); return null; }
    }

    /// <summary>
    /// Measures every <see cref="StorageCleanupCatalog"/> category with exactly the rules and folders its cleanup uses, the review-only
    /// Grok worktree estimate (#1a, never deleted here), and %TEMP% (cleaned by the "Clean up temporary files" fix).
    /// </summary>
    public static IReadOnlyList<StorageCleanupItem> ScanStorageCleanups(DeviceFacts? devices = null, ILogger? scanLog = null, CancellationToken ct = default,
        IReadOnlyList<string>? projectRoots = null, IProgress<string>? progress = null, int stepOffset = 0, int totalSteps = 0)
    {
        var roots = StorageRoots.Current();
        var ctx = new StorageScanContext(roots, projectRoots ?? [Path.Combine(roots.UserProfile, "source", "repos")], DateTime.UtcNow, scanLog);
        var total = totalSteps > 0 ? totalSteps : StorageCleanupCatalog.All.Count + 2;
        var items = StorageCleanupCatalog.Scan(ctx, ct, progress, stepOffset, total).ToList();

        // %LOCALAPPDATA%\Temp (>24h): measured only; RemediationKind.CleanTempFiles deletes it.
        progress.ReportStep(total, total, "Measuring temporary files (%TEMP%)…");
        var temp = string.IsNullOrWhiteSpace(roots.LocalAppData) ? null : Path.Combine(roots.LocalAppData, "Temp");
        if (!string.IsNullOrEmpty(temp) && Directory.Exists(temp))
        {
            var tempBytes = StorageCleanupEngine.Measure(StorageTarget.Contents(temp, DateTime.UtcNow.AddHours(-24)), ct).Bytes;
            if (tempBytes > 10L << 20)
                items.Add(new(StorageCleanupCatalog.TempId, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.TempFilesTitle"),
                    global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.TempFilesDescription"),
                    tempBytes, AutoCheckedByDefault: true));
        }
        return items.OrderByDescending(i => i.SizeBytes).ToList();
    }

    /// <summary>Deletes one storage cleanup category (by id only), then forgets the cached scan so the next view measures again.</summary>
    public async Task<StorageCleanResult> CleanStorageAsync(string id, CancellationToken ct)
    {
        try
        {
            if (id == StorageCleanupCatalog.WindowsOldId) return await RemovePreviousWindowsAsync(id, ct).ConfigureAwait(false);
            return await StorageCleaner.CleanAsync(id, Logger, ct).ConfigureAwait(false);
        }
        finally
        {
            StorageCleanupCache? cache;
            lock (s_cleanupGate) cache = s_cleanupCache;
            cache?.Invalidate();
        }
    }

    /// <summary>Windows.old goes through Windows' own Disk Cleanup handler in the Agent (<see cref="PreviousWindowsCleanup"/>), never a file delete.</summary>
    private Task<StorageCleanResult> RemovePreviousWindowsAsync(string id, CancellationToken ct)
    {
        var drive = StorageRoots.Current().SystemDrive ?? "C:\\";
        return PreviousWindowsCleanup.RunAsync(id, Path.Combine(drive, "Windows.old"), _machine, agent,
            handlerPresent: () =>
            {
                try { using var key = Registry.LocalMachine.OpenSubKey(PreviousWindowsCleanup.HandlerKey); return key is not null; }
                catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException) { return true; } // let the Agent try
            },
            freeBytes: () =>
            {
                try { return new DriveInfo(drive).AvailableFreeSpace; }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException) { return null; }
            },
            Logger, ct);
    }

    public async Task<ActionOutcome> CloseAppAsync(string processName, CancellationToken ct)
    {
        var procs = Process.GetProcessesByName(processName);
        try
        {
            var asked = 0;
            foreach (var p in procs) { try { if (p.MainWindowHandle != IntPtr.Zero && p.CloseMainWindow()) asked++; } catch (InvalidOperationException) { } }
            if (asked == 0) return new(false, $"{MemoryText.FriendlyAppName(processName)} has no window to close. Close it yourself, or use Force close.");
            var deadline = DateTime.UtcNow.AddSeconds(8);
            while (DateTime.UtcNow < deadline && procs.Any(p => { try { return !p.HasExited && p.MainWindowHandle != IntPtr.Zero; } catch { return false; } }))
                await Task.Delay(250, ct).ConfigureAwait(false);
            var stillOpen = procs.Count(p => { try { p.Refresh(); return !p.HasExited && p.MainWindowHandle != IntPtr.Zero; } catch { return false; } });
            Log($"Close '{processName}': asked {asked} window(s), {stillOpen} still open");
            return stillOpen == 0
                ? new(true, $"Closed {MemoryText.FriendlyAppName(processName)}.")
                : new(false, $"{MemoryText.FriendlyAppName(processName)} didn't close (it may be asking to save). Check its window, or use Force close.");
        }
        finally { DisposeProcesses(procs); }
    }

    public async Task<ActionOutcome> ForceCloseAppAsync(string processName, CancellationToken ct)
    {
        var procs = Process.GetProcessesByName(processName);
        try
        {
            foreach (var p in procs) { try { p.Kill(entireProcessTree: true); } catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { Log($"Kill {processName}/{p.Id}: {ex.Message}"); } }
            await Task.Delay(500, ct).ConfigureAwait(false);
        }
        finally { DisposeProcesses(procs); }
        var left = Process.GetProcessesByName(processName); var n = left.Length; DisposeProcesses(left);
        return n == 0 ? new(true, $"Ended {MemoryText.FriendlyAppName(processName)}.") : new(false, $"Couldn't end every {MemoryText.FriendlyAppName(processName)} process.");
    }

    private static void DisposeProcesses(Process[] ps) { foreach (var p in ps) p.Dispose(); }

    /// <summary>Each running Windows service's process ID, by service name. Empty when the service control manager can't be read.</summary>
    public static Dictionary<string, int> RunningServicePids()
    {
        var pids = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        if (!OperatingSystem.IsWindows()) return pids;
        var scm = OpenSCManager(null, null, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
        if (scm == IntPtr.Zero) return pids;
        var buffer = IntPtr.Zero;
        try
        {
            uint resume = 0, size = 0;
            while (true)
            {
                var ok = EnumServicesStatusEx(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE, buffer, size, out var needed, out var count, ref resume, null);
                var error = ok ? 0 : Marshal.GetLastWin32Error();
                if (!ok && error != ERROR_MORE_DATA) break;
                var entrySize = Marshal.SizeOf<ENUM_SERVICE_STATUS_PROCESS>();
                for (var i = 0; i < count; i++)
                {
                    var e = Marshal.PtrToStructure<ENUM_SERVICE_STATUS_PROCESS>(buffer + i * entrySize);
                    if (e.ProcessId > 0 && Marshal.PtrToStringUni(e.ServiceName) is { Length: > 0 } name) pids[name] = (int)e.ProcessId;
                }
                if (ok || (count == 0 && needed <= size)) break;
                // The first call (no buffer) only says how much room the list needs; later ones continue from the resume handle.
                if (needed > size)
                {
                    if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
                    size = needed;
                    buffer = Marshal.AllocHGlobal((int)size);
                }
            }
        }
        finally
        {
            if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
            CloseServiceHandle(scm);
        }
        return pids;
    }

    private const uint SC_MANAGER_ENUMERATE_SERVICE = 0x0004, SERVICE_WIN32 = 0x30, SERVICE_ACTIVE = 0x1;
    private const int SC_ENUM_PROCESS_INFO = 0, ERROR_MORE_DATA = 234;

    [StructLayout(LayoutKind.Sequential)]
    private struct ENUM_SERVICE_STATUS_PROCESS
    {
        public IntPtr ServiceName, DisplayName;
        public uint ServiceType, CurrentState, ControlsAccepted, Win32ExitCode, ServiceSpecificExitCode, CheckPoint, WaitHint, ProcessId, ServiceFlags;
    }

    [DllImport("advapi32.dll", EntryPoint = "EnumServicesStatusExW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool EnumServicesStatusEx(IntPtr scManager, int infoLevel, uint serviceType, uint serviceState, IntPtr services, uint bufferSize,
        out uint bytesNeeded, out uint servicesReturned, ref uint resumeHandle, string? groupName);

    private const uint SC_MANAGER_CONNECT = 0x0001, READ_CONTROL = 0x00020000, DACL_SECURITY_INFORMATION = 0x4;
    [DllImport("advapi32.dll", EntryPoint = "OpenSCManagerW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenSCManager(string? machineName, string? databaseName, uint access);
    [DllImport("advapi32.dll", EntryPoint = "OpenServiceW", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr OpenService(IntPtr scManager, string serviceName, uint access);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool QueryServiceObjectSecurity(IntPtr service, uint securityInformation, byte[]? descriptor, uint bufferSize, out uint bytesNeeded);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool CloseServiceHandle(IntPtr handle);

    /// <summary>
    /// #14: whether the service's DACL lets a signed-in, non-admin user start it (so Claude / Codex can start it again after it's set to
    /// Manual). One SCM call (QueryServiceObjectSecurity), no PowerShell. Null = couldn't read.
    /// </summary>
    private bool? ReadUsersCanStart(string serviceName)
    {
        IntPtr scm = IntPtr.Zero, svc = IntPtr.Zero;
        try
        {
            scm = OpenSCManager(null, null, SC_MANAGER_CONNECT);
            if (scm == IntPtr.Zero) return null;
            svc = OpenService(scm, serviceName, READ_CONTROL);
            if (svc == IntPtr.Zero) return null;
            QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, null, 0, out var needed);
            if (needed is 0 or > 64 * 1024) return null;
            var buf = new byte[needed];
            if (!QueryServiceObjectSecurity(svc, DACL_SECURITY_INFORMATION, buf, needed, out _)) return null;
            var r = ServiceSecurity.UsersCanStart(buf);
            Log($"Service '{serviceName}' users can start: {r?.ToString() ?? "unknown"}");
            return r;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { LogWarn($"Service '{serviceName}' security read failed: {ex.Message}"); return null; }
        finally
        {
            if (svc != IntPtr.Zero) CloseServiceHandle(svc);
            if (scm != IntPtr.Zero) CloseServiceHandle(scm);
        }
    }

    public IReadOnlyList<string>? RunningProcessNames()
    {
        var procs = Process.GetProcesses();
        try { return procs.Select(p => { try { return p.ProcessName; } catch (InvalidOperationException) { return ""; } }).Where(n => n.Length > 0).ToList(); }
        finally { DisposeProcesses(procs); }
    }

    public async Task<ActionOutcome> RunCommandAsync(string fileName, IReadOnlyList<string> args, CancellationToken ct)
    {
        if (!MemoryCommandAllowlist.IsAllowed(fileName, args)) return new(false, "Not allowed.");
        var wsl = MemoryCommandAllowlist.IsWslShutdown(fileName, args);
        var psi = new ProcessStartInfo(fileName) { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var a in args) psi.ArgumentList.Add(a);
        try
        {
            using var p = Process.Start(psi)!;
            var output = await p.StandardOutput.ReadToEndAsync(ct).ConfigureAwait(false);
            await p.WaitForExitAsync(ct).ConfigureAwait(false);
            Log($"{fileName} {string.Join(' ', args)} exit={p.ExitCode} out={output.Trim()}");
            if (wsl)
                return p.ExitCode == 0
                    ? new(true, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.WslShutDown"))
                    : new(false, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.WslShutDownFailed"));
            return p.ExitCode == 0 ? new(true, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.BuildServersShutDown")) : new(false, global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Memory.BuildServersShutDownFailed"));
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            Log($"{fileName} not found: {ex.Message}");
            return new(false, wsl ? "WSL (wsl.exe) wasn't found on this PC." : "The .NET SDK (dotnet) wasn't found on this PC.");
        }
    }

    public byte[]? GetStartupApproved(string name)
    {
        if (name.StartsWith("uwp:", StringComparison.OrdinalIgnoreCase))
        {
            using var uwp = Registry.CurrentUser.OpenSubKey(UwpStartupKey + @"\" + name[4..]);
            return uwp?.GetValue("State") is int st ? BitConverter.GetBytes(st) : null;
        }
        if (name.StartsWith("hklm32:", StringComparison.OrdinalIgnoreCase))
        {
            using var k32 = Registry.LocalMachine.OpenSubKey(Approved32Key);
            return k32?.GetValue(name[7..]) as byte[];
        }
        if (name.StartsWith("hklm:", StringComparison.OrdinalIgnoreCase))
        {
            using var klm = Registry.LocalMachine.OpenSubKey(ApprovedKey);
            return klm?.GetValue(name[5..]) as byte[];
        }
        if (StartupFolderName.FileOf(name, StartupFolderName.AllUsers) is { } common)
        {
            using var kf = Registry.LocalMachine.OpenSubKey(ApprovedFolderKey);
            return kf?.GetValue(common) as byte[];
        }
        if (StartupFolderName.FileOf(name, StartupFolderName.User) is { } own)
        {
            using var kf = Registry.CurrentUser.OpenSubKey(ApprovedFolderKey);
            return kf?.GetValue(own) as byte[];
        }
        using var k = Registry.CurrentUser.OpenSubKey(ApprovedKey);
        return k?.GetValue(name) as byte[];
    }

    public void SetStartupApproved(string name, byte[]? value)
    {
        if (name.StartsWith("uwp:", StringComparison.OrdinalIgnoreCase))
        {
            using var uwp = Registry.CurrentUser.OpenSubKey(UwpStartupKey + @"\" + name[4..], writable: true)
                ?? throw new InvalidOperationException("Not a UWP startup task");
            var state = value is null || value.Length == 0 ? 2 : (value.Length == 4 ? BitConverter.ToInt32(value, 0) : (StartupParsing.IsEnabled(value) ? 2 : 1));
            uwp.SetValue("State", state, RegistryValueKind.DWord);
            return;
        }
        // Machine-wide entries are in HKLM, which needs administrator rights: the Agent changes those.
        if (AdminSettingsRules.MachineStartupName(name) is not null)
        {
            _admin.SetStartupApproved(name, value);
            return;
        }
        var file = StartupFolderName.FileOf(name, StartupFolderName.User);
        if (file is not null)
        {
            if (!StartupFolderName.IsSafeFile(file) || !File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Startup), file)))
                throw new InvalidOperationException("Not in this account's Startup folder");
            name = file;
        }
        else
        {
            using var run = Registry.CurrentUser.OpenSubKey(RunKey);
            if (run?.GetValue(name) is null) throw new InvalidOperationException("Not a per-user startup entry");
        }
        using var k = Registry.CurrentUser.CreateSubKey(file is null ? ApprovedKey : ApprovedFolderKey);
        if (value is null) k.DeleteValue(name, throwOnMissingValue: false);
        else k.SetValue(name, value, RegistryValueKind.Binary);
    }

    public bool IsBrowserRunning(BrowserKind kind)
    {
        var ps = Process.GetProcessesByName(BrowserPrefs.ProcessName(kind));
        var any = ps.Length > 0; DisposeProcesses(ps); return any;
    }

    public async Task<ActionOutcome> EndBrowserBackgroundAsync(BrowserKind kind, CancellationToken ct)
    {
        var name = BrowserPrefs.Label(kind);
        int session;
        using (var me = Process.GetCurrentProcess()) session = me.SessionId;
        var all = Process.GetProcessesByName(BrowserPrefs.ProcessName(kind));
        var procs = all.Where(p => { try { return p.SessionId == session; } catch { return false; } }).ToArray(); // never another person's session
        try
        {
            if (procs.Length == 0) return new(true, $"{name} isn't running.");
            if (procs.Any(p => { try { return !p.HasExited && p.MainWindowHandle != IntPtr.Zero; } catch { return true; } }))
                return new(false, $"{name} has a window open, so it was left running.");
            foreach (var p in procs)
                try { p.Kill(entireProcessTree: true); }
                catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { Log($"Kill {kind}/{p.Id}: {ex.Message}"); }
            var deadline = DateTime.UtcNow.AddSeconds(5);
            while (DateTime.UtcNow < deadline && procs.Any(p => { try { return !p.HasExited; } catch { return false; } }))
                await Task.Delay(200, ct).ConfigureAwait(false);
        }
        finally { DisposeProcesses(all); }
        var left = Process.GetProcessesByName(BrowserPrefs.ProcessName(kind));
        var n = left.Count(p => { try { return p.SessionId == session; } catch { return false; } });
        DisposeProcesses(left);
        Log($"End {kind} background processes: {n} left");
        return n == 0 ? new(true, $"Ended {name}'s background processes.") : new(false, $"Couldn't end every {name} background process.");
    }

    public string? ReadBrowserLocalState(BrowserKind kind) { var p = LocalStatePath(kind); return File.Exists(p) ? File.ReadAllText(p) : null; }

    public void WriteBrowserLocalState(BrowserKind kind, string json)
    {
        if (IsBrowserRunning(kind)) throw new InvalidOperationException("Browser is running");
        // The browser's own file: it holds the key to the saved passwords, so it's replaced whole or not at all.
        AtomicFile.WriteAllText(LocalStatePath(kind), json, flushToDisk: true, directWrite: false);
    }

    public void OpenUri(string uri)
    {
        if (!MemoryCommandAllowlist.IsAllowedSettingsUri(uri)) throw new InvalidOperationException("Not allowed");
        if (uri.StartsWith("chrome://", StringComparison.OrdinalIgnoreCase))
        {
            if (ResolveBrowserExe("chrome.exe", @"Google\Chrome\Application\chrome.exe") is { } chrome)
                Process.Start(new ProcessStartInfo(chrome, uri) { UseShellExecute = true })?.Dispose();
            return;
        }
        if (uri.StartsWith("edge://", StringComparison.OrdinalIgnoreCase))
        {
            if (ResolveBrowserExe("msedge.exe", @"Microsoft\Edge\Application\msedge.exe") is { } edge)
                Process.Start(new ProcessStartInfo(edge, uri) { UseShellExecute = true })?.Dispose();
            return;
        }
        Process.Start(new ProcessStartInfo(uri) { UseShellExecute = true })?.Dispose();
    }

    private static string? ResolveBrowserExe(string appPathKey, string relativeSubPath)
    {
        foreach (var root in new[] { Registry.LocalMachine, Registry.CurrentUser })
        {
            using var k = root.OpenSubKey($@"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\{appPathKey}");
            if (k?.GetValue(null) is string p && Path.IsPathRooted(p) && File.Exists(p)) return p;
        }
        foreach (var dir in new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        })
        {
            if (string.IsNullOrEmpty(dir)) continue;
            var candidate = Path.Combine(dir, relativeSubPath);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    private static string ServiceKey(string name) => @"SYSTEM\CurrentControlSet\Services\" + name;

    public string GetServiceStartType(string name)
    {
        using var k = Registry.LocalMachine.OpenSubKey(ServiceKey(name)) ?? throw new InvalidOperationException("Service not found");
        var start = k.GetValue("Start") as int? ?? 3;
        var delayed = k.GetValue("DelayedAutostart") as int? == 1;
        return start switch { 2 => delayed ? "AutomaticDelayed" : "Automatic", 4 => "Disabled", _ => "Manual" };
    }

    public void SetServiceStartType(string name, string startType)
    {
        if (!MemorySuggestionService.StartTypes.Contains(startType)) throw new ArgumentException("Bad start type");
        if (ServiceProtection.IsProtected(name) || ServiceProtection.IsSelfComponent(name)) throw new InvalidOperationException("Protected");
        _admin.SetServiceStartType(name, startType);
        Log($"Service '{name}' start type set to {startType} by the Agent");
    }

    public (bool Known, int? Value) ReadServiceValue(string service, string name)
    {
        if (!name.Equals(ServiceDelayedStart.ValueName, StringComparison.OrdinalIgnoreCase)) return (false, null);
        using var k = Registry.LocalMachine.OpenSubKey(ServiceKey(service));
        if (k is null) return (false, null);
        var v = k.GetValue(ServiceDelayedStart.ValueName);
        if (v is null) return (true, null);
        if (k.GetValueKind(ServiceDelayedStart.ValueName) == RegistryValueKind.DWord && v is int i) return (true, i);
        return (false, null);
    }

    /// <summary>Only DelayedAutostart, only for services this app may change; null deletes it.</summary>
    public void RestoreServiceValue(string service, string name, int? value)
    {
        if (!name.Equals(ServiceDelayedStart.ValueName, StringComparison.OrdinalIgnoreCase)) throw new InvalidOperationException($"{name} isn't a service value this app restores.");
        if (ServiceProtection.IsProtected(service) || ServiceProtection.IsSelfComponent(service)) throw new InvalidOperationException("Protected");
        _admin.RestoreServiceValue(service, name, value);
        var what = value.HasValue ? "set back to " + value.Value : "removed (it wasn't there before)";
        Log($"Service '{service}' {ServiceDelayedStart.ValueName} {what}");
    }
}
