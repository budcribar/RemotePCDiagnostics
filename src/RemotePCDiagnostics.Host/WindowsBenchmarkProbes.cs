using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// Windows measurements for the before/after benchmarks. Only Windows' own programs are started (and closed again);
/// counters use English names (PDH), so they work on any Windows language.
/// </summary>
public sealed class WindowsBenchmarkProbes(SystemCommandRunner commands, ISensorProvider? sensors, ILogger? log = null, DeveloperBuildRunner? devRunner = null,
    ISpeedometerRunner? speedometer = null, IAiTokensBenchmarkRunner? aiTokens = null) : IBenchmarkProbes
{
    private void Log(string m) => log.Info("[benchmark] " + m);

    public Task<IReadOnlyList<AiAcceleratorKind>> DetectAiAcceleratorsAsync(CancellationToken ct) =>
        aiTokens is null
            ? Task.FromResult<IReadOnlyList<AiAcceleratorKind>>([])
            : aiTokens.DetectAsync(ct);

    public Task<AiTokensBenchmarkResult?> RunAiTokensAsync(AiAcceleratorKind target, TimeSpan phaseBudget, CancellationToken ct) =>
        aiTokens is null
            ? Task.FromResult<AiTokensBenchmarkResult?>(null)
            : aiTokens.RunAsync(target, phaseBudget, ct);

    public Task<DeveloperBuildResult?> RunDeveloperCSharpAsync(bool includeAntivirusComparison, IProgress<string>? progress, CancellationToken ct, int? targetDotNetSdkMajor = null, string? buildWorkRoot = null, string? customSolutionPath = null) =>
        devRunner is null
            ? Task.FromResult<DeveloperBuildResult?>(null)
            : devRunner.RunCSharpCleanBuildAsync(new DeveloperBuildOptions(IncludeAntivirusComparison: includeAntivirusComparison, TargetDotNetSdkMajor: targetDotNetSdkMajor, WorkRootOverride: buildWorkRoot, CustomSolutionPath: customSolutionPath), progress, ct).ContinueWith(t => (DeveloperBuildResult?)t.Result, ct, TaskContinuationOptions.ExecuteSynchronously, TaskScheduler.Default);

    // ---- conditions ----
    public BenchmarkConditions ReadConditions()
    {
        var (battery, energySaver) = WindowsPowerPolicyReader.ReadPowerLineStatus(log);
        var powerMode = WindowsPowerPolicyReader.ReadPowerMode(energySaver, log);
        var acMaxPct = WindowsPowerPolicyReader.ReadAcMaxProcessorStatePercent(log);
        bool? dischargingOnAc = battery == false ? ReadDischargingOnAcSnapshot() : null;

        double? cpu = null;
        try
        {
            cpu = sensors?.Read().Readings
                .Where(r => r.SensorType == SensorKind.Temperature && r.HardwareType == HardwareKind.Cpu && r.IsLive)
                .Select(r => r.Value).DefaultIfEmpty().Max();
        }
        catch (Exception ex) { Log("cpu temp: " + ex.Message); }
        return new(
            battery,
            cpu,
            ReadPowerPlan(),
            powerMode,
            PerformanceLimitPercent: null,
            PerformanceLimitPowerSource: null,
            AcMaxProcessorStatePercent: acMaxPct,
            DischargingOnAc: dischargingOnAc);
    }

    public Task<PerformanceLimitSample?> ReadPerformanceLimitAsync(CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        if (!OperatingSystem.IsWindows())
            return Task.FromResult<PerformanceLimitSample?>(null);

        return Task.Run<PerformanceLimitSample?>(() =>
        {
            ct.ThrowIfCancellationRequested();
            var (onBattery, _) = WindowsPowerPolicyReader.ReadPowerLineStatus(log);
            var source = onBattery switch { false => "ac", true => "battery", _ => "unknown" };
            var limit = ReadProcessorPerformanceLimitWindows();
            return limit is { } pct ? new PerformanceLimitSample(pct, source) : null;
        }, ct);
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private int? ReadProcessorPerformanceLimitWindows()
    {
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                BatteryReader.ProcessorPerformanceNamespace,
                BatteryReader.ProcessorPerformanceSql);
            using var results = searcher.Get();
            using var o = results.OfType<System.Management.ManagementObject>().FirstOrDefault();
            if (o is not null && o["PercentPerformanceLimit"] is { } raw)
            {
                var val = Convert.ToInt64(raw, System.Globalization.CultureInfo.InvariantCulture);
                if (val is >= 1 and <= 100) return (int)val;
            }
        }
        catch (Exception ex) { Log("perf limit: " + ex.Message); }
        return null;
    }

    private bool? ReadDischargingOnAcSnapshot()
    {
        if (!OperatingSystem.IsWindows()) return null;
        return ReadDischargingOnAcWindows();
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    private bool? ReadDischargingOnAcWindows()
    {
        try
        {
            using var searcher = new System.Management.ManagementObjectSearcher(
                BatteryReader.WmiNamespace,
                BatteryReader.StatusSql);
            using var results = searcher.Get();
            var sawAny = false;
            foreach (System.Management.ManagementBaseObject o in results)
            {
                using (o)
                {
                    sawAny = true;
                    var online = o["PowerOnline"] is bool po && po;
                    var discharging = o["Discharging"] is bool d && d;
                    long? rate = o["DischargeRate"] is { } r ? Convert.ToInt64(r, System.Globalization.CultureInfo.InvariantCulture) : null;
                    if (online && (discharging || BatteryReader.RateMw(rate) is > 0))
                        return true;
                }
            }
            return sawAny ? false : null;
        }
        catch (Exception ex) { Log("battery discharging snapshot: " + ex.Message); return null; }
    }

    /// <summary>Active power plan name from "powercfg /getactivescheme" ("... (Balanced)").</summary>
    private string? ReadPowerPlan()
    {
        try
        {
            using var p = Process.Start(new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "powercfg.exe"), "/getactivescheme")
                { UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true })!;
            var text = p.StandardOutput.ReadToEnd();
            p.WaitForExit(5000);
            int a = text.IndexOf('('), b = text.LastIndexOf(')');
            return a >= 0 && b > a ? text[(a + 1)..b].Trim() : null;
        }
        catch (Exception ex) { Log("power plan: " + ex.Message); return null; }
    }

    // ---- idle CPU + paging (PDH, English counter names) ----
    private const uint PDH_CSTATUS_VALID_DATA = 0, PDH_CSTATUS_NEW_DATA = 1;

    /// <summary>Both "valid" statuses: NEW_DATA is a valid sample whose raw value changed since the last one.</summary>
    internal static bool IsValidSample(uint status) => status is PDH_CSTATUS_VALID_DATA or PDH_CSTATUS_NEW_DATA;

    [StructLayout(LayoutKind.Explicit)]
    private struct PDH_FMT_COUNTERVALUE { [FieldOffset(0)] public uint CStatus; [FieldOffset(8)] public double doubleValue; }
    private const uint PDH_FMT_DOUBLE = 0x00000200, PDH_FMT_NOCAP100 = 0x00008000;
    [DllImport("pdh.dll", CharSet = CharSet.Unicode)] private static extern uint PdhOpenQuery(string? source, IntPtr user, out IntPtr query);
    [DllImport("pdh.dll", CharSet = CharSet.Unicode, EntryPoint = "PdhAddEnglishCounterW")] private static extern uint PdhAddEnglishCounter(IntPtr query, string path, IntPtr user, out IntPtr counter);
    [DllImport("pdh.dll")] private static extern uint PdhCollectQueryData(IntPtr query);
    [DllImport("pdh.dll")] private static extern uint PdhGetFormattedCounterValue(IntPtr counter, uint format, out uint type, out PDH_FMT_COUNTERVALUE value);
    [DllImport("pdh.dll")] private static extern uint PdhCloseQuery(IntPtr query);

    public async Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct)
    {
        if (PdhOpenQuery(null, IntPtr.Zero, out var q) != 0) throw new InvalidOperationException("PdhOpenQuery failed");
        try
        {
            if (PdhAddEnglishCounter(q, @"\Processor(_Total)\% Processor Time", IntPtr.Zero, out var cpu) != 0) throw new InvalidOperationException("CPU counter unavailable");
            if (PdhAddEnglishCounter(q, @"\Memory\Pages/sec", IntPtr.Zero, out var pages) != 0) throw new InvalidOperationException("Paging counter unavailable");
            PdhCollectQueryData(q); // first sample primes rate counters
            var c = new List<double>(); var p = new List<double>();
            var end = DateTime.UtcNow + duration;
            while (DateTime.UtcNow < end)
            {
                await Task.Delay(1000, ct).ConfigureAwait(false);
                if (PdhCollectQueryData(q) != 0) continue;
                if (PdhGetFormattedCounterValue(cpu, PDH_FMT_DOUBLE, out _, out var cv) == 0 && IsValidSample(cv.CStatus)) c.Add(cv.doubleValue);
                if (PdhGetFormattedCounterValue(pages, PDH_FMT_DOUBLE | PDH_FMT_NOCAP100, out _, out var pv) == 0 && IsValidSample(pv.CStatus)) p.Add(pv.doubleValue);
            }
            Log($"idle: {c.Count} samples cpu={(c.Count > 0 ? c.Average() : double.NaN):0.0}% pages={(p.Count > 0 ? p.Average() : double.NaN):0}/s");
            return c.Count == 0 || p.Count == 0 ? null : new IdleSample(c.Average(), p.Average());
        }
        finally { PdhCloseQuery(q); }
    }

    // ---- program start ----
    public async Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct)
    {
        var path = Path.Combine(Environment.SystemDirectory, program.FileName);
        if (!File.Exists(path)) { Log($"{program.Name}: not found at {path}"); return null; }
        var psi = new ProcessStartInfo(path) { UseShellExecute = false, CreateNoWindow = !program.HasWindow };
        foreach (var a in program.Arguments) psi.ArgumentList.Add(a);
        var sw = Stopwatch.StartNew();
        using var p = Process.Start(psi);
        if (p is null) return null;
        try
        {
            if (program.HasWindow)
            {
                var ready = await Task.Run(() => p.WaitForInputIdle(15_000), ct).ConfigureAwait(false);
                var ms = sw.Elapsed.TotalMilliseconds;
                return ready ? ms : null;
            }
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(20));
            await p.WaitForExitAsync(timeout.Token).ConfigureAwait(false);
            var elapsed = sw.Elapsed.TotalMilliseconds;
            // A command that failed straight away would look like a fast start: only a clean exit counts.
            if (p.ExitCode != 0)
            {
                Log($"program start: {program.Name} exited with {p.ExitCode}; not counted");
                return null;
            }
            return elapsed;
        }
        finally
        {
            // Close what we opened: politely first, then make sure.
            try
            {
                if (!p.HasExited)
                {
                    p.CloseMainWindow();
                    if (!p.WaitForExit(2000)) p.Kill(entireProcessTree: true);
                }
            }
            catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { }
        }
    }

    // ---- disk ----
    public async Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct)
    {
        var test = new DiskSpeedTest(new PhysicalDiskTestFileSystem(log), sensors ?? new NoSensors(), log: log);
        var r = await test.RunAsync(new DiskSpeedOptions
        {
            Duration = duration, RequestedSizeBytes = 256 * DiskSpeedOptions.MB, MaxRandomPhase = TimeSpan.FromSeconds(Math.Max(2, duration.TotalSeconds / 3)),
        }, null, ct).ConfigureAwait(false);
        Log($"disk: outcome={r.Outcome} randomRead={r.RandomReadIops:0} IOPS");
        return r.RandomReadIops;
    }

    private sealed class NoSensors : ISensorProvider
    {
        public RemotePCDiagnostics.Core.ModuleAvailability CheckAvailability() => RemotePCDiagnostics.Core.ModuleAvailability.Unavailable("no sensors");
        public SensorSnapshot Read() => new([], false);
    }

    // ---- boot ----
    // Only an administrator can read the Diagnostics-Performance log, so the Agent reads it (wevtutil qe, the one wevtutil use it allows).
    // Without the Agent nothing is run here: the app never has administrator rights, and the result says to turn on Admin Repair Mode.
    public async Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct)
    {
        if (!commands.HasAdminRights)
            throw new RemotePCDiagnostics.Core.Session.AdminRequiredException(BenchmarkRunner.BootLogUnreadable);
        return await new WindowsEventLog(commands).QueryAsync(BootRecord.Channel, BootRecord.Query, 20, ct).ConfigureAwait(false)
            ?? throw new RemotePCDiagnostics.Core.Session.AdminRequiredException(BenchmarkRunner.BootLogUnreadable);
    }

    // ---- idle resources: memory in use + background processes (sampled several times) ----
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize, cntUsage, th32ProcessID; public IntPtr th32DefaultHeapID; public uint th32ModuleID, cntThreads, th32ParentProcessID;
        public int pcPriClassBase; public uint dwFlags; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string szExeFile;
    }
    private const uint TH32CS_SNAPPROCESS = 0x2;
    [DllImport("kernel32.dll", SetLastError = true)] private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint pid);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool Process32FirstW(IntPtr snapshot, ref PROCESSENTRY32W entry);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool Process32NextW(IntPtr snapshot, ref PROCESSENTRY32W entry);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr handle);

    /// <summary>Every process with its parent (Toolhelp snapshot: no access rights needed, unlike reading each process).</summary>
    private static List<ProcessRow> ReadProcessRows()
    {
        var snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == new IntPtr(-1)) throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            var rows = new List<ProcessRow>();
            var e = new PROCESSENTRY32W { dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>() };
            for (var ok = Process32FirstW(snap, ref e); ok; ok = Process32NextW(snap, ref e))
                rows.Add(new((int)e.th32ProcessID, (int)e.th32ParentProcessID, e.szExeFile ?? ""));
            return rows;
        }
        finally { CloseHandle(snap); }
    }

    public Task<IdleResourceSample?> ReadIdleResourcesAsync(CancellationToken ct)
    {
        double? memUsedMb = null;
        try { memUsedMb = Math.Round(new WindowsMemorySystem(log).ReadMemory().UsedBytes / (double)(1L << 20), 0); } catch (Exception ex) { Log("memUsed: " + ex.Message); }

        int? bgProcs = null;
        try
        {
            var rows = ReadProcessRows();
            bgProcs = BackgroundProcessCount.Count(rows, Environment.ProcessId);
            Log($"bgProcs: {bgProcs} of {rows.Count} running (this app, its child processes and the benchmark's own programs not counted)");
        }
        catch (Exception ex) { Log("bgProcs: " + ex.Message); }

        return Task.FromResult<IdleResourceSample?>(memUsedMb is null && bgProcs is null ? null : new(memUsedMb, bgProcs));
    }

    // ---- disk space & bloatware inventory snapshot ----
    public async Task<SystemResourceSnapshot?> ReadResourceSnapshotAsync(CancellationToken ct)
    {
        var memSys = new WindowsMemorySystem(log);
        double? diskFreeGb = null;
        try
        {
            var root = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
            diskFreeGb = Math.Round(new DriveInfo(root).AvailableFreeSpace / (double)(1L << 30), 1);
        }
        catch (Exception ex) { Log("diskFree: " + ex.Message); }

        int? startupCount = null, autoSvcCount = null, taskCount = null, bloatCount = null;
        try
        {
            ct.ThrowIfCancellationRequested();
            startupCount = memSys.ReadEnabledStartupCount();
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { Log("startupCount: " + ex.Message); }

        try
        {
            var inventory = await InventoryProbe.ReadAsync(commands, ct).ConfigureAwait(false);
            autoSvcCount = inventory.AutoVendorServices;
            taskCount = inventory.ActiveScheduledTasks;
            bloatCount = inventory.InstalledBloatwareApps;
        }
        catch (Exception ex) when (ex is not OperationCanceledException) { Log("inventory script: " + ex.Message); }

        return new(diskFreeGb, startupCount, autoSvcCount, taskCount, bloatCount);
    }

    // ---- Speedometer 3 (headless Chromium over local loopback CDP) ----
    public async Task<SpeedometerResult?> RunSpeedometerAsync(TimeSpan timeout, string? preferredEngine, CancellationToken ct)
    {
        var runner = speedometer ?? new SystemSpeedometerRunner();
        runner.CleanupOrphanedProfiles();
        var browser = SelectChromiumBrowser(preferredEngine);
        if (browser is null)
            return new(null, Note: global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Benchmark.NoChromiumBrowser"));

        var (rootDir, error) = await SpeedometerPackage.EnsureAssetsAsync(
            expectedSha256: SpeedometerPackage.ExpectedSha256,
            ct: ct).ConfigureAwait(false);
        if (rootDir is null)
            return new(null, browser.Engine, browser.DisplayName, browser.Version, Note: error ?? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Host.Benchmark.NoSpeedometerAssets"));

        return await runner.RunAsync(browser, rootDir, timeout, log, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Detects installed Chromium-family browsers RPCD can drive via CDP. When <paramref name="preferredEngine"/> is set
    /// (e.g. matching the Before pass), reuses that exact engine if installed; otherwise prefers the user's Windows default
    /// HTTPS browser when it is Chromium (falling back to Edge → Chrome → Brave → Opera).
    /// </summary>
    private static SpeedometerBrowser? SelectChromiumBrowser(string? preferredEngine)
    {
        var installed = DetectInstalledChromiumBrowsers();
        if (installed.Count == 0) return null;

        var targetEngine = !string.IsNullOrWhiteSpace(preferredEngine) ? preferredEngine : ReadDefaultHttpsEngine();
        if (targetEngine is not null)
        {
            var match = installed.FirstOrDefault(b => b.Engine.Equals(targetEngine, StringComparison.OrdinalIgnoreCase));
            if (match is not null) return match;
        }
        return installed[0];
    }

    private static string? ReadDefaultHttpsEngine()
    {
        try
        {
            using var key = Microsoft.Win32.Registry.CurrentUser.OpenSubKey(
                @"Software\Microsoft\Windows\Shell\Associations\UrlAssociations\https\UserChoice");
            var progId = key?.GetValue("ProgId") as string;
            if (string.IsNullOrWhiteSpace(progId)) return null;
            if (progId.Contains("MSEdge", StringComparison.OrdinalIgnoreCase)) return "edge";
            if (progId.Contains("Chrome", StringComparison.OrdinalIgnoreCase)) return "chrome";
            if (progId.Contains("Brave", StringComparison.OrdinalIgnoreCase)) return "brave";
            if (progId.Contains("Opera", StringComparison.OrdinalIgnoreCase)) return "opera";
        }
        catch { }
        return null;
    }

    private static List<SpeedometerBrowser> DetectInstalledChromiumBrowsers()
    {
        var pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        var pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);

        var candidates = new (string Engine, string Name, string[] Paths)[]
        {
            ("edge", "Microsoft Edge", [
                Path.Combine(pf86, @"Microsoft\Edge\Application\msedge.exe"),
                Path.Combine(pf, @"Microsoft\Edge\Application\msedge.exe"),
            ]),
            ("chrome", "Google Chrome", [
                Path.Combine(pf, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(pf86, @"Google\Chrome\Application\chrome.exe"),
                Path.Combine(local, @"Google\Chrome\Application\chrome.exe"),
            ]),
            ("brave", "Brave", [
                Path.Combine(pf, @"BraveSoftware\Brave-Browser\Application\brave.exe"),
                Path.Combine(pf86, @"BraveSoftware\Brave-Browser\Application\brave.exe"),
                Path.Combine(local, @"BraveSoftware\Brave-Browser\Application\brave.exe"),
            ]),
            ("opera", "Opera", [
                Path.Combine(local, @"Programs\Opera\opera.exe"),
                Path.Combine(pf, @"Opera\opera.exe"),
            ]),
        };

        var result = new List<SpeedometerBrowser>();
        foreach (var (engine, name, paths) in candidates)
        {
            var exe = paths.FirstOrDefault(p => !string.IsNullOrEmpty(p) && File.Exists(p));
            if (exe is null) continue;
            string? ver = null;
            try { ver = FileVersionInfo.GetVersionInfo(exe).ProductVersion?.Split(' ')[0]; } catch { }
            result.Add(new(engine, name, exe, ver));
        }
        return result;
    }
}
