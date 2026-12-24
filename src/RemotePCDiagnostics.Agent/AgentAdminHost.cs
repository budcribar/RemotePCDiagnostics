using System.Diagnostics;
using System.Runtime.InteropServices;
using RemotePCDiagnostics.Agent.Core;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Logging;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

internal static class AgentAdminHost
{
    public const int ExitOk = 0;
    public const int ExitError = 1;
    public const int ExitFatal = 1;

#if DEBUG
    private const string AllowTestParentEnvVar = "RPD_ADMIN_ALLOW_TEST_PARENT";
#endif

    public static async Task<int> RunLauncherModeAsync(AgentArgs args)
    {
        // 1. Elevate if on Windows and not elevated
        if (OperatingSystem.IsWindows() && !Environment.IsPrivilegedProcess && !ElevationService.IsSimulateStandardUser())
        {
            var exe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Agent.exe");
            if (File.Exists(exe))
            {
                var forwarded = (args.ForwardedArgs ?? []).ToList();
                if (!forwarded.Any(a => string.Equals(a, "--launch", StringComparison.OrdinalIgnoreCase)))
                    forwarded.Insert(0, "--launch");

                try
                {
                    var psi = new ProcessStartInfo
                    {
                        FileName = exe,
                        Arguments = WindowsCommandLine.Join(forwarded),
                        UseShellExecute = true,
                        Verb = "runas",
                        WindowStyle = ProcessWindowStyle.Hidden,
                        WorkingDirectory = AppContext.BaseDirectory,
                    };
                    using var proc = Process.Start(psi);
                    if (proc is not null)
                    {
                        await proc.WaitForExitAsync().ConfigureAwait(false);
                        return proc.ExitCode;
                    }
                }
                catch (System.ComponentModel.Win32Exception)
                {
                    // User declined UAC prompt: still open Host un-elevated in Restricted Mode.
                    var fallbackHost = Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Host.exe");
                    if (File.Exists(fallbackHost))
                    {
                        var hostOnlyArgs = (args.ForwardedArgs ?? [])
                            .Where(a => !string.Equals(a, "--launch", StringComparison.OrdinalIgnoreCase))
                            .ToList();
                        var fallbackPsi = new ProcessStartInfo(fallbackHost)
                        {
                            WorkingDirectory = AppContext.BaseDirectory,
                            UseShellExecute = false,
                        };
                        foreach (var a in hostOnlyArgs) fallbackPsi.ArgumentList.Add(a);
                        try { Process.Start(fallbackPsi)?.Dispose(); } catch { }
                    }
                    return ExitOk;
                }
            }
        }

        // 2. Locate RemotePCDiagnostics.Host
        var hostExe = Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Host.exe");
        var hostDll = Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Host.dll");
        var useDotnet = !File.Exists(hostExe) && File.Exists(hostDll);
        if (!File.Exists(hostExe) && !useDotnet)
        {
            await Console.Error.WriteLineAsync($"Could not find RemotePCDiagnostics.Host at '{hostExe}'.");
            return ExitError;
        }

        // 3. Create unique pipe name
        var pipeName = $"rpd-admin-{Guid.NewGuid():N}";
        var log = CreateFileLogger("RemotePCDiagnostics.Agent.Launcher.log");

        // 4. Start elevated background worker hosting AgentControlGrpcRunner
        using var workerCts = new CancellationTokenSource();
        IDisposable? sensorProvider = null;
        Func<CancellationToken, Task<SensorSnapshot?>>? sensorReader = null;
        if (OperatingSystem.IsWindows())
        {
            sensorProvider = CreateWindowsSensorProvider(log, out sensorReader);
        }

        using (sensorProvider)
        {
            // 4. Launch RemotePCDiagnostics.Host first so ExpectedClientPid is bound before the pipe begins listening (F5).
            var hostArgs = new List<string>();
            if (args.ForwardedArgs is not null)
            {
                foreach (var a in args.ForwardedArgs)
                {
                    if (!string.Equals(a, "--launch", StringComparison.OrdinalIgnoreCase))
                        hostArgs.Add(a);
                }
            }
            hostArgs.Add($"{ElevationService.AdminPipeArgPrefix}{pipeName}");

            ProcessStartInfo startInfo;
            if (useDotnet)
            {
                var dotnetExe = Environment.ProcessPath is { Length: > 0 } proc && Path.GetFileNameWithoutExtension(proc).Equals("dotnet", StringComparison.OrdinalIgnoreCase)
                    ? proc
                    : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", OperatingSystem.IsWindows() ? "dotnet.exe" : "dotnet");
                startInfo = new ProcessStartInfo(dotnetExe)
                {
                    WorkingDirectory = AppContext.BaseDirectory,
                    UseShellExecute = false,
                };
                startInfo.ArgumentList.Add(hostDll);
                foreach (var a in hostArgs) startInfo.ArgumentList.Add(a);
            }
            else
            {
                startInfo = new ProcessStartInfo(hostExe)
                {
                    WorkingDirectory = AppContext.BaseDirectory,
                    UseShellExecute = false,
                };
                foreach (var a in hostArgs) startInfo.ArgumentList.Add(a);
            }
            startInfo.EnvironmentVariables[ElevationService.AdminPipeEnvVar] = pipeName;

            Process? hostProcess;
            try
            {
                // The launcher runs elevated (a UAC prompt, or the resume task's highest privileges), but the app never does: on Windows
                // it's started with the signed-in user's own un-elevated token, and admin work goes through this launcher's pipe.
                hostProcess = !OperatingSystem.IsWindows() || !Environment.IsPrivilegedProcess ? Process.Start(startInfo)
                    : useDotnet ? await UnelevatedProcess.StartAsync("dotnet", [hostDll, .. hostArgs], AppContext.BaseDirectory, log).ConfigureAwait(false)
                    : await UnelevatedProcess.StartAsync(hostExe, hostArgs, AppContext.BaseDirectory, log).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                log.Error($"[agent-launcher] Failed to start Host process: {ex.Message}");
                await workerCts.CancelAsync().ConfigureAwait(false);
                return ExitError;
            }

            if (hostProcess is null)
            {
                await workerCts.CancelAsync().ConfigureAwait(false);
                return ExitError;
            }

            using (hostProcess)
            {
                var machineTweaks = OperatingSystem.IsWindows() ? new WindowsMachineTweaks(log) : null;
                StartDevBenchmarkSweep(machineTweaks, log);
                RemotePCDiagnostics.Core.Battery.AgentBatteryDrainPower.RecoverAtStart(log);
                using var awake = OperatingSystem.IsWindows() ? new AwakeCoordinator(log: m => log.Info(m)) : null;
                using var powerEvents = awake is not null ? new AgentPowerEvents(slept => awake.NotifyPowerResume(slept), m => log.Info(m)) : null;
                using var updater = NewUpdater(log, awake);

                var launcher = new SystemProcessLauncher();
                var handlers = AgentControlHandlerFactory.Create(new AgentControlHandlerDependencies
                {
                    StateFolder = ProtectedState.Folder(),
                    AppFolder = AppContext.BaseDirectory,
                    ChangeJournalFactory = () => new FileChangeJournal(FileChangeJournal.DefaultPath(), log),
                    EnrollmentReader = AgentControlGrpcRunner.TryReadEnrollment,
                    UpdateStatusReader = (requestId, _) => Task.FromResult(updater.Current(requestId)),
                    RpcdUpdater = AgentControlGrpcRunner.CreateRpcdUpdater(updater),
                    ModuleHostStarter = AgentControlGrpcRunner.CreateModuleHostStarter(pipeName, new AgentModuleHost(AppContext.BaseDirectory, log)),
                    SensorReader = sensorReader,
                    AwakeCoordinator = awake,
                    MachineSetup = new AgentMachineSetup(log),
                    ProcessLauncher = launcher,
                    AdminSettings = OperatingSystem.IsWindows() ? new WindowsAdminSettings(log) : null,
                    MachineTweaks = machineTweaks,
                    BiosOperations = new AgentBiosOperations(launcher, log: log, gate: BiosInstallGate.Shared),
                    SecurityAuditorWithTimeout = async (onlyIds, timeout, report, token) =>
                    {
                        var runner = SecurityAuditModule.ElevatedRunner(AppContext.BaseDirectory, log);
                        var run = await runner(timeout ?? TimeSpan.FromMinutes(30), onlyIds, token).ConfigureAwait(false);
                        if (!string.IsNullOrWhiteSpace(run.Process.StdOut))
                            report(100, run.Process.StdOut);
                        var ok = !run.Process.TimedOut && run.Process.ExitCode == 0;
                        return (ok, run.ReportCsv ?? string.Empty, ok ? null : (run.Process.StdErr ?? $"Exited with code {run.Process.ExitCode}."));
                    },
                    SelfUpdater = async (channel, relaunchArgs, token) =>
                    {
                        var parsedChannel = Enum.TryParse<AppUpdateChannel>(channel, ignoreCase: true, out var ch) ? ch : AppUpdateChannel.Stable;
                        var r = await AgentSelfUpdater.RunAsync(parsedChannel, relaunchArgs?.ToArray(), log, token).ConfigureAwait(false);
                        return (r.Ok, r.Restarting, r.Error);
                    },
                    Log = log,
                });

                var perSessionInterceptor = AgentControlGrpcRunner.CreateWindowsPolicyInterceptor(
                    new RemotePCDiagnostics.Agent.Grpc.Security.WindowsPipeCallerPolicyOptions
                    {
                        ExpectedClientPid = hostProcess.Id,
                        ExpectedClientExePath = useDotnet ? null : hostExe,
                        RestrictStandardUsers = false,
                    });
                var serverTask = Task.Run(async () =>
                {
                    try
                    {
                        await AgentControlGrpcRunner.RunUntilCancelledAsync(
                            pipeName,
                            handlers,
                            workerCts.Token,
                            interceptor: perSessionInterceptor,
                            pipeSecurityFactory: OperatingSystem.IsWindows()
                                ? () => RemotePCDiagnostics.Agent.Grpc.Security.WindowsPipeSecurity.CreatePipeSecurity()
                                : null,
                            log: line => log.Warn(line)).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) { }
                    catch (Exception ex)
                    {
                        log.Warn($"[agent-launcher] gRPC IPC server ended: {ex.Message}");
                    }
                });

                log.Info($"[agent-launcher] Host started (pid={hostProcess.Id}); monitoring lifetime...");

                // 5. Monitor PID and exit when Host exits
                await hostProcess.WaitForExitAsync().ConfigureAwait(false);
                var exitCode = TryReadExitCode(hostProcess, log);
                log.Info($"[agent-launcher] Host exited with code {exitCode?.ToString() ?? "unknown"}. Stopping background worker...");

                await workerCts.CancelAsync().ConfigureAwait(false);
                try { await serverTask.ConfigureAwait(false); } catch { }

                return exitCode ?? ExitOk;
            }
        }
    }

    /// <summary>
    /// The app's exit code, or null when it can't be read. .NET only reads the exit code of a process whose handle the
    /// <see cref="Process"/> object holds; one found by its id (the un-elevated start) throws instead, which crashed the launcher.
    /// </summary>
    internal static int? TryReadExitCode(Process process, ILogger? log)
    {
        try
        {
            return process.ExitCode;
        }
        catch (Exception ex) when (ex is InvalidOperationException or NotSupportedException or System.ComponentModel.Win32Exception)
        {
            log.Warn($"[agent-launcher] Could not read the app's exit code: {ex.Message}");
            return null;
        }
    }

    public static async Task<int> RunHelperModeAsync(AgentArgs args)
    {
        var parentPid = args.ParentPid;
        var pipeName = args.PipeName ?? "";
        var clientSid = args.ClientSid;

        Process parent;
        try
        {
            parent = Process.GetProcessById(parentPid);
            if (parent.HasExited)
            {
                parent.Dispose();
                return ExitOk;
            }
        }
        catch
        {
            return ExitOk;
        }

        using (parent)
        {
            TryBindKillOnParentCloseJob(parentPid);
            // Power settings a drive self-test changed before this helper (or an earlier one) was ended go back once no drive is testing.
            if (OperatingSystem.IsWindows()) RemotePCDiagnostics.Core.Storage.AgentDriveSelfTestHost.RecoverAtStart();
            // Thermal modes a cooling test changed before this helper (or an earlier one) was ended go back.
            if (OperatingSystem.IsWindows()) RemotePCDiagnostics.Core.Cooling.AgentCoolingModesHost.RecoverAtStart();

            using var cts = new CancellationTokenSource();
            _ = WatchParentExitAsync(parent, cts);

#if DEBUG
            var allowTestParent = string.Equals(
                Environment.GetEnvironmentVariable(AllowTestParentEnvVar)?.Trim(),
                "1",
                StringComparison.OrdinalIgnoreCase);
            var expectedClientExe = allowTestParent
                ? RemotePCDiagnostics.Agent.Grpc.Transport.PeerIdentity.TryGetProcessExePath((uint)parentPid)
                : Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Host.exe");
#else
            var expectedClientExe = Path.Combine(AppContext.BaseDirectory, "RemotePCDiagnostics.Host.exe");
#endif

            var log = CreateFileLogger("RemotePCDiagnostics.Agent.Admin.log");
            IDisposable? sensorProvider = null;
            Func<CancellationToken, Task<SensorSnapshot?>>? sensorReader = null;
            if (OperatingSystem.IsWindows())
            {
                sensorProvider = CreateWindowsSensorProvider(log, out sensorReader);
            }

            using (sensorProvider)
            {
                try
                {
                    var machineTweaks = OperatingSystem.IsWindows() ? new WindowsMachineTweaks(log) : null;
                    StartDevBenchmarkSweep(machineTweaks, log);
                    RemotePCDiagnostics.Core.Battery.AgentBatteryDrainPower.RecoverAtStart(log);
                    using var awake = OperatingSystem.IsWindows() ? new AwakeCoordinator(log: m => log.Info(m)) : null;
                    using var powerEvents = awake is not null ? new AgentPowerEvents(slept => awake.NotifyPowerResume(slept), m => log.Info(m)) : null;
                    using var updater = NewUpdater(log, awake);
                    var launcher = new SystemProcessLauncher();
                    var handlers = AgentControlHandlerFactory.Create(new AgentControlHandlerDependencies
                    {
                        StateFolder = ProtectedState.Folder(),
                        AppFolder = AppContext.BaseDirectory,
                        ChangeJournalFactory = () => new FileChangeJournal(FileChangeJournal.DefaultPath(), log),
                        EnrollmentReader = AgentControlGrpcRunner.TryReadEnrollment,
                        UpdateStatusReader = (requestId, _) => Task.FromResult(updater.Current(requestId)),
                        RpcdUpdater = AgentControlGrpcRunner.CreateRpcdUpdater(updater),
                        ModuleHostStarter = AgentControlGrpcRunner.CreateModuleHostStarter(pipeName, new AgentModuleHost(AppContext.BaseDirectory, log), clientSid),
                        SensorReader = sensorReader,
                        AwakeCoordinator = awake,
                        MachineSetup = new AgentMachineSetup(log),
                        ProcessLauncher = launcher,
                        AdminSettings = OperatingSystem.IsWindows() ? new WindowsAdminSettings(log) : null,
                        MachineTweaks = machineTweaks,
                        BiosOperations = new AgentBiosOperations(launcher, log: log, gate: BiosInstallGate.Shared),
                        SecurityAuditorWithTimeout = async (onlyIds, timeout, report, token) =>
                    {
                        var runner = SecurityAuditModule.ElevatedRunner(AppContext.BaseDirectory, log);
                        var run = await runner(timeout ?? TimeSpan.FromMinutes(30), onlyIds, token).ConfigureAwait(false);
                        if (!string.IsNullOrWhiteSpace(run.Process.StdOut))
                            report(100, run.Process.StdOut);
                        var ok = !run.Process.TimedOut && run.Process.ExitCode == 0;
                        return (ok, run.ReportCsv ?? string.Empty, ok ? null : (run.Process.StdErr ?? $"Exited with code {run.Process.ExitCode}."));
                    },
                        SelfUpdater = async (channel, relaunchArgs, token) =>
                        {
                            var parsedChannel = Enum.TryParse<AppUpdateChannel>(channel, ignoreCase: true, out var ch) ? ch : AppUpdateChannel.Stable;
                        var r = await AgentSelfUpdater.RunAsync(parsedChannel, relaunchArgs?.ToArray(), log, token).ConfigureAwait(false);
                            return (r.Ok, r.Restarting, r.Error);
                        },
                        Log = log,
                    });

                    var helperInterceptor = AgentControlGrpcRunner.CreateWindowsPolicyInterceptor(
                        new RemotePCDiagnostics.Agent.Grpc.Security.WindowsPipeCallerPolicyOptions
                        {
                            ExpectedClientPid = parentPid,
                            ExpectedClientExePath = expectedClientExe,
                            RestrictStandardUsers = false,
                        });
                    await AgentControlGrpcRunner.RunUntilCancelledAsync(
                        pipeName,
                        handlers,
                        cts.Token,
                        interceptor: helperInterceptor,
                        pipeSecurityFactory: OperatingSystem.IsWindows()
                            ? () => RemotePCDiagnostics.Agent.Grpc.Security.WindowsPipeSecurity.CreatePipeSecurity(allowedClientSid: clientSid)
                            : null,
                        onClientDisconnected: () => _ = Task.Run(() =>
                        {
                            try { cts.Cancel(); } catch (ObjectDisposedException) { }
                        }),
                        log: line => log.Warn(line)).ConfigureAwait(false);
                    return ExitOk;
                }
                catch (OperationCanceledException)
                {
                    return ExitOk;
                }
                catch (Exception ex)
                {
                    log.Error($"[admin-helper] Fatal error: {ex}");
                    return ExitFatal;
                }
            }
        }
    }

    private static RpcdRemoteUpdater NewUpdater(ILogger log, AwakeCoordinator? awake = null) => new(
        AgentPaths.GetUpdateInstalledVersion,
        () => RpcdRemoteUpdater.RelaunchForActiveSession(AgentPaths.TryLoadConfig(out _)?.Server),
        message => log.Info(message),
        configuredServer: () => AgentPaths.TryLoadConfig(out _)?.Server,
        awake: awake);

    private static void StartDevBenchmarkSweep(IMachineTweaks? tweaks, ILogger log)
    {
        if (!OperatingSystem.IsWindows()) return;
        _ = Task.Run(async () =>
        {
            try
            {
                var cleaned = await new WindowsDevDriveManager(log).SweepLeftoversAsync(tweaks, CancellationToken.None).ConfigureAwait(false);
                if (cleaned > 0)
                    log.Info($"[devdrive] Startup sweep cleaned {cleaned} leftover developer benchmark artifact(s).");
            }
            catch (Exception ex)
            {
                log.Warn($"[devdrive] Startup sweep failed: {ex.Message}");
            }
        });
    }

    private sealed class LazySensorProvider : IDisposable
    {
        private readonly ILogger _log;
        private readonly Lazy<LhmSensorProvider> _lazy;

        public LazySensorProvider(ILogger log)
        {
            _log = log;
            _lazy = new Lazy<LhmSensorProvider>(() =>
            {
                var sw = Stopwatch.StartNew();
                // Fans: the Lenovo IdeaPad EC reader, then HP's BIOS gaming fan speeds (Omen and Victus; silent on other PCs).
                IEcFanSource ecFan = OperatingSystem.IsWindows() && RemotePCDiagnostics.Core.Cooling.PcMaker.Read() == RemotePCDiagnostics.Core.Cooling.PcMaker.Hp
                    ? new FirstFanSource(LenovoEcFanSource.Create(_log), new HpGamingFanSource(new RemotePCDiagnostics.Core.Cooling.WindowsHpBiosCalls(), _log))
                    : LenovoEcFanSource.Create(_log);
                // The Agent is elevated, so it reads drive temperatures (reliability counters) from WMI itself.
                var drives = new WmiDriveTemperatureSource(new RemotePCDiagnostics.Core.DataSources.SystemWmiSource(_log));
                var provider = new LhmSensorProvider(ecFan, logger: _log, driveTemperatures: drives,
                    useLibreHardwareMonitor: LhmSensorProvider.AgentUsesLhm(System.Runtime.InteropServices.RuntimeInformation.ProcessArchitecture));
                _log.Info($"[lazy-sensors] Hardware sensor provider initialized in {sw.ElapsedMilliseconds} ms");
                return provider;
            }, LazyThreadSafetyMode.ExecutionAndPublication);
        }

        public void PrewarmInBackground()
        {
            _ = Task.Run(() =>
            {
                try
                {
                    _ = _lazy.Value;
                }
                catch (Exception ex)
                {
                    _log.Warn($"[lazy-sensors] Background sensor prewarm failed: {ex.Message}");
                }
            });
        }

        public async Task<SensorSnapshot?> ReadAsync(CancellationToken ct)
        {
            var provider = await Task.Run(() => _lazy.Value, ct).ConfigureAwait(false);
            return provider.Read();
        }

        public void Dispose()
        {
            if (_lazy.IsValueCreated)
            {
                try { _lazy.Value.Dispose(); } catch { }
            }
        }
    }

    [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
    internal static IDisposable? CreateWindowsSensorProvider(ILogger log, out Func<CancellationToken, Task<SensorSnapshot?>>? reader)
    {
        var lazyProvider = new LazySensorProvider(log);
        lazyProvider.PrewarmInBackground();
        reader = ct => lazyProvider.ReadAsync(ct);
        return lazyProvider;
    }

    private static ILogger CreateFileLogger(string fileName)
    {
        var logPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "RemotePCDiagnostics",
            "logs",
            fileName);
        var fileLog = new RollingFileLog(logPath);
        var loggerFactory = AppLoggerFactory.From(line =>
            fileLog.Write($"{DateTimeOffset.Now:O} [pid={Environment.ProcessId}] {line}"));
        return loggerFactory.CreateLogger(typeof(AgentAdminHost).FullName!);
    }

    private static async Task WatchParentExitAsync(Process parent, CancellationTokenSource cts)
    {
        try
        {
            await parent.WaitForExitAsync(cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch
        {
            // Fall through to cancel session if parent handle becomes invalid.
        }

        try { await cts.CancelAsync().ConfigureAwait(false); } catch { }

        // Ensure helper never lingers even if an external system repair tool is mid-execution when Host terminates.
        await Task.Delay(TimeSpan.FromSeconds(2), CancellationToken.None).ConfigureAwait(false);
        Environment.Exit(ExitOk);
    }

    private static void TryBindKillOnParentCloseJob(int parentPid)
    {
        if (!OperatingSystem.IsWindows())
            return;

        var hParent = OpenProcess(PROCESS_DUP_HANDLE, false, (uint)parentPid);
        if (hParent == IntPtr.Zero)
            return;

        try
        {
            var hJob = CreateJobObjectW(IntPtr.Zero, null);
            if (hJob == IntPtr.Zero)
                return;

            try
            {
                var info = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION
                {
                    BasicLimitInformation = new JOBOBJECT_BASIC_LIMIT_INFORMATION
                    {
                        // BREAKAWAY_OK lets AgentSelfUpdater start Setup outside this job (JobBreakawayProcess). Setup closes
                        // the Host, which closes this job, and a Setup still in it would be ended before it installs anything.
                        // Other children (repair tools) are started normally, so they stay in the job and end with the Host.
                        LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_BREAKAWAY_OK,
                    },
                };

                if (!SetInformationJobObject(
                        hJob,
                        JobObjectExtendedLimitInformation,
                        ref info,
                        (uint)Marshal.SizeOf<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()))
                {
                    return;
                }

                if (!DuplicateHandle(
                        GetCurrentProcess(),
                        hJob,
                        hParent,
                        out _,
                        0,
                        false,
                        DUPLICATE_SAME_ACCESS))
                {
                    return;
                }

                AssignProcessToJobObject(hJob, GetCurrentProcess());
            }
            finally
            {
                CloseHandle(hJob);
            }
        }
        catch
        {
            // Parent WatchParentExitAsync + pipe EOF still enforce helper lifetime if job objects are restricted.
        }
        finally
        {
            CloseHandle(hParent);
        }
    }

    private const uint PROCESS_DUP_HANDLE = 0x0040;
    private const uint DUPLICATE_SAME_ACCESS = 0x00000002;
    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000;
    private const uint JOB_OBJECT_LIMIT_BREAKAWAY_OK = 0x00000800;
    private const int JobObjectExtendedLimitInformation = 9;

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit;
        public long PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize;
        public UIntPtr MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS
    {
        public ulong ReadOperationCount;
        public ulong WriteOperationCount;
        public ulong OtherOperationCount;
        public ulong ReadTransferCount;
        public ulong WriteTransferCount;
        public ulong OtherTransferCount;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit;
        public UIntPtr JobMemoryLimit;
        public UIntPtr PeakProcessMemoryUsed;
        public UIntPtr PeakJobMemoryUsed;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateJobObjectW(IntPtr lpJobAttributes, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool SetInformationJobObject(
        IntPtr hJob,
        int JobObjectInfoClass,
        ref JOBOBJECT_EXTENDED_LIMIT_INFORMATION lpJobObjectInfo,
        uint cbJobObjectInfoLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool AssignProcessToJobObject(IntPtr hJob, IntPtr hProcess);

    [DllImport("kernel32.dll")]
    private static extern IntPtr GetCurrentProcess();

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DuplicateHandle(
        IntPtr hSourceProcessHandle,
        IntPtr hSourceHandle,
        IntPtr hTargetProcessHandle,
        out IntPtr lpTargetHandle,
        uint dwDesiredAccess,
        bool bInheritHandle,
        uint dwOptions);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr hObject);
}
