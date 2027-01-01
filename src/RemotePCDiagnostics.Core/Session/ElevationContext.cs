using System.ComponentModel;
using System.Diagnostics;
using System.Security.Principal;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Plugins;

namespace RemotePCDiagnostics.Core.Session;

public sealed record ElevationResult(
    bool Success,
    bool Cancelled,
    string Message);

public sealed record AdminHelperStartRequest(
    string HelperExecutablePath,
    string PipeName,
    int ParentPid,
    string? ClientSid);

/// <summary>
/// Tracks whether <c>RemotePCDiagnostics.Host</c> launched elevated or in Microsoft Store <c>asInvoker</c> standard-user mode,
/// and manages the on-demand <c>RemotePCDiagnostics.Agent</c> Named-Pipe elevated repair helper. The app itself never relaunches as
/// administrator: admin work goes to the Agent.
/// </summary>
public interface IElevationContext
{
    bool IsProcessElevated { get; }
    bool IsAdminHelperConnected { get; }
    bool HasAdminCapabilities => IsAdminHelperConnected;
    /// <summary>
    /// False in the Microsoft Store edition: it never starts anything with administrator rights (no UAC prompt, no allowElevation in the
    /// package). It only connects to an Agent that was installed separately, so offering "Turn on Admin Repair Mode" there makes no sense.
    /// </summary>
    bool CanStartHelper => true;

    /// <summary>
    /// The Agent does admin work for this app, or its service is running and about to. False hides what needs the Agent, the same way
    /// missing hardware does: no Agent, a stopped one, or one that only answers reads for this Windows account.
    /// </summary>
    bool AgentReady => HasAdminCapabilities;

    /// <summary>The Agent is installed but its service is stopped: the Dashboard says so and offers <see cref="StartAgentAsync"/>.</summary>
    bool AgentStopped => false;

    /// <summary>Starts the stopped Agent service and connects to it. Never shows a permission prompt, in any edition.</summary>
    Task<ElevationResult> StartAgentAsync(CancellationToken ct = default) => Task.FromResult(new ElevationResult(false, false, "The Agent can't be started from here."));

    /// <summary>Publishes a serialized report payload through the connected Agent. Null when disconnected or not enrolled.</summary>
    Task<ShopReportPublishResult?> PublishReportAsync(string payloadJson, CancellationToken ct = default) =>
        Task.FromResult<ShopReportPublishResult?>(null);

    event Action? Changed;

    Task<ElevationResult> EnableAdminModeAsync(CancellationToken ct = default);
}

public sealed class ElevationService : IElevationContext, IElevatedCommandBridge, IAgentDomainReadSource, IDisposable
{
    public const string SimulateStandardUserEnvVar = "RPD_SIMULATE_STANDARD_USER";
    /// <summary>What to do when something needed administrator rights and the Agent wasn't connected (the app never runs as administrator).</summary>
    public static string AdminRepairHint => Localization.CoreText.L("Elevation.AdminRepairHint");
    public const string AdminHelperExeName = "RemotePCDiagnostics.Agent.exe";
    public const string AdminPipeEnvVar = "RPD_ADMIN_PIPE";
    public const string AdminPipeArgPrefix = "--admin-pipe=";
    /// <summary>Well-known local pipe hosted by the persistent Agent service so a user-mode Host launched from the Desktop connects with no UAC prompt.</summary>
    public const string ServiceAdminPipeName = "rpd-agent-service";
    /// <summary>The Linux Agent service's socket (docs/linux.md): root's, in a folder the Agent makes at start; any local user may connect and is checked.</summary>
    public const string LinuxServiceSocketPath = "/run/remotepcdiagnostics/agent.sock";

    /// <summary>The always-on Agent service's pipe on this computer, or null when there is none to try (macOS; Linux without the Agent).</summary>
    public static string? LocalServicePipeName =>
        OperatingSystem.IsWindows() ? ServiceAdminPipeName
        : OperatingSystem.IsLinux() && File.Exists(LinuxServiceSocketPath) ? LinuxServiceSocketPath
        : null;

    /// <summary>True for the Agent service's well-known pipe, whose server must be the service itself (SYSTEM; root on Linux).</summary>
    public static bool IsServicePipe(string? pipeName) =>
        string.Equals(pipeName, ServiceAdminPipeName, StringComparison.OrdinalIgnoreCase)
        || string.Equals(pipeName, LinuxServiceSocketPath, StringComparison.Ordinal);
    private const int ErrorCancelled = 1223; // ERROR_CANCELLED when user declines UAC prompt

    private readonly ISessionContext _session;
    private readonly ILogger? _log;
    private readonly string _baseDirectory;
    private readonly string? _installedAgentExePath;
    private readonly Func<bool> _isProcessElevated;
    private readonly Func<AdminHelperStartRequest, CancellationToken, Task<IElevatedCommandBridge>>? _customConnector;
    private readonly Func<string, TimeSpan, CancellationToken, Task<IElevatedCommandBridge>>? _bridgeConnector;
    private readonly bool _canStartHelper;
    private readonly IAgentService? _agentService;
    private readonly Func<string?> _localServicePipe;
    private readonly SemaphoreSlim _enableGate = new(1, 1);
    private readonly object _stateLock = new();

    private IElevatedCommandBridge? _client;
    private string? _connectedPipeName;
    private Process? _helperProcess;
    private int _disposed;

    public event Action? Changed;

    public ElevationService(
        ISessionContext session,
        ILogger? log = null,
        string? baseDirectory = null,
        Func<bool>? isProcessElevated = null,
        Func<AdminHelperStartRequest, CancellationToken, Task<IElevatedCommandBridge>>? customConnector = null,
        string? initialPipeName = null,
        string? installedAgentExePath = null,
        bool canStartHelper = true,
        IAgentService? agentService = null,
        Func<string, TimeSpan, CancellationToken, Task<IElevatedCommandBridge>>? bridgeConnector = null,
        Func<string?>? localServicePipe = null)
    {
        _session = session ?? throw new ArgumentNullException(nameof(session));
        _canStartHelper = canStartHelper;
        _log = log;
        _baseDirectory = !string.IsNullOrWhiteSpace(baseDirectory) ? baseDirectory : AppContext.BaseDirectory;
        _installedAgentExePath = string.IsNullOrWhiteSpace(installedAgentExePath) ? null : installedAgentExePath;
        _isProcessElevated = isProcessElevated ?? DetectProcessElevated;
        _customConnector = customConnector;
        _bridgeConnector = bridgeConnector;
        _localServicePipe = localServicePipe ?? (() => LocalServicePipeName);
        _agentService = agentService ?? (customConnector is null && bridgeConnector is not null && OperatingSystem.IsWindows() ? new WindowsAgentService() : null);

        var initialPipe = !string.IsNullOrWhiteSpace(initialPipeName)
            ? initialPipeName
            : TryResolveInitialPipeName();
        if (!string.IsNullOrEmpty(initialPipe))
        {
            // Keep trying for the life of the app. A single connect used to stick: once that pipe died, the client
            // stayed disposed and the activity probe never reached the agent until the service was restarted.
            _ = KeepInitialPipeAsync(initialPipe, quiet: false);
        }
        else if (_session.Admin)
        {
            _ = Task.Run(async () =>
            {
                try
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
                    await EnableAdminModeAsync(cts.Token).ConfigureAwait(false);
                }
                catch (Exception ex)
                {
                    _log?.Warn($"[elevation] Auto-start admin helper failed: {ex.Message}");
                }
            });
        }
        else if (_customConnector is null && _bridgeConnector is not null && _localServicePipe() is { } servicePipe)
        {
            // Launched locally (e.g. Desktop icon): connect silently to the persistent Agent service pipe if it is running (zero UAC).
            _ = KeepInitialPipeAsync(servicePipe, quiet: true);
        }
    }

    /// <summary>
    /// Resolves the Agent executable for Admin Repair Mode: prefers a side-by-side copy next to the Host (Setup edition),
    /// then falls back to the standalone Agent MSI install folder so Store MSIX users who install the Agent MSI can elevate cleanly.
    /// </summary>
    public static string ResolveHelperExePath(string baseDirectory, string? installedAgentExePath = null)
    {
        var localExe = Path.Combine(baseDirectory, AdminHelperExeName);
        if (File.Exists(localExe))
            return localExe;
        if (!OperatingSystem.IsWindows())
        {
            var noExt = Path.Combine(baseDirectory, "RemotePCDiagnostics.Agent");
            if (File.Exists(noExt))
                return noExt;
        }
        return FindInstalledAgentExe(installedAgentExePath) ?? localExe;
    }

    /// <summary>
    /// The Agent.exe of a separately installed Agent MSI (Program Files\RemotePCDiagnosticsAgent), or null when none is installed.
    /// </summary>
    public static string? FindInstalledAgentExe(string? installedAgentExePath = null)
    {
        var installed = !string.IsNullOrWhiteSpace(installedAgentExePath)
            ? installedAgentExePath
            : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "RemotePCDiagnosticsAgent", AdminHelperExeName);
        return !string.IsNullOrWhiteSpace(installed) && File.Exists(installed) ? installed : null;
    }

    public bool IsProcessElevated => _isProcessElevated();

    /// <summary>
    /// True when Admin Repair Mode can start an elevated Agent, which shows a UAC prompt: the Setup edition. Never the Store edition: it
    /// only connects to an Agent that is running, or starts the stopped service without a prompt (<see cref="StartAgentAsync"/>).
    /// </summary>
    public bool CanStartHelper => _canStartHelper;

    public bool AgentReady => HasAdminCapabilities || (!IsAdminHelperConnected && _agentService?.State == AgentServiceState.Running);

    public bool AgentStopped => !HasAdminCapabilities && _agentService?.State == AgentServiceState.Stopped;

    /// <summary>How long a started Agent service may take to answer on its pipe.</summary>
    internal static TimeSpan ServiceStartTimeout { get; set; } = TimeSpan.FromSeconds(20);

    /// <summary>What to do when the stopped Agent service didn't start or didn't answer.</summary>
    public const string AgentDidNotStart = "The Agent didn't start. Restart this PC, or start \"Remote PC Diagnostics Agent\" in Windows Services.";

    public async Task<ElevationResult> StartAgentAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        await _enableGate.WaitAsync(ct).ConfigureAwait(false);
        try { return await StartAgentServiceAsync(ct).ConfigureAwait(false); }
        finally { try { _enableGate.Release(); } catch (ObjectDisposedException) { } }
    }

    /// <summary>Starts the stopped service as the signed-in user and waits for its pipe. Call with the gate held.</summary>
    private async Task<ElevationResult> StartAgentServiceAsync(CancellationToken ct)
    {
        if (HasAdminCapabilities) return new ElevationResult(true, false, "The Agent is running.");
        if (_agentService is not { State: AgentServiceState.Stopped } service)
            return new ElevationResult(false, false, "The Agent service isn't stopped.");
        if (!service.TryStart(out var problem))
        {
            _log?.Warn($"[elevation] The Agent service is stopped and didn't start: {problem}");
            return new ElevationResult(false, false, AgentDidNotStart);
        }
        _log?.Info("[elevation] Started the stopped Agent service.");
        var deadline = Environment.TickCount64 + (long)ServiceStartTimeout.TotalMilliseconds;
        while (_localServicePipe() is { } pipe && Environment.TickCount64 < deadline)
        {
            if (await TryConnectPipeAsync(pipe, TimeSpan.FromMilliseconds(500), ct, logFailure: false).ConfigureAwait(false))
                return HasAdminCapabilities
                    ? new ElevationResult(true, false, "Connected to the Remote PC Diagnostics Agent.")
                    : new ElevationResult(false, false, "The Agent is running, but does repairs only for an administrator.");
            await Task.Delay(250, ct).ConfigureAwait(false);
        }
        return new ElevationResult(false, false, AgentDidNotStart);
    }

    /// <summary>What <see cref="EnableAdminModeAsync"/> answers in the Store edition when no Agent service is running.</summary>
    public const string NoHelperInStoreEdition = "The Remote PC Diagnostics Agent isn't installed on this PC. The Microsoft Store app doesn't use administrator rights on its own.";

    public bool IsAdminHelperConnected
    {
        get
        {
            lock (_stateLock)
                return _client is { IsConnected: true };
        }
    }

    /// <summary>
    /// Connected to an Agent that does admin work for this app. A standard Windows user on the Agent service pipe only gets
    /// reads (sensors, state), so that is reduced functionality, the same as no Agent.
    /// </summary>
    public bool HasAdminCapabilities => IsAdminHelperConnected && !IsRestrictedClient;

    private bool IsRestrictedClient
    {
        get { lock (_stateLock) return _client is { Restricted: true }; }
    }

    bool IElevatedCommandBridge.IsConnected => IsAdminHelperConnected;

    public static bool IsSimulateStandardUser()
    {
        var raw = Environment.GetEnvironmentVariable(SimulateStandardUserEnvVar)?.Trim();
        return string.Equals(raw, "1", StringComparison.OrdinalIgnoreCase)
            || string.Equals(raw, "true", StringComparison.OrdinalIgnoreCase);
    }

    public static bool DetectProcessElevated()
    {
        if (IsSimulateStandardUser())
            return false;

        if (OperatingSystem.IsWindows())
        {
            try
            {
                using var identity = WindowsIdentity.GetCurrent();
                return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
            }
            catch
            {
                // Fall back to runtime privilege probe below.
            }
        }

        return Environment.IsPrivilegedProcess;
    }

    public async Task<ElevationResult> EnableAdminModeAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (HasAdminCapabilities)
            return new ElevationResult(true, false, "Admin Repair Mode is already active.");

        await _enableGate.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            if (HasAdminCapabilities)
                return new ElevationResult(true, false, "Admin Repair Mode is already active.");

            // A standard user's service pipe only reads; fall through to the helper, whose UAC prompt asks for an administrator.
            if (_customConnector is null && _bridgeConnector is not null && _localServicePipe() is { } servicePipe && !IsAdminHelperConnected)
            {
                try
                {
                    if (await TryConnectPipeAsync(servicePipe, TimeSpan.FromMilliseconds(500), ct).ConfigureAwait(false)
                        && HasAdminCapabilities)
                        return new ElevationResult(true, false, "Connected to the Remote PC Diagnostics Agent.");
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
                catch { }
            }

            // A stopped Agent service is started first, which needs no prompt.
            ElevationResult? serviceStart = null;
            if (AgentStopped)
            {
                serviceStart = await StartAgentServiceAsync(ct).ConfigureAwait(false);
                if (serviceStart.Success) return serviceStart;
            }

            // The Store edition stops here: it never starts an Agent.exe with administrator rights, neither the one in its own package
            // nor an installed one.
            if (!_canStartHelper)
                return serviceStart ?? new ElevationResult(false, false,
                    FindInstalledAgentExe(_installedAgentExePath) is null ? NoHelperInStoreEdition : AgentDidNotStart);
            var helperExe = ResolveHelperExePath(_baseDirectory, _installedAgentExePath);

            var pipeName = $"rpd-admin-{Guid.NewGuid():N}";
            var clientSid = TryGetCurrentUserSid();
            var request = new AdminHelperStartRequest(helperExe, pipeName, Environment.ProcessId, clientSid);

            IElevatedCommandBridge client;
            Process? spawned = null;

            if (_customConnector is not null)
            {
                client = await _customConnector(request, ct).ConfigureAwait(false);
            }
            else
            {
                if (!File.Exists(helperExe))
                {
                    var msg = $"Admin repair helper executable was not found at '{helperExe}'.";
                    _log?.Warn($"[elevation] {msg}");
                    return new ElevationResult(false, false, msg);
                }

                try
                {
                    spawned = StartAdminHelperProcess(request);
                }
                catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorCancelled)
                {
                    _log.Info("[elevation] User cancelled the UAC prompt for Admin Repair Mode.");
                    return new ElevationResult(
                        Success: false,
                        Cancelled: true,
                        Message: "Administrator approval was cancelled. Standard User diagnostics remain available.");
                }
                catch (Exception ex)
                {
                    _log.Warn($"[elevation] Failed to launch Admin helper: {ex.Message}");
                    return new ElevationResult(false, false, $"Could not start Admin Repair Mode: {ex.Message}");
                }

                try
                {
                    client = await ConnectBridgeAsync(pipeName, TimeSpan.FromSeconds(20), ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    TryTerminateHelper(spawned);
                    throw;
                }
                catch (Exception ex)
                {
                    TryTerminateHelper(spawned);
                    _log.Warn($"[elevation] Failed to connect to Admin helper pipe '{pipeName}': {ex.Message}");
                    return new ElevationResult(false, false, $"Admin Repair Mode helper did not connect: {ex.Message}");
                }
            }

            IElevatedCommandBridge? previous;
            Process? previousProc;
            lock (_stateLock)
            {
                previous = _client;
                previousProc = _helperProcess;
                _client = client;
                _connectedPipeName = pipeName;
                _helperProcess = spawned;
            }

            if (previous is not null)
                previous.Disconnected -= OnHelperDisconnected;
            if (previous is not null || previousProc is not null)
                _ = CloseHelperWhenIdleAsync(previous, previousProc);

            client.Disconnected += OnHelperDisconnected;
            _log.Info($"[elevation] Admin Repair Mode connected via '{pipeName}'.");
            NotifyChanged();
            return new ElevationResult(true, false, "Admin Repair Mode enabled. Deep system repairs are unlocked.");
        }
        finally
        {
            try { _enableGate.Release(); } catch (ObjectDisposedException) { }
        }
    }

    public string? LastCommandError
    {
        get
        {
            IElevatedCommandBridge? client;
            lock (_stateLock)
                client = _client;
            return client?.LastCommandError ?? (client is not { IsConnected: true } ? "The Agent isn't connected." : null);
        }
    }

    public async Task<ProcessResult?> RunElevatedAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? outputLine = null)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;

        return await client.RunElevatedAsync(fileName, arguments, timeout, ct, outputLine).ConfigureAwait(false);
    }

    public async Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;

        return await client.ReadSensorsAsync(ct).ConfigureAwait(false);
    }

    public async Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;

        return await client.ReadDrivesAsync(ct).ConfigureAwait(false);
    }

    public async Task<AppUpdateResult?> SelfUpdateAsync(AppUpdateChannel channel, IReadOnlyList<string>? relaunchArguments = null, CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;

        return await client.SelfUpdateAsync(channel, relaunchArguments, ct).ConfigureAwait(false);
    }

    public async Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;
        return await client.ReadAgentEnrollmentAsync(ct).ConfigureAwait(false);
    }

    public async Task<ShopBenchmarkUploadResult?> UploadBenchmarkAsync(string payloadJson, CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;
        return await client.UploadBenchmarkAsync(payloadJson, ct).ConfigureAwait(false);
    }

    public async Task<ShopReportPublishResult?> PublishReportAsync(string payloadJson, CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;
        return await client.PublishReportAsync(payloadJson, ct).ConfigureAwait(false);
    }

    public async Task<Security.DeviceEncryptionSupport?> ReadDeviceEncryptionSupportAsync(CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;
        return await client.ReadDeviceEncryptionSupportAsync(ct).ConfigureAwait(false);
    }

    public async Task<RpcdUpdateStatus?> StartRpcdUpdateAsync(RpcdUpdateRequest request, IReadOnlyList<string>? relaunchArguments = null, CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;
        return await client.StartRpcdUpdateAsync(request, relaunchArguments, ct).ConfigureAwait(false);
    }

    public async Task<RpcdUpdateStatus?> GetRpcdUpdateStatusAsync(string? requestId = null, CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;
        return await client.GetRpcdUpdateStatusAsync(requestId, ct).ConfigureAwait(false);
    }

    public Task<SecurityAuditRun?> RunSecurityAuditAsync(TimeSpan timeout, CancellationToken ct = default) =>
        RunSecurityAuditAsync(timeout, [], ct);

    public async Task<SecurityAuditRun?> RunSecurityAuditAsync(TimeSpan timeout, IReadOnlyList<string> onlyIds, CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        if (client is null)
            return null;

        return await client.RunSecurityAuditAsync(timeout, onlyIds, ct).ConfigureAwait(false);
    }


    public Task<IModuleHostConnection> StartModuleHostAsync(string module, CancellationToken ct = default) =>
        ConnectedClient().StartModuleHostAsync(module, ct);

    public async Task<MachineSetupResult?> PrepareMachineAsync(CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        return client is not null ? await client.PrepareMachineAsync(ct).ConfigureAwait(false) : null;
    }

    public Task ChangeSystemSettingAsync(AdminPipeSetting setting, CancellationToken ct = default) =>
        ConnectedClient().ChangeSystemSettingAsync(setting, ct);

    public Task<AppRemovalAgent.Result> RemoveAppxPackagesAsync(IReadOnlyList<RemovableAppx> apps, CancellationToken ct = default) =>
        ConnectedClient().RemoveAppxPackagesAsync(apps, ct);

    public Task<AppRemovalAgent.Result> KeepReinstalledAppxAsync(IReadOnlyList<RemovableAppx> apps, CancellationToken ct = default) =>
        ConnectedClient().KeepReinstalledAppxAsync(apps, ct);

    public Task<AppRemovalAgent.Result> RunUninstallerAsync(UninstallCommand command, CancellationToken ct = default) =>
        ConnectedClient().RunUninstallerAsync(command, ct);

    public Task<AppRemovalAgent.Result> SetScheduledTaskEnabledAsync(string path, bool enabled, CancellationToken ct = default) =>
        ConnectedClient().SetScheduledTaskEnabledAsync(path, enabled, ct);

    public Task<IReadOnlyList<RemotePCDiagnostics.Core.Changes.ChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        return client is not null ? client.ReadChangeJournalAsync(ct) : Task.FromResult<IReadOnlyList<RemotePCDiagnostics.Core.Changes.ChangeRecord>?>(null);
    }

    public Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default)
    {
        var client = ConnectedOrNull();
        return client is not null ? client.RemoveJournalChangeAsync(id, ct) : Task.FromResult(false);
    }

    public Task<AdminPipeResponse> MachineTweakAsync(AdminPipeTweak tweak, CancellationToken ct = default) =>
        ConnectedClient().MachineTweakAsync(tweak, ct);

    public Task<ProcessResult> RunAgentScriptAsync(AdminPipeScript script, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
        ConnectedClient().RunAgentScriptAsync(script, timeout, ct, outputLine);

    public Task<bool> AddJournalChangeAsync(RemotePCDiagnostics.Core.Changes.ChangeRecord change, CancellationToken ct = default) =>
        ConnectedOrNull() is { } client ? client.AddJournalChangeAsync(change, ct) : Task.FromResult(false);

    public Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default) =>
        ConnectedOrNull() is { } client ? client.ReadStateFileAsync(name, ct) : Task.FromResult(AgentStateRead.Failed);

    public Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default) =>
        ConnectedOrNull() is { } client ? client.WriteStateFileAsync(name, json, ct) : Task.FromResult(false);

    public Task<DataSources.WmiQueryResult> QueryWmiAsync(string wmiNamespace, string wql, CancellationToken ct = default) =>
        ConnectedOrNull() is { } client
            ? client.QueryWmiAsync(wmiNamespace, wql, ct)
            : Task.FromResult(DataSources.WmiQueryResult.Failed(wmiNamespace, wql, DataSources.AgentWmiSource.NotConnected));
    public Task<BiosAgentBitLockerResult> SuspendBitLockerAsync(string systemDrive, CancellationToken ct = default) =>
        ConnectedClient().SuspendBitLockerAsync(systemDrive, ct);

    public Task<BiosAgentInstallResult> RunBiosInstallerAsync(BiosAgentInstallRequest request, CancellationToken ct = default) =>
        ConnectedClient().RunBiosInstallerAsync(request, ct);

    public Task<BiosWuaInstallOutcome> InstallBiosWindowsUpdateAsync(Guid updateId, TimeSpan? timeout = null, CancellationToken ct = default) =>
        ConnectedClient().InstallBiosWindowsUpdateAsync(updateId, timeout, ct);

    public Task<DomainReadSnapshot<HardwareInventoryData>> ReadHardwareInventoryAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ReadHardwareInventoryAsync(ct));

    public Task<DomainReadSnapshot<DeviceDriversData>> ReadDeviceDriversAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ReadDeviceDriversAsync(ct));

    public Task<DomainReadSnapshot<ResourceUsageData>> ReadResourceUsageAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ReadResourceUsageAsync(ct));

    public Task<DomainReadSnapshot<NetworkAdaptersData>> ReadNetworkAdaptersAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ReadNetworkAdaptersAsync(ct));

    public Task<DomainReadSnapshot<CrashInfoData>> ReadCrashInfoAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ReadCrashInfoAsync(ct));

    public Task<DomainReadSnapshot<BatteryInfoData>> ReadBatteryInfoAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ReadBatteryInfoAsync(ct));

    public Task<DomainReadSnapshot<SecurityPostureData>> ReadSecurityPostureAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ReadSecurityPostureAsync(ct));

    public Task<DomainReadSnapshot<BiosSettingsData>> ReadBiosSettingsAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ReadBiosSettingsAsync(ct));

    public Task<DomainReadSnapshot<RestorePointsData>> ListRestorePointsAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ListRestorePointsAsync(ct));

    public Task<DomainReadSnapshot<StartupTasksData>> ReadStartupTasksAsync(CancellationToken ct = default) =>
        ReadDomainAsync(r => r.ReadStartupTasksAsync(ct));

    private Task<DomainReadSnapshot<T>> ReadDomainAsync<T>(Func<IAgentDomainReadSource, Task<DomainReadSnapshot<T>>> read)
        where T : class =>
        ConnectedOrNull() is IAgentDomainReadSource domainReads
            ? read(domainReads)
            : Task.FromResult(new DomainReadSnapshot<T>(false, null, [], DataSources.AgentWmiSource.NotConnected));

    private IElevatedCommandBridge? ConnectedOrNull()
    {
        lock (_stateLock)
            return _client is { IsConnected: true } ? _client : null;
    }

    /// <summary>The connected Agent, or <see cref="AdminRequiredException"/> with what to do.</summary>
    private IElevatedCommandBridge ConnectedClient()
    {
        lock (_stateLock)
            return _client is { IsConnected: true } c ? c : throw new AdminRequiredException("The Agent isn't connected. " + AdminRepairHint);
    }

    private async Task<IElevatedCommandBridge> ConnectBridgeAsync(
        string pipeName,
        TimeSpan timeout,
        CancellationToken ct)
    {
        if (_bridgeConnector is not null)
            return await _bridgeConnector(pipeName, timeout, ct).ConfigureAwait(false);

        throw new InvalidOperationException("No elevated gRPC bridge connector is configured.");
    }

    private static async Task DisposeBridgeAsync(IElevatedCommandBridge? bridge)
    {
        if (bridge is IAsyncDisposable ad)
            await ad.DisposeAsync().ConfigureAwait(false);
        else if (bridge is IDisposable d)
            d.Dispose();
    }

    /// <summary>
    /// The Agent's admin pipe this process was started with: <c>--admin-pipe=&lt;name&gt;</c> on the command line (the agent
    /// service passes it that way when Admin starts a session), else <see cref="AdminPipeEnvVar"/> (set by <c>Agent.exe --launch</c>).
    /// With no <paramref name="args"/>, reads this process's own command line, so the app connects to the service's pipe
    /// instead of starting the helper with a UAC prompt.
    /// </summary>
    public static string? TryResolveInitialPipeName(IReadOnlyList<string>? args = null)
    {
        args ??= Environment.GetCommandLineArgs();
        foreach (var a in args)
        {
            if (a is null || !a.StartsWith(AdminPipeArgPrefix, StringComparison.OrdinalIgnoreCase))
                continue;
            var name = a[AdminPipeArgPrefix.Length..].Trim();
            if (name.Length > 0)
                return name;
        }
        var fromEnv = Environment.GetEnvironmentVariable(AdminPipeEnvVar)?.Trim();
        return !string.IsNullOrEmpty(fromEnv) ? fromEnv : null;
    }

    public async Task<bool> TryConnectPipeAsync(string pipeName, TimeSpan timeout, CancellationToken ct = default, bool logFailure = true)
    {
        if (string.IsNullOrWhiteSpace(pipeName)) return false;
        try
        {
            var client = await ConnectBridgeAsync(pipeName, timeout, ct).ConfigureAwait(false);
            IElevatedCommandBridge? previous;
            lock (_stateLock)
            {
                previous = _client;
                _client = client;
                _connectedPipeName = pipeName;
            }
            if (previous is not null)
            {
                previous.Disconnected -= OnHelperDisconnected;
                _ = CloseHelperWhenIdleAsync(previous, helperProc: null);
            }
            client.Disconnected += OnHelperDisconnected;
            _log?.Info($"[elevation] Connected to initial admin endpoint '{pipeName}' (restricted={client.Restricted}).");
            NotifyChanged();
            return true;
        }
        catch (Exception ex)
        {
            if (logFailure)
                _log?.Warn($"[elevation] Could not connect to initial admin pipe '{pipeName}': {ex.Message}");
            return false;
        }
    }

    private Process? StartAdminHelperProcess(AdminHelperStartRequest request)
    {
        var argParts = new List<string>
        {
            "--mode=helper",
            $"--parent-pid={request.ParentPid}",
            $"--pipe={request.PipeName}",
        };
        if (!string.IsNullOrWhiteSpace(request.ClientSid))
            argParts.Add($"--client-sid={request.ClientSid}");

        var workingDir = Path.GetDirectoryName(request.HelperExecutablePath) ?? _baseDirectory;
        if (IsSimulateStandardUser() || !OperatingSystem.IsWindows())
        {
            var psi = new ProcessStartInfo(request.HelperExecutablePath)
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = workingDir,
            };
            foreach (var part in argParts)
                psi.ArgumentList.Add(part);
            return Process.Start(psi);
        }

        var shellPsi = new ProcessStartInfo(request.HelperExecutablePath, string.Join(' ', argParts.Select(QuoteIfNeeded)))
        {
            UseShellExecute = true,
            Verb = "runas",
            WindowStyle = ProcessWindowStyle.Hidden,
            WorkingDirectory = workingDir,
        };
        return Process.Start(shellPsi);
    }

    /// <summary>
    /// Connects to the service pipe, and connects again whenever that client is gone. A dead client is not reused.
    /// </summary>
    private async Task KeepInitialPipeAsync(string pipeName, bool quiet)
    {
        var connectTimeout = quiet ? TimeSpan.FromMilliseconds(500) : TimeSpan.FromSeconds(3);
        var loops = 0;
        // With no Agent installed (Store edition) this pipe never answers: say so once, not on every 2 s retry.
        var failureLogged = false;
        var unanswered = 0;
        // The pipe drops before Windows reports the service as stopped, so a later change of state is announced here.
        var lastState = _agentService?.State;
        while (Volatile.Read(ref _disposed) == 0)
        {
            loops++;
            if (_agentService?.State is { } state && state != lastState)
            {
                lastState = state;
                NotifyChanged();
            }
            // Nothing may be asked of an idle Agent for minutes, so ask it: a stopped or replaced Agent is noticed here.
            if (ConnectedOrNull() is { } connected)
                await CheckConnectionAsync(connected).ConfigureAwait(false);
            if (IsAdminHelperConnected)
            {
                // Admin Repair Mode took over while this pipe was down (VH1, Nov 28: the app started while an update was replacing
                // the Agent service, and stayed on the UAC helper all session). Every 10 s, go back to the pipe once it answers.
                if (loops % ReturnToPipeEveryLoops == 0)
                    await TryReturnToKeptPipeAsync(pipeName).ConfigureAwait(false);
            }
            else
            {
                var entered = false;
                try
                {
                    entered = await _enableGate.WaitAsync(TimeSpan.FromSeconds(1)).ConfigureAwait(false);
                    if (entered && !IsAdminHelperConnected && Volatile.Read(ref _disposed) == 0)
                    {
                        if (!quiet)
                            _log?.Info($"[elevation] Connecting to admin pipe '{pipeName}'.");
                        var answered = await TryConnectPipeAsync(pipeName, connectTimeout, CancellationToken.None,
                            logFailure: !failureLogged).ConfigureAwait(false);
                        if (answered && quiet)
                            _log?.Info($"[elevation] Connected to Agent service pipe '{pipeName}'.");
                        if (!answered && !failureLogged)
                        {
                            failureLogged = true;
                            _log?.Info($"[elevation] Admin pipe '{pipeName}' isn't answering; trying again every 2 s without logging each attempt.");
                        }
                        else if (answered)
                            failureLogged = false;
                        unanswered = answered ? 0 : unanswered + 1;
                        if (unanswered >= UseServicePipeAfter && _localServicePipe() is { } servicePipe
                            && !string.Equals(servicePipe, pipeName, StringComparison.OrdinalIgnoreCase)
                            && await TryConnectPipeAsync(servicePipe, TimeSpan.FromMilliseconds(500), CancellationToken.None, logFailure: false).ConfigureAwait(false))
                            _log?.Info($"[elevation] Using the Agent service's pipe '{servicePipe}' instead of '{pipeName}'.");
                    }
                }
                catch (ObjectDisposedException)
                {
                    return;
                }
                catch (Exception ex)
                {
                    if (!quiet)
                        _log?.Warn($"[elevation] Admin pipe '{pipeName}' did not connect: {ex.Message}");
                }
                finally
                {
                    if (entered)
                        try { _enableGate.Release(); } catch (ObjectDisposedException) { }
                }
            }
            try { await Task.Delay(TimeSpan.FromSeconds(2)).ConfigureAwait(false); }
            catch { return; }
        }
    }

    /// <summary>
    /// The app started for a session gets a pipe of its own. After a PC restart that pipe belongs to the launcher that started the app and
    /// ends with it, so a copy started again to reconnect to the relay would wait for it for good. After this many tries without an answer
    /// it goes to the Agent service's own pipe, as an app started from its desktop icon does.
    /// </summary>
    internal const int UseServicePipeAfter = 2;

    /// <summary>The keep-alive loop runs every 2 s; it looks for the kept pipe again every this many loops while on the helper.</summary>
    internal static int ReturnToPipeEveryLoops { get; set; } = 5;

    /// <summary>How long the Agent may take to answer the connection check. A slow answer (a computer under load) is not a lost connection.</summary>
    private static readonly TimeSpan ConnectionCheckTimeout = TimeSpan.FromSeconds(5);

    private static async Task CheckConnectionAsync(IElevatedCommandBridge client)
    {
        try
        {
            using var cts = new CancellationTokenSource(ConnectionCheckTimeout);
            await client.CheckConnectionAsync(cts.Token).ConfigureAwait(false);
        }
        catch { }
    }

    private int _keptPipeOnlyReads;

    /// <summary>The pipe the app's current Agent client is on (the Agent service, or an Admin Repair Mode helper's own pipe).</summary>
    public string? ConnectedPipeName
    {
        get { lock (_stateLock) return _client is { IsConnected: true } ? _connectedPipeName : null; }
    }

    /// <summary>
    /// Moves from the Admin Repair Mode helper back to <paramref name="pipeName"/> (the Agent service) when it answers again. The helper
    /// closes once nothing is running on it. A pipe that only serves reads to this user is not a step up, so the helper stays.
    /// </summary>
    private async Task TryReturnToKeptPipeAsync(string pipeName)
    {
        if (Volatile.Read(ref _disposed) != 0 || Volatile.Read(ref _keptPipeOnlyReads) != 0) return;
        IElevatedCommandBridge? current;
        string? currentPipeName;
        lock (_stateLock)
        {
            current = _client;
            currentPipeName = _connectedPipeName;
        }
        if (current is null || string.Equals(currentPipeName, pipeName, StringComparison.OrdinalIgnoreCase)
            || current.StartedBiosJob)
            return;
        try
        {
            if (!await _enableGate.WaitAsync(0).ConfigureAwait(false)) return;
        }
        catch (ObjectDisposedException)
        {
            return;
        }
        try
        {
            IElevatedCommandBridge back;
            try
            {
                back = await ConnectBridgeAsync(pipeName, TimeSpan.FromMilliseconds(500), CancellationToken.None).ConfigureAwait(false);
            }
            catch { return; } // Still down: try again later, quietly.

            if (back.Restricted && !current.Restricted)
            {
                Volatile.Write(ref _keptPipeOnlyReads, 1);
                _log?.Info($"[elevation] Agent pipe '{pipeName}' is back but only serves reads to this user; staying in Admin Repair Mode.");
                await DisposeBridgeAsync(back).ConfigureAwait(false);
                return;
            }

            Process? helperProc;
            lock (_stateLock)
            {
                if (!ReferenceEquals(_client, current))
                {
                    helperProc = null;
                    current = null;
                }
                else
                {
                    _client = back;
                    _connectedPipeName = pipeName;
                    helperProc = _helperProcess;
                    _helperProcess = null;
                }
            }
            if (current is null)
            {
                await DisposeBridgeAsync(back).ConfigureAwait(false);
                return;
            }

            current.Disconnected -= OnHelperDisconnected;
            back.Disconnected += OnHelperDisconnected;
            _log?.Info($"[elevation] Agent pipe '{pipeName}' is back; leaving Admin Repair Mode.");
            NotifyChanged();
            _ = CloseHelperWhenIdleAsync(current, helperProc);
        }
        finally
        {
            try { _enableGate.Release(); } catch (ObjectDisposedException) { }
        }
    }

    /// <summary>How long a call that already holds the old client gets to start on it, and how often running work is looked at.</summary>
    internal static TimeSpan IdlePollInterval { get; set; } = TimeSpan.FromSeconds(1);

    /// <summary>
    /// A call that read the old client just before the switch, and any repair still running there, finishes on it; the helper closes
    /// after that. A helper that started a firmware update is left alone: closing it would end the update. It ends with the app.
    /// </summary>
    private static async Task CloseHelperWhenIdleAsync(IElevatedCommandBridge? helper, Process? helperProc)
    {
        if (helper is not null)
        {
            if (helper.IsConnected)
                await Task.Delay(IdlePollInterval).ConfigureAwait(false);
            var deadline = DateTime.UtcNow + TimeSpan.FromHours(4);
            while (!helper.StartedBiosJob && !helper.IsIdle && helper.IsConnected && DateTime.UtcNow < deadline)
                await Task.Delay(IdlePollInterval).ConfigureAwait(false);
            if (helper.StartedBiosJob) return;
            try { await DisposeBridgeAsync(helper).ConfigureAwait(false); } catch { }
        }
        TryTerminateHelper(helperProc);
    }

    private void OnHelperDisconnected()
    {
        _log?.Info("[elevation] Admin pipe dropped. The next probe connects again.");
        NotifyChanged();
    }

    private void NotifyChanged()
    {
        try { Changed?.Invoke(); } catch { }
    }

    private static string? TryGetCurrentUserSid()
    {
        if (!OperatingSystem.IsWindows())
            return null;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return identity.User?.Value;
        }
        catch
        {
            return null;
        }
    }

    private static string QuoteIfNeeded(string arg) =>
        arg.Contains(' ') || arg.Contains('"')
            ? $"\"{arg.Replace("\"", "\\\"")}\""
            : arg;

    private static void TryTerminateHelper(Process? proc)
    {
        if (proc is null) return;
        try
        {
            if (!proc.HasExited)
                proc.Kill(entireProcessTree: true);
        }
        catch { }
        finally
        {
            try { proc.Dispose(); } catch { }
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
            return;

        IElevatedCommandBridge? client;
        Process? proc;
        lock (_stateLock)
        {
            client = _client;
            proc = _helperProcess;
            _client = null;
            _connectedPipeName = null;
            _helperProcess = null;
        }

        if (client is not null)
            client.Disconnected -= OnHelperDisconnected;
        if (client is IDisposable disposable)
            disposable.Dispose();
        TryTerminateHelper(proc);
        _enableGate.Dispose();
    }
}
