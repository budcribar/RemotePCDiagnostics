using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Net.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;
using CoreChangeKind = RemotePCDiagnostics.Core.Changes.ChangeKind;
using CoreChangeRecord = RemotePCDiagnostics.Core.Changes.ChangeRecord;
using CoreDeviceEncryptionSupport = RemotePCDiagnostics.Core.Security.DeviceEncryptionSupport;
using CoreDriveHealth = RemotePCDiagnostics.Core.Areas.DriveHealth;
using CoreSensorSnapshot = RemotePCDiagnostics.Core.Sensors.SensorSnapshot;
using ProtoChangeKind = RemotePCDiagnostics.Agent.Grpc.V1.ChangeKind;
using ProtoChangeRecord = RemotePCDiagnostics.Agent.Grpc.V1.ChangeRecord;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// <see cref="IElevatedCommandBridge"/> adapter backed by the <c>AgentControl</c> v1 gRPC contract over local IPC.
/// Uses <see cref="IpcChannelFactory"/>, <see cref="ContractCompatibility"/>, <see cref="OperationOutcomeMapper"/>,
/// <see cref="WatchOperationCursor"/>, and <see cref="OperationTimeouts"/>.
/// </summary>
public sealed class GrpcElevatedCommandBridge : IElevatedCommandBridge, IDisposable
{
    private readonly AgentControl.AgentControlClient _client;
    private readonly GrpcChannel? _channel;
    private readonly bool _ownsChannel;
    private volatile bool _disposed;
    private string? _lastError;

    /// <summary>
    /// Creates a bridge over an existing <see cref="GrpcChannel"/>.
    /// </summary>
    public GrpcElevatedCommandBridge(GrpcChannel channel, bool ownsChannel = true)
    {
        ArgumentNullException.ThrowIfNull(channel);
        _channel = channel;
        _ownsChannel = ownsChannel;
        _client = new AgentControl.AgentControlClient(channel);
    }

    /// <summary>
    /// Creates a bridge over an existing <see cref="AgentControl.AgentControlClient"/> (for testing or custom interceptors).
    /// </summary>
    public GrpcElevatedCommandBridge(AgentControl.AgentControlClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
        _ownsChannel = false;
    }

    /// <summary>
    /// Creates a bridge connected to a local IPC endpoint (Windows named pipe or Linux Unix domain socket).
    /// </summary>
    public static GrpcElevatedCommandBridge Create(string endpoint, IpcChannelOptions? options = null) =>
        new(IpcChannelFactory.Create(endpoint, options), ownsChannel: true);

    public bool IsConnected => !_disposed;

    public string? LastCommandError => Volatile.Read(ref _lastError);

    /// <summary>
    /// Queries <c>GetStatus</c> and validates the Agent's <c>contract_version</c>.
    /// </summary>
    public async Task<ContractCompatibilityResult> CheckContractCompatibilityAsync(
        uint requiredVersion = ContractCompatibility.CurrentContractVersion,
        CancellationToken ct = default)
    {
        try
        {
            var status = await _client.GetStatusAsync(new Empty(), cancellationToken: ct).ConfigureAwait(false);
            var result = ContractCompatibility.Check(status, requiredVersion);
            if (!result.IsCompatible)
                SetLastError(result.Message);
            return result;
        }
        catch (RpcException ex)
        {
            var mapped = OperationOutcomeMapper.FromRpcException(ex);
            SetLastError(mapped.Error);
            return new ContractCompatibilityResult(
                ContractCompatibilityStatus.Invalid,
                requiredVersion,
                ActualVersion: 0,
                IsCompatible: false,
                Message: mapped.Error);
        }
    }

    // ---- Read-only / ReadOnlyOps ----

    public async Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.GetEnrollmentAsync(new Empty(), cancellationToken: ct).ConfigureAwait(false);
            return new AgentEnrollmentFacts(
                resp.HasMachineId ? resp.MachineId : null,
                resp.HasGroup ? resp.Group : null);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<CoreDeviceEncryptionSupport?> ReadDeviceEncryptionSupportAsync(CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ReadDeviceEncryptionSupportAsync(new Empty(), cancellationToken: ct).ConfigureAwait(false);
            return new CoreDeviceEncryptionSupport(
                resp.QueryResult,
                resp.SupportStatus,
                resp.SupportFlags,
                resp.HasWinReEnabled ? resp.WinReEnabled : null);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    public async Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ReadStateAsync(new ReadStateRequest { Name = name }, cancellationToken: ct).ConfigureAwait(false);
            return new AgentStateRead(true, resp.HasContents ? resp.Contents : null);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return AgentStateRead.Failed;
        }
    }

    public async Task<IReadOnlyList<CoreChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default)
    {
        try
        {
            var resp = await _client.ListJournalEntriesAsync(new Empty(), cancellationToken: ct).ConfigureAwait(false);
            return resp.Records.Select(ToCoreChangeRecord).ToList();
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }
    }

    // ---- Elevated mutations ----

    public async Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default)
    {
        try
        {
            var req = new WriteStateRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Name = name,
            };
            if (json is not null)
                req.Contents = json;

            var outcome = await _client.WriteStateAsync(req, cancellationToken: ct).ConfigureAwait(false);
            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));
            return mapped.Ok;
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return false;
        }
    }

    public async Task<bool> AddJournalChangeAsync(CoreChangeRecord change, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(change);
        try
        {
            var outcome = await _client.AddJournalEntryAsync(new AddJournalEntryRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Record = ToProtoChangeRecord(change),
            }, cancellationToken: ct).ConfigureAwait(false);

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));
            return mapped.Ok;
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return false;
        }
    }

    public async Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default)
    {
        try
        {
            var outcome = await _client.RemoveJournalEntryAsync(new RemoveJournalEntryRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                ChangeId = id.ToString(),
            }, cancellationToken: ct).ConfigureAwait(false);

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));
            return mapped.Ok;
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return false;
        }
    }

    public async Task<(bool Success, string Message)> SetPowerSettingAsync(
        string target,
        int value,
        bool activateIfActive,
        CancellationToken ct = default)
    {
        try
        {
            var outcome = await _client.SetPowerSettingAsync(new PowerSettingRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                Target = target,
                Value = value,
                ActivateIfActive = activateIfActive,
            }, cancellationToken: ct).ConfigureAwait(false);

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            if (!mapped.Ok)
            {
                var err = GetBestError(mapped);
                SetLastError(err);
                return (false, err);
            }

            return (true, mapped.Message);
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            return (false, err);
        }
    }

    public async Task<AppRemovalAgent.Result> SetScheduledTaskEnabledAsync(
        string path,
        bool enabled,
        CancellationToken ct = default)
    {
        try
        {
            var outcome = await _client.SetScheduledTaskAsync(new SetScheduledTaskRequest
            {
                OperationId = Guid.NewGuid().ToString("N"),
                TaskPath = path,
                Enabled = enabled,
            }, cancellationToken: ct).ConfigureAwait(false);

            var mapped = OperationOutcomeMapper.FromOutcome(outcome);
            var detail = OperationOutcomeMapper.GetDetail(mapped.RawOutcome, o => o.AppRemoval);
            if (!mapped.Ok)
                SetLastError(GetBestError(mapped));

            return new AppRemovalAgent.Result(
                Ok: mapped.Ok,
                Error: mapped.Ok ? null : GetBestError(mapped),
                ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
                TaskState: detail?.TaskState);
        }
        catch (RpcException ex)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            return new AppRemovalAgent.Result(Ok: false, Error: err, ExitCode: -1);
        }
    }

    // ---- Streaming command execution ----

    public async Task<ProcessResult?> RunElevatedAsync(
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout,
        CancellationToken ct,
        Action<string>? outputLine = null)
    {
        var opId = Guid.NewGuid().ToString("N");
        var req = MapToSystemFileRepairRequest(opId, fileName, arguments, timeout);
        if (req is null)
        {
            SetLastError($"GrpcElevatedCommandBridge only supports typed sfc.exe/dism.exe commands, got '{fileName}'.");
            return null;
        }

        var cursor = new WatchOperationCursor(opId);
        var stdout = new List<string>();

        try
        {
            using var call = _client.RunSystemFileRepair(req, cancellationToken: ct);
            await foreach (var update in call.ResponseStream.ReadAllAsync(ct).ConfigureAwait(false))
            {
                if (!cursor.Apply(update))
                    continue;

                if (!string.IsNullOrEmpty(update.OutputLine))
                {
                    stdout.Add(update.OutputLine);
                    outputLine?.Invoke(update.OutputLine);
                }
            }
        }
        catch (RpcException ex) when (ex.StatusCode == StatusCode.Cancelled)
        {
            var err = OperationOutcomeMapper.FromRpcException(ex).Error;
            SetLastError(err);
            throw new OperationCanceledException(err, ex, ct);
        }
        catch (RpcException ex)
        {
            SetLastError(OperationOutcomeMapper.FromRpcException(ex).Error);
            return null;
        }

        var mapped = OperationOutcomeMapper.FromOutcome(cursor.Outcome);
        if (!mapped.Ok)
            SetLastError(GetBestError(mapped));

        var combinedStdOut = stdout.Count > 0
            ? string.Join(Environment.NewLine, stdout)
            : mapped.StdOut;
        var stdErr = !string.IsNullOrEmpty(mapped.StdErr)
            ? mapped.StdErr
            : mapped.Ok ? "" : GetBestError(mapped);

        return new ProcessResult(
            ExitCode: mapped.ExitCode ?? (mapped.Ok ? 0 : -1),
            StdOut: combinedStdOut,
            StdErr: stdErr,
            TimedOut: mapped.ErrorKind == BridgeErrorKind.OperationTimedOut);
    }

    public Task<CoreSensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) =>
        Task.FromResult<CoreSensorSnapshot?>(null);

    public Task<IReadOnlyList<CoreDriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) =>
        Task.FromResult<IReadOnlyList<CoreDriveHealth>?>(null);

    public void Dispose()
    {
        _disposed = true;
        if (_ownsChannel)
            _channel?.Dispose();
    }

    internal static SystemFileRepairRequest? MapToSystemFileRepairRequest(
        string operationId,
        string fileName,
        IReadOnlyList<string> arguments,
        TimeSpan timeout)
    {
        var leaf = Path.GetFileName(fileName?.Trim() ?? "").ToLowerInvariant();
        var args = arguments ?? [];
        var timeoutMs = OperationTimeouts.ToOptionalProtoTimeoutMs(timeout);

        if (leaf == "sfc.exe")
        {
            var mode = args.Any(a => a.Equals("/verifyonly", StringComparison.OrdinalIgnoreCase))
                ? SfcAction.Types.Mode.VerifyOnly
                : args.Any(a => a.Equals("/scannow", StringComparison.OrdinalIgnoreCase))
                    ? SfcAction.Types.Mode.ScanNow
                    : SfcAction.Types.Mode.Unspecified;

            if (mode == SfcAction.Types.Mode.Unspecified)
                return null;

            var req = new SystemFileRepairRequest
            {
                OperationId = operationId,
                Sfc = new SfcAction { Mode = mode },
            };
            if (timeoutMs.HasValue)
                req.TimeoutMs = timeoutMs.Value;
            return req;
        }

        if (leaf == "dism.exe")
        {
            var dism = MapDismAction(args);
            if (dism is null)
                return null;

            var req = new SystemFileRepairRequest
            {
                OperationId = operationId,
                Dism = dism,
            };
            if (timeoutMs.HasValue)
                req.TimeoutMs = timeoutMs.Value;
            return req;
        }

        return null;
    }

    private static DismAction? MapDismAction(IReadOnlyList<string> args)
    {
        if (args.Any(a => a.Equals("/ScanHealth", StringComparison.OrdinalIgnoreCase)))
            return new DismAction { Mode = DismAction.Types.Mode.ScanHealth };
        if (args.Any(a => a.Equals("/RestoreHealth", StringComparison.OrdinalIgnoreCase)))
        {
            var action = new DismAction { Mode = DismAction.Types.Mode.RestoreHealth };
            var sourceArg = args.FirstOrDefault(a => a.StartsWith("/Source:", StringComparison.OrdinalIgnoreCase));
            if (sourceArg is not null)
                action.ImageSource = ParseDismImageSource(sourceArg);
            return action;
        }
        if (args.Any(a => a.Equals("/AnalyzeComponentStore", StringComparison.OrdinalIgnoreCase)))
            return new DismAction { Mode = DismAction.Types.Mode.AnalyzeComponentStore };
        if (args.Any(a => a.Equals("/StartComponentCleanup", StringComparison.OrdinalIgnoreCase)))
            return new DismAction { Mode = DismAction.Types.Mode.StartComponentCleanup };
        if (args.Any(a => a.Equals("/Get-CurrentEdition", StringComparison.OrdinalIgnoreCase)))
            return new DismAction { Mode = DismAction.Types.Mode.GetCurrentEdition };
        if (args.Any(a => a.Equals("/Get-WimInfo", StringComparison.OrdinalIgnoreCase)))
        {
            var action = new DismAction { Mode = DismAction.Types.Mode.GetWimInfo };
            var wimArg = args.FirstOrDefault(a => a.StartsWith("/WimFile:", StringComparison.OrdinalIgnoreCase));
            if (wimArg is not null)
            {
                var path = wimArg["/WimFile:".Length..];
                var format = path.EndsWith(".esd", StringComparison.OrdinalIgnoreCase)
                    ? DismImageSource.Types.Format.Esd
                    : DismImageSource.Types.Format.Wim;
                var img = new DismImageSource { Format = format, ImagePath = path };
                var idxArg = args.FirstOrDefault(a => a.StartsWith("/Index:", StringComparison.OrdinalIgnoreCase));
                if (idxArg is not null && int.TryParse(idxArg["/Index:".Length..], out var idx))
                    img.Index = idx;
                action.ImageSource = img;
            }
            return action;
        }

        return null;
    }

    private static DismImageSource? ParseDismImageSource(string sourceArg)
    {
        DismImageSource.Types.Format format;
        string rest;
        if (sourceArg.StartsWith("/Source:WIM:", StringComparison.OrdinalIgnoreCase))
        {
            format = DismImageSource.Types.Format.Wim;
            rest = sourceArg["/Source:WIM:".Length..];
        }
        else if (sourceArg.StartsWith("/Source:ESD:", StringComparison.OrdinalIgnoreCase))
        {
            format = DismImageSource.Types.Format.Esd;
            rest = sourceArg["/Source:ESD:".Length..];
        }
        else
        {
            return null;
        }

        var colon = rest.LastIndexOf(':');
        if (colon <= 0 || !int.TryParse(rest[(colon + 1)..], out var index))
            return null;

        return new DismImageSource
        {
            Format = format,
            ImagePath = rest[..colon],
            Index = index,
        };
    }

    internal static ProtoChangeRecord ToProtoChangeRecord(CoreChangeRecord record)
    {
        var proto = new ProtoChangeRecord
        {
            Id = record.Id.ToString(),
            TimeUtc = Timestamp.FromDateTimeOffset(record.TimeUtc.ToUniversalTime()),
            Kind = ToProtoChangeKind(record.Kind),
            Target = record.Target,
            Label = record.Label,
            Actor = record.Actor,
            NeedsRestart = record.NeedsRestart,
        };
        if (record.Previous is not null) proto.Previous = record.Previous;
        if (record.CreatedKey is not null) proto.CreatedKey = record.CreatedKey;
        if (record.PreviousExtra is not null) proto.PreviousExtra = record.PreviousExtra;
        return proto;
    }

    internal static CoreChangeRecord ToCoreChangeRecord(ProtoChangeRecord record)
    {
        var id = Guid.TryParse(record.Id, out var parsed) ? parsed : Guid.Empty;
        var timeUtc = record.TimeUtc is not null
            ? record.TimeUtc.ToDateTimeOffset()
            : DateTimeOffset.MinValue;
        return new CoreChangeRecord(
            Id: id,
            TimeUtc: timeUtc,
            Kind: ToCoreChangeKind(record.Kind),
            Target: record.Target,
            Previous: record.HasPrevious ? record.Previous : null,
            Label: record.Label,
            Actor: record.Actor,
            NeedsRestart: record.NeedsRestart,
            CreatedKey: record.HasCreatedKey ? record.CreatedKey : null,
            PreviousExtra: record.HasPreviousExtra ? record.PreviousExtra : null);
    }

    private static ProtoChangeKind ToProtoChangeKind(CoreChangeKind kind) => kind switch
    {
        CoreChangeKind.StartupApp => ProtoChangeKind.StartupApp,
        CoreChangeKind.ServiceStartType => ProtoChangeKind.ServiceStartType,
        CoreChangeKind.ServiceRunning => ProtoChangeKind.ServiceRunning,
        CoreChangeKind.BrowserSettings => ProtoChangeKind.BrowserSettings,
        CoreChangeKind.Transparency => ProtoChangeKind.Transparency,
        CoreChangeKind.FastStartup => ProtoChangeKind.FastStartup,
        CoreChangeKind.PowerPlan => ProtoChangeKind.PowerPlan,
        CoreChangeKind.SystemProxy => ProtoChangeKind.SystemProxy,
        CoreChangeKind.AdapterDns => ProtoChangeKind.AdapterDns,
        CoreChangeKind.PageFile => ProtoChangeKind.PageFile,
        CoreChangeKind.TempFiles => ProtoChangeKind.TempFiles,
        CoreChangeKind.DefenderExclusion => ProtoChangeKind.DefenderExclusion,
        CoreChangeKind.HiberFileType => ProtoChangeKind.HiberFileType,
        CoreChangeKind.RegistryValue => ProtoChangeKind.RegistryValue,
        CoreChangeKind.DefaultPrinter => ProtoChangeKind.DefaultPrinter,
        CoreChangeKind.NotUndoable => ProtoChangeKind.NotUndoable,
        CoreChangeKind.ExtensionBlock => ProtoChangeKind.ExtensionBlock,
        CoreChangeKind.BrowserLocalStateValue => ProtoChangeKind.BrowserLocalStateValue,
        CoreChangeKind.ScheduledTask => ProtoChangeKind.ScheduledTask,
        CoreChangeKind.StoreReinstall => ProtoChangeKind.StoreReinstall,
        CoreChangeKind.SecuritySetting => ProtoChangeKind.SecuritySetting,
        CoreChangeKind.DeviceWake => ProtoChangeKind.DeviceWake,
        CoreChangeKind.WakeTimer => ProtoChangeKind.WakeTimer,
        CoreChangeKind.PowerSetting => ProtoChangeKind.PowerSetting,
        CoreChangeKind.UserEnvironmentVariable => ProtoChangeKind.UserEnvironmentVariable,
        CoreChangeKind.PersistentDevDrive => ProtoChangeKind.PersistentDevDrive,
        CoreChangeKind.AudioEndpoint => ProtoChangeKind.AudioEndpoint,
        CoreChangeKind.AudioSession => ProtoChangeKind.AudioSession,
        CoreChangeKind.CapturePrivacy => ProtoChangeKind.CapturePrivacy,
        CoreChangeKind.HpBiosSetting => ProtoChangeKind.HpBiosSetting,
        CoreChangeKind.SystemProtection => ProtoChangeKind.SystemProtection,
        CoreChangeKind.ShadowStorage => ProtoChangeKind.ShadowStorage,
        _ => ProtoChangeKind.Unspecified,
    };

    private static CoreChangeKind ToCoreChangeKind(ProtoChangeKind kind) => kind switch
    {
        ProtoChangeKind.StartupApp => CoreChangeKind.StartupApp,
        ProtoChangeKind.ServiceStartType => CoreChangeKind.ServiceStartType,
        ProtoChangeKind.ServiceRunning => CoreChangeKind.ServiceRunning,
        ProtoChangeKind.BrowserSettings => CoreChangeKind.BrowserSettings,
        ProtoChangeKind.Transparency => CoreChangeKind.Transparency,
        ProtoChangeKind.FastStartup => CoreChangeKind.FastStartup,
        ProtoChangeKind.PowerPlan => CoreChangeKind.PowerPlan,
        ProtoChangeKind.SystemProxy => CoreChangeKind.SystemProxy,
        ProtoChangeKind.AdapterDns => CoreChangeKind.AdapterDns,
        ProtoChangeKind.PageFile => CoreChangeKind.PageFile,
        ProtoChangeKind.TempFiles => CoreChangeKind.TempFiles,
        ProtoChangeKind.DefenderExclusion => CoreChangeKind.DefenderExclusion,
        ProtoChangeKind.HiberFileType => CoreChangeKind.HiberFileType,
        ProtoChangeKind.RegistryValue => CoreChangeKind.RegistryValue,
        ProtoChangeKind.DefaultPrinter => CoreChangeKind.DefaultPrinter,
        ProtoChangeKind.NotUndoable => CoreChangeKind.NotUndoable,
        ProtoChangeKind.ExtensionBlock => CoreChangeKind.ExtensionBlock,
        ProtoChangeKind.BrowserLocalStateValue => CoreChangeKind.BrowserLocalStateValue,
        ProtoChangeKind.ScheduledTask => CoreChangeKind.ScheduledTask,
        ProtoChangeKind.StoreReinstall => CoreChangeKind.StoreReinstall,
        ProtoChangeKind.SecuritySetting => CoreChangeKind.SecuritySetting,
        ProtoChangeKind.DeviceWake => CoreChangeKind.DeviceWake,
        ProtoChangeKind.WakeTimer => CoreChangeKind.WakeTimer,
        ProtoChangeKind.PowerSetting => CoreChangeKind.PowerSetting,
        ProtoChangeKind.UserEnvironmentVariable => CoreChangeKind.UserEnvironmentVariable,
        ProtoChangeKind.PersistentDevDrive => CoreChangeKind.PersistentDevDrive,
        ProtoChangeKind.AudioEndpoint => CoreChangeKind.AudioEndpoint,
        ProtoChangeKind.AudioSession => CoreChangeKind.AudioSession,
        ProtoChangeKind.CapturePrivacy => CoreChangeKind.CapturePrivacy,
        ProtoChangeKind.HpBiosSetting => CoreChangeKind.HpBiosSetting,
        ProtoChangeKind.SystemProtection => CoreChangeKind.SystemProtection,
        ProtoChangeKind.ShadowStorage => CoreChangeKind.ShadowStorage,
        _ => CoreChangeKind.NotUndoable,
    };

    private static string GetBestError(BridgeOutcome outcome) =>
        !string.IsNullOrEmpty(outcome.Error)
            ? outcome.Error
            : !string.IsNullOrEmpty(outcome.Message)
                ? outcome.Message
                : outcome.ErrorKind.ToString();

    private void SetLastError(string? error) => Volatile.Write(ref _lastError, error);
}
