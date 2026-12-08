// The typed app messages Admin (and its MCP tools) sends to RPCD to run the stress tests without clicking the Stress tests page. Admin
// keeps an exact copy (RemoteWebViewAdmin AiTechnician/Commands/StressCommandsContract.cs). Like the checks contract it uses only the
// BCL and the generator's attributes. Never change a message in a way an older copy can't read: add optional fields, or add the message
// again under a new version and keep the old one answering.
using System.Text.Json;
using System.Text.Json.Serialization;
using PeakSWC.RemoteWebView.AppMessages;

namespace RemotePCDiagnostics.Commands;

[AppMessageContract(typeof(StressCommandsJson))]
public interface IStressCommands
{
    /// <summary>The Stress tests page's state: the same JSON the page gives browser agents (stress-data).</summary>
    [AppMessage("stress.state", 1)]
    Task<StressStateReply> StateAsync(StressStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Runs the stress tests named in Tests as one suite at the chosen length, as ticking them on the Stress tests page and pressing Run
    /// selected does (the ticks and the length are saved like the person's). Returns once the run has started. Outcome: stress_started,
    /// running (a run is already going; nothing was started), unknown_test (Unknown names them), nothing_to_run.
    /// </summary>
    [AppMessage("stress.run", 1)]
    Task<StressRunReply> RunAsync(StressRunRequest request, CancellationToken cancellationToken);

    /// <summary>Stops the stress run, as the banner's Cancel does. Outcome: stopping, not_running.</summary>
    [AppMessage("stress.stop", 1)]
    Task<StressStopReply> StopAsync(StressStopRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Configures the drive self-test's mode (short or extended) and drives (null: every supported drive), validates requested drives
    /// against the PC's drives, and starts DriveSelfTest as its Run button does. Follow with checks.result.
    /// Outcome: started, running (DriveSelfTest is already running), busy (another run or stress test holds it),
    /// disk_not_supported (a requested disk is missing or unsupported), unavailable (DriveSelfTest is not on this PC), invalid_argument.
    /// </summary>
    [AppMessage("stress.drive_selftest", 1)]
    Task<DriveSelfTestReply> DriveSelfTestAsync(DriveSelfTestRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Sets the graphics memory (VRAM) test's mode (quick or extended) and starts GpuMemory as its Run button does. Follow with checks.result.
    /// Outcome: started, running (GpuMemory is already running), busy (another run or stress test holds it),
    /// unavailable (GpuMemory is not on this PC), invalid_argument.
    /// </summary>
    [AppMessage("stress.gpu_memory", 1)]
    Task<GpuMemoryReply> GpuMemoryAsync(GpuMemoryRequest request, CancellationToken cancellationToken);
}

public static class StressOutcomes
{
    public const string StressStarted = "stress_started", Running = "running", UnknownTest = "unknown_test", NothingToRun = "nothing_to_run",
        Stopping = "stopping", NotRunning = "not_running",
        Started = "started", Busy = "busy", DiskNotSupported = "disk_not_supported", Unavailable = "unavailable", InvalidArgument = "invalid_argument";
}

public sealed record StressStateRequest;

/// <summary>Json: the stress-data JSON (schema, mode, minutesPerTest, running, progress, lastSuite, note, selectedCheckIds, tests).</summary>
public sealed record StressStateReply(string Json);

public sealed record StressRunRequest(IReadOnlyList<string> Tests, bool Extended = false);

/// <summary>Started: the tests in run order. Json: the stress-data JSON after the call.</summary>
public sealed record StressRunReply(string Outcome, IReadOnlyList<string> Started, IReadOnlyList<string>? Unknown = null, string? Json = null,
    string? Message = null);

public sealed record StressStopRequest;

public sealed record StressStopReply(string Outcome);

public sealed record DriveSelfTestRequest(string Mode, IReadOnlyList<int>? Disks = null);

public sealed record DriveSelfTestReply(string Outcome, Guid? RunId = null, string? Message = null);

public sealed record GpuMemoryRequest(string Mode);

public sealed record GpuMemoryReply(string Outcome, Guid? RunId = null, string? Message = null);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(StressStateRequest))]
[JsonSerializable(typeof(StressStateReply))]
[JsonSerializable(typeof(StressRunRequest))]
[JsonSerializable(typeof(StressRunReply))]
[JsonSerializable(typeof(StressStopRequest))]
[JsonSerializable(typeof(StressStopReply))]
[JsonSerializable(typeof(DriveSelfTestRequest))]
[JsonSerializable(typeof(DriveSelfTestReply))]
[JsonSerializable(typeof(GpuMemoryRequest))]
[JsonSerializable(typeof(GpuMemoryReply))]
public sealed partial class StressCommandsJson : JsonSerializerContext;
