// The typed app messages Admin (and its MCP tools) sends to RPCD for the performance benchmark, without clicking the Benchmark page.
// Admin keeps an exact copy (RemoteWebViewAdmin AiTechnician/Commands/BenchmarkCommandsContract.cs). Like the checks contract it uses
// only the BCL and the generator's attributes. Never change a message in a way an older copy can't read: add optional fields, or add
// the message again under a new version and keep the old one answering.
using System.Text.Json;
using System.Text.Json.Serialization;
using PeakSWC.RemoteWebView.AppMessages;

namespace RemotePCDiagnostics.Commands;

[AppMessageContract(typeof(BenchmarkCommandsJson))]
public interface IBenchmarkCommands
{
    /// <summary>The Benchmark page's state: the same JSON the page gives browser agents (bench-report-data: phase, settings, tests,
    /// startChoices, both passes, deltas), and the last upload's result.</summary>
    [AppMessage("benchmark.state", 1)]
    Task<BenchmarkStateReply> StateAsync(BenchmarkStateRequest request, CancellationToken cancellationToken);

    /// <summary>
    /// Does what one of the Benchmark page's controls does. Action:
    /// run (Pass before or after, Restart: restart first and run once Windows settles): started, restart_requested, blocked (Setting and
    /// Message say why), restart_refused;
    /// stop: stopping, not_running;
    /// clear (Start over: forgets both passes, keeps saved baselines): cleared, nothing_to_clear, busy;
    /// set_tests (Enabled: exactly these benchmark kinds on, for the next pass only; the saved list comes back after it): tests_set, invalid_argument (a kind that isn't one or isn't available here), busy;
    /// set_runs (Runs 1, 3 or 5): runs_set, invalid_argument, busy;
    /// upload (to the shop's comparison on Admin): uploaded, upload_failed, upload_not_set_up, no_results, busy.
    /// Any other action: invalid_argument.
    /// </summary>
    [AppMessage("benchmark.act", 1)]
    Task<BenchmarkActReply> ActAsync(BenchmarkActRequest request, CancellationToken cancellationToken);
}

public static class BenchmarkOutcomes
{
    public const string Started = "started", RestartRequested = "restart_requested", Blocked = "blocked", RestartRefused = "restart_refused",
        Stopping = "stopping", NotRunning = "not_running", Cleared = "cleared", NothingToClear = "nothing_to_clear", Busy = "busy",
        TestsSet = "tests_set", RunsSet = "runs_set", InvalidArgument = "invalid_argument", Uploaded = "uploaded", UploadFailed = "upload_failed",
        UploadNotSetUp = "upload_not_set_up", NoResults = "no_results";
}

public sealed record BenchmarkStateRequest;

/// <summary>Json: the bench-report-data JSON. Upload: the last upload's result, when one ran in this session.</summary>
public sealed record BenchmarkStateReply(string Json, BenchmarkUploadInfo? Upload = null);

public sealed record BenchmarkUploadInfo(bool Uploading, bool Failed, string? Message, string? CompareUrl, int Seq);

public sealed record BenchmarkActRequest(string Action, string? Pass = null, bool Restart = false, IReadOnlyList<string>? Enabled = null, int? Runs = null);

/// <summary>Json: the bench-report-data JSON after the action. Setting: for blocked, the setting that stops the pass.</summary>
public sealed record BenchmarkActReply(string Outcome, string? Json = null, string? Message = null, string? Setting = null);

[JsonSourceGenerationOptions(JsonSerializerDefaults.Web, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(BenchmarkStateRequest))]
[JsonSerializable(typeof(BenchmarkStateReply))]
[JsonSerializable(typeof(BenchmarkActRequest))]
[JsonSerializable(typeof(BenchmarkActReply))]
public sealed partial class BenchmarkCommandsJson : JsonSerializerContext;
