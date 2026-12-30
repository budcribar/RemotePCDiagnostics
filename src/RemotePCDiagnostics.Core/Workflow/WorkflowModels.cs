using RemotePCDiagnostics.Core.Benchmarks;
using System.Text.Json;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Optimizations;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>
/// One service call, end to end: checks → tech review (the only input) → restart → before benchmark → apply approved fixes
/// → restart → after benchmark → client report.
/// </summary>
public enum WorkflowStage { Idle, Checking, Review, RestartBefore, BeforeBenchmark, Applying, RestartAfter, AfterBenchmark, Reporting, Done, Cancelled, Failed }

public enum FixSource { Remediation, Memory }

/// <summary>Live status of one check or scan while <see cref="WorkflowStage.Checking"/> is running.</summary>
public sealed record WorkflowCheckItem(
    string Id, string Title, DiagnosticStatus Status, string Message, int Step = 0, int Total = 0)
{
    public bool HasProgress => Total > 1;
    public double Fraction => Total > 0
        ? Math.Clamp((double)Step / Total, 0.0, 1.0)
        : Status is DiagnosticStatus.Ok or DiagnosticStatus.Warning or DiagnosticStatus.Error ? 1.0 : 0.0;
}

/// <summary>An integrity scan (DISM ScanHealth or SFC verify-only) running again after the restart to confirm a repair:
/// <paramref name="Number"/> of <paramref name="Count"/>, started at <paramref name="StartedUtc"/>; <paramref name="Message"/> is the scan's latest progress line.</summary>
public sealed record WorkflowRescan(string Title, int Number, int Count, DateTimeOffset StartedUtc, string? Message);

/// <summary>A fix the tech can approve. Remediation fixes replay their <see cref="AreaAction"/>; memory fixes are matched again after the restart.</summary>
/// <param name="Module">The check that found the problem; null when it came from the memory and storage scans.</param>
/// <param name="DefaultOn">Ticked when the review opens. False = opt-in (e.g. Windows Search): listed unticked; the tech ticks it by hand.</param>
public sealed record WorkflowFix(
    string Id, string Title, string Why, string Area, SuggestionRisk Risk, FixSource Source, int Order,
    AreaAction? Remediation = null, string? SuggestionId = null, MemoryActionType? MemoryAction = null, string? MemoryTarget = null,
    bool NeedsAdmin = false, bool Slow = false, Changes.UndoSupport Undo = Changes.UndoSupport.Full, bool DefaultOn = true,
    string? UndoChip = null, string? AreaKey = null, IReadOnlyList<string>? Details = null, string? Module = null)
{
    /// <summary>Stable key for the area (grouping, remembered open areas). Always the untranslated name from the code, even if
    /// <see cref="Area"/> is ever shown translated.</summary>
    public string GroupKey => AreaKey ?? Area;
}

/// <param name="Changes">What the fix recorded in the undo journal while it ran (one line per setting, with its old value where known).</param>
public sealed record FixOutcome(string FixId, string Title, bool Success, string Message, bool Skipped = false, IReadOnlyList<FixChange>? Changes = null);

/// <summary>A Windows repair result (DISM RestoreHealth / SFC /scannow, or the re-scan after the restart) for the report,
/// in the check-finding shape: id, title, level, summary, evidence line and a detail table.</summary>
public sealed record RepairFinding(string Id, string Title, DiagnosticStatus Level, string Summary, string Evidence,
    IReadOnlyList<RepairDetail> Details, bool RebootRequired = false, bool AfterRestart = false);

public sealed record RepairDetail(string Label, string Value);

/// <summary>One undo-journal entry written while a fix ran, so the report can say exactly what changed and whether undo puts it back.</summary>
/// <param name="UndoneUtc">When this one change was undone from the report box (Undo / Reinstall); null while it's still in place.</param>
public sealed record FixChange(Guid JournalId, string Text, Changes.UndoSupport Undo, DateTimeOffset? UndoneUtc = null);

/// <summary>A restart the workflow asked Windows for. <paramref name="BootedUtc"/> is filled in once the app is running again on the new boot.</summary>
public sealed record WorkflowRestart(string Why, DateTimeOffset RequestedUtc, bool Accepted, DateTimeOffset? BootedUtc = null);

/// <summary>
/// Whether Windows signs this PC back in by itself after the workflow's restarts (shutdown /g): the PC's own automatic sign-in, or
/// Windows' "Use my sign-in info to automatically finish setting up after an update" (Automatic Restart Sign-On).
/// <paramref name="RestartSignOn"/> is null when it can't be told. The workflow never asks for or stores a password.
/// </summary>
/// <param name="SignInNotice">Windows shows a sign-in notice (LegalNoticeCaption/Text) at startup and signs nobody in until someone presses OK.</param>
public sealed record RestartSignInStatus(bool AlreadyAutomatic, bool? RestartSignOn, bool SignInNotice = false)
{
    public bool SignsInBySelf => !SignInNotice && (AlreadyAutomatic || RestartSignOn == true);
}

/// <summary>A check finding shown on the Review card with its severity (error vs warning).</summary>
public sealed record WorkflowFinding(string Text, bool IsError);

/// <summary>One test of a service as a check left it, for the first report and the before/after rows.</summary>
public sealed record ServiceTest(string Id, string Title, DiagnosticStatus Status, string Message);

/// <summary>
/// What one service runs: the shop's configuration the person picked, with their changes for this service only. Kept in the workflow's
/// saved state, so it survives the restarts; the PC's own test settings stay as they are.
/// </summary>
public sealed record ServicePlan
{
    public string? PresetId { get; init; }
    public string Name { get; init; } = "";
    /// <summary>Ticked test ids (<see cref="TestPlan.TestCatalog"/>).</summary>
    public IReadOnlyList<string> Tests { get; init; } = [];
    /// <summary>The benchmark's own tests (<see cref="TestPlan.BenchmarkTestList"/>). Null: whatever the Benchmark page has ticked (a service saved before this was recorded).</summary>
    public IReadOnlyList<string>? BenchmarkTests { get; init; }
    public bool MakeCertificate { get; init; }
    public TestPlan.StressLength StressLength { get; init; } = TestPlan.StressLength.Short;
    public DateTimeOffset StartedUtc { get; init; }
    /// <summary>
    /// The results the PC already had when the service started (check, when it ran). They stay on their own pages but aren't about this
    /// service. Recorded instead of comparing with <see cref="StartedUtc"/>: the service can correct the clock halfway.
    /// </summary>
    public IReadOnlyDictionary<string, DateTimeOffset> Earlier { get; init; } = new Dictionary<string, DateTimeOffset>();
    /// <summary>When the speed measurement the PC already had was taken.</summary>
    public DateTimeOffset? EarlierBenchmarkUtc { get; init; }
    /// <summary>What the first check found, before anything was changed.</summary>
    public IReadOnlyList<ServiceTest> First { get; init; } = [];
    public DateTimeOffset? FirstFinishedUtc { get; init; }
    public string? FirstReportPath { get; init; }
    /// <summary>The same tests after the fixes.</summary>
    public IReadOnlyList<ServiceTest> Last { get; init; } = [];
    public string? CertificatePath { get; init; }

    public bool Has(string testId) => Tests.Contains(testId, StringComparer.OrdinalIgnoreCase);
    [JsonIgnore] public bool Benchmark => Has(TestPlan.TestCatalog.Benchmark);
}

/// <summary>The benchmark passes of a finished run.</summary>
public sealed record WorkflowSpeed(BenchmarkRun? Before, BenchmarkRun? After)
{
    [JsonIgnore] public BenchmarkComparison Comparison => BenchmarkComparison.Build(Before, After);
}

/// <summary>Everything the workflow keeps across restarts (%ProgramData%\RemotePCDiagnostics\state\workflow.json, which only administrators can change). No passwords.</summary>
public sealed record WorkflowState
{
    /// <summary>Recommendation rules used to produce this review; zero denotes a legacy saved review.</summary>
    public int ReviewRulesVersion { get; init; }
    public WorkflowStage Stage { get; init; } = WorkflowStage.Idle;
    /// <summary>The service this run belongs to; null for a run started without one (the portal's workflow tools): every check, both benchmarks.</summary>
    public ServicePlan? Service { get; init; }
    public IReadOnlyList<WorkflowFix> Fixes { get; init; } = [];
    public IReadOnlyList<string> Approved { get; init; } = [];
    public IReadOnlyList<FixOutcome> Outcomes { get; init; } = [];
    public IReadOnlyList<string> Findings { get; init; } = [];
    public IReadOnlyList<WorkflowFinding> FindingItems { get; init; } = [];
    public IReadOnlyList<string> Recommendations { get; init; } = [];
    public string Machine { get; init; } = "";
    public string HardwareSummary { get; init; } = "";
    public string? Actor { get; init; }
    public DateTimeOffset? StartedUtc { get; init; }
    /// <summary>When the saved review snapshot was assembled, before remote user approval.</summary>
    public DateTimeOffset? ReviewedUtc { get; init; }
    public DateTimeOffset? FinishedUtc { get; init; }
    /// <summary>When the last restart was requested; used to tell whether the PC really restarted.</summary>
    public DateTimeOffset? RestartRequestedUtc { get; init; }
    /// <summary>The Dev Drive one of the fixes made ("E:\"): the after pass builds there.</summary>
    public string? NewDevDrive { get; init; }
    /// <summary>When the workflow started, Windows was set to sign the PC back in by itself after each restart (nothing was changed).</summary>
    public bool SignsInAfterRestart { get; init; }
    /// <summary>The "continue after sign-in" scheduled task was created; <see cref="ResumeTaskRemoved"/> = whether it's gone again (null = not tried yet).</summary>
    public bool ResumeTaskCreated { get; init; }
    public bool? ResumeTaskRemoved { get; init; }
    public IReadOnlyList<WorkflowRestart> Restarts { get; init; } = [];
    /// <summary>A pending restart was called off when the workflow was cancelled.</summary>
    public bool RestartAborted { get; init; }
    /// <summary>Fixes the checks found that the workflow doesn't offer, with the reason.</summary>
    public IReadOnlyList<string> NotOffered { get; init; } = [];
    /// <summary>Whether this run had an undo journal to read (so "no journal entries" really means nothing lasting changed).</summary>
    public bool ChangesTracked { get; init; }
    /// <summary>Undo-journal entries from before this run that "Undo all" would also put back.</summary>
    public int EarlierChanges { get; init; }
    public string? ReportPath { get; init; }
    /// <summary>The report exactly as saved, so the page shows the same thing as the file.</summary>
    public string? ReportHtml { get; init; }
    /// <summary>The speed this run measured, kept with its report: a benchmark somebody runs later belongs to the Benchmark page, not to this report.</summary>
    public WorkflowSpeed? Speed { get; init; }
    public string? Error { get; init; }
    public IReadOnlyList<string> Log { get; init; } = [];
    /// <summary>DISM/SFC repair results and the integrity re-scans after the restart.</summary>
    public IReadOnlyList<RepairFinding> RepairFindings { get; init; } = [];
    /// <summary>A repair asked for a restart (exit code 3010 or "restart" in its output); the workflow's restart after the fixes covers it.</summary>
    public bool RepairRebootPending { get; init; }
    /// <summary>Shop branding &amp; technician notes snapshotted when the client report was generated.</summary>
    public ShopBranding? Branding { get; init; }

    public bool IsApproved(string id) => Approved.Contains(id);

    /// <summary>The unattended half of a service call (restarts, benchmarks, fixes, report). <c>stop_run kind=workflow</c> stops these.
    /// Checking is not included: it has not left the PC's own session.</summary>
    public bool IsRunning => Stage is WorkflowStage.RestartBefore or WorkflowStage.BeforeBenchmark or WorkflowStage.Applying
        or WorkflowStage.RestartAfter or WorkflowStage.AfterBenchmark or WorkflowStage.Reporting;

    /// <summary>
    /// Stages the activity list and an RPCD update treat as running. Checking is included.
    /// Idle, Review, Done, Cancelled and Failed are not: a review parked on screen is waiting for a person, not running.
    /// </summary>
    public static bool IsActiveStage(WorkflowStage stage) => stage is WorkflowStage.Checking
        or WorkflowStage.RestartBefore or WorkflowStage.BeforeBenchmark or WorkflowStage.Applying
        or WorkflowStage.RestartAfter or WorkflowStage.AfterBenchmark or WorkflowStage.Reporting;

    private static readonly JsonSerializerOptions Json = new() { WriteIndented = true, Converters = { new JsonStringEnumConverter() } };
    public string ToJson() => JsonSerializer.Serialize(this, Json);
    public static WorkflowState? FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<WorkflowState>(json, Json); } catch (JsonException) { return null; }
    }
}

public interface IWorkflowStore
{
    WorkflowState? Load();
    void Save(WorkflowState state);
}

public sealed class FileWorkflowStore(string path, ILogger? log = null) : IWorkflowStore
{
    public static string DefaultPath() =>
        ProtectedState.PathFor(ProtectedState.WorkflowFile);

    public WorkflowState? Load()
    {
        try { return File.Exists(path) ? WorkflowState.FromJson(File.ReadAllText(path)) : null; }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warn($"Workflow state read failed: {ex.Message}"); return null; }
    }

    public void Save(WorkflowState state)
    {
        try
        {
            AtomicFile.WriteAllText(path, state.ToJson(), createDirectory: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warn($"Workflow state write failed: {ex.Message}"); }
    }
}

/// <summary>Windows pieces the workflow needs (Host implementation; fakes in tests).</summary>
public interface IWorkflowSystem
{
    /// <summary>Start this app again at the next sign-in, reconnecting to the same session: Task Scheduler starts the Agent with highest
    /// privileges (no UAC prompt), and the Agent starts the app un-elevated with its admin pipe. Registering it needs the Agent.</summary>
    Task<bool> RegisterResumeAsync(CancellationToken ct);
    /// <summary>Why the last <see cref="RegisterResumeAsync"/> failed although the Agent was there, in its words. Null when the Agent isn't connected.</summary>
    string? RegisterResumeError => null;
    /// <summary>Removes the task again; false when it's still there afterwards.</summary>
    Task<bool> RemoveResumeAsync(CancellationToken ct);
    Task<bool> RestartAsync(TimeSpan delay, string message, CancellationToken ct);
    /// <summary>What the last accepted <see cref="RestartAsync"/> means for signing in again. Null when there's nothing to say.</summary>
    string? RestartSignInNote => null;
    /// <summary>Whether Windows took the last restart as one that signs the same user back in; null when this system doesn't know.</summary>
    bool? RestartSignsBackIn => null;
    Task AbortRestartAsync(CancellationToken ct);
    /// <summary>Time since Windows started.</summary>
    TimeSpan Uptime { get; }
    /// <summary>How Windows signs back in after a restart. Read-only; needs no administrator.</summary>
    RestartSignInStatus GetRestartSignIn();
    /// <summary>Where the client report for <paramref name="when"/> is saved (full path).</summary>
    string ReportFile(DateTimeOffset when);
    /// <summary>Where a 1-page buyer Hardware QA certificate is saved (full path).</summary>
    string CertificateFile(DateTimeOffset when, string certificateId) =>
        Path.Combine(Path.GetDirectoryName(ReportFile(when)) ?? Path.GetTempPath(), $"Hardware QA Certificate {certificateId}.html");
    /// <summary>Saves the client report to <paramref name="path"/> (from <see cref="ReportFile"/>).</summary>
    void SaveReport(string path, string html);
}
