using System.Diagnostics;
using System.Text.Json;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// Compact live activity snapshot written by the RPCD UI via <see cref="ProtectedState.ActivityFile"/> and read by the
/// Fleet Agent for its relay heartbeat, so the Admin Portal can show what each computer is doing (stress tests, benchmarks,
/// diagnostic checks, fixes, or service workflows) in real time without polling the session.
/// </summary>
public sealed record AgentActivityReport(int Pid, DateTimeOffset UpdatedUtc, string Kind, string Summary)
{
    /// <summary>The kind the Agent reports while RPCD is being updated. The app never writes it.</summary>
    public const string UpdateKind = "update";
    public const int MaxKindChars = 32;
    public const int MaxSummaryChars = 160;
    public static readonly TimeSpan DefaultMaxAge = TimeSpan.FromMinutes(2);

    private static readonly JsonSerializerOptions JsonOptions = new(JsonSerializerDefaults.Web);

    public string ToJson() => JsonSerializer.Serialize(this, JsonOptions);

    public static AgentActivityReport? FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            var r = JsonSerializer.Deserialize<AgentActivityReport>(json, JsonOptions);
            if (r is null) return null;
            if (r.Kind is null || r.Kind.Length > MaxKindChars) return null;
            if (r.Summary is null || r.Summary.Length > MaxSummaryChars) return null;
            return r;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>
    /// Formats an <see cref="AgentExports.ActivitySnapshot"/> into a concise <c>(Kind, Summary)</c> pair suitable for
    /// the Portal computer card. Returns <c>("", "")</c> when idle.
    /// </summary>
    public static (string Kind, string Summary) FormatFromSnapshot(AgentExports.ActivitySnapshot s)
    {
        if (s.StressSuite is { Finished: false } stress)
        {
            var step = stress.Index > 0 && stress.Total > 0 ? $" {stress.Index}/{stress.Total}" : "";
            var cur = !string.IsNullOrWhiteSpace(stress.CurrentDisplayName) ? $" · {stress.CurrentDisplayName.Trim()}" : "";
            return ("stress_suite", Clamp($"Stress tests{step}{cur}"));
        }

        if (s.BenchmarkRunning is { } phase || s.BenchmarkSettling)
        {
            var detail = !string.IsNullOrWhiteSpace(s.BenchmarkProgress)
                ? $" · {s.BenchmarkProgress.Trim()}"
                : s.BenchmarkSettling ? " · Settling" : "";
            return ("benchmark", Clamp($"Benchmarking{detail}"));
        }

        if (s.Fix is { } fix)
        {
            var title = !string.IsNullOrWhiteSpace(fix.Title) ? $" · {fix.Title.Trim()}" : "";
            return ("fix", Clamp($"Applying fix{title}"));
        }

        if (s.Workflow is { } wf && Workflow.WorkflowState.IsActiveStage(wf.Stage) && wf.Busy)
        {
            var status = !string.IsNullOrWhiteSpace(wf.Status) ? $" · {wf.Status.Trim()}" : $" · {wf.Stage}";
            return ("service_workflow", Clamp($"Workflow{status}"));
        }

        if (s.Sequence is { } seq)
        {
            var label = seq.Group == CheckGroup.Stress ? "Stress tests" : "Running checks";
            var kind = seq.Group == CheckGroup.Stress ? "stress_suite" : "sequence";
            var step = seq.Progress is { Index: > 0, Total: > 0 } p ? $" {p.Index}/{p.Total}" : "";
            var cur = !string.IsNullOrWhiteSpace(seq.Progress?.Current) ? $" · {seq.Progress!.Current!.Trim()}" : "";
            return (kind, Clamp($"{label}{step}{cur}"));
        }

        var checks = s.RunningChecks.Where(c => !c.BackgroundAutoRun).ToList();
        if (checks.Count == 0)
            checks = s.RunningChecks.ToList();
        if (checks.Count == 1)
        {
            var c = checks[0];
            var name = !string.IsNullOrWhiteSpace(c.Title) ? c.Title.Trim() : c.Id;
            var prog = c.Progress is { Step: > 0, Total: > 0 } cp
                ? $" ({cp.Step}/{cp.Total})"
                : !string.IsNullOrWhiteSpace(c.Progress?.Message) ? $" · {c.Progress!.Message!.Trim()}" : "";
            return ("check", Clamp($"Running {name}{prog}"));
        }
        if (checks.Count > 1)
        {
            var first = !string.IsNullOrWhiteSpace(checks[0].Title) ? checks[0].Title.Trim() : checks[0].Id;
            return ("check", Clamp($"Running {checks.Count} checks · {first}"));
        }

        return ("", "");
    }

    /// <summary>
    /// Reads the current activity from <c>stateFolder/activity.json</c>. Returns <c>("", "")</c> when missing, stale,
    /// or when the reporting process has exited.
    /// </summary>
    public static (string Kind, string Summary) ReadCurrent(
        string stateFolder,
        DateTimeOffset nowUtc,
        TimeSpan? maxAge = null,
        Func<int, bool>? isProcessAlive = null)
    {
        var path = Path.Combine(stateFolder, ProtectedState.ActivityFile);
        try
        {
            if (!File.Exists(path)) return ("", "");
            var report = FromJson(File.ReadAllText(path));
            if (report is null || string.IsNullOrWhiteSpace(report.Summary)) return ("", "");
            if (nowUtc - report.UpdatedUtc > (maxAge ?? DefaultMaxAge)) return ("", "");
            if (report.Pid > 0 && !(isProcessAlive ?? IsProcessRunning)(report.Pid)) return ("", "");
            return (report.Kind, report.Summary);
        }
        catch
        {
            return ("", "");
        }
    }

    private static bool IsProcessRunning(int pid)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            return !p.HasExited;
        }
        catch
        {
            return false;
        }
    }

    private static string Clamp(string s) => s.Length <= MaxSummaryChars ? s : s[..(MaxSummaryChars - 1)] + "…";
}
