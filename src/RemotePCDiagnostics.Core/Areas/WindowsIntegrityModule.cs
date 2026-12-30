using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>
/// Read-only Windows integrity scan (one run of a system tool, live percent, cancel). <see cref="DismScanHealthModule"/> and
/// <see cref="SfcVerifyOnlyModule"/> supply the tool, its arguments and how to read its output. The log helpers here are shared
/// with <see cref="WindowsRepair"/>.
/// </summary>
public interface IWindowsIntegrityScanModule
{
}

public interface IWindowsIntegrityOrchestrator : IWindowsIntegrityScanModule
{
}

public abstract class WindowsIntegrityModule(SystemCommandRunner commands) : CancellableAreaModuleBase(commands.Log), IDiagnosticModule, IWindowsIntegrityScanModule // IDiagnosticModule relisted so IncludeInRunAll below reimplements it
{
    public bool IncludeInRunAll => false;
    /// <summary>
    /// One integrity scan at a time across DISM and SFC: both use the Windows servicing stack (TrustedInstaller), and run together one of
    /// them stops without a result. A second scan waits for the first to finish.
    /// </summary>
    private static readonly SemaphoreSlim ServicingGate = new(1, 1);
    private static string? _runningScan;
    private static readonly TimeSpan ScanLimit = TimeSpan.FromMinutes(30);

    /// <summary>The last scan was still going when its time ran out, so a missing result is not a failed start.</summary>
    protected bool RanOutOfTime { get; private set; }

    /// <summary>Executable in the Windows system directory ("dism.exe", "sfc.exe").</summary>
    protected abstract string ToolExe { get; }
    protected abstract string[] Arguments { get; }
    /// <summary>Status and summary for the scan's (NUL-free, trimmed) output. <paramref name="result"/> is null when the tool didn't return.</summary>
    protected abstract (DiagnosticStatus Status, string Summary) Interpret(string output, RemotePCDiagnostics.Core.Osquery.ProcessResult? result);
    /// <summary>False: a scan that didn't return (start failure, timeout) is reported as failed straight away.</summary>
    protected virtual bool InterpretWithoutResult => false;
    /// <summary>Strips tool noise (progress bars) from the output shown to the user.</summary>
    protected virtual string CleanOutput(string output) => output;
    /// <summary>Called just before the tool starts (e.g. to note where the servicing logs end).</summary>
    protected virtual void OnScanStarting() { }
    /// <summary>Extra detail rows when the scan didn't come back clean.</summary>
    protected virtual void AddProblemEvidence(List<AreaRow> rows) { }
    /// <summary>Rows that depend on the result's status (e.g. what to do next), added after the problem evidence.</summary>
    protected virtual void AddStatusRows(List<AreaRow> rows, DiagnosticStatus status) { }
    /// <summary>The single repair steps the card offers for this result, each run alone; null for none.</summary>
    protected virtual IReadOnlyList<AreaAction>? CardActions(DiagnosticStatus status) => null;
    /// <summary>
    /// Called when <see cref="Interpret"/> found neither corruption nor a clean result (or the tool didn't return): why the scan gave no
    /// verdict. A reason records the run as "Couldn't run" with that reason instead of Critical, since nothing showed corruption.
    /// Null keeps the Critical result.
    /// </summary>
    protected virtual string? CouldNotRunReason(string output, RemotePCDiagnostics.Core.Osquery.ProcessResult? result) => null;

    protected override string FailedMessage => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Failure.WindowsIntegrity", ElevationService.AdminRepairHint);

    protected override async Task<AreaReport> CollectCancellableAsync(IProgress<string>? progress, CancellationToken scanCt, CancellationToken callerCt)
    {
        progress.ReportStep(0, 100, Localization.CoreText.L("Integrity.CheckingProgress"));
        var exe = SystemCommandRunner.SystemTool(ToolExe);
        var args = Arguments;
        var gateTaken = false;
        RemotePCDiagnostics.Core.Osquery.ProcessResult? result;
        try
        {
            await WaitForServicingGateAsync(progress, scanCt, callerCt).ConfigureAwait(false);
            gateTaken = true;
            Volatile.Write(ref _runningScan, DisplayName);
            OnScanStarting();
            var started = System.Diagnostics.Stopwatch.GetTimestamp();
            result = await RunToolWithProgressAsync(exe, args, progress, scanCt).ConfigureAwait(false);
            RanOutOfTime = result is null && System.Diagnostics.Stopwatch.GetElapsedTime(started) >= ScanLimit;
            scanCt.ThrowIfCancellationRequested();
        }
        catch (OperationCanceledException) when (scanCt.IsCancellationRequested && !callerCt.IsCancellationRequested)
        {
            return new([], Localization.CoreText.L("Integrity.Cancelled"), DiagnosticStatus.Warning, Cancelled: true);
        }
        finally
        {
            ReleaseServicingGate(gateTaken);
        }

        return BuildIntegrityReport(exe, args, result);
    }

    private async Task WaitForServicingGateAsync(IProgress<string>? progress, CancellationToken scanToken, CancellationToken ct)
    {
        if (await ServicingGate.WaitAsync(0, ct).ConfigureAwait(false))
            return;
        var other = Volatile.Read(ref _runningScan) ?? Localization.CoreText.L("Integrity.AnotherScan");
        progress?.Report(Localization.CoreText.L("Integrity.WaitingProgress", other));
        RaiseUpdated(new DiagnosticResult<double>(Name, DiagnosticStatus.Running, Localization.CoreText.L("Integrity.WaitingStatus", other), DateTimeOffset.Now, 0));
        await ServicingGate.WaitAsync(scanToken).ConfigureAwait(false);
    }

    private Task<RemotePCDiagnostics.Core.Osquery.ProcessResult?> RunToolWithProgressAsync(
        string exe, string[] args, IProgress<string>? progress, CancellationToken scanCt)
    {
        double lastPercent = -1;
        long lastEmitTickMs = 0;
        var started = DateTimeOffset.Now;
        return commands.RunAsync(exe, args, ScanLimit, scanCt, line =>
        {
            if (scanCt.IsCancellationRequested) return;
            if (!TryAcceptProgressPercent(line, ref lastPercent, ref lastEmitTickMs, out var percent)) return;
            progress.ReportStep((int)Math.Round(percent), 100, Localization.CoreText.L("Integrity.Scanning"));
            RaiseUpdated(new DiagnosticResult<double>(Name, DiagnosticStatus.Running, Localization.CoreText.L("Integrity.ScanPercentComplete", Math.Round(percent, MidpointRounding.AwayFromZero).ToString("0", System.Globalization.CultureInfo.InvariantCulture)), started, percent));
        });
    }

    private void ReleaseServicingGate(bool gateTaken)
    {
        if (gateTaken)
        {
            Volatile.Write(ref _runningScan, null);
            ServicingGate.Release();
        }
    }

    private AreaReport BuildIntegrityReport(string exe, string[] args, RemotePCDiagnostics.Core.Osquery.ProcessResult? result)
    {
        if (result is null && !InterpretWithoutResult)
            return CouldNotRunReason("", null) is { } why ? new([], why, DiagnosticStatus.Error) { CouldNotRunReason = why } : AreaReport.Failed(FailedMessage);

        var output = CleanOutput((result?.StdOut + "\n" + result?.StdErr).Replace("\0", "").Trim());
        var (status, summary) = Interpret(output, result);
        var couldNotRun = status == DiagnosticStatus.Error ? CouldNotRunReason(output, result) : null;
        if (couldNotRun is not null) summary = couldNotRun;
        var rows = new List<AreaRow>
        {
            new(AreaLevel.Neutral, ["Command", $"{Path.GetFileName(exe)} {string.Join(' ', args)}"]),
            new(AreaLevel.Neutral, ["Output", output.Length > 12000 ? output[^12000..] : output])
        };
        if (status != DiagnosticStatus.Ok) AddProblemEvidence(rows);
        AddStatusRows(rows, status);

        var cardLevel = status switch
        {
            DiagnosticStatus.Ok => AreaLevel.Ok,
            DiagnosticStatus.Warning => AreaLevel.Warning,
            _ when couldNotRun is not null => AreaLevel.Warning,
            _ => AreaLevel.Error
        };
        var meta = result is null ? Localization.CoreText.L("Integrity.NoExitCode") : Localization.CoreText.L("Integrity.ExitCode", result.ExitCode);
        return new([new("integrity", DisplayName, cardLevel, summary, meta,
            ["Detail", "Value"], rows, Actions: CardActions(status) is { Count: > 0 } actions ? actions : null)], summary, status)
        { CouldNotRunReason = couldNotRun };
    }

    internal const long ProgressThrottleMs = 500;

    /// <summary>
    /// Parses a monotonically increasing percentage (0..100) from a DISM/SFC output line and throttles
    /// emissions to at most once every <paramref name="minIntervalMs"/> ms (always emitting the first reading
    /// and 100%). Shared between integrity scans and <see cref="WindowsRepair"/>.
    /// </summary>
    internal static bool TryAcceptProgressPercent(
        string line,
        ref double lastPercent,
        ref long lastEmitTickMs,
        out double percent,
        long minIntervalMs = ProgressThrottleMs,
        long? nowTickMs = null)
    {
        percent = 0;
        var match = System.Text.RegularExpressions.Regex.Match(line.Replace("\0", ""), @"(?<![\d.])(\d{1,3}(?:[.,]\d+)?)\s*%", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(2));
        if (!match.Success
            || !double.TryParse(match.Groups[1].Value.Replace(',', '.'),
                System.Globalization.NumberStyles.AllowDecimalPoint,
                System.Globalization.CultureInfo.InvariantCulture,
                out var parsed)
            || parsed > 100
            || parsed <= lastPercent)
        {
            return false;
        }

        var now = nowTickMs ?? Environment.TickCount64;
        var isFirst = lastPercent < 0;
        var isComplete = parsed >= 100;
        if (!isFirst && !isComplete && minIntervalMs > 0 && now - lastEmitTickMs < minIntervalMs)
            return false;

        lastPercent = parsed;
        lastEmitTickMs = now;
        percent = parsed;
        return true;
    }

    /// <summary>Warning when corruption was reported, Ok when the clean message came with exit code 0, otherwise Error.</summary>
    protected static DiagnosticStatus Classify(bool corrupt, bool clean, RemotePCDiagnostics.Core.Osquery.ProcessResult? result) =>
        corrupt ? DiagnosticStatus.Warning : clean && result?.ExitCode == 0 ? DiagnosticStatus.Ok : DiagnosticStatus.Error;

    protected static bool Contains(string output, string text) => output.Contains(text, StringComparison.OrdinalIgnoreCase);

    /// <summary>The tool's last line that isn't a progress line ("Verification 42% complete."), capped at 200 characters; null for none.</summary>
    public static string? LastMessageLine(string output)
    {
        var line = output.Split(['\r', '\n'], StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries)
            .LastOrDefault(l => !l.Contains('%'));
        return line is null ? null : line.Length > 200 ? line[..200] + "…" : line;
    }

    /// <summary>%windir%\Logs\<paramref name="folder"/>\<paramref name="file"/>.</summary>
    internal static string WindowsLog(string folder, string file) =>
        Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Logs", folder, file);

    internal static long? LogLength(string path)
    {
        try { return new FileInfo(path).Length; }
        catch (FileNotFoundException) { return 0; }
        catch (DirectoryNotFoundException) { return 0; }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return null; }
    }

    internal static string SummarizeCbs(string excerpt)
    {
        var findings = System.Text.RegularExpressions.Regex.Matches(excerpt,
            @"(?im)\b(?<kind>CSI (?:Payload|Manifest|Metadata) Corrupt(?:ion)?|CBS (?:MUM|CAT) (?:Missing|Corrupt))\s+(?:\([nw]\)\s*)?(?<item>[^\r\n]+)",
            System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(2))
            .Select(match => $"{match.Groups["kind"].Value} · {match.Groups["item"].Value.Trim()}")
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        if (findings.Count > 0)
            return (LastCount(excerpt, "Total Detected Corruption:") is { } total ? $"{total} corrupt files in the store.\n" : "")
                + string.Join("\n", findings.Take(8)) + (findings.Count > 8 ? "\nMore entries are available in the excerpt below." : "");

        var codes = System.Text.RegularExpressions.Regex.Matches(excerpt, @"(?i)\b0x8[0-9a-f]{7}\b", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(2))
            .Select(match => match.Value).Distinct(StringComparer.OrdinalIgnoreCase).Take(5).ToList();
        return codes.Count > 0
            ? $"CBS recorded servicing errors ({string.Join(", ", codes)}). The excerpt did not identify a specific corrupt file or package."
            : excerpt.Contains('\n')
                ? "The CBS excerpt did not identify a specific corrupt file or package. See the log excerpts for context."
                : excerpt;
    }

    /// <summary>The number after the last <paramref name="label"/> in a CBS log excerpt, or null.</summary>
    internal static int? LastCount(string excerpt, string label)
    {
        var at = excerpt.LastIndexOf(label, StringComparison.OrdinalIgnoreCase);
        if (at < 0) return null;
        var line = excerpt[(at + label.Length)..].TrimStart(' ', '\t');
        var end = line.IndexOfAny(['\r', '\n']);
        return int.TryParse((end < 0 ? line : line[..end]).Trim(), out var n) ? n : null;
    }

    internal static string ReadLogEvidence(string path, long? offset)
    {
        if (offset is null) return "The log could not be read before the scan.";
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length < offset.Value) return "The log rotated during the scan. Check the archived servicing logs.";
            const int maxBytes = 1024 * 1024;
            var end = stream.Length;
            var start = Math.Max(offset.Value, end - maxBytes);
            stream.Position = start;
            var bytes = new byte[(int)(end - start)];
            var count = stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            var lines = System.Text.Encoding.UTF8.GetString(bytes, 0, count).Split('\n', StringSplitOptions.TrimEntries);
            var findings = lines.Where(line =>
                System.Text.RegularExpressions.Regex.IsMatch(line, @"(?i)\b(?:corrupt(?:ion|ed)?|missing|error|failed|HRESULT)\b", System.Text.RegularExpressions.RegexOptions.None, TimeSpan.FromSeconds(2))
                && !line.Contains("No component store corruption", StringComparison.OrdinalIgnoreCase))
                .Distinct().TakeLast(30).Select(line => line.Length > 500 ? line[..500] + "…" : line).ToList();
            return findings.Count == 0 ? "No matching details in the log excerpt." : string.Join("\n", findings);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            return "The servicing log is missing or inaccessible.";
        }
    }

    /// <summary>Lines appended to a log since <paramref name="offset"/> (last 1 MB at most); empty when unreadable.</summary>
    internal static IReadOnlyList<string> ReadNewLines(string path, long? offset)
    {
        if (offset is null) return [];
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            if (stream.Length < offset.Value) return [];
            var start = Math.Max(offset.Value, stream.Length - 1024 * 1024);
            stream.Position = start;
            var bytes = new byte[(int)(stream.Length - start)];
            var count = stream.ReadAtLeast(bytes, bytes.Length, throwOnEndOfStream: false);
            return System.Text.Encoding.UTF8.GetString(bytes, 0, count).Split('\n', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException) { return []; }
    }
}
