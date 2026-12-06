using System.IO.Compression;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.DataSources;

namespace RemotePCDiagnostics.Core.Recording;

/// <summary>
/// "Record the checks" (started from Admin): the answers the checks get while it runs are kept, then saved scrubbed as a recording folder
/// with the results the checks showed (<see cref="RecordedResults"/>), so a replay can be compared with the real run. The app's sources are
/// always wrapped (<see cref="RecordReplaySwitches.UseRecorder(Microsoft.Extensions.DependencyInjection.IServiceCollection, CallRecorder, Action{IWmiSource})"/>);
/// the recorder keeps nothing outside a recording.
/// </summary>
/// <param name="calls">The recorder every source writes to.</param>
/// <param name="stopsRecorder">False when something else keeps the recorder on (RPCD_LOG): starting and stopping then only mark the range.</param>
public sealed class ChecksRecording(CallRecorder calls, string appVersion, bool stopsRecorder = true, Func<DateTimeOffset>? now = null)
{
    private readonly Func<DateTimeOffset> _now = now ?? (() => DateTimeOffset.Now);
    private readonly object _gate = new();
    private IWmiSource? _describe;
    private DateTimeOffset _started;
    private int _firstCall;

    public CallRecorder Calls { get; } = calls;

    /// <summary>Whether a recording is running.</summary>
    public bool IsRecording { get; private set; }

    /// <summary>The WMI source (not recorded) the PC is described with when the recording is saved.</summary>
    public void DescribeWith(IWmiSource wmi) => _describe ??= wmi;

    /// <summary>Starts keeping answers. False when a recording is already running.</summary>
    public bool Start()
    {
        lock (_gate)
        {
            if (IsRecording) return false;
            if (stopsRecorder) Calls.Clear();
            _firstCall = stopsRecorder ? 0 : Calls.Snapshot().Count;
            _started = _now();
            IsRecording = true;
            if (stopsRecorder) Calls.Enabled = true;
            return true;
        }
    }

    /// <summary>Stops keeping answers and forgets them, without saving.</summary>
    public void Cancel()
    {
        lock (_gate)
        {
            if (!IsRecording) return;
            IsRecording = false;
            if (stopsRecorder) { Calls.Enabled = false; Calls.Clear(); }
        }
    }

    /// <summary>
    /// Stops keeping answers and saves the recording, scrubbed, under <paramref name="root"/> with <paramref name="results"/> (what the checks
    /// showed). Returns the folder written.
    /// </summary>
    public string Stop(string root, IEnumerable<DiagnosticResult> results, CancellationToken ct = default)
    {
        List<RecordedCall> kept;
        DateTimeOffset started;
        lock (_gate)
        {
            if (!IsRecording) throw new InvalidOperationException("No recording is running.");
            IsRecording = false;
            if (stopsRecorder) Calls.Enabled = false;
            kept = Calls.Snapshot().Skip(_firstCall).ToList();
            if (stopsRecorder) Calls.Clear();
            started = _started;
        }
        var machine = RecordingFolder.Describe(_describe, appVersion,
            $"Recorded by the app (record the checks) from {started:yyyy-MM-dd HH:mm} to {_now():HH:mm}.", ct);
        return RecordingFolder.Write(root, machine, started, kept, results);
    }

    /// <summary>The recording folder as a zip file's bytes (a recording compresses to about a tenth).</summary>
    public static byte[] Zip(string folder)
    {
        using var buffer = new MemoryStream();
        using (var zip = new ZipArchive(buffer, ZipArchiveMode.Create, leaveOpen: true))
            foreach (var file in Directory.EnumerateFiles(folder, "*", SearchOption.AllDirectories))
                zip.CreateEntryFromFile(file, Path.GetRelativePath(folder, file).Replace('\\', '/'), CompressionLevel.Optimal);
        return buffer.ToArray();
    }
}

/// <summary>Writing a recording folder: shared by the app's recordings (RPCD_LOG and "record the checks").</summary>
public static class RecordingFolder
{
    public const string ScrubReportFile = "scrub-report.txt";

    /// <summary>
    /// Scrubs <paramref name="calls"/> and saves them as &lt;product id&gt;-&lt;start time&gt; under <paramref name="root"/>, with
    /// <paramref name="results"/> (what the checks showed) scrubbed by the same scrubber, so their placeholders match the answers'.
    /// </summary>
    public static string Write(string root, RecordedMachine machine, DateTimeOffset started, List<RecordedCall> calls,
        IEnumerable<DiagnosticResult>? results = null)
    {
        var scrubber = new RecordingScrubber(Environment.MachineName, MachineDescription.UserNames());
        var recording = scrubber.Scrub(new MachineRecording { Machine = machine, CapturedAt = started, Calls = calls });
        var folder = Path.Combine(root, MachineDescription.Safe(machine.ProductId) + "-" + started.ToString("yyyyMMdd-HHmm"));
        recording.Save(folder);
        if (results is not null) RecordedResults.Save(folder, results, scrubber);
        File.WriteAllLines(Path.Combine(folder, ScrubReportFile),
            ["Replaced before saving (placeholder kind: count):", .. scrubber.Counts.Select(c => $"  {c.Key}: {c.Value}")]);
        return folder;
    }

    /// <summary>Which PC this is, from <paramref name="wmi"/>; "unknown" (with the reason in the notes) when it can't be read.</summary>
    public static RecordedMachine Describe(IWmiSource? wmi, string appVersion, string note, CancellationToken ct = default)
    {
        if (wmi is null) return new RecordedMachine { ProductId = "unknown", AppVersion = appVersion, Notes = note };
        try
        {
            // The app never runs as administrator; its WMI answers come from the Agent, which does.
            var m = MachineDescription.DescribeAsync(wmi, appVersion, elevated: false, ct).GetAwaiter().GetResult();
            return m with { Notes = note };
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return new RecordedMachine { ProductId = "unknown", AppVersion = appVersion, Notes = note + " The PC couldn't be described: " + ex.Message };
        }
    }
}

/// <summary>
/// The results the checks showed during a recording, kept in its <see cref="Folder"/> folder as one normalized JSON file per check (the same
/// form as the replay tests' snapshots), so a replay of the recording can be checked against what the PC really showed.
/// </summary>
public static class RecordedResults
{
    public const string Folder = "results";

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>What is compared: the verdict and the whole report, without the run's time, and without the events' review keys, which hash
    /// the name of the PC the check runs on (<see cref="Areas.EventReviews.Key"/>).</summary>
    public static string Normalize(DiagnosticResult r)
    {
        var node = JsonSerializer.SerializeToNode(new { r.ModuleName, r.Status, r.Message, Report = r.Payload }, Json)!;
        DropReviewKeys(node);
        return node.ToJsonString(Json).Replace("\r\n", "\n") + "\n";
    }

    /// <summary>Saves each result (one per check) under <paramref name="recordingFolder"/>, scrubbed by <paramref name="scrubber"/> (the one
    /// that scrubbed the answers, so the placeholders match).</summary>
    public static void Save(string recordingFolder, IEnumerable<DiagnosticResult> results, RecordingScrubber scrubber)
    {
        var dir = Path.Combine(recordingFolder, Folder);
        Directory.CreateDirectory(dir);
        foreach (var r in results)
            File.WriteAllText(Path.Combine(dir, FileName(r.ModuleName)), Pretty(scrubber.Document(Normalize(r))));
    }

    /// <summary>
    /// <paramref name="r"/> in the form a saved result has, to compare a replay of the recording with <see cref="Load"/>. Replayed answers
    /// already carry the recording's placeholders, which scrubbing keeps as they are.
    /// </summary>
    public static string AsSaved(DiagnosticResult r) =>
        Pretty(new RecordingScrubber(Environment.MachineName, MachineDescription.UserNames()).Document(Normalize(r)));

    /// <summary>The scrubber writes JSON compactly: indent it again so it reads like a snapshot.</summary>
    private static string Pretty(string json)
    {
        try { return (JsonNode.Parse(json)?.ToJsonString(Json) ?? json).Replace("\r\n", "\n") + "\n"; }
        catch (JsonException) { return json; }
    }

    /// <summary>The saved result of <paramref name="check"/>, or null when the recording has none.</summary>
    public static string? Load(string recordingFolder, string check)
    {
        var path = Path.Combine(recordingFolder, Folder, FileName(check));
        return File.Exists(path) ? File.ReadAllText(path).Replace("\r\n", "\n") : null;
    }

    /// <summary>The checks whose results the recording holds.</summary>
    public static IReadOnlyList<string> Checks(string recordingFolder)
    {
        var dir = Path.Combine(recordingFolder, Folder);
        return Directory.Exists(dir) ? [.. Directory.EnumerateFiles(dir, "*.json").Select(f => Path.GetFileNameWithoutExtension(f)).Order(StringComparer.Ordinal)] : [];
    }

    private static string FileName(string check) => MachineDescription.Safe(check) + ".json";

    private static void DropReviewKeys(JsonNode? node)
    {
        if (node is JsonObject o)
        {
            o.Remove("reviewKeys");
            foreach (var (_, child) in o.ToList()) DropReviewKeys(child);
        }
        else if (node is JsonArray a)
            foreach (var child in a) DropReviewKeys(child);
    }
}
