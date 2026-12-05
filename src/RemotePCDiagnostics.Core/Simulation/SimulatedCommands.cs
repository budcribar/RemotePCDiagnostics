using System.Text.Json;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Recording;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// What one command does on the simulated PC (docs/simulation.md): matched by the program's file name and its exact argument list, never by
/// a pattern. It answers with <see cref="ExitCode"/>, <see cref="StdOut"/> and <see cref="StdErr"/> and leaves <see cref="Edits"/> on the
/// simulated state. An undo command names the effect it takes off in <see cref="Undoes"/>.
/// </summary>
public sealed record FixEffect
{
    /// <summary>A short stable id, such as "wuauserv-auto"; an undo names it in <see cref="Undoes"/>.</summary>
    public string Id { get; init; } = "";

    /// <summary>The program, as a file name (sc.exe, powercfg.exe, powershell.exe); the folder is ignored and case doesn't matter.</summary>
    public string Tool { get; init; } = "";

    public List<string> Args { get; init; } = [];
    public int ExitCode { get; init; }
    public string StdOut { get; init; } = "";
    public string StdErr { get; init; } = "";
    public List<RowEdit> Edits { get; init; } = [];

    /// <summary>The id of the effect this command takes off again, or null.</summary>
    public string? Undoes { get; init; }

    public bool Matches(string fileName, IReadOnlyList<string> arguments) =>
        RecordedCall.FileKey(Tool) == RecordedCall.FileKey(fileName) && Args.SequenceEqual(arguments, StringComparer.Ordinal);
}

/// <summary>The commands the simulated PC knows how to change itself with, from one or more fix-effects.json files.</summary>
public sealed class FixEffectCatalog(IEnumerable<FixEffect> effects)
{
    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { ReadCommentHandling = JsonCommentHandling.Skip, AllowTrailingCommas = true };

    public IReadOnlyList<FixEffect> Effects { get; } = [.. effects];

    public FixEffect? Find(string fileName, IReadOnlyList<string> arguments) => Effects.FirstOrDefault(e => e.Matches(fileName, arguments));

    public static FixEffectCatalog Parse(string json) => new(JsonSerializer.Deserialize<List<FixEffect>>(json, Json) ?? []);

    public static FixEffectCatalog Load(params string[] files) =>
        new(files.Where(File.Exists).SelectMany(f => Parse(File.ReadAllText(f)).Effects));

    public static readonly FixEffectCatalog Empty = new([]);
}

/// <summary>
/// The things the simulated PC was asked to do and couldn't, because neither a fix effect nor the recording covers them. Nothing on the
/// PC ran. Tests treat any gap as a failure; the demo profile must have none for the fixes its checks offer.
/// </summary>
public sealed class SimulationGaps
{
    private readonly List<string> _gaps = [];

    public event Action<string>? Added;

    public IReadOnlyList<string> All { get { lock (_gaps) return [.. _gaps]; } }

    public void Add(string what)
    {
        lock (_gaps)
        {
            if (_gaps.Contains(what)) return;
            _gaps.Add(what);
        }
        Added?.Invoke(what);
    }
}

/// <summary>
/// Starts no process at all: a command a fix effect covers changes the simulated state and answers as the effect says; any other command gets
/// its answer from the recording (the read-only tools the checks run); anything else is a <see cref="SimulationGaps">gap</see>.
/// </summary>
public sealed class SimulatedProcessLauncher(FixEffectCatalog effects, SimulationState state, IProcessLauncher recorded, SimulationGaps gaps,
    Func<DateTimeOffset>? now = null) : IProcessLauncher
{
    public const string NotSimulated = "Not simulated on this PC. Nothing on the PC was changed.";

    public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (effects.Find(fileName, arguments) is { } effect)
        {
            if (effect.Undoes is { } undone) state.Undo(undone);
            if (effect.Edits.Count > 0) state.Apply(effect.Id, effect.Edits, (now ?? (() => DateTimeOffset.Now))());
            return Task.FromResult(new ProcessResult(effect.ExitCode, effect.StdOut, effect.StdErr));
        }
        return AnswerFromRecordingAsync(fileName, arguments, timeout, cancellationToken);
    }

    private async Task<ProcessResult> AnswerFromRecordingAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct)
    {
        var answer = await recorded.RunAsync(fileName, arguments, timeout, ct).ConfigureAwait(false);
        if (answer.ExitCode == 1 && answer.StdErr == "Not in the recording.")
        {
            gaps.Add($"command {RecordedCall.FileKey(fileName)} {string.Join(' ', arguments)}");
            return new ProcessResult(1, "", NotSimulated);
        }
        return answer;
    }
}
