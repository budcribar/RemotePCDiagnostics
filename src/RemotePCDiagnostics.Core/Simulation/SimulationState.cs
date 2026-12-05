using System.Text.Json;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.Recording;

namespace RemotePCDiagnostics.Core.Simulation;

/// <summary>
/// One change a simulated fix made: in every recorded answer of <see cref="Kind"/> (whose question contains <see cref="QueryContains"/>, when
/// set), each row whose columns equal <see cref="Where"/> gets the values in <see cref="Set"/>. Only columns the row already has are set,
/// so an edit never invents data a real PC wouldn't report.
/// </summary>
public sealed record RowEdit
{
    /// <summary>"wmi" or "registry" (<see cref="RecordedCall.WmiKind"/>, <see cref="RecordedCall.RegistryKind"/>).</summary>
    public string Kind { get; init; } = RecordedCall.WmiKind;

    /// <summary>Only answers whose namespace or question contains this text (ignoring case), such as "win32_service"; null for all.</summary>
    public string? QueryContains { get; init; }

    /// <summary>Column values a row must have, compared as text ignoring case.</summary>
    public Dictionary<string, string> Where { get; init; } = [];

    /// <summary>The new values, as text (numbers and true/false are written as numbers and booleans when the recorded value was one).</summary>
    public Dictionary<string, string> Set { get; init; } = [];
}

/// <summary>The edits one simulated fix left on the PC, under the fix's own id so its undo can take them off again.</summary>
public sealed record AppliedEffect(string EffectId, DateTimeOffset AppliedAt, IReadOnlyList<RowEdit> Edits);

/// <summary>
/// The simulated PC's state: the recording, plus the edits every simulated fix has made since the last reset, saved in the simulated copy's
/// own folder so they survive restarting the app or the PC. Each answer the checks get is the recorded one with those edits on top.
/// </summary>
public sealed class SimulationState
{
    public const string StateFile = "simulated-changes.json";

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly object _gate = new();
    private readonly string? _path;
    private List<AppliedEffect> _applied;

    /// <param name="folder">Where the state is saved; null keeps it in memory only (tests).</param>
    public SimulationState(string? folder)
    {
        _path = folder is null ? null : Path.Combine(folder, StateFile);
        _applied = Load(_path);
    }

    /// <summary>The fixes applied so far, oldest first.</summary>
    public IReadOnlyList<AppliedEffect> Applied { get { lock (_gate) return [.. _applied]; } }

    /// <summary>Notes that the fix <paramref name="effectId"/> made <paramref name="edits"/>. Applying the same fix again replaces its edits.</summary>
    public void Apply(string effectId, IReadOnlyList<RowEdit> edits, DateTimeOffset when)
    {
        lock (_gate)
        {
            _applied.RemoveAll(a => a.EffectId == effectId);
            _applied.Add(new AppliedEffect(effectId, when, [.. edits]));
            Save();
        }
    }

    /// <summary>Takes the fix <paramref name="effectId"/>'s edits off again (its undo). True when it had been applied.</summary>
    public bool Undo(string effectId)
    {
        lock (_gate)
        {
            var removed = _applied.RemoveAll(a => a.EffectId == effectId) > 0;
            if (removed) Save();
            return removed;
        }
    }

    /// <summary>Back to the recording as it was: every simulated change is forgotten.</summary>
    public void Reset()
    {
        lock (_gate)
        {
            _applied = [];
            Save();
        }
    }

    /// <summary>The recorded answer with every applied edit on top (<see cref="RecordingReplay.AnswerTransform"/>).</summary>
    public RecordedCall Transform(string key, RecordedCall recorded)
    {
        if (recorded.Rows is not { Count: > 0 } || recorded.Error is not null) return recorded;
        List<RowEdit> edits;
        lock (_gate) edits = [.. _applied.SelectMany(a => a.Edits).Where(e => Applies(e, recorded))];
        if (edits.Count == 0) return recorded;

        var rows = new List<Dictionary<string, JsonElement>>(recorded.Rows.Count);
        foreach (var row in recorded.Rows)
        {
            Dictionary<string, JsonElement>? changed = null;
            foreach (var edit in edits)
            {
                var current = changed ?? row;
                if (!Matches(current, edit.Where)) continue;
                foreach (var (column, value) in edit.Set)
                {
                    if (!current.TryGetValue(column, out var old)) continue;
                    changed ??= new Dictionary<string, JsonElement>(row, StringComparer.Ordinal);
                    changed[column] = ValueLike(old, value);
                }
            }
            rows.Add(changed ?? row);
        }
        return recorded with { Rows = rows };
    }

    private static bool Applies(RowEdit edit, RecordedCall recorded)
    {
        if (!string.Equals(edit.Kind, recorded.Kind, StringComparison.OrdinalIgnoreCase)) return false;
        if (edit.QueryContains is not { Length: > 0 } text) return true;
        return (recorded.Query ?? "").Contains(text, StringComparison.OrdinalIgnoreCase)
            || (recorded.Namespace ?? "").Contains(text, StringComparison.OrdinalIgnoreCase);
    }

    private static bool Matches(Dictionary<string, JsonElement> row, Dictionary<string, string> where)
    {
        foreach (var (column, value) in where)
        {
            if (!row.TryGetValue(column, out var actual)) return false;
            if (!string.Equals(Text(actual), value, StringComparison.OrdinalIgnoreCase)) return false;
        }
        return true;
    }

    private static string Text(JsonElement e) => e.ValueKind switch
    {
        JsonValueKind.String => e.GetString() ?? "",
        JsonValueKind.Null or JsonValueKind.Undefined => "",
        _ => e.GetRawText(),
    };

    /// <summary>The new value, written as the same JSON kind the recorded value had when it fits (a number stays a number).</summary>
    private static JsonElement ValueLike(JsonElement old, string value)
    {
        string raw = old.ValueKind switch
        {
            JsonValueKind.Number when double.TryParse(value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out _) => value,
            JsonValueKind.True or JsonValueKind.False when bool.TryParse(value, out var b) => b ? "true" : "false",
            _ => JsonSerializer.Serialize(value),
        };
        using var doc = JsonDocument.Parse(raw);
        return doc.RootElement.Clone();
    }

    private void Save()
    {
        if (_path is null) return;
        Directory.CreateDirectory(Path.GetDirectoryName(_path)!);
        var temp = _path + ".tmp";
        File.WriteAllText(temp, JsonSerializer.Serialize(_applied, Json));
        File.Move(temp, _path, overwrite: true);
    }

    private static List<AppliedEffect> Load(string? path)
    {
        if (path is null || !File.Exists(path)) return [];
        try { return JsonSerializer.Deserialize<List<AppliedEffect>>(File.ReadAllText(path), Json) ?? []; }
        catch (JsonException) { return []; }
    }
}
