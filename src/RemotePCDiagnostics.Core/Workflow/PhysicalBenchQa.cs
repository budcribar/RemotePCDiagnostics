namespace RemotePCDiagnostics.Core.Workflow;

public enum PhysicalCheckOutcome
{
    NotRun,
    Passed,
    PassedWithNote,
    Failed,
}

/// <param name="IgnoredKeys">Key presses the page saw that no keyboard on this PC made (a remote viewer's keys, injected input): not counted.</param>
/// <param name="KeysVerified">Keys were checked against Windows' own keyboard input (see Input.PhysicalInputGate).</param>
public sealed record PhysicalBenchQaSnapshot(
    PhysicalCheckOutcome KeyboardOutcome = PhysicalCheckOutcome.NotRun,
    int UniqueKeysPressed = 0,
    int PeakKeyRollover = 0,
    string? KeyboardNotes = null,
    PhysicalCheckOutcome DisplayOutcome = PhysicalCheckOutcome.NotRun,
    int SolidColorsInspected = 0,
    int MaxTouchPoints = 0,
    string? DisplayNotes = null,
    DateTimeOffset? UpdatedUtc = null,
    int IgnoredKeys = 0,
    bool KeysVerified = false,
    /// <summary>The display test on each screen it ran on (patterns and the color number check), in the order tested.</summary>
    IReadOnlyList<Display.DisplayScreenResult>? DisplayScreens = null,
    Display.BlankScreenOutcome BlankScreen = Display.BlankScreenOutcome.NotRun,
    /// <summary>Why the screen off and on check couldn't run (with <see cref="Display.BlankScreenOutcome.NotSupported"/>).</summary>
    string? BlankScreenReason = null,
    /// <summary>The mouse, touchpad and touchscreen test a QA run waited on (see Input.PointerTestService), and its one-line result.</summary>
    PhysicalCheckOutcome PointerOutcome = PhysicalCheckOutcome.NotRun,
    string? PointerSummary = null)
{
    /// <summary>The latest physical-test snapshot published through the shared diagnostics results store, or null before a verdict.</summary>
    public static PhysicalBenchQaSnapshot? FromResults(ResultStore results) =>
        new[] { ModuleSlugs.KeyboardTest, ModuleSlugs.DisplayTest, ModuleSlugs.PointerTest }
            .Select(results.Get)
            .Where(r => r.Status is DiagnosticStatus.Running or DiagnosticStatus.Ok or DiagnosticStatus.Warning or DiagnosticStatus.Error)
            .OrderByDescending(r => r.Timestamp)
            .Select(r => r.Payload switch
            {
                PhysicalBenchQaSnapshot snapshot => snapshot,
                PointerTestDiagnosticPayload pointer => pointer.Qa,
                _ => null,
            })
            .FirstOrDefault(s => s is not null);

    /// <summary>Replaces (or adds) one screen's display result, keeping the order screens were tested in.</summary>
    public PhysicalBenchQaSnapshot WithScreen(Display.DisplayScreenResult screen)
    {
        var list = new List<Display.DisplayScreenResult>(DisplayScreens ?? []);
        var at = list.FindIndex(s => string.Equals(s.ScreenId, screen.ScreenId, StringComparison.OrdinalIgnoreCase));
        if (at >= 0) list[at] = screen; else list.Add(screen);
        return this with { DisplayScreens = list };
    }

    public bool HasAny =>
        KeyboardOutcome != PhysicalCheckOutcome.NotRun
        || DisplayOutcome != PhysicalCheckOutcome.NotRun
        || UniqueKeysPressed > 0
        || SolidColorsInspected > 0
        || DisplayScreens is { Count: > 0 }
        || BlankScreen != Display.BlankScreenOutcome.NotRun
        || PointerOutcome != PhysicalCheckOutcome.NotRun;
}

/// <summary>
/// Thread-safe in-memory state for interactive bench technician checks (keyboard matrix/rollover and display dead-pixel/touch inspection)
/// that roll up onto <see cref="HardwareQaCertificate"/>.
/// </summary>
public sealed class PhysicalBenchQaService
{
    private readonly object _gate = new();
    private PhysicalBenchQaSnapshot _current = new();

    public event Action? Changed;

    public PhysicalBenchQaSnapshot Current
    {
        get { lock (_gate) return _current; }
    }

    public PhysicalBenchQaSnapshot Update(Func<PhysicalBenchQaSnapshot, PhysicalBenchQaSnapshot> update)
    {
        ArgumentNullException.ThrowIfNull(update);
        PhysicalBenchQaSnapshot next;
        lock (_gate)
        {
            next = update(_current) with { UpdatedUtc = DateTimeOffset.UtcNow };
            _current = next;
        }
        RaiseChanged();
        return next;
    }

    public void Reset()
    {
        lock (_gate)
        {
            _current = new PhysicalBenchQaSnapshot();
        }
        RaiseChanged();
    }

    /// <summary>Fills keyboard and/or display results from a restored <see cref="ResultStore"/> snapshot when the in-memory service has not recorded a run yet.</summary>
    public void HydrateIfNotRun(PhysicalBenchQaSnapshot restored)
    {
        ArgumentNullException.ThrowIfNull(restored);
        var changed = false;
        lock (_gate)
        {
            var cur = _current;
            if (cur.KeyboardOutcome == PhysicalCheckOutcome.NotRun && restored.KeyboardOutcome != PhysicalCheckOutcome.NotRun)
            {
                cur = cur with
                {
                    KeyboardOutcome = restored.KeyboardOutcome,
                    UniqueKeysPressed = Math.Max(cur.UniqueKeysPressed, restored.UniqueKeysPressed),
                    PeakKeyRollover = Math.Max(cur.PeakKeyRollover, restored.PeakKeyRollover),
                    KeyboardNotes = cur.KeyboardNotes ?? restored.KeyboardNotes,
                };
                changed = true;
            }
            if (cur.DisplayOutcome == PhysicalCheckOutcome.NotRun && restored.DisplayOutcome != PhysicalCheckOutcome.NotRun)
            {
                cur = cur with
                {
                    DisplayOutcome = restored.DisplayOutcome,
                    SolidColorsInspected = Math.Max(cur.SolidColorsInspected, restored.SolidColorsInspected),
                    MaxTouchPoints = Math.Max(cur.MaxTouchPoints, restored.MaxTouchPoints),
                    DisplayNotes = cur.DisplayNotes ?? restored.DisplayNotes,
                    DisplayScreens = cur.DisplayScreens is not { Count: > 0 } && restored.DisplayScreens is { Count: > 0 } ? restored.DisplayScreens : cur.DisplayScreens,
                };
                changed = true;
            }
            if (changed) _current = cur;
        }
        if (changed) RaiseChanged();
    }

    private void RaiseChanged()
    {
        try { Changed?.Invoke(); } catch { }
    }
}
