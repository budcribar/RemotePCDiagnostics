using RemotePCDiagnostics.Core.Changes;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>How a report line is colour-coded. Each one always comes with its text label, so print-outs and colour-blind readers get it too.</summary>
public enum ReportTag
{
    /// <summary>Green: undo puts it back exactly.</summary>
    Undoable,
    /// <summary>Blue: a removed app that undo reinstalls from the Microsoft Store.</summary>
    Reinstallable,
    /// <summary>Red: permanent (installed updates, deleted files, removed apps without a Store listing).</summary>
    Permanent,
    /// <summary>Gray: nothing lasting was changed, so there's nothing to undo.</summary>
    NothingToUndo,
    /// <summary>Gray: skipped by the service.</summary>
    Skipped,
    /// <summary>Gray: this change was undone afterwards (from the report box).</summary>
    Undone,
}

/// <summary>One line of the "What we fixed" list: either one journaled change, or the whole fix when it journaled nothing.</summary>
/// <param name="JournalId">The undo-journal entry, when there is one.</param>
public sealed record ReportItem(string FixId, string FixTitle, string Text, ReportTag Tag, Guid? JournalId, DateTimeOffset? UndoneUtc, bool WasReinstall)
{
    /// <summary>This change can still be put back (the fix's Undo puts it back with the fix's other changes).</summary>
    public bool CanUndo => JournalId is not null && Tag is ReportTag.Undoable or ReportTag.Reinstallable;
}

/// <summary>The one button a fix gets in the report box: Undo puts back every change it made, Redo runs the whole fix again.</summary>
public enum FixAction { None, Undo, Redo }

public static class ReportItems
{
    /// <summary>Short label shown next to the colour.</summary>
    public static string Label(ReportTag t, bool wasReinstall = false) => t switch
    {
        ReportTag.Undoable => Localization.CoreText.L("ReportTag.Undoable"),
        ReportTag.Reinstallable => Localization.CoreText.L("ReportTag.Reinstallable"),
        ReportTag.Permanent => Localization.CoreText.L("ReportTag.Permanent"),
        ReportTag.NothingToUndo => Localization.CoreText.L("ReportTag.NothingToUndo"),
        ReportTag.Skipped => Localization.CoreText.L("ReportTag.Skipped"),
        ReportTag.Undone => wasReinstall ? Localization.CoreText.L("ReportTag.Reinstalled") : Localization.CoreText.L("ReportTag.Undone"),
        _ => "",
    };

    /// <summary>CSS class suffix, shared by the saved report and the app (tag-undo, tag-reinstall, tag-perm, tag-none).</summary>
    public static string Css(ReportTag t) => t switch
    {
        ReportTag.Undoable => "undo",
        ReportTag.Reinstallable => "reinstall",
        ReportTag.Permanent => "perm",
        _ => "none",
    };

    public static ReportTag Of(UndoSupport u) => u switch
    {
        UndoSupport.Full => ReportTag.Undoable,
        UndoSupport.Reinstall => ReportTag.Reinstallable,
        UndoSupport.None or UndoSupport.PlaceholdersOnly => ReportTag.Permanent,
        _ => ReportTag.NothingToUndo,
    };

    /// <summary>
    /// The undo tag for a fix that journaled nothing. Tracked runs journal every lasting change, so an empty list then means nothing was
    /// changed for good; untracked (older) runs fall back to what the fix type says.
    /// </summary>
    public static ReportTag OfUntracked(WorkflowState s, FixOutcome o)
    {
        var u = s.Fixes.FirstOrDefault(f => f.Id == o.FixId)?.Undo ?? UndoSupport.Full;
        return u switch
        {
            UndoSupport.Full => s.ChangesTracked ? ReportTag.NothingToUndo : ReportTag.Undoable,
            UndoSupport.PlaceholdersOnly => ReportTag.Permanent,
            UndoSupport.None or UndoSupport.Reinstall when s.ChangesTracked => ReportTag.NothingToUndo,
            UndoSupport.None => ReportTag.Permanent,
            UndoSupport.Reinstall => ReportTag.Reinstallable,
            _ => ReportTag.NothingToUndo,
        };
    }

    /// <summary>Every line for the applied (successful, not skipped) fixes, in the order they ran.</summary>
    public static IReadOnlyList<ReportItem> Applied(WorkflowState s) => [.. s.Outcomes.Where(o => o.Success && !o.Skipped).SelectMany(o => For(s, o))];

    /// <summary>
    /// The lines for one fix: one per journaled change; when it journaled nothing, one line for the whole fix if it succeeded (a failed fix
    /// that recorded nothing changed nothing).
    /// </summary>
    public static IReadOnlyList<ReportItem> For(WorkflowState s, FixOutcome o)
    {
        if (o.Skipped) return [];
        if (o.Changes is { Count: > 0 } ch)
        {
            return [.. ch.Select(c => new ReportItem(o.FixId, o.Title, c.Text, c.UndoneUtc is not null ? ReportTag.Undone : Of(c.Undo), c.JournalId, c.UndoneUtc,
                c.Undo == UndoSupport.Reinstall))];
        }
        return o.Success ? [new(o.FixId, o.Title, o.Title, OfUntracked(s, o), null, null, false)] : [];
    }

    /// <summary>The changes of a fix that its Undo puts back (not undone yet, and not permanent), newest first.</summary>
    public static IReadOnlyList<FixChange> Undoable(FixOutcome o) =>
        o.Skipped || o.Changes is not { Count: > 0 } ch ? [] : [.. ch.Where(c => c.UndoneUtc is null && c.Undo is UndoSupport.Full or UndoSupport.Reinstall).Reverse()];

    /// <summary>
    /// The fix's button: Undo while any change it can put back is still in place (a fix acts as a whole, so Undo puts back all of them),
    /// otherwise Redo once they are all put back and the fix can run again.
    /// </summary>
    public static FixAction ActionFor(WorkflowState s, FixOutcome o) =>
        Undoable(o).Count > 0 ? FixAction.Undo : CanReapply(s, o) ? FixAction.Redo : FixAction.None;

    /// <summary>The button for the fix with this id (None when the run has no outcome for it).</summary>
    public static FixAction ActionFor(WorkflowState s, string fixId) =>
        s.Outcomes.FirstOrDefault(o => o.FixId == fixId && !o.Skipped) is { } o ? ActionFor(s, o) : FixAction.None;

    /// <summary>
    /// A fix can run again (Redo) once every change it can put back has been put back (a partly undone fix would only redo the rest), and only for
    /// fixes the app can run outside the workflow's restarts: the same fix id, still in the review list.
    /// </summary>
    public static bool CanReapply(WorkflowState s, FixOutcome o) =>
        o.Changes is { Count: > 0 } ch
        && ch.Any(c => c.UndoneUtc is not null)
        && ch.All(c => c.UndoneUtc is not null || c.Undo is not (UndoSupport.Full or UndoSupport.Reinstall))
        && s.Fixes.Any(f => f.Id == o.FixId);
}
