namespace RemotePCDiagnostics.Core.Optimizations;

/// <summary>Runs an allowlisted program's own uninstaller silently through the Agent, and checks that Windows no longer lists the program.</summary>
internal static class ProgramUninstaller
{
    /// <param name="Failed">Display names still installed.</param>
    /// <param name="Error">What the last uninstaller that didn't work said; null when it ran without an error but the program is still there.</param>
    internal sealed record Outcome(IReadOnlyList<UninstallEntry> Removed, IReadOnlyList<string> Failed, string? Error);

    /// <param name="onRemoved">Called right after each entry is gone, so it's recorded even if a later one is cancelled.</param>
    internal static async Task<Outcome> RunAsync(IMemorySystem sys, RemovableProgram prog, IReadOnlyList<UninstallEntry> entries, Action<string> log,
        Action<UninstallEntry>? onRemoved, CancellationToken ct)
    {
        var removed = new List<UninstallEntry>();
        var failed = new List<string>();
        string? error = null;
        foreach (var e in entries)
        {
            if (AppRemoval.CommandFor(prog, e) is not { } cmd || !AppRemoval.IsAllowedCommand(cmd)) { failed.Add(e.DisplayName); continue; }
            var r = await sys.RunUninstallerAsync(cmd, ct).ConfigureAwait(false);
            // Read back: the Uninstall entry must be gone.
            var after = sys.ReadRemovableApps();
            if (after is null || after.Programs.Any(p => p.Hive == e.Hive && p.KeyName.Equals(e.KeyName, StringComparison.OrdinalIgnoreCase)))
            {
                log($"Uninstall {e.DisplayName} ({cmd.Display}): {(r.Success ? "ran" : r.Message)}; still installed");
                failed.Add(e.DisplayName);
                error = r.Success ? null : r.Message;
                continue;
            }
            removed.Add(e);
            onRemoved?.Invoke(e);
        }
        return new(removed, failed, error);
    }
}
