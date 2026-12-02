using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Storage;

/// <summary>
/// Removes a previous Windows installation (Windows.old) with Windows' own Disk Cleanup handler ("Previous Windows installation(s)"),
/// never by deleting the folder's files: Windows.old is owned by TrustedInstaller, holds junctions back into the old system, and
/// Windows keeps its own records of it (the rollback state), which only its handler clears. The app never runs as administrator, so the
/// Agent does both steps: it ticks that one handler for a private Disk Cleanup set (<see cref="SelectedFlag"/>), runs
/// <c>cleanmgr /sagerun</c> on that set, and the tick is removed again afterwards whatever happened.
/// </summary>
public static class PreviousWindowsCleanup
{
    /// <summary>The Disk Cleanup handler for previous installations (HKLM).</summary>
    public const string HandlerKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches\Previous Installations";

    /// <summary>
    /// The Disk Cleanup set this app uses. Only <see cref="HandlerKey"/> is ever ticked for it, so <c>/sagerun</c> runs that one handler.
    /// An unusual number, so it doesn't run a set someone else saved with <c>cleanmgr /sageset</c>.
    /// </summary>
    public const int SageSet = 4317;

    /// <summary>What Disk Cleanup reads as "ticked" in a set's StateFlags value.</summary>
    public const int Selected = 2;

    public static readonly string[] CleanmgrArgs = ["/sagerun:4317"];

    /// <summary>Removing tens of gigabytes takes a while on a slow disk; the Agent allows an hour at most.</summary>
    public static readonly TimeSpan Timeout = TimeSpan.FromMinutes(60);

    public static RegistrySetting SelectedFlag => RegistryAllowlist.PreviousInstallationsCleanup;

    /// <param name="folder">The system drive's Windows.old.</param>
    /// <param name="handlerPresent">Whether <see cref="HandlerKey"/> exists (reading HKLM needs no administrator rights).</param>
    /// <param name="freeBytes">The system drive's free space, or null when it can't be read.</param>
    public static async Task<StorageCleanResult> RunAsync(string id, string folder, IMachineTweaks machine, IElevatedCommandBridge? agent,
        Func<bool> handlerPresent, Func<long?> freeBytes, ILogger? log, CancellationToken ct)
    {
        if (!Directory.Exists(folder))
            return StorageCleanResult.NotRun(id, "There's no previous Windows installation on this PC.");
        if (agent is not { IsConnected: true })
            return StorageCleanResult.NotRun(id, "Removing the previous Windows installation needs the Agent. " + ElevationService.AdminRepairHint);
        if (!handlerPresent())
            return StorageCleanResult.NotRun(id, "Windows' own cleanup for previous installations isn't on this PC, so nothing was removed. "
                + "Remove it from Settings > System > Storage > Temporary files.");

        var before = freeBytes();
        try { machine.WriteDword(SelectedFlag, Selected); }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            log.Warn($"[storage] {id}: couldn't select the Previous Installations cleanup: {ex.Message}");
            return StorageCleanResult.NotRun(id, ex is AdminRequiredException ? ex.Message : "The Agent couldn't set up Windows' cleanup: " + ex.Message);
        }

        ProcessResult? run;
        try
        {
            log.Info($"[storage] {id}: running Disk Cleanup (Previous Windows installations) in the Agent");
            run = await agent.RunElevatedAsync("cleanmgr.exe", CleanmgrArgs, Timeout, ct).ConfigureAwait(false);
        }
        finally
        {
            // Never leave the handler ticked: a later "cleanmgr /sagerun:4317" from anywhere would run it again.
            try { machine.DeleteDword(SelectedFlag); }
            catch (Exception ex) when (ex is not OperationCanceledException) { log.Warn($"[storage] {id}: couldn't clear the cleanup selection: {ex.Message}"); }
        }

        if (run is null)
            return StorageCleanResult.NotRun(id, "The Agent couldn't run Windows' Disk Cleanup. It may be too old for this; update RPCD and try again.");

        var after = freeBytes();
        var freed = before is { } b && after is { } a ? Math.Max(0, a - b) : 0;
        var gone = !Directory.Exists(folder);
        log.Info($"[storage] {id}: cleanmgr exit {run.ExitCode}{(run.TimedOut ? " (timed out)" : "")}, freed {freed:N0} bytes, Windows.old {(gone ? "removed" : "still there")}");

        var size = StorageCleanupEngine.SizeText(freed);
        if (gone)
            return new(id, true, 0, freed, 0, freed > 0 ? $"Windows removed the previous Windows installation and freed {size}." : "Windows removed the previous Windows installation.");
        if (run.TimedOut)
            return new(id, true, 0, freed, 1, $"Windows' Disk Cleanup was still running after {Timeout.TotalMinutes:0} minutes{(freed > 0 ? $" (it had freed {size})" : "")}. "
                + "Run it again to finish removing Windows.old.");
        return new(id, true, 0, freed, 1, freed > 0
            ? $"Windows' Disk Cleanup freed {size}, but part of Windows.old is still there. Restart the PC and run it again to remove the rest."
            : "Windows' Disk Cleanup didn't remove Windows.old. Restart the PC and try again, or remove it from Settings > System > Storage > Temporary files.");
    }
}
