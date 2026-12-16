using PeakSWC.RemoteWebView.Agent;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// <c>update_rpcd</c> from the relay: start an update, read its progress, cancel it while it waits. The real Agent installs the
/// production Setup (<see cref="RpcdRemoteUpdater"/>); a simulated PC's Agent installs the Simulator Setup (<see cref="SimulatedRpcdUpdater"/>).
/// </summary>
internal interface IRpcdHubUpdater
{
    Task HandleHubAsync(UpdateRpcdCommand command, Func<UpdateRpcdProgress, CancellationToken, Task> report, CancellationToken reportCt);
    UpdateRpcdProgress ToProgress(string? requestId);
    UpdateRpcdProgress? Cancel(string? requestId);
    /// <summary>The update in progress, or null. Asked every few seconds, so it only looks further when the saved status is still open.</summary>
    RemotePCDiagnostics.Core.Session.RpcdUpdateStatus? Running();
}
