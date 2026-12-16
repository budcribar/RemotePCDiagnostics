using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Linux (docs/linux.md): the Windows service pipe's counterpart, a root-owned Unix socket at
/// <see cref="ElevationService.LinuxServiceSocketPath"/> (mode 0666) that the app opened from the menu connects to with no password.
/// Each client is checked by its peer credentials (<see cref="LinuxSocketClients.Verify"/>): it must be the installed app, run by the
/// person signed in at the computer's own desktop. A member of sudo/admin/wheel gets repairs; anyone else only reads, as a standard
/// Windows user does on the service pipe.
/// </summary>
[SupportedOSPlatform("linux")]
internal static class LinuxServiceSocket
{
    public static async Task RunAsync(LinuxAgentPlatform linux, LinuxRpcdUpdater? updater, Action<string>? log, CancellationToken ct)
    {
        var pipeLog = RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log).CreateLogger("AgentLocalSocket");
        var hostExe = LinuxAgentPlatform.HostPath();
        var stateFolder = Path.Combine(RemotePCDiagnostics.Agent.Core.AgentLayout.LinuxDataDirectory, "state");
        try { Directory.CreateDirectory(stateFolder); } catch { }
        while (!ct.IsCancellationRequested)
        {
            var options = new AdminPipeServerOptions
            {
                PipeName = ElevationService.LinuxServiceSocketPath,
                UnixSocketMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite
                    | UnixFileMode.OtherRead | UnixFileMode.OtherWrite,
                CustomClientVerifier = server => LinuxSocketClients.Verify(UnixPeer.Of(server.SafePipeHandle), hostExe, linux.Desktop()?.Uid, UnixPeer.ExecutableOf),
                ClientIsAdministrator = server => UnixPeer.Of(server.SafePipeHandle) is { } peer && UnixPeer.IsAdministrator(peer.Uid),
                RestrictStandardUsers = true,
                ConnectTimeout = Timeout.InfiniteTimeSpan,
            };
            using var server = new AdminPipeServer(options, new RemotePCDiagnostics.Core.Osquery.SystemProcessLauncher(), log: pipeLog,
                selfUpdater: updater is null ? null : (channel, relaunchArgs, token) =>
                    AgentUpdateActivity.TrackSelfUpdateAsync(() => updater.SelfUpdateAsync(channel, relaunchArgs, stateFolder, token)),
                appFolder: AppContext.BaseDirectory, stateFolder: stateFolder);
            try
            {
                await server.RunUntilCancelledAsync(ct).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                log?.Invoke($"[local-socket] Service socket stopped ({ex.Message}); retrying in 5 s.");
            }
            try { await Task.Delay(TimeSpan.FromSeconds(5), ct).ConfigureAwait(false); }
            catch (OperationCanceledException) { return; }
        }
    }
}

/// <summary>Who may use the Linux Agent's service socket (see <see cref="LinuxServiceSocket"/>).</summary>
internal static class LinuxSocketClients
{
    public static (bool Allowed, string? Reason) Verify(UnixPeer.Credentials? peer, string hostExe, uint? desktopUid, Func<int, string?> executableOf)
    {
        if (peer is not { } p)
            return (false, "Couldn't read who connected to the Agent's socket.");
        if (desktopUid is not { } uid)
            return (false, "No one is signed in at this computer's own desktop, so the Agent's socket serves no one.");
        if (p.Uid != uid)
            return (false, $"User {p.Uid} isn't the person signed in at this computer's desktop ({uid}).");
        var exe = executableOf(p.Pid);
        if (!string.Equals(exe, hostExe, StringComparison.Ordinal))
            return (false, $"Process {p.Pid} ({exe ?? "unknown"}) isn't the installed Remote PC Diagnostics app ({hostExe}).");
        return (true, null);
    }
}
