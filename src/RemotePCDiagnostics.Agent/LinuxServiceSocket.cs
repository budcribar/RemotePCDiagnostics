using System.Runtime.Versioning;
using global::Grpc.Core;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.Security;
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
    /// <summary>
    /// What the app may ask of the Linux Agent. Keep-awake leases, sensors, machine tweaks and BIOS installers stay out: they are
    /// Windows' own.
    /// </summary>
    internal static AgentControlHandlerDependencies Dependencies(
        LinuxRpcdUpdater? updater, string stateFolder, RemotePCDiagnostics.Core.Osquery.IProcessLauncher launcher, ILogger? log) => new()
    {
        StateFolder = stateFolder,
        AppFolder = AppContext.BaseDirectory,
        ProcessLauncher = launcher,
        Log = log,
        EnrollmentReader = AgentControlGrpcRunner.TryReadEnrollment,
        ChangeJournalFactory = () => new RemotePCDiagnostics.Core.Changes.FileChangeJournal(
            Path.Combine(stateFolder, RemotePCDiagnostics.Core.ProtectedState.ChangesFile), log),
        UpdateStatusReader = updater is null ? null : (requestId, _) => Task.FromResult(updater.Current(requestId)),
        RpcdUpdater = updater is null ? null : AgentControlGrpcRunner.CreateRpcdUpdater((request, _) => updater.Start(request)),
        SelfUpdater = updater is null
            ? null
            : async (channel, relaunchArgs, token) =>
            {
                var parsedChannel = Enum.TryParse<AppUpdateChannel>(channel, ignoreCase: true, out var ch) ? ch : AppUpdateChannel.Stable;
                var result = await AgentUpdateActivity.TrackSelfUpdateAsync(() =>
                    updater.SelfUpdateAsync(parsedChannel, relaunchArgs?.ToArray(), stateFolder, token)).ConfigureAwait(false);
                return (result.Ok, result.Restarting, result.Error);
            },
    };

    public static async Task RunAsync(LinuxAgentPlatform linux, LinuxRpcdUpdater? updater, Action<string>? log, CancellationToken ct)
    {
        var pipeLog = RemotePCDiagnostics.Core.Logging.AppLoggerFactory.From(log).CreateLogger("AgentLocalSocket");
        var hostExe = LinuxAgentPlatform.HostPath();
        var stateFolder = Path.Combine(RemotePCDiagnostics.Agent.Core.AgentLayout.LinuxDataDirectory, "state");
        try { Directory.CreateDirectory(stateFolder); } catch { }

        var mode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite
            | UnixFileMode.OtherRead | UnixFileMode.OtherWrite;

        while (!ct.IsCancellationRequested)
        {
            var handlers = AgentControlHandlerFactory.Create(Dependencies(
                updater, stateFolder, new RemotePCDiagnostics.Core.Osquery.SystemProcessLauncher(), pipeLog));

            var interceptor = new ReadOnlyOpsInterceptor(ctx =>
            {
                var httpContext = ctx.GetHttpContext();
                var items = httpContext.Features.Get<Microsoft.AspNetCore.Connections.Features.IConnectionItemsFeature>()?.Items;
                var peer = items is not null && items.TryGetValue(RemotePCDiagnostics.Agent.Grpc.Transport.PeerIdentity.ContextItemKey, out var obj)
                    ? obj as RemotePCDiagnostics.Agent.Grpc.Transport.PeerInfo
                    : null;

                var creds = peer is { ClientPid: { } pid, ClientUid: { } uid }
                    ? new UnixPeer.Credentials(pid, uid, 0u)
                    : (UnixPeer.Credentials?)null;

                var (allowed, reason) = LinuxSocketClients.Verify(creds, hostExe, linux.Desktop()?.Uid, UnixPeer.ExecutableOf);
                if (!allowed)
                    throw new global::Grpc.Core.RpcException(new global::Grpc.Core.Status(
                        global::Grpc.Core.StatusCode.PermissionDenied, reason ?? "Caller is not permitted."));

                return !UnixPeer.IsAdministrator(creds!.Value.Uid);
            });

            try
            {
                await AgentControlGrpcRunner.RunUntilCancelledAsync(
                    ElevationService.LinuxServiceSocketPath,
                    handlers,
                    ct,
                    unixSocketMode: mode,
                    interceptor: interceptor,
                    log: log).ConfigureAwait(false);
                return;
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                return;
            }
            catch (Exception ex)
            {
                log?.Invoke($"[local-socket] Service gRPC socket stopped ({ex.Message}); retrying in 5 s.");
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
            return (false, $"User {p.Uid} isn't the person signed in at this computer's own desktop ({uid}).");
        var exe = executableOf(p.Pid);
        if (!string.Equals(exe, hostExe, StringComparison.Ordinal))
            return (false, $"Process {p.Pid} ({exe ?? "unknown"}) isn't the installed Remote PC Diagnostics app ({hostExe}).");
        return (true, null);
    }
}
