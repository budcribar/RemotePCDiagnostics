using System.Runtime.InteropServices;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// The Agent's platform on Linux and macOS (docs/linux.md). Only a simulated PC runs there yet, so <see cref="SimulatedAgentPlatform"/> wraps
/// this for the status reads and the relay check, and starts the app itself. Nothing here needs root or reads a Linux path: the system name
/// comes from .NET (/etc/os-release on Linux, Darwin on macOS), the boot time from the tick count.
/// </summary>
internal sealed class UnixAgentPlatform : IAgentPlatform, IDisposable
{
    public const string NotYet = "Only a simulated PC runs on this system yet.";

    private readonly HttpClient _statusHttp = new() { Timeout = TimeSpan.FromSeconds(5) };

    public string MachineName => Environment.MachineName;
    public string GetOsVersion() => RuntimeInformation.OSDescription;
    public string GetActiveSignedInUser() => Environment.UserName;
    public string GetAgentVersion() => AgentPaths.GetAgentVersion();
    public string GetCachedOrInstalledAppVersion() => AgentPaths.GetAgentVersion();
    public DateTimeOffset? GetBootTime() => BootTime.From(DateTimeOffset.UtcNow, Environment.TickCount64);

    /// <summary>Nobody sits at a simulated PC: an unattended session is the only kind (its consent ceiling).</summary>
    public Task<ConsentOutcome> RequestConsentAsync(string requester, int timeoutSeconds, CancellationToken ct) => Task.FromResult(ConsentOutcome.TimedOut);

    public Task<(string? ExePath, string? Error)> ResolveHostExecutableAsync(Func<LaunchStage, string, int, Task> reportStageAsync, CancellationToken ct) =>
        Task.FromResult<(string?, string?)>((null, NotYet));

    public (IAgentLaunchedProcess? Process, string? Error) StartHostProcess(string hostExePath, string fullCommandLine) => (null, NotYet);

    public async Task<bool?> CheckRelaySessionConnectedAsync(string statusUrl, CancellationToken ct)
    {
        try
        {
            using var resp = await _statusHttp.GetAsync(statusUrl, ct).ConfigureAwait(false);
            return resp.IsSuccessStatusCode ? LaunchRules.ParseStatus(await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false)) : null;
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested) { throw; }
        catch { return null; }
    }

    public Task RemoveSelfAfterSessionAsync() => Task.CompletedTask;

    public void Dispose() => _statusHttp.Dispose();
}
