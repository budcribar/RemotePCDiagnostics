using System.Diagnostics;
using RemotePCDiagnostics.Agent;

namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>
/// The launcher watches the app it started; on Windows the un-elevated start hands back a Process found by its id. Reading
/// ExitCode on such an object threw "Process was not started by this object" and crashed the Agent (Dec 16, VH1).
/// </summary>
public class AgentLauncherExitCodeTests
{
    [Fact]
    public async Task Exit_code_of_a_started_process_is_read()
    {
        using var process = Process.Start(ExitWith(3))!;
        await process.WaitForExitAsync();

        Assert.Equal(3, AgentAdminHost.TryReadExitCode(process, log: null));
    }

    [Fact]
    public async Task Process_found_by_id_never_throws()
    {
        using var started = Process.Start(ExitWith(5, pauseSeconds: 2))!;
        using var found = Process.GetProcessById(started.Id);
        await found.WaitForExitAsync();

        var code = AgentAdminHost.TryReadExitCode(found, log: null);

        Assert.True(code is null or 5, $"unexpected exit code {code}");
    }

    private static ProcessStartInfo ExitWith(int code, int pauseSeconds = 0) => OperatingSystem.IsWindows()
        ? new ProcessStartInfo("cmd.exe") { ArgumentList = { "/c", pauseSeconds > 0 ? $"ping -n {pauseSeconds + 1} 127.0.0.1 >nul & exit {code}" : $"exit {code}" }, UseShellExecute = false, CreateNoWindow = true }
        : new ProcessStartInfo("/bin/sh") { ArgumentList = { "-c", pauseSeconds > 0 ? $"sleep {pauseSeconds}; exit {code}" : $"exit {code}" }, UseShellExecute = false };
}
