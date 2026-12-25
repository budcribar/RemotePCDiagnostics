using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// The contract names what to do, not a command line, so the client maps the app's command to a request and the Agent maps it back.
/// Whatever the app asks for must be what the Agent runs: an option lost on the way changes the repair without an error.
/// </summary>
public sealed class AgentCommandRoundTripTests
{
    public static TheoryData<string, string[]> Windows => new()
    {
        { "sfc.exe", ["/scannow"] },
        { "sfc.exe", ["/verifyonly"] },
        { "dism.exe", ["/English", "/Online", "/Cleanup-Image", "/ScanHealth"] },
        { "dism.exe", ["/English", "/Online", "/Cleanup-Image", "/RestoreHealth"] },
        { "dism.exe", ["/English", "/Online", "/Cleanup-Image", "/RestoreHealth", @"/Source:WIM:D:\sources\install.wim:6", "/LimitAccess"] },
        { "dism.exe", ["/English", "/Online", "/Cleanup-Image", "/AnalyzeComponentStore"] },
        { "dism.exe", ["/English", "/Online", "/Cleanup-Image", "/StartComponentCleanup"] },
        { "dism.exe", ["/English", "/Online", "/Get-CurrentEdition"] },
        { "dism.exe", ["/English", "/Get-WimInfo", @"/WimFile:D:\sources\install.esd"] },
        { "dism.exe", ["/English", "/Get-WimInfo", @"/WimFile:D:\sources\install.wim", "/Index:3"] },
        { "cleanmgr.exe", ["/sagerun:4317"] },
        { "w32tm.exe", ["/query", "/status", "/verbose"] },
        { "w32tm.exe", ["/resync", "/force"] },
    };

    public static TheoryData<string, string[]> Linux => new()
    {
        { "systemctl", ["restart", "--", "cups.service"] },
        { "systemctl", ["reset-failed", "--", "cups.service"] },
        { "systemctl", ["reload-or-restart", "--", "ssh.service"] },
        { "systemctl", ["is-active", "--", "ssh.service"] },
        { "systemctl", ["enable", "--now", "dnf-automatic.timer"] },
        { "apt-get", ["update"] },
        { "apt-get", [.. AdminCommandAllowlist.AptUpgradeArgs] },
        { "apt-get", [.. AdminCommandAllowlist.AptUpgradeFixMissingArgs] },
        { "apt-get", ["install", "-y", "smartmontools"] },
        { "pacman", ["-S", "--noconfirm", "smartmontools"] },
        { "zypper", ["--non-interactive", "install", "smartmontools"] },
        { "smartctl", ["-i", "-H", "-l", "selftest", "-j", "/dev/sda"] },
        { "smartctl", ["-i", "-H", "-c", "-l", "selftest", "-j", "/dev/sda"] },
        { "smartctl", ["-t", "short", "-j", "/dev/sda"] },
        { "smartctl", ["-t", "long", "-j", "/dev/sda"] },
        { "smartctl", ["-X", "-j", "/dev/sda"] },
        { "fwupdmgr", ["update", "--assume-yes", "--no-reboot-check"] },
        { "shutdown", ["-r", "+2", "Restarting to finish the repair"] },
        { "shutdown", ["-r", "now"] },
        { "shutdown", ["-c"] },
    };

    [Theory, MemberData(nameof(Windows))]
    public Task The_agent_runs_the_windows_command_the_app_asked_for(string tool, string[] args) => RoundTripAsync(tool, args);

    [Theory, MemberData(nameof(Linux))]
    public Task The_agent_runs_the_linux_command_the_app_asked_for(string tool, string[] args) =>
        OperatingSystem.IsLinux() ? RoundTripAsync(tool, args) : Task.CompletedTask;

    private static async Task RoundTripAsync(string tool, string[] args)
    {
        var (result, calls, error) = await RunAsync(tool, args);
        Assert.True(result is { ExitCode: 0 }, error ?? result?.StdErr);
        Assert.Equal((tool, string.Join('|', args)), Assert.Single(calls));
    }

    [Theory]
    [InlineData("skip=250000", "", 262_144_000_000)] // blocks of 1 MiB
    [InlineData("skip=1048576", "iflag=skip_bytes", 1_048_576)]
    public async Task A_surface_sample_reads_where_it_was_asked_to(string skip, string flag, long bytes)
    {
        string[] args = ["if=/dev/sda", "of=/dev/null", "bs=1048576", "count=1", skip, .. flag.Length > 0 ? new[] { flag } : []];
        var (result, calls, error) = await RunAsync("dd", args);
        Assert.True(result is { ExitCode: 0 }, error);
        Assert.Equal(("dd", $"if=/dev/sda|of=/dev/null|bs=1048576|count=1|skip={bytes}|iflag=skip_bytes,direct"), Assert.Single(calls));
    }

    [Fact]
    public async Task Is_active_answers_as_systemctl_does()
    {
        var (result, _, _) = await RunAsync("systemctl", ["is-active", "--", "ssh.service"], new ProcessResult(3, "inactive\n", ""));
        Assert.Equal((3, "inactive"), (result?.ExitCode, result?.StdOut.Trim()));
    }

    [Theory]
    [InlineData("systemctl", "restart|--|--now")]
    [InlineData("systemctl", "restart|--|cups.socket")]
    [InlineData("systemctl", "is-active|--|-h.service")]
    [InlineData("dism.exe", "/English|/Get-WimInfo|/WimFile:install.wim")]
    public async Task What_the_agent_does_not_run_is_refused(string tool, string args)
    {
        var (result, calls, error) = await RunAsync(tool, args.Split('|'));
        Assert.Empty(calls);
        Assert.True(result is null or { ExitCode: not 0 });
        Assert.False(string.IsNullOrEmpty(error));
    }

    private static async Task<(ProcessResult? Result, List<(string, string)> Calls, string? Error)> RunAsync(string tool, string[] args, ProcessResult? answer = null)
    {
        var launcher = new Launcher(answer ?? new ProcessResult(0, tool == "systemctl" && args[0] == "is-active" ? "active" : "ok", ""));
        await using var harness = await GrpcTestHarness.StartAsync(new() { ProcessLauncher = launcher });
        var result = await harness.Bridge.RunElevatedAsync(tool, args, TimeSpan.FromMinutes(1), CancellationToken.None);
        return (result, launcher.Calls, harness.Bridge.LastCommandError);
    }

    private sealed class Launcher(ProcessResult answer) : IProcessLauncher
    {
        public List<(string, string)> Calls { get; } = [];

        public Task<ProcessResult> RunAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken cancellationToken)
        {
            lock (Calls) Calls.Add((fileName, string.Join('|', arguments)));
            return Task.FromResult(answer);
        }
    }
}
