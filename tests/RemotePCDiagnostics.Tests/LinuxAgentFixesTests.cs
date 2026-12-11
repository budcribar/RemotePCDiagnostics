using RemotePCDiagnostics.Composition.Linux.Checks;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>The first Linux repairs through the root Agent (docs/linux.md): restart a failed service, turn on ufw. Nothing else is allowed.</summary>
public class LinuxAgentFixesTests
{
    [Theory]
    [InlineData("cups.service", true)]
    [InlineData("getty@tty1.service", true)]
    [InlineData("systemd-fsck@dev-disk-by\\x2duuid-1234.service", true)]
    [InlineData("-cups.service", false)]
    [InlineData("cups.socket", false)]
    [InlineData("cups.service; rm -rf /", false)]
    [InlineData("../cups.service", false)]
    [InlineData(".service", false)]
    [InlineData("", false)]
    public void Only_service_names_can_be_restarted(string unit, bool ok) =>
        Assert.Equal(ok, AdminCommandAllowlist.IsServiceUnitName(unit));

    [Fact]
    public void The_Agent_runs_only_the_two_repairs_and_the_checks_reads_stay_in_the_app()
    {
        if (!OperatingSystem.IsLinux()) return;
        Assert.True(AdminCommandAllowlist.TryResolveSystemTool("systemctl", out var systemctl));
        Assert.EndsWith("/systemctl", systemctl);
        Assert.False(AdminCommandAllowlist.TryResolveSystemTool("/tmp/systemctl", out _));
        Assert.False(AdminCommandAllowlist.TryResolveSystemTool("bash", out _));

        Assert.True(AdminCommandAllowlist.TryValidateArguments("systemctl", ["restart", "--", "cups.service"], out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments("systemctl", ["reset-failed", "--", "apport-autoreport.service"], out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments("ufw", ["--force", "enable"], out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments("shutdown", ["-r", "+1", "Restarting"], out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments("shutdown", ["-c"], out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments("ubuntu-drivers", ["install"], out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments("apt-get", ["update"], out _));
        Assert.True(AdminCommandAllowlist.TryValidateArguments("apt-get", ["install", "-y", "linux-firmware"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("shutdown", ["-h", "now"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("apt-get", ["install", "-y", "curl"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("systemctl", ["restart", "cups.service"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("systemctl", ["reset-failed", "cups.service"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("systemctl", ["stop", "--", "cups.service"], out _));
        Assert.False(AdminCommandAllowlist.TryValidateArguments("ufw", ["disable"], out _));

        // The Services and Security checks read with the same tools; those runs never go to the Agent.
        Assert.True(AdminCommandAllowlist.RunsWithoutAdmin("systemctl", ["list-units", "--state=failed", "--all", "--no-legend", "--plain", "--no-pager"]));
        Assert.False(AdminCommandAllowlist.RunsWithoutAdmin("systemctl", ["restart", "--", "cups.service"]));
        Assert.False(AdminCommandAllowlist.RunsWithoutAdmin("systemctl", ["reset-failed", "--", "cups.service"]));
        // Windows tools (a simulated PC on Linux still sends them) keep their own rules.
        Assert.True(AdminCommandAllowlist.TryValidateArguments("sfc.exe", ["/scannow"], out _));
    }

    [Fact]
    public void A_failed_system_service_offers_Restart_and_the_users_own_does_not()
    {
        var unit = new LinuxServicesCheck.Unit("cups.service", "loaded", "failed", "failed", "CUPS Scheduler");
        var report = LinuxServicesCheck.Build([unit], [unit with { Name = "pipewire.service" }], 30);
        var rows = report.Cards[0].Rows;
        Assert.Equal(2, rows[0].Actions!.Count);
        Assert.Equal(RemediationKind.RestartLinuxService, rows[0].Actions![0].Kind);
        Assert.Equal("cups.service", rows[0].Actions![0].Target);
        Assert.Equal(RemediationKind.ResetFailedLinuxService, rows[0].Actions![1].Kind);
        Assert.Equal("Clear failed state", rows[0].Actions![1].ButtonText);
        Assert.Equal("cups.service", rows[0].Actions![1].Target);
        Assert.Null(rows[1].Actions);
    }

    [Fact]
    public void An_off_firewall_offers_Turn_on_only_when_ufw_is_installed()
    {
        static AreaRow Firewall(bool ufw) => LinuxSecurityCheck.Build(new LinuxSecurityCheck.Facts(LinuxSecurityCheck.Firewall.Off, true, true, true, null, false, ufw))
            .Cards.SelectMany(c => c.Rows).First(r => r.Values[0] == "Firewall");
        Assert.Equal(RemediationKind.EnableLinuxFirewall, Assert.Single(Firewall(true).Actions!).Kind);
        Assert.Null(Firewall(false).Actions);
    }

    [Fact]
    public async Task UnixWorkflowSystem_saves_resume_and_restarts_through_root_agent_bridge()
    {
        var bridge = new FakeAgentBridge();
        var root = Directory.CreateTempSubdirectory("rpcd-unix-wf-").FullName;
        try
        {
            var folders = new RemotePCDiagnostics.Composition.Unix.UnixFolders(root, root, root, root, root);
            var session = new SessionContext(SessionMode.Remote, new Uri("https://relay.example.com"), Guid.NewGuid(), unattended: true);
            var wf = new RemotePCDiagnostics.Composition.Unix.UnixWorkflowSystem(folders, session, env: _ => null, bridge: bridge);

            Assert.True(await wf.RegisterResumeAsync(TestContext.Current.CancellationToken));
            Assert.True(bridge.StateFiles.TryGetValue(RemotePCDiagnostics.Core.ProtectedState.PendingRelaunchFile, out var json));
            Assert.NotNull(json);
            Assert.Null(RemotePCDiagnostics.Core.ProtectedStateFiles.InvalidState(RemotePCDiagnostics.Core.ProtectedState.PendingRelaunchFile, json!));

            Assert.True(await wf.RestartAsync(TimeSpan.FromMinutes(1), "Restarting for workflow", TestContext.Current.CancellationToken));
            Assert.Contains(bridge.Commands, c => c.File == "shutdown" && c.Args[0] == "-r" && c.Args[1] == "+1");

            Assert.True(await wf.RemoveResumeAsync(TestContext.Current.CancellationToken));
            Assert.Null(bridge.StateFiles[RemotePCDiagnostics.Core.ProtectedState.PendingRelaunchFile]);
        }
        finally { Directory.Delete(root, recursive: true); }
    }

    [Fact]
    public void CleanLinuxTrash_deletes_trash_files_and_info()
    {
        var home = Directory.CreateTempSubdirectory("rpcd-trash-").FullName;
        try
        {
            var filesDir = Path.Combine(home, ".local", "share", "Trash", "files");
            var infoDir = Path.Combine(home, ".local", "share", "Trash", "info");
            Directory.CreateDirectory(filesDir);
            Directory.CreateDirectory(infoDir);
            File.WriteAllText(Path.Combine(filesDir, "old.txt"), "hello world");
            File.WriteAllText(Path.Combine(infoDir, "old.txt.trashinfo"), "[Trash Info]");

            var (files, bytes) = TempFileCleaner.CleanLinuxTrash(home);
            Assert.Equal(1, files);
            Assert.True(bytes >= 11);
            Assert.Empty(Directory.EnumerateFiles(filesDir));
            Assert.Empty(Directory.EnumerateFiles(infoDir));
        }
        finally { Directory.Delete(home, recursive: true); }
    }

    private sealed class FakeAgentBridge : IElevatedCommandBridge
    {
        public bool IsConnected => true;
        public Dictionary<string, string?> StateFiles { get; } = new(StringComparer.Ordinal);
        public List<(string File, IReadOnlyList<string> Args)> Commands { get; } = [];

        public Task<RemotePCDiagnostics.Core.Osquery.ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
        {
            Commands.Add((fileName, arguments));
            return Task.FromResult<RemotePCDiagnostics.Core.Osquery.ProcessResult?>(new(0, "", ""));
        }

        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);

        public Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default)
        {
            StateFiles[name] = json;
            return Task.FromResult(true);
        }
    }
}
