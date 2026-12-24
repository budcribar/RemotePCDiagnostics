using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public sealed class AgentDomainClientsTests
{
    [Fact]
    public void Adapter_RejectsNullBridge()
    {
        Assert.Throws<ArgumentNullException>(() => new AgentDomainClientAdapter(null!));
    }

    [Fact]
    public async Task Adapter_ForwardsAllDomainClientCalls()
    {
        var bridge = new FakeBridge();
        var adapter = new AgentDomainClientAdapter(bridge);

        IAgentStatusClient status = adapter;
        IAgentStateClient state = adapter;
        IAgentJournalClient journal = adapter;
        IAgentAwakeClient awake = adapter;
        IAgentUpdateClient update = adapter;
        IAgentFirmwareClient firmware = adapter;
        IAgentDiagnosticsReadClient diagnostics = adapter;

        Assert.True(status.IsConnected);
        Assert.Equal("last-err", status.LastCommandError);
        Assert.Equal("m-1", (await status.ReadAgentEnrollmentAsync())?.MachineId);
        Assert.True((await status.PrepareMachineAsync())?.StateFolderSecured);

        Assert.True((await state.ReadStateFileAsync("foo.json")).Ok);
        Assert.True(await state.WriteStateFileAsync("foo.json", "{}"));

        var change = new ChangeRecord(Guid.NewGuid(), DateTimeOffset.UtcNow, ChangeKind.PowerPlan, "balanced", "old", "label", "actor");
        Assert.Single((await journal.ReadChangeJournalAsync())!);
        Assert.True(await journal.AddJournalChangeAsync(change));
        Assert.True(await journal.RemoveJournalChangeAsync(change.Id));

        var lease = new AwakeLeaseRequest("w-1", "scan", "Running check", false, 60);
        Assert.True((await awake.AcquireAwakeLeaseAsync(lease))?.Held);
        Assert.False((await awake.ReleaseAwakeLeaseAsync("w-1"))?.Held);
        Assert.True((await awake.GetAwakeStatusAsync())?.Held);

        Assert.True((await update.SelfUpdateAsync(AppUpdateChannel.Stable, ["--relaunch"]))?.Ok);
        Assert.Equal("req-1", (await update.StartRpcdUpdateAsync(new RpcdUpdateRequest("stable", "1.4.0", Approved: true), ["--relaunch"]))?.RequestId);
        Assert.Equal("req-1", (await update.GetRpcdUpdateStatusAsync("req-1"))?.RequestId);

        Assert.True((await firmware.SuspendBitLockerAsync("C:")).Suspended);
        Assert.True((await firmware.RunBiosInstallerAsync(new BiosAgentInstallRequest("dell", "dell_bios_exe", "C:\\bios.exe", "abc"))).Executed);
        Assert.True((await firmware.InstallBiosWindowsUpdateAsync(Guid.NewGuid(), TimeSpan.FromMinutes(5))).RebootRequired);

        Assert.True((await diagnostics.ReadSensorsAsync())?.IsElevated);
        Assert.Single((await diagnostics.ReadDrivesAsync())!);
        Assert.True((await diagnostics.ReadDeviceEncryptionSupportAsync())?.WinReEnabled);

        Assert.Equal(19, bridge.CallCount);
    }

    private sealed class FakeBridge : IElevatedCommandBridge
    {
        public int CallCount { get; private set; }
        public bool IsConnected => true;
        public string? LastCommandError => "last-err";

        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            throw new NotSupportedException();

        public Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<AgentEnrollmentFacts?>(new AgentEnrollmentFacts("m-1", "g-1"));
        }

        public Task<MachineSetupResult?> PrepareMachineAsync(CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<MachineSetupResult?>(new MachineSetupResult(true, true));
        }

        public Task<AgentStateRead> ReadStateFileAsync(string name, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(new AgentStateRead(true, "{}"));
        }

        public Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(true);
        }

        public Task<IReadOnlyList<ChangeRecord>?> ReadChangeJournalAsync(CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<IReadOnlyList<ChangeRecord>?>(
                [new ChangeRecord(Guid.NewGuid(), DateTimeOffset.UtcNow, ChangeKind.PowerPlan, "t", "p", "l", "a")]);
        }

        public Task<bool> AddJournalChangeAsync(ChangeRecord change, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(true);
        }

        public Task<bool> RemoveJournalChangeAsync(Guid id, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(true);
        }

        public Task<KeepAwakeSnapshot?> AcquireAwakeLeaseAsync(AwakeLeaseRequest request, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<KeepAwakeSnapshot?>(new KeepAwakeSnapshot(true, false, ["Running check"], DateTimeOffset.UtcNow, null, null));
        }

        public Task<KeepAwakeSnapshot?> ReleaseAwakeLeaseAsync(string workId, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<KeepAwakeSnapshot?>(new KeepAwakeSnapshot(false, false, [], null, null, null));
        }

        public Task<KeepAwakeSnapshot?> GetAwakeStatusAsync(CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<KeepAwakeSnapshot?>(new KeepAwakeSnapshot(true, false, ["Running check"], DateTimeOffset.UtcNow, null, null));
        }

        public Task<AppUpdateResult?> SelfUpdateAsync(AppUpdateChannel channel, IReadOnlyList<string>? relaunchArguments = null, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<AppUpdateResult?>(new AppUpdateResult(true, true, "ok"));
        }

        public Task<RpcdUpdateStatus?> StartRpcdUpdateAsync(RpcdUpdateRequest request, IReadOnlyList<string>? relaunchArguments = null, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<RpcdUpdateStatus?>(new RpcdUpdateStatus { RequestId = "req-1", Stage = RpcdUpdateStages.Checking });
        }

        public Task<RpcdUpdateStatus?> GetRpcdUpdateStatusAsync(string? requestId = null, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<RpcdUpdateStatus?>(new RpcdUpdateStatus { RequestId = requestId ?? "req-1", Stage = RpcdUpdateStages.Succeeded, Terminal = true });
        }

        public Task<BiosAgentBitLockerResult> SuspendBitLockerAsync(string systemDrive, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(new BiosAgentBitLockerResult(Suspended: true, Allowed: true, ExitCode: 0));
        }

        public Task<BiosAgentInstallResult> RunBiosInstallerAsync(BiosAgentInstallRequest request, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(new BiosAgentInstallResult(Executed: true, Allowed: true, ExitCode: 0, TimedOut: false, LogTail: "ok"));
        }

        public Task<BiosWuaInstallOutcome> InstallBiosWindowsUpdateAsync(Guid updateId, TimeSpan? timeout = null, CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult(new BiosWuaInstallOutcome(true, 2, true, "ok"));
        }

        public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<SensorSnapshot?>(new SensorSnapshot([], true));
        }

        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<IReadOnlyList<DriveHealth>?>(
                [new DriveHealth("NVMe", "S1", "SSD", "NVMe", "Healthy", "OK", null, null, null, null, null, null)]);
        }

        public Task<DeviceEncryptionSupport?> ReadDeviceEncryptionSupportAsync(CancellationToken ct = default)
        {
            CallCount++;
            return Task.FromResult<DeviceEncryptionSupport?>(new DeviceEncryptionSupport(0, 0, 0xFF, true));
        }
    }
}
