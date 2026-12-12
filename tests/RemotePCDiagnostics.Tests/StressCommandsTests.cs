using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;

namespace RemotePCDiagnostics.Tests;

/// <summary>stress.state, stress.run and stress.stop: the Stress tests page's ticks, length, Run selected and Cancel.</summary>
public class StressCommandsTests
{
    private static (StressCommands Commands, ChecksScreenState Screen, DiagnosticsService Diag) Build(
        Func<FakeStressModule, CancellationToken, Task<DiagnosticResult>>? run = null)
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [new FakeStressModule("CpuStress", "CPU", run), new FakeStressModule("MemoryTest", "Memory", run)]);
        var screen = new ChecksScreenState(diag, store);
        return (new StressCommands(diag, store, screen), screen, diag);
    }

    [Fact]
    public async Task Run_starts_exactly_the_named_tests_at_the_asked_length_without_changing_the_PC_choices()
    {
        var gate = new TaskCompletionSource();
        var (commands, screen, _) = Build(async (m, ct) => { await gate.Task.WaitAsync(ct); return new DiagnosticResult(m.Name, DiagnosticStatus.Ok, "ok", DateTimeOffset.Now); });
        screen.SetSelected("MemoryTest", true);

        var reply = await commands.RunAsync(new StressRunRequest([" cpustress "], Extended: true), CancellationToken.None);

        Assert.Equal(StressOutcomes.StressStarted, reply.Outcome);
        Assert.Equal(["CpuStress"], reply.Started);
        // The PC keeps its own ticks and length; the state reports the length this run uses.
        Assert.Equal(StressSuiteMode.Short, screen.Mode);
        Assert.Equal(StressSuiteMode.Extended, screen.RunningStressMode);
        Assert.True(screen.IsSelected("MemoryTest"));
        Assert.Contains("\"running\":true", reply.Json);
        Assert.Contains("\"mode\":\"extended\"", (await commands.StateAsync(new StressStateRequest(), CancellationToken.None)).Json);

        var again = await commands.RunAsync(new StressRunRequest(["MemoryTest"]), CancellationToken.None);
        Assert.Equal(StressOutcomes.Running, again.Outcome);
        Assert.Equal(StressOutcomes.Stopping, (await commands.StopAsync(new StressStopRequest(), CancellationToken.None)).Outcome);
        gate.TrySetResult();
        for (var i = 0; i < 200 && screen.IsBusy; i++) await Task.Delay(10);
        Assert.Equal(StressOutcomes.NotRunning, (await commands.StopAsync(new StressStopRequest(), CancellationToken.None)).Outcome);
    }

    [Fact]
    public async Task Unknown_or_no_tests_start_nothing()
    {
        var (commands, screen, _) = Build();

        var unknown = await commands.RunAsync(new StressRunRequest(["CpuStress", "Nope"]), CancellationToken.None);
        var none = await commands.RunAsync(new StressRunRequest([]), CancellationToken.None);

        Assert.Equal(StressOutcomes.UnknownTest, unknown.Outcome);
        Assert.Equal(["Nope"], unknown.Unknown!);
        Assert.Equal(StressOutcomes.NothingToRun, none.Outcome);
        Assert.False(screen.IsBusy);
    }

    [Fact]
    public async Task DriveSelfTest_validates_args_checks_disks_and_starts()
    {
        var source = new FakeSelfTestSource(
        [
            new RemotePCDiagnostics.Core.Storage.SelfTestDriveAnswer { Disk = 0, Model = "NVMe 0", Bus = "Nvme", Protocol = "nvme", NvmeOacs = 0x10, NvmeExtendedMinutes = 30, SelfTestLog = new string('0', 564 * 2) },
            new RemotePCDiagnostics.Core.Storage.SelfTestDriveAnswer { Disk = 1, Model = "USB 1", Bus = "Usb", Protocol = "" },
        ]);
        var mod = new RemotePCDiagnostics.Core.Storage.DriveSelfTestModule(source, delay: (_, _) => Task.CompletedTask);
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [mod]);
        await diag.RedetectAsync();
        var screen = new ChecksScreenState(diag, store);
        var commands = new StressCommands(diag, store, screen);

        Assert.Equal(StressOutcomes.InvalidArgument, (await commands.DriveSelfTestAsync(new("fast"), CancellationToken.None)).Outcome);
        Assert.Equal(StressOutcomes.InvalidArgument, (await commands.DriveSelfTestAsync(new("short", []), CancellationToken.None)).Outcome);

        var unsupported = await commands.DriveSelfTestAsync(new("short", [1]), CancellationToken.None);
        Assert.Equal(StressOutcomes.DiskNotSupported, unsupported.Outcome);
        Assert.Contains("Disk 1", unsupported.Message);

        var missing = await commands.DriveSelfTestAsync(new("short", [5]), CancellationToken.None);
        Assert.Equal(StressOutcomes.DiskNotSupported, missing.Outcome);
        Assert.Contains("Disk 5", missing.Message);

        var started = await commands.DriveSelfTestAsync(new("extended", [0]), CancellationToken.None);
        Assert.Equal(StressOutcomes.Started, started.Outcome);
        Assert.Equal(RemotePCDiagnostics.Core.Storage.SelfTestKind.Extended, mod.Mode);
        Assert.Equal([0], mod.Disks!);
        for (var i = 0; i < 200 && screen.IsBusy; i++) await Task.Delay(10);
    }

    [Fact]
    public async Task GpuMemory_validates_mode_and_starts()
    {
        var mod = new RemotePCDiagnostics.Core.GpuMemory.GpuMemoryModule(new FakeGpuMemorySource());
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [mod]);
        await diag.RedetectAsync();
        var screen = new ChecksScreenState(diag, store);
        var commands = new StressCommands(diag, store, screen);

        Assert.Equal(StressOutcomes.InvalidArgument, (await commands.GpuMemoryAsync(new("turbo"), CancellationToken.None)).Outcome);

        var started = await commands.GpuMemoryAsync(new("extended"), CancellationToken.None);
        Assert.Equal(StressOutcomes.Started, started.Outcome);
        Assert.Equal(RemotePCDiagnostics.Core.GpuMemory.GpuMemoryMode.Extended, mod.Mode);
        for (var i = 0; i < 200 && screen.IsBusy; i++) await Task.Delay(10);
    }

    private sealed class FakeSelfTestSource(IReadOnlyList<RemotePCDiagnostics.Core.Storage.SelfTestDriveAnswer> drives)
        : RemotePCDiagnostics.Core.Storage.IDriveSelfTestSource
    {
        public Task<RemotePCDiagnostics.Core.Storage.SelfTestReply> RunAsync(IReadOnlyList<string> args, CancellationToken ct) =>
            Task.FromResult(new RemotePCDiagnostics.Core.Storage.SelfTestReply(
                new RemotePCDiagnostics.Core.Storage.SelfTestAnswer { Drives = [.. drives] }, null));
    }

    private sealed class FakeGpuMemorySource : RemotePCDiagnostics.Core.GpuMemory.IGpuMemorySource
    {
        public IReadOnlyList<RemotePCDiagnostics.Core.GpuMemory.GpuMemoryAdapter> ListAdapters() => [];
        public RemotePCDiagnostics.Core.GpuMemory.IGpuMemoryDevice Open(string adapterId) => throw new NotSupportedException();
    }
}
