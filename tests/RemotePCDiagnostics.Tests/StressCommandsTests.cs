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
    public async Task Run_ticks_exactly_the_tests_sets_the_length_and_starts_the_suite()
    {
        var gate = new TaskCompletionSource();
        var (commands, screen, _) = Build(async (m, ct) => { await gate.Task.WaitAsync(ct); return new DiagnosticResult(m.Name, DiagnosticStatus.Ok, "ok", DateTimeOffset.Now); });
        screen.SetSelected("MemoryTest", true);

        var reply = await commands.RunAsync(new StressRunRequest([" cpustress "], Extended: true), CancellationToken.None);

        Assert.Equal(StressOutcomes.StressStarted, reply.Outcome);
        Assert.Equal(["CpuStress"], reply.Started);
        Assert.Equal(StressSuiteMode.Extended, screen.Mode);
        Assert.False(screen.IsSelected("MemoryTest"));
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
}
