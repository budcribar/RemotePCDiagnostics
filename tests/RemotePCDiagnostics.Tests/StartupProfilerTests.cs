using System.Diagnostics;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Plugins;

namespace RemotePCDiagnostics.Tests;

[CollectionDefinition(nameof(StartupProfilerTests), DisableParallelization = true)]
public sealed class StartupProfilerCollection;

/// <summary>The startup_profile log lines, and the bundled module loader's second try at a file it couldn't read.</summary>
[Collection(nameof(StartupProfilerTests))]
public sealed class StartupProfilerTests : IDisposable
{
    public StartupProfilerTests() => StartupProfiler.ResetForTests();
    public void Dispose() => StartupProfiler.ResetForTests();

    [Fact]
    public void The_dashboard_is_logged_once_when_the_app_starts_on_it()
    {
        Assert.Contains("trigger=DashboardFirstRender mode=Local", StartupProfiler.DashboardRendered("Local"), StringComparison.Ordinal);
        Assert.Null(StartupProfiler.DashboardRendered("Local"));
        Assert.Single(StartupProfiler.GetMilestones(), m => m.Name == "DashboardFirstRender");
    }

    [Fact]
    public void A_dashboard_opened_after_starting_elsewhere_is_not_logged()
    {
        StartupProfiler.EndUiStartup();
        Assert.Null(StartupProfiler.DashboardRendered("Remote"));
        Assert.DoesNotContain(StartupProfiler.GetMilestones(), m => m.Name == "DashboardFirstRender");
    }

    [Fact]
    public void Times_count_from_the_start_of_the_process()
    {
        StartupProfiler.Mark("Now");
        using var process = Process.GetCurrentProcess();
        var age = (DateTime.UtcNow - process.StartTime.ToUniversalTime()).TotalMilliseconds;
        Assert.InRange(StartupProfiler.GetMilestones().Single(m => m.Name == "Now").ElapsedMs, age - 2000, age + 2000);
    }

    [Fact]
    public void A_module_file_that_cannot_be_read_is_tried_once_more()
    {
        var calls = 0;
        Assert.Equal("ok", ModuleLoader.RetryFileRead(() => ++calls == 1 ? throw new IOException("in use") : "ok"));
        Assert.Equal(2, calls);

        calls = 0;
        Assert.Throws<IOException>(() => ModuleLoader.RetryFileRead<string>(() => { calls++; throw new IOException("in use"); }));
        Assert.Equal(2, calls);

        calls = 0;
        Assert.Throws<InvalidDataException>(() => ModuleLoader.RetryFileRead<string>(() => { calls++; throw new InvalidDataException("bad"); }));
        Assert.Equal(1, calls);
    }
}
