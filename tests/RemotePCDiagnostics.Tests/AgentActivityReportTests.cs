using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public class AgentActivityReportTests
{
    [Fact]
    public void FormatFromSnapshot_prioritizes_stress_benchmark_fix_sequence_and_checks()
    {
        // Idle
        var idle = new AgentExports.ActivitySnapshot([], null, null, null, null, null, false, null);
        Assert.Equal(("", ""), AgentActivityReport.FormatFromSnapshot(idle));

        // Single check
        var oneCheck = idle with
        {
            RunningChecks = [new AgentExports.RunningCheck("DriveHealth", "Drive Health", Guid.NewGuid(), new CheckProgress(2, 5, "Scanning"))],
        };
        var (cKind, cSum) = AgentActivityReport.FormatFromSnapshot(oneCheck);
        Assert.Equal("check", cKind);
        Assert.Equal("Running Drive Health (2/5)", cSum);

        // Stress suite wins over checks
        var stress = oneCheck with
        {
            StressSuite = new StressSuiteProgress(default, 2, 4, "CPU Stress", [], Finished: false, Message: null),
        };
        var (sKind, sSum) = AgentActivityReport.FormatFromSnapshot(stress);
        Assert.Equal("stress_suite", sKind);
        Assert.Equal("Stress tests 2/4 · CPU Stress", sSum);

        // Benchmark settling
        var bench = idle with { BenchmarkSettling = true };
        var (bKind, bSum) = AgentActivityReport.FormatFromSnapshot(bench);
        Assert.Equal("benchmark", bKind);
        Assert.Equal("Benchmarking · Settling", bSum);
    }

    [Fact]
    public void ReadCurrent_handles_valid_stale_and_dead_pid_reports()
    {
        var dir = Directory.CreateTempSubdirectory("rpcd-act-");
        try
        {
            var now = DateTimeOffset.UtcNow;
            var path = Path.Combine(dir.FullName, ProtectedState.ActivityFile);
            var report = new AgentActivityReport(12345, now, "stress_suite", "Stress tests 1/3 · GPU");
            File.WriteAllText(path, report.ToJson());

            // Valid & alive
            Assert.Equal(("stress_suite", "Stress tests 1/3 · GPU"),
                AgentActivityReport.ReadCurrent(dir.FullName, now.AddSeconds(10), isProcessAlive: _ => true));

            // Dead PID returns idle
            Assert.Equal(("", ""),
                AgentActivityReport.ReadCurrent(dir.FullName, now.AddSeconds(10), isProcessAlive: _ => false));

            // Stale timestamp (> 2 min) returns idle
            Assert.Equal(("", ""),
                AgentActivityReport.ReadCurrent(dir.FullName, now.AddMinutes(3), isProcessAlive: _ => true));

            // ProtectedStateFiles validation accepts valid JSON and rejects invalid JSON
            Assert.True(ProtectedStateFiles.IsAgentManaged(ProtectedState.ActivityFile));
            Assert.Null(ProtectedStateFiles.InvalidState(ProtectedState.ActivityFile, report.ToJson()));
            Assert.NotNull(ProtectedStateFiles.InvalidState(ProtectedState.ActivityFile, "not json"));
        }
        finally
        {
            try { dir.Delete(true); } catch { }
        }
    }
}
