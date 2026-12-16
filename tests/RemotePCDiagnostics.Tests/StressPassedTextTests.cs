using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Tests;

/// <summary>A passed stress test says what it measured, not just "Passed" (Lenovo Store pass, Nov 29).</summary>
public sealed class StressPassedTextTests
{
    [Fact]
    public void Cpu_pass_gives_threads_time_and_peak_temperature()
    {
        var r = new CpuStressReport(CpuStressOutcome.Passed, TimeSpan.FromMinutes(5), TimeSpan.FromMinutes(5), 16, 1000, 0, 78.4, 10, 9.8, true);
        Assert.Equal("Passed: 16 threads for 5 min, no errors, peak 78°C", r.Headline);
        Assert.Equal("Passed: 1 thread for 45 s, no errors", (r with { Threads = 1, Ran = TimeSpan.FromSeconds(45), MaxCpuTemperatureC = null }).Headline);
    }

    [Fact]
    public void Memory_pass_gives_size_and_passes()
    {
        var r = new MemoryTestReport(MemoryTestOutcome.Passed, MemoryTestMode.Quick, 6L << 30, 3, 0, TimeSpan.FromMinutes(4), null);
        Assert.Equal("Passed: 6.0 GB tested, 3 passes, no errors", r.Headline);
        Assert.Equal("Passed: 6.0 of 15.6 GB tested, 3 passes, no errors", (r with { TotalBytes = 16759070720 }).Headline); // how much of the PC's memory
    }

    [Fact]
    public void Disk_pass_gives_large_block_speeds()
    {
        var r = new DiskSpeedReport(DiskSpeedOutcome.Passed, @"C:\", 1L << 30, TimeSpan.FromMinutes(2), 2870.4, 3412.2, 50000, 60000, 100, 0, 40, true);
        Assert.Equal("Passed: read 3,412 MB/s, write 2,870 MB/s, data verified", r.Headline);
        Assert.Equal("Passed: data verified", (r with { SequentialReadMBps = null, SequentialWriteMBps = null }).Headline);
    }

    [Fact]
    public void Gpu_pass_gives_speed_and_time()
    {
        var r = new GpuStressReport(GpuStressOutcome.Passed, TimeSpan.FromMinutes(5), "AMD Radeon", 100, 1000, 0, 60, 412.3);
        Assert.Equal("Passed: 412 billion operations a second for 5 min, no errors", r.Headline);
        Assert.Equal("Passed: 4.5 billion operations a second for 5 min, no errors", (r with { BillionOpsPerSecond = 4.54 }).Headline);
        Assert.Equal("Passed: 5 min, no errors", (r with { BillionOpsPerSecond = null }).Headline);
    }

    [Fact]
    public void Graphics_memory_free_never_shows_more_than_the_chip_has()
    {
        // AMD APU: 2 GB dedicated carve-out, Windows' budget covers the shared memory too.
        var apu = new RemotePCDiagnostics.Core.GpuMemory.GpuMemoryAdapter("1", "AMD Radeon", 0x1002, 2L << 30, 8L << 30, false, BudgetBytes: 9L << 30, UsageBytes: 900L << 20);
        Assert.Equal(2L << 30, RemotePCDiagnostics.Core.GpuMemory.GpuMemoryPlan.FreeOfMemory(apu));
        var discrete = apu with { BudgetBytes = 1L << 30, UsageBytes = 0 };
        Assert.Equal(1L << 30, RemotePCDiagnostics.Core.GpuMemory.GpuMemoryPlan.FreeOfMemory(discrete));
        Assert.Null(RemotePCDiagnostics.Core.GpuMemory.GpuMemoryPlan.FreeOfMemory(apu with { BudgetBytes = null }));
    }
}
