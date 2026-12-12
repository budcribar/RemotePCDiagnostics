using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Alerts;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// This PC's sleep facts for <see cref="StandbyDrainWatch"/>. The Agent runs as SYSTEM, so <c>/waketimers</c> and <c>/sleepstudy</c>
/// (administrator only) work here, where the app could not run them. Report files go to the protected state folder and are deleted.
/// </summary>
public sealed class WindowsStandbyDrainReader(string tempFolder) : IStandbyDrainReader
{
    private static readonly TimeSpan ToolTimeout = TimeSpan.FromSeconds(60);

    public Task<string?> BatteryReportXmlAsync(CancellationToken ct) => Task.Run(() => ReportFile(StandbyDrain.Args), ct);

    public Task<string?> SleepStudyXmlAsync(CancellationToken ct) => Task.Run(() => ReportFile(SleepStudy.Args), ct);

    public Task<string?> WakeTimersAsync(CancellationToken ct) => Task.Run(() =>
    {
        var r = AgentSleepStudy.RunTool(DeviceWake.PowerCfg, ["/waketimers"], ToolTimeout);
        return r.ExitCode == 0 ? r.StdOut : null;
    }, ct);

    public Task<IReadOnlyList<WinEvent>?> SleepEventsAsync(int days, CancellationToken ct) => Task.Run(() =>
    {
        var query = "*[System[((Provider[@Name='Microsoft-Windows-Kernel-Power'] and EventID=42)"
            + " or (Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1))"
            + $" and TimeCreated[timediff(@SystemTime) <= {(long)days * 86_400_000}]]]";
        var r = AgentSleepStudy.RunTool(WindowsEventLog.Wevtutil, WindowsEventLog.Arguments("System", query, 500), ToolTimeout);
        if (r.ExitCode != 0) return null;
        try { return (IReadOnlyList<WinEvent>?)WindowsEventLog.Parse(r.StdOut, "System"); }
        catch (System.Xml.XmlException) { return null; }
    }, ct);

    private string? ReportFile(Func<string, IReadOnlyList<string>> args)
    {
        if (!OperatingSystem.IsWindows()) return null;
        var path = Path.Combine(tempFolder, $"rpcd-standby-{Guid.NewGuid():N}.xml");
        try
        {
            var r = AgentSleepStudy.RunTool(DeviceWake.PowerCfg, args(path), ToolTimeout);
            return r.ExitCode == 0 && File.Exists(path) ? File.ReadAllText(path) : null;
        }
        catch { return null; }
        finally { try { File.Delete(path); } catch { } }
    }
}
