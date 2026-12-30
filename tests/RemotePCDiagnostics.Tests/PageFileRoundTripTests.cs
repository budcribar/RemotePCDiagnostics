using System.Management;
using System.Runtime.Versioning;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// Changes the page file setting of the real Windows and puts it back. Only on a CI machine, as administrator: nowhere else may a test change it.
/// </summary>
public class PageFileRoundTripTests
{
    [Fact]
    public async Task A_larger_page_file_and_its_undo_really_change_Windows()
    {
        if (!OperatingSystem.IsWindows() || Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true") return;
        // The runner is an administrator. If that ever changes, this must fail rather than pass without testing anything.
        Assert.True(Environment.IsPrivilegedProcess);
        var log = new ListLog();
        var tweaks = new WindowsMachineTweaks(log);
        var (wasAutomatic, before) = Read();
        try
        {
            var path = Path.Combine(Path.GetPathRoot(Environment.SystemDirectory)!, "pagefile.sys");
            var larger = await tweaks.RestorePageFileAsync(PageFileSettings.Encode([new PageFileSettings.Size(path, 4096, 8192)]), CancellationToken.None);
            Assert.True(larger.Success, log.ToString());
            var (automatic, sizes) = Read();
            Assert.False(automatic);
            Assert.Contains(sizes, s => s.InitialSize == 4096 && s.MaximumSize == 8192);

            var undone = await tweaks.EnableAutoPageFileAsync(CancellationToken.None);
            Assert.True(undone.Success, log.ToString());
            Assert.True(Read().Automatic);
        }
        finally
        {
            if (wasAutomatic) await tweaks.EnableAutoPageFileAsync(CancellationToken.None);
            else if (before.Count > 0) await tweaks.RestorePageFileAsync(PageFileSettings.Encode(before), CancellationToken.None);
        }
    }

    [SupportedOSPlatform("windows")]
    private static (bool Automatic, IReadOnlyList<PageFileSettings.Size> Sizes) Read()
    {
        using var pc = new ManagementObjectSearcher("SELECT AutomaticManagedPagefile FROM Win32_ComputerSystem");
        using var files = new ManagementObjectSearcher("SELECT Name, InitialSize, MaximumSize FROM Win32_PageFileSetting");
        return (pc.Get().OfType<ManagementObject>().Any(o => o["AutomaticManagedPagefile"] is true),
            files.Get().OfType<ManagementObject>().Select(o => new PageFileSettings.Size((string)o["Name"], (uint)o["InitialSize"], (uint)o["MaximumSize"])).ToList());
    }

    private sealed class ListLog : ILogger
    {
        private readonly List<string> _lines = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            _lines.Add(formatter(state, exception));
        public override string ToString() => string.Join("\n", _lines);
    }
}
