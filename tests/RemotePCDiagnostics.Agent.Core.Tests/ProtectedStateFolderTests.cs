using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Agent;

namespace RemotePCDiagnostics.Agent.Core.Tests;

public sealed class ProtectedStateFolderTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "rpcd-state-acl-" + Guid.NewGuid().ToString("N"));

    public ProtectedStateFolderTests()
    {
        Directory.CreateDirectory(_root);
    }

    public void Dispose()
    {
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private static bool IsElevatedWindowsAdmin()
    {
        if (!OperatingSystem.IsWindows())
            return false;
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    [Fact]
    public void Ensure_secures_staging_in_place_when_locked_file_prevents_moving_aside()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows-only ACL test.");
            return;
        }
        if (!IsElevatedWindowsAdmin())
        {
            Assert.Skip("Requires elevated Windows Administrator privileges to set Administrators-owned ACLs.");
            return;
        }

        var appFolder = Path.Combine(_root, "RemotePCDiagnostics");
        var stagingFolder = Path.Combine(appFolder, "Updates");
        Directory.CreateDirectory(stagingFolder);

        // Give the staging folder a loose Users Read rule so IsSecure(..., readers: false) is false.
        var dir = new DirectoryInfo(stagingFolder);
        var loose = dir.GetAccessControl();
        loose.AddAccessRule(new FileSystemAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            FileSystemRights.ReadAndExecute,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        dir.SetAccessControl(loose);

        // Hold a file open inside Updates so Directory.Move throws IOException.
        var lockPath = Path.Combine(stagingFolder, "rpcd-update.lock");
        using var held = new FileStream(lockPath, FileMode.Create, FileAccess.ReadWrite, FileShare.None);

        var log = new CapturingLogger();
        var ok = ProtectedStateFolder.Ensure(appFolder, stagingFolder, log);

        Assert.True(ok, string.Join(Environment.NewLine, log.Messages));
        Assert.True(ProtectedStateFolder.IsSecure(new DirectoryInfo(stagingFolder), readers: false));
        Assert.Contains(log.Messages, m => m.Contains("securing it in place", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void Ensure_moves_untrusted_unlocked_folder_aside_and_recreates_it()
    {
        if (!OperatingSystem.IsWindows())
        {
            Assert.Skip("Windows-only ACL test.");
            return;
        }
        if (!IsElevatedWindowsAdmin())
        {
            Assert.Skip("Requires elevated Windows Administrator privileges to set Administrators-owned ACLs.");
            return;
        }

        var appFolder = Path.Combine(_root, "RemotePCDiagnostics");
        var stagingFolder = Path.Combine(appFolder, "Updates");
        Directory.CreateDirectory(stagingFolder);
        File.WriteAllText(Path.Combine(stagingFolder, "stale.txt"), "stale");

        var dir = new DirectoryInfo(stagingFolder);
        var loose = dir.GetAccessControl();
        loose.SetAccessRuleProtection(isProtected: false, preserveInheritance: true);
        dir.SetAccessControl(loose);

        var log = new CapturingLogger();
        var ok = ProtectedStateFolder.Ensure(appFolder, stagingFolder, log);

        Assert.True(ok, string.Join(Environment.NewLine, log.Messages));
        Assert.True(ProtectedStateFolder.IsSecure(new DirectoryInfo(stagingFolder), readers: false));
        Assert.False(File.Exists(Path.Combine(stagingFolder, "stale.txt")));
        Assert.NotEmpty(Directory.GetDirectories(appFolder, "Updates.untrusted-*"));
    }

    [Fact]
    public void PrepareStaging_forwards_logger_when_securing_fails()
    {
        if (!OperatingSystem.IsWindows())
            Assert.Skip("Windows-only ACL check.");

        // A file sitting at the appFolder path cannot be turned into a directory, so Ensure fails and logs why.
        var filePath = Path.Combine(_root, "not-a-dir");
        File.WriteAllText(filePath, "blocking file");
        var stagingDir = Path.Combine(filePath, "Updates");
        var log = new CapturingLogger();

        Assert.Throws<InvalidOperationException>(() => AgentSelfUpdater.PrepareStaging(stagingDir, log));
        Assert.Contains(log.Messages, m => m.Contains("Protected state:", StringComparison.Ordinal));
    }

    private sealed class CapturingLogger : ILogger
    {
        public List<string> Messages { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => true;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
            => Messages.Add(formatter(state, exception));
    }
}
