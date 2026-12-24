using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Agent.Core.Tests;

public sealed class LinuxServiceSocketHandlersTests
{
    [Fact]
    public void The_linux_agent_serves_the_undo_journal_enrollment_and_update_status()
    {
        if (!OperatingSystem.IsLinux()) return;
        var folder = Directory.CreateTempSubdirectory("rpcd-linux-socket-").FullName;
        try
        {
            using var updater = new LinuxRpcdUpdater(null, folder, folder);
            var handlers = AgentControlHandlerFactory.Create(LinuxServiceSocket.Dependencies(updater, folder, new SystemProcessLauncher(), null));
            Assert.NotNull(handlers.GetEnrollmentAsync);
            Assert.NotNull(handlers.ListJournalEntriesAsync);
            Assert.NotNull(handlers.AddJournalEntryAsync);
            Assert.NotNull(handlers.RemoveJournalEntryAsync);
            Assert.NotNull(handlers.GetUpdateStatusAsync);
            Assert.NotNull(handlers.UpdateRpcdAsync);
            Assert.NotNull(handlers.SelfUpdateAsync);
            Assert.NotNull(handlers.ManageServiceAsync);
            Assert.NotNull(handlers.InstallFirmwareAsync);
        }
        finally { Directory.Delete(folder, recursive: true); }
    }
}
