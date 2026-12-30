using Google.Protobuf.WellKnownTypes;
using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Changes;
using ProtoChangeKind = RemotePCDiagnostics.Agent.Grpc.V1.ChangeKind;
using ProtoChangeRecord = RemotePCDiagnostics.Agent.Grpc.V1.ChangeRecord;

namespace RemotePCDiagnostics.Agent.Core.Tests;

public sealed class UndoJournalHandlerTests
{
    /// <summary>A PC has one page file, power plan and so on, so these changes are recorded without a target. The Agent refused them,
    /// and they were gone from the undo list after a restart.</summary>
    [Theory]
    [InlineData(ProtoChangeKind.PageFile)]
    [InlineData(ProtoChangeKind.PowerPlan)]
    [InlineData(ProtoChangeKind.FastStartup)]
    [InlineData(ProtoChangeKind.HiberFileType)]
    [InlineData(ProtoChangeKind.SystemProxy)]
    [InlineData(ProtoChangeKind.Transparency)]
    public async Task A_change_without_a_target_is_saved_and_still_there_after_a_restart(ProtoChangeKind kind)
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-journal-").FullName;
        try
        {
            var path = Path.Combine(folder, "changes.json");
            var handlers = AgentControlHandlerFactory.Create(new AgentControlHandlerDependencies
            {
                StateFolder = folder,
                ChangeJournalFactory = () => new FileChangeJournal(path),
            });
            var record = new ProtoChangeRecord
            {
                Id = Guid.NewGuid().ToString(), ChangedAt = Timestamp.FromDateTimeOffset(DateTimeOffset.UtcNow),
                Kind = kind, Target = "", Previous = "auto", Label = "Changed", Actor = "Pat Lee",
            };
            await handlers.AddJournalEntryAsync!(record, CancellationToken.None);

            var saved = Assert.Single(new FileChangeJournal(path).All);
            Assert.Equal(record.Id, saved.Id.ToString());
            Assert.Equal("", saved.Target);
            Assert.Equal("auto", saved.Previous);
        }
        finally { Directory.Delete(folder, recursive: true); }
    }
}
