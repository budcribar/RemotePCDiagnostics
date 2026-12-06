using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Core.Tests;

public class AgentLastUpdateTests
{
    private static readonly DateTimeOffset Started = DateTimeOffset.Parse("2026-12-06T15:00:00Z");
    private static readonly DateTimeOffset Finished = DateTimeOffset.Parse("2026-12-06T15:04:00Z");

    [Fact]
    public void A_succeeded_update_records_both_exit_codes_and_both_versions()
    {
        var status = new RpcdUpdateStatus
        {
            RequestId = "upd-1",
            Stage = RpcdUpdateStages.Succeeded,
            Terminal = true,
            Channel = "stable",
            OldVersion = "1.2.0-ci.1.1",
            NewVersion = "1.2.0-ci.2.1",
            UpdateAgent = true,
            AgentVersion = "1.2.0-ci.2.1",
            InstallerExitCode = 0,
            AgentMsiExitCode = 0,
            StartedUtc = Started,
            UpdatedUtc = Finished,
        };

        var record = AgentLastUpdateRecord.FromStatus(status, "1.2.0-ci.2.1", "1.2.0-ci.2.1", Finished);

        Assert.NotNull(record);
        Assert.Equal("upd-1", record.RequestId);
        Assert.Equal("stable", record.Channel);
        Assert.Equal("1.2.0-ci.1.1", record.FromVersion);
        Assert.Equal("1.2.0-ci.2.1", record.ToVersion);
        Assert.Equal(AgentLastUpdateRecord.Succeeded, record.Outcome);
        Assert.Equal(0, record.SetupExitCode);
        Assert.Equal(0, record.AgentMsiExitCode);
        Assert.Equal(Started, record.StartedAt);
        Assert.Equal(Finished, record.FinishedAt);
        Assert.Equal("1.2.0-ci.2.1", record.AppVersion);
        Assert.Equal("1.2.0-ci.2.1", record.AgentVersion);
    }

    [Theory]
    [InlineData(RpcdUpdateStages.Refused, AgentLastUpdateRecord.Refused)]
    [InlineData(RpcdUpdateStages.Cancelled, AgentLastUpdateRecord.Refused)]
    [InlineData(RpcdUpdateStages.AlreadyUpToDate, AgentLastUpdateRecord.Refused)]
    [InlineData(RpcdUpdateStages.Failed, AgentLastUpdateRecord.Failed)]
    [InlineData(RpcdUpdateStages.AgentNotUpdated, AgentLastUpdateRecord.Failed)]
    public void Terminal_stages_map_onto_succeeded_failed_or_refused(string stage, string outcome)
    {
        var status = new RpcdUpdateStatus
        {
            RequestId = "upd-2",
            Stage = stage,
            Terminal = true,
            StartedUtc = Started,
            UpdatedUtc = Finished,
        };
        Assert.Equal(outcome, AgentLastUpdateRecord.FromStatus(status, null, null, Finished)!.Outcome);
    }

    [Fact]
    public void Success_requires_both_exit_codes_and_both_versions()
    {
        var status = new RpcdUpdateStatus
        {
            NewVersion = "1.2.0-ci.2.1",
            UpdateAgent = true,
            InstallerExitCode = 0,
            AgentMsiExitCode = 0,
        };
        Assert.True(AgentLastUpdateRecord.InstalledAgentMatches(status, "1.2.0-ci.2.1+abc", "v1.2.0-ci.2.1"));
        Assert.False(AgentLastUpdateRecord.InstalledAgentMatches(status, "1.2.0-ci.2.1", "1.2.0-ci.1.1"));
        Assert.False(AgentLastUpdateRecord.InstalledAgentMatches(status with { AgentMsiExitCode = 1603 }, "1.2.0-ci.2.1", "1.2.0-ci.2.1"));
        Assert.False(AgentLastUpdateRecord.InstalledAgentMatches(status with { InstallerExitCode = 1 }, "1.2.0-ci.2.1", "1.2.0-ci.2.1"));
        Assert.False(AgentLastUpdateRecord.InstalledAgentMatches(status with { AgentMsiExitCode = null }, "1.2.0-ci.2.1", "1.2.0-ci.2.1"));
    }

    [Fact]
    public void The_last_update_round_trips_through_its_file_and_leaves_agent_json_alone()
    {
        var root = Path.Combine(Path.GetTempPath(), "rpcd-last-update-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            var record = new AgentLastUpdateRecord
            {
                RequestId = "upd-disk",
                Channel = "prerelease",
                FromVersion = "1.0.0",
                ToVersion = "1.2.0",
                Outcome = AgentLastUpdateRecord.Succeeded,
                SetupExitCode = 0,
                AgentMsiExitCode = 0,
                StartedAt = Started,
                FinishedAt = Finished,
                AppVersion = "1.2.0",
                AgentVersion = "1.2.0",
            };
            var path = Path.Combine(root, AgentLayout.LastUpdateFileName);
            var enrollment = Path.Combine(root, AgentLayout.ConfigFileName);
            File.WriteAllText(enrollment, "{\"machineId\":\"keep\"}");

            AgentPaths.WriteLastUpdateFile(path, record);
            var loaded = AgentPaths.ReadLastUpdateFile(path);

            Assert.NotNull(loaded);
            Assert.Equal(record.RequestId, loaded.RequestId);
            Assert.Equal(record.Channel, loaded.Channel);
            Assert.Equal(record.FromVersion, loaded.FromVersion);
            Assert.Equal(record.ToVersion, loaded.ToVersion);
            Assert.Equal(AgentLastUpdateRecord.Succeeded, loaded.Outcome);
            Assert.Equal(0, loaded.SetupExitCode);
            Assert.Equal(0, loaded.AgentMsiExitCode);
            Assert.Equal(Started, loaded.StartedAt);
            Assert.Equal(Finished, loaded.FinishedAt);
            Assert.Equal("1.2.0", loaded.AppVersion);
            Assert.Equal("1.2.0", loaded.AgentVersion);
            Assert.Equal("{\"machineId\":\"keep\"}", File.ReadAllText(enrollment));
            Assert.Equal(AgentLayout.LastUpdateFileName, Path.GetFileName(AgentLayout.LastUpdatePath()));
            Assert.Equal(Path.GetDirectoryName(AgentLayout.ConfigPath()), Path.GetDirectoryName(AgentLayout.LastUpdatePath()));
            Assert.Contains(AgentLayout.LastUpdatePath(), AgentRemoval.OwnedFiles(AgentLayout.ProgramDataDirectory()));
        }
        finally
        {
            try { Directory.Delete(root, true); } catch { /* the assertion already ran */ }
        }
    }

    [Fact]
    public void A_damaged_last_update_file_is_ignored()
    {
        Assert.Null(AgentLastUpdateRecord.Parse("not json"));
        Assert.Null(AgentLastUpdateRecord.Parse("{\"requestId\":\"x\",\"outcome\":\"maybe\"}"));
        Assert.Null(AgentLastUpdateRecord.Parse(null));
    }

    [Fact]
    public void The_setup_log_yields_the_agent_msi_exit_code()
    {
        var log = "Installing files\r\nmsiexec.exe /i \"C:\\Staging\\RemotePCDiagnostics.Agent.msi\" /qn /norestart\r\nProcess exit code: 0\r\n";
        Assert.Equal(0, RpcdSetupLog.ReadAgentMsiExit(log));
        Assert.Equal(1603, RpcdSetupLog.ReadAgentMsiExit("msiexec.exe\r\nProcess exit code: 1603\r\n"));
        Assert.Null(RpcdSetupLog.ReadAgentMsiExit("Setup finished without an MSI."));
    }
}
