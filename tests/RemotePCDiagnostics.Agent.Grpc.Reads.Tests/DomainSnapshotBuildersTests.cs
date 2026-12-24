using Google.Protobuf;
using RemotePCDiagnostics.Agent.Grpc.Reads;
using CoreSecurity = RemotePCDiagnostics.Core.Security;
using V1 = RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Reads.Tests;

public sealed class DomainSnapshotBuildersTests
{
    private static readonly DateTimeOffset SampleTimeUtc = new(2026, 12, 23, 18, 30, 0, TimeSpan.Zero);

    [Fact]
    public void TimestampHelpers_ConvertUtcAndHandleNull()
    {
        Assert.Null(DomainSnapshotBuilders.ToTimestamp(null));
        Assert.Null(DomainSnapshotBuilders.FromTimestamp(null));

        var localOffset = new DateTimeOffset(2026, 12, 23, 13, 30, 0, TimeSpan.FromHours(-5));
        var ts = DomainSnapshotBuilders.ToTimestamp(localOffset);
        var roundTrip = DomainSnapshotBuilders.FromTimestamp(ts);

        Assert.Equal(SampleTimeUtc, roundTrip);
        Assert.Equal(TimeSpan.Zero, roundTrip!.Value.Offset);
    }

    [Fact]
    public void HardwareInventorySnapshot_RoundTrips_AndHandlesNulls()
    {
        var snapshot = DomainSnapshotBuilders.BuildHardwareInventory(
            computer: new V1.ComputerSystemInfo { Manufacturer = "Contoso", Model = "Laptop X1", TotalPhysicalMemoryBytes = 34_359_738_368 },
            bios: new V1.BiosInfo { Manufacturer = "Contoso", SmbiosBiosVersion = "1.23" },
            chassisTypes: [10],
            cpus: [new V1.CpuInfo { Name = "CPU 1", Cores = 8, LogicalProcessors = 16 }, null!],
            os: new V1.OsInfo { Caption = "Windows 11 Pro", LastBootAt = DomainSnapshotBuilders.ToTimestamp(SampleTimeUtc) });

        var rt = V1.HardwareInventorySnapshot.Parser.ParseFrom(snapshot.ToByteArray());
        Assert.True(rt.Ok);
        Assert.False(rt.HasError);
        Assert.Equal("Contoso", rt.Computer.Manufacturer);
        Assert.Equal("1.23", rt.Bios.SmbiosBiosVersion);
        Assert.Equal([10], rt.ChassisTypes);
        Assert.Single(rt.Cpus);
        Assert.Equal(SampleTimeUtc, DomainSnapshotBuilders.FromTimestamp(rt.Os.LastBootAt));

        var empty = DomainSnapshotBuilders.BuildHardwareInventory();
        Assert.True(empty.Ok);
        Assert.Empty(empty.Cpus);

        var err = DomainSnapshotBuilders.HardwareInventoryError("  ");
        Assert.False(err.Ok);
        Assert.Equal("Read failed.", err.Error);
    }

    [Fact]
    public void DeviceDriversSnapshot_RoundTrips_AndHandlesErrors()
    {
        var entry = new V1.DeviceDriverEntry { DeviceName = "Audio", IsSigned = true };
        var snapshot = DomainSnapshotBuilders.BuildDeviceDrivers(
            problemDevices: [null!],
            signedDrivers: [entry],
            soundDrivers: [entry]);

        var rt = V1.DeviceDriversSnapshot.Parser.ParseFrom(snapshot.ToByteArray());
        Assert.True(rt.Ok);
        Assert.Empty(rt.ProblemDevices);
        Assert.Single(rt.SignedDrivers);
        Assert.Single(rt.SoundDrivers);

        var err = DomainSnapshotBuilders.DeviceDriversError("permission denied");
        Assert.False(err.Ok);
        Assert.Equal("permission denied", err.Error);
    }

    [Fact]
    public void ResourceUsageSnapshot_RoundTrips_AndHandlesOptionalFields()
    {
        var snapshot = DomainSnapshotBuilders.BuildResourceUsage(
            lastBootAt: SampleTimeUtc,
            totalVisibleMemoryBytes: 16_000_000_000,
            freePhysicalMemoryBytes: 8_000_000_000,
            installedMemoryBytes: null,
            logicalProcessorCount: 16,
            pageFiles: [new V1.PageFileUsageInfo { Name = "pagefile.sys", AllocatedBaseBytes = 2048 }],
            processes: [new V1.ProcessUsageEntry { Pid = 42, Name = "rpcd" }, null!]);

        var rt = V1.ResourceUsageSnapshot.Parser.ParseFrom(snapshot.ToByteArray());
        Assert.True(rt.Ok);
        Assert.Equal(SampleTimeUtc, DomainSnapshotBuilders.FromTimestamp(rt.LastBootAt));
        Assert.Equal(16_000_000_000, rt.TotalVisibleMemoryBytes);
        Assert.False(rt.HasInstalledMemoryBytes);
        Assert.Equal(16, rt.LogicalProcessorCount);
        Assert.Single(rt.PageFiles);
        Assert.Single(rt.Processes);

        var err = DomainSnapshotBuilders.ResourceUsageError(null);
        Assert.False(err.Ok);
        Assert.Equal("Read failed.", err.Error);
    }

    [Fact]
    public void NetworkAdaptersSnapshot_RoundTrips_AndHandlesErrors()
    {
        var snapshot = DomainSnapshotBuilders.BuildNetworkAdapters(
            adapters: [new V1.NetworkAdapterInfo { Name = "Ethernet", Connected = true, LinkSpeedBps = 1_000_000_000 }],
            deviceResources: [null!, new V1.NicResourceEntry { DeviceId = "dev1", ResourceName = "IRQ" }]);

        var rt = V1.NetworkAdaptersSnapshot.Parser.ParseFrom(snapshot.ToByteArray());
        Assert.True(rt.Ok);
        Assert.Single(rt.Adapters);
        Assert.Equal(1_000_000_000, rt.Adapters[0].LinkSpeedBps);
        Assert.Single(rt.DeviceResources);

        var err = DomainSnapshotBuilders.NetworkAdaptersError("net down");
        Assert.False(err.Ok);
        Assert.Equal("net down", err.Error);
    }

    [Fact]
    public void CrashInfoSnapshot_RoundTrips_AndFiltersNullFolderNames()
    {
        var dump = new V1.CrashDumpFileInfo
        {
            Name = "MEMORY.DMP",
            SizeBytes = 1024,
            LastModifiedAt = DomainSnapshotBuilders.ToTimestamp(SampleTimeUtc),
        };
        var snapshot = DomainSnapshotBuilders.BuildCrashInfo(
            minidumps: [new V1.CrashDumpFileInfo { Name = "01.dmp" }, null!],
            memoryDump: dump,
            liveKernelFolders: ["WATCHDOG", null!]);

        var rt = V1.CrashInfoSnapshot.Parser.ParseFrom(snapshot.ToByteArray());
        Assert.True(rt.Ok);
        Assert.Single(rt.Minidumps);
        Assert.Equal("MEMORY.DMP", rt.MemoryDump.Name);
        Assert.Equal(["WATCHDOG"], rt.LiveKernelFolders);

        var err = DomainSnapshotBuilders.CrashInfoError("no access");
        Assert.False(err.Ok);
        Assert.Equal("no access", err.Error);
    }

    [Fact]
    public void BatteryInfoSnapshot_RoundTrips_AndHandlesOptionalFields()
    {
        var snapshot = DomainSnapshotBuilders.BuildBatteryInfo(
            batteries: [new V1.BatteryUnit { Name = "BAT0", ChargePercent = 87, CycleCount = 120 }],
            acOnline: true,
            activePowerPlanName: "Balanced",
            processorPerfPercent: 100);

        var rt = V1.BatteryInfoSnapshot.Parser.ParseFrom(snapshot.ToByteArray());
        Assert.True(rt.Ok);
        Assert.Single(rt.Batteries);
        Assert.True(rt.AcOnline);
        Assert.False(rt.HasActivePowerPlanGuid);
        Assert.Equal("Balanced", rt.ActivePowerPlanName);
        Assert.Equal(100, rt.ProcessorPerfPercent);

        var err = DomainSnapshotBuilders.BatteryInfoError("no battery");
        Assert.False(err.Ok);
        Assert.Equal("no battery", err.Error);
    }

    [Fact]
    public void SecurityPostureSnapshot_MapsCoreDeviceEncryptionSupport()
    {
        var enc = new CoreSecurity.DeviceEncryptionSupport(0, 0, 0xFF, true);
        var defender = CoreReadMappers.CreateDefenderStatus(true, "Normal", false);

        var snapshot = DomainSnapshotBuilders.BuildSecurityPosture(
            systemDrive: "C:",
            deviceEncryption: enc,
            defender: defender,
            antivirusProducts: [new V1.AntivirusProduct { DisplayName = "Defender", State = V1.AntivirusState.On, SignaturesCurrent = true }],
            encryptedVolumes: [new V1.VolumeEncryptionStatus { MountPoint = "C:", Protected = true }],
            firewallProfiles: [new V1.FirewallProfileStatus { Name = "Domain", Enabled = true }]);

        var rt = V1.SecurityPostureSnapshot.Parser.ParseFrom(snapshot.ToByteArray());
        Assert.True(rt.Ok);
        Assert.Equal("C:", rt.SystemDrive);
        Assert.Equal(enc, CoreReadMappers.FromProto(rt.DeviceEncryption));
        Assert.True(rt.Defender.On);
        Assert.Single(rt.AntivirusProducts);
        Assert.Single(rt.EncryptedVolumes);
        Assert.Single(rt.FirewallProfiles);

        var err = DomainSnapshotBuilders.SecurityPostureError("denied");
        Assert.False(err.Ok);
        Assert.Equal("denied", err.Error);
    }

    [Fact]
    public void BiosSettingsSnapshot_And_RestorePointsResponse_RoundTrip()
    {
        var bios = DomainSnapshotBuilders.BuildBiosSettings(
            vendor: "Dell",
            attributes: [new V1.BiosAttribute { Name = "SecureBoot", CurrentValue = "Enabled", ReadOnly = false }, null!]);

        var biosRt = V1.BiosSettingsSnapshot.Parser.ParseFrom(bios.ToByteArray());
        Assert.True(biosRt.Ok);
        Assert.Equal("Dell", biosRt.Vendor);
        Assert.Single(biosRt.Attributes);

        var biosErr = DomainSnapshotBuilders.BiosSettingsError("unsupported");
        Assert.False(biosErr.Ok);
        Assert.Equal("unsupported", biosErr.Error);

        var rp = DomainSnapshotBuilders.BuildRestorePoints(
            restorePoints:
            [
                new V1.RestorePointInfo
                {
                    SequenceNumber = 12,
                    Description = "Windows Update",
                    CreatedAt = DomainSnapshotBuilders.ToTimestamp(SampleTimeUtc),
                    RestorePointType = "MODIFY_SETTINGS",
                },
                null!,
            ]);

        var rpRt = V1.RestorePointsResponse.Parser.ParseFrom(rp.ToByteArray());
        Assert.True(rpRt.Ok);
        Assert.Single(rpRt.RestorePoints);
        Assert.Equal(12, rpRt.RestorePoints[0].SequenceNumber);
        Assert.Equal(SampleTimeUtc, DomainSnapshotBuilders.FromTimestamp(rpRt.RestorePoints[0].CreatedAt));

        var rpErr = DomainSnapshotBuilders.RestorePointsError("disabled");
        Assert.False(rpErr.Ok);
        Assert.Equal("disabled", rpErr.Error);
    }

    [Fact]
    public void PartialReadProblems_SetOkFalseAndSummarize_WhilePreservingPartialData()
    {
        var problems = new[]
        {
            DomainSnapshotBuilders.CreateProblem("services", "access denied (0x80070005)"),
            null!,
            DomainSnapshotBuilders.CreateProblem("bios", null),
        };

        var hw = DomainSnapshotBuilders.BuildHardwareInventory(
            computer: new V1.ComputerSystemInfo { Manufacturer = "Contoso" },
            problems: problems);

        var hwRt = V1.HardwareInventorySnapshot.Parser.ParseFrom(hw.ToByteArray());
        Assert.False(hwRt.Ok);
        Assert.Equal("Contoso", hwRt.Computer.Manufacturer);
        Assert.Equal(2, hwRt.Problems.Count);
        Assert.Equal("services", hwRt.Problems[0].Field);
        Assert.Equal("access denied (0x80070005)", hwRt.Problems[0].Error);
        Assert.Equal("bios", hwRt.Problems[1].Field);
        Assert.Equal("Read failed.", hwRt.Problems[1].Error);
        Assert.Equal("Could not read services, bios (2 problems).", hwRt.Error);

        var single = DomainSnapshotBuilders.BuildBatteryInfo(
            acOnline: true,
            problems: [DomainSnapshotBuilders.CreateProblem("batteries", "WMI timeout")]);
        Assert.False(single.Ok);
        Assert.True(single.AcOnline);
        Assert.Single(single.Problems);
        Assert.Equal("Could not read batteries.", single.Error);

        var explicitErr = DomainSnapshotBuilders.BuildSecurityPosture(
            systemDrive: "C:",
            deviceEncryption: (V1.DeviceEncryptionSupport?)null,
            error: "Partial security read.",
            problems: [DomainSnapshotBuilders.CreateProblem("defender", "unavailable")]);
        Assert.False(explicitErr.Ok);
        Assert.Equal("Partial security read.", explicitErr.Error);
        Assert.Single(explicitErr.Problems);
    }

    [Fact]
    public void ReadProblemHelpers_ValidateFieldAndHandleEmptyLists()
    {
        Assert.Throws<ArgumentException>(() => DomainSnapshotBuilders.CreateProblem("  ", "err"));
        Assert.Null(DomainSnapshotBuilders.SummarizeProblems(null));
        Assert.Null(DomainSnapshotBuilders.SummarizeProblems([]));

        var snapshot = DomainSnapshotBuilders.BuildDeviceDrivers(problems: []);
        Assert.True(snapshot.Ok);
        Assert.False(snapshot.HasError);
        Assert.Empty(snapshot.Problems);

        DomainSnapshotBuilders.AddReadProblem(snapshot.Problems, "sound_drivers", "timeout");
        Assert.Single(snapshot.Problems);
        Assert.Equal("sound_drivers", snapshot.Problems[0].Field);
        Assert.Equal("timeout", snapshot.Problems[0].Error);
    }
}
