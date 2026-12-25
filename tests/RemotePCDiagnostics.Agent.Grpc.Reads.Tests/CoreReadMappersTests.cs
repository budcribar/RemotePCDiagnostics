using Google.Protobuf;
using RemotePCDiagnostics.Agent.Grpc.Reads;
using CoreAreas = RemotePCDiagnostics.Core.Areas;
using CoreChanges = RemotePCDiagnostics.Core.Changes;
using CoreSecurity = RemotePCDiagnostics.Core.Security;
using CoreSensors = RemotePCDiagnostics.Core.Sensors;
using V1 = RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Reads.Tests;

public sealed class CoreReadMappersTests
{
    [Fact]
    public void SensorSnapshot_RoundTrips_AllFieldsAndOptionalValues()
    {
        var original = new CoreSensors.SensorSnapshot(
            [
                new CoreSensors.SensorReading("Intel Core i7", CoreSensors.HardwareKind.Cpu, "CPU Package", CoreSensors.SensorKind.Temperature, 62.5, 41.0, 88.0, "°C"),
                new CoreSensors.SensorReading("Chassis", CoreSensors.HardwareKind.Motherboard, "Fan #1", CoreSensors.SensorKind.Fan, 1200, null, 2400, "RPM"),
                new CoreSensors.SensorReading("NVMe", CoreSensors.HardwareKind.Storage, "Composite", CoreSensors.SensorKind.Temperature, null, null, null, "°C"),
            ],
            IsElevated: true,
            Note: "All sensors live",
            CpuNote: null);

        var proto = CoreReadMappers.ToProto(original);
        var wireRoundTrip = V1.SensorSnapshot.Parser.ParseFrom(proto.ToByteArray());
        var mappedBack = CoreReadMappers.FromProto(wireRoundTrip);

        Assert.True(mappedBack.IsElevated);
        Assert.Equal("All sensors live", mappedBack.Note);
        Assert.Null(mappedBack.CpuNote);
        Assert.False(wireRoundTrip.HasCpuNote);
        Assert.Equal(original.Readings.Count, mappedBack.Readings.Count);
        Assert.Equal(original.Readings[0], mappedBack.Readings[0]);
        Assert.Equal(original.Readings[1], mappedBack.Readings[1]);
        Assert.Equal(original.Readings[2], mappedBack.Readings[2]);
    }

    [Fact]
    public void SensorSnapshot_HandlesNullsSafely()
    {
        var emptyProto = CoreReadMappers.ToProto((CoreSensors.SensorSnapshot?)null);
        Assert.Empty(emptyProto.Readings);
        Assert.False(emptyProto.IsElevated);
        Assert.False(emptyProto.HasNote);
        Assert.False(emptyProto.HasCpuNote);

        var emptyCore = CoreReadMappers.FromProto((V1.SensorSnapshot?)null);
        Assert.Empty(emptyCore.Readings);
        Assert.False(emptyCore.IsElevated);
        Assert.Null(emptyCore.Note);
        Assert.Null(emptyCore.CpuNote);

        var readingWithNulls = new CoreSensors.SensorSnapshot([null!], false);
        Assert.Empty(CoreReadMappers.ToProto(readingWithNulls).Readings);
    }

    [Theory]
    [InlineData(CoreSensors.HardwareKind.Cpu, V1.HardwareKind.Cpu)]
    [InlineData(CoreSensors.HardwareKind.Gpu, V1.HardwareKind.Gpu)]
    [InlineData(CoreSensors.HardwareKind.Motherboard, V1.HardwareKind.Motherboard)]
    [InlineData(CoreSensors.HardwareKind.Storage, V1.HardwareKind.Storage)]
    [InlineData(CoreSensors.HardwareKind.Memory, V1.HardwareKind.Memory)]
    [InlineData(CoreSensors.HardwareKind.Controller, V1.HardwareKind.Controller)]
    [InlineData(CoreSensors.HardwareKind.Other, V1.HardwareKind.Other)]
    public void HardwareKind_RoundTrips(CoreSensors.HardwareKind coreKind, V1.HardwareKind protoKind)
    {
        Assert.Equal(protoKind, CoreReadMappers.ToProto(coreKind));
        Assert.Equal(coreKind, CoreReadMappers.FromProto(protoKind));
    }

    [Fact]
    public void HardwareKind_Unspecified_MapsToOther()
    {
        Assert.Equal(CoreSensors.HardwareKind.Other, CoreReadMappers.FromProto(V1.HardwareKind.Unspecified));
    }

    [Fact]
    public void SensorKind_RoundTrips_AndRejectsUnspecified()
    {
        Assert.Equal(V1.SensorKind.Temperature, CoreReadMappers.ToProto(CoreSensors.SensorKind.Temperature));
        Assert.Equal(V1.SensorKind.Fan, CoreReadMappers.ToProto(CoreSensors.SensorKind.Fan));
        Assert.Equal(CoreSensors.SensorKind.Temperature, CoreReadMappers.FromProto(V1.SensorKind.Temperature));
        Assert.Equal(CoreSensors.SensorKind.Fan, CoreReadMappers.FromProto(V1.SensorKind.Fan));
        Assert.Throws<ArgumentOutOfRangeException>(() => CoreReadMappers.FromProto(V1.SensorKind.Unspecified));
    }

    [Fact]
    public void DriveHealth_RoundTrips_AllFieldsAndOptionalUnset()
    {
        var full = new CoreAreas.DriveHealth(
            Name: "Samsung SSD 990 PRO",
            Serial: "S6Z1NJ0W123456",
            MediaType: "SSD",
            BusType: "NVMe",
            Health: "Healthy",
            Operational: "OK",
            SizeBytes: 2_000_398_934_016L,
            TemperatureC: 39,
            Wear: 2,
            ReadErrors: 0,
            WriteErrors: 0,
            PowerOnHours: 1450,
            Letters: "CD",
            UniqueId: "eui.002538B123456789",
            SpindleSpeedRpm: null);

        var sparse = new CoreAreas.DriveHealth(
            Name: "Mystery Disk",
            Serial: "",
            MediaType: "HDD",
            BusType: "SATA",
            Health: "Warning",
            Operational: "Degraded",
            SizeBytes: null,
            TemperatureC: null,
            Wear: null,
            ReadErrors: null,
            WriteErrors: null,
            PowerOnHours: null,
            Letters: "",
            UniqueId: "",
            SpindleSpeedRpm: 7200);

        var protoList = CoreReadMappers.ToProtoDriveList([full, null!, sparse]);
        var wireRoundTrip = V1.DriveListResponse.Parser.ParseFrom(protoList.ToByteArray());
        var mappedBack = CoreReadMappers.FromProto(wireRoundTrip);

        Assert.Equal(2, mappedBack.Count);
        Assert.Equal(full, mappedBack[0]);
        Assert.Equal(sparse, mappedBack[1]);
        Assert.False(wireRoundTrip.Drives[0].HasSpindleSpeedRpm);
        Assert.True(wireRoundTrip.Drives[1].HasSpindleSpeedRpm);
        Assert.False(wireRoundTrip.Drives[1].HasSizeBytes);
    }

    /// <summary>Every name DriveReader gives a Windows number comes back the same, and so does a number it has no name for.</summary>
    [Fact]
    public void DriveHealth_NamesSurviveTheContract()
    {
        CoreAreas.DriveHealth RoundTrip(string media = "SSD", string bus = "NVMe", string health = "Healthy", string operational = "OK") =>
            CoreReadMappers.FromProto(V1.DriveHealth.Parser.ParseFrom(CoreReadMappers.ToProto(
                new CoreAreas.DriveHealth("Disk", "", media, bus, health, operational, null, null, null, null, null, null)).ToByteArray()));

        for (var code = 0; code <= 6; code++)
        {
            var media = CoreAreas.DriveReader.MediaType(code);
            Assert.Equal(media, RoundTrip(media: media).MediaType);
        }

        for (var code = 0; code <= 18; code++)
        {
            var bus = CoreAreas.DriveReader.BusType(code);
            Assert.Equal(bus, RoundTrip(bus: bus).BusType);
        }

        for (var code = -1; code <= 5; code++)
        {
            var health = CoreAreas.DriveReader.Health(code);
            Assert.Equal(health, RoundTrip(health: health).Health);
        }

        var statuses = Enumerable.Range(0, 20).Concat([0xD010, 0xD00E]).Select(code => CoreAreas.DriveReader.OperationalName(code)).ToList();
        foreach (var status in statuses)
            Assert.Equal(status, RoundTrip(operational: status).Operational);
        Assert.Equal(string.Join(", ", statuses), RoundTrip(operational: string.Join(", ", statuses)).Operational);
        Assert.Equal("", RoundTrip(operational: "").Operational);
    }

    [Fact]
    public void DriveList_HandlesNullsSafely()
    {
        Assert.Empty(CoreReadMappers.ToProtoDriveList(null).Drives);
        Assert.Empty(CoreReadMappers.FromProto((V1.DriveListResponse?)null));

        var emptyDrive = CoreReadMappers.FromProto((V1.DriveHealth?)null);
        Assert.Equal(string.Empty, emptyDrive.Name);
        Assert.Null(emptyDrive.SizeBytes);
    }

    [Theory]
    [InlineData(0, 0, 0xFFu, true)]
    [InlineData(0, 1, 0x05u, false)]
    [InlineData(-2147023582, 0, 0u, null)]
    public void DeviceEncryptionSupport_RoundTrips(int queryResult, int supportStatus, uint supportFlags, bool? winReEnabled)
    {
        var core = new CoreSecurity.DeviceEncryptionSupport(queryResult, supportStatus, supportFlags, winReEnabled);
        var proto = CoreReadMappers.ToProto(core);
        var wireRoundTrip = V1.DeviceEncryptionSupport.Parser.ParseFrom(proto.ToByteArray());
        var mappedBack = CoreReadMappers.FromProto(wireRoundTrip);

        Assert.Equal(core, mappedBack);
        Assert.Equal(winReEnabled.HasValue, wireRoundTrip.HasWinReEnabled);
    }

    [Fact]
    public void DefenderStatus_And_ServiceState_BuildersAreNullSafe()
    {
        var defender = CoreReadMappers.CreateDefenderStatus(
            on: true,
            runningMode: "Normal",
            exclusionsReadable: true,
            excludedFolders: ["C:\\Temp", null!],
            excludedProcesses: null);

        var defenderRoundTrip = V1.DefenderStatus.Parser.ParseFrom(defender.ToByteArray());
        Assert.True(defenderRoundTrip.On);
        Assert.Equal("Normal", defenderRoundTrip.RunningMode);
        Assert.True(defenderRoundTrip.ExclusionsReadable);
        Assert.Equal(["C:\\Temp"], defenderRoundTrip.ExcludedFolders);
        Assert.Empty(defenderRoundTrip.ExcludedProcesses);

        var running = CoreReadMappers.ToProto(CoreAreas.ServiceState.Running);
        Assert.True(running.Active);
        Assert.Equal("active", running.State);

        var stopped = CoreReadMappers.ToProto(CoreAreas.ServiceState.Stopped);
        Assert.False(stopped.Active);
        Assert.Equal("inactive", stopped.State);

        var notFound = CoreReadMappers.ToProto(CoreAreas.ServiceState.NotFound);
        Assert.False(notFound.Active);
        Assert.Equal("not-found", notFound.State);

        var custom = CoreReadMappers.CreateServiceState(false, null);
        Assert.False(custom.Active);
        Assert.Equal(string.Empty, custom.State);
    }

    [Fact]
    public void ChangeKind_AllValuesRoundTripWithoutOffByOne()
    {
        foreach (var kind in Enum.GetValues<CoreChanges.ChangeKind>())
        {
            var proto = CoreReadMappers.ToProtoChangeKind(kind);
            Assert.NotEqual(V1.ChangeKind.Unspecified, proto);
            var roundTripped = CoreReadMappers.ToCoreChangeKind(proto);
            Assert.Equal(kind, roundTripped);
        }

        Assert.Equal(V1.ChangeKind.PowerPlan, CoreReadMappers.ToProtoChangeKind(CoreChanges.ChangeKind.PowerPlan));
        Assert.Equal(V1.ChangeKind.HiberFileType, CoreReadMappers.ToProtoChangeKind(CoreChanges.ChangeKind.HiberFileType));
        Assert.Equal(CoreChanges.ChangeKind.NotUndoable, CoreReadMappers.ToCoreChangeKind(V1.ChangeKind.Unspecified));
    }
}
