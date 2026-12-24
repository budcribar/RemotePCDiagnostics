using CoreAreas = RemotePCDiagnostics.Core.Areas;
using CoreChanges = RemotePCDiagnostics.Core.Changes;
using CoreSecurity = RemotePCDiagnostics.Core.Security;
using CoreSensors = RemotePCDiagnostics.Core.Sensors;
using V1 = RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Reads;

/// <summary>
/// Null-safe bidirectional mappers between existing Core read models and the
/// <c>rpcd.agent.v1</c> protobuf messages defined in <c>agent_control.proto</c>.
/// </summary>
public static class CoreReadMappers
{
    public static V1.HardwareKind ToProto(CoreSensors.HardwareKind kind) => kind switch
    {
        CoreSensors.HardwareKind.Cpu => V1.HardwareKind.Cpu,
        CoreSensors.HardwareKind.Gpu => V1.HardwareKind.Gpu,
        CoreSensors.HardwareKind.Motherboard => V1.HardwareKind.Motherboard,
        CoreSensors.HardwareKind.Storage => V1.HardwareKind.Storage,
        CoreSensors.HardwareKind.Memory => V1.HardwareKind.Memory,
        CoreSensors.HardwareKind.Controller => V1.HardwareKind.Controller,
        CoreSensors.HardwareKind.Other => V1.HardwareKind.Other,
        _ => V1.HardwareKind.Unspecified,
    };

    public static CoreSensors.HardwareKind FromProto(V1.HardwareKind kind) => kind switch
    {
        V1.HardwareKind.Cpu => CoreSensors.HardwareKind.Cpu,
        V1.HardwareKind.Gpu => CoreSensors.HardwareKind.Gpu,
        V1.HardwareKind.Motherboard => CoreSensors.HardwareKind.Motherboard,
        V1.HardwareKind.Storage => CoreSensors.HardwareKind.Storage,
        V1.HardwareKind.Memory => CoreSensors.HardwareKind.Memory,
        V1.HardwareKind.Controller => CoreSensors.HardwareKind.Controller,
        _ => CoreSensors.HardwareKind.Other,
    };

    public static V1.SensorKind ToProto(CoreSensors.SensorKind kind) => kind switch
    {
        CoreSensors.SensorKind.Temperature => V1.SensorKind.Temperature,
        CoreSensors.SensorKind.Fan => V1.SensorKind.Fan,
        _ => V1.SensorKind.Unspecified,
    };

    public static CoreSensors.SensorKind FromProto(V1.SensorKind kind) => kind switch
    {
        V1.SensorKind.Temperature => CoreSensors.SensorKind.Temperature,
        V1.SensorKind.Fan => CoreSensors.SensorKind.Fan,
        _ => throw new ArgumentOutOfRangeException(nameof(kind), kind, "Unsupported sensor kind."),
    };

    public static V1.SensorReading ToProto(CoreSensors.SensorReading? reading)
    {
        var proto = new V1.SensorReading();
        if (reading is null)
            return proto;

        proto.HardwareName = reading.HardwareName ?? string.Empty;
        proto.HardwareType = ToProto(reading.HardwareType);
        proto.SensorName = reading.SensorName ?? string.Empty;
        proto.SensorType = ToProto(reading.SensorType);
        if (reading.Value.HasValue)
            proto.Value = reading.Value.Value;
        if (reading.Min.HasValue)
            proto.Min = reading.Min.Value;
        if (reading.Max.HasValue)
            proto.Max = reading.Max.Value;
        proto.Unit = reading.Unit ?? string.Empty;
        return proto;
    }

    public static CoreSensors.SensorReading FromProto(V1.SensorReading? proto)
    {
        if (proto is null)
        {
            return new CoreSensors.SensorReading(
                string.Empty,
                CoreSensors.HardwareKind.Other,
                string.Empty,
                CoreSensors.SensorKind.Temperature,
                null,
                null,
                null,
                string.Empty);
        }

        return new CoreSensors.SensorReading(
            proto.HardwareName,
            FromProto(proto.HardwareType),
            proto.SensorName,
            FromProto(proto.SensorType),
            proto.HasValue ? proto.Value : null,
            proto.HasMin ? proto.Min : null,
            proto.HasMax ? proto.Max : null,
            proto.Unit);
    }

    public static V1.SensorSnapshot ToProto(CoreSensors.SensorSnapshot? snapshot)
    {
        var proto = new V1.SensorSnapshot();
        if (snapshot is null)
            return proto;

        proto.IsElevated = snapshot.IsElevated;
        if (snapshot.Note is not null)
            proto.Note = snapshot.Note;
        if (snapshot.CpuNote is not null)
            proto.CpuNote = snapshot.CpuNote;

        if (snapshot.Readings is not null)
        {
            foreach (var reading in snapshot.Readings)
            {
                if (reading is not null)
                    proto.Readings.Add(ToProto(reading));
            }
        }

        return proto;
    }

    public static CoreSensors.SensorSnapshot FromProto(V1.SensorSnapshot? proto)
    {
        if (proto is null)
            return new CoreSensors.SensorSnapshot([], false);

        var readings = new List<CoreSensors.SensorReading>(proto.Readings.Count);
        foreach (var reading in proto.Readings)
        {
            if (reading is not null)
                readings.Add(FromProto(reading));
        }

        return new CoreSensors.SensorSnapshot(
            readings,
            proto.IsElevated,
            proto.HasNote ? proto.Note : null,
            proto.HasCpuNote ? proto.CpuNote : null);
    }

    public static V1.DriveHealth ToProto(CoreAreas.DriveHealth? drive)
    {
        var proto = new V1.DriveHealth();
        if (drive is null)
            return proto;

        proto.Name = drive.Name ?? string.Empty;
        proto.SerialNumber = drive.Serial ?? string.Empty;
        proto.MediaType = ContractValues.ToDiskMedia(CoreAreas.DriveReader.MediaTypeCode(drive.MediaType ?? string.Empty));
        proto.BusType = ContractValues.ToDriveBus(CoreAreas.DriveReader.BusTypeCode(drive.BusType ?? string.Empty));
        proto.Health = ContractValues.ToDriveHealth(CoreAreas.DriveReader.HealthCode(drive.Health ?? string.Empty));
        proto.Operational.Add(CoreAreas.DriveReader.OperationalCodes(drive.Operational ?? string.Empty).Select(code => (V1.DriveOperationalStatus)code));
        if (drive.SizeBytes.HasValue)
            proto.SizeBytes = drive.SizeBytes.Value;
        if (drive.TemperatureC.HasValue)
            proto.TemperatureC = drive.TemperatureC.Value;
        if (drive.Wear.HasValue)
            proto.Wear = drive.Wear.Value;
        if (drive.ReadErrors.HasValue)
            proto.ReadErrors = drive.ReadErrors.Value;
        if (drive.WriteErrors.HasValue)
            proto.WriteErrors = drive.WriteErrors.Value;
        if (drive.PowerOnHours.HasValue)
            proto.PowerOnHours = drive.PowerOnHours.Value;
        proto.DriveLetters.Add((drive.Letters ?? string.Empty).Select(letter => letter.ToString()));
        proto.UniqueId = drive.UniqueId ?? string.Empty;
        if (drive.SpindleSpeedRpm.HasValue)
            proto.SpindleSpeedRpm = drive.SpindleSpeedRpm.Value;
        if (drive.DiskNumber.HasValue)
            proto.DiskNumber = drive.DiskNumber.Value;
        return proto;
    }

    public static CoreAreas.DriveHealth FromProto(V1.DriveHealth? proto)
    {
        if (proto is null)
        {
            return new CoreAreas.DriveHealth(
                string.Empty, string.Empty, string.Empty, string.Empty, string.Empty, string.Empty,
                null, null, null, null, null, null);
        }

        return new CoreAreas.DriveHealth(
            proto.Name,
            proto.SerialNumber,
            CoreAreas.DriveReader.MediaType(ContractValues.ToWindows(proto.MediaType)),
            CoreAreas.DriveReader.BusType(ContractValues.ToWindows(proto.BusType)),
            CoreAreas.DriveReader.Health(ContractValues.ToWindows(proto.Health)),
            string.Join(", ", proto.Operational.Select(status => CoreAreas.DriveReader.OperationalName((long)status))),
            proto.HasSizeBytes ? proto.SizeBytes : null,
            proto.HasTemperatureC ? proto.TemperatureC : null,
            proto.HasWear ? proto.Wear : null,
            proto.HasReadErrors ? proto.ReadErrors : null,
            proto.HasWriteErrors ? proto.WriteErrors : null,
            proto.HasPowerOnHours ? proto.PowerOnHours : null,
            string.Concat(proto.DriveLetters),
            proto.UniqueId,
            proto.HasSpindleSpeedRpm ? proto.SpindleSpeedRpm : null)
        {
            DiskNumber = proto.HasDiskNumber ? proto.DiskNumber : null,
        };
    }

    public static V1.DriveListResponse ToProtoDriveList(IEnumerable<CoreAreas.DriveHealth>? drives)
    {
        var response = new V1.DriveListResponse();
        if (drives is null)
            return response;

        foreach (var drive in drives)
        {
            if (drive is not null)
                response.Drives.Add(ToProto(drive));
        }

        return response;
    }

    public static IReadOnlyList<CoreAreas.DriveHealth> FromProto(V1.DriveListResponse? response)
    {
        if (response is null || response.Drives.Count == 0)
            return [];

        var list = new List<CoreAreas.DriveHealth>(response.Drives.Count);
        foreach (var drive in response.Drives)
        {
            if (drive is not null)
                list.Add(FromProto(drive));
        }

        return list;
    }

    public static V1.DeviceEncryptionSupport ToProto(CoreSecurity.DeviceEncryptionSupport? support)
    {
        var proto = new V1.DeviceEncryptionSupport();
        if (support is null)
            return proto;

        proto.QueryResult = support.QueryResult;
        proto.SupportStatus = support.SupportStatus;
        proto.SupportFlags = support.SupportFlags;
        if (support.WinReEnabled.HasValue)
            proto.WinReEnabled = support.WinReEnabled.Value;
        return proto;
    }

    public static CoreSecurity.DeviceEncryptionSupport FromProto(V1.DeviceEncryptionSupport? proto)
    {
        if (proto is null)
            return new CoreSecurity.DeviceEncryptionSupport(0, 0, 0);

        return new CoreSecurity.DeviceEncryptionSupport(
            proto.QueryResult,
            proto.SupportStatus,
            proto.SupportFlags,
            proto.HasWinReEnabled ? proto.WinReEnabled : null);
    }

    public static V1.ChangeKind ToProtoChangeKind(CoreChanges.ChangeKind kind) => kind switch
    {
        CoreChanges.ChangeKind.StartupApp => V1.ChangeKind.StartupApp,
        CoreChanges.ChangeKind.ServiceStartType => V1.ChangeKind.ServiceStartType,
        CoreChanges.ChangeKind.ServiceRunning => V1.ChangeKind.ServiceRunning,
        CoreChanges.ChangeKind.BrowserSettings => V1.ChangeKind.BrowserSettings,
        CoreChanges.ChangeKind.Transparency => V1.ChangeKind.Transparency,
        CoreChanges.ChangeKind.FastStartup => V1.ChangeKind.FastStartup,
        CoreChanges.ChangeKind.PowerPlan => V1.ChangeKind.PowerPlan,
        CoreChanges.ChangeKind.SystemProxy => V1.ChangeKind.SystemProxy,
        CoreChanges.ChangeKind.AdapterDns => V1.ChangeKind.AdapterDns,
        CoreChanges.ChangeKind.PageFile => V1.ChangeKind.PageFile,
        CoreChanges.ChangeKind.TempFiles => V1.ChangeKind.TempFiles,
        CoreChanges.ChangeKind.DefenderExclusion => V1.ChangeKind.DefenderExclusion,
        CoreChanges.ChangeKind.HiberFileType => V1.ChangeKind.HiberFileType,
        CoreChanges.ChangeKind.RegistryValue => V1.ChangeKind.RegistryValue,
        CoreChanges.ChangeKind.DefaultPrinter => V1.ChangeKind.DefaultPrinter,
        CoreChanges.ChangeKind.NotUndoable => V1.ChangeKind.NotUndoable,
        CoreChanges.ChangeKind.ExtensionBlock => V1.ChangeKind.ExtensionBlock,
        CoreChanges.ChangeKind.BrowserLocalStateValue => V1.ChangeKind.BrowserLocalStateValue,
        CoreChanges.ChangeKind.ScheduledTask => V1.ChangeKind.ScheduledTask,
        CoreChanges.ChangeKind.StoreReinstall => V1.ChangeKind.StoreReinstall,
        CoreChanges.ChangeKind.SecuritySetting => V1.ChangeKind.SecuritySetting,
        CoreChanges.ChangeKind.DeviceWake => V1.ChangeKind.DeviceWake,
        CoreChanges.ChangeKind.WakeTimer => V1.ChangeKind.WakeTimer,
        CoreChanges.ChangeKind.PowerSetting => V1.ChangeKind.PowerSetting,
        CoreChanges.ChangeKind.UserEnvironmentVariable => V1.ChangeKind.UserEnvironmentVariable,
        CoreChanges.ChangeKind.PersistentDevDrive => V1.ChangeKind.PersistentDevDrive,
        CoreChanges.ChangeKind.AudioEndpoint => V1.ChangeKind.AudioEndpoint,
        CoreChanges.ChangeKind.AudioSession => V1.ChangeKind.AudioSession,
        CoreChanges.ChangeKind.CapturePrivacy => V1.ChangeKind.CapturePrivacy,
        CoreChanges.ChangeKind.HpBiosSetting => V1.ChangeKind.HpBiosSetting,
        CoreChanges.ChangeKind.SystemProtection => V1.ChangeKind.SystemProtection,
        CoreChanges.ChangeKind.ShadowStorage => V1.ChangeKind.ShadowStorage,
        _ => V1.ChangeKind.NotUndoable,
    };

    public static CoreChanges.ChangeKind ToCoreChangeKind(V1.ChangeKind kind) => kind switch
    {
        V1.ChangeKind.StartupApp => CoreChanges.ChangeKind.StartupApp,
        V1.ChangeKind.ServiceStartType => CoreChanges.ChangeKind.ServiceStartType,
        V1.ChangeKind.ServiceRunning => CoreChanges.ChangeKind.ServiceRunning,
        V1.ChangeKind.BrowserSettings => CoreChanges.ChangeKind.BrowserSettings,
        V1.ChangeKind.Transparency => CoreChanges.ChangeKind.Transparency,
        V1.ChangeKind.FastStartup => CoreChanges.ChangeKind.FastStartup,
        V1.ChangeKind.PowerPlan => CoreChanges.ChangeKind.PowerPlan,
        V1.ChangeKind.SystemProxy => CoreChanges.ChangeKind.SystemProxy,
        V1.ChangeKind.AdapterDns => CoreChanges.ChangeKind.AdapterDns,
        V1.ChangeKind.PageFile => CoreChanges.ChangeKind.PageFile,
        V1.ChangeKind.TempFiles => CoreChanges.ChangeKind.TempFiles,
        V1.ChangeKind.DefenderExclusion => CoreChanges.ChangeKind.DefenderExclusion,
        V1.ChangeKind.HiberFileType => CoreChanges.ChangeKind.HiberFileType,
        V1.ChangeKind.RegistryValue => CoreChanges.ChangeKind.RegistryValue,
        V1.ChangeKind.DefaultPrinter => CoreChanges.ChangeKind.DefaultPrinter,
        V1.ChangeKind.NotUndoable => CoreChanges.ChangeKind.NotUndoable,
        V1.ChangeKind.ExtensionBlock => CoreChanges.ChangeKind.ExtensionBlock,
        V1.ChangeKind.BrowserLocalStateValue => CoreChanges.ChangeKind.BrowserLocalStateValue,
        V1.ChangeKind.ScheduledTask => CoreChanges.ChangeKind.ScheduledTask,
        V1.ChangeKind.StoreReinstall => CoreChanges.ChangeKind.StoreReinstall,
        V1.ChangeKind.SecuritySetting => CoreChanges.ChangeKind.SecuritySetting,
        V1.ChangeKind.DeviceWake => CoreChanges.ChangeKind.DeviceWake,
        V1.ChangeKind.WakeTimer => CoreChanges.ChangeKind.WakeTimer,
        V1.ChangeKind.PowerSetting => CoreChanges.ChangeKind.PowerSetting,
        V1.ChangeKind.UserEnvironmentVariable => CoreChanges.ChangeKind.UserEnvironmentVariable,
        V1.ChangeKind.PersistentDevDrive => CoreChanges.ChangeKind.PersistentDevDrive,
        V1.ChangeKind.AudioEndpoint => CoreChanges.ChangeKind.AudioEndpoint,
        V1.ChangeKind.AudioSession => CoreChanges.ChangeKind.AudioSession,
        V1.ChangeKind.CapturePrivacy => CoreChanges.ChangeKind.CapturePrivacy,
        V1.ChangeKind.HpBiosSetting => CoreChanges.ChangeKind.HpBiosSetting,
        V1.ChangeKind.SystemProtection => CoreChanges.ChangeKind.SystemProtection,
        V1.ChangeKind.ShadowStorage => CoreChanges.ChangeKind.ShadowStorage,
        _ => CoreChanges.ChangeKind.NotUndoable,
    };

    public static V1.DefenderStatus CreateDefenderStatus(
        bool on,
        string? runningMode,
        bool exclusionsReadable,
        IEnumerable<string>? excludedFolders = null,
        IEnumerable<string>? excludedProcesses = null)
    {
        var status = new V1.DefenderStatus
        {
            On = on,
            RunningMode = runningMode ?? string.Empty,
            ExclusionsReadable = exclusionsReadable,
        };

        DomainSnapshotBuilders.AddStringsNonNull(status.ExcludedFolders, excludedFolders);
        DomainSnapshotBuilders.AddStringsNonNull(status.ExcludedProcesses, excludedProcesses);
        return status;
    }

    public static V1.ServiceState CreateServiceState(bool active, string? state) => new()
    {
        Active = active,
        State = state ?? string.Empty,
    };

    public static V1.ServiceState ToProto(CoreAreas.ServiceState state) => state switch
    {
        CoreAreas.ServiceState.Running => CreateServiceState(true, "active"),
        CoreAreas.ServiceState.Stopped => CreateServiceState(false, "inactive"),
        CoreAreas.ServiceState.StartPending => CreateServiceState(false, "activating"),
        CoreAreas.ServiceState.StopPending => CreateServiceState(false, "deactivating"),
        CoreAreas.ServiceState.ContinuePending => CreateServiceState(false, "reloading"),
        CoreAreas.ServiceState.PausePending => CreateServiceState(false, "deactivating"),
        CoreAreas.ServiceState.Paused => CreateServiceState(false, "inactive"),
        CoreAreas.ServiceState.NotFound => CreateServiceState(false, "not-found"),
        _ => CreateServiceState(false, "unknown"),
    };
}
