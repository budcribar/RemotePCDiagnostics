using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Session;
using CoreDriveHealth = RemotePCDiagnostics.Core.Areas.DriveHealth;
using CoreHardwareKind = RemotePCDiagnostics.Core.Sensors.HardwareKind;
using CoreKeepAwakeSnapshot = RemotePCDiagnostics.Core.Session.KeepAwakeSnapshot;
using CoreRpcdUpdateStatus = RemotePCDiagnostics.Core.Session.RpcdUpdateStatus;
using CoreSensorKind = RemotePCDiagnostics.Core.Sensors.SensorKind;
using CoreSensorReading = RemotePCDiagnostics.Core.Sensors.SensorReading;
using CoreSensorSnapshot = RemotePCDiagnostics.Core.Sensors.SensorSnapshot;
using ProtoHardwareKind = RemotePCDiagnostics.Agent.Grpc.V1.HardwareKind;
using ProtoKeepAwakeSnapshot = RemotePCDiagnostics.Agent.Grpc.V1.KeepAwakeSnapshot;
using ProtoRpcdUpdateStage = RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStage;
using ProtoRpcdUpdateStatus = RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStatus;
using ProtoSensorKind = RemotePCDiagnostics.Agent.Grpc.V1.SensorKind;
using ProtoSensorSnapshot = RemotePCDiagnostics.Agent.Grpc.V1.SensorSnapshot;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

internal static class GrpcBridgeMappers
{
    internal static CoreSensorSnapshot ToCoreSensorSnapshot(ProtoSensorSnapshot snapshot) =>
        new(
            Readings: snapshot.Readings.Select(r => new CoreSensorReading(
                HardwareName: r.HardwareName,
                HardwareType: ToCoreHardwareKind(r.HardwareType),
                SensorName: r.SensorName,
                SensorType: ToCoreSensorKind(r.SensorType),
                Value: r.HasValue ? r.Value : null,
                Min: r.HasMin ? r.Min : null,
                Max: r.HasMax ? r.Max : null,
                Unit: r.Unit)).ToList(),
            IsElevated: snapshot.IsElevated,
            Note: snapshot.HasNote ? snapshot.Note : null,
            CpuNote: snapshot.HasCpuNote ? snapshot.CpuNote : null);

    internal static CoreDriveHealth ToCoreDriveHealth(RemotePCDiagnostics.Agent.Grpc.V1.DriveHealth d) =>
        new(
            Name: d.Name,
            Serial: d.Serial,
            MediaType: d.MediaType,
            BusType: d.BusType,
            Health: d.Health,
            Operational: d.Operational,
            SizeBytes: d.HasSizeBytes ? d.SizeBytes : null,
            TemperatureC: d.HasTemperatureC ? d.TemperatureC : null,
            Wear: d.HasWear ? d.Wear : null,
            ReadErrors: d.HasReadErrors ? d.ReadErrors : null,
            WriteErrors: d.HasWriteErrors ? d.WriteErrors : null,
            PowerOnHours: d.HasPowerOnHours ? d.PowerOnHours : null,
            Letters: d.Letters,
            UniqueId: d.UniqueId,
            SpindleSpeedRpm: d.HasSpindleSpeedRpm ? d.SpindleSpeedRpm : null)
        {
            DiskNumber = d.HasDiskNumber ? d.DiskNumber : null,
        };

    internal static CoreKeepAwakeSnapshot ToCoreKeepAwakeSnapshot(ProtoKeepAwakeSnapshot s) =>
        new(
            Held: s.Held,
            Display: s.Display,
            Reasons: s.Reasons.ToList(),
            Since: s.Since is not null ? s.Since.ToDateTimeOffset() : null,
            CapAt: s.CapAt is not null ? s.CapAt.ToDateTimeOffset() : null,
            ReleasedBecause: s.HasReleasedBecause ? s.ReleasedBecause : null);

    internal static CoreRpcdUpdateStatus ToCoreRpcdUpdateStatus(ProtoRpcdUpdateStatus s) =>
        new()
        {
            RequestId = s.RequestId,
            Stage = ToCoreRpcdUpdateStage(s.Stage),
            Detail = s.HasDetail ? s.Detail : null,
            Percent = s.HasPercent ? s.Percent : null,
            OldVersion = s.HasOldVersion ? s.OldVersion : null,
            NewVersion = s.HasNewVersion ? s.NewVersion : null,
            UpdateAgent = s.UpdateAgent,
            OldAgentVersion = s.HasOldAgentVersion ? s.OldAgentVersion : null,
            AgentVersion = s.HasAgentVersion ? s.AgentVersion : null,
            AgentMsiExitCode = s.HasAgentMsiExitCode ? s.AgentMsiExitCode : null,
            Channel = s.HasChannel ? s.Channel : null,
            Terminal = s.Terminal,
            Error = s.HasError ? s.Error : null,
            ApprovedBy = s.HasApprovedBy ? s.ApprovedBy : null,
            InstallerExitCode = s.HasInstallerExitCode ? s.InstallerExitCode : null,
            InstallerLog = s.HasInstallerLog ? s.InstallerLog : null,
            UpdatedUtc = s.UpdatedAt is not null ? s.UpdatedAt.ToDateTimeOffset() : default,
            StartedUtc = s.StartedAt is not null ? s.StartedAt.ToDateTimeOffset() : default,
            OwnerPid = s.HasOwnerPid ? s.OwnerPid : null,
            SleptMinutes = s.HasSleptMinutes ? s.SleptMinutes : null,
        };

    internal static string ToCoreRpcdUpdateStage(ProtoRpcdUpdateStage stage) => stage switch
    {
        ProtoRpcdUpdateStage.Idle => RpcdUpdateStages.Idle,
        ProtoRpcdUpdateStage.Waiting => RpcdUpdateStages.Waiting,
        ProtoRpcdUpdateStage.Checking => RpcdUpdateStages.Checking,
        ProtoRpcdUpdateStage.Refused => RpcdUpdateStages.Refused,
        ProtoRpcdUpdateStage.AlreadyUpToDate => RpcdUpdateStages.AlreadyUpToDate,
        ProtoRpcdUpdateStage.Downloading => RpcdUpdateStages.Downloading,
        ProtoRpcdUpdateStage.Verifying => RpcdUpdateStages.Verifying,
        ProtoRpcdUpdateStage.Installing => RpcdUpdateStages.Installing,
        ProtoRpcdUpdateStage.Relaunching => RpcdUpdateStages.Relaunching,
        ProtoRpcdUpdateStage.Succeeded => RpcdUpdateStages.Succeeded,
        ProtoRpcdUpdateStage.Failed => RpcdUpdateStages.Failed,
        ProtoRpcdUpdateStage.AgentNotUpdated => RpcdUpdateStages.AgentNotUpdated,
        ProtoRpcdUpdateStage.Cancelled => RpcdUpdateStages.Cancelled,
        _ => RpcdUpdateStages.Idle,
    };

    internal static ManageServiceRequest? TryMapManageServiceRequest(string operationId, AdminPipeSetting setting)
    {
        var serviceName = setting.Target ?? "";
        return setting.Action switch
        {
            AdminPipeSetting.ServiceStartType => new ManageServiceRequest
            {
                OperationId = operationId,
                ServiceName = serviceName,
                StartType = ParseServiceStartType(setting.Text),
            },
            AdminPipeSetting.ServiceValue when string.Equals(setting.Name, "DelayedAutostart", StringComparison.OrdinalIgnoreCase) => new ManageServiceRequest
            {
                OperationId = operationId,
                ServiceName = serviceName,
                DelayedStart = setting.Number.HasValue
                    ? new ServiceDelayedStartValue { Value = setting.Number.Value }
                    : new ServiceDelayedStartValue(),
            },
            AdminPipeSetting.ServiceStart => new ManageServiceRequest
            {
                OperationId = operationId,
                ServiceName = serviceName,
                State = ServiceStateAction.Start,
            },
            AdminPipeSetting.ServiceStop => new ManageServiceRequest
            {
                OperationId = operationId,
                ServiceName = serviceName,
                State = ServiceStateAction.Stop,
            },
            _ => null,
        };
    }

    internal static SystemSettingRequest? TryMapSystemSettingRequest(string operationId, AdminPipeSetting setting) =>
        setting.Action switch
        {
            AdminPipeSetting.StartupApproved => BuildStartupApprovedRequest(operationId, setting),
            AdminPipeSetting.HibernateType => new SystemSettingRequest
            {
                OperationId = operationId,
                HibernationFileType = (setting.Number == 1 || string.Equals(setting.Text, "reduced", StringComparison.OrdinalIgnoreCase))
                    ? HibernationFileType.Reduced
                    : HibernationFileType.Full,
            },
            AdminPipeSetting.HibernateValueDelete => new SystemSettingRequest
            {
                OperationId = operationId,
                DeleteHibernateValue = setting.Name ?? setting.Target ?? "",
            },
            AdminPipeSetting.FastStartup when setting.Number is 0 or 1 => new SystemSettingRequest
            {
                OperationId = operationId,
                FastStartup = setting.Number.Value != 0,
            },
            AdminPipeSetting.AdapterDns => BuildAdapterDnsRequest(operationId, setting),
            _ => null,
        };

    internal static MachineTweakRequest? TryMapMachineTweakRequest(string operationId, AdminPipeTweak tweak)
    {
        var req = new MachineTweakRequest { OperationId = operationId };
        switch (tweak.Action)
        {
            case AdminPipeTweak.RegistryWrite:
                if (!tweak.Number.HasValue)
                    return null;
                req.RegistryWrite = new RegistryDwordWrite { Target = tweak.Target ?? "", Value = tweak.Number.Value };
                return req;
            case AdminPipeTweak.RegistryDelete:
                req.RegistryDeleteTarget = tweak.Target ?? "";
                return req;
            case AdminPipeTweak.RegistryKeyDelete:
                req.RegistryKeyDelete = tweak.Target ?? "";
                return req;
            case AdminPipeTweak.ExtensionBlockAdd:
                req.ExtensionBlockAdd = new ExtensionBlockChange
                {
                    Browser = tweak.Target ?? "",
                    ValueName = tweak.Name ?? "",
                    ExtensionId = tweak.Text ?? "",
                };
                return req;
            case AdminPipeTweak.ExtensionBlockRemove:
                req.ExtensionBlockRemove = new ExtensionBlockChange
                {
                    Browser = tweak.Target ?? "",
                    ValueName = tweak.Name ?? "",
                    ExtensionId = tweak.Text ?? "",
                };
                return req;
            case AdminPipeTweak.PageFileAuto:
                req.PagefileAuto = new Empty();
                return req;
            case AdminPipeTweak.PageFileRestore:
                req.PagefileRestore = tweak.Text ?? "";
                return req;
            case AdminPipeTweak.DefenderRemove:
                var removal = new DefenderExclusionRemoval();
                if (tweak.Folders is not null) removal.Folders.AddRange(tweak.Folders);
                if (tweak.Processes is not null) removal.Processes.AddRange(tweak.Processes);
                req.DefenderRemove = removal;
                return req;
            case AdminPipeTweak.DefenderTempAdd:
                req.DefenderTempAddFolder = tweak.Target ?? "";
                return req;
            case AdminPipeTweak.DefenderTempRemove:
                req.DefenderTempRemoveFolder = tweak.Target ?? "";
                return req;
            case AdminPipeTweak.DevDriveCreate:
                req.DevdriveCreate = BuildDevDriveSpec(tweak);
                return req;
            case AdminPipeTweak.DevDriveRemove:
                req.DevdriveRemoveVhdxPath = tweak.Target ?? "";
                return req;
            case AdminPipeTweak.PersistentDevDriveCreate:
                req.PersistentDevdriveCreate = BuildDevDriveSpec(tweak);
                return req;
            case AdminPipeTweak.PersistentDevDriveRemove:
                req.PersistentDevdriveRemoveVhdxPath = tweak.Target ?? "";
                return req;
            default:
                return null;
        }
    }

    internal static AgentScriptName ToProtoAgentScriptName(string? name) => name switch
    {
        AgentScripts.SecurityRead => AgentScriptName.SecurityRead,
        AgentScripts.SecurityApply => AgentScriptName.SecurityApply,
        AgentScripts.SecurityRestore => AgentScriptName.SecurityRestore,
        AgentScripts.OptimizeVolume => AgentScriptName.OptimizeVolume,
        AgentScripts.InstallUpdate => AgentScriptName.InstallUpdate,
        AgentScripts.WindowsUpdate => AgentScriptName.WindowsUpdate,
        AgentScripts.CleanTemp => AgentScriptName.CleanTemp,
        AgentScripts.LinuxSysctl => AgentScriptName.LinuxSysctl,
        AgentScripts.LinuxSshSetting => AgentScriptName.LinuxSshSetting,
        AgentScripts.LinuxAptAutoUpgrades => AgentScriptName.LinuxAptAutoUpgrades,
        AgentScripts.StopProcess => AgentScriptName.StopProcess,
        AgentScripts.ResumeTaskRegister => AgentScriptName.ResumeTaskRegister,
        AgentScripts.ResumeTaskRemove => AgentScriptName.ResumeTaskRemove,
        AgentScripts.TaskWakeToRun => AgentScriptName.TaskWakeToRun,
        AgentScripts.AnalyzeCrashDump => AgentScriptName.AnalyzeCrashDump,
        AgentScripts.CapturePrivacySet => AgentScriptName.CapturePrivacySet,
        AgentScripts.AudioServices => AgentScriptName.AudioServices,
        AgentScripts.InstallDotNetSdk => AgentScriptName.InstallDotnetSdk,
        AgentScripts.HpBatteryRead => AgentScriptName.HpBatteryRead,
        AgentScripts.HpBatterySet => AgentScriptName.HpBatterySet,
        AgentScripts.MemoryDiagnostic => AgentScriptName.MemoryDiagnostic,
        AgentScripts.DiskReadScan => AgentScriptName.DiskReadScan,
        AgentScripts.DriveSelfTest => AgentScriptName.DriveSelftest,
        AgentScripts.CoolingModes => AgentScriptName.CoolingModes,
        AgentScripts.BatteryDrainPower => AgentScriptName.BatteryDrainPower,
        AgentScripts.SleepStudy => AgentScriptName.SleepStudy,
        AgentScripts.ListAllUsersPackages => AgentScriptName.ListAllUsersPackages,
        AgentScripts.InstallVendorDriver => AgentScriptName.InstallVendorDriver,
        AgentScripts.SystemProtection => AgentScriptName.SystemProtection,
        AgentScripts.ShadowStorage => AgentScriptName.ShadowStorage,
        _ => AgentScriptName.Unspecified,
    };

    internal static BiosInstallMode ToProtoBiosInstallMode(string? mode) => (mode ?? "").Trim().ToLowerInvariant() switch
    {
        "hp_softpaq" => BiosInstallMode.HpSoftpaq,
        "hp_biosupdrec" => BiosInstallMode.HpBiosupdrec,
        "dell_bios_exe" => BiosInstallMode.DellBiosExe,
        "dell_dcu_cli" => BiosInstallMode.DellDcuCli,
        "lenovo_winuptp" => BiosInstallMode.LenovoWinuptp,
        "lenovo_package_silent" => BiosInstallMode.LenovoPackageSilent,
        "microsoft_surface_msi" => BiosInstallMode.MicrosoftSurfaceMsi,
        "framework_bios_exe" => BiosInstallMode.FrameworkBiosExe,
        "framework_cab_capsule" => BiosInstallMode.FrameworkCabCapsule,
        _ => BiosInstallMode.Unspecified,
    };

    private static SystemSettingRequest BuildStartupApprovedRequest(string operationId, AdminPipeSetting setting)
    {
        var approved = new StartupApprovedSetting { Target = setting.Target ?? "" };
        if (setting.Bytes is not null)
            approved.Value = ByteString.CopyFrom(setting.Bytes);
        return new SystemSettingRequest { OperationId = operationId, StartupApproved = approved };
    }

    private static SystemSettingRequest BuildAdapterDnsRequest(string operationId, AdminPipeSetting setting)
    {
        var dns = new AdapterDnsSetting { Alias = setting.Target ?? "" };
        if (setting.Servers is not null)
            dns.Servers.AddRange(setting.Servers);
        return new SystemSettingRequest { OperationId = operationId, AdapterDns = dns };
    }

    private static DevDriveCreateSpec BuildDevDriveSpec(AdminPipeTweak tweak)
    {
        var spec = new DevDriveCreateSpec();
        if (tweak.Number.HasValue)
            spec.SizeGb = tweak.Number.Value;
        if (tweak.Text is not null)
            spec.UserSid = tweak.Text;
        return spec;
    }

    private static ServiceStartType ParseServiceStartType(string? value) => (value ?? "").Trim().ToLowerInvariant() switch
    {
        "automatic" or "auto" => ServiceStartType.Automatic,
        "automaticdelayed" or "automatic_delayed" or "delayed" or "delayed-auto" => ServiceStartType.AutomaticDelayed,
        "manual" or "demand" => ServiceStartType.Manual,
        "disabled" => ServiceStartType.Disabled,
        _ => ServiceStartType.Unspecified,
    };

    private static CoreHardwareKind ToCoreHardwareKind(ProtoHardwareKind kind) => kind switch
    {
        ProtoHardwareKind.Cpu => CoreHardwareKind.Cpu,
        ProtoHardwareKind.Gpu => CoreHardwareKind.Gpu,
        ProtoHardwareKind.Motherboard => CoreHardwareKind.Motherboard,
        ProtoHardwareKind.Storage => CoreHardwareKind.Storage,
        ProtoHardwareKind.Memory => CoreHardwareKind.Memory,
        ProtoHardwareKind.Controller => CoreHardwareKind.Controller,
        _ => CoreHardwareKind.Other,
    };

    private static CoreSensorKind ToCoreSensorKind(ProtoSensorKind kind) => kind switch
    {
        ProtoSensorKind.Fan => CoreSensorKind.Fan,
        _ => CoreSensorKind.Temperature,
    };
}
