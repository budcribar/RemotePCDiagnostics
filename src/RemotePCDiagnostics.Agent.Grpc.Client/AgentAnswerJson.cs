using Google.Protobuf.WellKnownTypes;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Storage;
using RemotePCDiagnostics.Core.Stress;
using CoreAreas = RemotePCDiagnostics.Core.Areas;
using CoreCooling = RemotePCDiagnostics.Core.Cooling;
using CoreSelfTest = RemotePCDiagnostics.Core.Storage;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// An action's typed detail as the JSON the app's own models read, so the pages, the recordings and the tools see the answer in the one
/// form they know. Nothing of it crosses the pipe. The Agent's half is <c>AgentAnswerDetails</c>.
/// </summary>
internal static class AgentAnswerJson
{
    /// <summary>The answer in <paramref name="outcome"/>'s detail, or null when it has none.</summary>
    public static string? From(AdminPipeScript script, OperationOutcome? outcome) => outcome?.DetailCase switch
    {
        OperationOutcome.DetailOneofCase.MemoryDiagnostic => Map(outcome.MemoryDiagnostic).ToJson(),
        OperationOutcome.DetailOneofCase.DiskReadScan => Map(outcome.DiskReadScan).ToJson(),
        OperationOutcome.DetailOneofCase.DriveSelfTest => Map(outcome.DriveSelfTest).ToJson(),
        OperationOutcome.DetailOneofCase.CoolingModes => Map(outcome.CoolingModes).ToJson(),
        OperationOutcome.DetailOneofCase.BatteryDrainPower => Map(outcome.BatteryDrainPower).ToJson(),
        OperationOutcome.DetailOneofCase.SleepStudy => Map(outcome.SleepStudy).ToJson(),
        OperationOutcome.DetailOneofCase.AllUsersPackages => AgentAnswers.ToJson(Map(outcome.AllUsersPackages)),
        OperationOutcome.DetailOneofCase.ShadowStorage => AgentAnswers.ToJson(Map(outcome.ShadowStorage)),
        OperationOutcome.DetailOneofCase.CleanTemp => AgentAnswers.ToJson(new AgentAnswers.CleanTemp(outcome.CleanTemp.RemovedFiles, outcome.CleanTemp.FreedBytes)),
        OperationOutcome.DetailOneofCase.StopProcess => AgentAnswers.ToJson(new AgentAnswers.StoppedProcess(outcome.StopProcess.FreedMemoryBytes)),
        OperationOutcome.DetailOneofCase.OsUpdates => script.Name == AgentScripts.InstallUpdate
            ? AgentAnswers.ToJson(One(outcome.OsUpdates))
            : AgentAnswers.ToJson(All(outcome.OsUpdates)),
        OperationOutcome.DetailOneofCase.DotnetSdk => AgentAnswers.ToJson(new AgentAnswers.DotNetSdk(
            outcome.DotnetSdk.SdkVersion,
            outcome.DotnetSdk.InstallDir,
            outcome.DotnetSdk.AlreadyInstalled,
            outcome.DotnetSdk.HasInstallerExitCode ? outcome.DotnetSdk.InstallerExitCode : null)),
        OperationOutcome.DetailOneofCase.RestorePoint => AgentAnswers.ToJson(new AgentAnswers.RestorePoint(outcome.RestorePoint.Created, outcome.RestorePoint.Count)),
        OperationOutcome.DetailOneofCase.VendorDriverStage => AgentAnswers.ToJson(new AgentAnswers.VendorDriverStaged(
            Vendor(script), Package(script), outcome.VendorDriverStage.StagedBytes, outcome.VendorDriverStage.Sha256)),
        OperationOutcome.DetailOneofCase.VendorDriverInstall => AgentAnswers.ToJson(Map(script, outcome.VendorDriverInstall)),
        OperationOutcome.DetailOneofCase.SettingValue => outcome.SettingValue.Value,
        _ => null,
    };

    // install_vendor_driver's arguments: phase, vendor, package ID, ...
    private static string? Vendor(AdminPipeScript script) => VendorDriverInstaller.NormalizeVendor(script.Args?.ElementAtOrDefault(1));
    private static string? Package(AdminPipeScript script) => script.Args?.ElementAtOrDefault(2)?.Trim();

    private static MemoryDiagnosticAnswer Map(MemoryDiagnosticDetail d) => new()
    {
        Scheduled = d.Scheduled,
        RequestedAtUtc = Time(d.RequestedAt),
        Mix = d.Mix switch { MemoryTestMix.Standard => OfflineMemoryMix.Standard, MemoryTestMix.Extended => OfflineMemoryMix.Extended, _ => null },
        BitLockerOn = d.HasBitlockerOn ? d.BitlockerOn : null,
        RecoveryPassword = d.HasRecoveryPassword ? d.RecoveryPassword : null,
        FastStartup = d.HasFastStartup ? d.FastStartup : null,
        BootTimeUtc = Time(d.LastBootAt),
    };

    private static DiskScanStatus Map(DiskReadScanDetail d) => new()
    {
        Disk = d.DiskNumber,
        Mode = d.Mode == V1.DiskScanMode.Full ? "full" : "quick",
        State = d.State switch
        {
            DiskScanState.Running => DiskScanStatus.Running,
            DiskScanState.Finished => DiskScanStatus.Finished,
            DiskScanState.Stopped => DiskScanStatus.Stopped,
            DiskScanState.TimeLimit => DiskScanStatus.TimeLimit,
            _ => DiskScanStatus.Failed, // also a state this app doesn't know: the scan isn't running as far as it can tell
        },
        Error = d.HasError ? d.Error : null,
        SizeBytes = d.SizeBytes,
        SectorBytes = d.SectorBytes,
        Media = ContractValues.ToWindows(d.Media) is { } media ? DriveReader.MediaType(media) : "",
        SlowMs = d.SlowMs,
        Planned = d.Planned,
        Read = d.Read,
        Unreadable = d.Unreadable,
        Retried = d.Retried,
        Slow = d.Slow,
        MaxLatencyMs = d.MaxLatencyMs,
        AverageLatencyMs = d.AverageLatencyMs,
        BytesRead = d.BytesRead,
        ElapsedSeconds = d.ElapsedSeconds,
        ThrottledSeconds = d.ThrottledSeconds,
        Throttle = d.HasThrottle ? d.Throttle : null,
        Map = d.Map,
        BadBlocks = d.BadBlocks.Select(b => new CoreSelfTest.DiskBadBlock(b.Lba, b.Sectors, b.Error, b.ErrorText, b.Where)).ToList(),
    };

    private static SelfTestAnswer Map(DriveSelfTestDetail d) => new() { KeepingAwake = d.KeepingAwake, Drives = d.Drives.Select(Map).ToList() };

    private static SelfTestDriveAnswer Map(SelfTestDrive d)
    {
        var protocol = d.Protocol switch
        {
            V1.SelfTestProtocol.Ata => CoreSelfTest.SelfTestProtocol.Ata,
            V1.SelfTestProtocol.Nvme => CoreSelfTest.SelfTestProtocol.Nvme,
            _ => CoreSelfTest.SelfTestProtocol.None,
        };
        return new SelfTestDriveAnswer
        {
            Disk = d.DiskNumber,
            Model = d.Model,
            Bus = d.Bus,
            Protocol = protocol switch { CoreSelfTest.SelfTestProtocol.Ata => "ata", CoreSelfTest.SelfTestProtocol.Nvme => "nvme", _ => "" },
            SmartData = d.HasSmartData ? Convert.ToHexString(d.SmartData.Span) : null,
            SelfTestLog = d.HasSelfTestLog ? Convert.ToHexString(d.SelfTestLog.Span) : null,
            NvmeOacs = d.HasNvmeOacs ? d.NvmeOacs : null,
            NvmeExtendedMinutes = d.HasNvmeExtendedMinutes ? d.NvmeExtendedMinutes : null,
            Error = d.HasError ? d.Error : null,
            Decoded = d.Decoded is { } s
                ? new CoreSelfTest.SelfTestDriveState(
                    d.DiskNumber, d.Model, d.Bus, protocol,
                    s.HasUnsupported ? s.Unsupported : null,
                    s.HasShortMinutes ? s.ShortMinutes : null,
                    s.HasExtendedMinutes ? s.ExtendedMinutes : null,
                    Kind(s.Running),
                    s.HasPercentDone ? s.PercentDone : null,
                    s.Log.Select(e => new CoreSelfTest.SelfTestLogEntry(
                        Kind(e.Kind), e.TestName, Outcome(e.Outcome) ?? CoreSelfTest.SelfTestOutcome.Unknown, e.RemainingPercent, e.PowerOnHours,
                        e.HasFailingLba ? e.FailingLba : null,
                        e.HasSegment ? e.Segment : null,
                        e.HasStatusCode ? e.StatusCode : null)).ToList(),
                    Outcome(s.ExecOutcome),
                    s.HasReadError ? s.ReadError : null)
                : null,
        };
    }

    private static CoreSelfTest.SelfTestKind? Kind(V1.SelfTestKind kind) => kind switch
    {
        V1.SelfTestKind.Short => CoreSelfTest.SelfTestKind.Short,
        V1.SelfTestKind.Extended => CoreSelfTest.SelfTestKind.Extended,
        _ => null,
    };

    private static CoreSelfTest.SelfTestOutcome? Outcome(V1.SelfTestOutcome outcome) =>
        outcome == V1.SelfTestOutcome.Unspecified ? null
        : (CoreSelfTest.SelfTestOutcome)((int)outcome - 1) is var known && System.Enum.IsDefined(known) ? known
        : CoreSelfTest.SelfTestOutcome.Unknown;

    private static CoolingModesAnswer Map(CoolingModesDetail d) => new(
        d.Groups.Where(g => g.Kind is CoolingModeKind.Windows or CoolingModeKind.Maker or CoolingModeKind.FanMax).Select(g => new CoreCooling.CoolingModeGroup(
            g.Kind switch { CoolingModeKind.Windows => CoolingModes.WindowsKind, CoolingModeKind.Maker => CoolingModes.MakerKind, _ => CoolingModes.FanMaxKind },
            g.Title,
            g.HasCurrent ? g.Current : null,
            g.Options.Select(o => new CoreCooling.CoolingModeOption(o.Id, o.Name)).ToList(),
            g.HasNote ? g.Note : null)).ToList(),
        d.HasSetError ? d.SetError : null,
        d.HasRestored ? d.Restored : null);

    private static BatteryDrainPowerAnswer Map(BatteryDrainPowerDetail d) => new(
        d.Applied,
        d.Settings.Select(s => new BatteryDrainPowerAnswer.Item(s.Name, s.HasPrevious ? s.Previous : null, s.HasNow ? s.Now : null)).ToList(),
        Time(d.LeaseUntil),
        d.HasShutdownInSeconds ? d.ShutdownInSeconds : null,
        d.HasNote ? d.Note : null);

    private static SleepStudyAnswer Map(SleepStudyDetail d) => new(
        d.Sessions,
        d.Offenders.Select(o => new CoreAreas.SleepStudyOffender(o.Name, o.Type, o.ActiveMinutes, o.Sleeps, o.HighActivity)).ToList());

    private static AllUsersPackagesPayload Map(AllUsersPackagesDetail d) => new(
        d.Packages.Select(p => new AllUsersPackageEntry(
            p.Name, p.DisplayName, p.PackageFullName, p.Version, p.Publisher, ContractValues.ToName(p.Architecture), p.IsFramework, p.InstallLocation, p.InstalledForUsers)).ToList());

    private static ShadowStorageAnswer Map(ShadowStorageDetail d) =>
        new(d.Drive, d.Found, d.BeforeBytes, d.AfterBytes, d.UsedBytes, d.CapacityBytes, d.Changed);

    private static AgentAnswers.WindowsUpdates All(OsUpdatesDetail d) => new(
        d.Found, d.Installed, d.HasInstallResult ? d.InstallResult : -1, d.Hresult, d.RebootRequired, d.Titles.ToList(), d.Error.Length > 0 ? d.Error : null);

    private static SingleUpdateInstallResult One(OsUpdatesDetail d) => new(
        d.Found > 0, d.Installed > 0, d.HasDownloadResult ? d.DownloadResult : -1, d.HasInstallResult ? d.InstallResult : -1, d.Hresult, d.RebootRequired,
        d.Titles.FirstOrDefault() ?? "", d.Error);

    private static AgentAnswers.VendorDriverInstalled Map(AdminPipeScript script, VendorDriverInstallDetail d) => new(
        Vendor(script),
        Package(script),
        d.InstallerExitCode,
        d.RebootRequired,
        d.Method,
        d.Diagnostic.Length > 0 ? d.Diagnostic : null,
        d.SetupApiInspected,
        d.Outcome switch
        {
            VendorDriverOutcome.Updated => VendorDriverOutcomes.Updated,
            VendorDriverOutcome.Partial => VendorDriverOutcomes.Partial,
            VendorDriverOutcome.AlreadyCurrent => VendorDriverOutcomes.AlreadyCurrent,
            VendorDriverOutcome.StagedNoDevice => VendorDriverOutcomes.StagedNoDevice,
            VendorDriverOutcome.Failed => VendorDriverOutcomes.Failed,
            _ => null,
        },
        d.OutcomeReason.Length > 0 ? d.OutcomeReason : null,
        d.RebootComponents.ToList(),
        d.InfResults.Select(r => new VendorInfInstallResult(
            r.InfName,
            r.HasPublishedInf ? r.PublishedInf : null,
            r.HasDriverVersion ? r.DriverVersion : null,
            r.HasImportOutcome ? r.ImportOutcome : null,
            r.HasExitCode ? r.ExitCode : null,
            r.DeviceUpdated,
            r.NoDevicesUpdated,
            r.RebootRequired,
            r.HasDeviceId ? r.DeviceId : null,
            r.HasComponentLabel ? r.ComponentLabel : null,
            r.HasPreviousInf ? r.PreviousInf : null,
            r.HasNewInf ? r.NewInf : null,
            r.HasPreviousVersion ? r.PreviousVersion : null,
            r.HasNewVersion ? r.NewVersion : null)).ToList(),
        d.PnputilCalls.Select(c => new VendorPnpUtilCall(c.Arguments, c.ExitCode)).ToList());

    private static DateTimeOffset? Time(Timestamp? time) => time?.ToDateTimeOffset();
}
