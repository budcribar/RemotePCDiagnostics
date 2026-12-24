using Google.Protobuf;
using Google.Protobuf.WellKnownTypes;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Battery;
using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Storage;
using RemotePCDiagnostics.Core.Stress;
using CoreSelfTest = RemotePCDiagnostics.Core.Storage;

namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// Puts an action's answer in its typed detail (<c>OperationOutcome.detail</c>). The actions answer with JSON on their standard output;
/// that JSON stays inside the Agent. The app's half is <c>AgentAnswerJson</c> in the client.
/// </summary>
internal static class AgentAnswerDetails
{
    /// <summary>Moves the answer from <c>std_out</c> to the detail. What isn't an answer of this action (a plain message) stays there.</summary>
    public static void Fill(string script, OperationOutcome outcome)
    {
        if (outcome.Result?.StdOut is not { Length: > 0 } text || !TryFill(script, text, outcome)) return;
        outcome.Result.StdOut = "";
    }

    private static bool TryFill(string script, string text, OperationOutcome outcome)
    {
        switch (script)
        {
            case AgentScripts.MemoryDiagnostic when MemoryDiagnosticAnswer.Parse(text) is { } a: outcome.MemoryDiagnostic = Map(a); return true;
            case AgentScripts.DiskReadScan when DiskScanStatus.Parse(text) is { } a: outcome.DiskReadScan = Map(a); return true;
            case AgentScripts.DriveSelfTest when SelfTestAnswer.Parse(text) is { } a: outcome.DriveSelfTest = Map(a); return true;
            case AgentScripts.CoolingModes when CoolingModesAnswer.Parse(text) is { } a: outcome.CoolingModes = Map(a); return true;
            case AgentScripts.BatteryDrainPower when BatteryDrainPowerAnswer.Parse(text) is { Settings: not null } a: outcome.BatteryDrainPower = Map(a); return true;
            case AgentScripts.SleepStudy when SleepStudyAnswer.FromJson(text) is { Offenders: not null } a: outcome.SleepStudy = Map(a); return true;
            case AgentScripts.ListAllUsersPackages when AgentAnswers.Parse<AllUsersPackagesPayload>(text) is { Packages: not null } a: outcome.AllUsersPackages = Map(a); return true;
            case AgentScripts.ShadowStorage when AgentAnswers.Parse<ShadowStorageAnswer>(text) is { Drive: not null } a: outcome.ShadowStorage = Map(a); return true;
            case AgentScripts.CleanTemp when AgentAnswers.Parse<AgentAnswers.CleanTemp>(text) is { } a:
                outcome.CleanTemp = new CleanTempDetail { RemovedFiles = a.RemovedFiles, FreedBytes = a.FreedBytes };
                return true;
            case AgentScripts.StopProcess when AgentAnswers.Parse<AgentAnswers.StoppedProcess>(text) is { } a:
                outcome.StopProcess = new StopProcessDetail { FreedMemoryBytes = a.FreedMemoryBytes };
                return true;
            case AgentScripts.WindowsUpdate when AgentAnswers.Parse<AgentAnswers.WindowsUpdates>(text) is { } a: outcome.OsUpdates = Map(a); return true;
            case AgentScripts.InstallUpdate when AgentAnswers.Parse<SingleUpdateInstallResult>(text) is { } a: outcome.OsUpdates = Map(a); return true;
            case AgentScripts.InstallDotNetSdk when AgentAnswers.Parse<AgentAnswers.DotNetSdk>(text) is { } a: outcome.DotnetSdk = Map(a); return true;
            case AgentScripts.SystemProtection when AgentAnswers.Parse<AgentAnswers.RestorePoint>(text) is { } a:
                outcome.RestorePoint = new RestorePointDetail { Created = a.Created, Count = a.Count };
                return true;
            case AgentScripts.InstallVendorDriver when AgentAnswers.Parse<AgentAnswers.VendorDriverStaged>(text) is { Sha256.Length: > 0 } a:
                outcome.VendorDriverStage = new VendorDriverStageDetail { StagedBytes = a.StagedBytes, Sha256 = a.Sha256 };
                return true;
            case AgentScripts.InstallVendorDriver when AgentAnswers.Parse<AgentAnswers.VendorDriverInstalled>(text) is { } a: outcome.VendorDriverInstall = Map(a); return true;
            case AgentScripts.SecurityRead or AgentScripts.HpBatteryRead: outcome.SettingValue = new SettingValueDetail { Value = text }; return true;
            default: return false;
        }
    }

    public static DevDriveDetail Map(DevDriveMountResult a) =>
        new() { VhdxPath = a.VhdxPath ?? "", DriveLetter = a.DriveLetter ?? "", BuildFolder = a.BuildFolder ?? "" };

    private static MemoryDiagnosticDetail Map(MemoryDiagnosticAnswer a)
    {
        var d = new MemoryDiagnosticDetail
        {
            Scheduled = a.Scheduled,
            RequestedAt = Time(a.RequestedAtUtc),
            Mix = a.Mix switch { OfflineMemoryMix.Standard => MemoryTestMix.Standard, OfflineMemoryMix.Extended => MemoryTestMix.Extended, _ => MemoryTestMix.Unspecified },
            LastBootAt = Time(a.BootTimeUtc),
        };
        if (a.BitLockerOn is { } bitLocker) d.BitlockerOn = bitLocker;
        if (a.RecoveryPassword is { } password) d.RecoveryPassword = password;
        if (a.FastStartup is { } fast) d.FastStartup = fast;
        return d;
    }

    private static DiskReadScanDetail Map(DiskScanStatus a)
    {
        var d = new DiskReadScanDetail
        {
            DiskNumber = a.Disk,
            Mode = a.Mode == "full" ? V1.DiskScanMode.Full : V1.DiskScanMode.Quick,
            State = a.State switch
            {
                DiskScanStatus.Running => DiskScanState.Running,
                DiskScanStatus.Finished => DiskScanState.Finished,
                DiskScanStatus.Stopped => DiskScanState.Stopped,
                DiskScanStatus.TimeLimit => DiskScanState.TimeLimit,
                DiskScanStatus.Failed => DiskScanState.Failed,
                _ => DiskScanState.Unspecified,
            },
            SizeBytes = a.SizeBytes,
            SectorBytes = a.SectorBytes,
            Media = ContractValues.ToDiskMedia(DriveReader.MediaTypeCode(a.Media)),
            SlowMs = a.SlowMs,
            Planned = a.Planned,
            Read = a.Read,
            Unreadable = a.Unreadable,
            Retried = a.Retried,
            Slow = a.Slow,
            MaxLatencyMs = a.MaxLatencyMs,
            AverageLatencyMs = a.AverageLatencyMs,
            BytesRead = a.BytesRead,
            ElapsedSeconds = a.ElapsedSeconds,
            ThrottledSeconds = a.ThrottledSeconds,
            Map = a.Map,
        };
        if (a.Error is { } error) d.Error = error;
        if (a.Throttle is { } throttle) d.Throttle = throttle;
        d.BadBlocks.Add(a.BadBlocks.Select(b => new V1.DiskBadBlock { Lba = b.Lba, Sectors = b.Sectors, Error = b.Error, ErrorText = b.ErrorText ?? "", Where = b.Where ?? "" }));
        return d;
    }

    private static DriveSelfTestDetail Map(SelfTestAnswer a)
    {
        var d = new DriveSelfTestDetail { KeepingAwake = a.KeepingAwake };
        d.Drives.Add(a.Drives.Select(Map));
        return d;
    }

    private static SelfTestDrive Map(SelfTestDriveAnswer a)
    {
        var d = new SelfTestDrive
        {
            DiskNumber = a.Disk,
            Model = a.Model,
            Bus = a.Bus,
            Protocol = a.Protocol switch { "ata" => V1.SelfTestProtocol.Ata, "nvme" => V1.SelfTestProtocol.Nvme, _ => V1.SelfTestProtocol.Unspecified },
        };
        if (Bytes(a.SmartData) is { } smart) d.SmartData = smart;
        if (Bytes(a.SelfTestLog) is { } log) d.SelfTestLog = log;
        if (a.NvmeOacs is { } oacs) d.NvmeOacs = oacs;
        if (a.NvmeExtendedMinutes is { } minutes) d.NvmeExtendedMinutes = minutes;
        if (a.Error is { } error) d.Error = error;
        if (a.Decoded is { } state) d.Decoded = Map(state);
        return d;
    }

    private static V1.SelfTestDriveState Map(CoreSelfTest.SelfTestDriveState a)
    {
        var d = new V1.SelfTestDriveState
        {
            Running = Kind(a.Running),
            ExecOutcome = a.ExecOutcome is { } exec ? Outcome(exec) : V1.SelfTestOutcome.Unspecified,
        };
        if (a.Unsupported is { } why) d.Unsupported = why;
        if (a.ShortMinutes is { } shortMinutes) d.ShortMinutes = shortMinutes;
        if (a.ExtendedMinutes is { } extended) d.ExtendedMinutes = extended;
        if (a.PercentDone is { } percent) d.PercentDone = percent;
        if (a.ReadError is { } error) d.ReadError = error;
        foreach (var entry in a.Log ?? [])
        {
            var e = new V1.SelfTestLogEntry
            {
                Kind = Kind(entry.Kind),
                TestName = entry.TestName ?? "",
                Outcome = Outcome(entry.Outcome),
                RemainingPercent = entry.RemainingPercent,
                PowerOnHours = entry.PowerOnHours,
            };
            if (entry.FailingLba is { } lba) e.FailingLba = lba;
            if (entry.Segment is { } segment) e.Segment = segment;
            if (entry.StatusCode is { } code) e.StatusCode = code;
            d.Log.Add(e);
        }
        return d;
    }

    private static V1.SelfTestKind Kind(CoreSelfTest.SelfTestKind? kind) => kind switch
    {
        CoreSelfTest.SelfTestKind.Short => V1.SelfTestKind.Short,
        CoreSelfTest.SelfTestKind.Extended => V1.SelfTestKind.Extended,
        _ => V1.SelfTestKind.Unspecified,
    };

    // The contract has Core's outcomes in the same order after _UNSPECIFIED (a test compares the names).
    private static V1.SelfTestOutcome Outcome(CoreSelfTest.SelfTestOutcome outcome) => (V1.SelfTestOutcome)((int)outcome + 1);

    private static CoolingModesDetail Map(CoolingModesAnswer a)
    {
        var d = new CoolingModesDetail();
        if (a.SetError is { } error) d.SetError = error;
        if (a.Restored is { } restored) d.Restored = restored;
        foreach (var group in a.Groups)
        {
            var g = new V1.CoolingModeGroup
            {
                Kind = group.Kind switch
                {
                    CoolingModes.WindowsKind => CoolingModeKind.Windows,
                    CoolingModes.MakerKind => CoolingModeKind.Maker,
                    CoolingModes.FanMaxKind => CoolingModeKind.FanMax,
                    _ => CoolingModeKind.Unspecified,
                },
                Title = group.Title ?? "",
            };
            if (group.Current is { } current) g.Current = current;
            if (group.Note is { } note) g.Note = note;
            g.Options.Add((group.Options ?? []).Select(o => new V1.CoolingModeOption { Id = o.Id, Name = o.Name }));
            d.Groups.Add(g);
        }
        return d;
    }

    private static BatteryDrainPowerDetail Map(BatteryDrainPowerAnswer a)
    {
        var d = new BatteryDrainPowerDetail { Applied = a.Applied, LeaseUntil = Time(a.LeaseUntilUtc) };
        if (a.ShutdownInSeconds is { } seconds) d.ShutdownInSeconds = seconds;
        if (a.Note is { } note) d.Note = note;
        foreach (var setting in a.Settings)
        {
            var s = new BatteryDrainSetting { Name = setting.Name };
            if (setting.Previous is { } previous) s.Previous = previous;
            if (setting.Now is { } now) s.Now = now;
            d.Settings.Add(s);
        }
        return d;
    }

    private static SleepStudyDetail Map(SleepStudyAnswer a)
    {
        var d = new SleepStudyDetail { Sessions = a.Sessions };
        d.Offenders.Add(a.Offenders.Select(o => new V1.SleepStudyOffender
        {
            Name = o.Name, Type = o.Type, ActiveMinutes = o.ActiveMinutes, Sleeps = o.Sleeps, HighActivity = o.HighActivity,
        }));
        return d;
    }

    private static AllUsersPackagesDetail Map(AllUsersPackagesPayload a)
    {
        var d = new AllUsersPackagesDetail();
        d.Packages.Add(a.Packages.Select(p => new AllUsersPackage
        {
            Name = p.Name ?? "",
            DisplayName = p.DisplayName ?? "",
            PackageFullName = p.PackageFullName ?? "",
            Version = p.Version ?? "",
            Publisher = p.Publisher ?? "",
            Architecture = ContractValues.ToPackageArchitecture(p.Architecture),
            IsFramework = p.IsFramework,
            InstallLocation = p.InstallLocation ?? "",
            InstalledForUsers = p.InstalledForUsers,
        }));
        return d;
    }

    private static ShadowStorageDetail Map(ShadowStorageAnswer a) => new()
    {
        Drive = a.Drive,
        Found = a.Found,
        BeforeBytes = a.BeforeBytes,
        AfterBytes = a.AfterBytes,
        UsedBytes = a.UsedBytes,
        CapacityBytes = a.CapacityBytes,
        Changed = a.Changed,
    };

    private static OsUpdatesDetail Map(AgentAnswers.WindowsUpdates a)
    {
        var d = new OsUpdatesDetail { Found = a.Count, Installed = a.Installed, Hresult = a.HResult, RebootRequired = a.RebootRequired, Error = a.Error ?? "" };
        if (a.InstallResult >= 0) d.InstallResult = a.InstallResult;
        d.Titles.Add(a.Titles ?? []);
        return d;
    }

    private static OsUpdatesDetail Map(SingleUpdateInstallResult a)
    {
        var d = new OsUpdatesDetail { Found = a.Found ? 1 : 0, Installed = a.Installed ? 1 : 0, Hresult = a.HResult, RebootRequired = a.RebootRequired, Error = a.Error ?? "" };
        if (a.DownloadResult >= 0) d.DownloadResult = a.DownloadResult;
        if (a.ResultCode >= 0) d.InstallResult = a.ResultCode;
        if (!string.IsNullOrEmpty(a.Title)) d.Titles.Add(a.Title);
        return d;
    }

    private static DotNetSdkDetail Map(AgentAnswers.DotNetSdk a)
    {
        var d = new DotNetSdkDetail { SdkVersion = a.SdkVersion ?? "", InstallDir = a.InstallDir ?? "", AlreadyInstalled = a.AlreadyInstalled };
        if (a.ExitCode is { } code) d.InstallerExitCode = code;
        return d;
    }

    private static VendorDriverInstallDetail Map(AgentAnswers.VendorDriverInstalled a)
    {
        var d = new VendorDriverInstallDetail
        {
            InstallerExitCode = a.ExitCode,
            RebootRequired = a.RebootRequired,
            Method = a.Method ?? "",
            Diagnostic = a.ForceDiagnostic ?? "",
            SetupApiInspected = a.SetupApiInspected,
            Outcome = a.Outcome switch
            {
                VendorDriverOutcomes.Updated => VendorDriverOutcome.Updated,
                VendorDriverOutcomes.Partial => VendorDriverOutcome.Partial,
                VendorDriverOutcomes.AlreadyCurrent => VendorDriverOutcome.AlreadyCurrent,
                VendorDriverOutcomes.StagedNoDevice => VendorDriverOutcome.StagedNoDevice,
                VendorDriverOutcomes.Failed => VendorDriverOutcome.Failed,
                _ => VendorDriverOutcome.Unspecified,
            },
            OutcomeReason = a.OutcomeReason ?? "",
        };
        d.RebootComponents.Add(a.RebootComponents ?? []);
        d.PnputilCalls.Add((a.PnputilCalls ?? []).Select(c => new PnpUtilCall { Arguments = c.Arguments ?? "", ExitCode = c.ExitCode }));
        foreach (var inf in a.InfResults ?? [])
        {
            var r = new DriverInfResult { InfName = inf.InfName ?? "", DeviceUpdated = inf.DeviceUpdated, NoDevicesUpdated = inf.NoDevicesUpdated, RebootRequired = inf.RebootRequired };
            if (inf.PublishedInf is { } published) r.PublishedInf = published;
            if (inf.DriverVersion is { } version) r.DriverVersion = version;
            if (inf.ImportOutcome is { } import) r.ImportOutcome = import;
            if (inf.ExitCode is { } code) r.ExitCode = code;
            if (inf.DeviceId is { } device) r.DeviceId = device;
            if (inf.ComponentLabel is { } label) r.ComponentLabel = label;
            if (inf.PreviousInf is { } previousInf) r.PreviousInf = previousInf;
            if (inf.NewInf is { } newInf) r.NewInf = newInf;
            if (inf.PreviousVersion is { } previousVersion) r.PreviousVersion = previousVersion;
            if (inf.NewVersion is { } newVersion) r.NewVersion = newVersion;
            d.InfResults.Add(r);
        }
        return d;
    }

    private static Timestamp? Time(DateTimeOffset? time) => time is { } t ? Timestamp.FromDateTimeOffset(t) : null;

    private static ByteString? Bytes(string? hex)
    {
        if (hex is null) return null;
        try { return ByteString.CopyFrom(Convert.FromHexString(hex)); }
        catch (FormatException) { return null; }
    }
}
