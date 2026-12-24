using Google.Protobuf.Collections;
using Google.Protobuf.WellKnownTypes;
using CoreSecurity = RemotePCDiagnostics.Core.Security;
using V1 = RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Reads;

/// <summary>
/// Null-safe builders and partial-read problem helpers for the OS-neutral domain read
/// snapshot messages in <c>rpcd.agent.v1</c>.
/// </summary>
/// <remarks>
/// Per <c>agent_control.proto</c>, a complete read failure should throw <c>RpcException</c>
/// in the gRPC service layer rather than returning an empty snapshot. When a read succeeds
/// only in part, populate <c>problems</c> via these helpers: <c>ok</c> is set to <c>false</c>
/// and <c>error</c> is populated with a one-line summary for the log.
/// </remarks>
public static class DomainSnapshotBuilders
{
    /// <summary>Converts a nullable <see cref="DateTimeOffset"/> to a UTC protobuf <see cref="Timestamp"/>.</summary>
    public static Timestamp? ToTimestamp(DateTimeOffset? value) =>
        value.HasValue ? Timestamp.FromDateTimeOffset(value.Value.ToUniversalTime()) : null;

    /// <summary>Converts a nullable protobuf <see cref="Timestamp"/> to a UTC <see cref="DateTimeOffset"/>.</summary>
    public static DateTimeOffset? FromTimestamp(Timestamp? value) =>
        value?.ToDateTimeOffset().ToUniversalTime();

    /// <summary>Copies non-null items from <paramref name="source"/> into <paramref name="target"/>.</summary>
    public static void AddRangeNonNull<T>(RepeatedField<T> target, IEnumerable<T>? source)
        where T : class
    {
        ArgumentNullException.ThrowIfNull(target);
        if (source is null)
            return;

        foreach (var item in source)
        {
            if (item is not null)
                target.Add(item);
        }
    }

    /// <summary>Copies non-null strings from <paramref name="source"/> into <paramref name="target"/>.</summary>
    public static void AddStringsNonNull(RepeatedField<string> target, IEnumerable<string>? source)
    {
        ArgumentNullException.ThrowIfNull(target);
        if (source is null)
            return;

        foreach (var item in source)
        {
            if (item is not null)
                target.Add(item);
        }
    }

    /// <summary>Copies values from <paramref name="source"/> into <paramref name="target"/>.</summary>
    public static void AddValues<T>(RepeatedField<T> target, IEnumerable<T>? source)
        where T : struct
    {
        ArgumentNullException.ThrowIfNull(target);
        if (source is null)
            return;

        foreach (var item in source)
            target.Add(item);
    }

    /// <summary>Creates a <see cref="V1.ReadProblem"/> naming a snapshot field that could not be read.</summary>
    public static V1.ReadProblem CreateProblem(string field, string? error)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(field);
        return new V1.ReadProblem
        {
            Field = field,
            Error = RequiredError(error),
        };
    }

    /// <summary>Appends a <see cref="V1.ReadProblem"/> to <paramref name="target"/>.</summary>
    public static void AddReadProblem(RepeatedField<V1.ReadProblem> target, string field, string? error)
    {
        ArgumentNullException.ThrowIfNull(target);
        target.Add(CreateProblem(field, error));
    }

    /// <summary>Formats a concise one-line English summary of partial-read problems for logging.</summary>
    public static string? SummarizeProblems(IEnumerable<V1.ReadProblem>? problems)
    {
        if (problems is null)
            return null;

        var fields = new List<string>();
        foreach (var problem in problems)
        {
            if (problem is not null)
                fields.Add(string.IsNullOrWhiteSpace(problem.Field) ? "unknown" : problem.Field);
        }

        return fields.Count switch
        {
            0 => null,
            1 => $"Could not read {fields[0]}.",
            _ => $"Could not read {string.Join(", ", fields)} ({fields.Count} problems).",
        };
    }

    private static (bool Ok, string? Error) ApplyProblems(
        RepeatedField<V1.ReadProblem> target,
        IEnumerable<V1.ReadProblem>? problems,
        string? explicitError)
    {
        AddRangeNonNull(target, problems);
        if (explicitError is not null)
            return (false, explicitError);

        if (target.Count > 0)
            return (false, SummarizeProblems(target));

        return (true, null);
    }

    private static string RequiredError(string? error) =>
        string.IsNullOrWhiteSpace(error) ? "Read failed." : error;

    // ------------------------------------------------------------------------
    // HardwareInventorySnapshot
    // ------------------------------------------------------------------------

    public static V1.HardwareInventorySnapshot BuildHardwareInventory(
        V1.ComputerSystemInfo? computer = null,
        V1.ComputerProductInfo? product = null,
        V1.BaseboardInfo? baseboard = null,
        V1.BiosInfo? bios = null,
        IEnumerable<int>? chassisTypes = null,
        IEnumerable<V1.CpuInfo>? cpus = null,
        IEnumerable<V1.MemoryModuleInfo>? memoryModules = null,
        IEnumerable<V1.DiskDriveInfo>? diskDrives = null,
        IEnumerable<V1.LogicalDiskInfo>? logicalDisks = null,
        IEnumerable<V1.GpuInfo>? gpus = null,
        IEnumerable<V1.NetworkAdapterInventoryInfo>? networkAdapters = null,
        V1.OsInfo? os = null,
        IEnumerable<V1.InstalledUpdateInfo>? installedUpdates = null,
        IEnumerable<V1.SystemServiceInfo>? services = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null)
    {
        var snapshot = new V1.HardwareInventorySnapshot();
        if (computer is not null) snapshot.Computer = computer;
        if (product is not null) snapshot.Product = product;
        if (baseboard is not null) snapshot.Baseboard = baseboard;
        if (bios is not null) snapshot.Bios = bios;
        if (os is not null) snapshot.Os = os;
        AddValues(snapshot.ChassisTypes, chassisTypes);
        AddRangeNonNull(snapshot.Cpus, cpus);
        AddRangeNonNull(snapshot.MemoryModules, memoryModules);
        AddRangeNonNull(snapshot.DiskDrives, diskDrives);
        AddRangeNonNull(snapshot.LogicalDisks, logicalDisks);
        AddRangeNonNull(snapshot.Gpus, gpus);
        AddRangeNonNull(snapshot.NetworkAdapters, networkAdapters);
        AddRangeNonNull(snapshot.InstalledUpdates, installedUpdates);
        AddRangeNonNull(snapshot.Services, services);
        var (ok, summary) = ApplyProblems(snapshot.Problems, problems, error);
        snapshot.Ok = ok;
        if (summary is not null) snapshot.Error = summary;
        return snapshot;
    }

    /// <summary>Builds a failed snapshot for partial/local error contexts. Complete RPC read failures should throw <c>RpcException</c> instead.</summary>
    public static V1.HardwareInventorySnapshot HardwareInventoryError(string? error) => new()
    {
        Ok = false,
        Error = RequiredError(error),
    };

    // ------------------------------------------------------------------------
    // DeviceDriversSnapshot
    // ------------------------------------------------------------------------

    public static V1.DeviceDriversSnapshot BuildDeviceDrivers(
        IEnumerable<V1.DeviceDriverEntry>? problemDevices = null,
        IEnumerable<V1.DeviceDriverEntry>? signedDrivers = null,
        IEnumerable<V1.DeviceDriverEntry>? soundDrivers = null,
        IEnumerable<V1.DeviceDriverEntry>? sensorDevices = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null)
    {
        var snapshot = new V1.DeviceDriversSnapshot();
        AddRangeNonNull(snapshot.ProblemDevices, problemDevices);
        AddRangeNonNull(snapshot.SignedDrivers, signedDrivers);
        AddRangeNonNull(snapshot.SoundDrivers, soundDrivers);
        AddRangeNonNull(snapshot.SensorDevices, sensorDevices);
        var (ok, summary) = ApplyProblems(snapshot.Problems, problems, error);
        snapshot.Ok = ok;
        if (summary is not null) snapshot.Error = summary;
        return snapshot;
    }

    /// <summary>Builds a failed snapshot for partial/local error contexts. Complete RPC read failures should throw <c>RpcException</c> instead.</summary>
    public static V1.DeviceDriversSnapshot DeviceDriversError(string? error) => new()
    {
        Ok = false,
        Error = RequiredError(error),
    };

    // ------------------------------------------------------------------------
    // ResourceUsageSnapshot
    // ------------------------------------------------------------------------

    public static V1.ResourceUsageSnapshot BuildResourceUsage(
        DateTimeOffset? lastBootAt = null,
        long? totalVisibleMemoryBytes = null,
        long? freePhysicalMemoryBytes = null,
        long? installedMemoryBytes = null,
        int logicalProcessorCount = 0,
        IEnumerable<V1.PageFileUsageInfo>? pageFiles = null,
        IEnumerable<V1.ProcessUsageEntry>? processes = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null)
    {
        var snapshot = new V1.ResourceUsageSnapshot
        {
            LogicalProcessorCount = logicalProcessorCount,
        };
        if (ToTimestamp(lastBootAt) is { } ts) snapshot.LastBootAt = ts;
        if (totalVisibleMemoryBytes.HasValue) snapshot.TotalVisibleMemoryBytes = totalVisibleMemoryBytes.Value;
        if (freePhysicalMemoryBytes.HasValue) snapshot.FreePhysicalMemoryBytes = freePhysicalMemoryBytes.Value;
        if (installedMemoryBytes.HasValue) snapshot.InstalledMemoryBytes = installedMemoryBytes.Value;
        AddRangeNonNull(snapshot.PageFiles, pageFiles);
        AddRangeNonNull(snapshot.Processes, processes);
        var (ok, summary) = ApplyProblems(snapshot.Problems, problems, error);
        snapshot.Ok = ok;
        if (summary is not null) snapshot.Error = summary;
        return snapshot;
    }

    /// <summary>Builds a failed snapshot for partial/local error contexts. Complete RPC read failures should throw <c>RpcException</c> instead.</summary>
    public static V1.ResourceUsageSnapshot ResourceUsageError(string? error) => new()
    {
        Ok = false,
        Error = RequiredError(error),
    };

    // ------------------------------------------------------------------------
    // NetworkAdaptersSnapshot
    // ------------------------------------------------------------------------

    public static V1.NetworkAdaptersSnapshot BuildNetworkAdapters(
        IEnumerable<V1.NetworkAdapterInfo>? adapters = null,
        IEnumerable<V1.DeviceDriverEntry>? problemDevices = null,
        IEnumerable<V1.NicResourceEntry>? deviceResources = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null)
    {
        var snapshot = new V1.NetworkAdaptersSnapshot();
        AddRangeNonNull(snapshot.Adapters, adapters);
        AddRangeNonNull(snapshot.ProblemDevices, problemDevices);
        AddRangeNonNull(snapshot.DeviceResources, deviceResources);
        var (ok, summary) = ApplyProblems(snapshot.Problems, problems, error);
        snapshot.Ok = ok;
        if (summary is not null) snapshot.Error = summary;
        return snapshot;
    }

    /// <summary>Builds a failed snapshot for partial/local error contexts. Complete RPC read failures should throw <c>RpcException</c> instead.</summary>
    public static V1.NetworkAdaptersSnapshot NetworkAdaptersError(string? error) => new()
    {
        Ok = false,
        Error = RequiredError(error),
    };

    // ------------------------------------------------------------------------
    // CrashInfoSnapshot
    // ------------------------------------------------------------------------

    public static V1.CrashInfoSnapshot BuildCrashInfo(
        IEnumerable<V1.CrashDumpFileInfo>? minidumps = null,
        V1.CrashDumpFileInfo? memoryDump = null,
        IEnumerable<V1.CrashDumpFileInfo>? liveKernelReports = null,
        IEnumerable<string>? liveKernelFolders = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null)
    {
        var snapshot = new V1.CrashInfoSnapshot();
        AddRangeNonNull(snapshot.Minidumps, minidumps);
        if (memoryDump is not null) snapshot.MemoryDump = memoryDump;
        AddRangeNonNull(snapshot.LiveKernelReports, liveKernelReports);
        AddStringsNonNull(snapshot.LiveKernelFolders, liveKernelFolders);
        var (ok, summary) = ApplyProblems(snapshot.Problems, problems, error);
        snapshot.Ok = ok;
        if (summary is not null) snapshot.Error = summary;
        return snapshot;
    }

    /// <summary>Builds a failed snapshot for partial/local error contexts. Complete RPC read failures should throw <c>RpcException</c> instead.</summary>
    public static V1.CrashInfoSnapshot CrashInfoError(string? error) => new()
    {
        Ok = false,
        Error = RequiredError(error),
    };

    // ------------------------------------------------------------------------
    // BatteryInfoSnapshot
    // ------------------------------------------------------------------------

    public static V1.BatteryInfoSnapshot BuildBatteryInfo(
        IEnumerable<V1.BatteryUnit>? batteries = null,
        bool? acOnline = null,
        string? activePowerPlanGuid = null,
        string? activePowerPlanName = null,
        int? processorPerfPercent = null,
        IEnumerable<V1.BiosAttribute>? hpBatterySettings = null,
        IEnumerable<V1.DeviceDriverEntry>? acAdapterDevices = null,
        IEnumerable<V1.DeviceDriverEntry>? usbCPowerDevices = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null)
    {
        var snapshot = new V1.BatteryInfoSnapshot();
        AddRangeNonNull(snapshot.Batteries, batteries);
        if (acOnline.HasValue) snapshot.AcOnline = acOnline.Value;
        if (activePowerPlanGuid is not null) snapshot.ActivePowerPlanGuid = activePowerPlanGuid;
        if (activePowerPlanName is not null) snapshot.ActivePowerPlanName = activePowerPlanName;
        if (processorPerfPercent.HasValue) snapshot.ProcessorPerfPercent = processorPerfPercent.Value;
        AddRangeNonNull(snapshot.HpBatterySettings, hpBatterySettings);
        AddRangeNonNull(snapshot.AcAdapterDevices, acAdapterDevices);
        AddRangeNonNull(snapshot.UsbCPowerDevices, usbCPowerDevices);
        var (ok, summary) = ApplyProblems(snapshot.Problems, problems, error);
        snapshot.Ok = ok;
        if (summary is not null) snapshot.Error = summary;
        return snapshot;
    }

    /// <summary>Builds a failed snapshot for partial/local error contexts. Complete RPC read failures should throw <c>RpcException</c> instead.</summary>
    public static V1.BatteryInfoSnapshot BatteryInfoError(string? error) => new()
    {
        Ok = false,
        Error = RequiredError(error),
    };

    // ------------------------------------------------------------------------
    // SecurityPostureSnapshot
    // ------------------------------------------------------------------------

    public static V1.SecurityPostureSnapshot BuildSecurityPosture(
        string? systemDrive = null,
        CoreSecurity.DeviceEncryptionSupport? deviceEncryption = null,
        V1.DefenderStatus? defender = null,
        IEnumerable<V1.AntivirusProduct>? antivirusProducts = null,
        IEnumerable<V1.VolumeEncryptionStatus>? encryptedVolumes = null,
        IEnumerable<V1.FirewallProfileStatus>? firewallProfiles = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null) =>
        BuildSecurityPosture(
            systemDrive,
            deviceEncryption is null ? null : CoreReadMappers.ToProto(deviceEncryption),
            defender,
            antivirusProducts,
            encryptedVolumes,
            firewallProfiles,
            error,
            problems);

    public static V1.SecurityPostureSnapshot BuildSecurityPosture(
        string? systemDrive = null,
        V1.DeviceEncryptionSupport? deviceEncryption = null,
        V1.DefenderStatus? defender = null,
        IEnumerable<V1.AntivirusProduct>? antivirusProducts = null,
        IEnumerable<V1.VolumeEncryptionStatus>? encryptedVolumes = null,
        IEnumerable<V1.FirewallProfileStatus>? firewallProfiles = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null)
    {
        var snapshot = new V1.SecurityPostureSnapshot
        {
            SystemDrive = systemDrive ?? string.Empty,
        };
        if (deviceEncryption is not null) snapshot.DeviceEncryption = deviceEncryption;
        if (defender is not null) snapshot.Defender = defender;
        AddRangeNonNull(snapshot.AntivirusProducts, antivirusProducts);
        AddRangeNonNull(snapshot.EncryptedVolumes, encryptedVolumes);
        AddRangeNonNull(snapshot.FirewallProfiles, firewallProfiles);
        var (ok, summary) = ApplyProblems(snapshot.Problems, problems, error);
        snapshot.Ok = ok;
        if (summary is not null) snapshot.Error = summary;
        return snapshot;
    }

    /// <summary>Builds a failed snapshot for partial/local error contexts. Complete RPC read failures should throw <c>RpcException</c> instead.</summary>
    public static V1.SecurityPostureSnapshot SecurityPostureError(string? error) => new()
    {
        Ok = false,
        Error = RequiredError(error),
    };

    // ------------------------------------------------------------------------
    // BiosSettingsSnapshot
    // ------------------------------------------------------------------------

    public static V1.BiosSettingsSnapshot BuildBiosSettings(
        string? vendor = null,
        IEnumerable<V1.BiosAttribute>? attributes = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null)
    {
        var snapshot = new V1.BiosSettingsSnapshot
        {
            Vendor = vendor ?? string.Empty,
        };
        AddRangeNonNull(snapshot.Attributes, attributes);
        var (ok, summary) = ApplyProblems(snapshot.Problems, problems, error);
        snapshot.Ok = ok;
        if (summary is not null) snapshot.Error = summary;
        return snapshot;
    }

    /// <summary>Builds a failed snapshot for partial/local error contexts. Complete RPC read failures should throw <c>RpcException</c> instead.</summary>
    public static V1.BiosSettingsSnapshot BiosSettingsError(string? error) => new()
    {
        Ok = false,
        Error = RequiredError(error),
    };

    // ------------------------------------------------------------------------
    // RestorePointsResponse
    // ------------------------------------------------------------------------

    public static V1.RestorePointsResponse BuildRestorePoints(
        IEnumerable<V1.RestorePointInfo>? restorePoints = null,
        string? error = null,
        IEnumerable<V1.ReadProblem>? problems = null)
    {
        var response = new V1.RestorePointsResponse();
        AddRangeNonNull(response.RestorePoints, restorePoints);
        var (ok, summary) = ApplyProblems(response.Problems, problems, error);
        response.Ok = ok;
        if (summary is not null) response.Error = summary;
        return response;
    }

    /// <summary>Builds a failed response for partial/local error contexts. Complete RPC read failures should throw <c>RpcException</c> instead.</summary>
    public static V1.RestorePointsResponse RestorePointsError(string? error) => new()
    {
        Ok = false,
        Error = RequiredError(error),
    };
}
