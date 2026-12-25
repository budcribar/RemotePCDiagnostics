using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Composition.Linux.Checks;

/// <summary>
/// Which checks a real Linux PC runs, and how. Two kinds:
/// <list type="bullet">
/// <item>Hardware checks whose logic is the same on both systems: the Windows check runs, reading Linux through the Linux readers
/// (<see cref="LinuxReaders"/>).</item>
/// <item>Checks about the operating system itself (logs, crashes, services, updates, drivers, security, sleep): Linux has its own version
/// with the same name and id (<see cref="LinuxCheck"/>).</item>
/// </list>
/// Every other check says it isn't available on Linux yet.
/// </summary>
public static class LinuxChecks
{
    /// <summary>The checks and stress tests that run unchanged over the Linux readers.</summary>
    public static IReadOnlySet<string> OverLinuxReaders { get; } = new HashSet<string>(StringComparer.Ordinal)
    {
        ModuleSlugs.Osquery, ModuleSlugs.BatteryPower, ModuleSlugs.DriveHealth, ModuleSlugs.ResourceHogs, ModuleSlugs.Network, ModuleSlugs.Sensors,
        ModuleSlugs.CpuStress, ModuleSlugs.MemoryTest, ModuleSlugs.DiskSpeed, ModuleSlugs.NetworkTest, ModuleSlugs.GpuStress, ModuleSlugs.GpuMemory,
        ModuleSlugs.DiskSpace, ModuleSlugs.DuplicateFiles, ModuleSlugs.DiskSurfaceScan, ModuleSlugs.DriveSelfTest, ModuleSlugs.VideoPlayback,
        ModuleSlugs.Cooling, ModuleSlugs.UsbPortCheck, ModuleSlugs.DisplayOutputCheck,
        ModuleSlugs.SoundCheck, ModuleSlugs.SpeakerToMic, ModuleSlugs.Webcam, ModuleSlugs.WifiConnect, ModuleSlugs.NpuTest,
        ModuleSlugs.MicToSpeaker, ModuleSlugs.AudioDevices, ModuleSlugs.ChargerReplug, ModuleSlugs.EthernetPort,
    };

    /// <summary>Built-in Windows-only modules that do not exist on Linux and are skipped instead of loaded on real Linux hosts, whether they
    /// ship as a DLL or are compiled in (<see cref="BuiltInModulesPlugin"/>).</summary>
    public static IReadOnlySet<Guid> WindowsOnlyModuleIds { get; } = new HashSet<Guid>
    {
        ModuleIds.DismScanHealth,
        ModuleIds.SfcVerifyOnly,
        ModuleIds.StartupItems,
        ModuleIds.WindowsIntegrity,
        ModuleIds.WindowsMaintenance,
        ModuleIds.OfficeAddins,
        ModuleIds.WindowsMemoryTest,
        ModuleIds.FingerprintReader,
    };

    /// <summary>The checks Linux has its own version of, by module id.</summary>
    public static IReadOnlyDictionary<Guid, Func<LinuxSystemFiles, SystemCommandRunner?, ILogger?, LinuxCheck>> OwnVersions { get; } =
        new Dictionary<Guid, Func<LinuxSystemFiles, SystemCommandRunner?, ILogger?, LinuxCheck>>
        {
            [ModuleIds.EventLog] = (f, c, l) => new LinuxEventLogCheck(f, c, l),
            [ModuleIds.Crashes] = (f, c, l) => new LinuxCrashesCheck(f, c, l),
            [ModuleIds.Services] = (f, c, l) => new LinuxServicesCheck(f, c, l),
            [ModuleIds.Programs] = (f, c, l) => new LinuxProgramsCheck(f, c, l),
            [ModuleIds.DeviceDrivers] = (f, c, l) => new LinuxDriversCheck(f, c, l),
            [ModuleIds.SecurityEssentials] = (f, c, l) => new LinuxSecurityCheck(f, c, l),
            [ModuleIds.SleepWake] = (f, c, l) => new LinuxSleepWakeCheck(f, c, l),
            [ModuleIds.BiosFirmware] = (f, c, l) => new LinuxBiosFirmwareCheck(f, c, l),
            [ModuleIds.UsbPorts] = (f, c, l) => new LinuxUsbPortsCheck(f, c, l),
            [ModuleIds.Sound] = (f, c, l) => new LinuxSoundCheck(f, c, l),
            [ModuleIds.Displays] = (f, c, l) => new LinuxDisplaysCheck(f, c, l),
        };

    /// <summary>Linux's version of a built-in check: its own, one that says it isn't on Linux yet, or null to run the check over the readers.
    /// A module that isn't built in (a shop's own) runs as it is.</summary>
    public static Func<IServiceProvider, IDiagnosticModule>? For(Guid moduleId, LinuxSystemFiles? files = null)
    {
        var f = files ?? LinuxSystemFiles.Live;
        if (moduleId == ModuleIds.SecurityAudit)
            return sp => new LinuxSecurityAuditModule(f, sp.GetService<SystemCommandRunner>(),
                sp.GetService<Microsoft.Extensions.Logging.ILoggerFactory>() is { } loggers ? RpcdComposition.For<LinuxSecurityAuditModule>(loggers) : null,
                sp.GetService<ResultStore>() is { } results ? () => results.Get(ModuleSlugs.SecurityEssentials) : null);
        if (OwnVersions.TryGetValue(moduleId, out var own))
            return sp => own(f, sp.GetService<SystemCommandRunner>(),
                sp.GetService<Microsoft.Extensions.Logging.ILoggerFactory>() is { } loggers ? RpcdComposition.For<LinuxCheck>(loggers) : null);
        if (BuiltInModules.Descriptors.FirstOrDefault(d => d.Id == moduleId) is not { } check || OverLinuxReaders.Contains(check.Slug)) return null;
        return _ => new Unix.NotOnThisPlatformModule(check.Slug, check.Id, check.DisplayName, Unix.UnixPlatform.NotOnLinuxYet(check.DisplayName));
    }
}
