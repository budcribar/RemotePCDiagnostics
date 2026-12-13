using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Recording;

namespace RemotePCDiagnostics.Composition.Linux;

/// <summary>
/// The Linux side of the checks' readers: each check reads through one interface (<see cref="IHardwareInventorySource"/>,
/// <see cref="IBatteryPowerSource"/>…), whose Windows class reads WMI and whose Linux class reads the kernel's files and tools. The
/// checks themselves are the same on both. A simulated PC (a recording of a Windows PC) keeps the WMI readers.
/// </summary>
public static class LinuxReaders
{
    /// <summary>Puts the Linux readers in place of the WMI ones (after <see cref="ReaderRegistration.AddReaders"/>).</summary>
    public static IServiceCollection AddLinuxReaders(this IServiceCollection services, LinuxSystemFiles? files = null)
    {
        var f = files ?? LinuxSystemFiles.Live;
        RecordReplaySwitches.Replace<IHardwareInventorySource>(services, sp => new LinuxHardwareInventorySource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<IBatteryPowerSource>(services, sp => new LinuxBatteryPowerSource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<IDriveSource>(services, sp => new LinuxDriveSource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<IResourceHogsSource>(services, _ => new LinuxResourceHogsSource(f));
        RecordReplaySwitches.Replace<INetworkSource>(services, sp => new LinuxNetworkSource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<IWifiRadioSource>(services, sp => new LinuxWifiRadioSource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Sensors.ISensorProvider>(services, sp => new LinuxHwmonSensorProvider(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Cooling.ICpuLoadSource>(services, _ => new LinuxCpuLoadSource(f));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Cooling.ICoolingSource>(services, sp => new LinuxCoolingSource(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Sensors.ISensorProvider>(), f, sp.GetService<RemotePCDiagnostics.Core.Cooling.ICpuLoadSource>()));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Usb.IUsbTreeSource>(services, _ => new LinuxUsbTreeSource(f));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Display.IDisplaySource>(services, _ => new LinuxDisplaySource(f));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Audio.IAudioStateSource>(services, sp => new LinuxAudioStateSource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Audio.IAudioIo>(services, sp => new LinuxAudioIo(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Audio.IAudioStateSource>(), sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Webcam.IWebcamIo>(services, sp => new LinuxWebcamIo(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<IWifiConnector>(services, sp => new LinuxWifiConnector(sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Npu.INpuIo>(services, _ => new LinuxNpuIo(f));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Stress.IGpuDeviceFactory>(services, sp => new LinuxGpuDeviceFactory(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.GpuMemory.IGpuMemorySource>(services, _ => new LinuxGpuMemorySource(f));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Storage.IDiskScanSource>(services, sp => new LinuxDiskScanSource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Storage.IDriveSelfTestSource>(services, sp => new LinuxDriveSelfTestSource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.VideoPlayback.IVideoPlaybackSource>(services, sp => new LinuxVideoPlaybackSource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<IPowerLineSource>(services, _ => new LinuxPowerLineSource(f));
        RecordReplaySwitches.Replace<INicHardwareSource>(services, sp => new LinuxNicHardwareSource(f, sp.GetService<SystemCommandRunner>()));
        RecordReplaySwitches.Replace<IEthernetPortIo>(services, _ => new LinuxEthernetPortIo(f));
        RecordReplaySwitches.Replace<RemotePCDiagnostics.Core.Benchmarks.IBenchmarkProbes>(services, sp => new LinuxBenchmarkProbes(f, sp.GetService<SystemCommandRunner>(),
            sp.GetService<Microsoft.Extensions.Logging.ILoggerFactory>() is { } loggers ? RpcdComposition.For<LinuxBenchmarkProbes>(loggers) : null));
        return services;
    }
}
