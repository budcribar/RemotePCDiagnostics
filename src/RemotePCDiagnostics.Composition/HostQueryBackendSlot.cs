using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Composition;

/// <summary>The app's services that answer host queries (<see cref="HostQueryServer"/>), bound once the container exists.</summary>
public sealed class HostQueryBackendSlot
{
    public HostQueryBackend? Value { get; private set; }

    /// <summary>The Agent's connection (Admin Repair Mode or the agent service), for the module host it runs.</summary>
    public IElevatedCommandBridge? Agent { get; private set; }

    public void Bind(IServiceProvider sp)
    {
        Agent ??= sp.GetService<IElevatedCommandBridge>();
        Value ??= new HostQueryBackend
        {
            Sensors = sp.GetService<ISensorProvider>(), Commands = sp.GetService<SystemCommandRunner>(),
            Retrims = sp.GetService<IRetrimHistory>(), Drives = sp.GetService<IDriveSource>(),
            Wmi = sp.GetService<RemotePCDiagnostics.Core.DataSources.IWmiSource>(),
            Packages = sp.GetService<RemotePCDiagnostics.Core.DataSources.IPackageSource>(),
            Browsers = sp.GetService<RemotePCDiagnostics.Core.DataSources.IBrowserSource>(),
            Audio = sp.GetService<RemotePCDiagnostics.Core.Audio.IAudioStateSource>(),
            Usb = sp.GetService<RemotePCDiagnostics.Core.Usb.IUsbTreeSource>(),
            Display = sp.GetService<RemotePCDiagnostics.Core.Display.IDisplaySource>(),
            DeviceSensors = sp.GetService<RemotePCDiagnostics.Core.DeviceSensors.IDeviceSensorSource>(),
        };
    }
}
