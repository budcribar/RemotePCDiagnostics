using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Composition;

/// <summary>The app's services that answer host queries (<see cref="HostQueryServer"/>), bound once the container exists.</summary>
public sealed class HostQueryBackendSlot
{
    private readonly object _gate = new();
    private IServiceProvider? _services;
    private HostQueryBackend? _value;
    private IElevatedCommandBridge? _agent;

    public HostQueryBackend? Value
    {
        get
        {
            var current = Volatile.Read(ref _value);
            if (current is not null) return current;
            lock (_gate)
            {
                if (_value is not null) return _value;
                if (_services is null) return null;
                return _value = BuildBackend(_services);
            }
        }
    }

    /// <summary>The Agent's connection (Admin Repair Mode or the agent service), for the module host it runs.</summary>
    public IElevatedCommandBridge? Agent
    {
        get
        {
            var current = Volatile.Read(ref _agent);
            if (current is not null) return current;
            lock (_gate)
            {
                if (_agent is not null) return _agent;
                if (_services is null) return null;
                return _agent = _services.GetService<IElevatedCommandBridge>();
            }
        }
    }

    public void Bind(IServiceProvider sp)
    {
        lock (_gate)
        {
            _services ??= sp;
        }
    }

    private static HostQueryBackend BuildBackend(IServiceProvider sp) => new()
    {
        Sensors = sp.GetService<ISensorProvider>(),
        Commands = sp.GetService<SystemCommandRunner>(),
        Retrims = sp.GetService<IRetrimHistory>(),
        Drives = sp.GetService<IDriveSource>(),
        Wmi = sp.GetService<RemotePCDiagnostics.Core.DataSources.IWmiSource>(),
        Packages = sp.GetService<RemotePCDiagnostics.Core.DataSources.IPackageSource>(),
        Browsers = sp.GetService<RemotePCDiagnostics.Core.DataSources.IBrowserSource>(),
        Audio = sp.GetService<RemotePCDiagnostics.Core.Audio.IAudioStateSource>(),
        Usb = sp.GetService<RemotePCDiagnostics.Core.Usb.IUsbTreeSource>(),
        Display = sp.GetService<RemotePCDiagnostics.Core.Display.IDisplaySource>(),
        DeviceSensors = sp.GetService<RemotePCDiagnostics.Core.DeviceSensors.IDeviceSensorSource>(),
    };
}
