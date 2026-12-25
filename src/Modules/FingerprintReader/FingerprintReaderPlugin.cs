using RemotePCDiagnostics.Core.Areas;

namespace RemotePCDiagnostics.Modules.FingerprintReader;

/// <summary>The fingerprint reader touch test. Its controls are on the Interactive tests page; detection and touch wait use the Windows Biometric Framework.</summary>
public sealed class FingerprintReaderPlugin : IModulePlugin
{
    public void Register(IServiceCollection services, IPluginContext context) =>
        services.AddModule(
            context,
            sp => new FingerprintReaderModule(
                sp.GetService<IFingerprintSensorSource>() ?? new WindowsFingerprintSensorSource(),
                sp.LoggerFor<FingerprintReaderModule>()),
            ModuleIds.FingerprintReader);
}
