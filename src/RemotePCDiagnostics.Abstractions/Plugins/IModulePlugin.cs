using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Plugins;

/// <summary>
/// The entry point of a module DLL (named by "entryType" in its module.json). The host creates it once at startup, before the service
/// container is built, and calls <see cref="Register"/>. The plugin registers its module as an <see cref="IDiagnosticModule"/> singleton,
/// plus anything the module needs. Built-in modules go through the same call.
/// </summary>
public interface IModulePlugin
{
    void Register(IServiceCollection services, IPluginContext context);
}

/// <summary>What the host tells a plugin while it registers.</summary>
public interface IPluginContext
{
    /// <summary>The plugin's id ("builtin" for the modules that ship with the app).</summary>
    string PluginId { get; }
    /// <summary>Local or Remote: plugins honour the same remote rules as built-ins (actor attribution, the notice to the person at the PC).</summary>
    ISessionContext Session { get; }
    /// <summary>The running app's version (compare against the manifest's minHost).</summary>
    Version HostVersion { get; }
    /// <summary>The contract version the host implements (<see cref="ContractVersion.Current"/>).</summary>
    Version ContractVersion { get; }
    /// <summary>The app log, with the plugin's id on each line. Say each line's level (<c>Log.Info</c>, <c>Log.Warn</c>, <c>Log.Error</c>).</summary>
    ILogger Log { get; }
    /// <summary>Sets a module's own details UI (a Razor component with a <c>DiagnosticModule</c> parameter).</summary>
    void SetDetailsComponent(Guid moduleId, Type component);
}

/// <summary>The version of this contract assembly, separate from the app's version.</summary>
public static class ContractVersion
{
    /// <summary>1.1: hardware instances (IPerDeviceModule, IDetectableModule, DiagnosticResult.InstanceKey) and CouldNotRun.
    /// 1.2: IRunEnd, so a module's payload can say it was cancelled or couldn't run.
    /// 2.0: logging through ILogger (AreaModuleBase, StressModuleBase, StressCleanup, IPluginContext.Log).
    /// 2.1: AreaReport.CouldNotRunReason (an area check that reached no verdict is recorded as "Couldn't run").
    /// 2.2: IHardwareGatedModule.NotPresentReason.</summary>
    /// <remarks>Major changes break plugins (removed type, changed signature); minor ones add optional members.</remarks>
    public static Version Current { get; } = new(2, 2, 0);

    /// <summary>A plugin built for <paramref name="builtFor"/> loads when the majors match and its minor is at or below the host's.</summary>
    public static bool IsCompatible(Version builtFor, Version? host = null)
    {
        host ??= Current;
        return builtFor.Major == host.Major && builtFor.Minor <= host.Minor;
    }
}

public static class ModulePluginExtensions
{
    /// <summary>Registers an <see cref="IDiagnosticModule"/> singleton and optionally binds its details component.</summary>
    public static void AddModule(this IServiceCollection services, IPluginContext context, Func<IServiceProvider, IDiagnosticModule> factory, Guid? moduleId = null, Type? detailsComponent = null)
    {
        services.AddSingleton<IDiagnosticModule>(factory);
        if (moduleId is { } id && detailsComponent is not null) context.SetDetailsComponent(id, detailsComponent);
    }

    /// <summary>Registers a pre-constructed <see cref="IDiagnosticModule"/> singleton and optionally binds its details component using <see cref="IDiagnosticModule.Id"/>.</summary>
    public static void AddModule(this IServiceCollection services, IPluginContext context, IDiagnosticModule module, Type? detailsComponent = null)
    {
        services.AddSingleton<IDiagnosticModule>(module);
        if (detailsComponent is not null) context.SetDetailsComponent(module.Id, detailsComponent);
    }
}

