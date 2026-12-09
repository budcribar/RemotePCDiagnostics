using System.Collections.Concurrent;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Plugins;

public enum PluginState { Loaded, Disabled }

/// <summary>One plugin's registration, for the About page and the log.</summary>
public sealed record PluginRecord(string PluginId, ModuleSource Source, PluginState State, string? Reason = null)
{
    public string? Version { get; init; }
    public string? Signature { get; init; }
    public string? Path { get; init; }
    public Guid? ModuleId { get; init; }
    public string? DisplayName { get; init; }
    /// <summary>Unsigned plugin that runs out of process in user mode.</summary>
    public bool UserMode { get; init; }
    /// <summary>Where the module runs and how its page is laid out (null for the compiled-in modules).</summary>
    public ModuleHosting? Hosting { get; init; }
}

/// <summary>
/// Runs each <see cref="IModulePlugin.Register"/> (built-in or loaded) before the container is built. A plugin's registrations go into a
/// scratch collection first, so one that throws leaves nothing behind: it is marked Disabled and the app carries on. Modules a plugin
/// registers are tracked so the catalog knows where each came from.
/// </summary>
public sealed class PluginRegistrar(ISessionContext session, Version hostVersion, ILogger? log = null)
{
    private System.Collections.Immutable.ImmutableArray<PluginRecord> _records = [];
    private readonly ConcurrentDictionary<Guid, (ModuleSource Source, string PluginId)> _origins = new();
    private readonly ConcurrentDictionary<Guid, Type> _details = new();
    private readonly ConcurrentDictionary<Guid, ModuleDescriptor> _known = new();
    private readonly ConcurrentDictionary<Guid, ModuleDescriptor> _retired = new();
    private readonly ConcurrentDictionary<Guid, ModuleDescriptor> _manifests = new();
    private readonly ConcurrentDictionary<Guid, ModuleHosting> _hosting = new();
    private readonly object _gate = new();

    public IReadOnlyList<PluginRecord> Records { get { lock (_gate) return _records; } }

    /// <summary>
    /// Builds the module to register in place of a plugin's, by the module id its manifest names; null keeps the plugin's. This is how an OS
    /// puts its own version of a check in (Linux's check of the same name), or one that says the check isn't on this OS; the plugin's module
    /// is then never built, so it needs none of the other OS's services.
    /// </summary>
    public Func<Guid, Func<IServiceProvider, IDiagnosticModule>?>? StandIn { get; set; }

    /// <summary>Calls the plugin's Register. Returns false (and records it Disabled) when it throws or the module id isn't the expected one.</summary>
    /// <param name="expectedModuleId">From the plugin's manifest: the one module it may register.</param>
    public bool Register(IServiceCollection services, IModulePlugin plugin, string pluginId, ModuleSource source = ModuleSource.Plugin,
        Guid? expectedModuleId = null, PluginRecord? record = null, ModuleDescriptor? manifest = null)
    {
        var scratch = new ServiceCollection();
        var ctx = new Context(this, pluginId, session, hostVersion, log);
        try { plugin.Register(scratch, ctx); }
        catch (Exception ex)
        {
            Add((record ?? new PluginRecord(pluginId, source, PluginState.Loaded)) with { State = PluginState.Disabled, Reason = $"Register failed: {ex.Message}" });
            LogError($"plugin {pluginId}: Register failed, disabled: {ex.GetType().Name}: {ex.Message}");
            return false;
        }
        if (expectedModuleId is { } expectedId)
        {
            var modules = scratch.Count(d => d.ServiceType == typeof(IDiagnosticModule));
            if (modules != 1)
            {
                Add((record ?? new PluginRecord(pluginId, source, PluginState.Loaded)) with { State = PluginState.Disabled, Reason = $"registered {modules} modules; a plugin registers exactly one" });
                return false;
            }
        }
        foreach (var d in scratch)
            services.Add(d.ServiceType == typeof(IDiagnosticModule) ? Tracked(d, pluginId, source, expectedModuleId) : d);
        Add(record ?? new PluginRecord(pluginId, source, PluginState.Loaded));
        if (record is { Hosting: { } hosting } && expectedModuleId is { } hostedId) _hosting[hostedId] = hosting;
        if (manifest is not null) _manifests[manifest.Id] = manifest;
        if (source == ModuleSource.Plugin) Log($"plugin {pluginId}: registered");
        return true;
    }

    /// <summary>
    /// For a module that ships with the app and runs out of process but whose own UI renders in the app (<see cref="ModuleManifest.ResultOnlyUi"/>):
    /// runs the plugin's Register only to learn its details component, and keeps nothing else (its module stays the stand-in).
    /// </summary>
    public void RegisterUiOnly(IModulePlugin plugin, string pluginId, Guid moduleId)
    {
        var ctx = new UiOnlyContext(pluginId, session, hostVersion, log);
        try { plugin.Register(new ServiceCollection(), ctx); }
        catch (Exception ex) { LogError($"plugin {pluginId}: Register for its page failed: {ex.GetType().Name}: {ex.Message}"); return; }
        if (ctx.Details.TryGetValue(moduleId, out var type)) _details[moduleId] = type;
    }

    private sealed class UiOnlyContext(string pluginId, ISessionContext session, Version hostVersion, ILogger? log) : IPluginContext
    {
        public Dictionary<Guid, Type> Details { get; } = [];
        public string PluginId => pluginId;
        public ISessionContext Session => session;
        public Version HostVersion => hostVersion;
        public Version ContractVersion => Plugins.ContractVersion.Current;
        public ILogger Log { get; } = new PrefixedLogger(log, pluginId);
        public void SetDetailsComponent(Guid moduleId, Type component) => Details[moduleId] = component;
    }

    /// <summary>Records a plugin that was found but not loaded (bad signature, wrong contract version, duplicate id).</summary>
    public void RecordDisabled(PluginRecord record, ModuleDescriptor? known = null)
    {
        Add(record with { State = PluginState.Disabled });
        if (known is not null) _known[known.Id] = known;
        Log($"plugin {record.PluginId}: disabled: {record.Reason}");
    }

    /// <summary>A plugin whose DLL is gone but whose catalog copy is kept: History and the export can still name its results.</summary>
    public void AddRetired(ModuleDescriptor descriptor) => _retired[descriptor.Id] = descriptor;

    /// <summary>Copies where each module came from, the details components and the disabled plugins' descriptors into the catalog.</summary>
    public void ApplyTo(ModuleCatalog catalog)
    {
        foreach (var (id, type) in _details) catalog.SetDetailsComponent(id, type);
        foreach (var (id, hosting) in _hosting) catalog.SetHosting(id, hosting);
        foreach (var (id, origin) in _origins) catalog.SetOrigin(id, origin.Source, origin.PluginId);
        foreach (var d in _manifests.Values) catalog.Describe(d);
        foreach (var d in _known.Values) catalog.AddKnown(d, ModuleState.Disabled);
        foreach (var d in _retired.Values) catalog.AddKnown(d, ModuleState.Retired);
    }

    private ServiceDescriptor Tracked(ServiceDescriptor d, string pluginId, ModuleSource source, Guid? expectedModuleId)
    {
        Func<IServiceProvider, object> create = expectedModuleId is { } moduleId && StandIn?.Invoke(moduleId) is { } standIn ? standIn
            : d.ImplementationInstance is { } instance ? _ => instance
            : d.ImplementationFactory ?? (sp => ActivatorUtilities.CreateInstance(sp, d.ImplementationType!));
        return ServiceDescriptor.Singleton(typeof(IDiagnosticModule), sp =>
        {
            var m = (IDiagnosticModule)create(sp);
            if (expectedModuleId is { } want && m.Id != want)
                throw new InvalidOperationException($"Plugin {pluginId} registered module {m.Id}, but its manifest says {want}.");
            _origins[m.Id] = (source, pluginId);
            return m;
        });
    }

    private void Add(PluginRecord r) { lock (_gate) _records = _records.Add(r); }
    private void Log(string m) => log.Info(m);
    private void LogError(string m) => log.Error(m);

    private sealed class Context(PluginRegistrar owner, string pluginId, ISessionContext session, Version hostVersion, ILogger? log) : IPluginContext
    {
        public string PluginId => pluginId;
        public ISessionContext Session => session;
        public Version HostVersion => hostVersion;
        public Version ContractVersion => Plugins.ContractVersion.Current;
        public ILogger Log { get; } = new PrefixedLogger(log, pluginId); // "[pluginId] " on each line, at the level the plugin chose
        public void SetDetailsComponent(Guid moduleId, Type component) => owner._details[moduleId] = component;
    }
}
