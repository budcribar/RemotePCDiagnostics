using System.IO;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.Composition;

/// <summary>
/// Registers the test modules implemented in Core. Modules implemented in src/Modules ship as their own DLLs and are loaded through
/// <see cref="ModuleLoader.LoadBundled"/>. Shared services are registered by <see cref="RpcdComposition"/> and the platform.
/// </summary>
/// <param name="skip">Modules this OS doesn't have: they aren't registered, so no page or list shows them.</param>
public sealed class BuiltInModulesPlugin(IReadOnlySet<Guid>? skip = null) : IModulePlugin
{
    public const string Id = "builtin";

    /// <summary>The modules compiled into the app, if any.</summary>
    public static IReadOnlyList<Guid> CompiledIn { get; } =
    [ModuleIds.KeyboardTest, ModuleIds.DisplayTest, ModuleIds.PointerTest, ModuleIds.Benchmark, ModuleIds.WindowsIntegrity,
     ModuleIds.MemoryScan, ModuleIds.StorageScan];

    /// <summary>The slugs of built-in modules that are neither compiled in nor found as a DLL in <paramref name="folder"/> (the package check).</summary>
    public static IReadOnlyList<string> MissingModuleDlls(string folder)
    {
        var found = new HashSet<Guid>();
        if (Directory.Exists(folder))
            foreach (var dll in Directory.EnumerateFiles(folder, "*.dll"))
                try { found.Add(ModuleManifest.ReadFromAssembly(File.ReadAllBytes(dll)).Manifest.Id); } catch { }
        return BuiltInModules.Descriptors.Where(d => !CompiledIn.Contains(d.Id) && !found.Contains(d.Id)).Select(d => d.Slug).ToList();
    }

    public void Register(IServiceCollection services, IPluginContext context)
    {
        services.AddSingleton<IDiagnosticModule>(sp => new KeyboardTestModule(sp.GetRequiredService<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>(), true));
        services.AddSingleton<IDiagnosticModule>(sp => new DisplayTestModule(sp.GetRequiredService<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>(), true));
        services.AddSingleton<IDiagnosticModule>(sp => new PointerTestModule(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Input.PointerTestService>(),
            sp.GetRequiredService<RemotePCDiagnostics.Core.Workflow.PhysicalBenchQaService>(), true));
        services.AddSingleton<IDiagnosticModule>(sp => new BenchmarkDiagnosticModule(
            sp.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>(), sp.GetRequiredService<ResultStore>()));
        services.AddSingleton<IDiagnosticModule>(sp => new RemotePCDiagnostics.Core.Optimizations.MemoryScanModule(sp.GetRequiredService<RemotePCDiagnostics.Core.Optimizations.MemorySuggestionService>));
        services.AddSingleton<IDiagnosticModule>(sp => new RemotePCDiagnostics.Core.Optimizations.StorageScanModule(sp.GetRequiredService<RemotePCDiagnostics.Core.Optimizations.MemorySuggestionService>));
        if (skip?.Contains(ModuleIds.WindowsIntegrity) != true)
            services.AddSingleton<IDiagnosticModule>(sp => new WindowsIntegrityDiagnosticModule(
                new DismScanHealthModule(sp.GetRequiredService<SystemCommandRunner>()),
                new SfcVerifyOnlyModule(sp.GetRequiredService<SystemCommandRunner>())));
        foreach (var (id, type) in RemotePCDiagnostics.UI.BuiltInModuleUi.Components) context.SetDetailsComponent(id, type);
    }
}
