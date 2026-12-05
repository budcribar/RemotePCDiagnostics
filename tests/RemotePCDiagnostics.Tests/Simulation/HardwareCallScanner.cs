using System.IO;
using Mono.Cecil;
using Mono.Cecil.Cil;

namespace RemotePCDiagnostics.Tests.Simulation;

/// <summary>
/// Lists every place in RPCD's assemblies that reaches Windows or the hardware directly instead of through a seam the simulation can
/// replace: native imports (DllImport/LibraryImport), starting processes, WMI, registry writes, services and LibreHardwareMonitor.
/// A class marked <c>[HardwareAccess]</c> (guarded) or <c>[SimulationAllowed]</c> (may stay real) is accepted, and so is anything nested in one.
/// <para>Each finding is one line, "kind target in Type", per top-level type, so moving code inside a type doesn't change the list.</para>
/// </summary>
internal static class HardwareCallScanner
{
    private const string HardwareAccess = "RemotePCDiagnostics.Core.Simulation.HardwareAccessAttribute";
    private const string SimulationAllowed = "RemotePCDiagnostics.Core.Simulation.SimulationAllowedAttribute";

    /// <summary>The RPCD assemblies in <paramref name="folder"/> (not the tests, not third-party libraries).</summary>
    public static IReadOnlyList<string> RpcdAssemblies(string folder) =>
        Directory.EnumerateFiles(folder, "RemotePCDiagnostics*.dll")
            .Where(f => !Path.GetFileName(f).StartsWith("RemotePCDiagnostics.Tests", StringComparison.OrdinalIgnoreCase))
            .Order(StringComparer.Ordinal)
            .ToList();

    public static SortedSet<string> Scan(IEnumerable<string> assemblyPaths)
    {
        var found = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var path in assemblyPaths)
        {
            using var assembly = AssemblyDefinition.ReadAssembly(path, new ReaderParameters { ReadSymbols = false });
            foreach (var type in assembly.MainModule.GetTypes())
            {
                if (IsAccepted(type)) continue;
                var owner = TopLevelName(type);
                foreach (var method in type.Methods)
                {
                    if (method.IsPInvokeImpl && method.PInvokeInfo is { } pinvoke)
                        found.Add($"native {Normalize(pinvoke.Module.Name)}!{pinvoke.EntryPoint ?? method.Name} in {owner}");
                    if (!method.HasBody) continue;
                    foreach (var instruction in method.Body.Instructions)
                    {
                        if (instruction.OpCode.Code is not (Code.Call or Code.Callvirt or Code.Newobj or Code.Ldftn)) continue;
                        if (instruction.Operand is MethodReference target && Classify(target) is { } kind)
                            found.Add($"{kind} in {owner}");
                    }
                }
            }
        }
        return found;
    }

    /// <summary>
    /// Classes marked <c>[HardwareAccess]</c> (and anything nested in them) that look at the simulation switch. They must not: the simulated
    /// PC registers its own classes in their place at startup, so a real class never needs to know (Bud, Dec 5).
    /// </summary>
    public static SortedSet<string> SimulationChecksInHardwareClasses(IEnumerable<string> assemblyPaths)
    {
        var found = new SortedSet<string>(StringComparer.Ordinal);
        foreach (var path in assemblyPaths)
        {
            using var assembly = AssemblyDefinition.ReadAssembly(path, new ReaderParameters { ReadSymbols = false });
            foreach (var type in assembly.MainModule.GetTypes())
            {
                if (!IsMarked(type, HardwareAccess)) continue;
                foreach (var method in type.Methods.Where(m => m.HasBody))
                    foreach (var instruction in method.Body.Instructions)
                        if (instruction.Operand is MemberReference { DeclaringType.FullName: "RemotePCDiagnostics.Core.Simulation.SimulationMode" } member)
                            found.Add($"SimulationMode.{member.Name} in {TopLevelName(type)}");
            }
        }
        return found;
    }

    private static bool IsMarked(TypeDefinition? type, string attribute)
    {
        for (; type is not null; type = type.DeclaringType)
            if (type.CustomAttributes.Any(a => a.AttributeType.FullName == attribute)) return true;
        return false;
    }

    /// <summary>What a call reaches, as "kind target", or null when it stays inside the app.</summary>
    private static string? Classify(MethodReference target)
    {
        var declaring = target.DeclaringType;
        var typeName = declaring.FullName;
        var ns = declaring.Namespace;
        if (typeName == "System.Diagnostics.Process" && target.Name == "Start") return "process Process.Start";
        if (ns == "System.Management" || ns.StartsWith("Microsoft.Management.Infrastructure", StringComparison.Ordinal))
            return $"wmi {declaring.Name}";
        if (typeName == "Microsoft.Win32.RegistryKey" && target.Name is "SetValue" or "DeleteValue" or "CreateSubKey" or "DeleteSubKey" or "DeleteSubKeyTree")
            return $"registry-write RegistryKey.{target.Name}";
        if (typeName == "System.ServiceProcess.ServiceController" && target.Name is "Start" or "Stop" or "Pause" or "Continue" or "ExecuteCommand")
            return $"service ServiceController.{target.Name}";
        if (ns.StartsWith("LibreHardwareMonitor", StringComparison.Ordinal) && target.Name == ".ctor")
            return $"lhm {declaring.Name}";
        return null;
    }

    private static bool IsAccepted(TypeDefinition? type)
    {
        for (; type is not null; type = type.DeclaringType)
            if (type.CustomAttributes.Any(a => a.AttributeType.FullName is HardwareAccess or SimulationAllowed)) return true;
        return false;
    }

    /// <summary>The outermost declaring type, so compiler-made nested types (lambdas, async state machines) count as their owner.</summary>
    private static string TopLevelName(TypeDefinition type)
    {
        while (type.DeclaringType is not null) type = type.DeclaringType;
        return type.FullName;
    }

    /// <summary>"kernel32.dll", "Kernel32" and "KERNEL32.DLL" are one library.</summary>
    private static string Normalize(string module)
    {
        var name = module.ToLowerInvariant();
        return name.EndsWith(".dll", StringComparison.Ordinal) ? name[..^4] : name;
    }
}
