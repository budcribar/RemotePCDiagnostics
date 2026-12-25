using System.Runtime.CompilerServices;
using Google.Protobuf.Reflection;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Tests;

/// <summary>
/// The app and the Agent update separately, so what a released <c>agent_control.proto</c> says must stay true: every RPC, field and enum
/// value keeps its number, name and type. <c>agent_control.surface.txt</c> lists them, one per line.
/// <para>
/// After an intended change run this test with <c>RPCD_UPDATE_CONTRACT_SURFACE=1</c> and commit the file. Once a build with the contract
/// is released, the file's diff may only have added lines: a removed or changed line breaks the PCs that have the other side.
/// </para>
/// </summary>
public sealed class ContractSurfaceTests
{
    [Fact]
    public void The_contract_only_grows()
    {
        var current = Surface(AgentControlReflection.Descriptor);
        var file = SurfaceFile();
        if (Environment.GetEnvironmentVariable("RPCD_UPDATE_CONTRACT_SURFACE") == "1")
            File.WriteAllText(file, string.Join('\n', current) + "\n");

        var recorded = File.ReadAllLines(file).Where(l => l.Length > 0).ToList();
        var broken = recorded.Except(current, StringComparer.Ordinal).ToList();
        Assert.True(broken.Count == 0,
            "These parts of the contract were removed, renamed, renumbered or retyped. An app or Agent already on a PC still uses them:\n" + string.Join('\n', broken));
        var added = current.Except(recorded, StringComparer.Ordinal).ToList();
        Assert.True(added.Count == 0,
            "New in the contract, which is fine. Record it by running this test with RPCD_UPDATE_CONTRACT_SURFACE=1:\n" + string.Join('\n', added));
    }

    [Fact]
    public void Every_enum_starts_with_an_unspecified_value() =>
        Assert.All(Enums(AgentControlReflection.Descriptor), e => Assert.EndsWith("_UNSPECIFIED", e.FindValueByNumber(0).Name));

    [Fact]
    public void Every_rpc_has_its_own_request_message()
    {
        var methods = AgentControlReflection.Descriptor.Services.SelectMany(s => s.Methods).ToList();
        Assert.All(methods, m => Assert.NotEqual("google.protobuf.Empty", m.InputType.FullName));
        var duplicates = methods
            .GroupBy(m => m.InputType.FullName, StringComparer.Ordinal)
            .Where(g => g.Count() > 1)
            .Select(g => $"{g.Key}: {string.Join(", ", g.Select(m => m.Name))}")
            .ToList();
        Assert.True(duplicates.Count == 0, "RPCs must not share a request message:\n" + string.Join('\n', duplicates));
    }

    private static List<string> Surface(FileDescriptor file)
    {
        var lines = new List<string>();
        foreach (var service in file.Services)
            lines.AddRange(service.Methods.Select(m =>
                $"rpc {service.FullName}/{m.Name}({(m.IsClientStreaming ? "stream " : "")}{m.InputType.FullName}) returns ({(m.IsServerStreaming ? "stream " : "")}{m.OutputType.FullName})"));
        foreach (var message in Messages(file.MessageTypes))
        {
            lines.Add($"message {message.FullName}");
            lines.AddRange(message.Fields.InFieldNumberOrder().Select(f => $"field {message.FullName}.{f.FieldNumber} {Label(f)}{TypeOf(f)} {f.Name}"));
        }
        foreach (var e in Enums(file))
            lines.AddRange(e.Values.Select(v => $"enum {e.FullName}.{v.Number} {v.Name}"));
        lines.Sort(StringComparer.Ordinal);
        return lines;
    }

    private static string Label(FieldDescriptor field) =>
        field.IsRepeated ? "repeated " : field.RealContainingOneof is { } oneof ? $"oneof({oneof.Name}) " : field.HasPresence && field.FieldType != FieldType.Message ? "optional " : "";

    private static string TypeOf(FieldDescriptor field) => field.FieldType switch
    {
        FieldType.Message => field.MessageType.FullName,
        FieldType.Enum => field.EnumType.FullName,
        var scalar => scalar.ToString().ToLowerInvariant(),
    };

    private static IEnumerable<MessageDescriptor> Messages(IEnumerable<MessageDescriptor> messages) =>
        messages.SelectMany(m => Messages(m.NestedTypes).Prepend(m));

    private static IEnumerable<EnumDescriptor> Enums(FileDescriptor file) =>
        file.EnumTypes.Concat(Messages(file.MessageTypes).SelectMany(m => m.EnumTypes));

    /// <summary>The copy beside the test; when recording, the file in the source folder.</summary>
    private static string SurfaceFile([CallerFilePath] string source = "") =>
        Environment.GetEnvironmentVariable("RPCD_UPDATE_CONTRACT_SURFACE") == "1"
            ? Path.Combine(Path.GetDirectoryName(source)!, "agent_control.surface.txt")
            : Path.Combine(AppContext.BaseDirectory, "agent_control.surface.txt");
}
