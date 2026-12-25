using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Platform;

/// <summary>
/// The scheduled tasks that start at sign-in or when Windows starts, asked for like a WMI class so the answer comes from the Agent
/// (<see cref="DomainSnapshotWmiAdapter"/>) and is recorded and replayed as any other. Windows' own tasks (<see cref="WindowsOwnFolder"/>)
/// are left out. The un-elevated app can't see many PC makers' tasks, so without the Agent the list may be short.
/// </summary>
public static class StartupTaskList
{
    public const string ClassName = "RPCD_StartupTask";
    internal const string ClassNameLower = "rpcd_startuptask";
    public const string Namespace = @"root\rpcd";
    public const string Query = "SELECT Path, Author, Command, Enabled, AtSignIn, AtBoot FROM " + ClassName;

    /// <summary>Windows' own tasks: over a hundred on every PC, kept out of the list.</summary>
    public const string WindowsOwnFolder = @"\Microsoft\Windows\";

    public static bool IsQuery(string wql) => WqlQuery.Parse(wql) is { } q && q.ClassName.Equals(ClassName, StringComparison.OrdinalIgnoreCase);

    public static WmiRow ToRow(StartupTaskFact t) => WmiRow.From(
    [
        new("Path", t.Path), new("Author", t.Author), new("Command", t.Command),
        new("Enabled", t.Enabled), new("AtSignIn", t.AtSignIn), new("AtBoot", t.AtBoot),
    ]);

    public static StartupTaskFact FromRow(WmiRow r) => new(
        r.Str("Path"), r.Str("Author"), r.Str("Command"), r.Bool("Enabled") != false, r.Bool("AtSignIn") == true, r.Bool("AtBoot") == true);
}
