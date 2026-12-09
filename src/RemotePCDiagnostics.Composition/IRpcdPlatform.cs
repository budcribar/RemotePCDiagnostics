using RemotePCDiagnostics.Core;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Platform;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Composition;

/// <summary>
/// One operating system's part of the app: the classes that read and change that OS (hardware readers, fixes, stores, the Agent link,
/// the module host). <see cref="RpcdComposition.AddRpcdApp"/> calls it once and registers everything else itself.
/// A platform registers at least <see cref="RpcdPlatformContract.Required"/>; the neutral services resolve those.
/// Simulation (<c>--simulate</c>) still swaps classes at registration time, after the platform has registered its own.
/// </summary>
public interface IRpcdPlatform
{
    /// <summary>Which OS this is.</summary>
    PlatformKind Kind { get; }

    /// <summary>Registers this OS's classes.</summary>
    void AddPlatformServices(IServiceCollection services, RpcdPlatformContext context);

    /// <summary>Starts the user-mode module host for unsigned modules. <paramref name="agent"/> is the Agent's connection, once bound.</summary>
    IModuleHostLauncher CreateModuleHostLauncher(Func<IElevatedCommandBridge?> agent, Microsoft.Extensions.Logging.ILoggerFactory loggers);

    /// <summary>Closes the app so Setup can replace it (an in-app update).</summary>
    void ExitForUpdate();

    /// <summary>
    /// This OS's own version of a check, by its module id: built in place of the check's module (Linux's check of the same name, or one that
    /// says the check isn't on this OS yet). Null runs the check's own module. <paramref name="readsRecording"/>: a simulated PC or a replay,
    /// which answers every check from its recording with the checks' own modules.
    /// </summary>
    Func<IServiceProvider, IDiagnosticModule>? StandInFor(Guid moduleId, bool readsRecording) => null;
}

/// <summary>What a platform needs to register its classes.</summary>
public sealed class RpcdPlatformContext(SessionContext session, Microsoft.Extensions.Logging.ILoggerFactory loggers,
    Action<int, RemotePCDiagnostics.Core.Logging.LogLevel, string> logEvent)
{
    public SessionContext Session { get; } = session;

    public Microsoft.Extensions.Logging.ILoggerFactory Loggers { get; } = loggers;

    /// <summary>Writes an OS event log entry (the Windows Event Log on Windows).</summary>
    public Action<int, RemotePCDiagnostics.Core.Logging.LogLevel, string> LogEvent { get; } = logEvent;

    /// <summary>A logger whose category is the type's full name.</summary>
    public ILogger For<T>() => RpcdComposition.For<T>(Loggers);

    /// <summary>
    /// The checks read a recording of a Windows PC (<c>--simulate</c>, or a replay): its answers are WMI's, so the platform keeps the WMI
    /// readers (<see cref="RemotePCDiagnostics.Core.Areas.ReaderRegistration.AddReaders"/>) instead of its own OS's.
    /// </summary>
    public bool ReadsRecording { get; init; }
}

/// <summary>What the host passes to <see cref="RpcdComposition.AddRpcdApp"/>.</summary>
public sealed class RpcdAppOptions
{
    public required SessionContext Session { get; init; }

    /// <summary>The file log line writer, used for ILogger lines only when <see cref="Loggers"/> is null, and for the switch lines.</summary>
    public required Action<string> Log { get; init; }

    /// <summary>Writes an OS event log entry.</summary>
    public required Action<int, RemotePCDiagnostics.Core.Logging.LogLevel, string> LogEvent { get; init; }

    /// <summary>Backs every class's ILogger, one category per class.</summary>
    public Microsoft.Extensions.Logging.ILoggerFactory? Loggers { get; init; }

    /// <summary>Overrides where module DLLs are loaded from (tests pass an empty folder so the PC's installed modules don't matter).</summary>
    public string? ModulesFolder { get; init; }

    /// <summary>Overrides where the modules that ship with the app are loaded from (default builtin-modules next to the exe).</summary>
    public string? BundledModulesFolder { get; init; }

    /// <summary>Overrides where custom JSON checks are loaded from.</summary>
    public string? ChecksFolder { get; init; }

    /// <summary>Whether this edition loads checks written as data (they run osquery SQL; only an edition that ships osquery does).</summary>
    public bool LoadJsonChecks { get; init; }

    /// <summary>Whether RPCD_REPLAY / RPCD_LOG may switch the readers (Debug builds).</summary>
    public bool AllowReplay { get; init; }

    /// <summary>The app's version, stamped on recordings.</summary>
    public string AppVersion { get; init; } = "";

    /// <summary>The command line (<c>--simulate</c> is read from it).</summary>
    public IReadOnlyList<string> CommandLine { get; init; } = Environment.GetCommandLineArgs();
}
