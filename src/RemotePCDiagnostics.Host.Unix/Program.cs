// The app on Linux and macOS: the RPCD pages in RemoteBlazorWebView's Photino window, or served through the relay (-u=<relay>).
// On Linux it checks this computer; with --simulate (Linux and macOS) it runs a simulated PC (docs/linux.md).
//   RemotePCDiagnostics.Host [-u=<relay url> [-id=<session id>] [-g=<shop group>] [--unattended]]
//   RemotePCDiagnostics.Host --simulate --simulate-recording <folder> [--simulate-name <name>] [--simulate-state <folder>]
//                       [-u=<relay url> [-id=<session id>] [-g=<shop group>] [--unattended]]
using Microsoft.Extensions.DependencyInjection;
using PeakSWC.RemoteWebView;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Composition;
using RemotePCDiagnostics.Composition.Unix;
using RemotePCDiagnostics.Core.Logging;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Simulation;

var folders = UnixFolders.Current();
var file = new RollingFileLog(folders.LogFile);
void Log(string line)
{
    var stamped = $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {line}";
    file.Write(stamped);
    Console.WriteLine(stamped);
}

SimulationOptions? simulate;
try { simulate = SimulationOptions.FromArgs(args); }
catch (ArgumentException ex)
{
    Console.Error.WriteLine(ex.Message);
    return 2;
}
// Linux: without --simulate the app checks this computer, through the Linux readers (Composition/Linux). macOS has no readers yet.
if (simulate is null && !OperatingSystem.IsLinux())
{
    Console.Error.WriteLine("Remote PC Diagnostics on this computer runs a simulated PC only for now:");
    Console.Error.WriteLine($"  RemotePCDiagnostics.Host {SimulationOptions.Switch} {SimulationOptions.RecordingSwitch} <recording folder> [{SimulationOptions.NameSwitch} <name>]");
    return 2;
}

// A simulated PC keeps its changes in the XDG state folder (~/Library on a Mac) unless told where.
var commandLine = args.ToList();
if (simulate is not null && !commandLine.Contains(SimulationOptions.StateSwitch, StringComparer.OrdinalIgnoreCase))
    commandLine.AddRange([SimulationOptions.StateSwitch, folders.SimulatedState(simulate.ComputerName)]);

// One copy per PC: a server can host several simulated PCs, each with its own name, and this computer's own copy.
var instanceName = simulate?.ComputerName ?? Environment.MachineName;
using var instance = SessionLaunchOptions.IsRestarted(args)
    ? SingleInstanceLock.TryAcquireOrWait(folders.Runtime, instanceName, SessionLaunchOptions.RestartWait)
    : SingleInstanceLock.TryAcquire(folders.Runtime, instanceName);
if (instance is null)
{
    Console.Error.WriteLine($"Remote PC Diagnostics is already running for {instanceName}.");
    return 3;
}

var launch = SessionLaunchOptions.Resolve(args, Environment.GetEnvironmentVariable);
var session = new SessionContext(launch.Mode, launch.ServerUri, launch.Id, launch.Unattended, launch.Voice, launch.Group, launch.Admin, launch.Requester);

RemotePhotinoBlazorApp? app = null;
ILogSink? historySink = null;
var platform = new UnixPlatform(folders, exitForUpdate: () => app?.MainWindow?.Close());
var builder = RemoteBlazorWebViewAppBuilder.CreateDefault(args);
builder.Services.AddRpcdApp(new RpcdAppOptions
{
    Session = session,
    Log = Log,
    LogEvent = (id, level, text) =>
    {
        Log($"[{level}] event {id}: {text}");
        historySink?.Write(new LogEntry(id, level, text));
    },
    // Modules a shop adds go in the data folder (there is no Program Files here).
    ModulesFolder = Path.Combine(folders.Data, "modules"),
    AppVersion = typeof(UnixPlatform).Assembly.GetName().Version?.ToString() ?? "",
    CommandLine = commandLine,
}, platform);
builder.RootComponents.Add<RemotePCDiagnostics.UI.Routes>("#app");

// RBW's Photino app finds wwwroot/index.html from the current folder, and a menu launcher (or a terminal) starts the app in the user's home:
// the window then showed "There is no content at". Build from the app's own folder, then give the current folder back (relative paths
// on the command line, such as a recording folder, keep meaning what the user meant).
var startFolder = Environment.CurrentDirectory;
Environment.CurrentDirectory = AppContext.BaseDirectory;
try { app = builder.Build(session.Mode == SessionMode.Remote ? session.ServerUri! : null!, session.SessionId); }
finally { Environment.CurrentDirectory = startFolder; }

// Persist diagnostic runs, automated fixes, and service actions into the local history log (FileHistoryStore on real Linux/macOS,
// SimulatedEventLog in --simulate mode) so the History page and MCP get_history work identically to Windows Event Log.
var services = app.Services!;
historySink = services.GetService<RemotePCDiagnostics.Core.History.IHistoryStore>() as ILogSink;
var diag = services.GetRequiredService<RemotePCDiagnostics.Core.DiagnosticsService>();
services.GetRequiredService<RemotePCDiagnostics.Core.ChecksScreenState>();
if (historySink is not null)
{
    var appVersion = RemotePCDiagnostics.Core.AppBuildInfo.Version;
    var eventContext = new ResultEventContext(
        n => diag.Catalog.DisplayName(n),
        () => session.MachineName,
        appVersion,
        n => RemotePCDiagnostics.Core.History.HistoryIds.For(n, diag.Catalog));
    _ = new ResultEventLogger(services.GetRequiredService<RemotePCDiagnostics.Core.ResultStore>(), historySink, _ => diag.CurrentSuiteLabel, context: eventContext);
    services.GetRequiredService<RemotePCDiagnostics.Core.Areas.ServiceActionService>().ActionCompleted += rec =>
    {
        historySink.Write(new LogEntry(LogEventIds.TestResult, rec.Success ? LogLevel.Information : LogLevel.Warning,
            RemotePCDiagnostics.Core.History.HistorySummary.FormatServiceEvent(rec, session.MachineName, appVersion)));
    };
    services.GetRequiredService<RemotePCDiagnostics.Core.Areas.RemediationService>().ActionCompleted += rec =>
    {
        historySink.Write(new LogEntry(LogEventIds.TestResult, rec.Success ? LogLevel.Information : LogLevel.Warning,
            RemotePCDiagnostics.Core.History.HistorySummary.FormatRemediationEvent(rec, session.MachineName, appVersion)));
    };
}

// Match Windows MainWindow: reload Agent-owned state when the root Agent connects, and resume any pending
// post-reboot check, service workflow, or benchmark pass after a Linux restart.
var elevation = services.GetService<ElevationService>();
if (elevation is not null)
{
    var reloadedOnConnect = 0;
    void OnElevationChanged()
    {
        if (!elevation.IsAdminHelperConnected || Interlocked.Exchange(ref reloadedOnConnect, 1) != 0)
            return;
        _ = Task.Run(async () =>
        {
            var workflow = services.GetRequiredService<RemotePCDiagnostics.Core.Workflow.WorkflowService>();
            var benchmarks = services.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>();
            var workflowReloaded = false;
            var benchmarksReloaded = false;
            try { services.GetRequiredService<RemotePCDiagnostics.Core.Checks.TestSettingsService>().Reload(); }
            catch (Exception ex) { Log($"[Warning] Test settings reload after Agent connected failed: {ex.Message}"); }
            try { benchmarksReloaded = benchmarks.Reload(); }
            catch (Exception ex) { Log($"[Warning] Benchmark reload after Agent connected failed: {ex.Message}"); }
            try { workflowReloaded = workflow.Reload(); }
            catch (Exception ex) { Log($"[Warning] Workflow reload after Agent connected failed: {ex.Message}"); }
            await Task.WhenAll(
                Task.Run(async () =>
                {
                    try
                    {
                        if (workflowReloaded) await workflow.ResumeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) { Log($"[Warning] Workflow resume after Agent connected failed: {ex.Message}"); }
                }),
                Task.Run(async () =>
                {
                    try
                    {
                        if (benchmarksReloaded) await benchmarks.ResumeAfterRestartAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) { Log($"[Warning] Benchmark resume after Agent connected failed: {ex.Message}"); }
                })).ConfigureAwait(false);
        });
    }
    elevation.Changed += OnElevationChanged;
    if (elevation.IsAdminHelperConnected)
        OnElevationChanged();
}

_ = Task.Run(async () =>
{
    await Task.Delay(2500).ConfigureAwait(false);
    try
    {
        await services.GetRequiredService<RemotePCDiagnostics.Core.Areas.RebootResumeCoordinator>()
            .CompletePostRebootIfPendingAsync(
                services.GetRequiredService<RemotePCDiagnostics.Core.Areas.RemediationService>(),
                diag).ConfigureAwait(false);
    }
    catch (Exception ex) { Log($"[Warning] Post-reboot check failed: {ex.Message}"); }
    try { await services.GetRequiredService<RemotePCDiagnostics.Core.Workflow.WorkflowService>().ResumeAsync().ConfigureAwait(false); }
    catch (Exception ex) { Log($"[Warning] Workflow resume failed: {ex.Message}"); }
    try { await services.GetRequiredService<RemotePCDiagnostics.Core.Benchmarks.BenchmarkService>().ResumeAfterRestartAsync().ConfigureAwait(false); }
    catch (Exception ex) { Log($"[Warning] Benchmark resume failed: {ex.Message}"); }
});

var window = app.MainWindow!;
// The relay lets only the shop whose group the session carries open it; RBW's default group ("test") is nobody's shop.
// Like the Windows app, set it before the window connects (it creates the session when it starts).
if (session.Mode == SessionMode.Remote && !string.IsNullOrWhiteSpace(launch.Group))
    window.Group = launch.Group;
// Allow browsers to cache static assets (CSS, JS, WASM, images, fonts) instead of MAUI's default no-store.
window.StaticContentCacheControlProvider = static req =>
    StaticAssetCachePolicy.CacheControlFor(req.Uri, req.ContentType);
window.SetTitle($"Remote PC Diagnostics: {session.MachineName}").SetSize(1400, 900);
// Typed app messages from Admin over the relay (checks.run, checks.status, ...), answered by the same services the pages use.
RemotePCDiagnostics.Commands.RpcdAppMessages.MapRpcdCommands(window.AppMessages, services);
if (session.Mode == SessionMode.Remote)
{
    // Shared control, as the Windows app does it ([RemoteBlazor(ShareControl = true)]): this window is the owner's page, and Admin's browser
    // joins at the mirror link and is handed control (at once when unattended). The owner key keeps a browser adding ?role=owner from
    // claiming the owner's place.
    window.EnableMirrors = true;
    window.OwnerKey = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(32));
    var control = session.Unattended ? "&control=remote" : "";
    window.ReadyToConnect += (_, e) => window.Load(new Uri($"{e.Url}app/{e.Id}?role=owner{control}&key={window.OwnerKey}"));

    // The relay's Restart button (Windows: [RemoteBlazor(RestartOnRefresh = true)]): a new copy on the same relay, session and shop group.
    // The Agent starts it (UnixAppRestart); the technician who pressed Restart gets control back, as on Windows when they had it.
    var sessionId = session.SessionId;
    window.ReadyToConnect += (_, e) => { if (e.Id != Guid.Empty) sessionId = e.Id; };
    var restarting = 0;
    void RestartThroughAgent()
    {
        if (Interlocked.Exchange(ref restarting, 1) != 0 || session.ServerUri is not { } server || sessionId == Guid.Empty) return;
        var arguments = SessionLaunchOptions.RestartArguments(server, sessionId, session.Unattended, session.Voice, launch.Group, launch.Admin,
            giveControl: true, launch.Requester);
        if (simulate is not null || UnixAppRestart.AgentFolder() is not null)
        {
            if (UnixAppRestart.HandOver(arguments, Log)) Environment.Exit(AppRelaunchFile.RestartExitCode);
            else Interlocked.Exchange(ref restarting, 0);
            return;
        }
        if (UnixAppRestart.StartDirect(arguments, Log)) Environment.Exit(0);
        else Interlocked.Exchange(ref restarting, 0);
    }
    window.Refreshed += (_, _) => RestartThroughAgent();
    window.RestartWhenUnresponsive = RestartThroughAgent;
}
window.ReadyToConnect += (_, e) => Log($"Remote session ready: {e.Url}");
window.Connected += (_, e) => Log($"Remote user connected from {e.IpAddress}");
window.Disconnected += (_, e) => Log($"Remote user disconnected{(e.Exception is null ? "" : ": " + e.Exception.Message)}");
AppDomain.CurrentDomain.UnhandledException += (_, e) => Log($"Unhandled: {e.ExceptionObject}");
Log($"Remote PC Diagnostics {AppVersionComparer.ForDisplay(RemotePCDiagnostics.Core.AppBuildInfo.Version)} on {platform.Kind}: {session.MachineName}, " +
    (session.Mode == SessionMode.Remote ? $"remote through {session.ServerUri} (session {session.SessionId})" : "local window"));
app.Run();
return 0;
