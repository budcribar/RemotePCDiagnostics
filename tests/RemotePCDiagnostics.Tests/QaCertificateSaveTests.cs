using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Preferences;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// QA page Save HTML: at the PC it asks where to save (Windows Save As) and writes only there; cancel writes nothing. A remote technician's
/// browser saves it instead (no dialog on the PC), and a copy goes to the usual folder on the PC as before.
/// </summary>
public class QaCertificateSaveTests : BunitContext
{
    private static readonly string DefaultPath = Path.Combine(Path.GetTempPath(), "Remote PC Diagnostics", "Hardware QA Certificate X.html");

    private sealed class Sys : IWorkflowSystem
    {
        public List<string> Saved { get; } = [];
        public TimeSpan Uptime => TimeSpan.FromHours(2);
        public Task<bool> RegisterResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RemoveResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RestartAsync(TimeSpan delay, string message, CancellationToken ct) => Task.FromResult(true);
        public Task AbortRestartAsync(CancellationToken ct) => Task.CompletedTask;
        public RestartSignInStatus GetRestartSignIn() => new(false, true);
        public string ReportFile(DateTimeOffset when) => @"C:\Users\Public\Documents\Remote PC Diagnostics\Service report.html";
        public string CertificateFile(DateTimeOffset when, string certificateId) => DefaultPath;
        public void SaveReport(string path, string html) => Saved.Add(path);
    }

    private sealed class WorkflowStore : IWorkflowStore
    {
        public WorkflowState? State { get; private set; }
        public WorkflowState? Load() => State;
        public void Save(WorkflowState state) => State = state;
    }

    private sealed class BenchStore : IBenchmarkStore
    {
        public BenchmarkState? State { get; private set; }
        public BenchmarkState? Load() => State;
        public void Save(BenchmarkState state) => State = state;
    }

    private sealed class Dialog(string? answer) : IFileSaveDialog
    {
        public List<(string Name, string? Folder)> Asked { get; } = [];
        public Task<string?> PickSavePathAsync(string suggestedName, string? defaultFolder, string filterDescription, string extension)
        {
            Asked.Add((suggestedName, defaultFolder));
            return Task.FromResult(answer);
        }
    }

    private (Sys Sys, Dialog Dialog) Setup(string? answer, bool remote)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        JSInterop.Setup<bool>("rpdSession.isRemoteDisplay").SetResult(remote);
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, []);
        var rem = new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("{}"))),
            new SessionContext(SessionMode.Local), settings: new FakeSystemSettings());
        var bench = new BenchmarkService(new BenchmarkRunner(new NoProbes(), resolve: (_, _) => Task.CompletedTask), new BenchStore());
        var sys = new Sys();
        var prefs = new PreferencesService(new MemoryPreferencesStore());
        var workflow = new WorkflowService(diag, store, rem, bench, sys, new WorkflowStore(), prefs: prefs, session: new SessionContext(SessionMode.Local));
        var dialog = new Dialog(answer);
        Services.AddSingleton(store);
        Services.AddSingleton(diag);
        Services.AddSingleton(new ChecksScreenState(diag, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices(BenchQa: new BenchQaRunner(diag, store), Preferences: prefs, Workflow: workflow, SaveDialog: dialog));
        return (sys, dialog);
    }

    [Fact]
    public async Task At_the_PC_Save_HTML_asks_where_and_writes_only_there()
    {
        var (sys, dialog) = Setup(@"D:\Customers\cert.html", remote: false);
        var cut = Render<BrandingCertificatePage>();
        Assert.Equal("Save HTML…", cut.Find("[data-testid='qa-save-html']").TextContent.Trim());

        await cut.Find("[data-testid='qa-save-html']").ClickAsync(new());

        var (name, folder) = Assert.Single(dialog.Asked);
        Assert.Equal(Path.GetFileName(DefaultPath), name);
        Assert.Equal(Path.GetDirectoryName(DefaultPath), folder);
        Assert.Equal([@"D:\Customers\cert.html"], sys.Saved);
        Assert.Contains(@"D:\Customers\cert.html", cut.Find("[data-testid='qa-saved-path']").TextContent);
        Assert.Empty(JSInterop.Invocations["rpdSession.saveAsFile"]);
    }

    [Fact]
    public async Task Cancelling_the_dialog_saves_nothing()
    {
        var (sys, dialog) = Setup(null, remote: false);
        var cut = Render<BrandingCertificatePage>();

        await cut.Find("[data-testid='qa-save-html']").ClickAsync(new());

        Assert.Single(dialog.Asked);
        Assert.Empty(sys.Saved);
        Assert.Empty(cut.FindAll("[data-testid='qa-saved-path']"));
        Assert.Empty(cut.FindAll(".notice-error"));
    }

    [Fact]
    public async Task A_remote_technician_gets_it_in_their_browser_and_no_dialog_opens_on_the_PC()
    {
        var (sys, dialog) = Setup(@"D:\never.html", remote: true);
        var cut = Render<BrandingCertificatePage>();

        await cut.Find("[data-testid='qa-save-html']").ClickAsync(new());

        Assert.Empty(dialog.Asked);
        Assert.Equal([DefaultPath], sys.Saved);
        var download = Assert.Single(JSInterop.Invocations["rpdSession.saveAsFile"]);
        Assert.Equal(Path.GetFileName(DefaultPath), download.Arguments[0]);
    }

    private sealed class NoProbes : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => new(false, 42, "Balanced");
        public Task<IdleSample?> SampleIdleAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<IdleSample?>(new(3, 45));
        public Task<double?> StartProgramAsync(BuiltInProgram p, CancellationToken ct) => Task.FromResult<double?>(120);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<double?>(12000);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }
}
