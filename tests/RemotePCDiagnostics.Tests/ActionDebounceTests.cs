using System.Reflection;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Preferences;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests;

public sealed class ActionDebounceTests : BunitContext
{
    private sealed class NoOpHold : IDisposable
    {
        public void Dispose() { }
    }

    private sealed class CountingBlockingServiceBackend(TaskCompletionSource<bool> enteredGate, TaskCompletionSource<bool> waitGate) : IServiceControlBackend
    {
        public int StopCalls;
        public ServiceState GetState(string name) => ServiceState.Running;
        public bool IsDriver(string name) => false;
        public IReadOnlyList<DependentService> GetRunningDependents(string name) => [];
        public void Start(string name) { }
        public void Stop(string name)
        {
            Interlocked.Increment(ref StopCalls);
            enteredGate.TrySetResult(true);
        }
        public async Task<bool> WaitForStateAsync(string name, ServiceState target, TimeSpan timeout, CancellationToken ct)
        {
            using var reg = ct.Register(() => waitGate.TrySetCanceled(ct));
            return await waitGate.Task.ConfigureAwait(false);
        }
    }

    private sealed class SlowSaveDialog(TaskCompletionSource<bool> enteredGate, TaskCompletionSource<string?> gate) : IFileSaveDialog
    {
        public int Calls;
        public Task<string?> PickSavePathAsync(string suggestedName, string? defaultFolder, string filterDescription, string extension)
        {
            Interlocked.Increment(ref Calls);
            enteredGate.TrySetResult(true);
            return gate.Task;
        }
    }

    private sealed class StubWorkflowSys : IWorkflowSystem
    {
        public List<string> Saved { get; } = [];
        public TimeSpan Uptime => TimeSpan.FromHours(2);
        public Task<bool> RegisterResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RemoveResumeAsync(CancellationToken ct) => Task.FromResult(true);
        public Task<bool> RestartAsync(TimeSpan delay, string message, CancellationToken ct) => Task.FromResult(true);
        public Task AbortRestartAsync(CancellationToken ct) => Task.CompletedTask;
        public RestartSignInStatus GetRestartSignIn() => new(false, true);
        public string ReportFile(DateTimeOffset when) => "/tmp/service-report.html";
        public string CertificateFile(DateTimeOffset when, string certificateId) => "/tmp/qa-cert.html";
        public void SaveReport(string path, string html) => Saved.Add(path);
    }

    private sealed class MemWorkflowStore : IWorkflowStore
    {
        public WorkflowState? State { get; private set; }
        public WorkflowState? Load() => State;
        public void Save(WorkflowState state) => State = state;
    }

    private sealed class MemBenchmarkStore : IBenchmarkStore
    {
        public BenchmarkState? State { get; private set; }
        public BenchmarkState? Load() => State;
        public void Save(BenchmarkState state) => State = state;
    }

    private sealed class NoProbes : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => new(false, 42, "Balanced");
        public Task<IdleSample?> SampleIdleAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<IdleSample?>(new(3, 45));
        public Task<double?> StartProgramAsync(BuiltInProgram p, CancellationToken ct) => Task.FromResult<double?>(120);
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan d, CancellationToken ct) => Task.FromResult<double?>(12000);
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => Task.FromResult<IReadOnlyList<WinEvent>>([]);
    }

    [Fact]
    public async Task ServiceActions_DoubleClickConfirm_ExecutesBackendOnlyOnce()
    {
        var enteredGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var waitGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var backend = new CountingBlockingServiceBackend(enteredGate, waitGate);
        var svcActions = new ServiceActionService(backend, new SessionContext(SessionMode.Remote), timeout: TimeSpan.FromSeconds(15));

        var cut = Render<ServiceActions>(p => p.Add(x => x.Actions, svcActions));
        var spooler = new ServiceInfo("Spooler", "Print Spooler", "RUNNING", "AUTO_START", "LocalSystem", "Spools print jobs");
        await cut.InvokeAsync(() => cut.Instance.Ask(spooler, ServiceAction.Stop));

        var runMethod = typeof(ServiceActions).GetMethod("Run", BindingFlags.Instance | BindingFlags.NonPublic)!;
        Task firstRun = Task.CompletedTask;
        Task secondRun = Task.CompletedTask;
        await cut.InvokeAsync(() =>
        {
            firstRun = (Task)runMethod.Invoke(cut.Instance, null)!;
            secondRun = (Task)runMethod.Invoke(cut.Instance, null)!;
        });

        await enteredGate.Task.WaitAsync(TimeSpan.FromSeconds(5));
        waitGate.TrySetResult(true);
        await Task.WhenAll(firstRun, secondRun);
        Assert.Equal(1, backend.StopCalls);
    }

    [Fact]
    public async Task UndoAllPanel_DoubleClickUndoAll_RunsRollbackOnlyOnce()
    {
        var enteredGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var waitGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var backend = new CountingBlockingServiceBackend(enteredGate, waitGate);
        var commands = new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("")));

        var journal = new MemoryChangeJournal();
        journal.Add(ChangeRecord.New(
            ChangeKind.ServiceRunning,
            "Spooler",
            "Stopped",
            "Started Print Spooler",
            "tech"));

        var session = new SessionContext(SessionMode.Remote);
        var undo = new UndoService(journal, commands, services: backend) { UpdateLock = new(() => new NoOpHold()) };
        Services.AddSingleton<IChangeJournal>(journal);
        Services.AddSingleton(undo);
        Services.AddSingleton<ISessionContext>(session);
        Services.AddSingleton(new AppServices());

        var cut = Render<UndoAllPanel>();
        await cut.Find("[data-testid='undo-all']").ClickAsync(new());

        var undoAllMethod = typeof(UndoAllPanel).GetMethod("UndoAll", BindingFlags.Instance | BindingFlags.NonPublic)!;
        Task t1 = Task.CompletedTask;
        Task t2 = Task.CompletedTask;
        await cut.InvokeAsync(() =>
        {
            t1 = (Task)undoAllMethod.Invoke(cut.Instance, null)!;
            t2 = (Task)undoAllMethod.Invoke(cut.Instance, null)!;
        });

        await enteredGate.Task.WaitAsync(TimeSpan.FromSeconds(5));
        waitGate.TrySetResult(true);
        await Task.WhenAll(t1, t2);
        Assert.Equal(1, backend.StopCalls);
    }

    [Fact]
    public async Task BrandingCertificatePage_DoubleClickSaveHtml_OpensDialogOnlyOnce()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        JSInterop.Setup<bool>("rpdSession.isRemoteDisplay").SetResult(false);

        var enteredGate = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var dialogGate = new TaskCompletionSource<string?>(TaskCreationOptions.RunContinuationsAsynchronously);
        var dialog = new SlowSaveDialog(enteredGate, dialogGate);
        var sys = new StubWorkflowSys();
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, []);
        var rem = new RemediationService(new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("{}"))),
            new SessionContext(SessionMode.Local), settings: new FakeSystemSettings()) { UpdateLock = new(() => new NoOpHold()) };
        var bench = new BenchmarkService(new BenchmarkRunner(new NoProbes(), resolve: (_, _) => Task.CompletedTask), new MemBenchmarkStore());
        var prefs = new PreferencesService(new MemoryPreferencesStore());
        var workflow = new WorkflowService(diag, store, rem, bench, sys, new MemWorkflowStore(), prefs: prefs, session: new SessionContext(SessionMode.Local));

        Services.AddSingleton(store);
        Services.AddSingleton(diag);
        Services.AddSingleton(new ChecksScreenState(diag, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices(BenchQa: new BenchQaRunner(diag, store), Preferences: prefs, Workflow: workflow, SaveDialog: dialog));

        var cut = Render<BrandingCertificatePage>();
        var saveMethod = typeof(BrandingCertificatePage).GetMethod("SaveCertificate", BindingFlags.Instance | BindingFlags.NonPublic)!;

        Task t1 = Task.CompletedTask;
        Task t2 = Task.CompletedTask;
        await cut.InvokeAsync(() =>
        {
            t1 = (Task)saveMethod.Invoke(cut.Instance, null)!;
            t2 = (Task)saveMethod.Invoke(cut.Instance, null)!;
        });

        await enteredGate.Task.WaitAsync(TimeSpan.FromSeconds(5));
        dialogGate.TrySetResult("/tmp/saved-cert.html");
        await Task.WhenAll(t1, t2);

        Assert.Equal(1, dialog.Calls);
        Assert.Single(sys.Saved);
    }

    [Fact]
    public async Task RemediationActions_LocalOpenSettings_DebouncesDuplicateTarget_AllowsDifferentTarget()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        JSInterop.Setup<bool>("rpdSession.isRemoteDisplay").SetResult(false);

        var opened = new List<string>();
        var firstDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondDone = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var rem = new RemediationService(
            new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("{}"))),
            new SessionContext(SessionMode.Local),
            settings: new FakeSystemSettings(),
            openUri: uri => { lock (opened) opened.Add(uri); }) { UpdateLock = new(() => new NoOpHold()) };

        rem.ActionCompleted += rec =>
        {
            if (rec.Target.Contains("Taskbar", StringComparison.OrdinalIgnoreCase) || rec.Target.Contains("taskbar", StringComparison.OrdinalIgnoreCase))
                firstDone.TrySetResult(true);
            else if (rec.Target.Contains("Colors", StringComparison.OrdinalIgnoreCase) || rec.Target.Contains("colors", StringComparison.OrdinalIgnoreCase))
                secondDone.TrySetResult(true);
        };

        var cut = Render<RemediationActions>(p => p
            .Add(x => x.Actions, rem)
            .Add(x => x.Origin, ModuleSlugs.ResourceHogs));

        var taskbarSettings = new AreaAction(RemediationKind.OpenSettings, "Open Taskbar Settings", Target: "ms-settings:taskbar");
        var colorsSettings = new AreaAction(RemediationKind.OpenSettings, "Open Colors Settings", Target: "ms-settings:personalization-colors");

        await cut.InvokeAsync(() =>
        {
            cut.Instance.Ask(taskbarSettings);
            cut.Instance.Ask(taskbarSettings);
        });

        await firstDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
        lock (opened) Assert.Equal(["ms-settings:taskbar"], opened);

        await cut.InvokeAsync(() => cut.Instance.Ask(colorsSettings));
        await secondDone.Task.WaitAsync(TimeSpan.FromSeconds(5));
        lock (opened) Assert.Equal(["ms-settings:taskbar", "ms-settings:personalization-colors"], opened);
    }
}
