using Microsoft.AspNetCore.Components;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Stress;

namespace RemotePCDiagnostics.UI.Shared;

/// <summary>
/// Base for a module's own details UI (<see cref="ModuleDescriptor.DetailsComponent"/>). The shell (the module page or the Checks and
/// Stress tests lists) passes the module in, so a details component never looks modules up by type.
/// </summary>
public abstract class ModuleDetailsBase : StoreAwareComponent
{
    /// <summary>Cascading parameter name indicating the host page (Stress tests) owns the Run &amp; Cancel buttons.</summary>
    public const string HostManagesRunActionsName = "HostManagesRunActions";

    /// <summary>The module this UI shows.</summary>
    [Parameter] public IDiagnosticModule? DiagnosticModule { get; set; }

    /// <summary>True when hosted inside the Stress tests page, where the top toolbar owns "Run this test" and the banner owns "Cancel".
    /// Derived test pages and <see cref="StressTestShell{TReport}"/> automatically hide their own duplicate Start/Stop buttons.</summary>
    [CascadingParameter(Name = HostManagesRunActionsName)] public bool HostManagesRunActions { get; set; }

    /// <summary>The app's services, for one a page may use when the app has it (<c>GetService</c>), such as the history store. A page
    /// that renders in the app from results only (resultOnlyUi) uses these instead of injecting its own.</summary>
    [Inject] protected IServiceProvider Services { get; set; } = default!;

    /// <summary>The module's latest result.</summary>
    protected DiagnosticResult? LatestResult => DiagnosticModule is { } m ? Store.Get(m.Name) : null;

    /// <summary>Runs the module through <see cref="DiagnosticsService"/> (no-op when no module was passed).</summary>
    protected Task RunModuleAsync() => DiagnosticModule is { } m ? Diagnostics.RunAsync(m.Name) : Task.CompletedTask;
}

/// <summary>One selectable hardware instance (GPU, NPU, or Drive) shown in <see cref="HardwareInstancePicker"/> when 2+ devices exist.</summary>
public sealed record HardwareInstanceOption(
    string Key,
    string Label,
    DiagnosticStatus Status = DiagnosticStatus.NotRun,
    string? Badge = null);

/// <summary>What <see cref="StressTestShell{TReport}"/> reads from its page: the test's result and state, its run length, and Start/Stop.</summary>
public interface IStressTestPage
{
    /// <summary>The test's latest result (not run before its first run).</summary>
    DiagnosticResult Result { get; }
    /// <summary>Something else keeps this test from starting now (another stress test or the stress run): its choices and Start are locked.</summary>
    bool IsBlocked { get; }
    /// <summary>Stop shows in place of Start: this test runs, or a stress run that includes it does.</summary>
    bool ShowStop { get; }
    /// <summary>Start can be pressed once nothing else runs (false: the test has nothing to test, such as no drive).</summary>
    bool CanStart { get; }
    /// <summary>True when the hosting Stress tests page owns Run/Cancel, so the shell hides its own Start/Stop button.</summary>
    bool HostManagesRunActions => false;
    /// <summary>How long the next run takes.</summary>
    TimeSpan Duration { get; }
    /// <summary>The Progress card while the test runs (null before its first report).</summary>
    LiveProgress? Progress { get; }
    /// <summary>Live and post-run temperature/fan series for charting, or null when unsupported.</summary>
    StressThermalSeries? ThermalSeries => null;
    /// <summary>Hardware instances when this test targets 2+ devices (empty or 1 hides the picker).</summary>
    IReadOnlyList<HardwareInstanceOption> Instances => [];
    /// <summary>Currently selected hardware instance key when <see cref="Instances"/> has 2+ items.</summary>
    string? SelectedInstanceKey => null;
    void SelectInstance(string key) { }
    void SetDuration(TimeSpan duration);
    void Start();
    void Stop();
}

/// <summary>Shared lifecycle, run length, and Start/Stop for the stress test pages. Their look is <see cref="StressTestShell{TReport}"/>;
/// starting, stopping, progress and timing are the <see cref="Runner"/>'s (<see cref="StressTestRunner{TProgress, TReport}"/>), so every
/// stress test follows the same rules.</summary>
public abstract class StressPageBase<TModule, TProgress, TReport> : ModuleDetailsBase, IStressTestPage
    where TModule : StressModuleBase<TProgress, TReport>
    where TProgress : class
    where TReport : class
{
    private string? _localInstanceKey;
    private ChecksScreenState? _subscribedScreen;

    protected TModule? Module => DiagnosticModule as TModule;
    protected ChecksScreenState? Screen => Services.GetService(typeof(ChecksScreenState)) as ChecksScreenState;
    /// <summary>Starts, stops and times this page's test; null when no module was passed.</summary>
    protected StressTestRunner<TProgress, TReport>? Runner { get; private set; }
    protected TimeSpan _duration = TimeSpan.FromMinutes(1);

    /// <summary>The module's overall (non-instance-filtered) result.</summary>
    protected DiagnosticResult RawResult => Runner?.Result ?? Store.Get(DiagnosticModule?.Name ?? "");

    /// <summary>The test's latest result (or the selected hardware instance's result when 2+ instances exist and the test is idle).</summary>
    protected virtual DiagnosticResult Result
    {
        get
        {
            var raw = RawResult;
            if (raw.Status == DiagnosticStatus.Running || Runner?.IsRunning == true) return raw;
            if (Module is { } m && m is IPerDeviceModule && Instances is { Count: > 1 } && SelectedInstanceKey is { } key)
                return FindInstanceResult(m.Name, key);
            return raw;
        }
    }

    protected bool Running => Runner?.IsRunning ?? RawResult.Status == DiagnosticStatus.Running;
    /// <summary>Another stress test or the stress run is going.</summary>
    protected bool OtherBusy => Runner?.IsOtherBusy ?? (Diagnostics.IsAnyStressRunning && !Running);
    /// <summary>The page's choices can't change now: this test or another one runs.</summary>
    protected bool Locked => Running || OtherBusy;
    /// <summary>The last run's report (for a test that runs once per device, the selected device's report).</summary>
    protected virtual TReport? Report => Result.Payload is TReport direct ? direct : Result.Report() as TReport;
    /// <summary>The current run's live readings (null when it isn't running or before its first report).</summary>
    protected TProgress? Progress => Runner?.Progress;
    /// <summary>Whether Start can be pressed once nothing else runs.</summary>
    protected virtual bool CanStart => Module is not null;

    /// <summary>Hardware instances for this test (automatically populated for <see cref="IPerDeviceModule"/>; derived pages may override).</summary>
    protected virtual IReadOnlyList<HardwareInstanceOption> Instances
    {
        get
        {
            if (Module is not { } m || m is not IPerDeviceModule) return [];
            var list = Diagnostics.InstancesOf(m);
            if (list.Count <= 1) return [];
            return list.Select(i => new HardwareInstanceOption(
                i.Key,
                i.Label,
                FindInstanceResult(m.Name, i.Key).Status,
                i.IncludeInBatch ? null : "External")).ToList();
        }
    }

    protected virtual string? SelectedInstanceKey
    {
        get
        {
            var items = Instances;
            if (items.Count <= 1) return null;
            var screenKey = Module is { } m ? Screen?.SelectedInstance(m.Name) : null;
            if (screenKey is not null && items.Any(i => string.Equals(i.Key, screenKey, StringComparison.OrdinalIgnoreCase)))
                return screenKey;
            if (_localInstanceKey is not null && items.Any(i => string.Equals(i.Key, _localInstanceKey, StringComparison.OrdinalIgnoreCase)))
                return _localInstanceKey;
            return items[0].Key;
        }
    }

    protected virtual void SelectInstance(string key)
    {
        _localInstanceKey = key;
        if (Module is { } m) Screen?.SetSelectedInstance(m.Name, key);
        StateHasChanged();
    }

    protected DiagnosticResult FindInstanceResult(string moduleName, string instanceKey)
    {
        if (Store.GetInstance(moduleName, instanceKey) is { } stored) return stored;
        if (Store.Get(moduleName).Payload is InstanceResults ir
            && ir.Results.FirstOrDefault(r => string.Equals(r.InstanceKey, instanceKey, StringComparison.OrdinalIgnoreCase)) is { } fromPayload)
            return fromPayload;
        return DiagnosticResult.NotRun(moduleName);
    }

    DiagnosticResult IStressTestPage.Result => Result;
    bool IStressTestPage.IsBlocked => OtherBusy;
    bool IStressTestPage.ShowStop => Runner?.CanStop ?? (Running || Diagnostics.IsStressSuiteRunning);
    bool IStressTestPage.CanStart => CanStart;
    bool IStressTestPage.HostManagesRunActions => HostManagesRunActions;
    TimeSpan IStressTestPage.Duration => _duration;
    LiveProgress? IStressTestPage.Progress => Runner?.LiveProgress;
    StressThermalSeries? IStressTestPage.ThermalSeries => Running
        ? Module?.ThermalSeries
        : (Report as IThermalSeriesReport)?.ThermalSeries ?? (Instances.Count <= 1 && Result.Status != DiagnosticStatus.NotRun ? Module?.ThermalSeries : null);
    IReadOnlyList<HardwareInstanceOption> IStressTestPage.Instances => Instances;
    string? IStressTestPage.SelectedInstanceKey => SelectedInstanceKey;
    void IStressTestPage.SelectInstance(string key) => SelectInstance(key);
    void IStressTestPage.SetDuration(TimeSpan duration)
    {
        _duration = duration;
        if (Module is { } m) ApplyToModule(m);
    }
    void IStressTestPage.Start() => Start();
    void IStressTestPage.Stop() => Stop();

    protected override void OnInitialized()
    {
        base.OnInitialized();
        Store.InstanceChanged += OnInstanceChanged;
        if (Screen is { } sc)
        {
            _subscribedScreen = sc;
            sc.Changed += OnScreenChanged;
        }
        if (Module is { } m)
        {
            SyncFromModule(m);
            Runner = new StressTestRunner<TProgress, TReport>(Diagnostics, Store, m);
            Runner.SuiteFinished += OnSuiteFinished;
            Runner.Changed += OnRunnerChanged;
        }
        else Diagnostics.StressSuiteProgressChanged += OnSuiteWithoutModule;
    }

    protected virtual void SyncFromModule(TModule m) => _duration = m.Duration;
    protected virtual void ApplyToModule(TModule m) => m.Duration = _duration;

    private void OnSuiteFinished(object? s, EventArgs e)
    {
        if (Module is { } m) SyncFromModule(m);
    }

    private void OnInstanceChanged(object? s, DiagnosticResult e)
    {
        if (DiagnosticModule is { } m && string.Equals(e.ModuleName, m.Name, StringComparison.OrdinalIgnoreCase))
            _ = InvokeAsync(StateHasChanged);
    }

    private void OnScreenChanged() => _ = InvokeAsync(StateHasChanged);
    private void OnRunnerChanged(object? s, EventArgs e) => _ = InvokeAsync(StateHasChanged);
    private void OnSuiteWithoutModule(object? s, StressSuiteProgress p) => _ = InvokeAsync(StateHasChanged);

    protected void Start()
    {
        if (Module is not { } m || !CanStart) return;
        if (m is IPerDeviceModule && Instances.Count > 1 && SelectedInstanceKey is { } key)
        {
            ApplyToModule(m);
            _ = Diagnostics.RunInstanceAsync(m.Name, key);
            return;
        }
        Runner?.Start(() => ApplyToModule(m));
    }

    protected void Stop()
    {
        if (Runner is { } r) r.Stop();
        else if (Diagnostics.IsStressSuiteRunning) Diagnostics.CancelStressSuite();
    }

    protected static string Clock(TimeSpan t) => LiveProgress.Clock(t);

    public override void Dispose()
    {
        Store.InstanceChanged -= OnInstanceChanged;
        if (_subscribedScreen is { } sc)
        {
            sc.Changed -= OnScreenChanged;
            _subscribedScreen = null;
        }
        if (Runner is { } r)
        {
            r.SuiteFinished -= OnSuiteFinished;
            r.Changed -= OnRunnerChanged;
            r.Dispose();
        }
        Diagnostics.StressSuiteProgressChanged -= OnSuiteWithoutModule;
        base.Dispose();
    }
}

/// <summary>Shared device list management, device dropdown renderer, and level formatting for the audio test pages.</summary>
public abstract class AudioPageBase<TModule> : ModuleDetailsBase
    where TModule : class, IAudioTestModule
{
    protected IReadOnlyList<AudioDevice> _outputs = [], _inputs = [];

    protected override void OnInitialized()
    {
        base.OnInitialized();
        if (DiagnosticModule is TModule m) LoadDevices(m);
    }

    protected void LoadDevices(TModule m)
    {
        _outputs = m.Devices(AudioFlow.Output);
        _inputs = m.Devices(AudioFlow.Input);
    }

    protected void Start(TModule m)
    {
        if (Diagnostics.IsStressSuiteRunning) return;
        _ = Diagnostics.RunAsync(m.Name);
    }

    protected static string? Id(ChangeEventArgs e) => e.Value?.ToString() is { Length: > 0 } v ? v : null;

    protected static RenderFragment DeviceOptions(IReadOnlyList<AudioDevice> devices, string? selected) => builder =>
    {
        if (devices.Count == 0)
        {
            builder.OpenElement(0, "option");
            builder.AddAttribute(1, "value", "");
            builder.AddContent(2, "None found");
            builder.CloseElement();
        }
        else
        {
            builder.OpenElement(3, "option");
            builder.AddAttribute(4, "value", "");
            builder.AddAttribute(5, "selected", selected is null);
            builder.AddContent(6, RemotePCDiagnostics.Core.Localization.OsTerminology.Adapt("Windows default"));
            builder.CloseElement();
            foreach (var d in devices)
            {
                builder.OpenElement(7, "option");
                builder.AddAttribute(8, "value", d.Id);
                builder.AddAttribute(9, "selected", d.Id == selected);
                builder.AddContent(10, d.Label);
                builder.CloseElement();
            }
        }
    };

    protected static string Db(double v) => v <= AudioMath.SilenceDbfs ? "silent" : $"{v:0.0} dBFS";
}

