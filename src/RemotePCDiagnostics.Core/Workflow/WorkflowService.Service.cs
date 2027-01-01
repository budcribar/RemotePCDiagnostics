using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.TestPlan;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>
/// A service on the Service page: check the PC with one of the shop's configurations, fix what was found, check the same tests again and
/// write the reports. The fixing, restarts and benchmarks are the workflow's own; this part runs the tests and compares them.
/// </summary>
public sealed partial class WorkflowService
{
    /// <summary>This PC's test settings: during a check they follow the service's ticks instead.</summary>
    public Checks.TestSettingsService? Tests { get; init; }
    public PhysicalBenchQaService? PhysicalQa { get; init; }

    /// <summary>Runs these tests (<see cref="BenchQaRunner.RunForServiceAsync"/>); false when it was stopped. Set once the runner exists, as it needs this service.</summary>
    public Func<IReadOnlyCollection<string>, StressLength, CancellationToken, Task<bool>>? RunTests { get; set; }

    /// <summary>The test being run again from the list of problems, or null.</summary>
    public string? Retesting { get; private set; }

    /// <summary>True when this PC has what the test needs, so a service can offer it.</summary>
    public bool CanTest(TestInfo test) =>
        test.Id == TestCatalog.Benchmark ? Tests is not null || bench.Settings.Enabled.Count > 0 : test.Modules.Any(diag.CanRun);

    /// <summary>Both passes of a service measure the service's benchmark tests, whatever was ticked on the Benchmark page since.</summary>
    private async Task UseServiceBenchmarkTestsAsync(CancellationToken ct)
    {
        if (State.Service?.BenchmarkTests is { } tests) await bench.UseTestsAsync(tests, ct).ConfigureAwait(false);
        // Only the after pass has one: the build is measured where it runs from now on.
        if (State.NewDevDrive is { } drive && Directory.Exists(drive)) bench.UpdateSettings(s => s with { BuildWorkRoot = drive });
    }

    /// <summary>Times the PC's DNS servers against the public ones; null when there is nothing to compare. Not set: no DNS fix is offered.</summary>
    public Func<CancellationToken, Task<BenchmarkDns?>>? CompareDns { get; init; }

    /// <summary>What the first check's benchmark says can be fixed. Kept while the review is open, so testing one thing again keeps it.</summary>
    private DiagnosticResult? _benchmarkFixes;

    /// <summary>Null when this service didn't measure the benchmark: its fixes are only offered with its numbers.</summary>
    private async Task<DiagnosticResult?> FindBenchmarkFixesAsync(CancellationToken ct)
    {
        if (!MeasuredInFirstCheck || bench.Before is not { } run) return null;
        BenchmarkDns? dns = null;
        if (run.Get(BenchmarkKind.DnsLookup)?.Median is not null && CompareDns is { } compare)
        {
            try { dns = await compare(ct).ConfigureAwait(false); }
            catch (Exception ex) when (ex is not OperationCanceledException) { LogWarn("DNS comparison failed: " + ex.Message); }
        }
        return BenchmarkFixes.Find(run, bench.GetImprovementContext(), dns, bench.DevDrivePrecheck is { Eligible: true });
    }

    /// <summary>Review with nothing ticked: a service goes straight to its reports.</summary>
    private bool NothingToFix => State is { Service: not null, Approved.Count: 0 };

    /// <summary>The clean-up suggestions of the scans among <paramref name="modules"/>: a scan that isn't part of the run offers no fixes.</summary>
    private List<MemorySuggestion> SuggestionsOf(IReadOnlyList<IDiagnosticModule> modules) =>
        modules.OfType<CleanupScanModule>().Where(m => State.Service is not null || !diag.IsTurnedOff(m.Name)).SelectMany(m => m.Suggestions).ToList();

    /// <summary>The service only measures the speed: without a fix to offer it goes from the first step to the report.</summary>
    public bool OnlyMeasures => State.Service is { Benchmark: true, Tests.Count: 1 };

    /// <summary>This service's first check already measured the benchmark.</summary>
    private bool MeasuredInFirstCheck => State.Service is { } plan && CanReuseBeforeBenchmark && MeasuredFor(plan);

    private List<IDiagnosticModule> ServiceModules(IEnumerable<string> testIds)
    {
        var names = testIds.Where(id => id != TestCatalog.Benchmark).Select(TestCatalog.Find).OfType<TestInfo>().SelectMany(t => t.Modules).ToList();
        return names.Where(diag.CanRun).Select(n => diag.Modules.First(m => string.Equals(m.Name, n, StringComparison.OrdinalIgnoreCase))).ToList();
    }

    /// <summary>Starts a service with its first check. No-op while one is checking or running.</summary>
    public Task StartServiceAsync(ServicePlan plan, CancellationToken ct = default)
    {
        if (Busy || State.IsRunning || State.Stage == WorkflowStage.Checking) return Task.CompletedTask;
        _qaDrafts?.Clear(); // rows of an earlier PC visit don't belong on this service's certificate
        var tests = TestCatalog.Normalize(plan.Tests).Where(id => CanTest(TestCatalog.Find(id)!)).ToList();
        return RunChecksAsync(plan with { Tests = tests, StartedUtc = Clock.GetUtcNow(), Earlier = Finished(), EarlierBenchmarkUtc = bench.Before?.TimeUtc, First = [], FirstFinishedUtc = null, FirstReportPath = null, Last = [], CertificatePath = null },
            forceRerun: true, ct);
    }

    private async Task RunServiceTestsAsync(ServicePlan plan, IReadOnlyList<string> testIds, CancellationToken ct)
    {
        var tests = testIds.ToList();
        if (tests.Count == 0 || RunTests is not { } run) return;
        var measures = tests.Contains(TestCatalog.Benchmark, StringComparer.OrdinalIgnoreCase);
        if (measures)
            await UseServiceBenchmarkTestsAsync(ct).ConfigureAwait(false);
        void OnResult(object? sender, DiagnosticResult r)
        {
            UpdateCheckItem(r.ModuleName, item => item with { Status = r.Status, Message = r.Message });
            Counted();
        }
        void Counted()
        {
            if (State.Stage == WorkflowStage.Checking)
                Status = Localization.CoreText.L("Workflow.RunningProgress", CompletedChecksCount, TotalChecksCount);
            Raise();
        }
        void OnProgress(object? sender, (string ModuleName, CheckProgress? Progress) e)
        {
            if (e.Progress is not { } p) return;
            UpdateCheckItem(e.ModuleName, item => item with { Message = p.Message, Step = p.Step, Total = p.Total });
            Raise();
        }
        void OnBenchmark()
        {
            if (bench.Running is null) return;
            UpdateCheckItem(TestCatalog.Benchmark, item => item with { Status = DiagnosticStatus.Running, Message = bench.Progress ?? Localization.CoreText.L("Status.Running") });
            Raise();
        }
        void OnBenchmarkDone(BenchmarkRun run)
        {
            var ok = run.Measurements.Any(m => m.Median is not null);
            UpdateCheckItem(TestCatalog.Benchmark, item => item with { Status = ok ? DiagnosticStatus.Ok : DiagnosticStatus.Warning, Message = "" });
            Counted();
        }
        Tests?.UseForService(plan.Tests);
        Counted();
        if (measures)
        {
            bench.Changed += OnBenchmark;
            bench.PassFinished += OnBenchmarkDone;
        }
        results.Changed += OnResult;
        diag.ProgressChanged += OnProgress;
        try
        {
            if (!await run(tests, plan.StressLength, ct).ConfigureAwait(false)) throw new OperationCanceledException(ct);
        }
        finally
        {
            diag.ProgressChanged -= OnProgress;
            results.Changed -= OnResult;
            bench.Changed -= OnBenchmark;
            bench.PassFinished -= OnBenchmarkDone;
            Tests?.UseForService(null);
        }
        ct.ThrowIfCancellationRequested();
    }

    /// <summary>The service's tests as their latest results stand; tests that can't run here or haven't run are left out.</summary>
    private List<ServiceTest> Results(ServicePlan plan) => ServiceModules(plan.Tests)
        .Select(m => (Module: m, Result: results.Get(m.Name)))
        .Where(x => RanFor(plan, x.Result) && x.Result.Status is DiagnosticStatus.Ok or DiagnosticStatus.Warning or DiagnosticStatus.Error && !Checks.CheckEnableRules.IsTurnedOff(x.Result))
        .Select(x => new ServiceTest(TestCatalog.ForModule(x.Module.Name)!.Id, diag.Catalog.DisplayName(x.Module.Name), x.Result.Status, x.Result.Message)).ToList();

    private Dictionary<string, DateTimeOffset> Finished() => results.Snapshot.Values
        .Where(r => r.InstanceKey is null && r.Status is not (DiagnosticStatus.NotRun or DiagnosticStatus.Running)).DistinctBy(r => r.ModuleName).ToDictionary(r => r.ModuleName, r => r.Timestamp);

    /// <summary>The latest results are kept across runs; one the PC had before the service started isn't about it.</summary>
    private static bool RanFor(ServicePlan plan, DiagnosticResult r) => !plan.Earlier.TryGetValue(r.ModuleName, out var before) || before != r.Timestamp;

    /// <summary>The before pass was taken for this service, not for an earlier one.</summary>
    private bool MeasuredFor(ServicePlan plan) => plan.Benchmark && Speed.Before is { } b && b.TimeUtc != plan.EarlierBenchmarkUtc;

    /// <summary>The service's tests without the ones that only have a result from before it (skipped this time, or stopped before they ran).</summary>
    private IEnumerable<TestInfo> TestsOf(ServicePlan plan) => plan.Tests.Select(TestCatalog.Find).OfType<TestInfo>()
        .Where(t => t.Modules.Select(results.Get).Where(r => r.Status != DiagnosticStatus.NotRun).ToList() is not { Count: > 0 } ran || ran.Any(r => RanFor(plan, r)));

    /// <summary>The speed measured for the open review: null when its service doesn't measure it, whatever was measured before.</summary>
    public BenchmarkRun? ReviewBenchmark => State.Service is not { } plan || MeasuredFor(plan) ? Speed.Before : null;

    /// <summary>The service's tests as they stand now; empty without a service.</summary>
    public IReadOnlyList<ServiceTest> CurrentResults => State.Service is { } plan ? _whileRetesting ?? Results(plan) : [];

    /// <summary>The results as they were when a test was started again: it stays in the list, with its Cancel button, while it runs.</summary>
    private IReadOnlyList<ServiceTest>? _whileRetesting;

    /// <summary>What the service changed on the PC and is still in place.</summary>
    internal static IReadOnlyList<string> AppliedFixes(WorkflowState s) => s.Outcomes
        .Where(o => o.Success && !o.Skipped && !(o.Changes is { Count: > 0 } c && c.All(x => x.UndoneUtc is not null)))
        .Select(o => o.Title).Distinct().ToList();

    private void SaveFirstCheck()
    {
        if (State.Service is not { } plan) return;
        var path = SaveHardwareQaCertificate(physicalQa: PhysicalQa?.Current, stage: HardwareQaStage.Intake);
        Save(s => s with { Service = plan with { First = Results(plan), FirstFinishedUtc = Clock.GetUtcNow(), FirstReportPath = path } });
    }

    private void SaveLastCheck()
    {
        if (State.Service is not { } plan) return;
        var path = plan.MakeCertificate ? SaveHardwareQaCertificate(physicalQa: PhysicalQa?.Current, stage: HardwareQaStage.Final) : null;
        Save(s => s with { Service = plan with { Last = Results(plan), CertificatePath = path } });
    }

    /// <summary>
    /// What <see cref="MakeCertificate"/> would put on the certificate now: how many tests have a result on it, and how many of the
    /// service's tests would be left out because they have none. Null without a finished service.
    /// </summary>
    public (int Shown, int LeftOut)? CertificateContents()
    {
        if (State is not { Stage: WorkflowStage.Done, Service: { } plan }) return null;
        var shown = CaptureHardwareQa(DateTimeOffset.Now, null, PhysicalQa?.Current, HardwareQaStage.Final, null, forService: true).Items
            .Where(HardwareQaSnapshot.ShouldShowOnReport).Select(i => i.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
        var chosen = plan.Tests.Select(TestCatalog.Find).OfType<TestInfo>().Select(TestCatalog.EffectiveCertItemId).Distinct(StringComparer.OrdinalIgnoreCase);
        return (shown.Count, chosen.Count(id => !shown.Contains(id)));
    }

    /// <summary>Makes the QA certificate of a finished service from the results it has; nothing runs again. False when it couldn't be saved.</summary>
    public bool MakeCertificate()
    {
        if (State is not { Stage: WorkflowStage.Done, Service: { } plan }) return false;
        if (plan.CertificatePath is not null) return true;
        if (SaveHardwareQaCertificate(physicalQa: PhysicalQa?.Current, stage: HardwareQaStage.Final) is not { } path) return false;
        Save(s => s.Service is { } now ? s with { Service = now with { CertificatePath = path } } : s);
        return true;
    }

    /// <summary>Runs one test again from the list of problems (the person changed something) and updates the list. Their ticks stay.</summary>
    public async Task RetestAsync(string testId, CancellationToken ct = default)
    {
        if (State is not { Stage: WorkflowStage.Review, Service: { } plan } || !plan.Has(testId)) return;
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        lock (_gate)
        {
            if (_workflowBusy || _changeQueueBusy) return;
            _workflowBusy = true;
        }
        _cts = cts;
        _whileRetesting = Results(plan);
        var before = ServiceModules([testId]).Select(m => results.Get(m.Name)).ToList();
        Retesting = testId;
        Raise();
        try
        {
            await RunServiceTestsAsync(plan, [testId], cts.Token).ConfigureAwait(false);
            var modules = ServiceModules(plan.Tests);
            _benchmarkFixes ??= await FindBenchmarkFixesAsync(cts.Token).ConfigureAwait(false); // the app was started again since
            SaveReview(SuggestionsOf(modules), plan, modules.Select(m => m.Name).ToHashSet(StringComparer.OrdinalIgnoreCase));
        }
        catch (OperationCanceledException)
        {
            Log("test again cancelled");
            // Stopped, so it says nothing new: what it found before still stands.
            foreach (var r in before.Where(r => r.Status != DiagnosticStatus.NotRun)) results.SetWithoutHistory(r);
        }
        catch (Exception ex) { LogWarn("test again failed: " + ex); }
        finally
        {
            if (ReferenceEquals(_cts, cts)) _cts = null;
            Retesting = null;
            _whileRetesting = null;
            lock (_gate) _workflowBusy = false;
            Raise();
        }
    }

    /// <summary>Stops <see cref="RetestAsync"/>; the review stays.</summary>
    public void StopRetest() { if (Retesting is not null) try { _cts?.Cancel(); } catch (ObjectDisposedException) { } }

    /// <summary>
    /// After the fixes: the service's tests once more, so the reports show before and after. Left out are hands-on tests (nobody may be at
    /// the PC), tests that passed and that the shop doesn't want repeated, and a Windows scan that just confirmed a repair.
    /// </summary>
    private async Task CheckServiceAgainAsync(CancellationToken ct)
    {
        if (State.Service is not { } plan) return;
        var skip = ShopQaDefaults.From(Tests?.Settings).SkipPassing;
        var confirmed = State.RepairFindings.Any(f => f.AfterRestart);
        var again = plan.Tests.Where(id => id != TestCatalog.Benchmark && TestCatalog.Find(id) is { } t
            && !BenchQaRunner.GuidedItemIds.Contains(TestCatalog.EffectiveCertItemId(t), StringComparer.OrdinalIgnoreCase)
            && !(confirmed && id == TestCatalog.WindowsIntegrity)
            && !(ShopQaDefaults.ShouldSkipWhenPassing(TestCatalog.EffectiveCertItemId(t), skip) && plan.First.Any(f => f.Id == id && f.Status == DiagnosticStatus.Ok))).ToList();
        lock (_gate)
        {
            _checkItems.Clear();
            foreach (var m in ServiceModules(again)) _checkItems.Add(new(m.Name, m.DisplayName, DiagnosticStatus.NotRun, Localization.CoreText.L("Workflow.Waiting")));
            _checkItemsSnapshot = [.. _checkItems];
        }
        Note(Localization.CoreText.L("Service.CheckingAgain"));
        await RunServiceTestsAsync(plan, again, ct).ConfigureAwait(false);
    }
}
