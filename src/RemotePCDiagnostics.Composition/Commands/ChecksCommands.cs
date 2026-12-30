using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Checks;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// The app's side of <see cref="IChecksCommands"/>: the same services the Checks page uses (ChecksScreenState for group runs, the result
/// store, TestSettingsService for on/off), so a run started here shows on the page exactly as if the person had pressed the button, and
/// the reverse. Every method is safe to call from any thread.
/// </summary>
public sealed class ChecksCommands(
    DiagnosticsService diagnostics,
    ResultStore store,
    ChecksScreenState screen,
    TestSettingsService? checkSettings,
    Func<AreaReport?, AreaReport?>? offerableFixes = null,
    Func<string>? activityJson = null,
    RecordChecksRun? recorder = null,
    Func<string?>? busyReason = null) : IChecksCommands
{
    public Task<ChecksList> ListAsync(ListChecksRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(new ChecksList(Choices(), ActiveProfiles(), Presets(), Rows()));

    /// <summary>The shop's presets on this PC, as "profiles": each with the checks it ticks (Admin's run_checks profile= and set_enabled_checks profiles=).</summary>
    private List<CheckProfileInfo> Presets() => (checkSettings?.Settings.Plan.Presets ?? TestPlan.BuiltInPresets.All)
        .Select(p => new CheckProfileInfo(p.Id, p.Name, PresetChecks(p))).ToList();

    private static List<string> PresetChecks(TestPlan.TestPreset preset) => preset.Tests
        .Select(TestPlan.TestCatalog.Find).OfType<TestPlan.TestInfo>()
        .Where(t => t.Place == TestPlan.TestPlace.Checks).SelectMany(t => t.Modules).ToList();

    private TestPlan.TestPreset? FindPreset(string id) =>
        (checkSettings?.Settings.Plan ?? TestPlan.ShopTestPlan.BuiltIn).Find(id?.Trim());

    /// <summary>The Checks page's rows, as its checks-list-data gives them (ChecksPage.CheckList).</summary>
    private List<CheckRowInfo> Rows() => screen.Modules(CheckGroup.Checks).Select(m =>
    {
        var r = store.Get(m.Name);
        var kind = CheckRows.KindOf(r);
        var onDemand = diagnostics.Catalog.Get(m.Id)?.Kind == ModuleKind.OnDemand || !m.IncludeInRunAll;
        var finished = kind is not (RowKind.NotRun or RowKind.Running);
        // A stress test starts from its own panel, except one that is also a cancellable scan (the graphics memory test).
        var ownStart = m is IStressSuiteModule and not ICancellableScan || (m is not ICancellableScan && ChecksScreenState.IsSeparateStep(m));
        return new CheckRowInfo(m.Name, m.DisplayName, onDemand ? "on-demand" : "check", m is ICancellableScan, ownStart ? "own-page" : "run-one",
            Lower(kind.ToString()), kind == RowKind.NotRun ? null : r.RunId, finished ? r.Timestamp : null, finished ? r.Message : null);
    }).ToList();

    public Task<RunChecksReply> RunAsync(RunChecksRequest request, CancellationToken cancellationToken)
    {
        var ids = request.CheckIds;
        var quick = request.Quick == true;
        if ((ids is null ? 0 : 1) + (request.Profile is null ? 0 : 1) + (quick ? 1 : 0) > 1)
            return Done(new RunChecksReply(ChecksOutcomes.InvalidArgument, false, [], Message: "Pass check ids, a profile or quick, only one of them."));
        if (screen.IsBusy || diagnostics.IsStressSuiteRunning)
            return Done(new RunChecksReply(ChecksOutcomes.Running, screen.IsRunAll, screen.RemainingSteps(), Message: "A run is already going; nothing was started."));

        var modules = screen.Modules(CheckGroup.Checks);
        if (ids is null && request.Profile is null && !quick)
        {
            var allSteps = modules.Select(m => m.Name).ToList();
            return Start(null, allSteps);
        }

        List<string> wanted;
        string? message = null;
        if (quick)
        {
            // The Quick checks set, as a profile is run: the available ones; turned-off ones come back Skipped and are named.
            var choices = Choices().Where(c => c.Quick && c.Available).ToList();
            wanted = choices.Select(c => c.Id).ToList();
            var off = choices.Where(c => !c.Enabled).Select(c => c.Id).ToList();
            if (off.Count > 0) message = "Turned off, so they come back Skipped: " + string.Join(", ", off);
        }
        else if (request.Profile is { } profileId)
        {
            if (FindPreset(profileId) is not { } preset)
                return Done(new RunChecksReply(ChecksOutcomes.UnknownProfile, false, [], [profileId], "No preset of this shop has that id."));
            var available = Choices().Where(c => c.Available).Select(c => c.Id).ToHashSet(StringComparer.OrdinalIgnoreCase);
            wanted = PresetChecks(preset).Where(available.Contains).ToList();
            var off = wanted.Where(id => checkSettings?.IsEnabled(id) == false).ToList();
            if (off.Count > 0) message = "Turned off, so they come back Skipped: " + string.Join(", ", off);
        }
        else
        {
            var byName = modules.ToDictionary(m => m.Name, StringComparer.OrdinalIgnoreCase);
            var unknown = ids!.Where(id => !byName.ContainsKey(id.Trim())).ToList();
            if (unknown.Count > 0)
                return Done(new RunChecksReply(ChecksOutcomes.UnknownCheck, false, [], unknown,
                    "These are not checks on this PC; nothing was started. " + string.Join(" ", unknown.Select(u => HiddenChecks.Why(diagnostics, u.Trim())).Distinct())));
            wanted = ids!.Select(id => byName[id.Trim()].Name).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        }
        if (wanted.Count == 0)
            return Done(new RunChecksReply(ChecksOutcomes.NothingToRun, false, [], Message: "No check to run."));

        // Run exactly those checks this time; the PC's ticks (its shop preset) stay as they are.
        var steps = modules.Where(m => wanted.Contains(m.Name, StringComparer.OrdinalIgnoreCase)).Select(m => m.Name).ToList();
        return Start(steps, steps, message);
    }

    /// <summary>Starts the run (<paramref name="only"/> null: Run all) and answers whether this request is the one that started it. A QA check,
    /// the service workflow or a benchmark going refuses it, as it disables the page's Run.</summary>
    private Task<RunChecksReply> Start(IReadOnlyList<string>? only, IReadOnlyList<string> steps, string? message = null)
    {
        lock (Core.Workflow.RunGate.StartLock)
        {
            if (!screen.IsBusy && busyReason?.Invoke() is { } why)
                return Done(new RunChecksReply(ChecksOutcomes.Busy, false, [], Message: why));
            if (screen.TryStartGroup(CheckGroup.Checks, out var run, allModules: only is null, only: only))
            {
                _ = run.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
                return Done(new RunChecksReply(ChecksOutcomes.ChecksStarted, only is null, steps, Message: message));
            }
        }
        if (!screen.IsBusy && steps.Count == 0)
            return Done(new RunChecksReply(ChecksOutcomes.NothingToRun, false, [], Message: "No check to run."));
        return Done(new RunChecksReply(ChecksOutcomes.Running, screen.IsRunAll, screen.RemainingSteps(), Message: "A run started first; nothing was started."));
    }

    public Task<ChecksStatus> StatusAsync(ChecksStatusRequest request, CancellationToken cancellationToken)
    {
        var running = screen.RunningGroup == CheckGroup.Checks;
        var items = (running || screen.CheckItems.Count == 0 ? screen.LiveCheckItems(store) : screen.CheckItems)
            .Select(item => new CheckStepState(item.Id, item.Title, StateOf(item.Status, item.Id), item.Message, item.Step, item.Total)).ToList();
        var progress = screen.Progress;
        return Task.FromResult(new ChecksStatus(running, running && screen.IsRunAll,
            items.Count(i => i.State is not ("notrun" or "running")), items.Count,
            running ? progress?.Current : null, running ? screen.RemainingSteps() : [], items,
            diagnostics.IsAnyStressRunning, screen.LastRunNote));
    }

    /// <summary>A finished step reads as the Checks row does (skipped, cancelled, could not run); the scans that follow the checks have no result.</summary>
    private string StateOf(DiagnosticStatus status, string id)
    {
        if (status is DiagnosticStatus.NotRun) return "notrun";
        if (status is DiagnosticStatus.Running) return "running";
        var result = store.Get(id);
        return result.Status == status ? Lower(CheckRows.KindOf(result).ToString()) : Lower(CheckRows.KindOf(new DiagnosticResult(id, status, "", DateTimeOffset.Now)).ToString());
    }

    public Task<StopChecksReply> StopAsync(StopChecksRequest request, CancellationToken cancellationToken)
    {
        if (!screen.IsBusy && !diagnostics.IsAnyStressRunning)
            return Task.FromResult(new StopChecksReply(ChecksOutcomes.NotRunning));
        screen.Stop();
        return Task.FromResult(new StopChecksReply(ChecksOutcomes.Stopping));
    }

    public Task<CheckResultReply> ResultAsync(CheckResultRequest request, CancellationToken cancellationToken)
    {
        var id = request.CheckId?.Trim() ?? "";
        var module = diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, id, StringComparison.OrdinalIgnoreCase));
        if (module is null)
            return Task.FromResult(new CheckResultReply(ChecksOutcomes.UnknownCheck, id, Message: HiddenChecks.Why(diagnostics, id)));
        return Task.FromResult(BuildResultReply(module));
    }

    private CheckResultReply BuildResultReply(IDiagnosticModule module)
    {
        var r = store.Get(module.Name);
        var kind = CheckRows.KindOf(r);
        var outcome = kind switch
        {
            RowKind.NotRun => ChecksOutcomes.NotRun,
            RowKind.Running => ChecksOutcomes.Running,
            _ => diagnostics.IsRunning(module.Name) ? ChecksOutcomes.Running : ChecksOutcomes.Ok,
        };
        // Waiting its turn in the group run that is going: it will run, so it reads as running (state waiting), not as not run.
        if (outcome == ChecksOutcomes.NotRun && screen.RemainingSteps().Contains(module.Name, StringComparer.OrdinalIgnoreCase))
            return new CheckResultReply(ChecksOutcomes.Running, module.Name, module.DisplayName, "waiting", nameof(DiagnosticStatus.NotRun));
        if (outcome == ChecksOutcomes.NotRun)
            return new CheckResultReply(outcome, module.Name, module.DisplayName, "notrun", nameof(DiagnosticStatus.NotRun));
        var finished = outcome == ChecksOutcomes.Ok;
        // The same report the check's page shows browser agents, with the fixes this PC can't run (no Agent) left out. The hardware
        // inventory's payload is the inventory itself: its page builds the report from it, and so does this.
        var payload = r.Report();
        var shown = !finished ? null
            : payload is AreaReport area ? (offerableFixes is null ? area : offerableFixes(area))
            : payload is SecurityAuditReport audit ? (offerableFixes is null ? SecurityAuditFixes.ToAreaReport(audit) : offerableFixes(SecurityAuditFixes.ToAreaReport(audit)))
            : payload is WindowsIntegrityResults integrity ? (integrity.ToAreaReport(r) is { } scans && offerableFixes is not null ? offerableFixes(scans) : integrity.ToAreaReport(r))
            : payload is HardwareInventory inventory ? HardwareInventoryReport.Build(inventory, r.Status, r.Message)
            : null;
        var fields = finished ? CheckResultFields.For(module.Name, payload, shown) : null;
        var startedAt = !finished && r.Status == DiagnosticStatus.Running ? r.Timestamp : (DateTimeOffset?)null;
        return new CheckResultReply(outcome, module.Name, module.DisplayName, finished ? Lower(kind.ToString()) : "running",
            r.Status.ToString(), r.Message, r.RunId, finished ? r.Timestamp : null, r.Cancelled, r.InstanceLabel,
            shown is null ? null : AreaReportExport.ToJson(shown), fields, AppBuildInfo.Version, startedAt);
    }

    public async Task<RunCheckReply> RunOneAsync(RunCheckRequest request, CancellationToken cancellationToken)
    {
        var id = request.CheckId?.Trim() ?? "";
        if (request.WaitMs is < RunCheckRequest.MinWaitMs or > RunCheckRequest.MaxWaitMs)
            return new RunCheckReply(ChecksOutcomes.InvalidArgument, id,
                Message: $"waitMs must be between {RunCheckRequest.MinWaitMs} and {RunCheckRequest.MaxWaitMs}.");
        var module = diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, id, StringComparison.OrdinalIgnoreCase));
        if (module is null)
            return new RunCheckReply(ChecksOutcomes.UnknownCheck, id, Message: HiddenChecks.Why(diagnostics, id));
        if (screen.GroupOf(module.Name) is null)
            return new RunCheckReply(ChecksOutcomes.Unavailable, module.Name, Message: "This check is on neither the Checks nor the Stress tests page.");
        // The app's own background read (the hardware inventory at launch): nobody asked for that run, so this request takes it over and
        // waits for its result. Refusing it made a hardware check fail when it came right after a session started.
        var sw = System.Diagnostics.Stopwatch.StartNew();
        Task task;
        lock (Core.Workflow.RunGate.StartLock)
        {
            var joinsBackgroundRun = diagnostics.IsBackgroundAutoRun(module.Name);
            if (diagnostics.IsRunning(module.Name) && !joinsBackgroundRun)
                return new RunCheckReply(ChecksOutcomes.Running, module.Name, RunIdOf(module.Name), Message: "This check is already running.");
            var canRunBesideScan = !joinsBackgroundRun && !screen.CanRunSingle(module) && CanRunQuickBesideLongScan(module);
            if (!joinsBackgroundRun && !canRunBesideScan && !screen.CanRunSingle(module))
                return new RunCheckReply(ChecksOutcomes.Busy, module.Name, BlockedBy: screen.BlockingIntegrityScan(module)?.Name,
                    Message: "A run or a stress test is going; nothing was started.");

            // DiagnosticsService marks the run (and its run id) before RunSingleAsync's first await, so the id is there on return.
            task = joinsBackgroundRun || canRunBesideScan ? diagnostics.RunAsync(module.Name, null, CancellationToken.None) : screen.RunSingleAsync(module);
        }
        _ = task.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        var runId = RunIdOf(module.Name) ?? store.Get(module.Name).RunId;

        if (!task.IsCompleted)
        {
            using var delayCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var delay = Task.Delay(request.WaitMs, delayCts.Token);
            var completed = await Task.WhenAny(task, delay).ConfigureAwait(false);
            if (completed == task)
                await delayCts.CancelAsync().ConfigureAwait(false);
        }

        var elapsedMs = (int)Math.Clamp(sw.ElapsedMilliseconds, 0, int.MaxValue);
        if (task.IsCompleted)
        {
            var result = BuildResultReply(module);
            if (result.Outcome == ChecksOutcomes.Ok && (runId is null || result.RunId == runId || result.State == "skipped"))
                return new RunCheckReply(ChecksOutcomes.Ok, module.Name, result.RunId ?? runId, Result: result, DurationMs: elapsedMs);
        }
        return new RunCheckReply(ChecksOutcomes.CheckStarted, module.Name, runId, DurationMs: elapsedMs);
    }

    public Task<CancelCheckReply> CancelOneAsync(CancelCheckRequest request, CancellationToken cancellationToken)
    {
        var id = request.CheckId?.Trim() ?? "";
        var module = diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, id, StringComparison.OrdinalIgnoreCase));
        if (module is null)
            return Done(new CancelCheckReply(ChecksOutcomes.UnknownCheck, id, Message: HiddenChecks.Why(diagnostics, id)));
        if (!diagnostics.IsRunning(module.Name))
            return Done(new CancelCheckReply(ChecksOutcomes.NotRunning, module.Name, Message: "This check is not running."));
        var running = RunIdOf(module.Name);
        if (request.RunId is { } wanted && running is { } now && wanted != now)
            return Done(new CancelCheckReply(ChecksOutcomes.RunNotFound, module.Name, now, "Another run of this check is going; nothing was cancelled."));
        // The same Cancel the check's own button calls: a long scan or an on-demand test (Cooling, drive self-test, graphics memory…).
        if (module.Feature<ICancellableScan>() is not { } cancellable)
            return Done(new CancelCheckReply(ChecksOutcomes.CancelUnavailable, module.Name, running, "This check can't be cancelled while it runs."));
        cancellable.Cancel();
        return Done(new CancelCheckReply(ChecksOutcomes.CancelRequested, module.Name, running));
    }

    private Guid? RunIdOf(string name) =>
        diagnostics.RunningModules.FirstOrDefault(run => string.Equals(run.ModuleName, name, StringComparison.OrdinalIgnoreCase)).RunId;

    /// <summary>
    /// Allows quick non-scan checks to run alongside a Checks sequence that is only waiting on long scans (DiskSpace,
    /// DuplicateFiles and Windows integrity) when this check isn't already running or queued in that sequence.
    /// </summary>
    private bool CanRunQuickBesideLongScan(IDiagnosticModule module)
    {
        if (module is ICancellableScan or IStressSuiteModule)
            return false;
        if (screen.RunningGroup != CheckGroup.Checks || diagnostics.IsStressSuiteRunning || screen.BlockingIntegrityScan(module) is not null)
            return false;
        if (screen.RemainingSteps().Contains(module.Name, StringComparer.OrdinalIgnoreCase))
            return false;
        var running = diagnostics.RunningModules;
        if (running.Count == 0)
            return false;
        return running.All(run =>
            diagnostics.Modules.FirstOrDefault(m => string.Equals(m.Name, run.ModuleName, StringComparison.OrdinalIgnoreCase)) is ICancellableScan);
    }

    public Task<ActivityReply> ActivityAsync(ActivityRequest request, CancellationToken cancellationToken) =>
        Done(new ActivityReply(activityJson?.Invoke() ?? "{}"));

    public Task<RecordStartReply> RecordStartAsync(RecordStartRequest request, CancellationToken cancellationToken)
    {
        if (recorder is null || !recorder.IsAvailable)
            return Done(new RecordStartReply(ChecksOutcomes.RecordUnavailable,
                "This computer's Remote PC Diagnostics can't record the checks (it is a simulated PC or a replay)."));
        Task run;
        lock (Core.Workflow.RunGate.StartLock)
        {
            if (recorder.IsRunning || screen.IsBusy || diagnostics.IsAnyStressRunning)
                return Done(new RecordStartReply(ChecksOutcomes.Running, "A recording or run is already going on this computer."));
            if (!recorder.TryStart(request.UploadLink, out run))
                return Done(new RecordStartReply(ChecksOutcomes.RecordRefused, recorder.Message));
        }
        _ = run.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
        return Done(new RecordStartReply(ChecksOutcomes.RecordingStarted, recorder.Message));
    }

    public Task<RecordStateReply> RecordStateAsync(RecordStateRequest request, CancellationToken cancellationToken)
    {
        if (recorder is null || !recorder.IsAvailable)
            return Done(new RecordStateReply(ChecksOutcomes.RecordUnavailable));
        return Done(new RecordStateReply(ChecksOutcomes.Ok, Lower(recorder.State.ToString()), recorder.Seq, recorder.RecordingId, recorder.Message));
    }

    public Task<SetEnabledChecksReply> SetEnabledAsync(SetEnabledChecksRequest request, CancellationToken cancellationToken)
    {
        var modes = (request.Enable is null ? 0 : 1) + (request.Disable is null ? 0 : 1) + (request.Only is null ? 0 : 1)
            + (request.All is null ? 0 : 1) + (request.Profiles is null ? 0 : 1);
        if (modes != 1)
            return Reply(ChecksOutcomes.InvalidArgument, message: "Pass exactly one of enable, disable, only, all or profiles.");
        if (checkSettings is null)
            return Reply(ChecksOutcomes.InvalidArgument, message: "Checks can't be turned on or off in this app.");
        if (screen.IsBusy || diagnostics.IsAnyRunning)
            return Reply(ChecksOutcomes.Busy, message: "A check or a run is going; nothing was changed.");

        var choices = Choices();
        var availableIds = choices.Where(c => c.Available).Select(c => c.Id).ToList();
        if (request.Profiles is { } profiles)
        {
            // One preset at a time: the PC follows it (its own changes are dropped). An empty list goes back to the shop's default preset.
            var unknownProfiles = profiles.Where(p => FindPreset(p) is null).ToList();
            if (unknownProfiles.Count > 0 || profiles.Count > 1)
                return Reply(ChecksOutcomes.UnknownProfile, unknownProfiles.Count > 0 ? unknownProfiles : profiles.Skip(1).ToList(),
                    message: unknownProfiles.Count > 0 ? "No preset of this shop has that id; nothing was changed." : "Pick one preset; nothing was changed.");
            checkSettings.Update(s => s.WithPreset(profiles.Count == 0 ? null : FindPreset(profiles[0])!.Id));
            return Reply(ChecksOutcomes.ProfilesSet);
        }
        if (request.All is { } all)
        {
            checkSettings.SetAll(availableIds, all);
            return Reply(ChecksOutcomes.ChecksSet);
        }

        var byId = choices.ToDictionary(c => c.Id, StringComparer.OrdinalIgnoreCase);
        var named = (request.Enable ?? request.Disable ?? request.Only)!.Select(id => id.Trim()).Where(id => id.Length > 0).ToList();
        var unknown = named.Where(id => !byId.ContainsKey(id)).ToList();
        var unavailable = named.Where(id => byId.TryGetValue(id, out var c) && !c.Available).Select(id => byId[id]).Distinct().ToList();
        var changes = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
        if (request.Only is not null)
        {
            var keep = named.ToHashSet(StringComparer.OrdinalIgnoreCase);
            foreach (var id in availableIds) changes[id] = keep.Contains(id);
        }
        else
        {
            var on = request.Enable is not null;
            foreach (var id in named.Where(id => byId.TryGetValue(id, out var c) && c.Available)) changes[byId[id].Id] = on;
        }
        // A list that names nothing this page can change changes nothing (an empty Only still turns every check off, as asked).
        if (changes.Count > 0) checkSettings.SetMany(changes, availableIds);
        return Reply(ChecksOutcomes.ChecksSet, unknown.Count > 0 ? unknown : null, unavailable.Count > 0 ? unavailable : null);
    }

    private Task<SetEnabledChecksReply> Reply(string outcome, IReadOnlyList<string>? unknown = null, IReadOnlyList<CheckChoiceInfo>? unavailable = null,
        string? message = null) =>
        Task.FromResult(new SetEnabledChecksReply(outcome, Choices(), ActiveProfiles(), unknown, unavailable, message));

    private List<CheckChoiceInfo> Choices() => diagnostics.CheckChoices().Select(Info).ToList();

    private static CheckChoiceInfo Info(CheckChoice c) => new(c.Id, c.Title, c.Category, c.Available, c.Enabled, c.Reason, c.Quick);

    /// <summary>The preset this PC follows (empty when it differs from it, or its preset was deleted).</summary>
    private IReadOnlyList<string> ActiveProfiles() =>
        checkSettings?.Settings is { IsChanged: false, Preset: { } p } ? [p.Id] : [];

    private static string Lower(string s) => s.ToLowerInvariant();

    private static Task<T> Done<T>(T value) => Task.FromResult(value);
}
