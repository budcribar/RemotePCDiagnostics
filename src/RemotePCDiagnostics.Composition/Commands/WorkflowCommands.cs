using System.Text.Json;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;
using static RemotePCDiagnostics.UI.Localization.UiText;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// The app's side of <see cref="IWorkflowCommands"/>: the Workflow page's buttons over <see cref="WorkflowService"/>, and the QA &amp; branding
/// page's Run and Stop over <see cref="BenchQaRunner"/>, with the same rules as the pages (the run gate, review stage, offered undo/redo).
/// </summary>
public sealed class WorkflowCommands(
    WorkflowService flow,
    ChecksScreenState screen,
    DiagnosticsService diagnostics,
    ResultStore store,
    BenchmarkService? bench,
    AppServices app,
    ISessionContext session,
    UndoService? undo = null) : IWorkflowCommands
{
    private string? _message, _changeMessage;
    private readonly object _gate = new();

    private string State()
    {
        var s = flow.State;
        RestartSignInStatus? signIn;
        try { signIn = flow.RestartSignIn(); } catch { signIn = null; }
        string? message, change;
        lock (_gate) { message = _message; change = _changeMessage; }
        return WorkflowExport.ToJson(s, flow.Busy, flow.WaitingForRestart, flow.Status ?? (s.Stage == WorkflowStage.Checking ? L("Workflow.RunningChecks") : null),
            message, flow.CheckItems, app.Preferences?.Current.WorkflowOpenAreas ?? [],
            new WorkflowExport.SignIn(signIn is { SignsInBySelf: true }, signIn?.RestartSignOn, CanStart: true), flow.CanChangeAfterRun, change, flow.MeasuredSpeed);
    }

    private string? BusyReason => RunGate.BusyReason(RunKind.Workflow, screen, diagnostics, app.BenchQa, null);

    public Task<WorkflowStateReply> StateAsync(WorkflowStateRequest request, CancellationToken cancellationToken) =>
        Task.FromResult(new WorkflowStateReply(State()));

    public async Task<WorkflowActReply> ActAsync(WorkflowActRequest request, CancellationToken cancellationToken)
    {
        var stage = flow.State.Stage;
        switch (request.Action?.Trim().ToLowerInvariant())
        {
            case "start_checks":
            {
                if (stage == WorkflowStage.Checking)
                    return Reply(WorkflowOutcomes.Checking);
                // A review or an ended run is dropped only once the new checks can really start, so a mistyped preset doesn't lose it.
                var dropsRun = request.StartOver
                    && stage is WorkflowStage.Review or WorkflowStage.Done or WorkflowStage.Cancelled or WorkflowStage.Failed;
                if (stage != WorkflowStage.Idle && !dropsRun)
                    return Reply(WorkflowOutcomes.InProgress);
                if (BusyReason is { } why)
                    return Reply(WorkflowOutcomes.Busy, why);
                await RefreshShopTestPlanAsync(cancellationToken).ConfigureAwait(false);
                var (plan, refused) = IntakePlan(request.Preset?.Trim());
                if (refused is not null)
                    return refused;
                return StartChecks(() => plan is not null ? flow.StartServiceAsync(plan) : flow.RunChecksAsync(forceRerun: stage == WorkflowStage.Review),
                    dropsRun ? stage : null);
            }
            case "set_fixes":
            {
                if (stage != WorkflowStage.Review)
                    return Reply(WorkflowOutcomes.NotInReview);
                var known = flow.State.Fixes.Select(f => f.Id).ToHashSet(StringComparer.Ordinal);
                var wanted = (request.FixIds ?? []).ToHashSet(StringComparer.Ordinal);
                if (wanted.FirstOrDefault(id => !known.Contains(id)) is { } unknown)
                    return Reply(WorkflowOutcomes.UnknownFix, "No fix on the review has the id " + unknown + ".");
                return Reply(flow.SetApproved(wanted) ? WorkflowOutcomes.FixesSet : WorkflowOutcomes.NotInReview);
            }
            case "recommended":
                if (stage != WorkflowStage.Review)
                    return Reply(WorkflowOutcomes.NotInReview);
                flow.SetRecommendedApproved();
                return Reply(WorkflowOutcomes.RecommendedSet);
            case "start":
            {
                if (stage != WorkflowStage.Review)
                    return Reply(WorkflowOutcomes.NotInReview);
                Task<string?> start;
                lock (RunGate.StartLock)
                {
                    if (BusyReason is { } why)
                        return Reply(WorkflowOutcomes.Busy, why);
                    if (flow.Busy)
                        return Reply(WorkflowOutcomes.InProgress);
                    Say(null);
                    start = flow.StartAsync(CancellationToken.None);
                }
                var error = await start.ConfigureAwait(false);
                return error is null ? Reply(WorkflowOutcomes.WorkflowStarted) : Reply(WorkflowOutcomes.StartFailed, error);
            }
            case "cancel":
                // The checks too, as the page's Cancel button: they can take most of an hour.
                if (!WorkflowState.IsActiveStage(stage))
                    return Reply(WorkflowOutcomes.NotRunning);
                await flow.CancelAsync().ConfigureAwait(false);
                return Reply(WorkflowOutcomes.CancelRequested);
            case "publish":
                return await PublishAsync(cancellationToken).ConfigureAwait(false);
            case "publish_qa":
                return await PublishQaAsync(cancellationToken).ConfigureAwait(false);
            case "build_report":
                return BuildReportReply();
            case "build_qa":
                return BuildQaReply();
            case "undo" or "redo":
                return Change(request.Action.Trim().ToLowerInvariant(), request.FixId?.Trim() ?? "");
            default:
                return Reply(WorkflowOutcomes.InvalidArgument, "Action must be start_checks, set_fixes, recommended, start, cancel, publish, undo or redo.");
        }
    }

    /// <summary>
    /// The tests an intake runs with no one at the PC: the named preset's, or the shop's intake list. No plan and no refusal: the shop has
    /// no list to run, so every check runs.
    /// </summary>
    private (ServicePlan? Plan, WorkflowActReply? Refused) IntakePlan(string? wanted)
    {
        var named = !string.IsNullOrEmpty(wanted);
        if (app.TestSettings?.Settings is not { } settings || flow.RunTests is null)
            return (null, named ? Reply(WorkflowOutcomes.UnknownPreset, "This PC has no shop test plan.") : null);
        var shopPlan = settings.Plan;
        static List<string> Remote(IEnumerable<string> tests) =>
            tests.Where(id => TestPlan.TestCatalog.Find(id) is { } t && t.Place != TestPlan.TestPlace.HandsOn).ToList();

        if (named)
        {
            var preset = shopPlan.Find(wanted)
                ?? shopPlan.Presets.FirstOrDefault(p => string.Equals(p.Name, wanted, StringComparison.OrdinalIgnoreCase));
            if (preset is null)
                return (null, Reply(WorkflowOutcomes.UnknownPreset,
                    $"No test preset matches \"{wanted}\". Available: {string.Join(", ", shopPlan.Presets.Select(p => p.Id))}."));
            var tests = Remote(preset.Tests);
            if (tests.Count == 0)
                return (null, Reply(WorkflowOutcomes.NeedsPerson, "That preset has no test that can run without someone at the PC."));
            return (new ServicePlan
            {
                PresetId = preset.Id, Name = preset.Name, Tests = tests, BenchmarkTests = preset.BenchmarkChoice,
                MakeCertificate = preset.MakeCertificate, StressLength = preset.StressLength,
            }, null);
        }

        var intake = Remote(shopPlan.EffectiveIntakeTests);
        var benchmark = shopPlan.IntakeBenchmarkTests is { Count: > 0 } b ? b : null;
        if (benchmark is not null && !intake.Contains(TestPlan.TestCatalog.Benchmark, StringComparer.OrdinalIgnoreCase))
            intake.Add(TestPlan.TestCatalog.Benchmark);
        return (intake.Count == 0 ? null : new ServicePlan
        {
            PresetId = "intake", Name = "Intake", Tests = intake, BenchmarkTests = benchmark ?? settings.BenchmarkChoice,
            StressLength = settings.StressLength,
        }, null);
    }

    /// <summary>
    /// Starts the workflow's checks, unless something else started while the shop's test list was being downloaded. A review or an ended
    /// run still at <paramref name="drop"/> is dropped first.
    /// </summary>
    private WorkflowActReply StartChecks(Func<Task> start, WorkflowStage? drop)
    {
        lock (RunGate.StartLock)
        {
            if (flow.State.Stage == WorkflowStage.Checking)
                return Reply(WorkflowOutcomes.Checking);
            if (flow.Busy || flow.State.Stage != (drop ?? WorkflowStage.Idle))
                return Reply(WorkflowOutcomes.InProgress);
            if (BusyReason is { } why)
                return Reply(WorkflowOutcomes.Busy, why);
            if (drop is not null)
                flow.Reset();
            Say(null);
            Forget(start());
        }
        return Reply(WorkflowOutcomes.ChecksStarted);
    }

    /// <summary>Undo or Redo of one report fix, as its button: offered only when the report offers it and nothing else is changing.</summary>
    private WorkflowActReply Change(string verb, string fixId)
    {
        using var doc = JsonDocument.Parse(State());
        if (!doc.RootElement.TryGetProperty("reportFixes", out var fixes) || fixes.ValueKind != JsonValueKind.Array)
            return Reply(WorkflowOutcomes.NoReport);
        var item = fixes.EnumerateArray().FirstOrDefault(f => f.ValueKind == JsonValueKind.Object && f.TryGetProperty("fixId", out var id) && id.GetString() == fixId);
        if (item.ValueKind != JsonValueKind.Object)
            return Reply(WorkflowOutcomes.UnknownFix);
        if (!item.TryGetProperty("actions", out var actions) || actions.ValueKind != JsonValueKind.Array || !actions.EnumerateArray().Any(a => a.GetString() == verb))
            return Reply(WorkflowOutcomes.ActionUnavailable, "This fix doesn't offer " + verb + " now.");
        if (!flow.CanChangeAfterRun)
            return Reply(WorkflowOutcomes.Busy, "Wait until the service workflow has finished and no other change is running.");
        if (verb == "undo" && undo is null)
            return Reply(WorkflowOutcomes.ActionUnavailable, L("Shared.WorkflowReportBox.UndoUnavailable"));
        lock (_gate) _changeMessage = null;
        var run = verb == "undo" ? flow.UndoFixAsync(undo!, fixId) : flow.RedoFixAsync(fixId);
        _ = run.ContinueWith(t =>
        {
            lock (_gate) _changeMessage = t.IsCompletedSuccessfully ? t.Result : t.Exception?.GetBaseException().Message;
        }, TaskScheduler.Default);
        return Reply(WorkflowOutcomes.ChangeStarted);
    }

    /// <summary>Publish Hosted Service Report (Done) or Hosted Intake Report (Review) through the Agent.</summary>
    private async Task<WorkflowActReply> PublishAsync(CancellationToken cancellationToken)
    {
        var s = flow.State;
        if (s.Stage is not (WorkflowStage.Done or WorkflowStage.Review))
            return Reply(WorkflowOutcomes.NotDone, "Run intake checks (Review) or finish a service run (Done) before publishing a report.");
        if (app.Elevation is not { IsAdminHelperConnected: true } elevation)
            return Reply(WorkflowOutcomes.PublishNotSetUp, "Publishing needs this PC to be connected to a shop portal.");
        var prefs = app.Preferences?.Current;
        var (model, serial) = ExtractHardwareIdentity();
        ShopReportUploadRequest upload;
        if (s.Stage == WorkflowStage.Review)
        {
            var generated = DateTimeOffset.Now;
            var checks = ResolveIntakeChecks(s);
            var html = ClientReport.BuildIntake(s, checks, generated, s.Branding ?? prefs?.Branding, app.SimulatedPc, flow.ReviewBenchmark);
            upload = ShopRelayClient.CreateIntakeReportRequest(session.MachineName, html, ClientReport.IntakeVerdict(checks), generated.ToUniversalTime(), model, serial);
        }
        else
        {
            var html = s.ReportHtml ?? ClientReport.Build(s, bench?.Before, bench?.After, bench?.Comparison ?? BenchmarkComparison.Build(null, null),
                s.FinishedUtc?.ToLocalTime() ?? DateTimeOffset.Now, s.Branding ?? prefs?.Branding, app.SimulatedPc);
            upload = ShopRelayClient.CreateServiceReportRequest(session.MachineName, html, s.FinishedUtc ?? DateTimeOffset.UtcNow, model, serial);
        }
        var payloadJson = JsonSerializer.Serialize(upload, new JsonSerializerOptions(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull });
        return await elevation.PublishReportAsync(payloadJson, cancellationToken).ConfigureAwait(false) switch
        {
            null => Reply(WorkflowOutcomes.PublishNotSetUp, "Publishing needs this PC to be connected to a shop portal."),
            ShopReportPublishResult.Published p => Reply(WorkflowOutcomes.Published, p.Url),
            ShopReportPublishResult.Unauthorized => Reply(WorkflowOutcomes.PublishFailed, L("Workflow.PublishUnauthorized")),
            ShopReportPublishResult.PaymentRequired pay when string.Equals(pay.Error, "plan_required", StringComparison.OrdinalIgnoreCase)
                => Reply(WorkflowOutcomes.PublishFailed, L("Service.PublishPlanRequired")),
            ShopReportPublishResult.PaymentRequired => Reply(WorkflowOutcomes.PublishFailed, L("Workflow.PublishPaymentRequired")),
            ShopReportPublishResult.InvalidRequest inv => Reply(WorkflowOutcomes.PublishFailed, L("Workflow.PublishInvalidRequest", inv.Error)),
            ShopReportPublishResult.NetworkError net => Reply(WorkflowOutcomes.PublishFailed, L("Workflow.PublishNetworkError", net.Message)),
            _ => Reply(WorkflowOutcomes.PublishFailed),
        };
    }

    private async Task<WorkflowActReply> PublishQaAsync(CancellationToken cancellationToken)
    {
        if (app.Elevation is not { IsAdminHelperConnected: true } elevation)
            return Reply(WorkflowOutcomes.PublishNotSetUp, "Publishing needs this PC to be connected to a shop portal.");
        var upload = QaUpload(app.Preferences?.Current.Branding);
        var payloadJson = JsonSerializer.Serialize(upload, new JsonSerializerOptions(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull });
        return await elevation.PublishReportAsync(payloadJson, cancellationToken).ConfigureAwait(false) switch
        {
            null => Reply(WorkflowOutcomes.PublishNotSetUp, "Publishing needs this PC to be connected to a shop portal."),
            ShopReportPublishResult.Published p => Reply(WorkflowOutcomes.Published, p.Url),
            ShopReportPublishResult.Unauthorized => Reply(WorkflowOutcomes.PublishFailed, L("Workflow.PublishUnauthorized")),
            ShopReportPublishResult.PaymentRequired pay when string.Equals(pay.Error, "plan_required", StringComparison.OrdinalIgnoreCase)
                => Reply(WorkflowOutcomes.PublishFailed, L("Service.PublishPlanRequired")),
            ShopReportPublishResult.PaymentRequired => Reply(WorkflowOutcomes.PublishFailed, L("Workflow.PublishPaymentRequired")),
            ShopReportPublishResult.InvalidRequest inv => Reply(WorkflowOutcomes.PublishFailed, L("Workflow.PublishInvalidRequest", inv.Error)),
            ShopReportPublishResult.NetworkError net => Reply(WorkflowOutcomes.PublishFailed, L("Workflow.PublishNetworkError", net.Message)),
            _ => Reply(WorkflowOutcomes.PublishFailed),
        };
    }

    private WorkflowActReply BuildReportReply()
    {
        var s = flow.State;
        if (s.Stage is not (WorkflowStage.Done or WorkflowStage.Review))
            return Reply(WorkflowOutcomes.NotDone, "Run intake checks (Review) or finish a service run (Done) before publishing a report.");
        var prefs = app.Preferences?.Current;
        var (model, serial) = ExtractHardwareIdentity();
        ShopReportUploadRequest upload;
        if (s.Stage == WorkflowStage.Review)
        {
            var generated = DateTimeOffset.Now;
            var checks = ResolveIntakeChecks(s);
            var html = ClientReport.BuildIntake(s, checks, generated, s.Branding ?? prefs?.Branding, app.SimulatedPc, flow.ReviewBenchmark);
            upload = ShopRelayClient.CreateIntakeReportRequest(session.MachineName, html, ClientReport.IntakeVerdict(checks), generated.ToUniversalTime(), model, serial);
        }
        else
        {
            var html = s.ReportHtml ?? ClientReport.Build(s, bench?.Before, bench?.After, bench?.Comparison ?? BenchmarkComparison.Build(null, null),
                s.FinishedUtc?.ToLocalTime() ?? DateTimeOffset.Now, s.Branding ?? prefs?.Branding, app.SimulatedPc);
            upload = ShopRelayClient.CreateServiceReportRequest(session.MachineName, html, s.FinishedUtc ?? DateTimeOffset.UtcNow, model, serial);
        }
        return Reply("report_built", JsonSerializer.Serialize(upload));
    }

    /// <summary>A finished service's saved certificate as it is, so the QR code on the saved copy finds the published one; otherwise built now.</summary>
    private ShopReportUploadRequest QaUpload(ShopBranding? branding)
    {
        var s = flow.State;
        if (OwnCertificate(s) && s is { Stage: WorkflowStage.Done, Service.CertificatePath: { } path }
            && HardwareQaCertificate.ReadSaved(path) is { } saved)
            return ShopRelayClient.CreateQaCertificateRequest(saved);
        var snapshot = QaSnapshot(branding);
        return ShopRelayClient.CreateQaCertificateRequest(snapshot, HardwareQaCertificate.BuildHtml(snapshot));
    }

    /// <summary>True while the open service's certificate is the one to publish: no QA run of its own is newer.</summary>
    private bool OwnCertificate(WorkflowState s) =>
        s is { Service: not null, Stage: WorkflowStage.Done or WorkflowStage.Review } && !(app.BenchQa?.LastSavedCertificateUtc > (s.FinishedUtc ?? s.ReviewedUtc));

    /// <summary>
    /// The certificate to publish: the open service's own (only its tests), or everything the QA run and the PC have when there is no
    /// service or the QA run is newer.
    /// </summary>
    private HardwareQaSnapshot QaSnapshot(ShopBranding? branding)
    {
        var s = flow.State;
        if (OwnCertificate(s))
        {
            flow.BuildHardwareQaCertificate(out var own, out _, branding, app.PhysicalQa?.Current, s.Stage == WorkflowStage.Done ? HardwareQaStage.Final : HardwareQaStage.Intake);
            return own;
        }
        var draft = app.Workflow is not null ? QaDraftStore.Default.Load() : null;
        return HardwareQaCertificate.Capture(store, session.MachineName, DateTimeOffset.Now,
            branding, physicalQa: app.PhysicalQa?.Current, simulated: app.SimulatedPc, stage: draft?.Stage ?? HardwareQaStage.Final, draft: draft,
            beforeBenchmark: bench?.Before, afterBenchmark: bench?.After);
    }

    private WorkflowActReply BuildQaReply()
    {
        var upload = QaUpload(app.Preferences?.Current.Branding);
        return Reply("report_built", JsonSerializer.Serialize(upload));
    }

    private (string? Model, string? Serial) ExtractHardwareIdentity()
    {
        var inv = store.Get(ModuleSlugs.Osquery)?.Report() as HardwareInventory;
        var sys = inv?.System.Items.FirstOrDefault();
        if (sys is null) return (null, null);
        var model = HardwareInventory.VendorModel(sys.HardwareVendor, sys.HardwareModel);
        if (string.IsNullOrWhiteSpace(model))
            model = HardwareInventory.VendorModel(sys.BoardVendor, sys.BoardModel);
        var serial = !string.IsNullOrWhiteSpace(sys.HardwareSerial) ? sys.HardwareSerial.Trim()
            : !string.IsNullOrWhiteSpace(sys.BoardSerial) ? sys.BoardSerial.Trim()
            : null;
        if (serial is not null && (serial.Equals("To be filled by O.E.M.", StringComparison.OrdinalIgnoreCase)
            || serial.Equals("Default string", StringComparison.OrdinalIgnoreCase)
            || serial.Equals("None", StringComparison.OrdinalIgnoreCase)))
            serial = null;
        return (string.IsNullOrWhiteSpace(model) ? null : model.Trim(), serial);
    }

    private async Task RefreshShopTestPlanAsync(CancellationToken ct)
    {
        if (app.TestSettings is null) return;
        try { app.TestSettings.Reload(); } catch { }
        var prefs = app.Preferences?.Current;
        var group = session.Group;
        var relayUrl = !string.IsNullOrWhiteSpace(prefs?.RelayServerUrl) ? prefs!.RelayServerUrl : session.ServerUri?.ToString();
        if (string.IsNullOrWhiteSpace(group) || !ShopRelayClient.TryParseRelayUri(relayUrl, out var relayUri) || relayUri is null)
            return;
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            var relay = app.ShopRelay ?? new ShopRelayClient();
            if (await relay.FetchBrandingAsync(relayUri, group, timeout.Token).ConfigureAwait(false) is ShopRelayBrandingResult.Found found)
                app.TestSettings.ApplyShopPlan(found.TestPlan);
        }
        catch { /* Best effort: keep cached or built-in plan when offline. */ }
    }

    private IReadOnlyList<WorkflowCheckItem> ResolveIntakeChecks(WorkflowState s)
    {
        if (flow.CheckItems.Count > 0)
            return flow.CheckItems;
        if (s.Service?.First is { } first) // also when empty: a benchmark-only service has no checks, and older results aren't its own
            return first.Select(t => new WorkflowCheckItem(t.Id, t.Title, t.Status, t.Message)).ToList();
        return store.Snapshot.Values
            .Where(r => r.Status != DiagnosticStatus.NotRun)
            .OrderBy(r => r.ModuleName, StringComparer.OrdinalIgnoreCase)
            .Select(r => new WorkflowCheckItem(r.ModuleName, r.ModuleName, r.Status, r.Message))
            .ToList();
    }

    // ---- QA certificate run ---------------------------------------------------------------------------------------------

    public Task<QaStateReply> QaStateAsync(QaStateRequest request, CancellationToken cancellationToken)
    {
        if (app.BenchQa is not { } qa)
            return Task.FromResult(new QaStateReply(false, null, 0, [], []));
        string? certificate = null;
        if (!qa.IsRunning)
        {
            var draft = app.Workflow is not null ? QaDraftStore.Default.Load() : null;
            var stage = draft?.Stage ?? HardwareQaStage.Final;
            var snapshot = HardwareQaCertificate.Capture(store, session.MachineName, DateTimeOffset.Now,
                app.Preferences?.Current.Branding, physicalQa: app.PhysicalQa?.Current, simulated: app.SimulatedPc, stage: stage, draft: draft,
                beforeBenchmark: bench?.Before, afterBenchmark: bench?.After);
            // The id on the certificate the run saved, so what the technician reads out matches the paper.
            certificate = HardwareQaCertificate.ToSnapshotJson(qa.LastSavedCertificateId is { } saved ? snapshot with { CertificateId = saved } : snapshot);
        }
        return Task.FromResult(new QaStateReply(qa.IsRunning, qa.Status, qa.CompletedItems, qa.RunItemIds, qa.SkippedItemIds, qa.WaitingFor, certificate));
    }

    public Task<QaRunReply> QaRunAsync(QaRunRequest request, CancellationToken cancellationToken)
    {
        if (app.BenchQa is not { } qa)
            return Done(WorkflowOutcomes.Unavailable, [], message: "The QA run isn't available in this app.");
        if (qa.IsRunning)
            return Done(WorkflowOutcomes.Running, qa.RunItemIds, message: "A QA run is already going; nothing was started.");
        if (RunGate.BusyReason(RunKind.Qa, screen, diagnostics, qa, flow, bench) is { } why)
            return Done(WorkflowOutcomes.Busy, [], message: why);

        HardwareQaStage? requestedStage = null;
        if (!string.IsNullOrWhiteSpace(request.Stage))
        {
            if (Enum.TryParse<HardwareQaStage>(request.Stage.Trim(), ignoreCase: true, out var parsedStage))
            {
                requestedStage = parsedStage;
                if (app.Workflow is not null)
                    QaDraftStore.Default.SetStage(parsedStage);
            }
            else
            {
                return Done(WorkflowOutcomes.InvalidArgument, [], message: "Stage must be Intake or Final.");
            }
        }

        var known = HardwareQaCertificate.AllSelectableItemIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var remoteSkip = BenchQaRunner.GuidedItemIds
            .Concat(["audio", "webcam"])
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        List<string> items;
        if (request.Items is { } asked)
        {
            var requested = asked.Select(i => i?.Trim() ?? "").ToList();
            var unknown = requested.Where(i => !known.Contains(i)).ToList();
            if (unknown.Count > 0)
                return Done(WorkflowOutcomes.UnknownItem, [], unknown, "These are not QA items.");
            items = requested.Where(i => !remoteSkip.Contains(i)).ToList();
            if (items.Count == 0 && requested.Count > 0)
                return Done(WorkflowOutcomes.NeedsPerson, [], requested, "All requested QA items require someone at the PC and were skipped remotely.");
        }
        else
        {
            var draft = app.Workflow is not null ? QaDraftStore.Default.Load() : null;
            var effectiveStage = requestedStage ?? draft?.Stage ?? HardwareQaStage.Final;
            var snap = HardwareQaCertificate.Capture(store, session.MachineName, DateTimeOffset.Now,
                app.Preferences?.Current.Branding, physicalQa: app.PhysicalQa?.Current, simulated: app.SimulatedPc, stage: effectiveStage, draft: draft,
                beforeBenchmark: bench?.Before, afterBenchmark: bench?.After);
            var resolved = ShopQaDefaults.ResolveSelection(ShopQaDefaults.From(app.TestSettings?.Settings), ShopQaDefaults.StatusMapFrom(snap));
            items = resolved.Where(i => !remoteSkip.Contains(i)).ToList();
            if (items.Count == 0 && resolved.Count > 0)
                return Done(WorkflowOutcomes.NeedsPerson, [], resolved.ToList(), "This shop's default QA list only contains interactive bench tests; pass items explicitly to run remotely.");
        }
        if (items.Count == 0)
            return Done(WorkflowOutcomes.UnknownItem, [], message: "No QA item to run.");
        lock (RunGate.StartLock)
        {
            if (RunGate.BusyReason(RunKind.Qa, screen, diagnostics, qa, flow, bench) is { } busy)
                return Done(WorkflowOutcomes.Busy, [], message: busy);
            if (!qa.TryStartBenchQa(items, out var run, stage: requestedStage, cleanBoot: request.CleanBoot ?? false))
                return Done(WorkflowOutcomes.Running, qa.RunItemIds, message: "A QA run is already going; nothing was started.");
            Forget(run);
        }
        return Done(WorkflowOutcomes.QaStarted, items);
    }

    public Task<QaStopReply> QaStopAsync(QaStopRequest request, CancellationToken cancellationToken)
    {
        if (app.BenchQa is not { IsRunning: true } qa)
            return Task.FromResult(new QaStopReply(WorkflowOutcomes.NotRunning));
        qa.Cancel();
        return Task.FromResult(new QaStopReply(WorkflowOutcomes.Stopping));
    }

    private void Say(string? message) { lock (_gate) _message = message; }

    private WorkflowActReply Reply(string outcome, string? message = null) => new(outcome, State(), message);

    private static Task<QaRunReply> Done(string outcome, IReadOnlyList<string> items, IReadOnlyList<string>? refused = null, string? message = null) =>
        Task.FromResult(new QaRunReply(outcome, items, refused, message));

    private static void Forget(Task run) => _ = run.ContinueWith(t => _ = t.Exception, TaskContinuationOptions.OnlyOnFaulted);
}
