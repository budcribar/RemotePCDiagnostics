using System.Text.Json;
using PeakSWC.RemoteWebView;
using RemotePCDiagnostics.Commands;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Checks;
using Microsoft.Extensions.DependencyInjection;

namespace RemotePCDiagnostics.Tests;

/// <summary>The typed checks.* app messages Admin sends instead of driving the Checks page, against the same services the page uses.</summary>
public class ChecksCommandsTests
{
    private sealed class Rig
    {
        public required ChecksCommands Commands { get; init; }
        public required DiagnosticsService Diag { get; init; }
        public required ChecksScreenState Screen { get; init; }
        public required ResultStore Store { get; init; }
        public required TestSettingsService Settings { get; init; }
        public required MemoryTestSettingsStore Saved { get; init; }
        /// <summary>Saves made while building the rig (the shop's list).</summary>
        public int SavesBefore { get; init; }
        public int Saves => Saved.SaveCount - SavesBefore;
        public required GatedCheck Network { get; init; }
    }

    private static async Task<Rig> BuildAsync()
    {
        var saved = new MemoryTestSettingsStore();
        var settings = new TestSettingsService(saved);
        // The shop's own "Office" preset next to the built-in ones.
        settings.ApplyShopPlan(new TestPlan.ShopTestPlan
        {
            Revision = 3,
            Presets = [.. TestPlan.BuiltInPresets.All, new TestPlan.TestPreset { Id = Office, Name = "Office", Tests = ["Network", "Sound", "Services", "UsbPorts"] }],
        });
        var store = new ResultStore();
        var network = new GatedCheck(ModuleSlugs.Network, ModuleIds.Network, "Network");
        var diag = new DiagnosticsService(store, [
            new ReportCheck(ModuleSlugs.Osquery, ModuleIds.Osquery, "Hardware inventory"),
            network,
            new ReportCheck(ModuleSlugs.Sound, ModuleIds.Sound, "Sound"),
            new NoDriveCheck()], checks: settings);
        await diag.RedetectAsync();
        var screen = new ChecksScreenState(diag, store);
        return new Rig
        {
            Commands = new ChecksCommands(diag, store, screen, settings), Diag = diag, Screen = screen, Store = store, Settings = settings, Saved = saved, SavesBefore = saved.SaveCount,
            Network = network,
        };
    }

    private const string Office = "office";

    private static async Task WaitIdleAsync(ChecksScreenState screen)
    {
        for (var i = 0; i < 500 && screen.IsBusy; i++) await Task.Delay(10);
        Assert.False(screen.IsBusy);
    }

    /// <summary>A no-window session doesn't read the hardware at launch, so the copy saved by the last session must not pass for a current one.</summary>
    [Fact]
    public async Task A_hardware_inventory_restored_from_the_last_session_reads_as_not_run_until_it_is_run()
    {
        var rig = await BuildAsync();
        var saved = DateTimeOffset.Now.AddDays(-5);
        rig.Store.Restore(new DiagnosticResult(ModuleSlugs.Osquery, DiagnosticStatus.Ok, "8 GB", saved));
        rig.Store.Restore(new DiagnosticResult(ModuleSlugs.Sound, DiagnosticStatus.Ok, "Sound works", saved));

        var before = await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Osquery), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.NotRun, before.Outcome);
        Assert.Equal("notrun", before.State);
        var rows = (await rig.Commands.ListAsync(new ListChecksRequest(), CancellationToken.None)).Rows!;
        Assert.Equal("notrun", rows.Single(c => c.Id == ModuleSlugs.Osquery).State);
        // Other checks keep their restored result.
        Assert.Equal(ChecksOutcomes.Ok, (await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Sound), CancellationToken.None)).Outcome);

        await rig.Diag.RunAsync(ModuleSlugs.Osquery);
        Assert.Equal(ChecksOutcomes.Ok, (await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Osquery), CancellationToken.None)).Outcome);
    }

    [Fact]
    public async Task Run_all_starts_at_once_and_status_follows_it_to_the_end()
    {
        var rig = await BuildAsync();

        var started = await rig.Commands.RunAsync(new RunChecksRequest(), CancellationToken.None);

        Assert.Equal(ChecksOutcomes.ChecksStarted, started.Outcome);
        Assert.True(started.RunAll);
        Assert.Contains(ModuleSlugs.Network, started.Started);
        var during = await rig.Commands.StatusAsync(new ChecksStatusRequest(), CancellationToken.None);
        Assert.True(during.Running);
        Assert.True(during.RunAll);
        // Hardware inventory goes first, so Network is either running or still waiting its turn.
        Assert.Contains(during.Items, i => i.Id == ModuleSlugs.Network && i.State is "running" or "notrun");

        // A second start while it runs starts nothing.
        var again = await rig.Commands.RunAsync(new RunChecksRequest([ModuleSlugs.Sound]), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.Running, again.Outcome);

        rig.Network.Release();
        await WaitIdleAsync(rig.Screen);
        var after = await rig.Commands.StatusAsync(new ChecksStatusRequest(), CancellationToken.None);
        Assert.False(after.Running);
        Assert.Empty(after.Remaining);
        Assert.Equal("passed", after.Items.Single(i => i.Id == ModuleSlugs.Osquery).State);
        Assert.Equal("warning", after.Items.Single(i => i.Id == ModuleSlugs.Network).State);
    }

    [Fact]
    public async Task Run_runs_only_the_named_checks_and_leaves_the_PC_ticks_alone()
    {
        var rig = await BuildAsync();
        rig.Screen.SelectAll(CheckGroup.Checks, true);

        var started = await rig.Commands.RunAsync(new RunChecksRequest(["osquery", ModuleSlugs.Sound]), CancellationToken.None);

        Assert.Equal(ChecksOutcomes.ChecksStarted, started.Outcome);
        Assert.False(started.RunAll);
        Assert.Equal([ModuleSlugs.Osquery, ModuleSlugs.Sound], started.Started);
        // A run asked for by name doesn't change which tests this PC runs.
        Assert.True(rig.Screen.IsSelected(ModuleSlugs.Network));
        Assert.Equal(0, rig.Saves);
        await WaitIdleAsync(rig.Screen);
        Assert.Equal(DiagnosticStatus.NotRun, rig.Store.Get(ModuleSlugs.Network).Status);
        Assert.Equal(DiagnosticStatus.Ok, rig.Store.Get(ModuleSlugs.Sound).Status);
    }

    [Fact]
    public async Task Run_refuses_unknown_ids_unknown_profiles_and_ids_with_a_profile_without_starting()
    {
        var rig = await BuildAsync();

        var unknown = await rig.Commands.RunAsync(new RunChecksRequest([ModuleSlugs.Sound, "Nope"]), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.UnknownCheck, unknown.Outcome);
        Assert.Equal(["Nope"], unknown.Unknown);

        var profile = await rig.Commands.RunAsync(new RunChecksRequest(Profile: "astronaut"), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.UnknownProfile, profile.Outcome);

        var both = await rig.Commands.RunAsync(new RunChecksRequest([ModuleSlugs.Sound], Office), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.InvalidArgument, both.Outcome);
        Assert.False(rig.Screen.IsBusy);
    }

    [Fact]
    public async Task A_profile_runs_its_checks_that_this_PC_has_and_names_the_turned_off_ones()
    {
        var rig = await BuildAsync();
        rig.Settings.SetEnabled(ModuleSlugs.Sound, false);

        // The shop's Office preset: Network, Sound, Services, UsbPorts; only Network and Sound exist here.
        var started = await rig.Commands.RunAsync(new RunChecksRequest(Profile: Office), CancellationToken.None);

        Assert.Equal(ChecksOutcomes.ChecksStarted, started.Outcome);
        Assert.Equal([ModuleSlugs.Network, ModuleSlugs.Sound], started.Started);
        Assert.Contains(ModuleSlugs.Sound, started.Message);
        rig.Network.Release();
        await WaitIdleAsync(rig.Screen);
    }

    [Fact]
    public async Task Result_reads_not_run_running_and_finished_with_the_pages_report_copy()
    {
        var rig = await BuildAsync();

        Assert.Equal(ChecksOutcomes.UnknownCheck, (await rig.Commands.ResultAsync(new CheckResultRequest("Nope"), CancellationToken.None)).Outcome);
        var notRun = await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Osquery), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.NotRun, notRun.Outcome);
        Assert.Equal("notrun", notRun.State);

        await rig.Commands.RunAsync(new RunChecksRequest(), CancellationToken.None);
        var running = await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Network), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.Running, running.Outcome);
        Assert.Null(running.Report);
        rig.Network.Release();
        await WaitIdleAsync(rig.Screen);

        var done = await rig.Commands.ResultAsync(new CheckResultRequest("osquery"), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.Ok, done.Outcome);
        Assert.Equal(ModuleSlugs.Osquery, done.CheckId);
        Assert.Equal("passed", done.State);
        Assert.Equal(nameof(DiagnosticStatus.Ok), done.Status);
        Assert.NotNull(done.RunId);
        Assert.NotNull(done.CompletedAt);
        Assert.Equal(AreaReportExport.ToJson(ReportCheck.Report), done.Report);
        Assert.Equal(AppBuildInfo.Version, done.Build);
        Assert.Null((await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Network), CancellationToken.None)).Report);
    }

    [Fact]
    public async Task Stop_cancels_the_running_group_and_says_when_nothing_runs()
    {
        var rig = await BuildAsync();
        Assert.Equal(ChecksOutcomes.NotRunning, (await rig.Commands.StopAsync(new StopChecksRequest(), CancellationToken.None)).Outcome);

        await rig.Commands.RunAsync(new RunChecksRequest([ModuleSlugs.Network]), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.Stopping, (await rig.Commands.StopAsync(new StopChecksRequest(), CancellationToken.None)).Outcome);
        await WaitIdleAsync(rig.Screen);
    }

    [Fact]
    public async Task Set_enabled_turns_checks_on_and_off_in_one_save_and_names_what_it_could_not_change()
    {
        var rig = await BuildAsync();

        var off = await rig.Commands.SetEnabledAsync(new SetEnabledChecksRequest(Disable: [ModuleSlugs.Sound, "osquery", "Nope", ModuleSlugs.DriveHealth]), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.ChecksSet, off.Outcome);
        Assert.Equal(["Nope"], off.Unknown);
        Assert.Equal([ModuleSlugs.DriveHealth], off.Unavailable!.Select(c => c.Id));
        Assert.Equal(1, rig.Saves);
        Assert.False(off.Checks.Single(c => c.Id == ModuleSlugs.Sound).Enabled);
        Assert.False(off.Checks.Single(c => c.Id == ModuleSlugs.Osquery).Enabled);
        Assert.True(off.Checks.Single(c => c.Id == ModuleSlugs.Network).Enabled);

        var only = await rig.Commands.SetEnabledAsync(new SetEnabledChecksRequest(Only: [ModuleSlugs.Sound]), CancellationToken.None);
        Assert.Equal([ModuleSlugs.Sound], only.Checks.Where(c => c.Enabled && c.Available).Select(c => c.Id));

        var all = await rig.Commands.SetEnabledAsync(new SetEnabledChecksRequest(All: true), CancellationToken.None);
        Assert.All(all.Checks.Where(c => c.Available), c => Assert.True(c.Enabled));

        var profiles = await rig.Commands.SetEnabledAsync(new SetEnabledChecksRequest(Profiles: [Office]), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.ProfilesSet, profiles.Outcome);
        Assert.Equal([Office], profiles.ActiveProfiles);
        Assert.False(profiles.Checks.Single(c => c.Id == ModuleSlugs.Osquery).Enabled);

        Assert.Equal(ChecksOutcomes.UnknownProfile,
            (await rig.Commands.SetEnabledAsync(new SetEnabledChecksRequest(Profiles: ["astronaut"]), CancellationToken.None)).Outcome);
        Assert.Equal(ChecksOutcomes.InvalidArgument,
            (await rig.Commands.SetEnabledAsync(new SetEnabledChecksRequest(Enable: [ModuleSlugs.Sound], All: true), CancellationToken.None)).Outcome);
        Assert.Equal(ChecksOutcomes.InvalidArgument,
            (await rig.Commands.SetEnabledAsync(new SetEnabledChecksRequest(), CancellationToken.None)).Outcome);
    }

    [Fact]
    public async Task Set_enabled_changes_nothing_while_a_run_is_going()
    {
        var rig = await BuildAsync();
        await rig.Commands.RunAsync(new RunChecksRequest([ModuleSlugs.Network]), CancellationToken.None);

        var busy = await rig.Commands.SetEnabledAsync(new SetEnabledChecksRequest(All: false), CancellationToken.None);

        Assert.Equal(ChecksOutcomes.Busy, busy.Outcome);
        Assert.Equal(0, rig.Saves);
        rig.Network.Release();
        await WaitIdleAsync(rig.Screen);
    }

    [Fact]
    public async Task List_gives_every_check_with_its_availability_and_the_profiles()
    {
        var rig = await BuildAsync();

        var list = await rig.Commands.ListAsync(new ListChecksRequest(), CancellationToken.None);

        Assert.Equal(new[] { ModuleSlugs.DriveHealth, ModuleSlugs.Network, ModuleSlugs.Osquery, ModuleSlugs.Sound },
            list.Checks.Select(c => c.Id).Order(StringComparer.Ordinal));
        Assert.False(list.Checks.Single(c => c.Id == ModuleSlugs.DriveHealth).Available);
        Assert.Equal("No drive found", list.Checks.Single(c => c.Id == ModuleSlugs.DriveHealth).Reason);
        Assert.Equal([.. TestPlan.BuiltInPresets.All.Select(p => p.Id), Office], list.Profiles.Select(p => p.Id));
    }

    [Fact]
    public async Task Quick_runs_only_the_quick_checks_set_and_list_marks_them()
    {
        var store = new ResultStore();
        var settings = new TestSettingsService(new MemoryTestSettingsStore());
        var diag = new DiagnosticsService(store, [
            new ReportCheck(ModuleSlugs.Osquery, ModuleIds.Osquery, "Hardware inventory"),
            new ReportCheck(ModuleSlugs.Programs, ModuleIds.Programs, "Programs & updates")], checks: settings);
        await diag.RedetectAsync();
        var screen = new ChecksScreenState(diag, store);
        var commands = new ChecksCommands(diag, store, screen, settings);

        var list = await commands.ListAsync(new ListChecksRequest(), CancellationToken.None);
        Assert.True(list.Checks.Single(c => c.Id == ModuleSlugs.Osquery).Quick);
        Assert.False(list.Checks.Single(c => c.Id == ModuleSlugs.Programs).Quick);

        Assert.Equal(["Hardware inventory", "Programs & updates"], list.Rows!.Select(r => r.Title));
        Assert.All(list.Rows!, r => Assert.Equal(("check", "run-one", "notrun"), (r.Kind, r.Start, r.State)));

        var started = await commands.RunAsync(new RunChecksRequest(Quick: true), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.ChecksStarted, started.Outcome);
        Assert.False(started.RunAll);
        Assert.Equal([ModuleSlugs.Osquery], started.Started);
        await WaitIdleAsync(screen);
        Assert.Equal(DiagnosticStatus.NotRun, store.Get(ModuleSlugs.Programs).Status);
        var row = (await commands.ListAsync(new ListChecksRequest(), CancellationToken.None)).Rows!.Single(r => r.Id == ModuleSlugs.Osquery);
        Assert.Equal("passed", row.State);
        Assert.Equal(store.Get(ModuleSlugs.Osquery).RunId, row.RunId);
        Assert.Equal("All good", row.Summary);

        var both = await commands.RunAsync(new RunChecksRequest(Profile: "office", Quick: true), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.InvalidArgument, both.Outcome);
    }

    [Fact]
    public async Task Run_one_waits_for_fast_check_and_returns_result_in_one_reply()
    {
        var rig = await BuildAsync();
        rig.Screen.SelectAll(CheckGroup.Checks, true);

        var done = await rig.Commands.RunOneAsync(new RunCheckRequest(" sound ", 5_000), CancellationToken.None);

        Assert.Equal(ChecksOutcomes.Ok, done.Outcome);
        Assert.Equal(ModuleSlugs.Sound, done.CheckId);
        Assert.NotNull(done.RunId);
        Assert.NotNull(done.DurationMs);
        Assert.True(done.DurationMs >= 0);
        Assert.NotNull(done.Result);
        Assert.Equal(ChecksOutcomes.Ok, done.Result!.Outcome);
        Assert.Equal(done.RunId, done.Result.RunId);
        Assert.Equal("passed", done.Result.State);
        Assert.Null(rig.Screen.RunningGroup);
        Assert.Equal(rig.Screen.Modules(CheckGroup.Checks).Count, rig.Screen.SelectedCount(CheckGroup.Checks));
    }

    [Fact]
    public async Task Run_one_returns_check_started_when_wait_elapses_and_keeps_running()
    {
        var rig = await BuildAsync();
        rig.Screen.SelectAll(CheckGroup.Checks, true);

        var started = await rig.Commands.RunOneAsync(new RunCheckRequest(" network ", 50), CancellationToken.None);

        Assert.Equal(ChecksOutcomes.CheckStarted, started.Outcome);
        Assert.Equal(ModuleSlugs.Network, started.CheckId);
        Assert.NotNull(started.RunId);
        Assert.Null(started.Result);
        Assert.NotNull(started.DurationMs);
        Assert.Null(rig.Screen.RunningGroup);
        Assert.Equal(rig.Screen.Modules(CheckGroup.Checks).Count, rig.Screen.SelectedCount(CheckGroup.Checks));
        var result = await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Network), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.Running, result.Outcome);
        Assert.Equal(started.RunId, result.RunId);

        var again = await rig.Commands.RunOneAsync(new RunCheckRequest(ModuleSlugs.Network, 5_000), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.Running, again.Outcome);
        Assert.Equal(started.RunId, again.RunId);
        Assert.Equal(ChecksOutcomes.UnknownCheck, (await rig.Commands.RunOneAsync(new RunCheckRequest("Nope", 5_000), CancellationToken.None)).Outcome);

        rig.Network.Release();
        for (var i = 0; i < 500 && rig.Store.Get(ModuleSlugs.Network).Status == DiagnosticStatus.Running; i++) await Task.Delay(10);
        var done = await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Network), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.Ok, done.Outcome);
        Assert.Equal(started.RunId, done.RunId);
        Assert.Equal("warning", done.State);
    }

    [Fact]
    public async Task Cancel_one_cancels_only_that_running_test_and_checks_the_run_id()
    {
        var store = new ResultStore();
        var cooling = new CancellableTest(ModuleSlugs.Cooling, ModuleIds.Cooling);
        var diag = new DiagnosticsService(store, [new ReportCheck(ModuleSlugs.Sound, ModuleIds.Sound, "Sound"), cooling]);
        await diag.RedetectAsync();
        var screen = new ChecksScreenState(diag, store);
        var commands = new ChecksCommands(diag, store, screen, new TestSettingsService(new MemoryTestSettingsStore()));

        Assert.Equal(ChecksOutcomes.NotRunning, (await commands.CancelOneAsync(new CancelCheckRequest(ModuleSlugs.Cooling), CancellationToken.None)).Outcome);
        Assert.Equal(ChecksOutcomes.UnknownCheck, (await commands.CancelOneAsync(new CancelCheckRequest("Nope"), CancellationToken.None)).Outcome);

        var started = await commands.RunOneAsync(new RunCheckRequest(ModuleSlugs.Cooling, 50), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.CheckStarted, started.Outcome);

        var wrong = await commands.CancelOneAsync(new CancelCheckRequest(ModuleSlugs.Cooling, Guid.NewGuid()), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.RunNotFound, wrong.Outcome);
        Assert.Equal(started.RunId, wrong.RunId);
        Assert.Equal(0, cooling.Cancels);

        var cancelled = await commands.CancelOneAsync(new CancelCheckRequest(ModuleSlugs.Cooling, started.RunId), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.CancelRequested, cancelled.Outcome);
        for (var i = 0; i < 500 && diag.IsRunning(ModuleSlugs.Cooling); i++) await Task.Delay(10);
        Assert.False(diag.IsRunning(ModuleSlugs.Cooling));
        Assert.Equal(1, cooling.Cancels);
    }

    [Fact]
    public async Task Run_one_validates_wait_ms_and_wait_cancellation_leaves_check_running()
    {
        var rig = await BuildAsync();

        Assert.Equal(ChecksOutcomes.InvalidArgument, (await rig.Commands.RunOneAsync(new RunCheckRequest(ModuleSlugs.Sound, 0), CancellationToken.None)).Outcome);
        Assert.Equal(ChecksOutcomes.InvalidArgument, (await rig.Commands.RunOneAsync(new RunCheckRequest(ModuleSlugs.Sound, -5), CancellationToken.None)).Outcome);
        Assert.Equal(ChecksOutcomes.InvalidArgument, (await rig.Commands.RunOneAsync(new RunCheckRequest(ModuleSlugs.Sound, RunCheckRequest.MaxWaitMs + 1), CancellationToken.None)).Outcome);

        using var cts = new CancellationTokenSource(40);
        var started = await rig.Commands.RunOneAsync(new RunCheckRequest(ModuleSlugs.Network, 20_000), cts.Token);
        Assert.Equal(ChecksOutcomes.CheckStarted, started.Outcome);
        Assert.True(rig.Diag.IsRunning(ModuleSlugs.Network));

        rig.Network.Release();
        for (var i = 0; i < 500 && rig.Store.Get(ModuleSlugs.Network).Status == DiagnosticStatus.Running; i++) await Task.Delay(10);
        Assert.Equal(DiagnosticStatus.Warning, rig.Store.Get(ModuleSlugs.Network).Status);
    }

    [Fact]
    public async Task Run_one_returns_skipped_result_immediately_when_check_is_disabled()
    {
        var rig = await BuildAsync();
        await rig.Commands.SetEnabledAsync(new SetEnabledChecksRequest(Disable: [ModuleSlugs.Sound]), CancellationToken.None);

        var reply = await rig.Commands.RunOneAsync(new RunCheckRequest(ModuleSlugs.Sound, 5_000), CancellationToken.None);

        Assert.Equal(ChecksOutcomes.Ok, reply.Outcome);
        Assert.NotNull(reply.Result);
        Assert.Equal("skipped", reply.Result!.State);
    }

    [Fact]
    public async Task Run_one_is_busy_while_a_group_run_holds_the_page()
    {
        var rig = await BuildAsync();
        await rig.Commands.RunAsync(new RunChecksRequest([ModuleSlugs.Network]), CancellationToken.None);

        var busy = await rig.Commands.RunOneAsync(new RunCheckRequest(ModuleSlugs.Sound, 5_000), CancellationToken.None);

        Assert.Equal(ChecksOutcomes.Busy, busy.Outcome);
        Assert.Null(busy.RunId);
        rig.Network.Release();
        await WaitIdleAsync(rig.Screen);
    }

    [Fact]
    public async Task Activity_gives_the_same_json_as_the_pages_activity_data()
    {
        var rig = await BuildAsync();
        var commands = new ChecksCommands(new DiagnosticsService(rig.Store, []), rig.Store, rig.Screen, rig.Settings,
            activityJson: () => """{"checks":[]}""");

        Assert.Equal("""{"checks":[]}""", (await commands.ActivityAsync(new ActivityRequest(), CancellationToken.None)).Json);
        Assert.Equal("{}", (await rig.Commands.ActivityAsync(new ActivityRequest(), CancellationToken.None)).Json);
    }

    [Fact]
    public void Result_fields_are_the_drive_health_figures_its_page_gives()
    {
        var report = new AreaReport([
            new AreaCard(DriveHealthModule.CapacityCardId, "Space", AreaLevel.Ok, "", "", [], []) { TotalBytes = 1000, FreeBytes = 400, UsedBytes = 600 },
            new AreaCard("disk-0", "SSD", AreaLevel.Ok, "", "", [], []),
            new AreaCard("disk-1", "HDD", AreaLevel.Warning, "", "", [], []),
            new AreaCard("disk-2", "USB", AreaLevel.Neutral, "", "", [], [])], "", DiagnosticStatus.Warning);

        var fields = CheckResultFields.For(ModuleSlugs.DriveHealth, report, report)!;

        Assert.Equal("3", fields["reported-drive-count"]);
        Assert.Equal("1", fields["healthy-drive-count"]);
        Assert.Equal("1", fields["warning-drive-count"]);
        Assert.Equal("0", fields["critical-drive-count"]);
        Assert.Equal("1", fields["unknown-drive-count"]);
        Assert.Equal("1000", fields["total-storage-bytes"]);
        Assert.Equal("400", fields["free-storage-bytes"]);
        Assert.Equal("600", fields["used-storage-bytes"]);
    }

    [Fact]
    public void Result_fields_are_the_crash_counts_and_none_for_a_check_whose_page_has_none()
    {
        var report = new AreaReport([
            new AreaCard("crashes", "Crashes", AreaLevel.Warning, "", "", [], []) { EventCount = 5, RecentEventCount = 2 },
            new AreaCard(CrashesModule.HangsCardId, "Hangs", AreaLevel.Ok, "", "", [], []) { EventCount = 0, RecentEventCount = 0 }], "", DiagnosticStatus.Warning);

        var fields = CheckResultFields.For(ModuleSlugs.Crashes, report, report)!;

        Assert.Equal("5", fields["crashes-30-days"]);
        Assert.Equal("2", fields["crashes-7-days"]);
        Assert.Equal("0", fields["hangs-30-days"]);
        Assert.Equal("0", fields["hangs-7-days"]);
        Assert.Null(CheckResultFields.For(ModuleSlugs.Network, report, report));
    }

    [Fact]
    public void The_host_maps_every_checks_message_on_its_web_view()
    {
        var services = new ServiceCollection().AddSingleton<IChecksCommands>(new NoChecks())
            .AddSingleton<IFixCommands>(new FixCommands(new DiagnosticsService(new ResultStore(), []), new ResultStore(),
                new ChecksScreenState(new DiagnosticsService(new ResultStore(), []), new ResultStore()), null))
            .AddSingleton<IStressCommands>(new StressCommands(new DiagnosticsService(new ResultStore(), []), new ResultStore(),
                new ChecksScreenState(new DiagnosticsService(new ResultStore(), []), new ResultStore())))
            .AddSingleton<IWorkflowCommands>(System.Reflection.DispatchProxy.Create<IWorkflowCommands, NoCalls>())
            .AddSingleton<IBenchmarkCommands>(System.Reflection.DispatchProxy.Create<IBenchmarkCommands, NoCalls>())
            .AddSingleton<IAuditCommands>(System.Reflection.DispatchProxy.Create<IAuditCommands, NoCalls>())
            .AddSingleton<IPcInfoCommands>(System.Reflection.DispatchProxy.Create<IPcInfoCommands, NoCalls>()).BuildServiceProvider();
        var handlers = new AppMessageHandlers();

        handlers.MapRpcdCommands(services);

        Assert.Equal(["about.info@1", "audit.run@1", "audit.state@1", "audit.stop@1", "benchmark.act@1", "benchmark.state@1", "changes.state@1", "changes.undo@1", "checks.activity@1", "checks.cancel_one@1", "checks.list@1", "checks.record_start@1", "checks.record_state@1", "checks.result@1", "checks.run@1", "checks.run_one@1", "checks.set_enabled@1",
                "checks.status@1", "checks.stop@1", "fixes.apply@1", "fixes.reboot@1", "fixes.review@1", "fixes.service@1", "fixes.state@1", "fixes.suggestion@1", "fixes.suggestions@1",
                "history.read@1", "memory.cancel@1", "memory.schedule@1", "memory.state@1", "qa.run@1", "qa.state@1", "qa.stop@1", "stress.drive_selftest@1", "stress.gpu_memory@1", "stress.run@1", "stress.state@1", "stress.stop@1", "video.set@1", "video.state@1", "workflow.act@1", "workflow.state@1"],
            handlers.Names.Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Record_commands_report_unavailable_when_no_recorder_and_refuse_bad_links()
    {
        var rig = await BuildAsync();
        Assert.Equal(ChecksOutcomes.RecordUnavailable, (await rig.Commands.RecordStartAsync(new("https://example.test/upload"), CancellationToken.None)).Outcome);
        Assert.Equal(ChecksOutcomes.RecordUnavailable, (await rig.Commands.RecordStateAsync(new(), CancellationToken.None)).Outcome);

        var unavailableRecorder = new RemotePCDiagnostics.Core.Recording.RecordChecksRun(null, rig.Screen, rig.Store);
        var noRecCommands = new ChecksCommands(new DiagnosticsService(rig.Store, []), rig.Store, rig.Screen, rig.Settings, recorder: unavailableRecorder);
        Assert.Equal(ChecksOutcomes.RecordUnavailable, (await noRecCommands.RecordStartAsync(new("https://example.test/upload"), CancellationToken.None)).Outcome);
        Assert.Equal(ChecksOutcomes.RecordUnavailable, (await noRecCommands.RecordStateAsync(new(), CancellationToken.None)).Outcome);

        var rec = new RemotePCDiagnostics.Core.Recording.ChecksRecording(new RemotePCDiagnostics.Core.Recording.CallRecorder(), "1.0.0");
        var recorder = new RemotePCDiagnostics.Core.Recording.RecordChecksRun(rec, rig.Screen, rig.Store);
        var diag = new DiagnosticsService(rig.Store, []);
        var recCommands = new ChecksCommands(diag, rig.Store, rig.Screen, rig.Settings, recorder: recorder);

        var state = await recCommands.RecordStateAsync(new(), CancellationToken.None);
        Assert.Equal((ChecksOutcomes.Ok, "idle", 0), (state.Outcome, state.State, state.Seq));

        var refused = await recCommands.RecordStartAsync(new("not-a-url"), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.RecordRefused, refused.Outcome);
        Assert.NotNull(refused.Message);
    }

    [Fact]
    public void Messages_travel_as_camel_case_json_and_leave_out_empty_fields()
    {
        var reply = new CheckResultReply(ChecksOutcomes.NotRun, ModuleSlugs.Osquery, State: "notrun");
        var json = JsonSerializer.Serialize(reply, ChecksCommandsJson.Default.CheckResultReply);

        Assert.Equal("""{"outcome":"not_run","checkId":"Osquery","state":"notrun","cancelled":false}""", json);
        Assert.Equal(reply, JsonSerializer.Deserialize(json, ChecksCommandsJson.Default.CheckResultReply));
        var request = JsonSerializer.Deserialize("""{"checkIds":["Sound"]}""", ChecksCommandsJson.Default.RunChecksRequest)!;
        Assert.Equal(["Sound"], request.CheckIds);
        Assert.Null(request.Profile);
    }

    [Fact]
    public async Task Result_while_running_includes_started_at_timestamp()
    {
        var rig = await BuildAsync();
        var before = DateTimeOffset.Now.AddSeconds(-2);
        var started = await rig.Commands.RunOneAsync(new RunCheckRequest(ModuleSlugs.Network, 50), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.CheckStarted, started.Outcome);

        var running = await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Network), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.Running, running.Outcome);
        Assert.Equal(started.RunId, running.RunId);
        Assert.NotNull(running.StartedAt);
        Assert.True(running.StartedAt >= before);
        Assert.Null(running.CompletedAt);

        rig.Network.Release();
        for (var i = 0; i < 500 && rig.Diag.IsRunning(ModuleSlugs.Network); i++) await Task.Delay(10);
        Assert.False(rig.Diag.IsRunning(ModuleSlugs.Network));

        var done = await rig.Commands.ResultAsync(new CheckResultRequest(ModuleSlugs.Network), CancellationToken.None);
        Assert.Equal(ChecksOutcomes.Ok, done.Outcome);
        Assert.Null(done.StartedAt);
        Assert.NotNull(done.CompletedAt);
    }

    /// <summary>A check whose result carries an area report, as most built-in checks do.</summary>
    private sealed class ReportCheck(string name, Guid id, string title) : IDiagnosticModule
    {
        public static readonly AreaReport Report = new([new AreaCard("summary", "Summary", AreaLevel.Ok, "All good", "", [], [])], "All good", DiagnosticStatus.Ok);
        public Guid Id => id;
        public string Name => name;
        public string DisplayName => title;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default) =>
            Task.FromResult(new DiagnosticResult(name, DiagnosticStatus.Ok, "All good", DateTimeOffset.Now, Report));
    }

    /// <summary>A check that keeps running until the test releases it (or the run is stopped).</summary>
    /// <summary>A long on-demand test (like Cooling) that runs until its Cancel button is pressed.</summary>
    private sealed class CancellableTest(string name, Guid id) : IDiagnosticModule, RemotePCDiagnostics.Core.Areas.ICancellableScan
    {
        private CancellationTokenSource _run = new();
        public int Cancels;
        public Guid Id => id;
        public string Name => name;
        public string DisplayName => name;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public void Cancel() { Interlocked.Increment(ref Cancels); _run.Cancel(); }
        public async Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default)
        {
            _run = new CancellationTokenSource();
            try { await Task.Delay(Timeout.Infinite, CancellationTokenSource.CreateLinkedTokenSource(ct, _run.Token).Token).ConfigureAwait(false); }
            catch (OperationCanceledException) { }
            return new DiagnosticResult(name, DiagnosticStatus.Warning, "Cancelled", DateTimeOffset.Now) { Cancelled = true };
        }
    }

    private sealed class GatedCheck(string name, Guid id, string title) : IDiagnosticModule
    {
        private readonly TaskCompletionSource _gate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public void Release() => _gate.TrySetResult();
        public Guid Id => id;
        public string Name => name;
        public string DisplayName => title;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public async Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default)
        {
            await _gate.Task.WaitAsync(ct).ConfigureAwait(false);
            return new DiagnosticResult(name, DiagnosticStatus.Warning, "Slow Wi-Fi", DateTimeOffset.Now);
        }
    }

    private sealed class NoDriveCheck : IDetectableModule
    {
        public Guid Id => ModuleIds.DriveHealth;
        public string Name => ModuleSlugs.DriveHealth;
        public string DisplayName => "Drive health & free space";
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<ModuleDetection> DetectAsync(CancellationToken ct = default) => Task.FromResult(ModuleDetection.NotApplicable("No drive found"));
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken ct = default) =>
            Task.FromResult(new DiagnosticResult(Name, DiagnosticStatus.Ok, "ok", DateTimeOffset.Now));
    }

    private sealed class NoChecks : IChecksCommands
    {
        public Task<ChecksList> ListAsync(ListChecksRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<RunChecksReply> RunAsync(RunChecksRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<ChecksStatus> StatusAsync(ChecksStatusRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<StopChecksReply> StopAsync(StopChecksRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<CheckResultReply> ResultAsync(CheckResultRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<SetEnabledChecksReply> SetEnabledAsync(SetEnabledChecksRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<RunCheckReply> RunOneAsync(RunCheckRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<ActivityReply> ActivityAsync(ActivityRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<RecordStartReply> RecordStartAsync(RecordStartRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<RecordStateReply> RecordStateAsync(RecordStateRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
        public Task<CancelCheckReply> CancelOneAsync(CancelCheckRequest request, CancellationToken cancellationToken) => throw new NotSupportedException();
    }
}

/// <summary>Stands in for a command interface whose messages a test only maps, never sends.</summary>
public class NoCalls : System.Reflection.DispatchProxy
{
    protected override object? Invoke(System.Reflection.MethodInfo? targetMethod, object?[]? args) => throw new NotSupportedException();
}
