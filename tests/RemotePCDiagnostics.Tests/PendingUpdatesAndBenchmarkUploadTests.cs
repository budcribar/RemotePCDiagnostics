using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.JSInterop;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Drivers;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Preferences;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;

namespace RemotePCDiagnostics.Tests;

public sealed class PendingUpdatesAndBenchmarkUploadTests
{
    private const string UpdateId1 = "11111111-2222-3333-4444-555555555555";
    private const string UpdateId2 = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    // =========================================================================
    // PendingUpdates — ReadAsync / ReadDriversOnlineAsync / Invalidate
    // =========================================================================

    [Fact]
    public async Task PendingUpdates_ReadAsync_and_ReadDriversOnlineAsync_return_null_for_scripted_runner()
    {
        PendingUpdates.Invalidate();
        var commands = new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("")));

        Assert.Null(await PendingUpdates.ReadAsync(commands, CancellationToken.None));
        Assert.Null(await PendingUpdates.ReadDriversOnlineAsync(commands, CancellationToken.None));
        PendingUpdates.Invalidate();
    }

    [Fact]
    public async Task PendingUpdates_online_search_coalesces_caches_within_ttl_and_clears_on_invalidate()
    {
        var online = new PendingUpdates.OnlineDriverSearch(TimeSpan.FromMinutes(15));
        var calls = 0;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sample = new PendingUpdateList(
            [new PendingUpdate(UpdateId1, "Intel Graphics", "", true, "Drivers", 1024, false, false, "", "Intel")],
            RebootRequired: false,
            CheckedOnline: true);

        Task<PendingUpdateList?> Fetch()
        {
            Interlocked.Increment(ref calls);
            started.TrySetResult();
            return WaitAsync();
        }

        async Task<PendingUpdateList?> WaitAsync()
        {
            await release.Task;
            return sample;
        }

        var t1 = online.ReadAsync(Fetch, TimeSpan.FromSeconds(30), CancellationToken.None);
        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var t2 = online.ReadAsync(Fetch, TimeSpan.FromSeconds(30), CancellationToken.None);
        release.SetResult();

        var r1 = await t1;
        var r2 = await t2;
        Assert.NotNull(r1);
        Assert.Same(r1, r2);
        Assert.Equal(1, calls);

        // Second call within TTL hits the cache.
        var r3 = await online.ReadAsync(Fetch, TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.Same(r1, r3);
        Assert.Equal(1, calls);

        // Invalidate clears the cache so the next call fetches fresh data.
        online.Invalidate();
        var r4 = await online.ReadAsync(Fetch, TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.NotNull(r4);
        Assert.Equal(2, calls);

        // Null / failed fetch is never cached.
        online.Invalidate();
        var failCalls = 0;
        Assert.Null(await online.ReadAsync(() => { failCalls++; return Task.FromResult<PendingUpdateList?>(null); }, TimeSpan.FromSeconds(30), CancellationToken.None));
        Assert.Null(await online.ReadAsync(() => { failCalls++; return Task.FromResult<PendingUpdateList?>(null); }, TimeSpan.FromSeconds(30), CancellationToken.None));
        Assert.Equal(2, failCalls);
    }

    [Fact]
    public async Task PendingUpdates_online_search_outlives_a_caller_that_cancels_or_stops_waiting_and_its_late_answer_is_kept()
    {
        var online = new PendingUpdates.OnlineDriverSearch(TimeSpan.FromMinutes(15));
        var calls = 0;
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        async Task<PendingUpdateList?> Fetch()
        {
            Interlocked.Increment(ref calls);
            await release.Task;
            return new PendingUpdateList([], RebootRequired: false, CheckedOnline: true);
        }
        Task<PendingUpdateList?> Ask(TimeSpan wait, CancellationToken ct = default) =>
            online.ReadAsync(Fetch, wait, ct);

        using var first = new CancellationTokenSource();
        var cancelled = Ask(TimeSpan.FromSeconds(30), first.Token);
        var patient = Ask(TimeSpan.FromSeconds(30));
        first.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);
        Assert.Null(await Ask(TimeSpan.FromMilliseconds(20))); // gave up: the card falls back to the local list
        Assert.True(online.IsSearching);

        release.SetResult();
        var answer = await patient;
        Assert.NotNull(answer);
        Assert.NotNull(answer.CheckedAt);
        Assert.False(online.IsSearching);
        Assert.Same(answer, await Ask(TimeSpan.FromMilliseconds(20)));
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task PendingUpdates_online_answer_from_before_an_install_is_not_kept()
    {
        var online = new PendingUpdates.OnlineDriverSearch(TimeSpan.FromMinutes(15));
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var before = online.ReadAsync(async () => { await release.Task; return new PendingUpdateList([], false, CheckedOnline: true); },
            TimeSpan.FromSeconds(30), CancellationToken.None);
        online.Invalidate();
        release.SetResult();
        Assert.NotNull(await before);
        var asked = false;
        await online.ReadAsync(() => { asked = true; return Task.FromResult<PendingUpdateList?>(null); },
            TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.True(asked);
    }

    [Fact]
    public async Task PendingUpdates_ReadAsync_and_ReadDriversOnlineAsync_return_null_on_non_windows()
    {
        if (OperatingSystem.IsWindows()) return;

        var commands = new SystemCommandRunner();
        Assert.Null(await PendingUpdates.ReadAsync(commands, CancellationToken.None));
        Assert.Null(await PendingUpdates.ReadDriversOnlineAsync(commands, CancellationToken.None));
    }

    // =========================================================================
    // PendingUpdates — Parse edge cases
    // =========================================================================

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   \t\r\n  ")]
    [InlineData("{malformed")]
    [InlineData("[]")]
    [InlineData("123")]
    [InlineData("\"string\"")]
    [InlineData("true")]
    [InlineData("""{"RebootRequired":true,"Updates":[]}""")]
    [InlineData("""{"Ok":false,"Updates":[]}""")]
    [InlineData("""{"Ok":"true","Updates":[]}""")]
    public void PendingUpdates_Parse_returns_null_for_invalid_or_non_ok_payloads(string? json)
    {
        Assert.Null(PendingUpdates.Parse(json));
    }

    [Theory]
    [InlineData("""{"Ok":true,"RebootRequired":false}""")]
    [InlineData("""{"Ok":true,"RebootRequired":true,"Updates":null}""")]
    [InlineData("""{"Ok":true,"RebootRequired":false,"Updates":42}""")]
    [InlineData("""{"Ok":true,"RebootRequired":false,"Updates":"none"}""")]
    [InlineData("""{"Ok":true,"RebootRequired":false,"Updates":true}""")]
    public void PendingUpdates_Parse_handles_missing_or_non_collection_updates_property(string json)
    {
        var list = PendingUpdates.Parse(json);
        Assert.NotNull(list);
        Assert.Empty(list.Updates);
    }

    [Fact]
    public void PendingUpdates_Parse_handles_mixed_array_elements_and_size_formats()
    {
        var json = $$"""
            {
              "Ok": true,
              "RebootRequired": false,
              "Updates": [
                null,
                123,
                "not-an-object",
                {"Id": "not-a-guid", "Title": "Ignored"},
                {"Id": "{{UpdateId1}}", "Title": "Numeric Size", "Kb": 5068861, "Driver": false, "Category": null, "SizeBytes": 2048, "Downloaded": true, "MayNeedRestart": false, "Severity": true, "DriverModel": []},
                {"Id": "{{UpdateId2}}", "Title": "Fractional Size", "SizeBytes": "1234.75", "Driver": true, "Downloaded": "true"},
                {"Id": "22222222-2222-2222-2222-222222222222", "Title": "Huge Size", "SizeBytes": "99999999999999999999", "Driver": false},
                {"Id": "33333333-3333-3333-3333-333333333333", "Title": "Invalid Size", "SizeBytes": "not-a-number", "Driver": false}
              ]
            }
            """;

        var list = PendingUpdates.Parse(json);
        Assert.NotNull(list);
        Assert.Equal(4, list.Updates.Count);

        var first = list.Updates[0];
        Assert.Equal(UpdateId1, first.Id);
        Assert.Equal("5068861", first.Kb);
        Assert.Equal("", first.Category);
        Assert.Equal(2048L, first.SizeBytes);
        Assert.True(first.Downloaded);
        Assert.False(first.MayNeedRestart);
        Assert.Equal("", first.Severity);
        Assert.Equal("", first.DriverModel);

        var second = list.Updates[1];
        Assert.Equal(1234L, second.SizeBytes);
        Assert.True(second.Driver);
        Assert.False(second.Downloaded); // string "true" is not JSON true

        Assert.Equal(long.MaxValue, list.Updates[2].SizeBytes);
        Assert.Equal(0L, list.Updates[3].SizeBytes);
    }

    // =========================================================================
    // PendingUpdates — SummarizeFailedHistory edge cases
    // =========================================================================

    [Fact]
    public void PendingUpdates_SummarizeFailedHistory_handles_grouping_cutoffs_and_streaks()
    {
        var now = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
        var exactCutoff = now.AddDays(-PendingUpdates.FailedHistoryDays);

        var entries = new[]
        {
            // Blank title ignored
            new UpdateHistoryEntry("blank-title", "   ", now.AddHours(-1), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, -1),
            // Non-installation operation (0, 2, 3) ignored
            new UpdateHistoryEntry("op-0", "Op Zero", now.AddHours(-1), 0, PendingUpdates.ResultCodeFailed, -1),
            new UpdateHistoryEntry("op-3", "Op Three", now.AddHours(-1), 3, PendingUpdates.ResultCodeFailed, -1),
            // Empty ID grouped case-insensitively by title
            new UpdateHistoryEntry("", "Feature Update X", now.AddDays(-1), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, unchecked((int)0x80070070)),
            new UpdateHistoryEntry("   ", "feature update x", now.AddDays(-3), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, unchecked((int)0x80070070)),
            // Case-insensitive ID grouping + streak broken by prior success (counts only 1 consecutive failure, not 2)
            new UpdateHistoryEntry(UpdateId1.ToUpperInvariant(), "Cumulative A", now.AddDays(-2), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, unchecked((int)0x80070005)),
            new UpdateHistoryEntry(UpdateId1.ToLowerInvariant(), "Cumulative A", now.AddDays(-4), PendingUpdates.OperationInstallation, 2, 0),
            new UpdateHistoryEntry(UpdateId1.ToLowerInvariant(), "Cumulative A", now.AddDays(-6), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, unchecked((int)0x80070005)),
            // Recent failure + older-than-cutoff failure: only recent failure counted
            new UpdateHistoryEntry("old-streak", "Old Streak Update", now.AddDays(-5), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, unchecked((int)0x8024001E)),
            new UpdateHistoryEntry("old-streak", "Old Streak Update", exactCutoff.AddDays(-10), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, unchecked((int)0x8024001E)),
            // Exact cutoff boundary included; 1 second before cutoff excluded
            new UpdateHistoryEntry("on-boundary", "Boundary Included", exactCutoff, PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, 0),
            new UpdateHistoryEntry("past-boundary", "Boundary Excluded", exactCutoff.AddSeconds(-1), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, 0),
            // Defender definition detected by phrase (without KB2267602): 2 failures still ignored (< RepeatFailureCount)
            new UpdateHistoryEntry("def-phrase", "Security Intelligence Update for Microsoft Defender Antivirus", now.AddHours(-2), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, unchecked((int)0x80244022)),
            new UpdateHistoryEntry("def-phrase", "Security Intelligence Update for Microsoft Defender Antivirus", now.AddHours(-4), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, unchecked((int)0x80244022)),
            // Tie-break ordering by Title when LastFailed is identical
            new UpdateHistoryEntry("tie-b", "Zeta Update", now.AddDays(-1), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, 0),
            new UpdateHistoryEntry("tie-a", "Alpha Update", now.AddDays(-1), PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, 0),
        };

        var failed = PendingUpdates.SummarizeFailedHistory(entries, now);

        Assert.Equal(["Alpha Update", "Feature Update X", "Zeta Update", "Cumulative A", "Old Streak Update", "Boundary Included"],
            failed.Select(f => f.Title));
        Assert.Equal(2, failed.Single(f => f.Title == "Feature Update X").FailedAttempts);
        Assert.Equal(1, failed.Single(f => f.Title == "Cumulative A").FailedAttempts);
        Assert.Equal(1, failed.Single(f => f.Title == "Old Streak Update").FailedAttempts);
        Assert.Equal(1, failed.Single(f => f.Title == "Boundary Included").FailedAttempts);
    }

    [Fact]
    public void PendingUpdates_SummarizeFailedHistory_uses_default_clock_when_now_is_null()
    {
        var recent = ReportClock.Now.AddHours(-1);
        var entries = new[]
        {
            new UpdateHistoryEntry(UpdateId1, "Recent Failure", recent, PendingUpdates.OperationInstallation, PendingUpdates.ResultCodeFailed, unchecked((int)0x80070005)),
        };

        var failed = PendingUpdates.SummarizeFailedHistory(entries);
        var item = Assert.Single(failed);
        Assert.Equal("Recent Failure", item.Title);
    }

    // =========================================================================
    // PendingUpdates — DescribeHResult (all switch arms)
    // =========================================================================

    [Theory]
    [InlineData(0, "Unknown error")]
    [InlineData(unchecked((int)0x80070643), "0x80070643 (Installer error (often WinRE partition or .NET))")]
    [InlineData(unchecked((int)0x800F081F), "0x800F081F (Servicing or component store error (try DISM / SFC))")]
    [InlineData(unchecked((int)0x800F0988), "0x800F0988 (Servicing or component store error (try DISM / SFC))")]
    [InlineData(unchecked((int)0x800F0922), "0x800F0922 (Servicing or component store error (try DISM / SFC))")]
    [InlineData(unchecked((int)0x800F0900), "0x800F0900 (Servicing or component store error (try DISM / SFC))")]
    [InlineData(unchecked((int)0x80073701), "0x80073701 (Servicing or component store error (try DISM / SFC))")]
    [InlineData(unchecked((int)0x80070070), "0x80070070 (Not enough free disk space)")]
    [InlineData(unchecked((int)0x80070005), "0x80070005 (Access denied)")]
    [InlineData(unchecked((int)0x8024001E), "0x8024001E (Restart required or update service interrupted)")]
    [InlineData(unchecked((int)0x80240030), "0x80240030 (Restart required or update service interrupted)")]
    [InlineData(unchecked((int)0x80072EE2), "0x80072EE2 (Network or Windows Update server unreachable)")]
    [InlineData(unchecked((int)0x80072EFD), "0x80072EFD (Network or Windows Update server unreachable)")]
    [InlineData(unchecked((int)0x8024402C), "0x8024402C (Network or Windows Update server unreachable)")]
    [InlineData(unchecked((int)0x80244022), "0x80244022 (Network or Windows Update server unreachable)")]
    [InlineData(unchecked((int)0x8024200B), "0x8024200B (Update package failed to install)")]
    [InlineData(unchecked((int)0x80240022), "0x80240022 (Update package failed to install)")]
    [InlineData(unchecked((int)0x80070002), "0x80070002")]
    [InlineData(1, "0x00000001")]
    public void PendingUpdates_DescribeHResult_formats_every_known_and_unknown_code(int hresult, string expected)
    {
        Assert.Equal(expected, PendingUpdates.DescribeHResult(hresult));
    }

    // =========================================================================
    // PendingUpdates — ReadRegistryRebootReasons
    // =========================================================================

    [Fact]
    public void PendingUpdates_ReadRegistryRebootReasons_handles_individual_flags_and_default_non_windows()
    {
        Assert.Empty(PendingUpdates.ReadRegistryRebootReasons(_ => false, (_, _) => false));

        var cbsOnly = PendingUpdates.ReadRegistryRebootReasons(p => p == PendingUpdates.CbsRebootPendingKey, (_, _) => false);
        Assert.Equal(["Component-Based Servicing (CBS)"], cbsOnly);

        var wuOnly = PendingUpdates.ReadRegistryRebootReasons(p => p == PendingUpdates.WuRebootRequiredKey, (_, _) => false);
        Assert.Equal(["Windows Update"], wuOnly);

        var renameOnly = PendingUpdates.ReadRegistryRebootReasons(_ => false, (p, n) => p == PendingUpdates.SessionManagerKey && n == PendingUpdates.PendingFileRenameValue);
        Assert.Equal(["Pending file rename operations"], renameOnly);

        if (!OperatingSystem.IsWindows())
            Assert.Empty(PendingUpdates.ReadRegistryRebootReasons());
    }

    // =========================================================================
    // PendingUpdates — Card & DriverCard & FailedCard branches
    // =========================================================================

    [Fact]
    public void PendingUpdates_Card_software_handles_online_sorting_plural_actions_and_max_rows()
    {
        // Empty online check
        var emptyOnline = PendingUpdates.Card(new PendingUpdateList([], RebootRequired: false, CheckedOnline: true), drivers: false);
        Assert.Equal(AreaLevel.Ok, emptyOnline.Level);
        Assert.Equal("No updates waiting", emptyOnline.Headline);
        Assert.Equal("Checked online with Windows Update just now", emptyOnline.Meta);
        Assert.Equal("Windows Update was checked online just now.", emptyOnline.Note);
        Assert.NotNull(emptyOnline.EmptyText);
        Assert.Null(emptyOnline.Actions);

        // Reboot required without RebootReasons
        var rebootNoReasons = PendingUpdates.Card(new PendingUpdateList([], RebootRequired: true, RebootReasons: []), drivers: false);
        Assert.Equal(AreaLevel.Neutral, rebootNoReasons.Level);
        Assert.Equal("Restart required", rebootNoReasons.Headline);
        Assert.Equal("Windows is waiting for a restart to finish installing updates", rebootNoReasons.Meta);
        Assert.Equal([RemediationKind.ScheduleCleanRestart], rebootNoReasons.Actions!.Select(a => a.Kind));

        // Reboot required solely from PendingFileRenameOperations
        var rebootPendingRename = PendingUpdates.Card(new PendingUpdateList([], RebootRequired: true, RebootReasons: [PendingUpdates.PendingFileRenameReason]), drivers: false);
        Assert.Equal("Restart required", rebootPendingRename.Headline);
        Assert.Contains("pending file operations", rebootPendingRename.Meta, StringComparison.OrdinalIgnoreCase);

        // 55 updates: severity sorted first, then title; capped at MaxRows (50); adds CheckAndInstallWindowsUpdates action
        var updates = Enumerable.Range(1, 55).Select(i => new PendingUpdate(
            Guid.NewGuid().ToString("D"),
            $"Update {i:D2}",
            i == 1 ? "" : $"KB{i:D7}",
            Driver: false,
            Category: i == 1 ? "" : "Updates",
            SizeBytes: i == 1 ? 0 : i * 1024L,
            Downloaded: false,
            MayNeedRestart: i % 2 == 0,
            Severity: i == 55 ? "Critical" : "",
            DriverModel: "")).ToList();

        var many = PendingUpdates.Card(new PendingUpdateList(updates, RebootRequired: false), drivers: false);
        Assert.Equal(AreaLevel.Neutral, many.Level);
        Assert.Equal("55 updates waiting", many.Headline);
        Assert.Equal("Install one at a time, or all at once", many.Meta);
        Assert.Equal(PendingUpdates.MaxRows, many.Rows.Count);
        Assert.Equal("Update 55", many.Rows[0].Values[0]); // Critical severity sorts first
        Assert.Equal("Update 01", many.Rows[1].Values[0]);
        Assert.Equal("", many.Rows[1].Values[1]); // empty Kb/Severity/Category
        Assert.Equal("", many.Rows[1].Values[2]); // SizeBytes == 0 -> ""
        Assert.Equal("No", many.Rows[1].Values[3]);
        Assert.Equal([RemediationKind.CheckAndInstallWindowsUpdates], many.Actions!.Select(a => a.Kind));
    }

    [Fact]
    public void PendingUpdates_Card_drivers_without_vendor_handles_multiple_updates_and_reboot()
    {
        var updates = new[]
        {
            new PendingUpdate(UpdateId1, "Intel Wi-Fi", "", Driver: true, "Drivers", 4096, true, false, "", "Intel Wi-Fi 6E"),
            new PendingUpdate(UpdateId2, "AMD Audio", "", Driver: true, "Drivers", 0, false, true, "Important", "AMD Audio CoProcessor"),
        };

        var card = PendingUpdates.Card(new PendingUpdateList(updates, RebootRequired: true, CheckedOnline: true), drivers: true);
        Assert.Equal(AreaLevel.Neutral, card.Level);
        Assert.Equal("2 driver updates waiting", card.Headline);
        Assert.Equal("AMD Audio", card.Rows[0].Values[0]); // Important severity first
        Assert.Equal("Check & install all driver updates", card.Actions![0].ButtonText);
        Assert.Equal(RemediationKind.ScheduleCleanRestart, card.Actions[1].Kind);
    }

    [Fact]
    public void PendingUpdates_DriverCard_with_vendor_covers_null_wu_online_reboot_and_vendor_row_fields()
    {
        var fullVendorUpdate = new VendorDriverUpdate(
            "Intel Chipset", "Chipset", "1.0.0", "1.2.0", new DateOnly(2026, 10, 15),
            "https://downloads.dell.com/chipset.exe", "https://www.dell.com/notes", 4_194_304, "PKG01");
        var minimalVendorUpdate = new VendorDriverUpdate(
            "Audio Driver", "Audio", "2.0.0", "2.1.0", Released: null,
            "https://downloads.dell.com/audio.exe", DetailsUrl: null, SizeBytes: 0, PackageId: "");

        // 1) WU list is null, vendor has 0 updates
        var nullWuEmptyVendor = PendingUpdates.Card(null, drivers: true, new VendorDriverScan("Dell", [], Compared: 5));
        Assert.Equal(AreaLevel.Neutral, nullWuEmptyVendor.Level);
        Assert.Equal("No driver updates waiting", nullWuEmptyVendor.Headline);
        Assert.Equal("Windows Update couldn't be asked", nullWuEmptyVendor.Meta);
        Assert.Contains("Windows Update couldn't be asked", nullWuEmptyVendor.Note ?? "");
        Assert.Contains("5 packages matched this PC", nullWuEmptyVendor.Note ?? "");
        Assert.NotNull(nullWuEmptyVendor.EmptyText);
        Assert.Null(nullWuEmptyVendor.Actions);

        // 2) WU list is null, vendor has updates
        var nullWuWithVendor = PendingUpdates.Card(null, drivers: true, new VendorDriverScan("Dell", [fullVendorUpdate, minimalVendorUpdate], Compared: 5));
        Assert.Equal(AreaLevel.Neutral, nullWuWithVendor.Level);
        Assert.Equal("2 driver updates waiting", nullWuWithVendor.Headline);
        Assert.Equal("Windows Update couldn't be asked · 2 newer from Dell", nullWuWithVendor.Meta);
        var dellBatch = Assert.Single(nullWuWithVendor.Actions!);
        Assert.Equal(RemediationKind.InstallAllVendorDrivers, dellBatch.Kind);
        Assert.Equal("Install all from Dell", dellBatch.ButtonText);
        Assert.Equal("Dell|PKG01", dellBatch.Target);
        // Sorted by title: Audio Driver first (no PackageId -> no install action), Intel Chipset second (PKG01 -> Install from Dell)
        Assert.Equal("Audio Driver 2.1.0", nullWuWithVendor.Rows[0].Values[0]);
        Assert.Null(nullWuWithVendor.Rows[0].Actions);
        Assert.Equal("", nullWuWithVendor.Rows[0].Values[2]); // SizeBytes == 0
        Assert.DoesNotContain("Released:", nullWuWithVendor.Rows[0].Detail ?? "");
        Assert.DoesNotContain("Package:", nullWuWithVendor.Rows[0].Detail ?? "");
        Assert.DoesNotContain("Release notes:", nullWuWithVendor.Rows[0].Detail ?? "");
        Assert.Contains("Released:", nullWuWithVendor.Rows[1].Detail ?? "");
        Assert.Contains("Package: PKG01", nullWuWithVendor.Rows[1].Detail ?? "");
        Assert.Contains("Release notes: https://www.dell.com/notes", nullWuWithVendor.Rows[1].Detail ?? "");
        Assert.Equal("dell:PKG01", nullWuWithVendor.Rows[1].Key);
        Assert.Equal("Install from Dell", Assert.Single(nullWuWithVendor.Rows[1].Actions!).ButtonText);

        // 3) WU checked online, 0 updates, vendor 0 updates -> Ok
        var allCleanOnline = PendingUpdates.Card(new PendingUpdateList([], RebootRequired: false, CheckedOnline: true), drivers: true, new VendorDriverScan("HP", [], Compared: 1));
        Assert.Equal(AreaLevel.Ok, allCleanOnline.Level);
        Assert.Equal("Checked online with Windows Update and HP just now", allCleanOnline.Meta);
        Assert.Contains("1 package matched this PC", allCleanOnline.Note ?? "");

        // 4) WU reboot required + 2 WU driver updates + vendor update
        var wuTwo = new PendingUpdateList(
            [
                new PendingUpdate(UpdateId1, "WU Driver A", "", true, "Drivers", 1024, false, false, "", "Dev A"),
                new PendingUpdate(UpdateId2, "WU Driver B", "", true, "Drivers", 2048, false, true, "", "Dev B"),
            ],
            RebootRequired: true,
            RebootReasons: ["Windows Update"]);
        var combined = PendingUpdates.Card(wuTwo, drivers: true, new VendorDriverScan("Dell", [fullVendorUpdate], Compared: 3));
        Assert.Equal(AreaLevel.Neutral, combined.Level);
        Assert.Equal("3 driver updates waiting", combined.Headline);
        Assert.Contains("Windows is waiting for a restart to finish installing updates (Windows Update)", combined.Meta);
        Assert.Contains("1 newer from Dell", combined.Meta);
        Assert.Equal(3, combined.Actions!.Count);
        Assert.Equal("Check & install all driver updates", combined.Actions[0].ButtonText);
        Assert.Equal(RemediationKind.InstallAllVendorDrivers, combined.Actions[1].Kind);
        Assert.Equal(RemediationKind.ScheduleCleanRestart, combined.Actions[2].Kind);
    }

    [Fact]
    public void PendingUpdates_FailedCard_covers_null_warning_vs_error_empty_id_no_reboot_and_max_rows()
    {
        Assert.Null(PendingUpdates.FailedCard(null));
        Assert.Null(PendingUpdates.FailedCard(new PendingUpdateList([], false, FailedUpdates: null)));
        Assert.Null(PendingUpdates.FailedCard(new PendingUpdateList([], false, FailedUpdates: [])));

        var now = new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero);
        var failedList = Enumerable.Range(1, 52).Select(i => new FailedUpdate(
            i == 1 ? "" : Guid.NewGuid().ToString("D"),
            $"Failed Update {i:D2}",
            now.AddHours(-i),
            i == 1 ? 0 : unchecked((int)0x80070070),
            i == 1 ? 1 : PendingUpdates.RepeatFailureCount)).ToList();

        var card = PendingUpdates.FailedCard(new PendingUpdateList([], RebootRequired: false, FailedUpdates: failedList));
        Assert.NotNull(card);
        Assert.Equal(PendingUpdates.FailedCardId, card.Id);
        Assert.Equal(AreaLevel.Warning, card.Level);
        Assert.Equal("52 failed updates", card.Headline);
        Assert.Equal(PendingUpdates.MaxRows, card.Rows.Count);

        // First row: 1 attempt -> Warning, empty ID -> Key is null and Detail has no "Update ID:"
        Assert.Equal(AreaLevel.Warning, card.Rows[0].Level);
        Assert.Null(card.Rows[0].Key);
        Assert.DoesNotContain("Update ID:", card.Rows[0].Detail ?? "");
        Assert.Equal("Unknown error", card.Rows[0].Values[3]);

        // Second row: 3 attempts -> Error, non-empty ID -> Key set and Detail has "Update ID:"
        Assert.Equal(AreaLevel.Error, card.Rows[1].Level);
        Assert.NotNull(card.Rows[1].Key);
        Assert.Contains("Update ID:", card.Rows[1].Detail ?? "");

        // RebootRequired == false -> only CheckAndInstallWindowsUpdates action
        var action = Assert.Single(card.Actions!);
        Assert.Equal(RemediationKind.CheckAndInstallWindowsUpdates, action.Kind);
    }

    // =========================================================================
    // BenchmarkUpload — Build / LatestRun / CompareWeight / Detail
    // =========================================================================

    [Fact]
    public void BenchmarkUpload_LatestRun_handles_null_combinations()
    {
        var after = new BenchmarkRun(BenchmarkPhase.After, DateTimeOffset.UtcNow, new BenchmarkConditions(false, 50), []);
        Assert.Null(BenchmarkUpload.LatestRun(null, null));
        Assert.Same(after, BenchmarkUpload.LatestRun(null, after));
    }

    [Fact]
    public void BenchmarkUpload_Build_filters_non_finite_values_and_maps_all_detail_and_condition_fields()
    {
        var when = new DateTimeOffset(2026, 11, 28, 10, 0, 0, TimeSpan.Zero);

        // All non-finite medians -> null
        var nonFiniteRun = new BenchmarkRun(BenchmarkPhase.Before, when, new BenchmarkConditions(null, null),
        [
            new BenchmarkMeasurement(BenchmarkKind.CpuSingle, [double.NaN]),
            new BenchmarkMeasurement(BenchmarkKind.CpuMulti, [double.PositiveInfinity]),
            new BenchmarkMeasurement(BenchmarkKind.DiskLatency, [double.NegativeInfinity]),
        ]);
        Assert.Null(BenchmarkUpload.Build(nonFiniteRun, "m1", "PC1", new BenchmarkHardware()));

        // Developer build (succeeded and failed), Speedometer without browser version, plain detail, mixed finite/infinite samples
        var devSuccess = new DeveloperBuildResult(
            DeveloperLanguage.CSharp, "pin-1", "sha", "10.0.100", 10, 1.2, 5.4, [5.4], 3.2, [3.1, 3.2, 3.3]);
        var devFailed = new DeveloperBuildResult(
            DeveloperLanguage.CSharp, "pin-1", "sha", null, null, null, null, [], null, [], Note: "SDK missing");

        var fullConditions = new BenchmarkConditions(
            OnBattery: true,
            CpuTemperatureC: 68.5,
            PowerPlan: "High performance",
            PowerMode: "Best performance",
            PerformanceLimitPercent: 80,
            PerformanceLimitPowerSource: "ac",
            AcMaxProcessorStatePercent: 95,
            DischargingOnAc: true);

        var run = new BenchmarkRun(
            BenchmarkPhase.Before,
            when,
            fullConditions,
            [
                new BenchmarkMeasurement(BenchmarkKind.CpuSingle, [100.0, 200.0, double.PositiveInfinity], Detail: "custom breakdown"),
                new BenchmarkMeasurement(BenchmarkKind.Speedometer, [18.5], RunIdentity: new SpeedometerRunIdentity("chromium", "Chrome", "   ", "3.1", "headless-new")),
                new BenchmarkMeasurement(BenchmarkKind.DeveloperCSharp, [3.2], DeveloperBuild: devSuccess),
                new BenchmarkMeasurement(BenchmarkKind.DiskLatency, [0.15], DeveloperBuild: devFailed),
            ],
            Completed: false,
            Goal: "  BUILD ");

        var req = BenchmarkUpload.Build(run, "m-id", "DEV-BOX", new BenchmarkHardware(Gpu: "RTX 4070"), appVersion: null);
        Assert.NotNull(req);
        Assert.Equal(AppBuildInfo.Release, req.AppVersion);
        Assert.Equal("Before", req.Phase);
        Assert.Equal(when, req.MeasuredUtc);
        Assert.False(req.Completed);
        Assert.Equal(BenchmarkGoals.Build, req.Goal);

        // Conditions fully copied
        Assert.True(req.Conditions.OnBattery);
        Assert.Equal(68.5, req.Conditions.CpuTemperatureC);
        Assert.Equal("High performance", req.Conditions.PowerPlan);
        Assert.Equal("Best performance", req.Conditions.PowerMode);
        Assert.Equal(80, req.Conditions.PerformanceLimitPercent);
        Assert.Equal("ac", req.Conditions.PerformanceLimitPowerSource);
        Assert.Equal(95, req.Conditions.AcMaxProcessorStatePercent);
        Assert.True(req.Conditions.DischargingOnAc);

        // Mixed samples: finite median kept, non-finite sample dropped from Samples list
        Assert.Equal(200.0, req.Results[0].Value);
        Assert.Equal([100.0, 200.0], req.Results[0].Samples);
        Assert.Equal("custom breakdown", req.Results[0].Detail);

        // Speedometer with blank BrowserVersion has no stray space
        Assert.Equal("Chrome · Speedometer 3.1", req.Results[1].Detail);
        Assert.Equal("chromium|3.1|headless-new", req.Results[1].Comparable);

        // DeveloperBuild detail formatting
        Assert.Equal(devSuccess.FormatDetail(), req.Results[2].Detail);
        Assert.Equal(1.0, req.Results[2].Weight);
        Assert.Equal("SDK missing", req.Results[3].Detail);
    }

    // =========================================================================
    // HardwareIdentityProbe — Parse, MapChassisType, MapArchitecture, MapMemoryType, ReadAsync
    // =========================================================================

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("[]")]
    [InlineData("42")]
    [InlineData("\"hello\"")]
    [InlineData("true")]
    [InlineData("{bad json")]
    public void HardwareIdentityProbe_Parse_returns_empty_hardware_for_non_object_or_invalid_json(string? json)
    {
        Assert.Equal(new BenchmarkHardware(), HardwareIdentityProbe.Parse(json));
    }

    [Fact]
    public void HardwareIdentityProbe_Parse_handles_zero_negative_string_numbers_and_text_overrides()
    {
        // Zero and negative values stay null, except Arch=0 which maps to x86
        var zeros = HardwareIdentityProbe.Parse("""
            {
              "Manufacturer": 123,
              "Model": "   ",
              "Cores": 0,
              "Logical": -4,
              "Memory": 0,
              "MaxClockMhz": 0,
              "MemSpeedMhz": -1,
              "GpuMemBytes": 0,
              "Chassis": 0,
              "MemType": 0,
              "Arch": 0
            }
            """);
        Assert.Null(zeros.Manufacturer);
        Assert.Null(zeros.Model);
        Assert.Null(zeros.Cores);
        Assert.Null(zeros.LogicalProcessors);
        Assert.Null(zeros.MemoryGb);
        Assert.Null(zeros.MaxClockMhz);
        Assert.Null(zeros.MemorySpeedMhz);
        Assert.Null(zeros.GpuMemoryGb);
        Assert.Null(zeros.FormFactor);
        Assert.Null(zeros.MemoryType);
        Assert.Equal("x86", zeros.Architecture);

        // Negative Arch -> null
        Assert.Null(HardwareIdentityProbe.Parse("""{"Arch":-1}""").Architecture);

        // String-encoded numbers parsed cleanly
        var stringNums = HardwareIdentityProbe.Parse("""
            {
              "Cores": "6",
              "Logical": "12",
              "Memory": "8589934592",
              "GpuMemBytes": "2147483648",
              "MaxClockMhz": "3600",
              "MemSpeedMhz": "3200",
              "Chassis": "35",
              "Arch": "12",
              "MemType": "26"
            }
            """);
        Assert.Equal(6, stringNums.Cores);
        Assert.Equal(12, stringNums.LogicalProcessors);
        Assert.Equal(8.0, stringNums.MemoryGb);
        Assert.Equal(2.0, stringNums.GpuMemoryGb);
        Assert.Equal(3600, stringNums.MaxClockMhz);
        Assert.Equal(3200, stringNums.MemorySpeedMhz);
        Assert.Equal("Mini PC", stringNums.FormFactor);
        Assert.Equal("ARM64", stringNums.Architecture);
        Assert.Equal("DDR4", stringNums.MemoryType);

        // Explicit text fields take precedence over numeric codes
        var overrides = HardwareIdentityProbe.Parse("""
            {
              "FormFactor": "Workstation", "Chassis": 10,
              "Architecture": "RISC-V", "Arch": 9,
              "MemoryType": "HBM3", "MemType": 34
            }
            """);
        Assert.Equal("Workstation", overrides.FormFactor);
        Assert.Equal("RISC-V", overrides.Architecture);
        Assert.Equal("HBM3", overrides.MemoryType);
    }

    [Theory]
    [InlineData(3, "Desktop")]
    [InlineData(4, "Desktop")]
    [InlineData(5, "Desktop")]
    [InlineData(6, "Desktop")]
    [InlineData(7, "Desktop")]
    [InlineData(15, "Desktop")]
    [InlineData(16, "Desktop")]
    [InlineData(8, "Laptop")]
    [InlineData(9, "Laptop")]
    [InlineData(10, "Laptop")]
    [InlineData(14, "Laptop")]
    [InlineData(11, "Tablet")]
    [InlineData(30, "Tablet")]
    [InlineData(13, "All-in-One")]
    [InlineData(31, "2-in-1")]
    [InlineData(32, "2-in-1")]
    [InlineData(35, "Mini PC")]
    [InlineData(36, "Mini PC")]
    [InlineData(0, null)]
    [InlineData(2, null)]
    [InlineData(99, null)]
    public void HardwareIdentityProbe_MapChassisType_maps_all_codes(int code, string? expected)
    {
        Assert.Equal(expected, HardwareIdentityProbe.MapChassisType(code));
    }

    [Theory]
    [InlineData(0, "x86")]
    [InlineData(5, "ARM")]
    [InlineData(9, "x64")]
    [InlineData(12, "ARM64")]
    [InlineData(1, null)]
    [InlineData(-1, null)]
    [InlineData(99, null)]
    public void HardwareIdentityProbe_MapArchitecture_maps_all_codes(int code, string? expected)
    {
        Assert.Equal(expected, HardwareIdentityProbe.MapArchitecture(code));
    }

    [Theory]
    [InlineData(20, "DDR")]
    [InlineData(21, "DDR2")]
    [InlineData(24, "DDR3")]
    [InlineData(26, "DDR4")]
    [InlineData(27, "LPDDR")]
    [InlineData(28, "LPDDR2")]
    [InlineData(29, "LPDDR3")]
    [InlineData(30, "LPDDR4")]
    [InlineData(34, "DDR5")]
    [InlineData(35, "LPDDR5")]
    [InlineData(0, null)]
    [InlineData(22, null)]
    [InlineData(99, null)]
    public void HardwareIdentityProbe_MapMemoryType_maps_all_codes(int code, string? expected)
    {
        Assert.Equal(expected, HardwareIdentityProbe.MapMemoryType(code));
    }

    [Fact]
    public async Task HardwareIdentityProbe_ReadAsync_handles_success_failure_timeout_exception_and_cancellation()
    {
        // Success
        var okCmd = new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("""{"Manufacturer":"HP","Model":"ZBook","Cores":8}""")));
        var hw = await HardwareIdentityProbe.ReadAsync(okCmd, CancellationToken.None);
        Assert.Equal("HP", hw.Manufacturer);
        Assert.Equal("ZBook", hw.Model);
        Assert.Equal(8, hw.Cores);

        // Non-zero exit code -> empty
        var failCmd = new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Fail("access denied")));
        Assert.Equal(new BenchmarkHardware(), await HardwareIdentityProbe.ReadAsync(failCmd, CancellationToken.None));

        // TimedOut == true even with exit code 0 -> empty
        var timeoutCmd = new SystemCommandRunner(new ScriptedLauncher((_, _) => new ProcessResult(0, """{"Manufacturer":"HP"}""", "", TimedOut: true)));
        Assert.Equal(new BenchmarkHardware(), await HardwareIdentityProbe.ReadAsync(timeoutCmd, CancellationToken.None));

        // Non-cancellation exception -> swallowed, returns empty
        var throwCmd = new SystemCommandRunner(new ScriptedLauncher((_, _) => throw new InvalidOperationException("WMI broken")));
        Assert.Equal(new BenchmarkHardware(), await HardwareIdentityProbe.ReadAsync(throwCmd, CancellationToken.None));

        // OperationCanceledException when caller token is cancelled -> propagates
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelCmd = new SystemCommandRunner(new ScriptedLauncher((_, _) => throw new OperationCanceledException(cts.Token)));
        await Assert.ThrowsAsync<OperationCanceledException>(() => HardwareIdentityProbe.ReadAsync(cancelCmd, cts.Token));
    }

    // =========================================================================
    // MachineIdentity
    // =========================================================================

    [Fact]
    public void MachineIdentity_Read_handles_empty_guid_invalid_guid_blank_name_and_default_non_windows()
    {
        Assert.Equal("name-my-pc", MachineIdentity.Read("  My-PC  ", () => Guid.Empty.ToString()));
        Assert.Equal("name-my-pc", MachineIdentity.Read("My-PC", () => "not-a-guid"));
        Assert.Equal("name-unknown", MachineIdentity.Read("   ", () => null));
        Assert.Equal("name-unknown", MachineIdentity.Read("", () => null));

        if (!OperatingSystem.IsWindows())
            Assert.Equal("name-linux-box", MachineIdentity.Read("Linux-Box"));
    }

    // =========================================================================
    // ShopRelayClient.UploadBenchmarkAsync — HTTP status & exception branches
    // =========================================================================

    private static BenchmarkUploadRequest SampleUploadRequest(int resultCount = 1) =>
        new(
            MachineId: "machine-1",
            MachineName: "BENCH-PC",
            AppVersion: "1.0.0",
            Hardware: new BenchmarkHardware(Processor: "Ryzen 7", Gpu: "Radeon 780M", Storage: "NVMe 1 TB"),
            Phase: "Before",
            MeasuredUtc: new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero),
            Completed: true,
            Conditions: new BenchmarkUploadConditions(false, 52.0, "Balanced"),
            Results: Enumerable.Range(0, resultCount)
                .Select(i => new BenchmarkUploadResult("CpuSingle", "Processor speed (one core)", "points", false, 1.0, 500 + i, [500 + i]))
                .ToList());

    [Fact]
    public async Task ShopRelayClient_UploadBenchmarkAsync_validates_arguments_key_results_and_endpoint_security()
    {
        var calls = 0;
        var client = new ShopRelayClient(new HttpClient(new StubHttpHandler((_, _, _) =>
        {
            calls++;
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        })));
        var httpsRelay = new Uri("https://relay.peakswc.com:34544");

        await Assert.ThrowsAsync<ArgumentNullException>(() => client.UploadBenchmarkAsync(null!, "rpd_live_abc", SampleUploadRequest()));
        await Assert.ThrowsAsync<ArgumentNullException>(() => client.UploadBenchmarkAsync(httpsRelay, "rpd_live_abc", null!));

        // Prefix-only or empty key
        Assert.IsType<ShopBenchmarkUploadResult.InvalidRequest>(await client.UploadBenchmarkAsync(httpsRelay, "", SampleUploadRequest()));
        Assert.IsType<ShopBenchmarkUploadResult.InvalidRequest>(await client.UploadBenchmarkAsync(httpsRelay, ShopRelayClient.ApiKeyPrefix, SampleUploadRequest()));

        // No results
        var noResults = Assert.IsType<ShopBenchmarkUploadResult.InvalidRequest>(
            await client.UploadBenchmarkAsync(httpsRelay, "rpd_live_abc", SampleUploadRequest(resultCount: 0)));
        Assert.Equal("no_results", noResults.Error);

        // Insecure non-loopback HTTP endpoint
        var insecure = Assert.IsType<ShopBenchmarkUploadResult.InvalidRequest>(
            await client.UploadBenchmarkAsync(new Uri("http://example.com"), "rpd_live_abc", SampleUploadRequest()));
        Assert.Equal("insecure_url", insecure.Error);
        Assert.Equal(0, calls);

        // Loopback HTTP endpoint IS allowed
        var loopbackResult = await client.UploadBenchmarkAsync(new Uri("http://127.0.0.1:5050"), "rpd_live_abc", SampleUploadRequest());
        var uploaded = Assert.IsType<ShopBenchmarkUploadResult.Uploaded>(loopbackResult);
        Assert.Equal("http://127.0.0.1:5050/benchmarks", uploaded.CompareUrl);
        Assert.Null(uploaded.Computers);
        Assert.Equal(1, calls);
    }

    [Fact]
    public async Task ShopRelayClient_UploadBenchmarkAsync_handles_200_fallback_url_and_all_error_status_codes()
    {
        var relay = new Uri("https://relay.peakswc.com:34544");

        // 200 OK with relative compareUrl -> falls back to {shopBase}/benchmarks
        var relClient = CreateRelayClient((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("""{"compareUrl":"/relative","computers":2}""", Encoding.UTF8, "application/json"),
        }));
        var relRes = Assert.IsType<ShopBenchmarkUploadResult.Uploaded>(await relClient.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest()));
        Assert.Equal("https://mcp.peakswc.com/benchmarks", relRes.CompareUrl);
        Assert.Equal(2, relRes.Computers);

        // 402 PaymentRequired
        var payClient = CreateRelayClient((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.PaymentRequired)));
        Assert.IsType<ShopBenchmarkUploadResult.PaymentRequired>(await payClient.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest()));

        // 403 Forbidden with JSON error
        var forbiddenClient = CreateRelayClient((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.Forbidden)
        {
            Content = new StringContent("""{"error":"shop_suspended"}""", Encoding.UTF8, "application/json"),
        }));
        var forbidden = Assert.IsType<ShopBenchmarkUploadResult.InvalidRequest>(await forbiddenClient.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest()));
        Assert.Equal("shop_suspended", forbidden.Error);

        // 404 NotFound with non-JSON body -> falls back to "HTTP 404"
        var notFoundClient = CreateRelayClient((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound)
        {
            Content = new StringContent("Not Found"),
        }));
        var notFound = Assert.IsType<ShopBenchmarkUploadResult.InvalidRequest>(await notFoundClient.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest()));
        Assert.Equal("HTTP 404", notFound.Error);

        // 429 TooManyRequests with JSON error
        var rateClient = CreateRelayClient((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.TooManyRequests)
        {
            Content = new StringContent("""{"error":"rate_limited"}""", Encoding.UTF8, "application/json"),
        }));
        var rate = Assert.IsType<ShopBenchmarkUploadResult.InvalidRequest>(await rateClient.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest()));
        Assert.Equal("rate_limited", rate.Error);

        // 500 InternalServerError -> NetworkError
        var err500Client = CreateRelayClient((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.InternalServerError)));
        var err500 = Assert.IsType<ShopBenchmarkUploadResult.NetworkError>(await err500Client.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest()));
        Assert.Contains("HTTP 500", err500.Message);
    }

    [Fact]
    public async Task ShopRelayClient_UploadBenchmarkAsync_handles_network_timeout_json_and_cancellation_exceptions()
    {
        var relay = new Uri("https://relay.peakswc.com:34544");

        // HttpRequestException -> NetworkError
        var netClient = CreateRelayClient((_, _, _) => throw new HttpRequestException("DNS lookup failed"));
        var net = Assert.IsType<ShopBenchmarkUploadResult.NetworkError>(await netClient.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest()));
        Assert.Contains("DNS lookup failed", net.Message);

        // TaskCanceledException when ct is NOT canceled -> timeout NetworkError
        var timeoutClient = CreateRelayClient((_, _, _) => throw new TaskCanceledException("HttpClient timeout"));
        var timeout = Assert.IsType<ShopBenchmarkUploadResult.NetworkError>(await timeoutClient.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest()));
        Assert.Contains("Timed out uploading benchmark results", timeout.Message);

        // Malformed JSON in 200 OK body -> NetworkError
        var badJsonClient = CreateRelayClient((_, _, _) => Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK)
        {
            Content = new StringContent("{not json", Encoding.UTF8, "application/json"),
        }));
        Assert.IsType<ShopBenchmarkUploadResult.NetworkError>(await badJsonClient.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest()));

        // OperationCanceledException when ct IS canceled -> rethrown
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var cancelClient = CreateRelayClient((_, _, ct) => Task.FromCanceled<HttpResponseMessage>(ct));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelClient.UploadBenchmarkAsync(relay, "rpd_live_k", SampleUploadRequest(), cts.Token));
    }

    // =========================================================================
    // BenchmarkUploader — CanUpload, UploadAsync, concurrency, UploadViaBrowserAsync
    // =========================================================================

    private sealed class StubUploadBridge(bool connected, Func<string, CancellationToken, Task<ShopBenchmarkUploadResult?>>? onUpload = null) : IElevatedCommandBridge
    {
        public bool IsConnected => connected;
        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) => Task.FromResult<ProcessResult?>(null);
        public Task<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => Task.FromResult<RemotePCDiagnostics.Core.Sensors.SensorSnapshot?>(null);
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);
        public Task<ShopBenchmarkUploadResult?> UploadBenchmarkAsync(string payloadJson, CancellationToken ct = default) =>
            onUpload is null ? Task.FromResult<ShopBenchmarkUploadResult?>(null) : onUpload(payloadJson, ct);
    }

    [Fact]
    public void BenchmarkUploader_CanUpload_checks_agent_connection()
    {
        var bench = CreateBenchmarkService();
        var prefs = new PreferencesService(new MemoryPreferencesStore());
        var localSession = new SessionContext(SessionMode.Local);

        var noBridge = new BenchmarkUploader(bench, new AppServices(Preferences: prefs), localSession);
        Assert.False(noBridge.CanUpload);

        var disconnected = new BenchmarkUploader(bench, new AppServices(Preferences: prefs), localSession, new StubUploadBridge(connected: false));
        Assert.False(disconnected.CanUpload);

        var connected = new BenchmarkUploader(bench, new AppServices(Preferences: prefs), localSession, new StubUploadBridge(connected: true));
        Assert.True(connected.CanUpload);
    }

    [Fact]
    public async Task BenchmarkUploader_UploadAsync_covers_noop_no_results_all_outcomes_and_concurrency_guard()
    {
        // 1) !CanUpload -> no-op
        var prefs = new PreferencesService(new MemoryPreferencesStore());
        var session = new SessionContext(SessionMode.Local);
        var noConfigUploader = new BenchmarkUploader(CreateBenchmarkService(), new AppServices(Preferences: prefs), session);
        await noConfigUploader.UploadAsync();
        Assert.Equal(0, noConfigUploader.Seq);
        Assert.Null(noConfigUploader.Message);

        // 2) No measured results -> Failed
        var emptyUploader = new BenchmarkUploader(CreateBenchmarkService(), new AppServices(Preferences: prefs), session, new StubUploadBridge(connected: true));
        await emptyUploader.UploadAsync();
        Assert.True(emptyUploader.Failed);
        Assert.Equal("There are no measured results to upload yet.", emptyUploader.Message);
        Assert.Equal(1, emptyUploader.Seq);
        Assert.NotNull(emptyUploader.LastAt);
        Assert.False(emptyUploader.LastAutomatic);

        var run = new BenchmarkRun(
            BenchmarkPhase.Before,
            new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero),
            new BenchmarkConditions(false, 50, "Balanced"),
            [new BenchmarkMeasurement(BenchmarkKind.CpuSingle, [500])]);
        var commands = new SystemCommandRunner(new ScriptedLauncher((_, _) => ScriptedLauncher.Ok("""{"Manufacturer":"Dell","Model":"XPS"}""")));

        // 3) Uploaded (1 computer, manual) -> singular message
        var u1 = new BenchmarkUploader(
            CreateBenchmarkService(run),
            new AppServices(Preferences: prefs, Commands: commands),
            session,
            new StubUploadBridge(true, (_, _) => Task.FromResult<ShopBenchmarkUploadResult?>(new ShopBenchmarkUploadResult.Uploaded("https://mcp.peakswc.com/benchmarks", 1))));
        await u1.UploadAsync(automatic: false);
        Assert.False(u1.Failed);
        Assert.Equal("https://mcp.peakswc.com/benchmarks", u1.CompareUrl);
        Assert.Contains("Upload from another computer to compare them.", u1.Message ?? "");
        Assert.False(u1.LastAutomatic);

        // 4) Uploaded (3 computers, automatic) -> automatic prefix + plural computers
        var u2 = new BenchmarkUploader(
            CreateBenchmarkService(run),
            new AppServices(Preferences: prefs),
            session,
            new StubUploadBridge(true, (_, _) => Task.FromResult<ShopBenchmarkUploadResult?>(new ShopBenchmarkUploadResult.Uploaded("https://mcp.peakswc.com/benchmarks", 3))));
        await u2.UploadAsync(automatic: true);
        Assert.False(u2.Failed);
        Assert.StartsWith("Uploaded by itself after the pass:", u2.Message ?? "");
        Assert.Contains("3 computers to compare", u2.Message ?? "");
        Assert.True(u2.LastAutomatic);

        // 5) Unauthorized, PaymentRequired, InvalidRequest, NetworkError
        var unauth = new BenchmarkUploader(
            CreateBenchmarkService(run),
            new AppServices(Preferences: prefs),
            session,
            new StubUploadBridge(true, (_, _) => Task.FromResult<ShopBenchmarkUploadResult?>(new ShopBenchmarkUploadResult.Unauthorized())));
        await unauth.UploadAsync();
        Assert.True(unauth.Failed);
        Assert.Contains("didn't accept the shop's API key", unauth.Message ?? "");

        var pay = new BenchmarkUploader(
            CreateBenchmarkService(run),
            new AppServices(Preferences: prefs),
            session,
            new StubUploadBridge(true, (_, _) => Task.FromResult<ShopBenchmarkUploadResult?>(new ShopBenchmarkUploadResult.PaymentRequired())));
        await pay.UploadAsync();
        Assert.True(pay.Failed);
        Assert.Contains("subscription", pay.Message ?? "");

        var badReq = new BenchmarkUploader(
            CreateBenchmarkService(run),
            new AppServices(Preferences: prefs),
            session,
            new StubUploadBridge(true, (_, _) => Task.FromResult<ShopBenchmarkUploadResult?>(new ShopBenchmarkUploadResult.InvalidRequest("bad_payload"))));
        await badReq.UploadAsync();
        Assert.True(badReq.Failed);
        Assert.Contains("bad_payload", badReq.Message ?? "");

        var netErr = new BenchmarkUploader(
            CreateBenchmarkService(run),
            new AppServices(Preferences: prefs),
            session,
            new StubUploadBridge(true, (_, _) => Task.FromResult<ShopBenchmarkUploadResult?>(new ShopBenchmarkUploadResult.NetworkError("offline"))));
        await netErr.UploadAsync();
        Assert.True(netErr.Failed);
        Assert.Contains("offline", netErr.Message ?? "");

        // 6) Concurrency guard: second call while first is in-flight returns immediately
        var tcs = new TaskCompletionSource<ShopBenchmarkUploadResult?>();
        var calls = 0;
        var concurrent = new BenchmarkUploader(
            CreateBenchmarkService(run),
            new AppServices(Preferences: prefs),
            session,
            new StubUploadBridge(true, (_, _) =>
            {
                Interlocked.Increment(ref calls);
                return tcs.Task;
            }));
        var firstTask = concurrent.UploadAsync();
        Assert.True(concurrent.Uploading);
        await concurrent.UploadAsync(); // ignored while first is in-flight
        tcs.SetResult(new ShopBenchmarkUploadResult.Uploaded("https://mcp.peakswc.com/benchmarks", 1));
        await firstTask;
        Assert.False(concurrent.Uploading);
        Assert.Equal(1, calls);
        Assert.Equal(1, concurrent.Seq);
    }

    [Fact]
    public async Task BenchmarkUploader_UploadViaBrowserAsync_covers_empty_success_errors_and_exception()
    {
        var session = new SessionContext(SessionMode.Local);

        // No measured results
        var emptyUploader = new BenchmarkUploader(CreateBenchmarkService(), new AppServices(), session);
        await emptyUploader.UploadViaBrowserAsync(new FakeJsRuntime("{}"));
        Assert.True(emptyUploader.Failed);
        Assert.Equal("There are no measured results to upload yet.", emptyUploader.Message);

        var run = new BenchmarkRun(
            BenchmarkPhase.After,
            new DateTimeOffset(2026, 11, 28, 12, 0, 0, TimeSpan.Zero),
            new BenchmarkConditions(false, 49, "Balanced"),
            [new BenchmarkMeasurement(BenchmarkKind.CpuSingle, [600])]);

        // Success (1 computer)
        var ok1 = new BenchmarkUploader(CreateBenchmarkService(run), new AppServices(), session);
        await ok1.UploadViaBrowserAsync(new FakeJsRuntime("""{"ok":true,"status":201,"compareUrl":"https://admin.example/benchmarks","computers":1}"""));
        Assert.False(ok1.Failed);
        Assert.Equal("https://admin.example/benchmarks", ok1.CompareUrl);
        Assert.Contains("Upload from another computer", ok1.Message ?? "");

        // Success (4 computers)
        var ok4 = new BenchmarkUploader(CreateBenchmarkService(run), new AppServices(), session);
        await ok4.UploadViaBrowserAsync(new FakeJsRuntime("""{"ok":true,"status":201,"compareUrl":"https://admin.example/benchmarks","computers":4}"""));
        Assert.False(ok4.Failed);
        Assert.Contains("4 computers to compare", ok4.Message ?? "");

        // 401
        var r401 = new BenchmarkUploader(CreateBenchmarkService(run), new AppServices(), session);
        await r401.UploadViaBrowserAsync(new FakeJsRuntime("""{"ok":false,"status":401}"""));
        Assert.True(r401.Failed);
        Assert.Contains("Sign in", r401.Message ?? "");

        // 402
        var r402 = new BenchmarkUploader(CreateBenchmarkService(run), new AppServices(), session);
        await r402.UploadViaBrowserAsync(new FakeJsRuntime("""{"ok":false,"status":402}"""));
        Assert.True(r402.Failed);
        Assert.Contains("subscription", r402.Message ?? "");

        // 500 with error text and without error text
        var r500WithErr = new BenchmarkUploader(CreateBenchmarkService(run), new AppServices(), session);
        await r500WithErr.UploadViaBrowserAsync(new FakeJsRuntime("""{"ok":false,"status":500,"error":"db_down"}"""));
        Assert.True(r500WithErr.Failed);
        Assert.Contains("db_down", r500WithErr.Message ?? "");

        var r500NoErr = new BenchmarkUploader(CreateBenchmarkService(run), new AppServices(), session);
        await r500NoErr.UploadViaBrowserAsync(new FakeJsRuntime("""{"ok":false,"status":503}"""));
        Assert.True(r500NoErr.Failed);
        Assert.Contains("HTTP 503", r500NoErr.Message ?? "");

        // JS exception
        var jsThrow = new BenchmarkUploader(CreateBenchmarkService(run), new AppServices(), session);
        await jsThrow.UploadViaBrowserAsync(new FakeJsRuntime(throwMessage: "JS disconnected"));
        Assert.True(jsThrow.Failed);
        Assert.Contains("JS disconnected", jsThrow.Message ?? "");
    }

    [Fact]
    public void FailedUpdates_AttachRunningProcesses_MatchesApps_SkipsProtected_AndAddsCloseAndRetryAction()
    {
        var now = new DateTimeOffset(2026, 11, 30, 12, 0, 0, TimeSpan.Zero);
        var failed = new List<FailedUpdate>
        {
            new("u1", "9WZDNCRFJ3TJ-Microsoft.WindowsTerminal", now, unchecked((int)0x80073D02), 2),
            new("u2", "2026-11 Cumulative Update for Windows 11 (KB5039999)", now, unchecked((int)0x80070643), 1),
        };
        var running = new List<(string ProcessName, string? ExecutablePath)>
        {
            ("WindowsTerminal", @"C:\Program Files\WindowsApps\Microsoft.WindowsTerminal_1.21.0.0_x64\WindowsTerminal.exe"),
            ("explorer", @"C:\Windows\explorer.exe"),
            ("RemotePCDiagnostics.Host", @"C:\Program Files\RemotePCDiagnostics\RemotePCDiagnostics.Host.exe"),
            ("svchost", @"C:\Windows\System32\svchost.exe"),
        };

        var attached = PendingUpdates.AttachRunningProcesses(failed, running);
        Assert.Equal(["WindowsTerminal"], attached[0].RunningProcesses);
        Assert.Null(attached[1].RunningProcesses);

        var card = PendingUpdates.FailedCard(new PendingUpdateList([], RebootRequired: false, FailedUpdates: attached));
        Assert.NotNull(card);
        Assert.Contains("Currently running: WindowsTerminal", card!.Rows[0].Detail);
        Assert.Contains("Currently running: WindowsTerminal", card.Note);
        var closeAction = card.Actions!.First();
        Assert.Equal(RemediationKind.CheckAndInstallWindowsUpdates, closeAction.Kind);
        Assert.Equal("Close running apps & retry updates", closeAction.ButtonText);
        Assert.Equal("close:WindowsTerminal", closeAction.Target);

        Assert.True(PendingUpdates.TryParseCloseAndUpdateTarget("close:WindowsTerminal,explorer,WindowsTerminal", out var parsed));
        Assert.Equal(["WindowsTerminal"], parsed);
    }

    [Fact]
    public async Task RemediationService_CloseAndRetryUpdates_StopsAppsBeforeRunningWindowsUpdate()
    {
        var calls = new List<string>();
        var launcher = new ScriptedLauncher((file, args) =>
        {
            var joined = string.Join(" ", args);
            calls.Add(joined);
            if (joined.Contains("WindowsTerminal", StringComparison.OrdinalIgnoreCase))
                return ScriptedLauncher.Ok("""{"FreedMemoryBytes":1048576}""");
            return ScriptedLauncher.Ok("""{"Available":1,"Installed":1,"RebootRequired":false,"Titles":["Terminal"]}""");
        });
        var rem = new RemediationService(new SystemCommandRunner(launcher), new SessionContext(SessionMode.Local));
        var action = new AreaAction(RemediationKind.CheckAndInstallWindowsUpdates, "Close running apps & retry updates", "close:WindowsTerminal", "WindowsTerminal");

        var plan = rem.Plan(action);
        Assert.NotNull(plan);
        Assert.Equal("Close running apps & retry Windows updates?", plan!.Title);
        Assert.Contains("WindowsTerminal", plan.WhatItIs);

        var res = await rem.ExecuteAsync(action);
        Assert.True(res.Success);
        Assert.Equal(2, calls.Count);
        Assert.Contains("WindowsTerminal", calls[0]);
        Assert.StartsWith("Closed WindowsTerminal. ", res.Message);
    }

    // =========================================================================
    // Test helpers
    // =========================================================================

    private static ShopRelayClient CreateRelayClient(Func<HttpRequestMessage, string, CancellationToken, Task<HttpResponseMessage>> respond) =>
        new(new HttpClient(new StubHttpHandler(respond)));

    private static BenchmarkService CreateBenchmarkService(BenchmarkRun? before = null, BenchmarkRun? after = null)
    {
        var state = new BenchmarkState(new BenchmarkSettings(), Before: before, After: after);
        return new BenchmarkService(new BenchmarkRunner(new NoOpBenchmarkProbes()), new InMemoryBenchmarkStore(state));
    }

    private sealed class StubHttpHandler(Func<HttpRequestMessage, string, CancellationToken, Task<HttpResponseMessage>> respond) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
            return await respond(request, body, cancellationToken).ConfigureAwait(false);
        }
    }

    private sealed class InMemoryBenchmarkStore(BenchmarkState? initial) : IBenchmarkStore
    {
        private BenchmarkState? _state = initial;
        public BenchmarkState? Load() => _state;
        public void Save(BenchmarkState state) => _state = state;
    }

    private sealed class NoOpBenchmarkProbes : IBenchmarkProbes
    {
        public BenchmarkConditions ReadConditions() => throw new NotSupportedException();
        public Task<IdleSample?> SampleIdleAsync(TimeSpan duration, CancellationToken ct) => throw new NotSupportedException();
        public Task<double?> StartProgramAsync(BuiltInProgram program, CancellationToken ct) => throw new NotSupportedException();
        public Task<double?> DiskRandomReadIopsAsync(TimeSpan duration, CancellationToken ct) => throw new NotSupportedException();
        public Task<IReadOnlyList<WinEvent>> ReadBootEventsAsync(CancellationToken ct) => throw new NotSupportedException();
    }

    private sealed class FakeJsRuntime(string? jsonResult = null, string? throwMessage = null) : IJSRuntime
    {
        private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web);

#pragma warning disable BL0016 // Test double implementing IJSRuntime, not a component JS interop call site
        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, object?[]? args) =>
            ReturnResult<TValue>();

        public ValueTask<TValue> InvokeAsync<TValue>(string identifier, CancellationToken cancellationToken, object?[]? args) =>
            ReturnResult<TValue>();
#pragma warning restore BL0016

        private ValueTask<TValue> ReturnResult<TValue>()
        {
            if (throwMessage is not null)
                return ValueTask.FromException<TValue>(new JSException(throwMessage));
            var value = JsonSerializer.Deserialize<TValue>(jsonResult ?? "{}", Json)!;
            return ValueTask.FromResult(value);
        }
    }
}
