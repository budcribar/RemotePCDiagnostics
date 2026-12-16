using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Modules.SecurityEssentials;
using RemotePCDiagnostics.Tests.Bios.E2E;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>The Microsoft Store app with no Agent installed: fewer features, no errors, warnings or "turn on Admin Repair Mode" hints.</summary>
public class NoAgentDegradationTests
{
    private static readonly StubElevationContext NoAdmin = new(isProcessElevated: false, isAdminHelperConnected: false);
    private static readonly StubElevationContext Admin = new(isProcessElevated: false, isAdminHelperConnected: true);

    [Fact]
    public void NoAgent_only_when_none_is_installed_and_none_does_admin_work()
    {
        Assert.True(AgentShopPillState.NoAgent(NoAdmin, AgentModeKind.LocalOnly));
        Assert.False(AgentShopPillState.NoAgent(NoAdmin, AgentModeKind.InstalledNotConnected));
        Assert.False(AgentShopPillState.NoAgent(Admin, AgentModeKind.LocalOnly));
        Assert.False(AgentShopPillState.NoAgent(null, AgentModeKind.LocalOnly));
        Assert.False(AgentShopPillState.NoAgent(NoAdmin, null));
    }

    [Fact]
    public void Restricted_badge_shows_only_for_an_installed_agent_without_admin()
    {
        Assert.False(AgentShopPillState.ShowRestrictedBadge(NoAdmin, AgentModeKind.LocalOnly));
        Assert.True(AgentShopPillState.ShowRestrictedBadge(NoAdmin, AgentModeKind.InstalledNotConnected));
        Assert.False(AgentShopPillState.ShowRestrictedBadge(Admin, AgentModeKind.InstalledNotConnected));
    }

    [Fact]
    public void Agent_only_fixes_are_left_out_without_an_agent()
    {
        var dism = new AreaAction(RemediationKind.RepairComponentStore, "Repair");
        var settings = new AreaAction(RemediationKind.OpenSettings, "Open Settings", "ms-settings:sound");
        Assert.True(FixAccess.NeedsAgent(RemediationKind.RepairComponentStore));
        Assert.False(FixAccess.NeedsAgent(RemediationKind.OpenSettings));

        Assert.Equal([settings], FixAccess.Offerable([dism, settings], agent: false));
        Assert.Null(FixAccess.Offerable([dism], agent: false));
        Assert.Equal(2, FixAccess.Offerable([dism, settings], agent: true)!.Count);

        var card = new AreaCard("c", "Card", AreaLevel.Warning, "h", "m", ["A"],
            [new AreaRow(AreaLevel.Warning, ["x"], Actions: [dism]), new AreaRow(AreaLevel.Ok, ["y"], Actions: [settings])], Actions: [dism]);
        var report = new AreaReport([card], "s", DiagnosticStatus.Warning);
        var quiet = FixAccess.Offerable(report, agent: false)!.Cards[0];
        Assert.Null(quiet.Actions);
        Assert.Null(quiet.Rows[0].Actions);
        Assert.Equal([settings], quiet.Rows[1].Actions);
        Assert.Same(report, FixAccess.Offerable(report, agent: true));
    }

    [Fact]
    public void Admin_repair_hint_is_dropped_from_cards_only_when_no_agent_is_installed()
    {
        var card = new AreaCard("restore-points", "System Restore points", AreaLevel.Neutral, "h",
            "Could not read it. " + ElevationService.AdminRepairHint, ["A"], []);
        var report = new AreaReport([card], "s", DiagnosticStatus.Ok);
        Assert.Equal("Could not read it.", FixAccess.WithoutAgentHints(report, noAgent: true)!.Cards[0].Meta);
        Assert.Same(report, FixAccess.WithoutAgentHints(report, noAgent: false));
    }

    [Fact]
    public void A_card_that_failed_only_for_want_of_administrator_rights_is_omitted_without_an_agent()
    {
        var timers = AreaCard.Failed("timers", "Wake timers", "Couldn't read wake timers. " + ElevationService.AdminRepairHint);
        var other = AreaCard.Failed("other", "Other", "Windows didn't answer.");
        var report = new AreaReport([timers, other], "s", DiagnosticStatus.Ok);
        Assert.Same(report, FixAccess.WithoutAgentHints(report, noAgent: false));
        Assert.Equal("other", Assert.Single(FixAccess.WithoutAgentHints(report, noAgent: true)!.Cards).Id);
    }

    [Fact]
    public async Task Sensors_say_nothing_about_administrator_rights_without_an_agent()
    {
        var cpu = new SensorReading("AMD Ryzen 7 5700U", HardwareKind.Cpu, "Core (Tctl/Tdie)", SensorKind.Temperature, 53, null, null, "°C");
        var snap = new SensorSnapshot([cpu], false, "Some readings need administrator rights and may be missing.");
        var quiet = await new LibreHardwareMonitorModule(new FakeSensorProvider(snap), () => true).RefreshAsync(null);
        Assert.Null(((SensorReport)quiet.Payload!).Snapshot.Note);
        Assert.DoesNotContain("administrator", quiet.Message);
        var withAgent = await new LibreHardwareMonitorModule(new FakeSensorProvider(snap), () => false).RefreshAsync(null);
        Assert.NotNull(((SensorReport)withAgent.Payload!).Snapshot.Note);
    }

    [Fact]
    public void Agent_only_cards_and_rows_are_omitted_when_no_agent_is_installed()
    {
        var biosCard = new AreaCard("bios-usb", "USB port BIOS settings", AreaLevel.Neutral, "Needs the Agent",
            "BIOS settings can only be read with administrator rights.", ["Setting", "Value"], [],
            EmptyText: "Needs the Agent: BIOS settings can only be read with administrator rights.");
        var modesCard = new AreaCard("modes", "Thermal modes", AreaLevel.Neutral, "Skipped: Needs the Agent",
            "", ["Mode"], [], EmptyText: "Install the Agent (or turn on Admin Repair Mode).");
        var chargerCard = new AreaCard("charger", "Charger", AreaLevel.Ok, "Plugged in", "", ["Item", "Value"],
            [
                new AreaRow(AreaLevel.Neutral, ["Rated wattage", "Not reported by Windows"]),
                new AreaRow(AreaLevel.Neutral, ["AC adapter device", "Needs the Agent"]),
                new AreaRow(AreaLevel.Neutral, ["Note", "Limited. " + ElevationService.AdminRepairHint]),
            ]);
        var report = new AreaReport([biosCard, modesCard, chargerCard], "s", DiagnosticStatus.Ok);

        // Setup edition (Agent installed but disconnected): keeps all cards & rows intact.
        Assert.Same(report, FixAccess.WithoutAgentHints(report, noAgent: false));

        // Store edition (no Agent): omits Needs-the-Agent cards/rows and strips AdminRepairHint from rows.
        var clean = FixAccess.WithoutAgentHints(report, noAgent: true)!;
        var kept = Assert.Single(clean.Cards);
        Assert.Equal("charger", kept.Id);
        Assert.Equal(2, kept.Rows.Count);
        Assert.DoesNotContain(kept.Rows, r => r.Values.Contains("Needs the Agent"));
        Assert.Equal("Limited.", kept.Rows[1].Values[1]);
    }

    [Fact]
    public void Agent_only_on_demand_modules_are_marked_RequiresAgent_and_hidden_without_agent()
    {
        foreach (var id in new[] { ModuleIds.DismScanHealth, ModuleIds.SfcVerifyOnly, ModuleIds.DiskSurfaceScan, ModuleIds.DriveSelfTest, ModuleIds.BatteryDrain })
            Assert.True(BuiltInModules.Descriptors.Single(d => d.Id == id).RequiresAgent, $"Expected {id} to have RequiresAgent = true");
        // The Linux audit reads files anyone can read, so it needs no Agent.
        Assert.Equal(!OperatingSystem.IsLinux(), BuiltInModules.Descriptors.Single(d => d.Id == ModuleIds.SecurityAudit).RequiresAgent);

        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [
            new OnDemandStub(ModuleIds.CpuStress, ModuleSlugs.CpuStress),
            new OnDemandStub(ModuleIds.DiskSurfaceScan, ModuleSlugs.DiskSurfaceScan),
            new OnDemandStub(ModuleIds.DriveSelfTest, ModuleSlugs.DriveSelfTest),
        ]);
        var noAgentScreen = new ChecksScreenState(diag, store) { HasAgent = () => false };
        Assert.Contains(noAgentScreen.StressModules, m => m.Name == ModuleSlugs.CpuStress);
        Assert.DoesNotContain(noAgentScreen.StressModules, m => m.Name is ModuleSlugs.DiskSurfaceScan or ModuleSlugs.DriveSelfTest);
        var withAgentScreen = new ChecksScreenState(diag, store) { HasAgent = () => true };
        Assert.Contains(withAgentScreen.StressModules, m => m.Name == ModuleSlugs.DiskSurfaceScan);
        Assert.Contains(withAgentScreen.StressModules, m => m.Name == ModuleSlugs.DriveSelfTest);
    }

    [Fact]
    public void Checks_page_leaves_out_combined_integrity_scan_while_no_Agent_is_running()
    {
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [
            new WindowsIntegrityDiagnosticModule(new DismScanHealthModule(new SystemCommandRunner()), new SfcVerifyOnlyModule(new SystemCommandRunner())),
            new OnDemandStub(Guid.NewGuid(), "SomeCheck", includeInRunAll: true),
        ]);
        // The Store app on its own cannot run the combined DISM + SFC check, so it isn't listed (or counted as failed).
        var noAgent = new ChecksScreenState(diag, store) { HasAgent = () => false, NoAgentRunning = () => true };
        Assert.Equal(["SomeCheck"], noAgent.ChecksModules.Select(m => m.Name));
        // An Agent whose service is running but hasn't answered yet: the combined test stays.
        var agentDown = new ChecksScreenState(diag, store) { HasAgent = () => false, NoAgentRunning = () => false };
        Assert.Equal(2, agentDown.ChecksModules.Count);
    }

    [Fact]
    public void Security_audit_and_boot_memory_test_come_and_go_with_the_Agent()
    {
        var running = false;
        var audit = new RemotePCDiagnostics.Core.Security.SecurityAuditModule(new RemotePCDiagnostics.Core.Security.SecurityAuditOptions { AgentReady = () => running });
        var memory = new RemotePCDiagnostics.Modules.WindowsMemoryTest.WindowsMemoryTestModule(agentReady: () => running);
        var store = new ResultStore();
        var diag = new DiagnosticsService(store, [audit, memory]);
        Assert.Empty(diag.Modules);
        Assert.False(diag.CanRun(ModuleSlugs.SecurityAudit));
        Assert.Contains("needs the Agent", audit.NotPresentReason);
        Assert.Contains("needs the Agent", memory.NotPresentReason);

        var touched = new List<string>();
        store.Changed += (_, r) => { lock (touched) touched.Add(r.ModuleName); };
        running = true;
        diag.RefreshPresence();
        Assert.Equal(2, diag.Modules.Count);
        Assert.Null(audit.NotPresentReason);
        lock (touched) Assert.Contains(ModuleSlugs.SecurityAudit, touched); // pages draw again

        running = false;
        diag.RefreshPresence();
        Assert.Empty(diag.Modules);
    }

    [Fact]
    public void Boot_memory_test_stays_hidden_where_Windows_has_none_even_with_an_Agent()
    {
        var m = new RemotePCDiagnostics.Modules.WindowsMemoryTest.WindowsMemoryTestModule(present: false, agentReady: () => true);
        Assert.False(m.IsPresent);
        Assert.Contains("Windows on Arm", m.NotPresentReason);
    }

    private sealed class OnDemandStub(Guid id, string name, bool includeInRunAll = false) : IDiagnosticModule
    {
        public Guid Id => id;
        public string Name => name;
        public string DisplayName => name;
        public bool IncludeInRunAll => includeInRunAll;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken ct = default) => Task.FromResult(ModuleAvailability.Available);
        public Task<DiagnosticResult> RefreshAsync(IProgress<string>? p, CancellationToken ct = default) => Task.FromResult(FakeModule.Ok(name));
    }

    [Fact]
    public void Sensors_without_agent_report_what_was_read_without_a_warning()
    {
        var none = LibreHardwareMonitorModule.BuildReport(new SensorSnapshot([], IsElevated: false));
        Assert.Equal(DiagnosticStatus.Warning, LibreHardwareMonitorModule.ToStatus(none));
        Assert.Equal(DiagnosticStatus.Ok, LibreHardwareMonitorModule.ToStatus(none, noAgent: true));
        Assert.DoesNotContain("Admin Repair Mode", LibreHardwareMonitorModule.Summarize(none, noAgent: true));

        var some = LibreHardwareMonitorModule.BuildReport(new SensorSnapshot([
            new("AMD Ryzen 7 5700U", HardwareKind.Cpu, "Core (Tctl/Tdie)", SensorKind.Temperature, 50, 40, 60, "°C"),
        ], IsElevated: false));
        Assert.Equal("CPU 50°C", LibreHardwareMonitorModule.Summarize(some, noAgent: true));
    }

    [Fact]
    public async Task Agent_or_local_wmi_reads_locally_until_the_agent_connects()
    {
        var local = new LocalWmi();
        var r = await new AgentOrLocalWmiSource(new NotConnected(), local).QueryAsync(@"root\cimv2", "SELECT * FROM Win32_Battery", TestContext.Current.CancellationToken);
        Assert.Null(r.Error);
        Assert.Equal(1, local.Calls);
    }

    [Fact]
    public void Hkcu_registry_fixes_are_gated_without_agent_while_non_registry_fixes_stay_offerable()
    {
        // HKCU registry / user-environment writers are virtualized in MSIX and must require the Agent.
        foreach (var kind in new[]
        {
            RemediationKind.DisableSystemProxy,
            RemediationKind.EnableStorageSense,
            RemediationKind.MovePackageCacheToDevDrive,
            RemediationKind.AllowCapturePrivacy,
        })
        {
            Assert.True(FixAccess.NeedsAgent(kind), $"Expected {kind} to require the Agent");
        }

        // Non-registry user-level fixes (powercfg / WASAPI Core Audio / Settings) remain offerable in Store mode.
        foreach (var kind in new[]
        {
            RemediationKind.SetBalancedPowerPlan,
            RemediationKind.ResetMaxProcessorState,
            RemediationKind.UnmuteAudioEndpoint,
            RemediationKind.RaiseAudioVolume,
            RemediationKind.SetDefaultAudioEndpoint,
            RemediationKind.EnableAudioEndpoint,
            RemediationKind.ResetAudioFormat,
            RemediationKind.ToggleAudioEnhancements,
            RemediationKind.UnmuteAudioSession,
            RemediationKind.EvenAudioBalance,
            RemediationKind.OpenSettings,
        })
        {
            Assert.False(FixAccess.NeedsAgent(kind), $"Expected {kind} to stay offerable without the Agent");
        }

        // MemoryActionType HKCU/HKLM registry writers are gated; non-registry actions stay offerable.
        foreach (var t in new[]
        {
            RemotePCDiagnostics.Core.Optimizations.MemoryActionType.DisableStartup,
            RemotePCDiagnostics.Core.Optimizations.MemoryActionType.DisableTransparency,
            RemotePCDiagnostics.Core.Optimizations.MemoryActionType.DisableSearchHighlights,
            RemotePCDiagnostics.Core.Optimizations.MemoryActionType.SkipOfficeStartScreen,
            RemotePCDiagnostics.Core.Optimizations.MemoryActionType.SetPdfDefaultPrinter,
            RemotePCDiagnostics.Core.Optimizations.MemoryActionType.DisableOfficeOptionalExperiences,
            RemotePCDiagnostics.Core.Optimizations.MemoryActionType.StopSilentAppInstalls,
            RemotePCDiagnostics.Core.Optimizations.MemoryActionType.StopBrowserBackground,
        })
        {
            Assert.True(FixAccess.NeedsAgent(t), $"Expected {t} to require the Agent");
        }

        Assert.False(FixAccess.NeedsAgent(RemotePCDiagnostics.Core.Optimizations.MemoryActionType.CloseApp));
        Assert.False(FixAccess.NeedsAgent(RemotePCDiagnostics.Core.Optimizations.MemoryActionType.EnableBrowserMemorySaver));
        Assert.False(FixAccess.NeedsAgent(RemotePCDiagnostics.Core.Optimizations.MemoryActionType.OpenSettings));
    }

    [Fact]
    public void User_fallback_journal_persists_across_restarts_when_no_agent_is_connected()
    {
        var dir = Path.Combine(Path.GetTempPath(), $"rpd-user-journal-{Guid.NewGuid():N}");
        var userPath = Path.Combine(dir, "changes.json");
        var missingAdminPath = Path.Combine(dir, "nonexistent-admin-dir", "changes.json");
        try
        {
            var rec = RemotePCDiagnostics.Core.Changes.ChangeRecord.New(
                RemotePCDiagnostics.Core.Changes.ChangeKind.PowerPlan, "", "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c",
                "Power plan switched to Balanced", "Local user");

            using (var j1 = new RemotePCDiagnostics.Core.Changes.AgentChangeJournal(new NotConnected(), null, missingAdminPath, null, userPath))
            {
                Assert.True(j1.IsLoaded);
                Assert.Empty(j1.All);
                j1.Add(rec);
                Assert.Equal([rec], j1.All);
                Assert.Equal(0, j1.UnsentCount);
            }

            // Simulate app restart with no Agent: saved user record must still be present and undoable.
            using (var j2 = new RemotePCDiagnostics.Core.Changes.AgentChangeJournal(new NotConnected(), null, missingAdminPath, null, userPath))
            {
                Assert.True(j2.IsLoaded);
                Assert.Equal([rec], j2.All);
                j2.Remove(rec.Id);
                Assert.Empty(j2.All);
            }

            // Simulate second restart after undo: record stays removed.
            using (var j3 = new RemotePCDiagnostics.Core.Changes.AgentChangeJournal(new NotConnected(), null, missingAdminPath, null, userPath))
            {
                Assert.True(j3.IsLoaded);
                Assert.Empty(j3.All);
            }
        }
        finally
        {
            if (Directory.Exists(dir)) Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Store_msix_elevation_falls_back_to_installed_agent_msi_path()
    {
        var root = Path.Combine(Path.GetTempPath(), $"rpd-msix-elev-{Guid.NewGuid():N}");
        var msixDir = Path.Combine(root, "WindowsApps");
        var agentDir = Path.Combine(root, "RemotePCDiagnosticsAgent");
        var installedExe = Path.Combine(agentDir, ElevationService.AdminHelperExeName);
        Directory.CreateDirectory(msixDir);
        Directory.CreateDirectory(agentDir);
        try
        {
            // Neither side-by-side nor installed Agent exists yet -> returns local path.
            Assert.Equal(Path.Combine(msixDir, ElevationService.AdminHelperExeName), ElevationService.ResolveHelperExePath(msixDir, installedExe));

            // After installing the standalone Agent MSI, Store MSIX resolves the installed Agent exe cleanly.
            File.WriteAllText(installedExe, "stub");
            Assert.Equal(installedExe, ElevationService.ResolveHelperExePath(msixDir, installedExe));

            // If a side-by-side Agent exe exists (Setup edition), side-by-side still wins.
            var localExe = Path.Combine(msixDir, ElevationService.AdminHelperExeName);
            File.WriteAllText(localExe, "stub");
            Assert.Equal(localExe, ElevationService.ResolveHelperExePath(msixDir, installedExe));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, recursive: true);
        }
    }

    private sealed class LocalWmi : IWmiSource
    {
        public int Calls;
        public Task<WmiQueryResult> QueryAsync(string ns, string wql, CancellationToken ct = default)
        {
            Calls++;
            return Task.FromResult(new WmiQueryResult(ns, wql, []));
        }
    }

    private sealed class NotConnected : IElevatedCommandBridge
    {
        public bool IsConnected => false;
        public Task<RemotePCDiagnostics.Core.Osquery.ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null) =>
            throw new InvalidOperationException("not connected");
        public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default) => throw new InvalidOperationException();
        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default) => throw new InvalidOperationException();
        public Task<WmiQueryResult> QueryWmiAsync(string wmiNamespace, string wql, CancellationToken ct = default) => throw new InvalidOperationException("must not be asked");
    }
}
