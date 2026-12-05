using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Simulation;
using RemotePCDiagnostics.Core.Stress;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Benchmarks;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.Tests.Replay;

namespace RemotePCDiagnostics.Tests.Simulation;

/// <summary>The simulated PC (docs/simulation.md): fixes change what the checks read next, undo takes it off, nothing reaches the PC.</summary>
[Collection(nameof(HardwareCallScannerTests))]
public class SimulatedPcTests
{
    private const string Firewall = @"root\StandardCimv2";
    private const string FirewallQuery = "SELECT Name, Enabled FROM MSFT_NetFirewallProfile";

    private static string SampleFolder => RecordingLibrary.All()["sample/sample-laptop"];

    private static readonly FixEffect DomainFirewallOff = new()
    {
        Id = "firewall-domain-off", Tool = "netsh.exe", Args = ["advfirewall", "set", "domainprofile", "state", "off"], StdOut = "Ok.",
        Edits = [new RowEdit { Kind = RecordedCall.WmiKind, QueryContains = "MSFT_NetFirewallProfile", Where = new() { ["Name"] = "Domain" }, Set = new() { ["Enabled"] = "0" } }],
    };

    private static readonly FixEffect DomainFirewallOn = new()
    {
        Id = "firewall-domain-on", Tool = "netsh.exe", Args = ["advfirewall", "set", "domainprofile", "state", "on"], StdOut = "Ok.",
        Undoes = "firewall-domain-off",
    };

    private static async Task<JsonElement> DomainEnabledAsync(IWmiSource wmi)
    {
        var result = await wmi.QueryAsync(Firewall, FirewallQuery);
        Assert.Null(result.Error);
        return result.Rows!.Single(r => r.Values["Name"].GetString() == "Domain").Values["Enabled"];
    }

    [Fact]
    public async Task A_fix_changes_the_next_answer_and_its_undo_takes_it_off()
    {
        var replay = new RecordingReplay(MachineRecording.Load(SampleFolder));
        var state = new SimulationState(folder: null);
        replay.AnswerTransform = state.Transform;
        var gaps = new SimulationGaps();
        var launcher = new SimulatedProcessLauncher(new FixEffectCatalog([DomainFirewallOff, DomainFirewallOn]), state, replay.Launcher, gaps);

        Assert.Equal(1, (await DomainEnabledAsync(replay.Wmi)).GetInt32());

        var off = await launcher.RunAsync(@"C:\Windows\System32\NETSH.EXE", ["advfirewall", "set", "domainprofile", "state", "off"], TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(0, off.ExitCode);
        Assert.Equal("Ok.", off.StdOut);
        var changed = await DomainEnabledAsync(replay.Wmi);
        Assert.Equal(JsonValueKind.Number, changed.ValueKind);
        Assert.Equal(0, changed.GetInt32());

        // Other profiles are untouched.
        var all = await replay.Wmi.QueryAsync(Firewall, FirewallQuery);
        Assert.All(all.Rows!.Where(r => r.Values["Name"].GetString() != "Domain"), r => Assert.Equal(1, r.Values["Enabled"].GetInt32()));

        await launcher.RunAsync("netsh.exe", ["advfirewall", "set", "domainprofile", "state", "on"], TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Equal(1, (await DomainEnabledAsync(replay.Wmi)).GetInt32());
        Assert.Empty(state.Applied);
        Assert.Empty(gaps.All);
    }

    [Fact]
    public async Task An_unknown_command_is_a_gap_and_runs_nothing()
    {
        var replay = new RecordingReplay(MachineRecording.Load(SampleFolder));
        var gaps = new SimulationGaps();
        var launcher = new SimulatedProcessLauncher(FixEffectCatalog.Empty, new SimulationState(null), replay.Launcher, gaps);

        var result = await launcher.RunAsync("sc.exe", ["config", "wuauserv", "start=", "auto"], TimeSpan.FromSeconds(5), CancellationToken.None);

        Assert.Equal(1, result.ExitCode);
        Assert.Equal(SimulatedProcessLauncher.NotSimulated, result.StdErr);
        Assert.Equal(["command sc.exe config wuauserv start= auto"], gaps.All);
    }

    [Fact]
    public void Edits_only_set_columns_the_row_already_has_and_keep_their_kind()
    {
        var state = new SimulationState(null);
        state.Apply("x", [new RowEdit { Where = new() { ["Name"] = "domain" }, Set = new() { ["Enabled"] = "false", ["Invented"] = "1", ["Label"] = "7" } }], DateTimeOffset.UnixEpoch);
        var row = new Dictionary<string, JsonElement>
        {
            ["Name"] = JsonDocument.Parse("\"Domain\"").RootElement,
            ["Enabled"] = JsonDocument.Parse("true").RootElement,
            ["Label"] = JsonDocument.Parse("\"old\"").RootElement,
        };
        var changed = state.Transform("k", new RecordedCall { Kind = RecordedCall.WmiKind, Rows = [row] });

        var got = Assert.Single(changed.Rows!);
        Assert.Equal(JsonValueKind.False, got["Enabled"].ValueKind);
        Assert.Equal("7", got["Label"].GetString());
        Assert.False(got.ContainsKey("Invented"));
        Assert.Equal(JsonValueKind.True, row["Enabled"].ValueKind); // the recording itself is never changed
    }

    [Fact]
    public void Changes_survive_a_restart_and_reset_forgets_them()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-sim-").FullName;
        try
        {
            new SimulationState(folder).Apply("firewall-domain-off", DomainFirewallOff.Edits, DateTimeOffset.UnixEpoch);
            var reloaded = new SimulationState(folder);
            Assert.Equal("firewall-domain-off", Assert.Single(reloaded.Applied).EffectId);
            reloaded.Reset();
            Assert.Empty(new SimulationState(folder).Applied);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void Fix_effects_load_from_json_with_comments()
    {
        var catalog = FixEffectCatalog.Parse("""
            [
              // Windows Update service back to automatic
              { "id": "wuauserv-auto", "tool": "sc.exe", "args": ["config", "wuauserv", "start=", "auto"], "stdOut": "[SC] ChangeServiceConfig SUCCESS",
                "edits": [ { "kind": "wmi", "queryContains": "win32_service", "where": { "Name": "wuauserv" }, "set": { "StartMode": "Auto" } } ] },
            ]
            """);
        var effect = Assert.Single(catalog.Effects);
        Assert.Same(effect, catalog.Find(@"C:\Windows\system32\SC.exe", ["config", "wuauserv", "start=", "auto"]));
        Assert.Null(catalog.Find("sc.exe", ["config", "wuauserv", "start=", "disabled"]));
        Assert.Equal("Auto", effect.Edits[0].Set["StartMode"]);
    }

    [Fact]
    public void The_simulated_cpu_workload_gives_the_same_answer_every_time_without_working()
    {
        var workload = new SimulatedCpuWorkload(TimeSpan.Zero);
        var a = workload.Compute(42, 5_000_000);
        var sw = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < 1000; i++) Assert.Equal(a, workload.Compute(42, 5_000_000));
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(1), $"took {sw.Elapsed}");
    }

    [Fact]
    public void The_simulated_gpu_answers_the_stress_kernel_correctly()
    {
        var open = new SimulatedGpuDeviceFactory(TimeSpan.Zero).Open();
        using var device = open.Device!;
        var batch = device.RunBatch(7, 100);
        for (uint i = 0; i < batch.Output.Length; i++) Assert.Equal(GpuStressKernel.Reference(7, i, 100), batch.Output[i]);
    }

    [Fact]
    public void Simulate_needs_a_recording_and_otherwise_stays_off()
    {
        Assert.Null(SimulationOptions.FromArgs(["--minimized"]));
        Assert.Throws<ArgumentException>(() => SimulationOptions.FromArgs(["--simulate"]));
        Assert.Throws<ArgumentException>(() => SimulationOptions.FromArgs(["--simulate", "--simulate-recording", "/no/such/folder"]));
        var options = SimulationOptions.FromArgs(["--simulate", "--simulate-recording", SampleFolder, "--simulate-name", "LAB-1 (simulated)", "--simulate-state", "/tmp/rpcd-sim-x"]);
        Assert.NotNull(options);
        Assert.Equal("LAB-1 (simulated)", options.ComputerName);
        Assert.Equal(Path.Combine(SampleFolder, "fix-effects.json"), options.FixEffectFiles[0]);
    }

    [Fact]
    public async Task Setup_puts_the_simulated_pc_behind_the_app_services()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-sim-").FullName;
        try
        {
            File.WriteAllText(Path.Combine(folder, SimulationOptions.FixEffectsFile), JsonSerializer.Serialize(new[] { DomainFirewallOff }, new JsonSerializerOptions(JsonSerializerDefaults.Web)));
            var services = new ServiceCollection();
            services.AddSingleton(new SystemCommandRunner());
            services.AddSingleton<IWmiSource>(new SystemWmiSource());
            var options = new SimulationOptions("LAB-1 (simulated)", SampleFolder, folder, [Path.Combine(folder, SimulationOptions.FixEffectsFile)]);

            var said = SimulationSetup.Apply(services, options);
            using var sp = services.BuildServiceProvider();

            Assert.True(SimulationMode.IsOn);
            var machine = sp.GetRequiredService<RemotePCDiagnostics.Core.Platform.IMachineEnvironment>();
            Assert.True(machine.Simulated);
            Assert.Equal("LAB-1 (simulated)", machine.ComputerName);
            Assert.Contains("LAB-1 (simulated)", said);
            var runner = sp.GetRequiredService<SystemCommandRunner>();
            Assert.IsType<SimulatedProcessLauncher>(runner.Launcher);
            Assert.IsType<SimulatedAgentBridge>(sp.GetRequiredService<IElevatedCommandBridge>());
            Assert.IsType<SimulatedCpuWorkload>(sp.GetRequiredService<ICpuWorkload>());
            Assert.Same(SimulatedEventLog.For(folder), sp.GetRequiredService<RemotePCDiagnostics.Core.History.IHistoryStore>());
            Assert.Equal(Path.Combine(folder, "agent", "agent.json"), Environment.GetEnvironmentVariable("RPD_AGENT_CONFIG_PATH")); // the simulated Agent's files

            await runner.RunAsync("netsh.exe", ["advfirewall", "set", "domainprofile", "state", "off"], CancellationToken.None);
            Assert.Equal(0, (await DomainEnabledAsync(sp.GetRequiredService<IWmiSource>())).GetInt32());
            Assert.Single(new SimulationState(folder).Applied); // saved, so it survives a restart
        }
        finally
        {
            SimulationMode.ResetForTests();
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public void Reports_certificates_and_qr_codes_made_while_simulating_say_so()
    {
        var now = new DateTimeOffset(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
        var real = HardwareQaCertificate.Capture(new ResultStore(), "LAB-1", now);
        Assert.False(real.Simulated);
        Assert.StartsWith("QA-", real.CertificateId);
        Assert.StartsWith("RPD-QA|", real.QrPayload);
        Assert.DoesNotContain("qa-simulated-stamp", HardwareQaCertificate.BuildHtml(real));

        // The simulated PC's IMachineEnvironment says Simulated; the reports take it as a value, not from a global switch.
        var sim = HardwareQaCertificate.Capture(new ResultStore(), "LAB-1", now, simulated: true);
        Assert.True(sim.Simulated);
        Assert.Equal("SIM-" + real.CertificateId, sim.CertificateId);
        Assert.StartsWith("RPD-QA-SIM|SIM-QA-", sim.QrPayload);
        Assert.Contains("data-testid=\"qa-simulated-stamp\"", HardwareQaCertificate.BuildHtml(sim));
        Assert.Contains("\"simulated\":true", HardwareQaCertificate.ToSnapshotJson(sim));

        var withUrl = HardwareQaCertificate.Capture(new ResultStore(), "LAB-1", now, new ShopBranding { VerificationBaseUrl = "https://shop.example/verify" }, simulated: true);
        Assert.EndsWith("&sim=1", withUrl.QrPayload);

        var cmp = new BenchmarkComparison([], null, []);
        Assert.Contains("data-testid=\"report-simulated-stamp\"", ClientReport.Build(new WorkflowState(), null, null, cmp, now, simulated: true));
        Assert.DoesNotContain("report-simulated-stamp", ClientReport.Build(new WorkflowState(), null, null, cmp, now));
    }

    [Fact]
    public void History_reads_the_simulated_pcs_own_event_log_and_survives_a_restart()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-sim-").FullName;
        try
        {
            var now = new DateTimeOffset(2026, 12, 5, 10, 0, 0, TimeSpan.Zero);
            var message = $"Test result: DriveHealth\nModule id: {Guid.NewGuid()}\nOutcome: OK\nSummary: All drives healthy\nFormat: 3";
            Assert.NotNull(RemotePCDiagnostics.Core.History.HistoryEventParser.Parse(message, now)); // a message History can read

            var log = new SimulatedEventLog(folder, () => now);
            log.Write(new RemotePCDiagnostics.Core.Logging.LogEntry(RemotePCDiagnostics.Core.Logging.LogEventIds.TestResult, RemotePCDiagnostics.Core.Logging.LogLevel.Information, message));
            log.Write(new RemotePCDiagnostics.Core.Logging.LogEntry(RemotePCDiagnostics.Core.Logging.LogEventIds.AppStart, RemotePCDiagnostics.Core.Logging.LogLevel.Information, "started"));
            File.AppendAllText(log.FilePath, "{\"time\":\"2026-12-05T10:0"); // cut short by a reboot

            var later = new SimulatedEventLog(folder, () => now.AddDays(2));
            var all = later.Read(null);
            Assert.True(all.Available);
            Assert.Equal("All drives healthy", Assert.Single(all.Entries).Summary);
            Assert.Empty(later.Read(TimeSpan.FromDays(1)).Entries);
        }
        finally
        {
            Directory.Delete(folder, recursive: true);
        }
    }

    [Fact]
    public async Task The_simulated_disk_passes_the_disk_speed_test_with_its_data_checked_and_nothing_written()
    {
        var fs = new SimulatedDiskTestFileSystem();
        var options = new DiskSpeedOptions
        {
            Duration = TimeSpan.FromSeconds(4), RequestedSizeBytes = 64 * DiskSpeedOptions.MB,
            MaxRandomPhase = TimeSpan.FromMilliseconds(500), SampleInterval = TimeSpan.FromMilliseconds(200),
        };
        var report = await new DiskSpeedTest(fs, new SequenceSensorProvider(_ => throw new PlatformNotSupportedException(), available: false)).RunAsync(options);

        Assert.Equal(DiskSpeedOutcome.Passed, report.Outcome);
        Assert.Equal(0, report.DataErrors);
        Assert.True(report.BlocksVerified >= 64 * DiskSpeedOptions.MB / DiskSpeedTest.PageBytes);
        Assert.InRange(report.SequentialWriteMBps!.Value, 50, 2500); // paced to the simulated drive (lower bound allows Coverlet instrumentation overhead)
        Assert.True(report.CleanedUp);
        Assert.Empty(fs.FindFiles(fs.GetTestFolder(fs.GetFixedDrives()[0]), "*"));
    }

    [Fact]
    public async Task The_simulated_memory_test_reports_a_clean_run_without_starting_a_helper()
    {
        using var helper = new SimulatedMemTestHelperLauncher(step: TimeSpan.FromMilliseconds(5)).Start(1L << 30, TimeSpan.FromMilliseconds(50));
        var messages = new List<MemTestMessage>();
        while (await helper.ReadLineAsync(CancellationToken.None) is { } line) messages.Add(MemTestMessage.Parse(line)!);

        Assert.Equal(new MemTestMessage.Allocated(1L << 30), messages[0]);
        Assert.Contains(messages, m => m is MemTestMessage.Progress);
        Assert.Equal(new MemTestMessage.Done(1L << 30, 1, 0), messages[^1]);
        Assert.Equal(0, helper.ExitCode);

        var gaps = new SimulationGaps();
        Assert.False(new SimulatedMemoryDiagnosticLauncher(gaps).Launch()); // would restart the PC
        Assert.Single(gaps.All);
    }

    [Fact]
    public async Task The_sample_laptops_security_fix_turns_pua_blocking_on_through_the_agent_and_undo_turns_it_off()
    {
        var folder = Directory.CreateTempSubdirectory("rpcd-sim-").FullName;
        try
        {
            var services = new ServiceCollection();
            services.AddSingleton(new SystemCommandRunner());
            services.AddSingleton<IWmiSource>(new SystemWmiSource());
            var options = SimulationOptions.FromArgs(["app.exe", "--simulate", "--simulate-recording", SampleFolder, "--simulate-state", folder])!;
            SimulationSetup.Apply(services, options);
            using var sp = services.BuildServiceProvider();
            var runner = sp.GetRequiredService<SystemCommandRunner>();
            var wmi = sp.GetRequiredService<IWmiSource>();
            async Task<int> PuaAsync() => (await wmi.QueryAsync(@"root\Microsoft\Windows\Defender",
                "SELECT PUAProtection, EnableNetworkProtection, MAPSReporting, AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions FROM MSFT_MpPreference"))
                .Rows!.Single().Values["PUAProtection"].GetInt32();

            Assert.Equal(0, await PuaAsync());
            Assert.Equal("0", (await runner.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SecurityRead, "pua"), null, CancellationToken.None))!.StdOut);
            Assert.Equal(0, (await runner.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SecurityApply, "pua"), null, CancellationToken.None))!.ExitCode);
            Assert.Equal(1, await PuaAsync());
            await runner.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SecurityRestore, "pua", "0"), null, CancellationToken.None);
            Assert.Equal(0, await PuaAsync());

            var unknown = await runner.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SecurityApply, "asr"), null, CancellationToken.None);
            Assert.Contains("Not simulated", unknown!.StdErr + unknown.StdOut);
            Assert.Contains(sp.GetRequiredService<SimulationGaps>().All, g => g.Contains("security_apply asr"));
        }
        finally
        {
            SimulationMode.ResetForTests();
            Directory.Delete(folder, recursive: true);
        }
    }
}
