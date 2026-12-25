using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Security;
using Xunit;

namespace RemotePCDiagnostics.Tests;

public sealed class ResultStorePersistenceTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "rpcd-results-" + Guid.NewGuid().ToString("N"));
    private string FilePath => Path.Combine(_dir, "last-results.json");

    public void Dispose()
    {
        try { if (Directory.Exists(_dir)) Directory.Delete(_dir, recursive: true); } catch { }
    }

    [Fact]
    public void Persists_and_restores_area_and_security_audit_results_across_restarts()
    {
        var now = DateTimeOffset.UtcNow;
        var runId = Guid.NewGuid();
        var store1 = new ResultStore();
        new ResultStorePersistence(FilePath).Attach(store1);

        var areaReport = new AreaReport(
            [new AreaCard("c1", "Test card", AreaLevel.Warning, "1 warning", "meta", ["Col"], [new AreaRow(AreaLevel.Warning, ["Val"])])],
            "1 warning found",
            DiagnosticStatus.Warning);
        store1.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Services, DiagnosticStatus.Warning, "1 warning found", now, areaReport) { RunId = runId });

        var auditReport = new SecurityAuditReport(
            [new AuditFinding("1620", "Device Guard", "HVCI", "Medium", "Not available", "2", AuditOutcome.Failed, false)],
            null);
        store1.Set(new DiagnosticResult<SecurityAuditReport>(ModuleSlugs.SecurityAudit, DiagnosticStatus.Error, "1 failed", now, auditReport));

        // Transient states must not overwrite persisted finished results or be saved.
        store1.Set(new DiagnosticResult(ModuleSlugs.Network, DiagnosticStatus.Running, "Running…", now));

        // Simulate restart: brand-new ResultStore loads from disk.
        var store2 = new ResultStore();
        var restored = new ResultStorePersistence(FilePath).Attach(store2);

        Assert.Equal(2, restored);
        var svc = store2.Get(ModuleSlugs.Services);
        Assert.Equal(DiagnosticStatus.Warning, svc.Status);
        Assert.Equal(runId, svc.RunId);
        var svcArea = Assert.IsType<AreaReport>(svc.Payload);
        Assert.Equal("1 warning found", svcArea.Summary);
        Assert.Single(svcArea.Cards);

        var audit = store2.Get(ModuleSlugs.SecurityAudit);
        Assert.Equal(DiagnosticStatus.Error, audit.Status);
        var auditPayload = Assert.IsType<SecurityAuditReport>(audit.Payload);
        Assert.Single(auditPayload.Findings);

        Assert.Equal(DiagnosticStatus.NotRun, store2.Get(ModuleSlugs.Network).Status);
    }

    [Fact]
    public void Skips_expired_entries_on_load()
    {
        var old = DateTimeOffset.UtcNow - TimeSpan.FromDays(10);
        var store1 = new ResultStore();
        var p1 = new ResultStorePersistence(FilePath, maxAge: TimeSpan.FromDays(30));
        p1.Attach(store1);
        store1.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Crashes, DiagnosticStatus.Ok, "No crashes", old,
            new AreaReport([], "No crashes", DiagnosticStatus.Ok)));

        var store2 = new ResultStore();
        var restored = new ResultStorePersistence(FilePath, maxAge: TimeSpan.FromDays(7)).LoadInto(store2);

        Assert.Equal(0, restored);
        Assert.Equal(DiagnosticStatus.NotRun, store2.Get(ModuleSlugs.Crashes).Status);
    }

    [Fact]
    public void Corrupt_file_does_not_crash_startup()
    {
        Directory.CreateDirectory(_dir);
        File.WriteAllText(FilePath, "{ not valid json");

        var store = new ResultStore();
        var restored = new ResultStorePersistence(FilePath).Attach(store);

        Assert.Equal(0, restored);
    }

    [Fact]
    public void Persists_and_restores_stress_thermal_series_across_restarts()
    {
        var now = DateTimeOffset.UtcNow;
        var store1 = new ResultStore();
        new ResultStorePersistence(FilePath).Attach(store1);

        var cpuSeries = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            "CPU °C", 100, "Tj max (100 °C)", null, 60,
            [new(0, 48, null, 1800), new(60, 81, null, 3700)]);
        var cpuReport = new RemotePCDiagnostics.Core.Stress.CpuStressReport(
            RemotePCDiagnostics.Core.Stress.CpuStressOutcome.Passed, TimeSpan.FromSeconds(60), TimeSpan.FromSeconds(60), 8, 90_000, 0, 81, 2000, 1980, true)
        {
            ThermalSeries = cpuSeries,
        };
        store1.Set(new DiagnosticResult<RemotePCDiagnostics.Core.Stress.CpuStressReport>(
            ModuleSlugs.CpuStress, DiagnosticStatus.Ok, "Healthy", now, cpuReport));

        var store2 = new ResultStore();
        var restored = new ResultStorePersistence(FilePath).Attach(store2);

        Assert.Equal(1, restored);
        var cpuRestored = store2.Get(ModuleSlugs.CpuStress);
        Assert.Equal(DiagnosticStatus.Ok, cpuRestored.Status);
        var thermalRep = Assert.IsAssignableFrom<RemotePCDiagnostics.Core.Stress.IThermalSeriesReport>(cpuRestored.Report());
        Assert.NotNull(thermalRep.ThermalSeries);
        Assert.Equal(2, thermalRep.ThermalSeries!.Samples!.Count);
        Assert.Equal(81, thermalRep.ThermalSeries.Samples[^1].PrimaryTempC);
        // The whole report comes back (the CPU test's pane reads its outcome, threads and clocks), not only the temperature chart.
        var cpu = Assert.IsType<RemotePCDiagnostics.Core.Stress.CpuStressReport>(cpuRestored.Report());
        Assert.Equal(RemotePCDiagnostics.Core.Stress.CpuStressOutcome.Passed, cpu.Outcome);
        Assert.Equal(8, cpu.Threads);
    }

    [Fact]
    public void Restored_results_survive_the_app_registering_its_modules()
    {
        var now = DateTimeOffset.UtcNow;
        var store1 = new ResultStore();
        new ResultStorePersistence(FilePath).Attach(store1);
        store1.Set(new DiagnosticResult<AreaReport>(ModuleSlugs.Services, DiagnosticStatus.Warning, "1 warning found", now,
            new AreaReport([], "1 warning found", DiagnosticStatus.Warning)));
        store1.Set(new DiagnosticResult<SecurityAuditReport>(ModuleSlugs.SecurityAudit, DiagnosticStatus.Error, "1 failed", now,
            new SecurityAuditReport([new AuditFinding("1620", "Device Guard", "HVCI", "Medium", "Not available", "2", AuditOutcome.Failed, false)])));
        store1.Set(new DiagnosticResult<RemotePCDiagnostics.Core.Stress.MemoryTestReport>(ModuleSlugs.MemoryTest, DiagnosticStatus.Ok, "No errors", now,
            new RemotePCDiagnostics.Core.Stress.MemoryTestReport(RemotePCDiagnostics.Core.Stress.MemoryTestOutcome.Passed,
                RemotePCDiagnostics.Core.Stress.MemoryTestMode.Quick, 1L << 30, 2, 0, TimeSpan.FromMinutes(1), 70)));

        // Restart: the store loads the file, then the app registers every module (which used to reset each one to "Not run").
        var store2 = new ResultStore();
        new ResultStorePersistence(FilePath).Attach(store2);
        Task<DiagnosticResult> Never(CancellationToken _) => Task.FromResult(FakeModule.Ok(""));
        _ = new DiagnosticsService(store2,
        [
            new FakeModule(ModuleSlugs.Services, Never), new FakeModule(ModuleSlugs.SecurityAudit, Never),
            new FakeModule(ModuleSlugs.MemoryTest, Never), new FakeModule(ModuleSlugs.Network, Never),
        ]);

        Assert.Equal(DiagnosticStatus.Warning, store2.Get(ModuleSlugs.Services).Status);
        Assert.IsType<SecurityAuditReport>(store2.Get(ModuleSlugs.SecurityAudit).Payload);
        var mem = Assert.IsType<RemotePCDiagnostics.Core.Stress.MemoryTestReport>(store2.Get(ModuleSlugs.MemoryTest).Report());
        Assert.Equal(2, mem.Passes);
        Assert.True(store2.IsRestored(ModuleSlugs.MemoryTest));
        Assert.Equal(DiagnosticStatus.NotRun, store2.Get(ModuleSlugs.Network).Status);
        Assert.Contains(ModuleSlugs.Network, store2.Snapshot.Keys);

        // A new result in this session is no longer "restored".
        store2.Set(new DiagnosticResult(ModuleSlugs.MemoryTest, DiagnosticStatus.Running, "Running…", now));
        Assert.False(store2.IsRestored(ModuleSlugs.MemoryTest));
    }

    [Fact]
    public void Only_the_apps_own_report_types_are_loaded()
    {
        Directory.CreateDirectory(_dir);
        var ts = DateTimeOffset.UtcNow.ToString("O");
        File.WriteAllText(FilePath, $$$"""
            {"Schema":1,"Entries":[
              {"ModuleName":"Services","Status":2,"Message":"m","Timestamp":"{{{ts}}}","Cancelled":false,"PayloadType":"type:System.IO.FileInfo, System.Private.CoreLib","Payload":{"x":1}},
              {"ModuleName":"Crashes","Status":2,"Message":"m","Timestamp":"{{{ts}}}","Cancelled":false,"PayloadType":"type:RemotePCDiagnostics.Nope, RemotePCDiagnostics.Core","Payload":{"x":1}}
            ]}
            """);
        var store = new ResultStore();
        Assert.Equal(0, new ResultStorePersistence(FilePath).Attach(store));
        Assert.Equal(DiagnosticStatus.NotRun, store.Get(ModuleSlugs.Services).Status);
    }

    [Fact]
    public void Persists_and_restores_per_device_InstanceResults_and_individual_instances()
    {
        var now = DateTimeOffset.UtcNow;
        var store1 = new ResultStore();
        new ResultStorePersistence(FilePath).Attach(store1);

        var gpu0Series = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            "GPU °C", 95, "GPU limit (95 °C)", "CPU °C", 60,
            [new(0, 42, 45, 1200, 99), new(60, 66, 58, 2100, 100)], "GPU load %");
        var gpu1Series = new RemotePCDiagnostics.Core.Stress.StressThermalSeries(
            "CPU / package °C", 100, "CPU / package limit (100 °C)", null, 60,
            [new(0, 46, null, 1300, 95), new(60, 72, null, 2200, 98)], "GPU load %");

        var rep0 = new RemotePCDiagnostics.Core.Stress.GpuStressReport(
            RemotePCDiagnostics.Core.Stress.GpuStressOutcome.Passed, TimeSpan.FromSeconds(60), "NVIDIA GeForce RTX 3060",
            120, 12_000_000, 0, 66, 850.5, null, 58) { ThermalSeries = gpu0Series };
        var rep1 = new RemotePCDiagnostics.Core.Stress.GpuStressReport(
            RemotePCDiagnostics.Core.Stress.GpuStressOutcome.Passed, TimeSpan.FromSeconds(60), "Intel(R) UHD Graphics 770",
            45, 4_500_000, 0, null, 120.2, null, 72) { ThermalSeries = gpu1Series };

        var r0 = new DiagnosticResult<RemotePCDiagnostics.Core.Stress.GpuStressReport>(
            ModuleSlugs.GpuStress, DiagnosticStatus.Ok, "Healthy", now, rep0)
        {
            InstanceKey = "gpu-0",
            InstanceLabel = "NVIDIA GeForce RTX 3060",
        };
        var r1 = new DiagnosticResult<RemotePCDiagnostics.Core.Stress.GpuStressReport>(
            ModuleSlugs.GpuStress, DiagnosticStatus.Ok, "Healthy", now, rep1)
        {
            InstanceKey = "gpu-1",
            InstanceLabel = "Intel(R) UHD Graphics 770",
        };
        store1.Set(r0);
        store1.Set(r1);
        store1.Set(new DiagnosticResult(ModuleSlugs.GpuStress, DiagnosticStatus.Ok, "All 2 passed", now,
            new InstanceResults([r0, r1]) { Summary = rep0 }));

        var store2 = new ResultStore();
        var restored = new ResultStorePersistence(FilePath).Attach(store2);

        Assert.Equal(1, restored);
        var overall = store2.Get(ModuleSlugs.GpuStress);
        Assert.Equal(DiagnosticStatus.Ok, overall.Status);
        var ir = Assert.IsType<InstanceResults>(overall.Payload);
        Assert.Equal(2, ir.Results.Count);
        var summary = Assert.IsType<RemotePCDiagnostics.Core.Stress.GpuStressReport>(overall.Report());
        Assert.Equal("NVIDIA GeForce RTX 3060", summary.AdapterName);

        var inst0 = store2.GetInstance(ModuleSlugs.GpuStress, "gpu-0");
        Assert.NotNull(inst0);
        var inst0Rep = Assert.IsType<RemotePCDiagnostics.Core.Stress.GpuStressReport>(inst0!.Payload);
        Assert.Equal(66, inst0Rep.MaxGpuTemperatureC);
        Assert.Equal(2, inst0Rep.ThermalSeries?.Samples?.Count);

        var inst1 = store2.GetInstance(ModuleSlugs.GpuStress, "gpu-1");
        Assert.NotNull(inst1);
        var inst1Rep = Assert.IsType<RemotePCDiagnostics.Core.Stress.GpuStressReport>(inst1!.Payload);
        Assert.Equal("Intel(R) UHD Graphics 770", inst1Rep.AdapterName);
        Assert.Equal(72, inst1Rep.MaxCpuTemperatureC);
        Assert.Equal(2, inst1Rep.ThermalSeries?.Samples?.Count);
    }

    [Fact]
    public void Restores_plugin_report_types_loaded_in_isolated_AssemblyLoadContext()
    {
        // Copy a dynamically compiled RemotePCDiagnostics.* assembly into an isolated collectible ALC
        // so Type.GetType(...) from Default ALC returns null, matching bundled plugin loading in production.
        var alc = new System.Runtime.Loader.AssemblyLoadContext("TestPluginAlc", isCollectible: true);
        try
        {
            var cpuDll = typeof(RemotePCDiagnostics.Core.Stress.CpuStressReport).Assembly.Location;
            // Create a synthetic RemotePCDiagnostics.Modules.* assembly in memory using Reflection.Emit? No, load a byte copy
            // under a distinct assembly name or verify an ALC-only dynamic assembly.
            var asmName = new System.Reflection.AssemblyName("RemotePCDiagnostics.Modules.SyntheticStressTest");
            var asmBuilder = System.Reflection.Emit.AssemblyBuilder.DefineDynamicAssembly(asmName, System.Reflection.Emit.AssemblyBuilderAccess.RunAndCollect);
            var modBuilder = asmBuilder.DefineDynamicModule("Main");
            var tb = modBuilder.DefineType("RemotePCDiagnostics.Modules.SyntheticReport",
                System.Reflection.TypeAttributes.Public | System.Reflection.TypeAttributes.Sealed);
            var field = tb.DefineField("_score", typeof(int), System.Reflection.FieldAttributes.Private);
            var prop = tb.DefineProperty("Score", System.Reflection.PropertyAttributes.None, typeof(int), null);
            var getter = tb.DefineMethod("get_Score", System.Reflection.MethodAttributes.Public | System.Reflection.MethodAttributes.SpecialName, typeof(int), Type.EmptyTypes);
            var getIl = getter.GetILGenerator();
            getIl.Emit(System.Reflection.Emit.OpCodes.Ldarg_0);
            getIl.Emit(System.Reflection.Emit.OpCodes.Ldfld, field);
            getIl.Emit(System.Reflection.Emit.OpCodes.Ret);
            var setter = tb.DefineMethod("set_Score", System.Reflection.MethodAttributes.Public | System.Reflection.MethodAttributes.SpecialName, null, [typeof(int)]);
            var setIl = setter.GetILGenerator();
            setIl.Emit(System.Reflection.Emit.OpCodes.Ldarg_0);
            setIl.Emit(System.Reflection.Emit.OpCodes.Ldarg_1);
            setIl.Emit(System.Reflection.Emit.OpCodes.Stfld, field);
            setIl.Emit(System.Reflection.Emit.OpCodes.Ret);
            prop.SetGetMethod(getter);
            prop.SetSetMethod(setter);
            var reportType = tb.CreateType()!;

            // Type.GetType fails on dynamic / non-default ALC assemblies not on disk probing paths:
            Assert.Null(Type.GetType($"{reportType.FullName}, {asmName.Name}", throwOnError: false));
            Assert.False(string.IsNullOrEmpty(cpuDll));

            var instance = Activator.CreateInstance(reportType)!;
            reportType.GetProperty("Score")!.SetValue(instance, 42);

            var store1 = new ResultStore();
            new ResultStorePersistence(FilePath).Attach(store1);
            store1.Set(new DiagnosticResult("SyntheticStress", DiagnosticStatus.Ok, "Passed", DateTimeOffset.UtcNow, instance));

            var store2 = new ResultStore();
            var restored = new ResultStorePersistence(FilePath).Attach(store2);
            Assert.Equal(1, restored);
            var restoredPayload = store2.Get("SyntheticStress").Payload;
            Assert.NotNull(restoredPayload);
            Assert.Equal(reportType, restoredPayload!.GetType());
            Assert.Equal(42, reportType.GetProperty("Score")!.GetValue(restoredPayload));
        }
        finally
        {
            alc.Unload();
        }
    }

    [Fact]
    public async Task AttachInBackground_restores_saved_entries_without_overwriting_live_results()
    {
        var store1 = new ResultStore();
        new ResultStorePersistence(FilePath).Attach(store1);
        store1.Set(new DiagnosticResult("CheckA", DiagnosticStatus.Ok, "Saved A", DateTimeOffset.UtcNow));
        store1.Set(new DiagnosticResult("CheckB", DiagnosticStatus.Warning, "Saved B", DateTimeOffset.UtcNow));

        var store2 = new ResultStore();
        // A live result already stored before the background load runs must win over stale disk state.
        store2.Set(new DiagnosticResult("CheckA", DiagnosticStatus.Error, "Live A", DateTimeOffset.UtcNow));

        var restored = await new ResultStorePersistence(FilePath).AttachInBackground(store2);

        Assert.Equal(1, restored);
        Assert.Equal("Live A", store2.Get("CheckA").Message);
        Assert.False(store2.IsRestored("CheckA"));
        Assert.Equal("Saved B", store2.Get("CheckB").Message);
        Assert.True(store2.IsRestored("CheckB"));
    }

    private sealed class ListSink : RemotePCDiagnostics.Core.Logging.ILogSink
    {
        public List<string> Messages { get; } = [];
        public void Write(RemotePCDiagnostics.Core.Logging.LogEntry entry) { lock (Messages) Messages.Add(entry.Message); }
    }

    [Fact]
    public void Results_restored_after_the_event_logger_subscribed_are_not_logged_again()
    {
        var store = new ResultStore();
        var sink = new ListSink();
        _ = new RemotePCDiagnostics.Core.Logging.ResultEventLogger(store, sink);
        var earlier = DateTimeOffset.UtcNow.AddHours(-5);

        Assert.True(store.RestoreIfNotRun(new DiagnosticResult("CheckA", DiagnosticStatus.Ok, "Saved A", earlier)));
        Assert.True(store.RestoreIfNotRun(new DiagnosticResult("CheckB", DiagnosticStatus.Ok, "Saved disk", earlier) { InstanceKey = "disk0" }));
        store.Restore(new DiagnosticResult("CheckC", DiagnosticStatus.Ok, "Saved C", earlier));
        store.Touch("CheckA"); // pages draw again: still the old result
        Assert.Empty(sink.Messages);

        store.Set(new DiagnosticResult("CheckA", DiagnosticStatus.Warning, "Live A", DateTimeOffset.UtcNow));
        store.Set(new DiagnosticResult("CheckB", DiagnosticStatus.Ok, "Live disk", DateTimeOffset.UtcNow) { InstanceKey = "disk0" });
        Assert.Equal(2, sink.Messages.Count);
        Assert.Contains("Live A", sink.Messages[0]);
        Assert.Contains("Live disk", sink.Messages[1]);
    }

    [Fact]
    public async Task Registering_a_module_while_its_saved_result_loads_keeps_the_saved_result()
    {
        var saved = new DiagnosticResult("CheckA", DiagnosticStatus.Ok, "Saved A", DateTimeOffset.UtcNow);
        for (var i = 0; i < 5000; i++)
        {
            var store = new ResultStore();
            using var together = new Barrier(2);
            var load = Task.Run(() => { together.SignalAndWait(); store.RestoreIfNotRun(saved); });
            together.SignalAndWait();
            store.SetIfMissing(DiagnosticResult.NotRun("CheckA")); // what DiagnosticsService.Register does
            await load;
            Assert.Equal("Saved A", store.Get("CheckA").Message);
            Assert.Equal("Saved A", store.Snapshot["CheckA"].Message);
            Assert.True(store.IsRestored("CheckA"));
        }
    }
}
