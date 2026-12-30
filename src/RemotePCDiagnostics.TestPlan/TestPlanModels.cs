using System.Text.Json;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.TestPlan;

[JsonConverter(typeof(JsonStringEnumConverter))]
public enum StressLength { Short, Extended }

/// <summary>A named set of ticked tests. A shop can edit, rename, add and delete them; the built-in ones are starting templates.</summary>
public sealed record TestPreset
{
    public string Id { get; init; } = "";
    public string Name { get; init; } = "";
    /// <summary>Ticked test ids (<see cref="TestCatalog"/>).</summary>
    public IReadOnlyList<string> Tests { get; init; } = [];
    /// <summary>
    /// Subset of <see cref="Tests"/> that prints on the QA certificate. Null uses the curated hardware QA defaults
    /// (<see cref="TestCatalog.DefaultCertificateTestsFor"/>).
    /// </summary>
    public IReadOnlyList<string>? CertificateTests { get; init; }
    /// <summary>The benchmark's own tests (<see cref="BenchmarkTestList"/>), used while <see cref="TestCatalog.Benchmark"/> is ticked. Null: the default ones.</summary>
    public IReadOnlyList<string>? BenchmarkTests { get; init; }
    public StressLength StressLength { get; init; } = StressLength.Short;
    /// <summary>The kind of PC (<see cref="PcKinds"/>) this preset is picked for by itself; null: only when someone picks it, or as the default.</summary>
    public string? AutoFor { get; init; }
    /// <summary>A service with this preset ends with a QA certificate as well as the service report.</summary>
    public bool MakeCertificate { get; init; } = true;

    public bool Has(string testId) => Tests.Contains(testId, StringComparer.OrdinalIgnoreCase);

    /// <summary>The ticked test ids that print on the QA certificate for this preset.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> EffectiveCertificateTests =>
        CertificateTests is null
            ? TestCatalog.DefaultCertificateTestsFor(Tests)
            : TestCatalog.Normalize(CertificateTests.Where(Has));

    /// <summary>The benchmark tests the benchmark runs when it is ticked.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> BenchmarkChoice => BenchmarkTests ?? BenchmarkTestList.DefaultIds;

    /// <summary>The ticked benchmark tests: none while the benchmark itself is off.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> EffectiveBenchmarkTests => Has(TestCatalog.Benchmark) ? BenchmarkChoice : [];

    public bool IsOnCertificate(string testId) =>
        Has(testId) && EffectiveCertificateTests.Contains(testId, StringComparer.OrdinalIgnoreCase);

    public TestPreset Normalized()
    {
        var tests = TestCatalog.Normalize(Tests);
        IReadOnlyList<string>? cert = null;
        if (CertificateTests is not null)
        {
            var ticked = new HashSet<string>(tests, StringComparer.OrdinalIgnoreCase);
            var normCert = TestCatalog.Normalize(CertificateTests.Where(ticked.Contains));
            var defaults = TestCatalog.DefaultCertificateTestsFor(tests);
            cert = normCert.SequenceEqual(defaults, StringComparer.OrdinalIgnoreCase) ? null : normCert;
        }
        return this with
        {
            Id = string.IsNullOrWhiteSpace(Id) ? "" : Id.Trim().ToLowerInvariant(),
            Name = TestPlanRules.CleanName(Name),
            Tests = tests,
            CertificateTests = cert,
            BenchmarkTests = BenchmarkTestList.NormalizeChoice(BenchmarkTests),
            StressLength = Enum.IsDefined(StressLength) ? StressLength : StressLength.Short,
            AutoFor = PcKinds.Normalize(AutoFor),
        };
    }

    /// <summary>
    /// Ticks the tests in <paramref name="added"/> (new since this preset was saved) that belong in it, so a new test isn't off just
    /// because the saved list couldn't name it. A built-in preset takes the ones its template ticks. A shop's own preset takes the new
    /// checks when it ticks most of the older ones: a preset made for a few checks stays as it is.
    /// </summary>
    internal TestPreset WithAdded(IReadOnlyList<TestInfo> added)
    {
        if (added.Count == 0) return this;
        var template = BuiltInPresets.All.FirstOrDefault(b => string.Equals(b.Id, Id?.Trim(), StringComparison.OrdinalIgnoreCase));
        var take = added.Where(t => !Has(t.Id) && (template?.Has(t.Id) ?? TestPlanRules.TakesNewCheck(Tests, t, added))).ToList();
        if (take.Count == 0) return this;
        return this with
        {
            Tests = [.. Tests, .. take.Select(t => t.Id)],
            CertificateTests = CertificateTests is null ? null : [.. CertificateTests, .. take.Where(t => template is not null ? template.IsOnCertificate(t.Id) : t.CertItem is not null).Select(t => t.Id)],
        };
    }

    /// <summary>True when the two presets tick the same tests, certificate selections, and stress length, and are used for the same PCs (names aside).</summary>
    public bool SameTests(TestPreset other) =>
        StressLength == other.StressLength && AutoFor == other.AutoFor && MakeCertificate == other.MakeCertificate
        && TestCatalog.Normalize(Tests).SequenceEqual(TestCatalog.Normalize(other.Tests), StringComparer.OrdinalIgnoreCase)
        && EffectiveCertificateTests.SequenceEqual(other.EffectiveCertificateTests, StringComparer.OrdinalIgnoreCase)
        && EffectiveBenchmarkTests.SequenceEqual(other.EffectiveBenchmarkTests, StringComparer.OrdinalIgnoreCase);
}

/// <summary>Which tests that already passed a service doesn't run again when it checks the PC after the fixes. Failed ones always run again.</summary>
public static class SkipPassingModes
{
    public const string Interactive = "interactive", InteractiveAndLong = "interactive_and_long", All = "all", None = "none";
    public static string Normalize(string? v) => (v?.Trim().ToLowerInvariant()) switch
    {
        InteractiveAndLong or "interactiveandlong" => InteractiveAndLong,
        All => All,
        None => None,
        _ => Interactive,
    };
}

/// <summary>
/// The shop's test list, owned by the shop on the Admin portal and downloaded by every PC of the shop. <see cref="Revision"/> goes up by
/// one with every save; each PC reports the revision it has, so the portal can show how many PCs got it.
/// </summary>
public sealed record ShopTestPlan
{
    public int SchemaVersion { get; init; } = 1;
    public long Revision { get; init; }
    public DateTimeOffset? UpdatedAt { get; init; }
    public string? UpdatedBy { get; init; }
    /// <summary>The preset every PC follows until a technician picks another one or changes a tick on that PC.</summary>
    public string DefaultPresetId { get; init; } = BuiltInPresets.StandardId;
    public IReadOnlyList<TestPreset> Presets { get; init; } = BuiltInPresets.All;

    /// <summary>Tests run during Intake (<c>run_intake_tests</c> / Service intake). Null uses <see cref="BuiltInPresets.DefaultIntakeTests"/>.</summary>
    public IReadOnlyList<string>? IntakeTests { get; init; }

    /// <summary>Benchmark sub-tests run during Intake (empty by default).</summary>
    public IReadOnlyList<string> IntakeBenchmarkTests { get; init; } = [];

    [JsonIgnore]
    public IReadOnlyList<string> EffectiveIntakeTests => IntakeTests ?? BuiltInPresets.DefaultIntakeTests;

    public string SkipPassing { get; init; } = SkipPassingModes.Interactive;

    /// <summary>
    /// Every test that existed when this list was saved, ticked or not. A test that isn't here is newer than the list, not turned off:
    /// <see cref="Normalized"/> adds it to the presets and the intake list it belongs in. Null: saved before lists recorded this.
    /// </summary>
    public IReadOnlyList<string>? KnownTests { get; init; }

    /// <summary>The plan a PC uses when it belongs to no shop (Store edition on its own), and a new shop's starting plan.</summary>
    public static ShopTestPlan BuiltIn { get; } = new();

    public TestPreset? Find(string? presetId) =>
        presetId is null ? null : Presets.FirstOrDefault(p => string.Equals(p.Id, presetId, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// The preset a PC of this kind (<see cref="PcKinds"/>) follows until someone picks one: the one the shop set for that kind, else the
    /// shop's default. A gaming PC goes to the desktops' preset when the shop has none for gaming.
    /// </summary>
    public TestPreset PresetFor(string? pcKind) => PcKinds.Normalize(pcKind) is not { } kind ? DefaultPreset
        : Presets.FirstOrDefault(p => p.AutoFor == kind)
            ?? (kind == PcKinds.Gaming ? Presets.FirstOrDefault(p => p.AutoFor == PcKinds.Desktop) : null)
            ?? DefaultPreset;

    public TestPreset DefaultPreset => Find(DefaultPresetId) ?? Presets.FirstOrDefault() ?? BuiltInPresets.Standard;

    /// <summary>
    /// Cleans up what a client sent: known tests only, trimmed unique names and ids, at least one preset, a default that exists.
    /// Tests added to the app since the list was saved are ticked in the presets they belong in (<see cref="KnownTests"/>).
    /// Revision and the updated stamp are left as they are (the server sets them).
    /// </summary>
    public ShopTestPlan Normalized()
    {
        var presets = new List<TestPreset>();
        var added = TestCatalog.AddedSince(KnownTests);
        var kinds = new HashSet<string>();
        var ids = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in Presets ?? [])
        {
            if (raw is null || presets.Count >= TestPlanRules.MaxPresets) continue;
            var p = (raw.WithAdded(added) with { BenchmarkTests = BenchmarkTestList.WithAdded(raw.BenchmarkTests, KnownTests) }).Normalized();
            if (p.Name.Length == 0) continue;
            var id = p.Id.Length > 0 && TestPlanRules.IsValidId(p.Id) ? p.Id : TestPlanRules.IdFromName(p.Name);
            var unique = id;
            for (var n = 2; !ids.Add(unique); n++) unique = $"{id}-{n}";
            // One preset per kind of PC: the first one listed keeps it.
            presets.Add(p with { Id = unique, AutoFor = p.AutoFor is { } kind && kinds.Add(kind) ? kind : null });
        }
        if (presets.Count == 0) presets.AddRange(BuiltInPresets.All);
        var def = presets.FirstOrDefault(p => string.Equals(p.Id, DefaultPresetId, StringComparison.OrdinalIgnoreCase)) ?? presets[0];
        // The intake list is a list like a shop's own preset: it takes the new checks when it ticks most of the older ones.
        var normIntake = IntakeTests is null ? null : TestCatalog.Normalize([.. IntakeTests, .. added.Where(t => TestPlanRules.TakesNewCheck(IntakeTests, t, added)).Select(t => t.Id)]);
        if (normIntake is not null && normIntake.SequenceEqual(BuiltInPresets.DefaultIntakeTests, StringComparer.OrdinalIgnoreCase))
            normIntake = null;
        return this with
        {
            SchemaVersion = 2,
            Presets = presets,
            DefaultPresetId = def.Id,
            IntakeTests = normIntake,
            // Empty stays empty: an intake without a benchmark doesn't get one because a benchmark test was added.
            IntakeBenchmarkTests = BenchmarkTestList.Normalize(IntakeBenchmarkTests is { Count: > 0 } ? BenchmarkTestList.WithAdded(IntakeBenchmarkTests, KnownTests) : []),
            SkipPassing = SkipPassingModes.Normalize(SkipPassing),
            KnownTests = TestCatalog.KnownIds,
            UpdatedBy = string.IsNullOrWhiteSpace(UpdatedBy) ? null : UpdatedBy.Trim(),
        };
    }

    /// <summary>True when the two plans have the same presets, default and QA settings (revision and stamp aside).</summary>
    public bool SameContent(ShopTestPlan other) =>
        TestPlanJson.Serialize(this with { Revision = 0, UpdatedAt = null, UpdatedBy = null })
        == TestPlanJson.Serialize(other with { Revision = 0, UpdatedAt = null, UpdatedBy = null });
}

/// <summary>
/// What one PC runs. It follows a preset of the shop's plan (<see cref="PresetId"/>, the shop's default when null) until a technician
/// changes a tick on this PC: then <see cref="ChangedTests"/> holds this PC's own ticks and the PC shows "(changed)" with Reset.
/// </summary>
public sealed record PcTestSettings
{
    public int SchemaVersion { get; init; } = 1;
    /// <summary>The shop's plan as this PC last downloaded it; null on a PC with no shop (it uses <see cref="ShopTestPlan.BuiltIn"/>).</summary>
    public ShopTestPlan? Shop { get; init; }
    /// <summary>The preset this PC follows; null follows the shop's preset for this kind of PC (<see cref="ShopTestPlan.PresetFor"/>).</summary>
    public string? PresetId { get; init; }
    /// <summary>What kind of PC this is (<see cref="PcKinds"/>), as the app last found out; null when unknown.</summary>
    public string? PcKind { get; init; }
    /// <summary>This PC's own ticks after a technician changed one, or null while it follows the preset.</summary>
    public IReadOnlyList<string>? ChangedTests { get; init; }
    /// <summary>This PC's own certificate selections after a technician changed one, or null while it follows the preset.</summary>
    public IReadOnlyList<string>? ChangedCertificateTests { get; init; }
    /// <summary>This PC's own benchmark tests after a technician changed one, or null while it follows the preset.</summary>
    public IReadOnlyList<string>? ChangedBenchmarkTests { get; init; }
    public StressLength? ChangedStressLength { get; init; }
    /// <summary>
    /// Every test that existed when this PC's own ticks were saved, so a newer test follows the preset instead of counting as turned
    /// off here. Null while the PC follows its preset, and in a file saved before this was recorded.
    /// </summary>
    public IReadOnlyList<string>? KnownTests { get; init; }
    /// <summary>Preferred display order of check ids (Dashboard cards and Checks list). Empty uses the catalog order.</summary>
    public IReadOnlyList<string> Order { get; init; } = [];

    public ShopTestPlan Plan => Shop ?? ShopTestPlan.BuiltIn;

    /// <summary>The preset this PC follows, or null when it was deleted from the shop's plan after this PC changed a tick.</summary>
    public TestPreset? Preset => PresetId is null ? Plan.PresetFor(PcKind) : Plan.Find(PresetId);

    public bool IsChanged => ChangedTests is not null || ChangedCertificateTests is not null || ChangedBenchmarkTests is not null || ChangedStressLength is not null;

    public IReadOnlyList<string> Tests => ChangedTests ?? Preset?.Tests ?? Plan.DefaultPreset.Tests;

    /// <summary>The ticked test ids that print on the QA certificate for this PC.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> CertificateTests => ResolveCertificateTests();

    /// <summary>The benchmark tests this PC's benchmark runs, whether or not the benchmark is ticked.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> BenchmarkChoice => ChangedBenchmarkTests ?? (Preset ?? Plan.DefaultPreset).BenchmarkChoice;

    /// <summary>The ticked benchmark tests: none while the benchmark itself is off.</summary>
    [JsonIgnore]
    public IReadOnlyList<string> BenchmarkTests => IsOn(TestCatalog.Benchmark) ? BenchmarkChoice : [];

    public StressLength StressLength => ChangedStressLength ?? Preset?.StressLength ?? Plan.DefaultPreset.StressLength;

    public bool IsOn(string testId) => Tests.Contains(testId, StringComparer.OrdinalIgnoreCase);

    public bool IsOnCertificate(string testId) => IsOn(testId) && CertificateTests.Contains(testId, StringComparer.OrdinalIgnoreCase);

    /// <summary>The preset's name as the PC shows it: "Quick intake", or "Custom" when the preset is gone.</summary>
    public string DisplayName => Preset?.Name ?? "Custom";

    /// <summary>
    /// Takes a newly downloaded shop plan. A PC that follows its preset picks up the preset's new ticks. A PC whose preset was deleted
    /// falls back to the shop default, unless a technician changed it: then it keeps its own ticks and shows as Custom.
    /// </summary>
    public PcTestSettings WithShop(ShopTestPlan? shop)
    {
        var next = this with { Shop = shop?.Normalized() };
        if (PresetId is not null && next.Plan.Find(PresetId) is null && !IsChanged)
            next = next with { PresetId = null };
        if (!next.IsChanged) return next;
        // Still the preset's own ticks after the shop changed it: follow the preset again.
        if (next.Preset is { } p
            && TestCatalog.Normalize(next.Tests).SequenceEqual(p.Tests, StringComparer.OrdinalIgnoreCase)
            && next.CertificateTests.SequenceEqual(p.EffectiveCertificateTests, StringComparer.OrdinalIgnoreCase)
            && next.BenchmarkChoice.SequenceEqual(p.BenchmarkChoice, StringComparer.OrdinalIgnoreCase)
            && (next.ChangedStressLength ?? p.StressLength) == p.StressLength)
            next = next.WithoutChanges();
        return next;
    }

    /// <summary>Follows <paramref name="presetId"/> (null: the shop's preset for this kind of PC) and drops this PC's own changes.</summary>
    public PcTestSettings WithPreset(string? presetId)
    {
        var id = presetId is not null && Plan.Find(presetId) is { } p
            ? (string.Equals(p.Id, Plan.PresetFor(PcKind).Id, StringComparison.OrdinalIgnoreCase) ? null : p.Id)
            : null;
        return WithoutChanges() with { PresetId = id };
    }

    /// <summary>Back to the preset's own ticks (the shop default when the preset was deleted).</summary>
    public PcTestSettings Reset() => WithoutChanges() with { PresetId = Preset is null ? null : PresetId };

    private PcTestSettings WithoutChanges() =>
        this with { ChangedTests = null, ChangedCertificateTests = null, ChangedBenchmarkTests = null, ChangedStressLength = null };

    public PcTestSettings WithTest(string testId, bool on) => WithTests(new Dictionary<string, bool> { [testId] = on });

    /// <summary>
    /// Turns several tests on or off for this PC, the benchmark's own ones too (<see cref="BenchmarkTestList.TickId"/>). Matching the
    /// preset again clears the change.
    /// </summary>
    public PcTestSettings WithTests(IReadOnlyDictionary<string, bool> ticks)
    {
        var (changes, benchmark) = BenchmarkTestList.Split(ticks, BenchmarkTests);
        var set = new HashSet<string>(Tests, StringComparer.OrdinalIgnoreCase);
        var certSet = ChangedCertificateTests is not null ? new HashSet<string>(CertificateTests, StringComparer.OrdinalIgnoreCase) : null;
        foreach (var (id, on) in changes)
        {
            if (TestCatalog.Find(id) is not { } t) continue;
            if (on)
            {
                if (set.Add(t.Id) && certSet is not null && t.CertItem is not null)
                    certSet.Add(t.Id);
            }
            else
            {
                set.Remove(t.Id);
                certSet?.Remove(t.Id);
            }
        }
        var next = WithChangedTests(TestCatalog.Normalize(set));
        if (benchmark is not null)
            next = next with { ChangedBenchmarkTests = Preset is { } p && p.BenchmarkChoice.SequenceEqual(benchmark) ? null : benchmark };
        return certSet is null ? next : next.WithChangedCertificateTests(TestCatalog.Normalize(certSet.Where(next.IsOn)));
    }

    public PcTestSettings WithCertificateTest(string testId, bool on) =>
        WithCertificateTests(new Dictionary<string, bool> { [testId] = on });

    /// <summary>Turns several tests' QA certificate badges on or off for this PC. Matching the preset again clears the change.</summary>
    public PcTestSettings WithCertificateTests(IReadOnlyDictionary<string, bool> changes)
    {
        var certSet = new HashSet<string>(CertificateTests, StringComparer.OrdinalIgnoreCase);
        foreach (var (id, on) in changes)
        {
            if (TestCatalog.Find(id) is not { } t) continue;
            if (on && IsOn(t.Id)) certSet.Add(t.Id);
            else certSet.Remove(t.Id);
        }
        return WithChangedCertificateTests(TestCatalog.Normalize(certSet.Where(IsOn)));
    }

    public PcTestSettings WithStressLength(StressLength length)
    {
        var presetLength = Preset?.StressLength ?? Plan.DefaultPreset.StressLength;
        return this with { ChangedStressLength = length == presetLength ? null : length };
    }

    private PcTestSettings WithChangedTests(List<string> tests)
    {
        var same = Preset is { } p && TestCatalog.Normalize(p.Tests).SequenceEqual(tests, StringComparer.OrdinalIgnoreCase);
        return this with { ChangedTests = same ? null : tests, KnownTests = TestCatalog.KnownIds };
    }

    private PcTestSettings WithChangedCertificateTests(List<string> certTests)
    {
        var baseline = BaselineCertificateTestsFor(Tests);
        var same = baseline.SequenceEqual(certTests, StringComparer.OrdinalIgnoreCase);
        return this with { ChangedCertificateTests = same ? null : certTests, KnownTests = TestCatalog.KnownIds };
    }

    private IReadOnlyList<string> ResolveCertificateTests()
    {
        if (ChangedCertificateTests is not null)
            return TestCatalog.Normalize(ChangedCertificateTests.Where(IsOn));
        return BaselineCertificateTestsFor(Tests);
    }

    private IReadOnlyList<string> BaselineCertificateTestsFor(IReadOnlyList<string> tests)
    {
        var preset = Preset ?? Plan.DefaultPreset;
        if (ChangedTests is null)
            return preset.EffectiveCertificateTests;
        var presetTests = new HashSet<string>(preset.Tests, StringComparer.OrdinalIgnoreCase);
        var presetCert = new HashSet<string>(preset.EffectiveCertificateTests, StringComparer.OrdinalIgnoreCase);
        var result = new List<string>();
        foreach (var id in tests)
        {
            if (presetCert.Contains(id) || (!presetTests.Contains(id) && TestCatalog.Find(id)?.CertItem is not null))
                result.Add(id);
        }
        return TestCatalog.Normalize(result);
    }

    public PcTestSettings Normalized()
    {
        var next = (this with
        {
            SchemaVersion = 1,
            Shop = Shop?.Normalized(),
            PresetId = string.IsNullOrWhiteSpace(PresetId) ? null : PresetId.Trim(),
            PcKind = PcKinds.Normalize(PcKind),
            Order = TestPlanRules.NormalizeOrder(Order),
        }).WithAdded();
        return next with
        {
            ChangedTests = next.ChangedTests is null ? null : TestCatalog.Normalize(next.ChangedTests),
            ChangedCertificateTests = next.ChangedCertificateTests is null ? null : TestCatalog.Normalize(next.ChangedCertificateTests),
            // An empty choice is no choice: the benchmark's own tick turns it off.
            ChangedBenchmarkTests = BenchmarkTestList.Normalize(BenchmarkTestList.WithAdded(next.ChangedBenchmarkTests, KnownTests)) is { Count: > 0 } own ? own : null,
            KnownTests = next.ChangedTests is null && next.ChangedCertificateTests is null && next.ChangedBenchmarkTests is null ? null : TestCatalog.KnownIds,
        };
    }

    /// <summary>
    /// Adds the tests that are newer than this PC's own ticks, when its preset ticks them (a PC whose preset is gone follows the rule for
    /// a shop's own preset). The preset must already have its new tests.
    /// </summary>
    private PcTestSettings WithAdded()
    {
        if (ChangedTests is null && ChangedCertificateTests is null) return this;
        var added = TestCatalog.AddedSince(KnownTests);
        if (added.Count == 0) return this;
        var next = this;
        if (ChangedTests is { } own)
            next = next with
            {
                ChangedTests = [.. own, .. added.Where(t => !IsOn(t.Id) && (Preset?.Has(t.Id) ?? TestPlanRules.TakesNewCheck(own, t, added))).Select(t => t.Id)],
            };
        if (ChangedCertificateTests is { } cert)
            next = next with { ChangedCertificateTests = [.. cert, .. added.Where(t => t.CertItem is not null && next.IsOn(t.Id)).Select(t => t.Id)] };
        return next;
    }
}

/// <summary>The built-in defaults: one clean shop test plan for Intake, QA Cert, and Performance Benchmarks.</summary>
public static class BuiltInPresets
{
    public const string StandardId = "standard", LaptopId = "laptop", DesktopId = "desktop", QuickId = "quick";

    private static readonly string[] AllChecks = TestCatalog.All.Where(t => t.Place == TestPlace.Checks).Select(t => t.Id).ToArray();

    /// <summary>Default Intake list: all 12 Hardware checks, all 13 Windows/Apps/Security checks, DISM/SFC, and quick Cooling.</summary>
    public static IReadOnlyList<string> DefaultIntakeTests { get; } = TestCatalog.Normalize([
        .. AllChecks,
        TestCatalog.WindowsIntegrity,
        "Cooling",
    ]);

    /// <summary>Default QA Cert list: all 12 Hardware, 10 Windows/Security, 3 Deep scans, 7 Stress tests, 11 Bench tests, and Benchmark.</summary>
    private static readonly string[] StandardTests =
    [
        // Hardware & device checks (12/12)
        "Osquery", "Sensors", "DeviceSensors", "DeviceDrivers", "UsbPorts", "Displays",
        "BiosFirmware", "DriveHealth", "BatteryPower", "SleepWake", "Network", "Sound",
        // Windows, apps & security checks (10/13)
        "ResourceHogs", "Services", "Crashes", "WindowsMaintenance", "Programs",
        "StartupItems", "MemoryScan", "StorageScan", "SecurityEssentials", "SecurityAudit",
        // Deep scans (3/4)
        TestCatalog.WindowsIntegrity, "DriveSelfTest", "Cooling",
        // Stress tests (7/8)
        "CpuStress", "MemoryTest", "DiskSpeed", "GpuStress", "GpuMemory", "NetworkTest", "NpuTest",
        // Bench & peripheral tests (11/15)
        TestCatalog.KeyboardTest, TestCatalog.PointerTest, TestCatalog.DisplayTest,
        "SpeakerToMic", "Webcam", "ChargerReplug", "UsbPortCheck", "DisplayOutputCheck",
        "EthernetPort", "FingerprintReader", "SoundCheck",
        // Performance benchmark
        TestCatalog.Benchmark,
    ];

    public static TestPreset Standard { get; } = new()
    {
        Id = StandardId,
        Name = "RPCD standard",
        Tests = TestCatalog.Normalize(StandardTests),
        CertificateTests = TestCatalog.Normalize(StandardTests),
        MakeCertificate = true,
    };

    public static IReadOnlyList<TestPreset> All { get; } = [Standard];
}

public static class TestPlanRules
{
    public const int MaxPresets = 20, MaxNameLength = 40;

    /// <summary>
    /// True when a list that isn't a built-in preset gets the new test <paramref name="test"/>: a Run all check, and
    /// <paramref name="tests"/> ticks more than half of the checks that aren't in <paramref name="added"/>. Longer scans, stress tests and
    /// hands-on tests take time or a person, so they stay off until someone ticks them.
    /// </summary>
    internal static bool TakesNewCheck(IReadOnlyList<string> tests, TestInfo test, IReadOnlyList<TestInfo> added)
    {
        if (test.Place != TestPlace.Checks) return false;
        var older = TestCatalog.All.Where(t => t.Place == TestPlace.Checks && !added.Contains(t)).ToList();
        return older.Count(t => tests.Contains(t.Id, StringComparer.OrdinalIgnoreCase)) * 2 > older.Count;
    }

    public static string CleanName(string? name)
    {
        var s = string.Join(' ', (name ?? "").Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries));
        s = new string(s.Where(c => !char.IsControl(c)).ToArray());
        return s.Length > MaxNameLength ? s[..MaxNameLength].TrimEnd() : s;
    }

    /// <summary>Lower-case letters, digits and '-' only, 1 to 40 characters.</summary>
    public static bool IsValidId(string? id) =>
        !string.IsNullOrEmpty(id) && id.Length <= MaxNameLength && id.All(c => c is (>= 'a' and <= 'z') or (>= '0' and <= '9') or '-');

    public static string IdFromName(string name)
    {
        var chars = new List<char>();
        foreach (var c in name.ToLowerInvariant())
        {
            if (c is (>= 'a' and <= 'z') or (>= '0' and <= '9')) chars.Add(c);
            else if (chars.Count > 0 && chars[^1] != '-') chars.Add('-');
        }
        var id = new string(chars.ToArray()).Trim('-');
        if (id.Length > MaxNameLength) id = id[..MaxNameLength].TrimEnd('-');
        return id.Length == 0 ? "preset" : id;
    }

    /// <summary>Deduplicates and trims ids while keeping their order.</summary>
    public static List<string> NormalizeOrder(IEnumerable<string>? ids)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var list = new List<string>();
        foreach (var id in ids ?? [])
        {
            var t = id?.Trim();
            if (!string.IsNullOrEmpty(t) && seen.Add(t)) list.Add(t);
        }
        return list;
    }
}

public static class TestPlanJson
{
    public static readonly JsonSerializerOptions Options = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Converters = { new JsonStringEnumConverter() },
    };

    public static string Serialize<T>(T value) => JsonSerializer.Serialize(value, Options);

    public static T? Deserialize<T>(string? json) where T : class
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<T>(json, Options); }
        catch (JsonException) { return null; }
    }
}
