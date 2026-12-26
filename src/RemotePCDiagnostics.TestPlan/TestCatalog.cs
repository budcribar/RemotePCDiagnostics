namespace RemotePCDiagnostics.TestPlan;

/// <summary>Where a test runs in the app. One tick in the shop's test list decides all of them.</summary>
public enum TestPlace
{
    /// <summary>Run all on the Checks page, the Dashboard and the Service workflow.</summary>
    Checks,
    /// <summary>A longer scan started from the Checks or Stress tests page (DISM/SFC, drive self-test, cooling): never part of Run all.</summary>
    LongScan,
    /// <summary>Ticked on the Stress tests page.</summary>
    Stress,
    /// <summary>A test someone at the PC takes part in (keyboard, ports, charger, speakers, camera).</summary>
    HandsOn,
    /// <summary>The benchmark: part of a service and the QA certificate, not of Run all.</summary>
    CertificateOnly,
}

/// <summary>
/// One test a shop can turn on or off.
/// </summary>
/// <param name="Id">The test id: the check id <c>list_checks</c> returns (the module slug).</param>
/// <param name="Title">English name, as the portal shows it. The app shows its own translated module name when it has one.</param>
/// <param name="GroupId">The <see cref="TestGroup"/> it is listed under.</param>
/// <param name="Place">Where it runs.</param>
/// <param name="CertItem">The QA certificate row it fills, or null when it has none (it still runs, it just doesn't print).</param>
/// <param name="Modules">The single app module (slug) the test runs.</param>
public sealed record TestInfo(string Id, string Title, string GroupId, TestPlace Place, string? CertItem, IReadOnlyList<string> Modules)
{
    public TestInfo(string id, string title, string groupId, TestPlace place, string? certItem = null)
        : this(id, title, groupId, place, certItem, [id]) { }
}

public sealed record TestGroup(string Id, string Title, string Note, IReadOnlyList<TestInfo> Tests);

/// <summary>
/// Every test the shop's test list can turn on or off, in the order the picker lists them. The app and the Admin portal both read this
/// list from the RemotePCDiagnostics.TestPlan package, so they can't drift apart.
/// </summary>
public static class TestCatalog
{
    public const string Benchmark = "Benchmark";
    public const string WindowsIntegrity = "WindowsIntegrity";
    public const string KeyboardTest = "KeyboardTest";
    public const string DisplayTest = "DisplayTest";
    public const string PointerTest = "PointerTest";

    public static IReadOnlyList<TestGroup> Groups { get; } =
    [
        new("checks", "Checks", "Run all on the Checks page, the Dashboard and the Service workflow.",
        [
            new("Osquery", "Hardware inventory", "checks", TestPlace.Checks, "hardware"),
            new("Sensors", "Temperatures & fans", "checks", TestPlace.Checks, "sensors"),
            new("DeviceSensors", "Motion, light & presence sensors", "checks", TestPlace.Checks, "device-sensors"),
            new("DeviceDrivers", "Device Manager & drivers", "checks", TestPlace.Checks, "drivers"),
            new("UsbPorts", "USB ports & devices", "checks", TestPlace.Checks, "usb"),
            new("Displays", "Displays & video outputs", "checks", TestPlace.Checks, "displays"),
            new("BiosFirmware", "BIOS & firmware", "checks", TestPlace.Checks),
            new("DriveHealth", "Drive health & free space", "checks", TestPlace.Checks, "smart"),
            new("BatteryPower", "Battery & power plan", "checks", TestPlace.Checks, "battery"),
            new("SleepWake", "Sleep, wake & standby drain", "checks", TestPlace.Checks),
            new("ResourceHogs", "Resource hogs & uptime", "checks", TestPlace.Checks),
            new("Network", "Network & Wi-Fi", "checks", TestPlace.Checks),
            new("Sound", "Sound", "checks", TestPlace.Checks),
            new("Services", "Services", "checks", TestPlace.Checks),
            new("EventLog", "Windows error log", "checks", TestPlace.Checks),
            new("Crashes", "Crashes & unexpected restarts", "checks", TestPlace.Checks, "stability"),
            new("WindowsMaintenance", "Windows maintenance", "checks", TestPlace.Checks),
            new("Programs", "Programs & updates", "checks", TestPlace.Checks),
            new("OfficeAddins", "Outlook & Office add-ins", "checks", TestPlace.Checks),
            new("StartupItems", "Startup apps & bloatware", "checks", TestPlace.Checks),
            new("DeveloperSetup", "Developer setup", "checks", TestPlace.Checks),
            new("SecurityEssentials", "Security essentials", "checks", TestPlace.Checks),
            new("SecurityAudit", "Windows security & baseline audit", "checks", TestPlace.Checks, "security"),
        ]),
        new("long-scans", "Longer scans", "Started on their own, not by Run all. A few minutes each.",
        [
            new(WindowsIntegrity, "Windows image & system files (DISM, SFC)", "long-scans", TestPlace.LongScan, "integrity", [WindowsIntegrity]),
            new("DriveSelfTest", "Drive self-test (short)", "long-scans", TestPlace.LongScan, "drive-self-test"),
            new("Cooling", "Cooling test (quick)", "long-scans", TestPlace.LongScan, "cooling"),
            new("DiskSurfaceScan", "Disk surface scan", "long-scans", TestPlace.LongScan),
        ]),
        new("stress", "Stress tests", "Load the PC for several minutes each: hot, loud and slow while they run.",
        [
            new("CpuStress", "CPU stress test", "stress", TestPlace.Stress, "cpu-stress"),
            new("MemoryTest", "Memory test", "stress", TestPlace.Stress, "ram-test"),
            new("DiskSpeed", "Disk speed test", "stress", TestPlace.Stress, "disk-speed"),
            new("GpuStress", "Graphics (GPU) stress test", "stress", TestPlace.Stress, "gpu-stress"),
            new("GpuMemory", "Graphics memory (VRAM) test", "stress", TestPlace.Stress, "gpu-memory"),
            new("NetworkTest", "Network stability test", "stress", TestPlace.Stress),
            new("NpuTest", "NPU (AI accelerator) test", "stress", TestPlace.Stress, "npu"),
            new("VideoPlayback", "Video playback test", "stress", TestPlace.Stress),
        ]),
        new("audio-camera", "Audio & camera", "Plays a sound through the speakers and records it; takes camera frames.",
        [
            new("SpeakerToMic", "Speaker to microphone test", "audio-camera", TestPlace.HandsOn, "audio"),
            new("Webcam", "Webcam test", "audio-camera", TestPlace.HandsOn, "webcam"),
        ]),
        new("hands-on", "Hands-on tests", "Need someone at the PC: the run waits for each one.",
        [
            new(KeyboardTest, "Keyboard test (every key)", "hands-on", TestPlace.HandsOn, "keyboard", [KeyboardTest]),
            new(DisplayTest, "Display test (dead pixels & touch)", "hands-on", TestPlace.HandsOn, "display", [DisplayTest]),
            new(PointerTest, "Mouse, touchpad & touchscreen test", "hands-on", TestPlace.HandsOn, "pointer", [PointerTest]),
            new("ChargerReplug", "Charger replug test", "hands-on", TestPlace.HandsOn, "charger"),
            new("UsbPortCheck", "USB port check (a stick in each port)", "hands-on", TestPlace.HandsOn, "usb-port"),
            new("DisplayOutputCheck", "Video output check (a monitor on each port)", "hands-on", TestPlace.HandsOn, "video-output"),
            new("EthernetPort", "Ethernet port test", "hands-on", TestPlace.HandsOn, "ethernet"),
            new("FingerprintReader", "Fingerprint reader test", "hands-on", TestPlace.HandsOn, "fingerprint"),
            new("MicToSpeaker", "Microphone to speaker test", "hands-on", TestPlace.HandsOn, "mic-to-speaker"),
            new("SoundCheck", "Sound check (left and right)", "hands-on", TestPlace.HandsOn, "sound-check"),
            new("AudioDevices", "Every speaker and microphone", "hands-on", TestPlace.HandsOn, "audio-devices"),
        ]),
        new("certificate", "Benchmark", "Run for the QA certificate, and before and after the fixes of a service. The app's Full tune-up starts with these. A PC leaves out the ones it can't run.",
        [
            new(Benchmark, "Performance & responsiveness benchmark", "certificate", TestPlace.CertificateOnly, "benchmark", [Benchmark]),
        ]),
    ];

    public static IReadOnlyList<TestInfo> All { get; } = Groups.SelectMany(g => g.Tests).ToList();

    private static readonly Dictionary<string, TestInfo> ById = All.ToDictionary(t => t.Id, StringComparer.OrdinalIgnoreCase);

    private static readonly Dictionary<string, TestInfo> ByModule = All
        .SelectMany(t => t.Modules.Select(m => (m, t)))
        .ToDictionary(x => x.m, x => x.t, StringComparer.OrdinalIgnoreCase);

    private static readonly Dictionary<string, TestInfo> ByCertItem = All
        .Where(t => t.CertItem is not null)
        .ToDictionary(t => t.CertItem!, StringComparer.OrdinalIgnoreCase);

    public static TestInfo? Find(string? id) =>
        id is not null && ById.TryGetValue(id.Trim(), out var t) ? t : null;

    /// <summary>The test that runs <paramref name="moduleSlug"/>, or null when the module isn't in the list (a plugin, a cleanup tool).</summary>
    public static TestInfo? ForModule(string? moduleSlug) =>
        moduleSlug is not null && ByModule.TryGetValue(moduleSlug.Trim(), out var t) ? t : null;

    /// <summary>The test that fills the QA certificate row <paramref name="certItem"/> ("smart", "cpu-stress", or a test id for generic rows).</summary>
    public static TestInfo? ForCertItem(string? certItem) =>
        certItem is not null && ByCertItem.TryGetValue(certItem.Trim(), out var t) ? t : null;

    /// <summary>The test that fills a QA certificate row, matching either a curated <see cref="TestInfo.CertItem"/> or a test id.</summary>
    public static TestInfo? FindByEffectiveCertItem(string? certItem) =>
        ForCertItem(certItem) ?? Find(certItem);

    /// <summary>The QA certificate row id for <paramref name="test"/>: its curated <see cref="TestInfo.CertItem"/> or its <see cref="TestInfo.Id"/>.</summary>
    public static string EffectiveCertItemId(TestInfo test) => test.CertItem ?? test.Id;

    public static TestGroup? Group(string? id) => Groups.FirstOrDefault(g => string.Equals(g.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>Known test ids only, without duplicates, in list order.</summary>
    public static List<string> Normalize(IEnumerable<string>? ids)
    {
        var wanted = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (ids is not null)
            foreach (var id in ids)
                if (Find(id) is { } t) wanted.Add(t.Id);
        return All.Where(t => wanted.Contains(t.Id)).Select(t => t.Id).ToList();
    }

    /// <summary>Every test id, in list order.</summary>
    public static IReadOnlyList<string> AllIds { get; } = All.Select(t => t.Id).ToList();

    /// <summary>What a saved list records as the tests it was made with: every test, and the benchmark's own tests.</summary>
    public static IReadOnlyList<string> KnownIds { get; } = [.. AllIds, .. BenchmarkTestList.TickIds];

    /// <summary>
    /// The tests that existed when lists didn't record <see cref="ShopTestPlan.KnownTests"/> yet. A list without that record was made with
    /// these. Never add a new test here: it would then be off in every list saved before it.
    /// </summary>
    private static readonly string[] BeforeTracking =
    [
        "Osquery", "Sensors", "DeviceSensors", "DeviceDrivers", "UsbPorts", "Displays", "BiosFirmware", "DriveHealth", "BatteryPower",
        "SleepWake", "ResourceHogs", "Network", "Sound", "Services", "EventLog", "Crashes", "WindowsMaintenance", "Programs",
        "DeveloperSetup", "SecurityEssentials", "SecurityAudit",
        WindowsIntegrity, "DriveSelfTest", "Cooling", "DiskSurfaceScan",
        "CpuStress", "MemoryTest", "DiskSpeed", "GpuStress", "GpuMemory", "NetworkTest", "NpuTest", "VideoPlayback",
        "SpeakerToMic", "Webcam",
        KeyboardTest, DisplayTest, PointerTest, "ChargerReplug", "UsbPortCheck", "DisplayOutputCheck", "EthernetPort",
        Benchmark,
    ];

    /// <summary>The tests added since a list was saved with <paramref name="knownTests"/> (null: saved before lists recorded them).</summary>
    public static List<TestInfo> AddedSince(IReadOnlyList<string>? knownTests)
    {
        var known = new HashSet<string>(knownTests ?? BeforeTracking, StringComparer.OrdinalIgnoreCase);
        return All.Where(t => !known.Contains(t.Id)).ToList();
    }

    /// <summary>The default subset of <paramref name="testIds"/> that prints on the QA certificate (curated hardware QA rows).</summary>
    public static List<string> DefaultCertificateTestsFor(IEnumerable<string> testIds)
    {
        var ticked = new HashSet<string>(testIds, StringComparer.OrdinalIgnoreCase);
        return All.Where(t => t.CertItem is not null && ticked.Contains(t.Id)).Select(t => t.Id).ToList();
    }

    /// <summary>The QA certificate rows the ticked tests fill, in list order (using curated defaults).</summary>
    public static List<string> CertItemsFor(IEnumerable<string> testIds) => CertItemsFor(testIds, null);

    /// <summary>
    /// The QA certificate rows for <paramref name="testIds"/>. When <paramref name="certificateTestIds"/> is null, uses the curated
    /// default certificate rows (<see cref="TestInfo.CertItem"/>); otherwise prints every ticked test present in <paramref name="certificateTestIds"/>.
    /// </summary>
    public static List<string> CertItemsFor(IEnumerable<string> testIds, IEnumerable<string>? certificateTestIds)
    {
        var ticked = new HashSet<string>(testIds, StringComparer.OrdinalIgnoreCase);
        if (certificateTestIds is null)
            return All.Where(t => t.CertItem is not null && ticked.Contains(t.Id)).Select(t => t.CertItem!).ToList();
        var onCert = new HashSet<string>(certificateTestIds, StringComparer.OrdinalIgnoreCase);
        return All.Where(t => ticked.Contains(t.Id) && onCert.Contains(t.Id)).Select(EffectiveCertItemId).ToList();
    }
}
