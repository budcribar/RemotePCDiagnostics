namespace RemotePCDiagnostics.Core;

/// <summary>
/// The permanent identity of every built-in module. An id is fixed forever and never reused: results, History, preferences and fixes key
/// on it, so changing one would orphan saved data. ModuleIdsTests pins each value. A module that is dropped keeps its id here, because
/// History can still show its old results. Field names match today's module names (the slugs).
/// </summary>
public static class ModuleIds
{
    /// <summary>Slug <c>Osquery</c>.</summary>
    public static readonly Guid Osquery = new("44bcd831-09d1-46e8-8355-289ae77c7bf0");
    /// <summary>Slug <c>Sensors</c>.</summary>
    public static readonly Guid Sensors = new("0693da7b-093d-4f58-9e31-de22588fc0e7");
    /// <summary>Slug <c>CpuStress</c>.</summary>
    public static readonly Guid CpuStress = new("32813968-b952-417a-b5c0-53909188581d");
    /// <summary>Slug <c>MemoryTest</c>.</summary>
    public static readonly Guid MemoryTest = new("cfe95422-ed12-4dde-8bdc-9fed3db3a614");
    /// <summary>Slug <c>DiskSpeed</c>.</summary>
    public static readonly Guid DiskSpeed = new("09250d9c-dffb-4ad5-afb8-8bdb61e35230");
    /// <summary>Slug <c>GpuStress</c>.</summary>
    public static readonly Guid GpuStress = new("ff15c281-8b03-43d3-9465-d3f5e2187bb3");
    /// <summary>Slug <c>NetworkTest</c>.</summary>
    public static readonly Guid NetworkTest = new("b2383e8c-57ec-47a4-8de2-830adb3b75c3");
    /// <summary>Slug <c>DriveHealth</c>.</summary>
    public static readonly Guid DriveHealth = new("6e35be79-5873-46de-b029-de1c69e05d58");
    /// <summary>Slug <c>Services</c>.</summary>
    public static readonly Guid Services = new("33fea5b3-3004-4fe5-8188-1d0cb0e14c93");
    /// <summary>Slug <c>Programs</c>.</summary>
    public static readonly Guid Programs = new("031e7150-84b6-4d77-8788-28dccaa94246");
    /// <summary>Slug <c>Network</c>.</summary>
    public static readonly Guid Network = new("b20a783c-c8b2-4674-a40a-37244b1b5e02");
    /// <summary>Slug <c>EventLog</c>.</summary>
    public static readonly Guid EventLog = new("3f767a16-4998-45dc-8883-f1f0068adfc0");
    /// <summary>Slug <c>Crashes</c>.</summary>
    public static readonly Guid Crashes = new("31248025-232b-48ed-a0aa-b1a90fa045c0");
    /// <summary>Slug <c>ResourceHogs</c>.</summary>
    public static readonly Guid ResourceHogs = new("bb36465f-fcbc-4eb3-a6c9-de953345b9b0");
    /// <summary>Slug <c>DeviceDrivers</c>.</summary>
    public static readonly Guid DeviceDrivers = new("09f626ba-8cda-4c17-a273-ad98dd9eff40");
    /// <summary>Slug <c>DismScanHealth</c>.</summary>
    public static readonly Guid DismScanHealth = new("350cb8c3-5dd6-431c-833c-702370d9d8da");
    /// <summary>Slug <c>SfcVerifyOnly</c>.</summary>
    public static readonly Guid SfcVerifyOnly = new("aed77d8b-a41d-426c-9b0e-07ee8b9af2e1");
    /// <summary>Slug <c>BatteryPower</c>.</summary>
    public static readonly Guid BatteryPower = new("f9635901-3c6c-4c69-bdc7-b4f10d0c53a0");
    /// <summary>Slug <c>SecurityAudit</c>.</summary>
    public static readonly Guid SecurityAudit = new("2a538099-302e-41ca-9e31-93a425bf76b3");
    /// <summary>Slug <c>SpeakerToMic</c>.</summary>
    public static readonly Guid SpeakerToMic = new("8b37f40f-7a2e-428e-a71e-057e895e920d");
    /// <summary>Slug <c>MicToSpeaker</c>.</summary>
    public static readonly Guid MicToSpeaker = new("670ba9f7-bd2c-4207-b13b-9a9f7262489d");
    /// <summary>Slug <c>Webcam</c>.</summary>
    public static readonly Guid Webcam = new("243be433-599b-42e4-ad92-04346a59a292");
    /// <summary>Slug <c>NpuTest</c>.</summary>
    public static readonly Guid NpuTest = new("85ffb9ea-fb21-4189-9714-5d58f7115237");
    /// <summary>Slug <c>SecurityEssentials</c>.</summary>
    public static readonly Guid SecurityEssentials = new("61025d7b-f5ef-4286-82ff-df9a74834b39");
    /// <summary>Slug <c>DiskSpace</c>.</summary>
    public static readonly Guid DiskSpace = new("9c7c4b12-5893-4e40-8ab7-7a2e379b3601");
    /// <summary>Slug <c>DuplicateFiles</c>.</summary>
    public static readonly Guid DuplicateFiles = new("e22a8740-410a-4da5-a912-21ea7f7d195f");
    /// <summary>Slug <c>SleepWake</c>.</summary>
    public static readonly Guid SleepWake = new("d8665737-c11d-44ad-b1d3-72b14dcdaedd");
    /// <summary>Slug <c>StartupItems</c>.</summary>
    public static readonly Guid StartupItems = new("d2bcf647-87d6-480c-aafb-66be10f4007a");
    /// <summary>Slug <c>DeveloperSetup</c>.</summary>
    public static readonly Guid DeveloperSetup = new("c4e8a912-3f7b-4d61-9b5e-2e8f1a7c4d03");
    /// <summary>Slug <c>BiosFirmware</c>.</summary>
    public static readonly Guid BiosFirmware = new("7f3c9b2e-5d1a-4c8f-a6e0-9b4d2e1f8a3c");
    /// <summary>Slug <c>Sound</c>.</summary>
    public static readonly Guid Sound = new("56dea360-0bd7-4230-b072-0d54d91e90e4");
    /// <summary>Slug <c>SoundCheck</c>.</summary>
    public static readonly Guid SoundCheck = new("b81b0a57-43d2-4ad4-8572-1480fbe6cf0f");
    /// <summary>Slug <c>WifiConnect</c>.</summary>
    public static readonly Guid WifiConnect = new("3f0c2b8e-5d71-4a9e-b6c4-2e8d9a7f1c35");
    /// <summary>Slug <c>EthernetPort</c>.</summary>
    public static readonly Guid EthernetPort = new("6f2cda7d-0f7b-456c-a0dc-dedd9582c069");
    /// <summary>Slug <c>ChargerReplug</c>.</summary>
    public static readonly Guid ChargerReplug = new("6e740559-6220-4ea6-b09b-303928f1982f");
    /// <summary>Slug <c>AudioDevices</c>.</summary>
    public static readonly Guid AudioDevices = new("0541d464-e4d7-4efe-8d0a-3b8357e4110e");
    /// <summary>Slug <c>WindowsMaintenance</c>.</summary>
    public static readonly Guid WindowsMaintenance = new("f2a4c718-9d3e-4b65-a108-7c5e3f9b2d41");
    /// <summary>Slug <c>OfficeAddins</c>.</summary>
    public static readonly Guid OfficeAddins = new("0f8d6c1e-3b7a-4e52-9c04-d1a65b7e2f98");
    /// <summary>Slug <c>DiskSurfaceScan</c>.</summary>
    public static readonly Guid DiskSurfaceScan = new("46272fdc-6e61-4e3b-bf6f-bec95e0be7eb");
    /// <summary>Slug <c>DriveSelfTest</c>.</summary>
    public static readonly Guid DriveSelfTest = new("84f91bee-422b-4ffb-baba-1665b5c2cab7");
    /// <summary>Slug <c>GpuMemory</c>.</summary>
    public static readonly Guid GpuMemory = new("fe79a8ac-1fca-4933-9ae8-f8016d4ba216");
    /// <summary>Slug <c>Cooling</c>.</summary>
    public static readonly Guid Cooling = new("adda2b29-4378-44da-b7ef-64376b0da30f");
    /// <summary>Slug <c>BatteryDrain</c>.</summary>
    public static readonly Guid BatteryDrain = new("32ea07c3-6c63-4453-a03e-7d778b74b308");
    /// <summary>Slug <c>VideoPlayback</c>.</summary>
    public static readonly Guid VideoPlayback = new("d0392e61-8686-4da4-aaa9-fb2808ed72a6");
    /// <summary>Slug <c>UsbPorts</c>.</summary>
    public static readonly Guid UsbPorts = new("b6237a7b-102a-4a68-8553-0fed276ef946");
    /// <summary>Slug <c>UsbPortCheck</c>.</summary>
    public static readonly Guid UsbPortCheck = new("1b68970d-8ec7-45ee-bc39-bc88bca9de77");
    /// <summary>Slug <c>Displays</c>.</summary>
    public static readonly Guid Displays = new("5d0f3b6e-8a41-4c2e-9f7d-2b6a1e9c4d83");
    /// <summary>Slug <c>DisplayOutputCheck</c>.</summary>
    public static readonly Guid DisplayOutputCheck = new("a3e7c912-4f6b-4d58-b0a1-7e2d9c5f8b64");
    /// <summary>Slug <c>FingerprintReader</c>.</summary>
    public static readonly Guid FingerprintReader = new("42df99a4-0690-4df1-b76e-f464804a733a");
    /// <summary>Slug <c>DeviceSensors</c>.</summary>
    public static readonly Guid DeviceSensors = new("07dc23a6-391f-4404-8151-a59781088800");
    /// <summary>Slug <c>WindowsMemoryTest</c>.</summary>
    public static readonly Guid WindowsMemoryTest = new("b8a7d6c5-4e3f-4120-9a8b-7c6d5e4f3a21");
    public static readonly Guid KeyboardTest = new("6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a101");
    public static readonly Guid DisplayTest = new("6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a102");
    public static readonly Guid PointerTest = new("6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a103");
    public static readonly Guid Benchmark = new("6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a104");
    public static readonly Guid WindowsIntegrity = new("6d70a7e1-81a6-4f0b-a1ef-61c5f2c4a105");
    public static readonly Guid MemoryScan = new("c1f0a6de-52b7-4a39-8d14-6e0b9c7a3f51");
    public static readonly Guid StorageScan = new("e47b2d90-8c16-4f5a-b3e2-1a9d5c60f8b7");

    /// <summary>Every built-in id with its slug (the module's Name). Includes modules that are not registered on every build.</summary>
    public static IReadOnlyDictionary<Guid, string> BuiltIn { get; } = new Dictionary<Guid, string>
    {
        [Osquery] = ModuleSlugs.Osquery,
        [Sensors] = ModuleSlugs.Sensors,
        [CpuStress] = ModuleSlugs.CpuStress,
        [MemoryTest] = ModuleSlugs.MemoryTest,
        [DiskSpeed] = ModuleSlugs.DiskSpeed,
        [GpuStress] = ModuleSlugs.GpuStress,
        [NetworkTest] = ModuleSlugs.NetworkTest,
        [DriveHealth] = ModuleSlugs.DriveHealth,
        [Services] = ModuleSlugs.Services,
        [Programs] = ModuleSlugs.Programs,
        [Network] = ModuleSlugs.Network,
        [EventLog] = ModuleSlugs.EventLog,
        [Crashes] = ModuleSlugs.Crashes,
        [ResourceHogs] = ModuleSlugs.ResourceHogs,
        [DeviceDrivers] = ModuleSlugs.DeviceDrivers,
        [DismScanHealth] = ModuleSlugs.DismScanHealth,
        [SfcVerifyOnly] = ModuleSlugs.SfcVerifyOnly,
        [BatteryPower] = ModuleSlugs.BatteryPower,
        [SecurityAudit] = ModuleSlugs.SecurityAudit,
        [SpeakerToMic] = ModuleSlugs.SpeakerToMic,
        [MicToSpeaker] = ModuleSlugs.MicToSpeaker,
        [Webcam] = ModuleSlugs.Webcam,
        [NpuTest] = ModuleSlugs.NpuTest,
        [SecurityEssentials] = ModuleSlugs.SecurityEssentials,
        [DiskSpace] = ModuleSlugs.DiskSpace,
        [DuplicateFiles] = ModuleSlugs.DuplicateFiles,
        [SleepWake] = ModuleSlugs.SleepWake,
        [StartupItems] = ModuleSlugs.StartupItems,
        [DeveloperSetup] = ModuleSlugs.DeveloperSetup,
        [BiosFirmware] = ModuleSlugs.BiosFirmware,
        [Sound] = ModuleSlugs.Sound,
        [WindowsMaintenance] = ModuleSlugs.WindowsMaintenance,
        [OfficeAddins] = ModuleSlugs.OfficeAddins,
        [SoundCheck] = ModuleSlugs.SoundCheck,
        [DeviceSensors] = ModuleSlugs.DeviceSensors,
        [WifiConnect] = ModuleSlugs.WifiConnect,
        [EthernetPort] = ModuleSlugs.EthernetPort,
        [ChargerReplug] = ModuleSlugs.ChargerReplug,
        [DiskSurfaceScan] = ModuleSlugs.DiskSurfaceScan,
        [DriveSelfTest] = ModuleSlugs.DriveSelfTest,
        [GpuMemory] = ModuleSlugs.GpuMemory,
        [Cooling] = ModuleSlugs.Cooling,
        [BatteryDrain] = ModuleSlugs.BatteryDrain,
        [VideoPlayback] = ModuleSlugs.VideoPlayback,
        [UsbPorts] = ModuleSlugs.UsbPorts,
        [UsbPortCheck] = ModuleSlugs.UsbPortCheck,
        [AudioDevices] = ModuleSlugs.AudioDevices,
        [Displays] = ModuleSlugs.Displays,
        [DisplayOutputCheck] = ModuleSlugs.DisplayOutputCheck,
        [FingerprintReader] = ModuleSlugs.FingerprintReader,
        [WindowsMemoryTest] = ModuleSlugs.WindowsMemoryTest,
        [KeyboardTest] = ModuleSlugs.KeyboardTest,
        [DisplayTest] = ModuleSlugs.DisplayTest,
        [PointerTest] = ModuleSlugs.PointerTest,
        [Benchmark] = ModuleSlugs.Benchmark,
        [WindowsIntegrity] = ModuleSlugs.WindowsIntegrity,
        [MemoryScan] = ModuleSlugs.MemoryScan,
        [StorageScan] = ModuleSlugs.StorageScan,
    };

    /// <summary>The built-in id for a slug (case-insensitive), or null for an unknown name.</summary>
    public static Guid? FromSlug(string? slug)
    {
        if (string.IsNullOrEmpty(slug)) return null;
        foreach (var (id, s) in BuiltIn)
            if (string.Equals(s, slug, StringComparison.OrdinalIgnoreCase)) return id;
        return null;
    }
}

/// <summary>The slug (<see cref="IDiagnosticModule.Name"/>) of every built-in module, as constants so code never spells a module name out.</summary>
public static class ModuleSlugs
{
    public const string Osquery = "Osquery";
    public const string Sensors = "Sensors";
    public const string CpuStress = "CpuStress";
    public const string MemoryTest = "MemoryTest";
    /// <summary>Windows Memory Diagnostic (pre-boot full-RAM test scheduled via BCD and read from Event Log).</summary>
    public const string WindowsMemoryTest = "WindowsMemoryTest";
    public const string DiskSpeed = "DiskSpeed";
    public const string GpuStress = "GpuStress";
    public const string NetworkTest = "NetworkTest";
    public const string DriveHealth = "DriveHealth";
    public const string Services = "Services";
    public const string Programs = "Programs";
    /// <summary>Startup apps &amp; bloatware: everything that starts by itself, with trials and PC makers' extras flagged.</summary>
    public const string StartupItems = "StartupItems";
    public const string Network = "Network";
    public const string EventLog = "EventLog";
    public const string Crashes = "Crashes";
    public const string ResourceHogs = "ResourceHogs";
    public const string DeviceDrivers = "DeviceDrivers";
    public const string DismScanHealth = "DismScanHealth";
    public const string SfcVerifyOnly = "SfcVerifyOnly";
    public const string BatteryPower = "BatteryPower";
    public const string BsodHistory = "BsodHistory";
    public const string WifiConfig = "WifiConfig";
    public const string SecurityAudit = "SecurityAudit";
    public const string SpeakerToMic = "SpeakerToMic";
    public const string MicToSpeaker = "MicToSpeaker";
    public const string Webcam = "Webcam";
    public const string NpuTest = "NpuTest";
    public const string SecurityEssentials = "SecurityEssentials";
    public const string DiskSpace = "DiskSpace";
    public const string DuplicateFiles = "DuplicateFiles";
    public const string SleepWake = "SleepWake";
    public const string DeveloperSetup = "DeveloperSetup";
    public const string BiosFirmware = "BiosFirmware";
    public const string Sound = "Sound";
    public const string WindowsMaintenance = "WindowsMaintenance";
    /// <summary>Slow Outlook, Word, Excel and PowerPoint add-ins, Outlook's data files and its offline settings.</summary>
    public const string OfficeAddins = "OfficeAddins";
    /// <summary>The interactive left/right test sound and the "Can't hear sound" helper (Interactive tests page).</summary>
    public const string SoundCheck = "SoundCheck";
    /// <summary>Motion, light &amp; presence sensors: accelerometer, gyroscope, compass, light, proximity/presence, hinge; states and drivers.</summary>
    public const string DeviceSensors = "DeviceSensors";
    /// <summary>The interactive Wi-Fi connect, ping and restore test (Interactive tests page).</summary>
    public const string WifiConnect = "WifiConnect";
    /// <summary>The interactive wired port test: cable to the network, or a loopback plug (Interactive tests page).</summary>
    public const string EthernetPort = "EthernetPort";
    /// <summary>The interactive charger unplug and replug test (Interactive tests page).</summary>
    public const string ChargerReplug = "ChargerReplug";
    /// <summary>The read-only raw disk surface scan (one run per physical disk, through the Agent).</summary>
    public const string DiskSurfaceScan = "DiskSurfaceScan";
    /// <summary>The drive's own short or extended self-test (ATA SMART, NVMe Device Self-test), through the Agent.</summary>
    public const string DriveSelfTest = "DriveSelfTest";
    /// <summary>The graphics memory (VRAM) test: patterns written and checked in each graphics chip's memory.</summary>
    public const string GpuMemory = "GpuMemory";
    /// <summary>The cooling test: heat at low load, fan response under CPU load, and thermal mode switching (Agent).</summary>
    public const string Cooling = "Cooling";
    /// <summary>The guided battery drain and runtime measurement (on battery only, through the Agent's power settings).</summary>
    public const string BatteryDrain = "BatteryDrain";
    /// <summary>The video playback test: copies of a test clip played at once (dropped frames, hardware decode), and the media apps check.</summary>
    public const string VideoPlayback = "VideoPlayback";
    public const string UsbPorts = "UsbPorts";
    /// <summary>The interactive USB port check: plug a device into each port in turn (Interactive tests page).</summary>
    public const string UsbPortCheck = "UsbPortCheck";
    /// <summary>The interactive per-device test: play every speaker, record every microphone (Interactive tests page).</summary>
    public const string AudioDevices = "AudioDevices";
    /// <summary>Displays &amp; video outputs: monitors, connectors, modes, EDID, scaling, HDR, driver resets, BIOS-disabled outputs.</summary>
    public const string Displays = "Displays";
    /// <summary>The interactive video output check: plug a monitor into each video port in turn (Interactive tests page).</summary>
    public const string DisplayOutputCheck = "DisplayOutputCheck";
    /// <summary>The interactive fingerprint reader touch test (Interactive tests page, shown only on PCs with a fingerprint sensor).</summary>
    public const string FingerprintReader = "FingerprintReader";
    public const string KeyboardTest = "KeyboardTest";
    public const string DisplayTest = "DisplayTest";
    public const string PointerTest = "PointerTest";
    public const string Benchmark = "Benchmark";
    public const string WindowsIntegrity = "WindowsIntegrity";
    /// <summary>What uses memory and starts with the PC, with clean-up suggestions.</summary>
    public const string MemoryScan = "MemoryScan";
    /// <summary>Caches, temporary files and leftovers that can be deleted.</summary>
    public const string StorageScan = "StorageScan";
}
