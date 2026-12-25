using System.Text.Json;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Osquery;

namespace RemotePCDiagnostics.Core.Recording;

/// <summary>
/// The raw answers one PC gave to the checks, saved so tests can replay them (record and replay testing). A recording is a folder with
/// <see cref="MachineFile"/> (which PC model, Windows build and app version) and <see cref="CallsFile"/> (every answer, in the order asked).
/// Personal details are replaced with placeholders before it is saved (<see cref="RecordingScrubber"/>).
/// </summary>
public sealed class MachineRecording
{
    public const string MachineFile = "machine.json";
    public const string CallsFile = "calls.json";
    public const int CurrentSchema = 1;

    public int Schema { get; init; } = CurrentSchema;
    public RecordedMachine Machine { get; init; } = new();
    public DateTimeOffset CapturedAt { get; init; }
    public List<RecordedCall> Calls { get; init; } = [];

    public static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web)
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    public void Save(string folder)
    {
        Directory.CreateDirectory(folder);
        File.WriteAllText(Path.Combine(folder, MachineFile), JsonSerializer.Serialize(new MachineFileContent(Schema, Machine, CapturedAt), Json));
        File.WriteAllText(Path.Combine(folder, CallsFile), JsonSerializer.Serialize(new CallsFileContent(Calls), Json));
    }

    public static MachineRecording Load(string folder)
    {
        var m = JsonSerializer.Deserialize<MachineFileContent>(File.ReadAllText(Path.Combine(folder, MachineFile)), Json)
                ?? throw new InvalidDataException($"{MachineFile} is empty in {folder}");
        if (m.Schema > CurrentSchema) throw new InvalidDataException($"{folder} uses recording schema {m.Schema}; this build reads up to {CurrentSchema}.");
        var c = JsonSerializer.Deserialize<CallsFileContent>(File.ReadAllText(Path.Combine(folder, CallsFile)), Json)
                ?? throw new InvalidDataException($"{CallsFile} is empty in {folder}");
        return new() { Schema = m.Schema, Machine = m.Machine, CapturedAt = m.CapturedAt, Calls = c.Calls };
    }

    /// <summary>Whether <paramref name="folder"/> holds a recording.</summary>
    public static bool IsRecording(string folder) =>
        File.Exists(Path.Combine(folder, MachineFile)) && File.Exists(Path.Combine(folder, CallsFile));

    private sealed record MachineFileContent(int Schema, RecordedMachine Machine, DateTimeOffset CapturedAt);
    private sealed record CallsFileContent(List<RecordedCall> Calls);
}

/// <summary>
/// Which kind of PC a recording came from. <see cref="ProductId"/> is the product identifier from the BIOS that names the model (not one unit),
/// so several recordings can share it. The other fields are kept so it can be checked which BIOS field holds it on each make.
/// </summary>
public sealed record RecordedMachine
{
    public string ProductId { get; init; } = "";
    public string Manufacturer { get; init; } = "";
    public string Model { get; init; } = "";
    public string SystemSku { get; init; } = "";
    public string SystemFamily { get; init; } = "";
    public string BaseBoardProduct { get; init; } = "";
    public string SmbiosUuid { get; init; } = "";
    public string BiosVersion { get; init; } = "";
    public string WindowsVersion { get; init; } = "";
    public string WindowsBuild { get; init; } = "";
    public string AppVersion { get; init; } = "";
    /// <summary>Whether the capture ran with administrator rights (some answers differ without them).</summary>
    public bool Elevated { get; init; }
    public string? Notes { get; init; }
}

/// <summary>
/// One answer. <see cref="Kind"/> says which source: <see cref="ProcessKind"/> (osquery, PowerShell, powercfg), <see cref="WmiKind"/>,
/// <see cref="RegistryKind"/> (kept like WMI: <see cref="Namespace"/> is the root and view, <see cref="Query"/> what was read), or
/// <see cref="FileKind"/> (a report a tool writes to a file, such as the battery report: <see cref="File"/> names it, <see cref="StdOut"/> holds it).
/// </summary>
public sealed record RecordedCall
{
    public const string ProcessKind = "process";
    public const string WmiKind = "wmi";
    public const string RegistryKind = "registry";
    public const string PackagesKind = "packages";
    public const string AntivirusKind = "antivirus";
    /// <summary>Core Audio's endpoints and sessions (<see cref="Audio.AudioState"/>), kept as JSON in <see cref="StdOut"/>.</summary>
    public const string AudioKind = "audio";
    /// <summary>The motion, light and presence sensors (<see cref="DeviceSensors.DeviceSensorSnapshot"/>), kept as JSON in <see cref="StdOut"/>.</summary>
    public const string DeviceSensorsKind = "devicesensors";
    /// <summary>The Wi-Fi radio and scan (<see cref="Areas.WifiRadioReading"/>, network names scrubbed), kept as JSON in <see cref="StdOut"/>.</summary>
    public const string WifiKind = "wifi";
    /// <summary>The USB tree (<see cref="Usb.UsbSnapshot"/>), kept as JSON in <see cref="StdOut"/>.</summary>
    public const string UsbKind = "usb";
    /// <summary>The display configuration (<see cref="Display.DisplaySnapshot"/>), kept as JSON in <see cref="StdOut"/>.</summary>
    public const string DisplayKind = "display";
    /// <summary>The Startup folders and startup programs (<see cref="Startup.StartupFilesSnapshot"/>), kept as JSON in <see cref="StdOut"/>.</summary>
    public const string StartupKind = "startup";
    /// <summary>Outlook's data files (<see cref="Office.OutlookDataFiles"/>: names, sizes, dates), kept as JSON in <see cref="StdOut"/>.</summary>
    public const string OutlookFilesKind = "outlookfiles";
    /// <summary>The browsers' settings (<see cref="BrowserSnapshot"/>, profile names scrubbed), kept as JSON in <see cref="StdOut"/>.</summary>
    public const string BrowsersKind = "browsers";
    public const string FileKind = "file";
    /// <summary>What the Agent's alerts read (<see cref="Alerts.IAlertReadings"/>): events and levels, kept as rows like WMI.</summary>
    public const string AlertsKind = "alerts";
    /// <summary>One boot memory test request to the Agent (<see cref="Stress.IMemoryDiagnosticSource"/>): <see cref="Query"/> is the request
    /// ("status"), <see cref="StdOut"/> the Agent's JSON answer, <see cref="Error"/> why there was none (<see cref="TimedOut"/> marks "no Agent").</summary>
    public const string MemoryDiagnosticKind = "memdiag";
    /// <summary>
    /// The Agent's answers to the disk surface scan (<see cref="Storage.IDiskScanSource"/>): <see cref="Query"/> is the request
    /// ("start 0 quick 0", "status 0"), <see cref="StdOut"/> the status JSON, <see cref="ExitCode"/> 2 when the Agent was missing.
    /// </summary>
    public const string DiskScanKind = "diskscan";
    /// <summary>One drive self-test request to the Agent (<see cref="Storage.IDriveSelfTestSource"/>): <see cref="Query"/> is the request
    /// ("status 0"), <see cref="StdOut"/> the Agent's JSON answer, <see cref="Error"/> why there was none.</summary>
    public const string SelfTestKind = "selftest";
    /// <summary>The graphics memory test's chips and answers (<see cref="GpuMemory.IGpuMemorySource"/>): <see cref="Query"/> says which
    /// ("list", or the adapter id and "allocate" or "run"), <see cref="StdOut"/> holds the answer as JSON, <see cref="Error"/> why there was
    /// none ("lost: …" for a driver reset).</summary>
    public const string GpuMemoryKind = "gpumemory";
    /// <summary>
    /// The cooling test's readings (<see cref="Cooling.ICoolingSource"/>): <see cref="Query"/> is "sample" (a temperature, load and fan
    /// sample, JSON in <see cref="StdOut"/>, replayed in order) or the Agent's thermal mode request ("list", "set windows ID", "restore"),
    /// with its answer JSON in <see cref="StdOut"/>, <see cref="Error"/> and <see cref="ExitCode"/> 2 when the Agent was missing.
    /// </summary>
    public const string CoolingKind = "cooling";
    /// <summary>The video playback test's clip, decoders, engine loads, processes and media sessions (<see cref="VideoPlayback.IVideoPlaybackSource"/>):
    /// <see cref="Query"/> says which (<see cref="VideoPlaybackKeys"/>), <see cref="StdOut"/> holds the answer as JSON, <see cref="Error"/> why there was none.</summary>
    public const string VideoKind = "video";
    /// <summary>Large files &amp; folders' scan of the PC's files (<see cref="Areas.ILargeFileScanSource"/>): <see cref="Query"/> is the folder
    /// scanned ("C:\"), <see cref="StdOut"/> the result as JSON (<see cref="Areas.LargeFileScan"/>), <see cref="Error"/> why there was none.</summary>
    public const string LargeFilesKind = "largefiles";

    public string Kind { get; init; } = "";

    /// <summary>
    /// The check that asked (<see cref="IDiagnosticModule.Name"/>), when it was asked during a check's run (<see cref="RecordedCheck"/>).
    /// Run all runs several checks at once, so replay hands each check its own answers in order, whatever order the checks run in.
    /// Null in recordings made before this was kept, and for questions asked outside a check.
    /// </summary>
    public string? Check { get; init; }

    // process
    /// <summary>The program's file name only (<c>osqueryi.exe</c>, <c>powercfg.exe</c>), lower case.</summary>
    public string? File { get; init; }
    public List<string>? Args { get; init; }
    public int? ExitCode { get; init; }
    public string? StdOut { get; init; }
    public string? StdErr { get; init; }
    public bool? TimedOut { get; init; }

    // wmi and registry
    public string? Namespace { get; init; }
    public string? Query { get; init; }
    public List<Dictionary<string, JsonElement>>? Rows { get; init; }
    public string? Error { get; init; }

    public static string FileKey(string fileName) => Path.GetFileName(fileName.Replace('\\', '/')).ToLowerInvariant();

    public ProcessResult ToProcessResult() => new(ExitCode ?? 0, StdOut ?? "", StdErr ?? "", TimedOut ?? false);

    public WmiQueryResult ToWmiResult() =>
        Error is not null ? WmiQueryResult.Failed(Namespace ?? "", Query ?? "", Error)
            : new(Namespace ?? "", Query ?? "", (Rows ?? []).Select(r => new WmiRow(r)).ToList());

    public static RecordedCall FromProcess(string fileName, IReadOnlyList<string> args, ProcessResult r) => new()
    {
        Kind = ProcessKind, File = FileKey(fileName), Args = [.. args], ExitCode = r.ExitCode, StdOut = r.StdOut, StdErr = r.StdErr,
        TimedOut = r.TimedOut ? true : null,
    };

    /// <summary>A report file's text (null when it couldn't be made), under the name the check reads it by.</summary>
    public static RecordedCall FromFile(string name, string? text) => new() { Kind = FileKind, File = name, StdOut = text, Error = text is null ? "Not made." : null };

    public static RecordedCall FromWmi(WmiQueryResult r) => new()
    {
        Kind = WmiKind, Namespace = r.Namespace, Query = r.Query, Error = r.Error,
        Rows = r.Rows?.Select(row => row.Values.ToDictionary(p => p.Key, p => p.Value)).ToList(),
    };

    public static RecordedCall FromRegistry(WmiQueryResult r) => FromWmi(r) with { Kind = RegistryKind };
    public static RecordedCall FromPackages(WmiQueryResult r) => FromWmi(r) with { Kind = PackagesKind };
    public static RecordedCall FromAntivirus(Security.AntivirusInventoryResult r) => FromWmi(r.ToRecordedResult()) with { Kind = AntivirusKind };

    public static RecordedCall FromAlerts(WmiQueryResult r) => FromWmi(r) with { Kind = AlertsKind };

    public static RecordedCall FromDiskScan(Storage.DiskScanRequest request, Storage.DiskScanAnswer a) => new()
    {
        Kind = DiskScanKind, Query = request.Key, StdOut = a.Status?.ToJson(), Error = a.Error, ExitCode = a.NeedsAgent ? 2 : a.Status is null ? 1 : 0,
    };

    public static RecordedCall FromOutlookFiles(Office.OutlookDataFiles f) => new() { Kind = OutlookFilesKind, StdOut = f.ToJson(), Error = f.Error };

    public static RecordedCall FromLargeFileScan(Areas.LargeFileScan scan) => new()
    {
        Kind = LargeFilesKind, Query = scan.Root, Error = scan.Error, ExitCode = scan.Error is null ? 0 : 1,
        StdOut = scan.Error is null ? JsonSerializer.Serialize(new LargeFilesAnswer(scan.Files, scan.Folders, scan.Drives), MachineRecording.Json) : null,
    };

    /// <summary>The recorded scan; a failed one keeps its reason.</summary>
    public Areas.LargeFileScan ToLargeFileScan()
    {
        var root = Query ?? "";
        if (Error is not null || StdOut is null) return Areas.LargeFileScan.Failed(root, Error ?? "Not in the recording.");
        var a = JsonSerializer.Deserialize<LargeFilesAnswer>(StdOut, MachineRecording.Json);
        return a is null ? Areas.LargeFileScan.Failed(root, "The recorded scan could not be read.") : new(root, a.Files, a.Folders, a.Drives);
    }

    private sealed record LargeFilesAnswer(IReadOnlyList<Areas.LargeFileInfo> Files, IReadOnlyList<Areas.FolderSpaceInfo> Folders,
        IReadOnlyList<Areas.DriveCapacityInfo> Drives);

    public Storage.DiskScanAnswer ToDiskScanAnswer() =>
        new(Storage.DiskScanStatus.Parse(StdOut), Error, NeedsAgent: ExitCode == 2);
    public const string CoolingSampleQuery = "sample";

    public static RecordedCall FromCoolingSample(Cooling.CoolingReading r) => new() { Kind = CoolingKind, Query = CoolingSampleQuery, StdOut = r.ToJson() };

    public static RecordedCall FromCoolingModes(IReadOnlyList<string> args, Cooling.CoolingModesReply r) => new()
    {
        Kind = CoolingKind, Query = string.Join(' ', args), StdOut = r.Answer?.ToJson(), Error = r.Error, ExitCode = r.NoAgent ? 2 : r.Ok ? 0 : 1,
    };

    public Cooling.CoolingModesReply ToCoolingModesReply() =>
        Cooling.CoolingModesAnswer.Parse(StdOut) is { } a ? new(a, null) : new(null, Error ?? "Not in the recording.", NoAgent: ExitCode == 2);

    public static RecordedCall FromAudio(Audio.AudioState s) => new() { Kind = AudioKind, StdOut = s.ToJson(), Error = s.Error };

    public static RecordedCall FromSelfTest(IReadOnlyList<string> args, Storage.SelfTestReply r) => new()
    {
        Kind = SelfTestKind, Query = string.Join(' ', args), StdOut = r.Answer?.ToJson(), Error = r.Error, TimedOut = r.NoAgent ? true : null,
    };

    /// <summary>The self-test answer this call holds (<see cref="TimedOut"/> marks "no Agent" for these calls).</summary>
    public Storage.SelfTestReply ToSelfTestReply() =>
        Storage.SelfTestAnswer.Parse(StdOut) is { } answer && Error is null ? new(answer, null)
            : Storage.SelfTestReply.Failed(Error ?? "The answer couldn't be read.", noAgent: TimedOut == true);

    public static RecordedCall FromMemoryDiagnostic(IReadOnlyList<string> args, Stress.MemoryDiagnosticReply r) => new()
    {
        Kind = MemoryDiagnosticKind, Query = string.Join(' ', args), StdOut = r.Answer?.ToJson(), Error = r.Error, TimedOut = r.NoAgent ? true : null,
    };

    public Stress.MemoryDiagnosticReply ToMemoryDiagnosticReply() =>
        Error is null && Stress.MemoryDiagnosticAnswer.Parse(StdOut) is { } answer ? new(answer, null)
            : Stress.MemoryDiagnosticReply.Failed(Error ?? "The answer couldn't be read.", noAgent: TimedOut == true);
    public static RecordedCall FromDeviceSensors(DeviceSensors.DeviceSensorSnapshot s) => new() { Kind = DeviceSensorsKind, StdOut = s.ToJson(), Error = s.Error };
    public static RecordedCall FromWifi(Areas.WifiRadioReading r) => new() { Kind = WifiKind, StdOut = r.Scrubbed().ToJson(), Error = r.Error };
    public static RecordedCall FromGpuMemory(string query, string? json, string? error = null) => new() { Kind = GpuMemoryKind, Query = query, StdOut = json, Error = error };
    public static RecordedCall FromVideo(string query, string? json, string? error = null) => new() { Kind = VideoKind, Query = query, StdOut = json, Error = error };
    public static RecordedCall FromUsb(Usb.UsbSnapshot s) => new() { Kind = UsbKind, StdOut = s.ToJson(), Error = s.Error };
    public static RecordedCall FromDisplay(Display.DisplaySnapshot s) => new() { Kind = DisplayKind, StdOut = s.ToJson(), Error = s.Error };
    public static RecordedCall FromStartup(Startup.StartupFilesSnapshot s) => new() { Kind = StartupKind, StdOut = s.ToJson(), Error = s.Error };
    public static RecordedCall FromBrowsers(BrowserSnapshot s) => new() { Kind = BrowsersKind, StdOut = s.Scrubbed().ToJson(), Error = s.Error };

    /// <summary>Kept as rows, like WMI (WMI, registry, the package list, antivirus products).</summary>
    public bool HasRows => Kind is WmiKind or RegistryKind or PackagesKind or AntivirusKind;

    /// <summary>Short text naming the call, for test messages.</summary>
    public string Describe() => HasRows ? $"{Kind} {Namespace} \"{Query}\"" : Kind == FileKind ? $"file {File}" : Kind is AudioKind or WifiKind or UsbKind or DisplayKind or DeviceSensorsKind or StartupKind or BrowsersKind ? Kind : Kind == DiskScanKind ? $"diskscan {Query}" : Kind == SelfTestKind ? $"selftest {Query}" : Kind == MemoryDiagnosticKind ? $"memdiag {Query}" : Kind == CoolingKind ? $"cooling {Query}" : $"{File} {string.Join(' ', Args ?? [])}";
}
