namespace RemotePCDiagnostics.UI.InteractiveTests;

/// <summary>The interactive tests. A new test is added to <see cref="All"/>; the list, links, Run selected and Cancel follow from it.</summary>
public sealed class InteractiveTestSet
{
    public InteractiveTestSet(InteractiveTestContext page)
    {
        Audio = new AudioChoice(page);
        All =
        [
            Keyboard = new(page), Display = new(page), Pointer = new(page), Webcam = new(page), SpeakerToMic = new(page, Audio), MicToSpeaker = new(page, Audio),
            SoundCheck = new(page, Audio), Charger = new(page), BatteryDrain = new(page), DeviceSensors = new(page), Fingerprint = new(page),
            Wifi = new(page), Ethernet = new(page), UsbPorts = new(page), AudioDevices = new(page), DisplayOutputs = new(page),
        ];
        RunOrder = All.Where(t => !t.RunsInBackground).OrderBy(t => t.RunsLast).ToArray();
    }

    /// <summary>Every test, in the order of the list on the page.</summary>
    public IReadOnlyList<InteractiveTest> All { get; }
    /// <summary>The tests Run selected can run, in its order.</summary>
    public IReadOnlyList<InteractiveTest> RunOrder { get; }

    public AudioChoice Audio { get; }
    public KeyboardInteractiveTest Keyboard { get; }
    public DisplayInteractiveTest Display { get; }
    public PointerInteractiveTest Pointer { get; }
    public WebcamInteractiveTest Webcam { get; }
    public SpeakerToMicInteractiveTest SpeakerToMic { get; }
    public MicToSpeakerInteractiveTest MicToSpeaker { get; }
    public SoundCheckInteractiveTest SoundCheck { get; }
    public ChargerInteractiveTest Charger { get; }
    public BatteryDrainInteractiveTest BatteryDrain { get; }
    public DeviceSensorsInteractiveTest DeviceSensors { get; }
    public FingerprintInteractiveTest Fingerprint { get; }
    public WifiInteractiveTest Wifi { get; }
    public EthernetInteractiveTest Ethernet { get; }
    public UsbPortsInteractiveTest UsbPorts { get; }
    public AudioDevicesInteractiveTest AudioDevices { get; }
    public DisplayOutputsInteractiveTest DisplayOutputs { get; }

    /// <summary>The test a link's test= names: its id ("soundcheck"), or its module ("EthernetPort"), as the Dashboard sends.</summary>
    public InteractiveTest? ForLink(string? query) =>
        string.IsNullOrWhiteSpace(query) ? null
        : All.FirstOrDefault(t => string.Equals(t.Id, query, StringComparison.OrdinalIgnoreCase))
          ?? All.FirstOrDefault(t => string.Equals(t.Slug, query, StringComparison.OrdinalIgnoreCase));
}
