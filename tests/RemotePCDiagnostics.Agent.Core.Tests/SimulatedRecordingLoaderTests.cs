using System.IO.Compression;
using System.Net;
using System.Security.Cryptography;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Core.Recording;

namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>
/// Admin's "Use on simulated computers" (relay use_recording): the simulated PC's Agent downloads the zip, checks its SHA-256 before it
/// changes anything, unpacks it into its own folder and points agent.json at it.
/// </summary>
[Collection("AgentConfigPathEnv")]
public sealed class SimulatedRecordingLoaderTests : IDisposable
{
    private readonly string _root = Path.Combine(Path.GetTempPath(), "rpcd-use-recording-" + Guid.NewGuid().ToString("N"));
    private readonly string? _oldConfigPath = Environment.GetEnvironmentVariable(AgentLayout.ConfigPathEnvVar);
    private readonly AgentConfig _config;
    private readonly string _oldRecording;

    public SimulatedRecordingLoaderTests()
    {
        var state = Path.Combine(_root, "LAB-1");
        _oldRecording = Path.Combine(_root, "shared", "sample-laptop");
        _config = new AgentConfig
        {
            MachineId = Guid.NewGuid().ToString("D"),
            Server = "https://relay.example.com:34544",
            Simulation = new AgentSimulationSettings { Name = "LAB-1", Recording = _oldRecording, State = state },
        };
        Environment.SetEnvironmentVariable(AgentLayout.ConfigPathEnvVar, AgentSimulation.ConfigPath(state));
        Directory.CreateDirectory(AgentSimulation.AgentFolder(state));
        AgentPaths.WriteSecuredConfig(_config);
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable(AgentLayout.ConfigPathEnvVar, _oldConfigPath);
        try { Directory.Delete(_root, recursive: true); } catch { }
    }

    private byte[] RecordingZip(Action<ZipArchive>? extra = null, bool recording = true)
    {
        var folder = Path.Combine(_root, "src-" + Guid.NewGuid().ToString("N"));
        if (recording)
            new MachineRecording { Machine = new RecordedMachine(), CapturedAt = DateTimeOffset.UnixEpoch }.Save(folder);
        else
            Directory.CreateDirectory(folder);
        using var memory = new MemoryStream();
        using (var zip = new ZipArchive(memory, ZipArchiveMode.Create, leaveOpen: true))
        {
            foreach (var file in Directory.GetFiles(folder))
                zip.CreateEntryFromFile(file, Path.GetFileName(file));
            zip.CreateEntry("results/BatteryPower.json").Open().Dispose();
            extra?.Invoke(zip);
        }
        return memory.ToArray();
    }

    private static UseRecordingCommand Command(byte[] zip, string name = "HP-8CBE-20261206") => new()
    {
        RequestId = "r-1",
        DownloadUrl = "https://admin.example/api/recordings/download/one-time",
        Sha256 = Convert.ToHexStringLower(SHA256.HashData(zip)),
        Name = name,
    };

    private static SimulatedRecordingLoader Loader(byte[] body, HttpStatusCode status = HttpStatusCode.OK) =>
        new(new HttpClient(new Stub(() => new HttpResponseMessage(status) { Content = new ByteArrayContent(body) })));

    private string SavedRecording() => AgentPaths.TryLoadConfig(out _)!.Simulation!.Recording;

    [Fact]
    public async Task A_checked_recording_is_unpacked_into_the_pcs_own_folder_and_saved_in_agent_json()
    {
        var zip = RecordingZip();

        var folder = await Loader(zip).LoadAsync(Command(zip), _config, CancellationToken.None);

        Assert.Equal(Path.Combine(_config.Simulation!.State, "recordings", "HP-8CBE-20261206"), folder);
        Assert.True(MachineRecording.IsRecording(folder));
        Assert.True(File.Exists(Path.Combine(folder, "results", "BatteryPower.json")));
        Assert.Equal(folder, SavedRecording());
        Assert.Equal("HP-8CBE-20261206", SimulatedRecordingLoader.RecordingName(SavedRecording()));
        Assert.Single(Directory.GetFileSystemEntries(Path.Combine(_config.Simulation.State, "recordings"))); // no download or unpack left behind
    }

    [Fact]
    public async Task Loading_the_same_name_again_replaces_the_folder()
    {
        var first = RecordingZip(zip => zip.CreateEntry("results/Old.json").Open().Dispose());
        await Loader(first).LoadAsync(Command(first), _config, CancellationToken.None);
        var second = RecordingZip();

        var folder = await Loader(second).LoadAsync(Command(second), _config, CancellationToken.None);

        Assert.False(File.Exists(Path.Combine(folder, "results", "Old.json")));
        Assert.Single(Directory.GetFileSystemEntries(Path.Combine(_config.Simulation!.State, "recordings")));
    }

    [Fact]
    public async Task A_hash_mismatch_changes_nothing()
    {
        var zip = RecordingZip();
        var command = Command(zip);
        command.Sha256 = new string('0', 64);

        var error = await Assert.ThrowsAsync<InvalidDataException>(() => Loader(zip).LoadAsync(command, _config, CancellationToken.None));

        Assert.Contains("SHA-256", error.Message);
        Assert.Equal(_oldRecording, SavedRecording());
        Assert.Equal(_oldRecording, _config.Simulation!.Recording);
        Assert.False(Directory.Exists(Path.Combine(_config.Simulation.State, "recordings", "HP-8CBE-20261206")));
    }

    [Fact]
    public async Task A_zip_that_isnt_a_recording_or_climbs_out_of_its_folder_is_refused()
    {
        var notRecording = RecordingZip(recording: false);
        await Assert.ThrowsAsync<InvalidDataException>(() => Loader(notRecording).LoadAsync(Command(notRecording), _config, CancellationToken.None));

        var climbing = RecordingZip(zip => zip.CreateEntry("../../outside.txt").Open().Dispose());
        var error = await Assert.ThrowsAsync<InvalidDataException>(() => Loader(climbing).LoadAsync(Command(climbing), _config, CancellationToken.None));
        Assert.Contains("outside", error.Message);
        Assert.False(File.Exists(Path.Combine(_config.Simulation!.State, "outside.txt")));
        Assert.Equal(_oldRecording, SavedRecording());
    }

    [Fact]
    public async Task A_used_link_is_reported_and_changes_nothing()
    {
        var zip = RecordingZip();
        var error = await Assert.ThrowsAsync<InvalidDataException>(() => Loader([], HttpStatusCode.Gone).LoadAsync(Command(zip), _config, CancellationToken.None));
        Assert.Contains("410", error.Message);
        Assert.Equal(_oldRecording, SavedRecording());
    }

    [Theory]
    [InlineData("http://admin.example/r", "HP-8CBE")]
    [InlineData("https://admin.example/r", "../etc")]
    [InlineData("https://admin.example/r", "..")]
    [InlineData("https://admin.example/r", "")]
    public void Unusable_links_and_names_are_refused_before_anything_is_downloaded(string url, string name)
    {
        var command = new UseRecordingCommand { DownloadUrl = url, Sha256 = new string('a', 64), Name = name };
        Assert.NotNull(SimulatedRecordingLoader.Validate(command));
    }

    private sealed class Stub(Func<HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond());
    }
}
