using System.Net;
using System.Security.Cryptography;
using System.Text;
using RemotePCDiagnostics.Agent;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Core.Tests;

/// <summary>
/// <c>update_rpcd</c> on a simulated PC (docs/simulation.md): the same release checks as a real PC, but the Simulator's own Setup,
/// installed per-user into the Simulator's folder with the simulated PC's name, profile and relay.
/// </summary>
public sealed class SimulatedRpcdUpdaterTests : IDisposable
{
    // The stub installers are not Authenticode-signed; the publisher check has its own tests (UpdatePublisherTests).
    private readonly IDisposable _unsigned = UpdatePublisher.SkipForTests();
    private const string Name = "Training laptop (simulated)";
    private const string Server = "https://relay.example.com:34544";
    private const string Root = "https://github.com/budcribar/RemotePCDiagnostics/releases/download/prerelease/";
    private const string SimSetup = "RemotePCDiagnostics-Simulator-Setup-1.4.0-win-x64.exe";
    private const string RealSetup = "RemotePCDiagnostics-Setup-1.4.0-win-x64.exe";
    private const string SimDeb = "RemotePCDiagnostics-Simulator-1.4.0-linux-x64.deb";
    private readonly string _app = Path.Combine(Path.GetTempPath(), "rpcd-sim-update-" + Guid.NewGuid().ToString("N"), "Simulator");
    private readonly List<string> _states = [];

    private AgentSimulationSettings Simulation(string? state = null, string? recording = null)
    {
        var settings = new AgentSimulationSettings
        {
            Name = Name,
            Recording = recording ?? Path.Combine(_app, "profiles", "sample-laptop"),
            State = state ?? Path.Combine(Path.GetTempPath(), "rpcd-sim-update-state-" + Guid.NewGuid().ToString("N")),
        };
        _states.Add(settings.State);
        return settings;
    }

    [Fact]
    public void Setup_is_given_the_same_folder_name_profile_and_relay()
    {
        var simulation = Simulation(state: AgentSimulation.DefaultState(Name));

        var (arguments, error) = SimulatedRpcdUpdater.SetupArguments(simulation, Server, _app, @"C:\state\updates\setup.log");

        Assert.Null(error);
        Assert.StartsWith("/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /UPDATE ", arguments);
        Assert.Contains("\"/NAME=" + Name + "\"", arguments);
        Assert.Contains("/PROFILE=sample-laptop", arguments);
        Assert.Contains("/AGENTSERVER=" + Server, arguments);
        Assert.Contains("/DIR=" + _app, arguments);
        Assert.Contains("/LOG=", arguments);
        Assert.DoesNotContain("/CLEANSTATE", arguments);
        Assert.DoesNotContain("/AGENTMSI", arguments);
    }

    [Fact]
    public void Setup_is_refused_when_it_could_not_put_the_simulated_pc_back_in_the_same_place()
    {
        var elsewhere = SimulatedRpcdUpdater.SetupArguments(Simulation(), Server, _app, "setup.log");
        Assert.Null(elsewhere.Arguments);
        Assert.Contains("Reinstall the Simulator", elsewhere.Error);

        var ownRecording = SimulatedRpcdUpdater.SetupArguments(
            Simulation(state: AgentSimulation.DefaultState(Name), recording: Path.Combine(Path.GetTempPath(), "my-recording")), Server, _app, "setup.log");
        Assert.Null(ownRecording.Arguments);
        Assert.Contains("isn't one of the Simulator's profiles", ownRecording.Error);
    }

    [Fact]
    public async Task Update_installs_the_simulator_setup_from_the_release_and_succeeds_on_the_new_version()
    {
        var installed = "1.4.0-ci.100.1";
        string? ranInstaller = null, ranArguments = null;
        var simulation = Simulation(state: AgentSimulation.DefaultState(Name));
        using var updater = new SimulatedRpcdUpdater(simulation, Server, log: null, appFolder: _app, http: new HttpClient(Release()),
            installedVersion: () => installed,
            runInstaller: (install, _) =>
            {
                ranInstaller = install.InstallerPath;
                ranArguments = install.Arguments;
                installed = "1.4.0-ci.200.1";
                return Task.FromResult(0);
            });

        var status = updater.Start(new RpcdUpdateRequest("prerelease", null, Approved: true, "bud"));
        Assert.Equal(RpcdUpdateStages.Checking, status.Stage);
        var final = await WaitTerminal(updater, status.RequestId);

        Assert.True(final.Stage == RpcdUpdateStages.Succeeded, final.ToJson());
        Assert.Equal("1.4.0-ci.200.1", final.NewVersion);
        Assert.Equal(SimSetup, Path.GetFileName(ranInstaller));
        Assert.Contains("/CURRENTUSER", ranArguments);
        Assert.Contains("\"/NAME=" + Name + "\"", ranArguments);
        Assert.True(File.Exists(Path.Combine(simulation.State, SimulatedRpcdUpdater.StagingFolderName, SimulatedRpcdUpdater.StatusFileName)));
    }

    [Fact]
    public async Task Update_is_refused_without_approval_and_needs_no_download()
    {
        var calls = 0;
        using var updater = new SimulatedRpcdUpdater(Simulation(state: AgentSimulation.DefaultState(Name)), Server, null, _app,
            new HttpClient(new Stub(_ => { calls++; return new HttpResponseMessage(HttpStatusCode.NotFound); })), () => "1.4.0-ci.100.1",
            (_, _) => throw new InvalidOperationException("nothing may be installed"));

        var status = updater.Start(new RpcdUpdateRequest("prerelease", null, Approved: false));

        Assert.Equal(RpcdUpdateStages.Refused, status.Stage);
        Assert.Equal(0, calls);
    }

    [Fact]
    public async Task The_next_agent_finishes_an_update_from_the_status_its_predecessor_left()
    {
        // Setup stopped the Agent that started it while the status said installing; the new Agent finds the app on the target.
        var simulation = Simulation(state: AgentSimulation.DefaultState(Name));
        var staging = Path.Combine(simulation.State, SimulatedRpcdUpdater.StagingFolderName);
        Directory.CreateDirectory(staging);
        var installing = new RpcdUpdateStatus
        {
            RequestId = "req-1", Stage = RpcdUpdateStages.Installing, Channel = "prerelease",
            OldVersion = "1.4.0-ci.100.1", NewVersion = "1.4.0-ci.200.1", UpdatedUtc = DateTimeOffset.UtcNow,
        };
        File.WriteAllText(Path.Combine(staging, SimulatedRpcdUpdater.StatusFileName), installing.ToJson());

        using var updater = new SimulatedRpcdUpdater(simulation, Server, null, _app, new HttpClient(Release()), () => "1.4.0-ci.200.1");

        var progress = updater.ToProgress("req-1");
        Assert.Equal(RpcdUpdateStages.Succeeded, progress.Stage);
        Assert.True(progress.Terminal);
        await Task.CompletedTask;
    }

    [Fact]
    public void A_failed_setup_after_the_agent_stopped_is_read_from_its_exit_code()
    {
        var simulation = Simulation(state: AgentSimulation.DefaultState(Name));
        var staging = Path.Combine(simulation.State, SimulatedRpcdUpdater.StagingFolderName);
        Directory.CreateDirectory(staging);
        var installing = new RpcdUpdateStatus
        {
            RequestId = "req-2", Stage = RpcdUpdateStages.Installing, Channel = "prerelease",
            OldVersion = "1.4.0-ci.100.1", NewVersion = "1.4.0-ci.200.1", UpdatedUtc = DateTimeOffset.UtcNow,
        };
        File.WriteAllText(Path.Combine(staging, SimulatedRpcdUpdater.StatusFileName), installing.ToJson());
        File.WriteAllText(Path.Combine(staging, RemotePCDiagnostics.Agent.Core.ScheduledSetup.ExitCodeFileName), "5\r\n");

        using var updater = new SimulatedRpcdUpdater(simulation, Server, null, _app, new HttpClient(Release()), () => "1.4.0-ci.100.1");

        var progress = updater.ToProgress("req-2");
        Assert.Equal(RpcdUpdateStages.Failed, progress.Stage);
        Assert.Contains("code 5", progress.Error);
    }

    [Fact]
    public async Task Linux_update_installs_the_release_package_with_no_setup_switches()
    {
        // A Linux simulated PC plays a recording from /var/lib (not a Windows profile) and still updates: the package keeps every PC's settings.
        var installed = "1.4.0-ci.100.1";
        RpcdPreparedInstall? ran = null;
        var simulation = Simulation(recording: Path.Combine(Path.GetTempPath(), "recordings", "HP-8CBE"));
        using var updater = new SimulatedRpcdUpdater(simulation, Server, log: null, appFolder: _app, http: new HttpClient(Release()),
            installedVersion: () => installed,
            runInstaller: (install, _) =>
            {
                ran = install;
                installed = "1.4.0-ci.200.1";
                return Task.FromResult(0);
            },
            package: SimulatorPackage.LinuxDeb);

        var status = updater.Start(new RpcdUpdateRequest("prerelease", null, Approved: true, "bud"));
        var final = await WaitTerminal(updater, status.RequestId);

        Assert.True(final.Stage == RpcdUpdateStages.Succeeded, final.ToJson());
        Assert.Equal(SimDeb, Path.GetFileName(ran!.InstallerPath));
        Assert.Equal("", ran.Arguments);
        Assert.Equal(Root + SimDeb, ran.InstallerUrl);
        Assert.Equal(Root + SimDeb + ".sha256", ran.Sha256Url);
    }

    [Fact]
    public void Linux_deb_failed_download_reconciles_to_succeeded_when_sibling_installed_target()
    {
        var sim = Simulation();
        var staging = Path.Combine(sim.State, SimulatedRpcdUpdater.StagingFolderName);
        Directory.CreateDirectory(staging);
        var failed = new RpcdUpdateStatus
        {
            RequestId = "req-1",
            Stage = RpcdUpdateStages.Failed,
            Channel = "prerelease",
            OldVersion = "1.4.0-ci.2683.1",
            NewVersion = "1.4.0-ci.2684.1",
            Terminal = true,
            Error = "The response ended prematurely, with at least 35029750 additional bytes expected. (ResponseEnded)",
            Detail = "The response ended prematurely.",
            UpdatedUtc = DateTimeOffset.UtcNow,
        };
        File.WriteAllText(Path.Combine(staging, SimulatedRpcdUpdater.StatusFileName), failed.ToJson());

        using var updater = new SimulatedRpcdUpdater(sim, "https://relay.example.com", null, _app,
            installedVersion: () => "1.4.0-ci.2684.1", package: SimulatorPackage.LinuxDeb);

        var current = updater.Current("req-1");
        Assert.NotNull(current);
        Assert.Equal(RpcdUpdateStages.Succeeded, current!.Stage);
        Assert.True(current.Terminal);
        Assert.Null(current.Error);
    }

    private static async Task<RpcdUpdateStatus> WaitTerminal(SimulatedRpcdUpdater updater, string requestId)
    {
        for (var i = 0; i < 200; i++)
        {
            if (updater.Current(requestId) is { Terminal: true } done)
                return done;
            await Task.Delay(25);
        }
        throw new TimeoutException("The update never finished: " + updater.Current(requestId)?.ToJson());
    }

    /// <summary>A release with both Setups and the Linux package: only the Simulator's may be downloaded.</summary>
    private static Stub Release()
    {
        var payload = Encoding.UTF8.GetBytes("simulator-setup");
        var hash = Convert.ToHexStringLower(SHA256.HashData(payload));
        string Asset(string name) => "{\"name\":\"" + name + "\",\"browser_download_url\":\"" + Root + name + "\"}";
        var json = "{\"tag_name\":\"prerelease\",\"prerelease\":true,\"body\":\"Build version: `1.4.0-ci.200.1`\\n\",\"assets\":["
            + string.Join(",", Asset(RealSetup), Asset(RealSetup + ".sha256"), Asset(SimSetup), Asset(SimSetup + ".sha256"),
                Asset(SimDeb), Asset(SimDeb + ".sha256")) + "]}";
        return new Stub(req =>
        {
            var url = req.RequestUri!.AbsoluteUri;
            if (url.EndsWith("/releases/tags/prerelease", StringComparison.Ordinal))
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(json, Encoding.UTF8, "application/json") };
            if (url == Root + SimSetup + ".sha256")
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(hash + "  " + SimSetup + "\n") };
            if (url == Root + SimSetup || url == Root + SimDeb)
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new ByteArrayContent(payload) };
            if (url == Root + SimDeb + ".sha256")
                return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(hash + "  " + SimDeb + "\n") };
            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });
    }

    private sealed class Stub(Func<HttpRequestMessage, HttpResponseMessage> respond) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(respond(request));
    }

    public void Dispose()
    {
        _unsigned.Dispose();
        foreach (var state in _states)
            try { Directory.Delete(state, recursive: true); } catch { }
        try { Directory.Delete(Path.GetDirectoryName(_app)!, recursive: true); } catch { }
    }
}
