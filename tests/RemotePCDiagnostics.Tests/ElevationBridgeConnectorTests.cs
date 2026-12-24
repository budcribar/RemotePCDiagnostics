using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Sensors;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

public sealed class ElevationBridgeConnectorTests
{
    [Fact]
    public async Task ElevationService_UsesInjectedBridgeConnectorAndForwardsCalls()
    {
        var fake = new FakeBridge();
        string? connectedEndpoint = null;

        using var service = new ElevationService(
            new FakeSessionContext(),
            isProcessElevated: () => false,
            canStartHelper: false,
            bridgeConnector: (endpoint, _, _) =>
            {
                connectedEndpoint = endpoint;
                return Task.FromResult<IElevatedCommandBridge>(fake);
            });

        var connected = await service.TryConnectPipeAsync("rpcd-grpc-test", TimeSpan.FromSeconds(5));

        Assert.True(connected);
        Assert.Equal("rpcd-grpc-test", connectedEndpoint);
        Assert.Equal("rpcd-grpc-test", service.ConnectedPipeName);
        Assert.True(service.IsAdminHelperConnected);
        Assert.True(service.HasAdminCapabilities);

        var enrollment = await service.ReadAgentEnrollmentAsync();
        Assert.NotNull(enrollment);
        Assert.Equal("machine-1", enrollment.MachineId);
        Assert.Equal("shop-a", enrollment.Group);

        var wrote = await service.WriteStateFileAsync("state.json", "{\"ok\":true}");
        Assert.True(wrote);
        Assert.Equal("state.json", fake.LastStateName);

        service.Dispose();
        Assert.True(fake.Disposed);
        Assert.False(service.IsAdminHelperConnected);
        Assert.Null(service.ConnectedPipeName);
    }

    [Fact]
    public void PackageVerifier_AcceptsBridgeConnectorOverload()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "rpcd-pkg-verify-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var logs = new List<string>();
            var rc = PackageVerifier.Run(
                tempDir,
                logs.Add,
                (_, _, _) => Task.FromResult<IElevatedCommandBridge>(new FakeBridge()));

            // Fails on missing required files (empty temp dir), verifying the overload delegates cleanly.
            Assert.Equal(1, rc);
            Assert.Contains(logs, l => l.Contains(PackageVerifier.RequiredFilesCheck, StringComparison.Ordinal));
        }
        finally
        {
            try { Directory.Delete(tempDir, recursive: true); } catch { }
        }
    }

    private sealed class FakeSessionContext : ISessionContext
    {
        public SessionMode Mode => SessionMode.Local;
        public string MachineName => "test-pc";
        public bool Admin => false;
    }

    private sealed class FakeBridge : IElevatedCommandBridge, IDisposable
    {
        public bool Disposed { get; private set; }
        public string? LastStateName { get; private set; }

        public bool IsConnected => !Disposed;

        public Task<ProcessResult?> RunElevatedAsync(string fileName, IReadOnlyList<string> arguments, TimeSpan timeout, CancellationToken ct, Action<string>? outputLine = null)
            => Task.FromResult<ProcessResult?>(new ProcessResult(0, "ok", ""));

        public Task<SensorSnapshot?> ReadSensorsAsync(CancellationToken ct = default)
            => Task.FromResult<SensorSnapshot?>(null);

        public Task<IReadOnlyList<DriveHealth>?> ReadDrivesAsync(CancellationToken ct = default)
            => Task.FromResult<IReadOnlyList<DriveHealth>?>(null);

        public Task<AgentEnrollmentFacts?> ReadAgentEnrollmentAsync(CancellationToken ct = default)
            => Task.FromResult<AgentEnrollmentFacts?>(new AgentEnrollmentFacts("machine-1", "shop-a"));

        public Task<bool> WriteStateFileAsync(string name, string? json, CancellationToken ct = default)
        {
            LastStateName = name;
            return Task.FromResult(true);
        }

        public void Dispose() => Disposed = true;
    }
}
