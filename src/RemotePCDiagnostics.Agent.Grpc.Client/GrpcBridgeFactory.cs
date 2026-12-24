using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Grpc.Client;

/// <summary>
/// Holds a connected <see cref="GrpcElevatedCommandBridge"/> together with the resolved IPC endpoint
/// and the verified <see cref="ContractCompatibilityResult"/> from <c>GetStatus</c>.
/// </summary>
public sealed class GrpcBridgeSession : IDisposable
{
    public GrpcBridgeSession(
        string endpoint,
        GrpcElevatedCommandBridge bridge,
        ContractCompatibilityResult compatibility)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(endpoint);
        Endpoint = endpoint;
        Bridge = bridge ?? throw new ArgumentNullException(nameof(bridge));
        Compatibility = compatibility ?? throw new ArgumentNullException(nameof(compatibility));
    }

    public string Endpoint { get; }
    public GrpcElevatedCommandBridge Bridge { get; }
    public ContractCompatibilityResult Compatibility { get; }

    public void Dispose() => Bridge.Dispose();
}

/// <summary>
/// Factory and lifecycle helper for creating, verifying, and disposing <see cref="GrpcElevatedCommandBridge"/>
/// instances targeting the local Agent gRPC endpoint (Windows named pipe or Linux Unix domain socket).
/// </summary>
public static class GrpcBridgeFactory
{
    /// <summary>
    /// How long a connected Agent may take to answer the first <c>GetStatus</c>. Longer than a connect timeout, because the Agent may
    /// just have started; but limited, because an Agent that accepts a connection and never answers would hold the app forever.
    /// </summary>
    public static readonly TimeSpan FirstAnswerTimeout = TimeSpan.FromSeconds(10);

    /// <summary>Optional environment variable overriding the Agent gRPC IPC endpoint.</summary>
    public const string EndpointEnvVar = "RPD_AGENT_GRPC_ENDPOINT";

    /// <summary>
    /// Resolves the Agent IPC endpoint in priority order:
    /// explicit override, <see cref="EndpointEnvVar"/>, then the platform default
    /// (<see cref="ElevationService.ServiceAdminPipeName"/> on Windows,
    /// <see cref="ElevationService.LinuxServiceSocketPath"/> on Linux).
    /// Returns <c>null</c> on unsupported platforms when no override is supplied.
    /// </summary>
    public static string? ResolveEndpoint(
        string? explicitEndpoint = null,
        Func<string, string?>? getEnvironmentVariable = null,
        Func<bool>? isWindows = null,
        Func<bool>? isLinux = null)
    {
        if (!string.IsNullOrWhiteSpace(explicitEndpoint))
            return explicitEndpoint.Trim();

        var envValue = (getEnvironmentVariable ?? Environment.GetEnvironmentVariable)(EndpointEnvVar);
        if (!string.IsNullOrWhiteSpace(envValue))
            return envValue.Trim();

        if ((isWindows ?? OperatingSystem.IsWindows)())
            return ElevationService.ServiceAdminPipeName;

        if ((isLinux ?? OperatingSystem.IsLinux)())
            return ElevationService.LinuxServiceSocketPath;

        return null;
    }

    /// <summary>
    /// Creates a <see cref="GrpcElevatedCommandBridge"/> for the resolved endpoint without yet issuing an RPC.
    /// </summary>
    public static GrpcElevatedCommandBridge Create(
        string? explicitEndpoint = null,
        IpcChannelOptions? options = null)
    {
        var endpoint = ResolveEndpoint(explicitEndpoint)
            ?? throw new PlatformNotSupportedException(
                $"No default Agent gRPC IPC endpoint is defined for this platform. Set {EndpointEnvVar} or pass an explicit endpoint.");

        return GrpcElevatedCommandBridge.Create(endpoint, options);
    }

    /// <summary>
    /// Creates a <see cref="GrpcElevatedCommandBridge"/>, verifies <c>AgentStatus.contract_version</c>
    /// against <paramref name="requiredVersion"/>, and disposes the bridge cleanly if the Agent is incompatible
    /// or unreachable.
    /// </summary>
    /// <exception cref="InvalidOperationException">Thrown when the Agent reports an incompatible or invalid contract version, or cannot be verified.</exception>
    public static async Task<GrpcBridgeSession> ConnectAndVerifyAsync(
        string? explicitEndpoint = null,
        IpcChannelOptions? options = null,
        uint requiredVersion = ContractCompatibility.MinimumContractVersion,
        CancellationToken ct = default)
    {
        var endpoint = ResolveEndpoint(explicitEndpoint)
            ?? throw new PlatformNotSupportedException(
                $"No default Agent gRPC IPC endpoint is defined for this platform. Set {EndpointEnvVar} or pass an explicit endpoint.");

        var bridge = GrpcElevatedCommandBridge.Create(endpoint, options);
        return await VerifyAndWrapAsync(endpoint, bridge, requiredVersion, ct).ConfigureAwait(false);
    }

    /// <summary>
    /// Verifies an already-constructed <see cref="GrpcElevatedCommandBridge"/> against <paramref name="requiredVersion"/>,
    /// disposing it cleanly on failure or cancellation.
    /// </summary>
    public static async Task<GrpcBridgeSession> VerifyAndWrapAsync(
        string endpoint,
        GrpcElevatedCommandBridge bridge,
        uint requiredVersion = ContractCompatibility.MinimumContractVersion,
        CancellationToken ct = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(endpoint);
        ArgumentNullException.ThrowIfNull(bridge);

        try
        {
            using var answerCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            answerCts.CancelAfter(FirstAnswerTimeout);
            var compat = await bridge.CheckCompatibilityAsync(requiredVersion, answerCts.Token).ConfigureAwait(false);
            ct.ThrowIfCancellationRequested();
            if (answerCts.IsCancellationRequested && !compat.IsCompatible)
                throw new TimeoutException($"The Agent did not answer within {FirstAnswerTimeout.TotalSeconds:0} seconds.");
            if (!compat.IsCompatible)
            {
                bridge.Dispose();
                throw new InvalidOperationException(compat.Message);
            }

            return new GrpcBridgeSession(endpoint, bridge, compat);
        }
        catch
        {
            bridge.Dispose();
            throw;
        }
    }
}
