namespace RemotePCDiagnostics.Agent.Grpc.Operations;

/// <summary>
/// Identifies the caller of an operation RPC for caller-scoped cancellation.
/// </summary>
/// <param name="CallerId">Stable caller identifier derived from the IPC peer identity (e.g. SID/PID or UID/PID).</param>
/// <param name="IsRestricted">True for a standard-user caller restricted to read-only ops and its own cancellations.</param>
public sealed record OperationCallerIdentity(string CallerId, bool IsRestricted)
{
    public static OperationCallerIdentity Elevated(string callerId) =>
        new(string.IsNullOrWhiteSpace(callerId) ? "elevated" : callerId, IsRestricted: false);

    public static OperationCallerIdentity Restricted(string callerId) =>
        new(string.IsNullOrWhiteSpace(callerId) ? throw new ArgumentException("CallerId is required for restricted callers.", nameof(callerId)) : callerId, IsRestricted: true);
}
