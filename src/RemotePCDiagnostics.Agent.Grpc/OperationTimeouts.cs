namespace RemotePCDiagnostics.Agent.Grpc;

/// <summary>
/// Canonical default and clamping rules for optional <c>timeout_ms</c> fields in <c>agent_control.proto</c>.
/// Unset, zero, or negative values resolve to the RPC's documented default.
/// Positive values are clamped to <c>1,000..3,600,000 ms</c> (or <c>1,000..1,800,000 ms</c> for firmware).
/// </summary>
public static class OperationTimeouts
{
    public const int MinTimeoutMs = 1_000;
    public const int MaxTimeoutMs = 3_600_000;
    public const int MaxFirmwareTimeoutMs = 1_800_000;

    // Documented per-RPC defaults from docs/proposals/agent_control.proto.
    public const int AgentScriptDefaultMs = 600_000;
    public const int SecurityAuditDefaultMs = 1_800_000;
    public const int SystemFileRepairDefaultMs = 1_800_000;
    public const int NetworkToolDefaultMs = 60_000;
    public const int PowerCfgDefaultMs = 60_000;
    public const int EventLogQueryDefaultMs = 60_000;
    public const int PnpToolDefaultMs = 60_000;
    public const int SystemInfoToolDefaultMs = 60_000;
    public const int DiskCleanupDefaultMs = 1_800_000;
    public const int LinuxPackageActionDefaultMs = 2_700_000;
    public const int SmartCtlDefaultMs = 60_000;
    public const int SurfaceSampleDefaultMs = 60_000;
    public const int InstallFirmwareDefaultMs = 600_000;

    public static int ResolveTimeoutMs(int? requestedTimeoutMs, int defaultTimeoutMs, bool isFirmware = false)
    {
        var maxMs = isFirmware ? MaxFirmwareTimeoutMs : MaxTimeoutMs;
        var clampedDefault = Math.Clamp(defaultTimeoutMs, MinTimeoutMs, maxMs);

        if (!requestedTimeoutMs.HasValue || requestedTimeoutMs.Value <= 0)
            return clampedDefault;

        return Math.Clamp(requestedTimeoutMs.Value, MinTimeoutMs, maxMs);
    }

    public static TimeSpan ResolveTimeout(int? requestedTimeoutMs, int defaultTimeoutMs, bool isFirmware = false)
        => TimeSpan.FromMilliseconds(ResolveTimeoutMs(requestedTimeoutMs, defaultTimeoutMs, isFirmware));

    public static int ResolveFirmwareTimeoutMs(int? requestedTimeoutMs)
        => ResolveTimeoutMs(requestedTimeoutMs, InstallFirmwareDefaultMs, isFirmware: true);

    public static int Resolve(int? requestedTimeoutMs, int defaultTimeoutMs, int maxTimeoutMs = MaxTimeoutMs)
    {
        if (maxTimeoutMs < MinTimeoutMs)
            throw new ArgumentOutOfRangeException(nameof(maxTimeoutMs), $"maxTimeoutMs must be >= {MinTimeoutMs}.");

        var raw = requestedTimeoutMs is > 0 ? requestedTimeoutMs.Value : defaultTimeoutMs;
        return Math.Clamp(raw, MinTimeoutMs, maxTimeoutMs);
    }

    public static int ResolveFirmware(int? requestedTimeoutMs) =>
        Resolve(requestedTimeoutMs, InstallFirmwareDefaultMs, MaxFirmwareTimeoutMs);

    public static int FromTimeSpan(TimeSpan? timeout, int defaultTimeoutMs, int maxTimeoutMs = MaxTimeoutMs)
    {
        if (timeout is null || timeout.Value <= TimeSpan.Zero)
            return Resolve(null, defaultTimeoutMs, maxTimeoutMs);

        var ms = timeout.Value.TotalMilliseconds;
        if (ms >= maxTimeoutMs)
            return maxTimeoutMs;
        if (ms <= MinTimeoutMs)
            return MinTimeoutMs;

        return Resolve((int)Math.Round(ms), defaultTimeoutMs, maxTimeoutMs);
    }

    public static int? ToOptionalProtoTimeoutMs(TimeSpan? timeout, int maxTimeoutMs = MaxTimeoutMs)
    {
        if (timeout is null || timeout.Value <= TimeSpan.Zero)
            return null;

        if (maxTimeoutMs < MinTimeoutMs)
            throw new ArgumentOutOfRangeException(nameof(maxTimeoutMs), $"maxTimeoutMs must be >= {MinTimeoutMs}.");

        var ms = timeout.Value.TotalMilliseconds;
        if (ms >= maxTimeoutMs)
            return maxTimeoutMs;
        if (ms <= MinTimeoutMs)
            return MinTimeoutMs;

        return (int)Math.Round(ms);
    }
}
