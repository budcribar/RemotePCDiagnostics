using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Bios;

/// <summary>
/// Runs BIOS update packages through the Agent (<see cref="IElevatedCommandBridge"/>), redacts
/// <see cref="BiosSystemIdentity.SerialNumber"/> from captured output, and maps vendor exit codes
/// to <see cref="BiosInstallResult"/>. The app never runs an installer itself, even when it is elevated.
/// </summary>
public static class BiosInstallerRunner
{
    public const int DefaultMaxLogTailChars = 2000;

    /// <summary>
    /// Has the Agent run a verified BIOS installer and maps its exit code into a structured <see cref="BiosInstallResult"/>,
    /// preserving <paramref name="bitLockerSuspended"/> and redacting <see cref="BiosSystemIdentity.SerialNumber"/>.
    /// Fails without running anything when the Agent isn't connected.
    /// </summary>
    public static async Task<BiosInstallResult> RunInstallerAsync(
        IElevatedCommandBridge? bridge,
        BiosAgentInstallRequest agentRequest,
        string toolName,
        BiosInstallRequest request,
        bool bitLockerSuspended,
        IReadOnlySet<int> rebootSuccessExitCodes,
        IReadOnlySet<int>? completedSuccessExitCodes,
        TimeSpan timeout,
        ILogger? log,
        CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(agentRequest);
        ArgumentException.ThrowIfNullOrWhiteSpace(toolName);
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(rebootSuccessExitCodes);

        var previousVersion = request.Current.Version;
        var targetVersion = request.Target.LatestVersion;
        var serialNumber = request.System.SerialNumber;

        if (bridge is not { IsConnected: true })
        {
            var msg = $"Administrator rights (or the elevated Agent service) are required to run BIOS installer '{toolName}'. {ElevationService.AdminRepairHint}";
            log?.Warn(msg);
            return new BiosInstallResult(
                Succeeded: false,
                Status: BiosInstallStatus.Failed,
                RequiresReboot: false,
                BitLockerSuspended: bitLockerSuspended,
                PreviousVersion: previousVersion,
                TargetVersion: targetVersion,
                Message: msg,
                ExitCode: SystemCommandRunner.AgentFailedExitCode,
                LogTail: null);
        }

        var rawTimeoutMs = agentRequest.TimeoutMs > 0
            ? (double)agentRequest.TimeoutMs
            : timeout.TotalMilliseconds;
        var clampedTimeoutMs = (int)Math.Clamp(rawTimeoutMs, 1_000, 1_800_000);
        var effectiveAgentRequest = agentRequest with { TimeoutMs = clampedTimeoutMs };

        log?.Info($"Routing BIOS installer '{toolName}' through elevated Agent (mode={effectiveAgentRequest.InstallMode}, target={targetVersion ?? "unknown"}, timeout={clampedTimeoutMs / 1000.0:F0}s).");

        BiosAgentInstallResult agentResult;
        try
        {
            agentResult = await bridge.RunBiosInstallerAsync(effectiveAgentRequest, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is AdminRequiredException or NotSupportedException)
        {
            var sanitized = RedactSerialNumber(ex.Message, serialNumber);
            log?.Warn($"BIOS installer '{toolName}' is not supported by the elevated Agent: {sanitized}");
            return new BiosInstallResult(
                Succeeded: false,
                Status: BiosInstallStatus.Failed,
                RequiresReboot: false,
                BitLockerSuspended: bitLockerSuspended,
                PreviousVersion: previousVersion,
                TargetVersion: targetVersion,
                Message: sanitized,
                ExitCode: SystemCommandRunner.AgentFailedExitCode,
                LogTail: null);
        }
        catch (Exception ex)
        {
            var sanitized = RedactSerialNumber(ex.Message, serialNumber);
            var msg = $"The elevated Agent could not run BIOS installer '{toolName}': {sanitized} {ElevationService.AdminRepairHint}";
            log?.Warn(msg);
            return new BiosInstallResult(
                Succeeded: false,
                Status: BiosInstallStatus.Failed,
                RequiresReboot: false,
                BitLockerSuspended: bitLockerSuspended,
                PreviousVersion: previousVersion,
                TargetVersion: targetVersion,
                Message: msg,
                ExitCode: SystemCommandRunner.AgentFailedExitCode,
                LogTail: null);
        }

        var logTail = string.IsNullOrEmpty(agentResult.LogTail)
            ? null
            : BuildSanitizedLogTail(agentResult.LogTail, null, serialNumber);
        var sanitizedError = string.IsNullOrWhiteSpace(agentResult.Error)
            ? null
            : RedactSerialNumber(agentResult.Error, serialNumber);

        if (!agentResult.Allowed)
        {
            var msg = sanitizedError ?? "The elevated Agent refused or does not support BIOS installation. Update Remote PC Diagnostics, then try again.";
            log?.Warn($"BIOS installer '{toolName}' was refused by elevated Agent: {msg}");
            return new BiosInstallResult(
                Succeeded: false,
                Status: BiosInstallStatus.Failed,
                RequiresReboot: false,
                BitLockerSuspended: bitLockerSuspended,
                PreviousVersion: previousVersion,
                TargetVersion: targetVersion,
                Message: msg,
                ExitCode: SystemCommandRunner.AgentFailedExitCode,
                LogTail: logTail);
        }

        if (agentResult.TimedOut)
        {
            var msg = sanitizedError ?? $"BIOS installer '{toolName}' timed out in elevated Agent after {clampedTimeoutMs / 1000.0:F0}s.";
            log?.Warn(msg);
            return new BiosInstallResult(
                Succeeded: false,
                Status: BiosInstallStatus.Failed,
                RequiresReboot: false,
                BitLockerSuspended: bitLockerSuspended,
                PreviousVersion: previousVersion,
                TargetVersion: targetVersion,
                Message: msg,
                ExitCode: null,
                LogTail: logTail);
        }

        if (!agentResult.Executed)
        {
            var msg = sanitizedError ?? $"BIOS installer '{toolName}' could not be executed by the elevated Agent.";
            log?.Warn(msg);
            return new BiosInstallResult(
                Succeeded: false,
                Status: BiosInstallStatus.Failed,
                RequiresReboot: false,
                BitLockerSuspended: bitLockerSuspended,
                PreviousVersion: previousVersion,
                TargetVersion: targetVersion,
                Message: msg,
                ExitCode: agentResult.ExitCode,
                LogTail: logTail);
        }

        return MapExitCodeResult(
            toolName,
            agentResult.ExitCode,
            previousVersion,
            targetVersion,
            bitLockerSuspended,
            logTail,
            rebootSuccessExitCodes,
            completedSuccessExitCodes,
            log);
    }

    /// <summary>
    /// Combines stdout/stderr, redacts <paramref name="serialNumber"/> (case-insensitive, length &gt;= 3),
    /// and returns a bounded tail of at most <paramref name="maxChars"/> characters.
    /// </summary>
    public static string? BuildSanitizedLogTail(
        string? stdOut,
        string? stdErr,
        string? serialNumber,
        int maxChars = DefaultMaxLogTailChars)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxChars);

        var trimmedOut = stdOut?.Trim() ?? "";
        var trimmedErr = stdErr?.Trim() ?? "";

        string combined;
        if (trimmedOut.Length > 0 && trimmedErr.Length > 0)
            combined = trimmedOut + "\n" + trimmedErr;
        else if (trimmedOut.Length > 0)
            combined = trimmedOut;
        else if (trimmedErr.Length > 0)
            combined = trimmedErr;
        else
            return null;

        combined = combined.Replace("\r\n", "\n", StringComparison.Ordinal).Replace('\r', '\n');
        combined = RedactSerialNumber(combined, serialNumber);

        if (combined.Length <= maxChars)
            return combined;

        if (maxChars <= 3)
            return combined[^maxChars..];

        var keep = maxChars - 3;
        return "..." + combined[^keep..];
    }

    /// <summary>Redacts <paramref name="serialNumber"/> (case-insensitive, length &gt;= 3) from <paramref name="text"/>.</summary>
    public static string RedactSerialNumber(string text, string? serialNumber)
    {
        var secret = serialNumber?.Trim();
        if (string.IsNullOrEmpty(text) || string.IsNullOrEmpty(secret) || secret.Length < 3)
            return text;

        return text.Replace(secret, "[REDACTED]", StringComparison.OrdinalIgnoreCase);
    }

    private static BiosInstallResult MapExitCodeResult(
        string toolName,
        int exitCode,
        string? previousVersion,
        string? targetVersion,
        bool bitLockerSuspended,
        string? logTail,
        IReadOnlySet<int> rebootSuccessExitCodes,
        IReadOnlySet<int>? completedSuccessExitCodes,
        ILogger? log)
    {
        if (rebootSuccessExitCodes.Contains(exitCode))
        {
            log?.Info($"BIOS installer '{toolName}' staged update for reboot (exit={exitCode}).");
            return BiosInstallResult.StagedForReboot(
                previousVersion: previousVersion,
                targetVersion: targetVersion,
                bitLockerSuspended: bitLockerSuspended,
                exitCode: exitCode,
                logTail: logTail);
        }

        if (completedSuccessExitCodes is not null && completedSuccessExitCodes.Contains(exitCode))
        {
            var versionLabel = string.IsNullOrWhiteSpace(targetVersion) ? "update" : targetVersion;
            var msg = $"BIOS {versionLabel} installation completed (exit={exitCode}).";
            log?.Info($"BIOS installer '{toolName}' completed without reboot (exit={exitCode}).");
            return new BiosInstallResult(
                Succeeded: true,
                Status: BiosInstallStatus.Completed,
                RequiresReboot: false,
                BitLockerSuspended: bitLockerSuspended,
                PreviousVersion: previousVersion,
                TargetVersion: targetVersion,
                Message: msg,
                ExitCode: exitCode,
                LogTail: logTail);
        }

        var failMessage = $"BIOS installer '{toolName}' failed with exit code {exitCode}.";
        log?.Warn(failMessage);
        return new BiosInstallResult(
            Succeeded: false,
            Status: BiosInstallStatus.Failed,
            RequiresReboot: false,
            BitLockerSuspended: bitLockerSuspended,
            PreviousVersion: previousVersion,
            TargetVersion: targetVersion,
            Message: failMessage,
            ExitCode: exitCode,
            LogTail: logTail);
    }
}
