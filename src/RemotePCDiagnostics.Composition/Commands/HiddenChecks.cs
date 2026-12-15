using RemotePCDiagnostics.Composition.Unix;
using RemotePCDiagnostics.Core;

namespace RemotePCDiagnostics.Commands;

/// <summary>
/// What an MCP call is told when it names a check this PC doesn't show. Checks are hidden, not shown as unavailable, when the PC lacks
/// the hardware (an NPU test on a PC with no NPU, <see cref="IHardwareGatedModule"/>) or the OS doesn't run them (a Windows check on
/// Linux, <see cref="NotOnThisPlatformModule"/>). The outcome stays unknown_check; the message says which case it is, so the AI
/// doesn't retry or guess.
/// </summary>
public static class HiddenChecks
{
    public const string NoSuchCheck = "No check has that id on this PC.";

    public static string Why(DiagnosticsService diagnostics, string id) => diagnostics.FindRegistered(id) switch
    {
        NotOnThisPlatformModule n => n.Reason,
        IHardwareGatedModule { NotPresentReason: { Length: > 0 } why } g => $"{g.DisplayName} isn't offered on this PC: {why}",
        IHardwareGatedModule g => $"{g.DisplayName} isn't offered on this PC: it doesn't have the hardware this check tests.",
        _ => NoSuchCheck,
    };
}
