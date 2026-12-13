namespace RemotePCDiagnostics.Core.Areas;

/// <summary>What a known Windows error means and what fixes it: shown when its row is expanded, with a fix button when the app has one.</summary>
/// <param name="Text">Plain-English meaning and next step.</param>
/// <param name="Fix">The fix the row offers, or null.</param>
/// <param name="NeedsBiosCheck">A newer BIOS is the fix: the card links to the BIOS &amp; firmware check, which offers the update.</param>
public sealed record EventAdvice(string Text, AreaAction? Fix = null, bool NeedsBiosCheck = false);

/// <summary>
/// Advice for real (not benign) errors that have a known cause:
/// <list type="bullet">
/// <item>TPM-WMI 1795, 1796, 1801, 1802, 1803: Windows' Secure Boot certificate update (the 2023 certificates that replace the 2011 ones)
/// couldn't reach the firmware. Microsoft's guidance (KB5016061) for a blocked or refused update is a firmware update from the PC maker.</item>
/// <item>Volsnap 25 and 36: Windows deleted or aborted the drive's restore points because their storage couldn't grow. The fix gives them
/// more room (<see cref="RemediationKind.EnlargeRestorePointStorage"/>).</item>
/// </list>
/// </summary>
public static class KnownEventAdvice
{
    public const string BiosCheckButton = "Check for a BIOS update";

    private const string SecureBootBackground =
        "Windows is replacing the PC's Secure Boot certificates (the 2011 ones expired in 2026) with the 2023 ones. The PC still starts normally, "
        + "but until the new certificates are in its firmware it can't get future boot security fixes.";

    public static EventAdvice? For(WinEvent e)
    {
        if (e.Source.Equals("TPM-WMI", StringComparison.OrdinalIgnoreCase))
        {
            var what = e.EventId switch
            {
                1795 => "The PC's firmware refused the update. Windows tries again at the next restart; a BIOS update from the PC maker usually fixes it.",
                1796 => e.Message.Contains("SBAT", StringComparison.OrdinalIgnoreCase)
                    ? "Windows couldn't update the list of revoked boot loaders (SBAT) and tries again at every restart. Microsoft hasn't published a fix for this "
                      + "error; a newer BIOS from the PC maker is the most likely one. It doesn't stop the PC from starting."
                    : "The update hit an unexpected error. Windows tries again at the next restart; if it keeps failing, update the BIOS.",
                1801 => "The new certificates are ready but not in the firmware yet. Windows keeps trying on its own; if this keeps appearing, "
                    + "a BIOS update from the PC maker usually lets it finish.",
                1802 => "Windows held the update back on purpose because this PC's firmware has a known problem with it. The fix is a BIOS update from "
                    + "the PC maker that addresses it; Windows applies the certificates by itself after that.",
                1803 => "The PC maker hasn't supplied the signed key Windows needs for this model. Only a BIOS update from the PC maker can fix it.",
                _ => null,
            };
            return what is null ? null : new($"What it means: {SecureBootBackground} {what}", NeedsBiosCheck: true);
        }

        if ((e.Source.Equals("Volsnap", StringComparison.OrdinalIgnoreCase)
             || e.Provider.Contains("Volsnap", StringComparison.OrdinalIgnoreCase))
            && e.EventId is 25 or 35 or 36)
        {
            var drive = DriveIn(e.Message);
            var what = e.EventId == 36
                ? "Windows threw away restore points because the space set aside for them hit its limit."
                : "Windows threw away restore points because their storage couldn't grow fast enough, usually during heavy disk use (an update or a large copy). "
                  + "A bigger limit makes this less likely.";
            var fix = drive is null ? null
                : new AreaAction(RemediationKind.EnlargeRestorePointStorage, "Give restore points more room", drive, $"Restore point storage on {drive}");
            return new($"What it means: {what} Files and apps are not affected, but System Restore has fewer points to go back to.", fix);
        }

        return null;
    }

    /// <summary>The drive letter in "… of volume C: were …" ("C:"), or null.</summary>
    public static string? DriveIn(string message)
    {
        const string marker = "volume ";
        var i = message.IndexOf(marker, StringComparison.OrdinalIgnoreCase);
        if (i < 0) return null;
        i += marker.Length;
        return i + 1 < message.Length && char.IsAsciiLetter(message[i]) && message[i + 1] == ':'
            ? char.ToUpperInvariant(message[i]) + ":"
            : null;
    }
}
