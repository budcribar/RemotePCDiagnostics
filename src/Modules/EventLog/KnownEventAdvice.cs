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

    private static string SecureBootBackground => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Event.SecureBootBackground");

    public static EventAdvice? For(WinEvent e)
    {
        if (e.Source.Equals("TPM-WMI", StringComparison.OrdinalIgnoreCase))
        {
            var what = e.EventId switch
            {
                1795 => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.EventAdvice.Tpm1795"),
                1796 => e.Message.Contains("SBAT", StringComparison.OrdinalIgnoreCase)
                    ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Event.SbatFailed")
                    : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.EventAdvice.Tpm1796"),
                1801 => "The new certificates are ready but not in the firmware yet. Windows keeps trying on its own; if this keeps appearing, "
                    + "a BIOS update from the PC maker usually lets it finish.",
                1802 => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.EventAdvice.Tpm1802"),
                1803 => global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.EventAdvice.Tpm1803"),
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
                ? global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.EventAdvice.VolsnapLimit")
                : global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.EventAdvice.VolsnapGrow");
            var fix = drive is null ? null
                : new AreaAction(RemediationKind.EnlargeRestorePointStorage, "Give restore points more room", drive, $"Restore point storage on {drive}");
            return new(global::RemotePCDiagnostics.Core.Localization.CoreText.L("Mod.EventAdvice.VolsnapMeaning", what), fix);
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
