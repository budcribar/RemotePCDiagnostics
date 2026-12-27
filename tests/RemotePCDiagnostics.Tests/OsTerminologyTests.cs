using RemotePCDiagnostics.Core.Localization;

namespace RemotePCDiagnostics.Tests;

public sealed class OsTerminologyTests
{
    [Theory]
    [InlineData("NAME=\"Ubuntu\"\nVERSION=\"26.04 LTS\"", "Ubuntu")]
    [InlineData("NAME=\"Fedora Linux\"\nVERSION=\"42\"", "Fedora")]
    [InlineData("NAME=\"Debian GNU/Linux\"\nVERSION=\"13\"", "Debian")]
    [InlineData("NAME=Arch Linux\n", "Arch")]
    [InlineData("PRETTY_NAME=\"Linux\"\n", null)]
    [InlineData("", null)]
    public void ParseOsReleaseName_extracts_clean_short_name(string content, string? expected) =>
        Assert.Equal(expected, OsTerminology.ParseOsReleaseName(content));

    [Theory]
    [InlineData("Not supported: this PC's maker doesn't let Windows apps set the fan speed, so the 20% to 100% steps weren't run",
        "Not supported: this PC's maker doesn't let apps set the fan speed, so the 20% to 100% steps weren't run")]
    [InlineData("Not supported: no thermal mode on this PC can be switched from Windows",
        "Not supported: no thermal mode on this PC can be switched from Ubuntu")]
    [InlineData("Follow Windows (English)", "Follow Ubuntu (English)")]
    [InlineData("Quick, read-only checks of Windows logs, drives, services, programs and hardware.",
        "Quick, read-only checks of system logs, drives, services, programs and hardware.")]
    [InlineData("Some history couldn't be read from the Windows Event Log.",
        "Some history couldn't be read from the local history log.")]
    [InlineData("No automatic fix: change it in Windows, then check again",
        "No automatic fix: change it on this computer, then check again")]
    [InlineData("Windows default", "System default")]
    [InlineData("Tests each speaker and microphone on its own, not only the Windows default.",
        "Tests each speaker and microphone on its own, not only the system default.")]
    [InlineData("Start free on any Windows PC, and add repairs.",
        "Start free on any PC, and add repairs.")]
    [InlineData("Check any Windows PC's health in minutes.",
        "Check any PC's health in minutes.")]
    [InlineData("Included in this Windows app", "Included in this app")]
    [InlineData("Safe one-click Windows repairs, updates, and cleanup",
        "Safe one-click system repairs, updates, and cleanup")]
    [InlineData("Windows reports no battery on this PC.", "Ubuntu reports no battery on this PC.")]
    [InlineData("Windows' start-up log couldn't be read.", "Ubuntu's start-up log couldn't be read.")]
    [InlineData("Non-Windows background services set to start automatically",
        "Third-party background services set to start automatically")]
    [InlineData("Windows & security", "System & security")]
    [InlineData("Windows error log", "System error log")]
    [InlineData("Windows PC", "Ubuntu PC")]
    [InlineData("Windows image & system files (DISM, SFC)", "System packages & integrity")]
    [InlineData("Add background alerts, temperature sensors, DISM/SFC repairs, and history & undo.",
        "Add background alerts, temperature sensors, system repairs, and history & undo.")]
    [InlineData("to apply system repairs (DISM, SFC, network resets): they run in the Agent.",
        "to apply system repairs (package repairs, service restarts, network resets): they run in the Agent.")]
    public void AdaptFor_replaces_Windows_terminology_naturally(string input, string expected)
    {
        var adapted = OsTerminology.AdaptFor(input, "Ubuntu");
        Assert.Equal(expected, adapted);
        Assert.DoesNotContain("Windows", adapted, StringComparison.Ordinal);
    }

    [Fact]
    public void Adapt_leaves_strings_unchanged_on_Windows()
    {
        if (!OperatingSystem.IsWindows()) return;
        const string sample = "Not supported: no thermal mode on this PC can be switched from Windows";
        Assert.Equal(sample, OsTerminology.Adapt(sample));
        Assert.Equal("Windows", OsTerminology.CurrentOsName);
    }
}
