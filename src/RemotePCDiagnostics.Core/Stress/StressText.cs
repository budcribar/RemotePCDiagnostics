using System.Globalization;

namespace RemotePCDiagnostics.Core.Stress;

/// <summary>Number formats for stress-test results ("Passed: 8 threads for 5 min, no errors, peak 78°C").</summary>
public static class StressText
{
    /// <summary>"45 s" under a minute, else whole minutes ("5 min"), rounded.</summary>
    public static string Minutes(TimeSpan d) =>
        d.TotalSeconds < 59.5 ? $"{Math.Max(0, Math.Round(d.TotalSeconds)).ToString("0", CultureInfo.InvariantCulture)} s"
        : $"{Math.Round(d.TotalMinutes).ToString("0", CultureInfo.InvariantCulture)} min";

    /// <summary>Binary gigabytes with one decimal: "6.2 GB".</summary>
    public static string Gb(long bytes) => (bytes / (double)(1L << 30)).ToString("0.0", CultureInfo.InvariantCulture) + " GB";

    /// <summary>"3,412 MB/s" (decimal MB, as the disk test measures).</summary>
    public static string MBps(double mbps) => mbps.ToString("#,0", CultureInfo.InvariantCulture) + " MB/s";

    /// <summary>Whole numbers from 10 up ("412"), one decimal below ("4.5").</summary>
    public static string Ops(double billions) => billions.ToString(billions >= 10 ? "#,0" : "0.0", CultureInfo.InvariantCulture);
}
