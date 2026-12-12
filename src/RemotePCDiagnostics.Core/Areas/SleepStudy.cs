using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Xml;
using System.Xml.Linq;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Areas;

/// <summary>Something Sleep Study saw active during one Modern Standby session (a TopBlocker: an app, service, device or network).</summary>
public sealed record SleepStudyBlocker(string Name, string Type, string ActivityLevel, double ActivePercent, TimeSpan ActiveTime);

/// <summary>One Modern Standby ("Sleep") session from <c>powercfg /sleepstudy /xml</c>.</summary>
public sealed record SleepStudySession(DateTimeOffset Start, TimeSpan Duration, bool OnAc, IReadOnlyList<SleepStudyBlocker> TopBlockers);

/// <summary>What was most active while the PC slept on battery, summed over the sessions Sleep Study kept.</summary>
public sealed record SleepStudyOffender(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("type")] string Type,
    [property: JsonPropertyName("activeMinutes")] double ActiveMinutes,
    [property: JsonPropertyName("sleeps")] int Sleeps,
    [property: JsonPropertyName("highActivity")] bool HighActivity);

/// <summary>The Agent's answer to <see cref="AgentScripts.SleepStudy"/>: the top offenders (empty on a PC without Modern Standby).</summary>
public sealed record SleepStudyAnswer(
    [property: JsonPropertyName("sessions")] int Sessions,
    [property: JsonPropertyName("offenders")] IReadOnlyList<SleepStudyOffender> Offenders)
{
    public string ToJson() => JsonSerializer.Serialize(this);

    public static SleepStudyAnswer? FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try { return JsonSerializer.Deserialize<SleepStudyAnswer>(json.Trim()); }
        catch (JsonException) { return null; }
    }
}

/// <summary><see cref="AgentScripts.SleepStudy"/>: the Agent runs Sleep Study (administrator only) and answers its top offenders.</summary>
public sealed record SleepStudyAction : AgentNativeAction;

/// <summary>
/// Sleep Study (<c>powercfg /sleepstudy /xml</c>): Modern Standby PCs only, and it needs administrator rights, so only the Agent runs it.
/// The report's root is <c>SleepStudy</c>; <c>ScenarioInstances/ScenarioInstance</c> elements of <c>Type="Sleep"</c> are the standby
/// sessions (<c>Ac</c>, <c>TimeStamp</c> UTC, <c>Duration</c> in 100-ns ticks), each with <c>TopBlockers/TopBlocker</c> (<c>Name</c>,
/// <c>Type</c>, <c>ActivityLevel</c>, <c>ActiveTime</c> in 100-ns ticks, <c>ScenarioActiveTimePercent</c>). Lookups go by local name, so
/// the report's namespace doesn't matter.
/// </summary>
public static class SleepStudy
{
    /// <summary>Days of sessions to ask for (Windows keeps about three by default).</summary>
    public const int ReportDays = 3;
    /// <summary>How many offenders the answer and the alert name.</summary>
    public const int MaxOffenders = 5;

    public static IReadOnlyList<string> Args(string outputPath) =>
        ["/sleepstudy", "/xml", "/output", outputPath, "/duration", ReportDays.ToString(CultureInfo.InvariantCulture)];

    /// <summary>The report's standby sessions, oldest first. Null when the XML isn't a Sleep Study report.</summary>
    public static IReadOnlyList<SleepStudySession>? Parse(string? xml)
    {
        if (string.IsNullOrWhiteSpace(xml)) return null;
        XDocument doc;
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null };
            using var reader = XmlReader.Create(new StringReader(xml), settings);
            doc = XDocument.Load(reader);
        }
        catch (XmlException) { return null; }
        if (doc.Root is not { } root || root.Name.LocalName != "SleepStudy") return null;

        var list = new List<SleepStudySession>();
        foreach (var e in Kids(root, "ScenarioInstances").SelectMany(w => Kids(w, "ScenarioInstance")))
        {
            if (!string.Equals((string?)e.Attribute("Type"), "Sleep", StringComparison.OrdinalIgnoreCase)) continue;
            if (StandbyDrain.Time((string?)e.Attribute("TimeStamp")) is not { } start) continue;
            var blockers = Kids(e, "TopBlockers").SelectMany(w => Kids(w, "TopBlocker"))
                .Select(b => new SleepStudyBlocker(
                    ((string?)b.Attribute("Name") ?? "").Trim(),
                    ((string?)b.Attribute("Type") ?? "").Trim(),
                    ((string?)b.Attribute("ActivityLevel") ?? "").Trim(),
                    Double(b, "ScenarioActiveTimePercent") ?? 0,
                    TimeSpan.FromTicks(Math.Max(0, Long(b, "ActiveTime") ?? 0))))
                .Where(b => b.Name.Length > 0)
                .ToList();
            list.Add(new(start, TimeSpan.FromTicks(Math.Max(0, Long(e, "Duration") ?? 0)), (string?)e.Attribute("Ac") == "1", blockers));
        }
        return list.OrderBy(s => s.Start).ToList();
    }

    /// <summary>
    /// The top offenders over the sessions on battery that started at or after <paramref name="since"/> (all when null): the
    /// blockers with the most active time, summed by name.
    /// </summary>
    public static IReadOnlyList<SleepStudyOffender> TopOffenders(IEnumerable<SleepStudySession> sessions, DateTimeOffset? since = null, int max = MaxOffenders) =>
        sessions.Where(s => !s.OnAc && (since is null || s.Start >= since))
            .SelectMany(s => s.TopBlockers.Select(b => (Session: s, Blocker: b)))
            .GroupBy(x => x.Blocker.Name, StringComparer.OrdinalIgnoreCase)
            .Select(g => new SleepStudyOffender(
                g.First().Blocker.Name,
                g.First().Blocker.Type,
                Math.Round(g.Sum(x => x.Blocker.ActiveTime.TotalMinutes), 1),
                g.Select(x => x.Session).Distinct().Count(),
                g.Any(x => x.Blocker.ActivityLevel.Equals("high", StringComparison.OrdinalIgnoreCase))))
            .Where(o => o.ActiveMinutes > 0 || o.HighActivity)
            .OrderByDescending(o => o.HighActivity).ThenByDescending(o => o.ActiveMinutes)
            .Take(max)
            .ToList();

    /// <summary>"Wi-Fi adapter (42 min)" for an alert or a card.</summary>
    public static string Describe(SleepStudyOffender o) =>
        o.ActiveMinutes >= 1 ? $"{o.Name} ({o.ActiveMinutes.ToString("0", CultureInfo.InvariantCulture)} min active)" : o.Name;

    private static IEnumerable<XElement> Kids(XElement e, string name) => e.Elements().Where(c => c.Name.LocalName == name);

    private static long? Long(XElement e, string name) =>
        long.TryParse((string?)e.Attribute(name), NumberStyles.Integer, CultureInfo.InvariantCulture, out var v) ? v : null;

    private static double? Double(XElement e, string name) =>
        double.TryParse((string?)e.Attribute(name), NumberStyles.Float, CultureInfo.InvariantCulture, out var v) && double.IsFinite(v) ? v : null;
}

/// <summary>The Agent's side of <see cref="AgentScripts.SleepStudy"/>: runs powercfg into a temporary file, parses it and deletes it.</summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("runs read-only powercfg reports and wevtutil queries for the Agent; changes nothing on the PC")]
public static class AgentSleepStudy
{
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(60);

    /// <param name="runPowerCfg">Runs powercfg with these arguments and returns its exit code (the real one in the Agent, a fake in tests).</param>
    /// <remarks>Only asked for on Modern Standby PCs; elsewhere powercfg fails and the answer says so.</remarks>
    public static ProcessResult Run(Func<IReadOnlyList<string>, int> runPowerCfg, string tempFolder)
    {
        var path = Path.Combine(tempFolder, $"rpcd-sleepstudy-{Guid.NewGuid():N}.xml");
        try
        {
            var code = runPowerCfg(SleepStudy.Args(path));
            if (code != 0 || !File.Exists(path)) return new(1, "", $"powercfg /sleepstudy failed (exit code {code}).");
            var sessions = SleepStudy.Parse(File.ReadAllText(path));
            if (sessions is null) return new(1, "", "The Sleep Study report couldn't be read.");
            return new(0, new SleepStudyAnswer(sessions.Count, SleepStudy.TopOffenders(sessions)).ToJson(), "");
        }
        catch (Exception ex) { return new(1, "", $"Sleep Study failed: {ex.Message}"); }
        finally { try { File.Delete(path); } catch { } }
    }

    /// <summary>Runs <c>powercfg.exe</c> hidden and waits up to <see cref="Timeout"/>. Exit code, or -1 when it couldn't run or timed out.</summary>
    public static int RunPowerCfg(IReadOnlyList<string> args) => RunTool(DeviceWake.PowerCfg, args, Timeout).ExitCode;

    /// <summary>Runs a Windows tool hidden, reading its output. Exit code -1 when it couldn't start or ran past <paramref name="timeout"/>.</summary>
    public static ProcessResult RunTool(string exe, IReadOnlyList<string> args, TimeSpan timeout)
    {
        try
        {
            var psi = new System.Diagnostics.ProcessStartInfo(exe)
            {
                UseShellExecute = false, CreateNoWindow = true, RedirectStandardOutput = true, RedirectStandardError = true,
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = System.Diagnostics.Process.Start(psi);
            if (p is null) return new(-1, "", "It didn't start.");
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(timeout)) { try { p.Kill(true); } catch { } return new(-1, "", "It timed out."); }
            p.WaitForExit();
            return new(p.ExitCode, stdout.Result, stderr.Result);
        }
        catch (Exception ex) { return new(-1, "", ex.Message); }
    }
}
