using System.Diagnostics;
using System.Text;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

/// <summary>
/// Linux: each simulated PC's Agent is a systemd <b>user</b> unit, <c>rpcd-simulated-&lt;name&gt;.service</c>, so it runs as the signed-in user
/// without root, restarts if it crashes, and starts at boot when the user has lingering on (<c>loginctl enable-linger</c>, which the
/// package's setup script turns on). On a server with no display the unit tells the Agent where xvfb-run is (<see cref="XvfbRunVariable"/>),
/// and the Agent starts the app inside its own virtual display only while a session is open, so an idle simulated PC holds no display. Admin's uninstall runs <c>simulate-uninstall</c> in a transient unit (<c>systemd-run --user</c>), outside this
/// Agent's own unit, which stopping the unit would kill.
/// </summary>
[RemotePCDiagnostics.Core.Simulation.SimulationAllowed("adds and removes the simulated PC's own systemd user unit; changes nothing else on the computer")]
internal sealed class SystemdUserAutostart(Func<string, IReadOnlyList<string>, (int ExitCode, string Output)>? run = null,
    Func<string, string?>? env = null, Func<string, string?>? findOnPath = null) : ISimulatedPcAutostart
{
    public const string UnitPrefix = "rpcd-simulated-";
    /// <summary>The virtual screen: as large as the window the app opens (1400×900) with room to spare.</summary>
    public const string XvfbScreen = "-screen 0 1600x1000x24 -nolisten tcp";
    /// <summary>Set in the unit when there is no real display: the xvfb-run the Agent wraps the app in (<see cref="SimulatedAgentPlatform"/>).</summary>
    public const string XvfbRunVariable = "RPD_XVFB_RUN";

    private readonly Func<string, IReadOnlyList<string>, (int ExitCode, string Output)> _run = run ?? Run;
    private readonly Func<string, string?> _env = env ?? Environment.GetEnvironmentVariable;
    private readonly Func<string, string?> _findOnPath = findOnPath ?? FindOnPath;

    /// <summary>The unit's name: letters, digits, '-' and '_' of the simulated PC's name (anything else becomes '_').</summary>
    public static string UnitName(string computerName)
    {
        var chars = computerName.Trim().Select(c => char.IsAsciiLetterOrDigit(c) || c is '-' or '_' ? c : '_').ToArray();
        var safe = new string(chars).Trim('_');
        return UnitPrefix + (safe.Length == 0 ? "pc" : safe.Length > 80 ? safe[..80] : safe) + ".service";
    }

    /// <summary>The user's unit folder: $XDG_CONFIG_HOME/systemd/user, else ~/.config/systemd/user.</summary>
    public string UnitFolder()
    {
        var config = _env("XDG_CONFIG_HOME") is { Length: > 0 } x && Path.IsPathRooted(x)
            ? x
            : Path.Combine(_env("HOME") is { Length: > 0 } home ? home : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".config");
        return Path.Combine(config, "systemd", "user");
    }

    /// <summary>The unit file's text. <paramref name="xvfbRun"/>, when there is no real display, is what the Agent wraps the app in.</summary>
    public static string UnitFile(string computerName, string agentExe, string configPath, string? xvfbRun)
    {
        string[] command = [agentExe, "simulate", "--config=" + configPath];
        var text = new StringBuilder()
            .AppendLine("[Unit]")
            .AppendLine($"Description=Remote PC Diagnostics simulated PC {Escape(computerName)}")
            .AppendLine()
            .AppendLine("[Service]")
            .AppendLine("Type=simple")
            .AppendLine("ExecStart=" + string.Join(' ', command.Select(Quote)))
            // WebKitGTK under Xvfb has no GPU: without this the page stays blank.
            .AppendLine("Environment=WEBKIT_DISABLE_COMPOSITING_MODE=1");
        if (xvfbRun is not null) text.AppendLine("Environment=" + Quote(XvfbRunVariable + "=" + xvfbRun));
        text
            .AppendLine("Restart=on-failure")
            .AppendLine("RestartSec=10")
            .AppendLine()
            .AppendLine("[Install]")
            .AppendLine("WantedBy=default.target");
        return text.ToString();
    }

    /// <summary>One ExecStart word: double-quoted, with systemd's specifiers (%) and variables ($) escaped.</summary>
    internal static string Quote(string word) => "\"" + Escape(word).Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";

    private static string Escape(string text) => text.Replace("%", "%%").Replace("$", "$$");

    public AutostartResult Register(AgentSimulationSettings simulation, string agentExe, string configPath)
    {
        var unit = UnitName(simulation.Name);
        var folder = UnitFolder();
        Directory.CreateDirectory(folder);
        var display = _env("DISPLAY") is { Length: > 0 } || _env("WAYLAND_DISPLAY") is { Length: > 0 };
        File.WriteAllText(Path.Combine(folder, unit), UnitFile(simulation.Name, agentExe, configPath, display ? null : _findOnPath("xvfb-run")));

        var reload = _run("systemctl", ["--user", "daemon-reload"]);
        if (reload.ExitCode != 0)
            return new AutostartResult(false, $"systemd isn't available for this user ({FirstLine(reload.Output)}): the simulated PC won't start with the computer.");
        var enable = _run("systemctl", ["--user", "enable", "--now", unit]);
        if (enable.ExitCode != 0)
            return new AutostartResult(false, $"Couldn't turn on {unit} ({FirstLine(enable.Output)}).");
        var user = _env("USER") is { Length: > 0 } u ? u : Environment.UserName;
        var linger = _run("loginctl", ["show-user", user, "--property=Linger", "--value"]);
        var note = linger.ExitCode == 0 && linger.Output.Trim() == "yes"
            ? null
            : $"It starts when {user} signs in. To start it at boot with nobody signed in: sudo loginctl enable-linger {user}";
        return new AutostartResult(true, note);
    }

    public void Unregister(AgentSimulationSettings simulation)
    {
        var unit = UnitName(simulation.Name);
        _run("systemctl", ["--user", "disable", "--now", unit]);
        try { File.Delete(Path.Combine(UnitFolder(), unit)); } catch (IOException) { }
        _run("systemctl", ["--user", "daemon-reload"]);
    }

    /// <summary>The command that removes the simulated PC from outside this Agent's unit.</summary>
    public static IReadOnlyList<string> UninstallCommand(string agentExe, string configPath, bool removeSavedState) =>
        ["--user", "--collect", "--quiet", agentExe, "simulate-uninstall", "--config=" + configPath, .. removeSavedState ? new[] { "--remove-saved-state" } : []];

    public Task<RpcdRemoteUninstaller.UninstallExecutionResult> RemoteUninstallAsync(
        RpcdRemoteUninstaller.UninstallTargets targets, string agentExe, string configPath, Action<string>? log, CancellationToken ct)
    {
        if (ISimulatedPcAutostart.RefuseStateOnly(targets) is { } refused) return Task.FromResult(refused);
        var command = UninstallCommand(agentExe, configPath, targets.RemoveSavedState);
        var started = _run("systemd-run", command);
        if (started.ExitCode != 0)
        {
            // No systemd for this user (a container): a plain child survives this Agent being stopped by pid.
            log?.Invoke($"[rpcd-uninstall] systemd-run failed ({FirstLine(started.Output)}); starting simulate-uninstall directly.");
            try
            {
                var psi = new ProcessStartInfo(agentExe) { UseShellExecute = false };
                foreach (var a in command.Skip(4)) psi.ArgumentList.Add(a); // after "--user --collect --quiet <agent>"
                using var _ = Process.Start(psi);
            }
            catch (Exception ex)
            {
                return Task.FromResult(new RpcdRemoteUninstaller.UninstallExecutionResult(false, Error: $"Couldn't start the uninstall: {ex.Message}"));
            }
        }
        log?.Invoke($"[rpcd-uninstall] Simulated PC: started simulate-uninstall{(targets.RemoveSavedState ? " --remove-saved-state" : "")}.");
        return Task.FromResult(new RpcdRemoteUninstaller.UninstallExecutionResult(true,
            Detail: "Removing the simulated PC (its Agent and unit).", AgentWillDisconnect: true));
    }

    private static string FirstLine(string text) => text.Trim().Split('\n', 2)[0].Trim();

    private static string? FindOnPath(string name) =>
        (Environment.GetEnvironmentVariable("PATH") ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries)
            .Select(dir => Path.Combine(dir, name)).FirstOrDefault(File.Exists);

    private static (int ExitCode, string Output) Run(string file, IReadOnlyList<string> arguments)
    {
        try
        {
            var psi = new ProcessStartInfo(file) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
            foreach (var a in arguments) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi)!;
            var stdout = p.StandardOutput.ReadToEndAsync();
            var stderr = p.StandardError.ReadToEndAsync();
            if (!p.WaitForExit(30_000)) { try { p.Kill(); } catch { } return (-1, "timed out"); }
            return (p.ExitCode, stdout.Result + stderr.Result);
        }
        catch (Exception ex) { return (-1, ex.Message); }
    }
}
