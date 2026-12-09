using System.ServiceProcess;
using PeakSWC.RemoteWebView.Agent;
using RemotePCDiagnostics.Agent.Core;

namespace RemotePCDiagnostics.Agent;

public static class Program
{
    public const int ExitOk = 0;
    public const int ExitError = 1;
    public const int ExitBadArguments = 2;

    public static async Task<int> Main(string[] args)
    {
        // Root's one step for a Linux Simulator update, through the package's sudo rule (LinuxSimulatorPackage); not a normal Agent command.
        if (args.Length > 0 && args[0] == LinuxSimulatorPackage.Command)
        {
            if (!OperatingSystem.IsLinux())
                return ExitBadArguments;
            return await LinuxSimulatorPackage.RunAsRootAsync(args[1..], Console.Error).ConfigureAwait(false);
        }

        var parsed = AgentCommandLine.Parse(args);
        if (parsed.Error is not null)
        {
            Win32Session.AttachParentConsole();
            await Console.Error.WriteLineAsync(parsed.Error);
            await Console.Error.WriteLineAsync();
            await Console.Error.WriteAsync(AgentCommandLine.Usage);
            return ExitBadArguments;
        }

        // Linux: the real Agent is a root systemd service (install, uninstall, status, run; docs/linux.md) and simulated PCs have their own.
        // macOS runs only a simulated PC's Agent yet.
        if (OperatingSystem.IsLinux())
        {
            switch (parsed.Command)
            {
                case AgentCommand.Install: return LinuxAgentService.Install(parsed);
                case AgentCommand.Uninstall: return LinuxAgentService.Uninstall();
                case AgentCommand.Status: return LinuxAgentService.Status();
            }
        }
        var onThisSystem = OperatingSystem.IsLinux()
            ? parsed.Command is AgentCommand.Help or AgentCommand.Run or AgentCommand.Simulate or AgentCommand.SimulateInstall or AgentCommand.SimulateUninstall
            : OperatingSystem.IsWindows() || parsed.Command is AgentCommand.Help or AgentCommand.Simulate or AgentCommand.SimulateInstall or AgentCommand.SimulateUninstall;
        if (!onThisSystem)
        {
            await Console.Error.WriteLineAsync(OperatingSystem.IsLinux()
                ? $"'{args.FirstOrDefault()}' runs only on Windows. On Linux: install, uninstall, status, run, simulate-install, simulate, simulate-uninstall."
                : $"'{args.FirstOrDefault()}' runs only on Windows. On this system: simulate-install, simulate, simulate-uninstall.");
            return ExitBadArguments;
        }

        if (parsed.Command is AgentCommand.Help or AgentCommand.Status or AgentCommand.Install or AgentCommand.Uninstall
            or AgentCommand.SimulateInstall or AgentCommand.SimulateUninstall
            || (parsed.Command == AgentCommand.Run && !Win32Session.IsStartedByServiceControlManager()))
        {
            Win32Session.AttachParentConsole(allocateIfNeeded: parsed.Pause);
        }
        else if (parsed.Command is AgentCommand.Launch or AgentCommand.Helper or AgentCommand.Tray)
        {
            Win32Session.SuppressConsoleWindow();
        }

        switch (parsed.Command)
        {
            case AgentCommand.Help:
                Console.Write(AgentCommandLine.Usage);
                return ExitOk;

            case AgentCommand.Status:
                return AgentServiceInstaller.RunStatus();

            case AgentCommand.Install:
                return AgentServiceInstaller.RunInstall(parsed, args);

            case AgentCommand.Uninstall:
                return AgentServiceInstaller.RunUninstall(parsed, args);

            case AgentCommand.RemoteUninstall:
                return RpcdRemoteUninstaller.RunRemoteUninstall(parsed);

            case AgentCommand.Consent:
                return Win32Session.ShowConsentMessageBox(parsed.Requester, parsed.TimeoutSeconds);

            case AgentCommand.Idle:
                return Win32Session.SecondsSinceLastInput() ?? -1;

            case AgentCommand.Tray:
                return AgentTrayHost.Run(parsed.NotifyReady);

            case AgentCommand.Run:
                if (parsed.SelfCheck)
                    return RunSelfCheck();
                return await RunAgentAsync().ConfigureAwait(false);

            case AgentCommand.Launch:
                return await AgentAdminHost.RunLauncherModeAsync(parsed).ConfigureAwait(false);

            case AgentCommand.Helper:
                return await AgentAdminHost.RunHelperModeAsync(parsed).ConfigureAwait(false);

            case AgentCommand.SimulateInstall:
                return AgentSimulatedHost.Install(parsed);

            case AgentCommand.Simulate:
                Win32Session.SuppressConsoleWindow();
                return await AgentSimulatedHost.RunAsync(parsed).ConfigureAwait(false);

            case AgentCommand.SimulateUninstall:
                return AgentSimulatedHost.Uninstall(parsed);

            default:
                Console.Write(AgentCommandLine.Usage);
                return ExitBadArguments;
        }
    }

    /// <summary>
    /// Fast smoke verification exercised by CI (<c>RemotePCDiagnostics.Agent.exe --self-check</c> or <c>run --self-check</c>):
    /// verifies AOT/single-file JSON serialization, Protobuf descriptors (<c>LaunchCommand.Group</c>), and <c>LaunchRules</c>.
    /// </summary>
    private static int RunSelfCheck()
    {
        var sampleId = Guid.Parse("7e57c0de-0000-4000-8000-000000000099");
        var cfg = AgentConfig.ForInstall(
            existing: null,
            new AgentArgs(AgentCommand.Install, Server: "https://relay.example:34544", Key: "rpd_live_test", Consent: ConsentCeiling.Unattended),
            sampleId);
        var roundTrip = AgentConfig.Parse(cfg.ToJson())
            ?? throw new InvalidOperationException("AgentConfig JSON round-trip failed.");

        var cmd = new LaunchCommand
        {
            RequestId = "req-self-check",
            SessionId = sampleId.ToString("D"),
            ServerUrl = roundTrip.Server,
            Group = "Acme-MSP",
            RequireConsent = false,
        };
        var line = LaunchRules.AppCommandLine(@"C:\Program Files\RemotePCDiagnostics\RemotePCDiagnostics.Host.exe", cmd.ServerUrl, sampleId, cmd.Group);
        if (!line.Contains("-g=acme-msp", StringComparison.Ordinal))
            throw new InvalidOperationException($"Expected -g=acme-msp in command line, got: {line}");

        var update = new UpdateRpcdCommand { RequestId = "upd-self-check", Channel = "prerelease", Approved = false };
        if (update.Approved)
            throw new InvalidOperationException("An update must stay unapproved until a technician sets approved.");

        Console.WriteLine($"RemotePCDiagnostics.Agent self-check OK ({AgentPaths.GetAgentVersion()})");
        return ExitOk;
    }

    private static async Task<int> RunAgentAsync()
    {
        var config = AgentPaths.TryLoadConfig(out var configError);
        if (config is null)
        {
            var msg = configError ?? $"Agent is not configured ({AgentPaths.ConfigPath()} missing). Run 'RemotePCDiagnostics.Agent.exe install' first.";
            await Console.Error.WriteLineAsync(msg);
            return ExitError;
        }

        if (Win32Session.IsStartedByServiceControlManager())
        {
            Win32Session.SuppressConsoleWindow();
            ServiceBase.Run(new AgentWindowsService(config));
            return ExitOk;
        }

        // Console and dev mode take the same mutex as the service. Exit 0 is deliberate: a non-zero code is a
        // service failure, and the installed recovery actions would start another copy.
        using var instance = AgentSingleInstance.Acquire(Console.Error.WriteLine);
        if (instance is null)
            return AgentInstancePolicy.ExitAlreadyRunning;

        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler onCancel = (_, e) =>
        {
            e.Cancel = true;
            try { cts.Cancel(); } catch { }
        };
        Console.CancelKeyPress += onCancel;
        // systemd stops the Linux service with SIGTERM: leave the relay cleanly instead of dying mid-write.
        using var onTerm = OperatingSystem.IsWindows() ? null : System.Runtime.InteropServices.PosixSignalRegistration.Create(
            System.Runtime.InteropServices.PosixSignal.SIGTERM, ctx => { ctx.Cancel = true; try { cts.Cancel(); } catch { } });

        try
        {
            await AgentRunLoop.RunAsync(config, Console.WriteLine, cts.Token).ConfigureAwait(false);
            return ExitOk;
        }
        finally
        {
            Console.CancelKeyPress -= onCancel;
        }
    }
}
