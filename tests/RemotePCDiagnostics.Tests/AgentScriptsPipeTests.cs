using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Agent.Grpc;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;
using Xunit;

namespace RemotePCDiagnostics.Tests;

/// <summary>
/// The Security fixes, updates, clean-up, closing a program and the sign-in tasks run as the Agent's own scripts
/// <summary>The Agent's named scripts over gRPC IPC: the app sends a name and arguments, and the Agent checks them and builds the PowerShell.</summary>
/// </summary>
public sealed class AgentScriptsPipeTests
{
    [Fact]
    public async Task The_agent_makes_the_security_and_update_changes_itself()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var launcher = new ScriptedLauncher((file, _) => file == "agent:SecurityRead" ? ScriptedLauncher.Ok("0") : ScriptedLauncher.Ok("""{"Found":false}"""));
        var (server, task, client) = await StartAsync(launcher, cts.Token);
        using (server)
        {
            using (client)
            {
                var r = await client.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.SecurityRead, SecurityFixes.Llmnr), TimeSpan.FromSeconds(30), cts.Token);
                Assert.Equal(0, r.ExitCode);
                Assert.Equal("0", r.StdOut);

                var update = await client.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.InstallUpdate, "748279c7-4309-452c-8b30-e02ec52e498f"), TimeSpan.FromSeconds(30), cts.Token);
                Assert.Equal(0, update.ExitCode);
            }
            await task;
        }

        Assert.Empty(launcher.Calls);   // no PowerShell
        Assert.Equal<AgentNativeAction>(
            [new SecurityReadAction(SecurityFixes.Llmnr), new InstallUpdateAction(Guid.Parse("748279c7-4309-452c-8b30-e02ec52e498f"))],
            launcher.NativeCalls);
    }

    public static TheoryData<string, string[]> Refused() => new()
    {
        { "run_powershell", ["Get-Process"] },                                         // not one of the Agent's scripts
        { AgentScripts.SecurityApply, ["Lsa"] },                                        // not a Security fix
        { AgentScripts.SecurityRestore, [SecurityFixes.Llmnr, "Remove-Item C:\\"] },   // not a value the app journaled
        { AgentScripts.OptimizeVolume, ["C; Format-Volume"] },
        { AgentScripts.InstallUpdate, ["KB1234'; iex"] },
        { AgentScripts.WindowsUpdate, ["everything"] },
        { AgentScripts.CleanTemp, ["C:\\Windows"] },
        { AgentScripts.StopProcess, ["lsass"] },                                        // protected
        { AgentScripts.StopProcess, ["*"] },
        { AgentScripts.ResumeTaskRegister, ["other", "PC\\ann", "--post-reboot"] },     // not a task this app creates
        { AgentScripts.ResumeTaskRegister, ["reboot", "PC\\ann';evil", "--post-reboot"] },
        { AgentScripts.ResumeTaskRegister, ["reboot", "PC\\ann", "--post-reboot", "-Command", "evil"] },
        { AgentScripts.ResumeTaskRegister, ["reboot", "PC\\ann", "-u=file:///C:/evil"] },
        { AgentScripts.ResumeTaskRegister, ["workflow", "PC\\ann", "--requester=Bud --admin"] },
        { AgentScripts.ResumeTaskRegister, ["workflow", "PC\\ann", "--requester=Bud\"evil"] },
        { AgentScripts.ResumeTaskRegister, ["workflow", "PC\\ann", "--requester="] },
        { AgentScripts.ResumeTaskRemove, ["\\Microsoft\\Windows\\Defrag\\ScheduledDefrag"] },
    };

    [Theory]
    [MemberData(nameof(Refused))]
    public async Task The_agent_refuses_anything_it_does_not_build_itself(string name, string[] args)
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var launcher = new ScriptedLauncher((_, _) => ScriptedLauncher.Ok(""));
        var (server, task, client) = await StartAsync(launcher, cts.Token);
        using (server)
        {
            using (client)
            {
                var r = await client.RunAgentScriptAsync(AgentScripts.Of(name, args), TimeSpan.FromSeconds(30), cts.Token);
                Assert.Equal(SystemCommandRunner.AgentFailedExitCode, r.ExitCode);
                Assert.False(string.IsNullOrWhiteSpace(SystemCommandRunner.AgentFailure(r)));
            }
            await task;
        }
        Assert.Empty(launcher.Calls);
    }

    [Fact]
    public void The_workflow_task_runs_the_agent_launcher_until_the_workflow_removes_it()
    {
        var plan = AgentScripts.Plan(
            AgentScripts.Of(AgentScripts.ResumeTaskRegister, AgentScripts.WorkflowTask, @"PC\ann", "--post-reboot", SessionLaunchOptions.WorkflowArg),
            @"C:\Program Files\RemotePCDiagnostics\", out var refusal);
        Assert.Null(refusal);
        var task = Assert.IsType<RegisterTaskAction>(plan!.Native);
        Assert.Equal(Core.Workflow.WorkflowService.ResumeTaskName, task.TaskName);
        var xml = System.Xml.Linq.XDocument.Parse(task.TaskXml);
        System.Xml.Linq.XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        Assert.Equal(@"C:\Program Files\RemotePCDiagnostics\RemotePCDiagnostics.Agent.exe", xml.Descendants(ns + "Command").Single().Value);
        Assert.Equal("--launch --post-reboot --workflow", xml.Descendants(ns + "Arguments").Single().Value);
        Assert.Equal("HighestAvailable", xml.Descendants(ns + "RunLevel").Single().Value);
        Assert.Empty(xml.Descendants(ns + "EndBoundary"));

        var remove = AgentScripts.Plan(AgentScripts.Of(AgentScripts.ResumeTaskRemove, AgentScripts.WorkflowTask), null, out _);
        Assert.Equal(new RemoveTaskAction(Core.Workflow.WorkflowService.ResumeTaskName), remove!.Native);
    }

    /// <summary>
    /// The app writes the arguments and the Agent checks them, in two places: an argument added to one only stops every service and
    /// restart of a remote session ("Those aren't arguments the app starts with").
    /// </summary>
    [Theory]
    [InlineData("Bud Cribar")]
    [InlineData("Zoë O'Neil (AI connector) 100% + \"quoted\" & more")]
    [InlineData(null)]
    public void The_agent_accepts_every_argument_the_app_resumes_a_remote_session_with(string? requester)
    {
        const string exe = @"C:\Program Files\RemotePCDiagnostics\RemotePCDiagnostics.Host.exe";
        foreach (var admin in new bool?[] { null, true, false })
        {
            var full = SessionLaunchOptions.BuildResumeCommandLine(exe, SessionMode.Remote, new Uri("https://relay.remotepcdiagnostics.com:34544"),
                Guid.NewGuid(), unattended: true, voice: true, group: "test-shop", admin: admin, requester: requester);
            var launch = ResumeTaskScript.LaunchArguments(exe, full).Append(SessionLaunchOptions.WorkflowArg).ToList();
            var plan = AgentScripts.Plan(AgentScripts.Of(AgentScripts.ResumeTaskRegister, [AgentScripts.WorkflowTask, @"PC\ann", .. launch]),
                @"C:\Program Files\RemotePCDiagnostics", out var refusal);
            Assert.Null(refusal);
            Assert.IsType<RegisterTaskAction>(plan!.Native);
        }
    }

    [Fact]
    public void Windows_update_and_security_fixes_run_without_powershell()
    {
        var requests = new[]
        {
            AgentScripts.Of(AgentScripts.WindowsUpdate, "drivers"),
            AgentScripts.Of(AgentScripts.WindowsUpdate, "software"),
            AgentScripts.Of(AgentScripts.InstallUpdate, "748279c7-4309-452c-8b30-e02ec52e498f"),
            AgentScripts.Of(AgentScripts.SecurityRestore, SecurityFixes.AsrRules, "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2=;56a863a9-875e-4185-98a7-b882c64b5ce5=2"),
        }.Concat(SecurityFixes.All.SelectMany(f => new[] { AgentScripts.Of(AgentScripts.SecurityRead, f.Key), AgentScripts.Of(AgentScripts.SecurityApply, f.Key) })).ToArray();

        foreach (var request in requests)
        {
            var plan = AgentScripts.Plan(request, @"C:\App", out var refusal);
            Assert.True(plan is { Script: null, Native: not null }, $"{request.Name} {string.Join(' ', request.Args ?? [])}: {refusal}");
        }
        Assert.Equal(new WindowsUpdateAction(DriversOnly: true), AgentScripts.Plan(requests[0], null, out _)!.Native);
        var restore = Assert.IsType<SecurityRestoreAction>(AgentScripts.Plan(requests[3], null, out _)!.Native);
        Assert.Equal([("9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", (int?)null), ("56a863a9-875e-4185-98a7-b882c64b5ce5", 2)], restore.Previous.Rules);
    }

    public static TheoryData<string, string[], AgentNativeAction> NativePlans() => new()
    {
        { AgentScripts.OptimizeVolume, ["CD"], new OptimizeVolumeAction("CD") },
        { AgentScripts.OptimizeVolume, ["c:"], new OptimizeVolumeAction("C") },
        { AgentScripts.CleanTemp, [], new CleanTempAction() },
        { AgentScripts.StopProcess, ["chrome"], new StopProcessAction("chrome") },
        { AgentScripts.ResumeTaskRemove, [AgentScripts.RebootTask], new RemoveTaskAction(RebootResumeCoordinator.ResumeTaskName) },
    };

    [Theory]
    [MemberData(nameof(NativePlans))]
    public void Simple_changes_are_made_in_CSharp_without_PowerShell(string name, string[] args, AgentNativeAction expected)
    {
        var plan = AgentScripts.Plan(AgentScripts.Of(name, args), @"C:\App", out var refusal);
        Assert.Null(refusal);
        Assert.Null(plan!.Script);
        Assert.Equal(expected, plan.Native);
        Assert.Null(AgentScripts.Build(AgentScripts.Of(name, args), @"C:\App", out var noScript));
        Assert.NotNull(noScript);
    }

    [Fact]
    public async Task The_agent_makes_a_native_change_through_its_ops_and_answers_with_their_result()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));
        var launcher = new ScriptedLauncher((file, _) => file == "agent:StopProcess" ? ScriptedLauncher.Ok("""{"FreedMemoryBytes":1024}""") : ScriptedLauncher.Fail());
        var (server, task, client) = await StartAsync(launcher, cts.Token);
        using (server)
        {
            using (client)
            {
                var r = await client.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.StopProcess, "chrome"), TimeSpan.FromSeconds(30), cts.Token);
                Assert.Equal(0, r.ExitCode);
                Assert.Equal("""{"FreedMemoryBytes":1024}""", r.StdOut);
            }
            await task;
        }
        Assert.Empty(launcher.Calls); // no PowerShell
        Assert.Equal(new StopProcessAction("chrome"), Assert.Single(launcher.NativeCalls));
    }

    [Fact]
    public async Task Typed_domain_rpcs_round_trip_all_action_families_without_powershell()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        var launcher = new ScriptedLauncher((file, _) => file == "agent:ListAllUsersPackages"
            ? ScriptedLauncher.Ok("""{"packages":[{"name":"Demo.App","displayName":"Demo.App","packageFullName":"Demo.App_1.0.0.0_x64__abc","version":"1.0.0.0","publisher":"CN=Demo","architecture":"X64","isFramework":false,"installLocation":"C:\\Apps\\Demo","installedForUsers":2}]}""")
            : ScriptedLauncher.Ok("{}"));
        var (server, task, client) = await StartAsync(launcher, cts.Token);
        using (server)
        {
            using (client)
            {
                var scripts = new[]
                {
                    AgentScripts.Of(AgentScripts.CleanTemp),
                    AgentScripts.Of(AgentScripts.OptimizeVolume, "C"),
                    AgentScripts.Of(AgentScripts.WindowsUpdate, "drivers"),
                    AgentScripts.Of(AgentScripts.LinuxSysctl, LinuxSysctlFixes.All[0].Key),
                    AgentScripts.Of(AgentScripts.LinuxSshSetting, LinuxSshFixes.All[0].Key),
                    AgentScripts.Of(AgentScripts.LinuxAptAutoUpgrades),
                    AgentScripts.Of(AgentScripts.ResumeTaskRemove, AgentScripts.RebootTask),
                    AgentScripts.Of(AgentScripts.TaskWakeToRun, @"\RPCD\WakeTest", "false"),
                    AgentScripts.Of(AgentScripts.SignInNotice, "set_aside"),
                    AgentScripts.Of(AgentScripts.SignInNotice, "restore"),
                    AgentScripts.Of(AgentScripts.CapturePrivacySet, "microphone", "Allow"),
                    AgentScripts.Of(AgentScripts.AudioServices, "restart"),
                    AgentScripts.Of(AgentScripts.InstallDotNetSdk, "11"),
                    AgentScripts.Of(AgentScripts.MemoryDiagnostic, "schedule", "standard"),
                    AgentScripts.Of(AgentScripts.DiskReadScan, "status", "0"),
                    AgentScripts.Of(AgentScripts.DriveSelfTest, "list"),
                    AgentScripts.Of(AgentScripts.CoolingModes, "list"),
                    AgentScripts.Of(AgentScripts.BatteryDrainPower, "status"),
                    AgentScripts.Of(AgentScripts.SleepStudy),
                    AgentScripts.Of(AgentScripts.ListAllUsersPackages, "false"),
                    AgentScripts.Of(AgentScripts.SystemProtection, "enable", "C"),
                    AgentScripts.Of(AgentScripts.ShadowStorage, "read", "C"),
                };

                foreach (var script in scripts)
                {
                    var res = await client.RunAgentScriptAsync(script, TimeSpan.FromSeconds(30), cts.Token);
                    Assert.True(res.ExitCode == 0, $"{script.Name} failed: exit={res.ExitCode} stderr={res.StdErr}");
                }
            }
            await task;
        }

        Assert.Empty(launcher.Calls); // zero PowerShell across all action families
        Assert.Contains(launcher.NativeCalls, a => a is ListAllUsersPackagesAction { IncludeFrameworks: false });
        Assert.Contains(launcher.NativeCalls, a => a is CleanTempAction);
        Assert.Contains(launcher.NativeCalls, a => a is OptimizeVolumeAction { DriveLetters: "C" });
        Assert.Contains(launcher.NativeCalls, a => a is WindowsUpdateAction { DriversOnly: true });
        Assert.Contains(launcher.NativeCalls, a => a is EnableLinuxAptAutoUpgradesAction);
        Assert.Contains(launcher.NativeCalls, a => a is SetTaskWakeToRunAction { TaskPath: @"\RPCD\WakeTest", WakeToRun: false });
        Assert.Equal(["set_aside", "restore"], launcher.NativeCalls.OfType<SignInNoticeAction>().Select(a => a.Verb));
        Assert.Contains(launcher.NativeCalls, a => a is SetCapturePrivacyAction { Capability: "microphone", Value: "Allow" });
        Assert.Contains(launcher.NativeCalls, a => a is AudioServicesAction { Verb: "restart" });
        Assert.Contains(launcher.NativeCalls, a => a is InstallDotNetSdkAction { MajorVersion: 11 });
        Assert.Contains(launcher.NativeCalls, a => a is Core.Areas.SleepStudyAction);
        Assert.Contains(launcher.NativeCalls, a => a is SystemProtectionAction { Verb: "enable", DriveLetter: "C" });
        Assert.Contains(launcher.NativeCalls, a => a is ShadowStorageAction { Verb: "read", DriveLetter: "C" });
    }

    private static Task<(IDisposable, Task, GrpcElevatedCommandBridge)> StartAsync(IProcessLauncher launcher, CancellationToken ct) =>
        GrpcTestHarness.StartLegacyTupleAsync(new AgentControlHandlerDependencies { ProcessLauncher = launcher }, ct);
}

/// <summary>The pieces of the Agent's C# changes that don't need Windows: the sign-in task's XML and the temp file walk.</summary>
public sealed class AgentNativeOpsTests
{
    [Fact]
    public void Task_xml_escapes_values_and_matches_the_powershell_task()
    {
        var end = new DateTimeOffset(2026, 11, 21, 12, 0, 0, TimeSpan.Zero);
        var xml = ResumeTaskXml.Build(@"C:\A & B\Agent.exe", "--launch -u=https://x.example/?a=1&b=<2>", @"C:\A & B", @"PC\o'neil", end, highest: false);
        var doc = System.Xml.Linq.XDocument.Parse(xml);
        System.Xml.Linq.XNamespace ns = "http://schemas.microsoft.com/windows/2004/02/mit/task";
        Assert.Equal(@"C:\A & B\Agent.exe", doc.Descendants(ns + "Command").Single().Value);
        Assert.Equal("--launch -u=https://x.example/?a=1&b=<2>", doc.Descendants(ns + "Arguments").Single().Value);
        Assert.Equal("LeastPrivilege", doc.Descendants(ns + "RunLevel").Single().Value);
        Assert.Equal("InteractiveToken", doc.Descendants(ns + "LogonType").Single().Value);
        Assert.Equal(@"PC\o'neil", doc.Descendants(ns + "LogonTrigger").Single().Element(ns + "UserId")!.Value);
        Assert.Equal("PT0S", doc.Descendants(ns + "ExecutionTimeLimit").Single().Value);
        Assert.Equal("false", doc.Descendants(ns + "DisallowStartIfOnBatteries").Single().Value);
        Assert.Equal("false", doc.Descendants(ns + "StopIfGoingOnBatteries").Single().Value);
        Assert.Equal(end.LocalDateTime.ToString("s", System.Globalization.CultureInfo.InvariantCulture), doc.Descendants(ns + "EndBoundary").Single().Value);
    }

    [Fact]
    public void Temp_cleaner_removes_only_old_files_and_does_not_follow_links()
    {
        var root = Path.Combine(Path.GetTempPath(), $"rpcd-clean-{Guid.NewGuid():N}");
        var outside = Path.Combine(Path.GetTempPath(), $"rpcd-outside-{Guid.NewGuid():N}");
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "sub"));
            Directory.CreateDirectory(outside);
            var old = Path.Combine(root, "sub", "old.tmp");
            var fresh = Path.Combine(root, "fresh.tmp");
            var keep = Path.Combine(outside, "keep.tmp");
            File.WriteAllBytes(old, new byte[100]);
            File.WriteAllBytes(fresh, new byte[50]);
            File.WriteAllBytes(keep, new byte[10]);
            File.SetLastWriteTime(old, DateTime.Now.AddDays(-3));
            File.SetLastWriteTime(keep, DateTime.Now.AddDays(-3));
            try { Directory.CreateSymbolicLink(Path.Combine(root, "link"), outside); } catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { }

            var (files, bytes) = TempFileCleaner.Clean([root], DateTime.Now - TempFileCleaner.MinAge);

            Assert.Equal(1, files);
            Assert.Equal(100, bytes);
            Assert.False(File.Exists(old));
            Assert.True(File.Exists(fresh));
            Assert.True(File.Exists(keep));
        }
        finally
        {
            try { Directory.Delete(root, true); } catch { }
            try { Directory.Delete(outside, true); } catch { }
        }
    }

    [Fact]
    public void Winrt_package_reader_lists_current_user_packages_and_filters_frameworks_on_windows()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var withFrameworks = AllUsersPackagesReader.ReadCurrentUser(includeFrameworks: true);
        var withoutFrameworks = AllUsersPackagesReader.ReadCurrentUser(includeFrameworks: false);

        Assert.NotEmpty(withFrameworks);
        Assert.NotEmpty(withoutFrameworks);
        Assert.True(withFrameworks.Count >= withoutFrameworks.Count);
        Assert.All(withoutFrameworks, p =>
        {
            Assert.False(p.IsFramework);
            Assert.False(string.IsNullOrWhiteSpace(p.Name));
            Assert.False(string.IsNullOrWhiteSpace(p.PackageFullName));
            Assert.False(string.IsNullOrWhiteSpace(p.Version));
            Assert.True(p.InstalledForUsers >= 1);
        });
    }
}
