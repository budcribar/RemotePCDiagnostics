using System.Net;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests.Network;

/// <summary>The Ethernet port pane on the Interactive tests page.</summary>
public class EthernetPortPageTests : BunitContext
{
    private sealed class PlugIo : IEthernetPortIo
    {
        private long _in, _out;
        public EthernetLink? Read(string adapter) =>
            new(true, 100_000_000, IPAddress.Parse("169.254.3.4"), IPAddress.Parse("255.255.0.0"), true, false, false, 10 + _in, 10 + _out);
        public int SendBroadcasts(IPAddress from, IPAddress mask, int count) { _in += count; _out += count; return count; }
        public bool IsOnlyRoute(string adapter) => true;
    }

    [Fact]
    public void Lists_the_wired_ports_and_runs_the_loopback_test()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        var module = new EthernetPortModule(new WmiNicHardwareSource(NicHardwareTests.Wmi(adapters: [NicHardwareTests.Nic(speed: 100_000_000),
            NicHardwareTests.Nic(name: "Wi-Fi", medium: 9)])), new PlugIo(), new NicHardwareTests.StubProbe(), delay: (_, _) => Task.CompletedTask);
        var diagnostics = new DiagnosticsService(store, [module]);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(new ChecksScreenState(diagnostics, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices(Remediation: new RemediationService(new SystemCommandRunner())));
        Services.GetRequiredService<NavigationManager>().NavigateTo("interactive?test=ethernet");
        var page = Render<InteractiveTestsPage>();

        page.WaitForAssertion(() => Assert.Single(page.FindAll("[data-testid='ethernet-port-select'] option")));
        Assert.Contains("Ethernet · Intel(R) Ethernet Connection", page.Find("[data-testid='ethernet-port-select'] option").TextContent);
        Assert.NotNull(page.Find("[data-testid='ethernet-session-warning']"));
        page.Set("[data-testid='ethernet-mode-select']", "loopback");
        page.Press("[data-testid='ethernet-start-btn']");

        page.WaitForAssertion(() => Assert.Equal(DiagnosticStatus.Ok, store.Get(ModuleSlugs.EthernetPort).Status));
        page.WaitForAssertion(() => Assert.Contains("100 sent, 100 went out, 100 came back", page.Find("[data-testid='ethernet-frames']").TextContent));
        Assert.StartsWith("Loopback passed on Ethernet at 100 Mbps", page.Find("[data-testid='ethernet-status']").TextContent.Trim());
    }

    [Fact]
    public async Task The_technicians_start_hands_control_to_the_pc_and_gets_it_back()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        JSInterop.Setup<string?>("rpdSession.handControlToLocal").SetResult("tech-1");
        var store = new ResultStore();
        var module = new EthernetPortModule(new WmiNicHardwareSource(NicHardwareTests.Wmi(adapters: [NicHardwareTests.Nic(speed: 100_000_000)])),
            new PlugIo(), new NicHardwareTests.StubProbe(), delay: (_, _) => Task.CompletedTask);
        var diagnostics = new DiagnosticsService(store, [module]);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(new ChecksScreenState(diagnostics, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Remote));
        Services.AddSingleton(new AppServices(Remediation: new RemediationService(new SystemCommandRunner())));
        Services.GetRequiredService<NavigationManager>().NavigateTo("interactive?test=ethernet");
        var page = Render<InteractiveTestsPage>();

        page.WaitForAssertion(() => Assert.Single(page.FindAll("[data-testid='ethernet-port-select'] option")));
        Assert.False(page.Find("[data-testid='ethernet-start-btn']").HasAttribute("disabled"));

        await page.InvokeAsync(() => page.Instance.OnControlStateChanged(new InteractiveTestsPage.RemoteControlInfo
        {
            IsRemoteDisplay = true,
            HasRemoteSession = true,
            TechnicianHasControl = true,
        }));

        var btn = page.Find("[data-testid='ethernet-start-btn']");
        Assert.False(btn.HasAttribute("disabled"));
        Assert.Contains("person at the PC", btn.GetAttribute("title"));

        page.Press("[data-testid='ethernet-start-btn']");
        page.WaitForAssertion(() => Assert.Contains(JSInterop.Invocations, i => i.Identifier == "rpdSession.giveControlTo" && Equals(i.Arguments[0], "tech-1")));
        Assert.Contains(JSInterop.Invocations, i => i.Identifier == "rpdSession.handControlToLocal");
        Assert.NotEqual(DiagnosticStatus.NotRun, store.Get(ModuleSlugs.EthernetPort).Status);
    }
}
