using System.Text.Json;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.DataSources;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Webcam;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

/// <summary>#293 on the Interactive tests page: the camera's own result shows, with formats, controls, the holder and the question.</summary>
public class WebcamPaneTests : BunitContext
{
    private const int W = 32, H = 18;

    private static byte[] Scene(int seed)
    {
        var rnd = new Random(seed);
        var b = new byte[W * H];
        for (var i = 0; i < b.Length; i++) b[i] = (byte)Math.Clamp(100 + i % W * 80 / W + rnd.Next(-4, 5), 0, 255);
        return b;
    }

    private sealed class Io(Func<WebcamCaptureRequest, Task<WebcamCaptureResult>> capture) : IWebcamIo
    {
        public IReadOnlyList<WebcamDevice> ListDevices() =>
            [new("cam1", "HP Wide Vision FHD Camera", WebcamBus.BuiltIn), new(WebcamDevice.InfraredPrefix + "g1", "HP IR Camera", WebcamBus.BuiltIn, WebcamKind.Infrared)];
        public bool IsCameraBlockedByPrivacy() => false;
        public Task<WebcamCaptureResult> CaptureAsync(WebcamCaptureRequest r, CancellationToken ct) => capture(r);
    }

    private static Task<WebcamCaptureResult> Vga(WebcamCaptureRequest r)
    {
        for (var i = 0; i < 90; i++) r.OnFrame(new WebcamFrame(W, H, Scene(i), TimeSpan.FromSeconds(i / 30.0)));
        return Task.FromResult(new WebcamCaptureResult(640, 480, 30, "YUY2")
        {
            PreviewShown = true,
            Formats = [new(640, 480, 30, "YUY2"), new(320, 240, 30, "YUY2")],
            Controls = [new("Focus", true, 0, 250, 5, 30, true, true), new("Exposure", true, -11, -2, 1, null, true, null, ReadFailed: true), new("Pan", false, 0, 0, 0, null, false, null)],
        });
    }

    private sealed class Registry : IRegistrySource
    {
        public Task<WmiQueryResult> ReadAsync(RegistryRead read, CancellationToken ct = default) =>
            Task.FromResult(new WmiQueryResult(read.Location, read.Describe(), read.Path.EndsWith("NonPackaged", StringComparison.Ordinal)
                ? [WmiRow.From(new Dictionary<string, object?> { [RegistryRead.KeyColumn] = @"C:#Zoom#Zoom.exe", ["LastUsedTimeStart"] = 9L, ["LastUsedTimeStop"] = 0L })]
                : []));
    }

    private (ResultStore Store, IRenderedComponent<InteractiveTestsPage> Page) Render(IWebcamIo io, bool agent = true)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, [new WebcamTestModule(io, registry: new Registry())]);
        diagnostics.RedetectAsync().GetAwaiter().GetResult();
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(new ChecksScreenState(diagnostics, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices(Remediation: new RemediationService(new SystemCommandRunner()),
            Elevation: agent ? null : new Bios.E2E.StubElevationContext(false, false)));
        Services.GetRequiredService<NavigationManager>().NavigateTo("interactive?test=webcam");
        return (store, Render<InteractiveTestsPage>());
    }

    /// <summary>
    /// Presses Start test and waits for its handler to finish. The page renders again when the run's task completes, after the result
    /// that shows the report, and that render gives every button a new event handler: a button found before it can't be clicked.
    /// </summary>
    private static Task StartAsync(IRenderedComponent<InteractiveTestsPage> page) =>
        page.PressAsync("[data-testid='webcam-start-btn']");

    private static JsonElement CamExport(IRenderedComponent<InteractiveTestsPage> page)
    {
        var json = page.Find("[data-testid='interactive-data']").GetAttribute("data-report")!;
        using var doc = JsonDocument.Parse(json);
        return doc.RootElement.GetProperty("tests").EnumerateArray().Single(t => t.GetProperty("id").GetString() == "webcam").Clone();
    }

    [Fact]
    public void The_webcam_row_is_called_by_the_modules_declared_name_as_on_the_qa_certificate()
    {
        var (_, page) = Render(new Io(Vga));
        var declared = RemotePCDiagnostics.Core.Localization.CoreText.ModuleName(ModuleSlugs.Webcam, new WebcamTestModule(new Io(Vga)).DisplayName);
        var row = page.Find("[data-testid='interactive-row-webcam']");
        Assert.Equal(declared, row.QuerySelector(".ct-row-name")!.TextContent.Trim());
        Assert.Equal($"Include {declared}", page.Find("[data-testid='interactive-check-webcam']").GetAttribute("aria-label"));
        Assert.Equal(declared, RemotePCDiagnostics.Core.Workflow.HardwareQaCertificate.Groups.SelectMany(g => g.Items).Single(i => i.Id == "webcam").Label);
    }

    [Fact]
    public async Task A_camera_run_shows_its_own_result_with_formats_controls_and_the_question()
    {
        var (store, page) = Render(new Io(Vga));
        await StartAsync(page);
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='webcam-table']")));

        // The run was per camera (the module's own result only lists cameras): the pane still shows the camera's report.
        Assert.IsType<InstanceResults>(store.Get(ModuleSlugs.Webcam).Payload);
        Assert.Equal("true", page.Find("[data-testid='webcam-class']").GetAttribute("data-below"));
        Assert.Contains("640×480", page.Find("[data-testid='webcam-status']").TextContent);
        Assert.Equal(["ok", "unreadable", "unsupported"], page.FindAll("[data-testid='webcam-control']").Select(r => r.GetAttribute("data-state")));
        Assert.Empty(page.FindAll("[data-testid='webcam-holders']"));
        Assert.Equal("FewerFormats", CamExport(page).GetProperty("measured").GetProperty("verdict").GetString());

        // The answer is the verdict: the page moves on to the next test, and the webcam row keeps the answer.
        page.Press("[data-testid='webcam-sees-no']");
        page.WaitForAssertion(() => Assert.Empty(page.FindAll("[data-testid='interactive-webcam-pane']")));
        page.Press("[data-testid='interactive-row-webcam']");
        page.WaitForAssertion(() => Assert.Equal("true", page.Find("[data-testid='webcam-sees-no']").GetAttribute("data-selected")));
        var own = store.InstancesOf(ModuleSlugs.Webcam).Single();
        Assert.Equal(DiagnosticStatus.Error, own.Status);
        Assert.Equal(WebcamVerdict.FewerFormats, Assert.IsType<WebcamReport>(own.Payload).Verdict);
        Assert.False(CamExport(page).GetProperty("personSawPicture").GetBoolean());

        // Pass camera keeps the person's verdict and moves on to the next test; back on the webcam, a later answer is added to the report
        // without changing it.
        page.Press("[data-testid='webcam-pass']");
        page.WaitForAssertion(() => Assert.Empty(page.FindAll("[data-testid='interactive-webcam-pane']")));
        page.Press("[data-testid='interactive-row-webcam']");
        page.Press("[data-testid='webcam-sees-yes']");
        page.WaitForAssertion(() => Assert.True(CamExport(page).GetProperty("personSawPicture").GetBoolean()));
        Assert.Equal("passed", CamExport(page).GetProperty("personOutcome").GetString());
        Assert.Equal(DiagnosticStatus.Ok, store.Get(ModuleSlugs.Webcam).Status);
    }

    [Fact]
    public async Task A_technicians_start_keeps_control_at_the_pc_until_do_you_see_yourself_is_answered()
    {
        var (_, page) = Render(new Io(Vga));
        JSInterop.Setup<string?>("rpdSession.handControlToLocal").SetResult("tech-1");
        await page.InvokeAsync(() => page.Instance.OnControlStateChanged(new InteractiveTestsPage.RemoteControlInfo { IsRemoteDisplay = true, HasRemoteSession = true, TechnicianHasControl = true }));
        await StartAsync(page);
        page.WaitForAssertion(() => page.Find("[data-testid='webcam-sees-yes']"));
        Assert.Contains(JSInterop.Invocations, i => i.Identifier == "rpdSession.handControlToLocal");
        Assert.DoesNotContain(JSInterop.Invocations, i => i.Identifier == "rpdSession.giveControlTo");

        page.Press("[data-testid='webcam-sees-yes']");
        page.WaitForAssertion(() => Assert.Contains(JSInterop.Invocations, i => i.Identifier == "rpdSession.giveControlTo" && Equals(i.Arguments[0], "tech-1")));
    }

    [Fact]
    public void A_camera_that_passed_does_not_hide_another_one_that_failed()
    {
        var (store, page) = Render(new Io(Vga));
        DiagnosticResult Of(string id, string label, DiagnosticStatus status) =>
            new(ModuleSlugs.Webcam, status, label, DateTimeOffset.Now) { InstanceKey = InstanceKeys.From(id), InstanceLabel = label };
        var ir = Of(WebcamDevice.InfraredPrefix + "g1", "HP IR Camera (IR, built-in)", DiagnosticStatus.Error);
        var color = Of("cam1", "HP Wide Vision FHD Camera (built-in)", DiagnosticStatus.Ok);
        void Save(DiagnosticStatus all, params DiagnosticResult[] each)
        {
            foreach (var r in each) store.Set(r);
            store.Set(new DiagnosticResult(ModuleSlugs.Webcam, all, "overall", DateTimeOffset.Now, new InstanceResults(each)));
        }

        Save(DiagnosticStatus.Error, ir, color);
        page.WaitForAssertion(() =>
        {
            Assert.Contains("chip-ok", page.Find("[data-testid='webcam-status-chip']").ClassName);
            Assert.DoesNotContain("chip-ok", page.Find("[data-testid='interactive-status-webcam']").ClassName); // the whole test, as on the dashboard
            Assert.Equal("Other cameras need attention: HP IR Camera (IR, built-in)", page.Find("[data-testid='webcam-others']").TextContent);
        });

        Save(DiagnosticStatus.Ok, ir with { Status = DiagnosticStatus.Ok }, color);
        page.WaitForAssertion(() =>
        {
            Assert.Empty(page.FindAll("[data-testid='webcam-others']"));
            Assert.Contains("chip-ok", page.Find("[data-testid='interactive-status-webcam']").ClassName);
        });
    }

    [Fact]
    public async Task Answering_no_on_an_instance_result_updates_the_module_summary_and_raises_Changed()
    {
        var (store, page) = Render(new Io(Vga));
        await StartAsync(page);
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='webcam-table']")));
        Assert.Equal(DiagnosticStatus.Warning, store.Get(ModuleSlugs.Webcam).Status);

        DiagnosticResult? changed = null;
        store.Changed += (_, r) => changed = r;

        // The answer is the verdict: the page moves on to the next test, and the webcam row keeps the answer.
        page.Press("[data-testid='webcam-sees-no']");
        page.WaitForAssertion(() => Assert.Empty(page.FindAll("[data-testid='interactive-webcam-pane']")));
        page.Press("[data-testid='interactive-row-webcam']");
        page.WaitForAssertion(() => Assert.Equal("true", page.Find("[data-testid='webcam-sees-no']").GetAttribute("data-selected")));

        Assert.NotNull(changed);
        Assert.Equal(ModuleSlugs.Webcam, changed.ModuleName);
        Assert.Equal(DiagnosticStatus.Error, changed.Status);
        var module = store.Get(ModuleSlugs.Webcam);
        Assert.Equal(DiagnosticStatus.Error, module.Status);
        var instances = Assert.IsType<InstanceResults>(module.Payload);
        var own = Assert.Single(instances.Results);
        Assert.Equal(DiagnosticStatus.Error, own.Status);
        Assert.False(Assert.IsType<WebcamReport>(own.Payload).PersonSawPicture);
    }

    [Fact]
    public async Task A_busy_camera_names_the_app_and_offers_Close_or_says_it_needs_the_Agent()
    {
        var (_, page) = Render(new Io(_ => throw new WebcamBusyException("in use")));
        await StartAsync(page);
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='webcam-holders']")));
        Assert.Equal("Zoom", page.Find("[data-testid='webcam-close-holder']").GetAttribute("data-process"));
        Assert.Contains("Zoom.exe", page.Find("[data-testid='webcam-status']").TextContent);
        Assert.Empty(page.FindAll("[data-testid='webcam-question']")); // no picture, no question
        var holder = CamExport(page).GetProperty("measured").GetProperty("holders")[0];
        Assert.True(holder.GetProperty("canClose").GetBoolean());

        page.Press("[data-testid='webcam-close-holder']");
        page.WaitForAssertion(() => Assert.Equal("EndProcessGroup", page.Find("[data-testid='remediation-confirm']").GetAttribute("data-action-kind")));
        Assert.Equal("Zoom", page.Find("[data-testid='remediation-confirm']").GetAttribute("data-action-target"));
    }

    [Fact]
    public async Task Without_the_Agent_the_holder_is_named_but_Close_is_marked_as_needing_it()
    {
        var (_, page) = Render(new Io(_ => throw new WebcamBusyException("in use")), agent: false);
        await StartAsync(page);
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='webcam-close-needs-agent']")));
        Assert.Empty(page.FindAll("[data-testid='webcam-close-holder']"));
    }

    [Fact]
    public void The_IR_camera_is_listed_as_its_own_camera()
    {
        var (_, page) = Render(new Io(Vga));
        var options = page.FindAll("[data-testid='webcam-device-select'] option").Select(o => o.TextContent.Trim()).ToList();
        Assert.Equal(["HP Wide Vision FHD Camera (built-in)", "HP IR Camera (IR, built-in)"], options);
    }

    [Fact]
    public async Task An_IR_camera_hides_the_Do_you_see_yourself_question()
    {
        var (store, page) = Render(new Io(Vga));
        page.Set("[data-testid='webcam-device-select']", WebcamDevice.InfraredPrefix + "g1");
        await StartAsync(page);
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='webcam-table']")));

        var own = store.InstancesOf(ModuleSlugs.Webcam).Single();
        Assert.Equal(WebcamKind.Infrared, Assert.IsType<WebcamReport>(own.Payload).Kind);
        Assert.Empty(page.FindAll("[data-testid='webcam-question']"));
    }

    [Fact]
    public async Task Without_a_camera_window_on_the_PC_nothing_is_asked_and_the_measured_result_stands()
    {
        // A PC that showed no live picture (e.g. Linux, no preview window): the person can't have seen themselves, so no question.
        var (store, page) = Render(new Io(async r => await Vga(r) with { PreviewShown = false }));
        await StartAsync(page);
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='webcam-table']")));

        var rep = Assert.IsType<WebcamReport>(store.InstancesOf(ModuleSlugs.Webcam).Single().Payload);
        Assert.False(rep.AsksPerson);
        Assert.Empty(page.FindAll("[data-testid='webcam-question']"));
    }

    [Fact]
    public void A_link_to_another_test_opens_it_while_the_page_is_open_already()
    {
        var (_, page) = Render(new Io(Vga));
        string? Pressed(string id) => page.Find($"[data-testid='interactive-row-{id}']").GetAttribute("aria-pressed");
        Assert.Equal("true", Pressed("webcam"));
        var nav = Services.GetRequiredService<NavigationManager>();
        nav.NavigateTo("interactive?test=keyboard");
        page.WaitForAssertion(() => Assert.Equal(("true", "false"), (Pressed("keyboard"), Pressed("webcam"))));

        page.Press("[data-testid='interactive-row-webcam']"); // picked by hand, then the same link again
        Assert.Equal("true", Pressed("webcam"));
        nav.NavigateTo("interactive?test=keyboard");
        page.WaitForAssertion(() => Assert.Equal("true", Pressed("keyboard")));
    }
}
