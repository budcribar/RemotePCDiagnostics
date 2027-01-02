using Microsoft.AspNetCore.Components;
using System.Text.Json;
using Bunit;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Display;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Shared;

namespace RemotePCDiagnostics.Tests;

/// <summary>The display test's color number check, every-monitor run and Screen off and on (#296).</summary>
public class DisplayColorCheckTests : BunitContext
{
    private static readonly ScreenInfo Laptop = new(@"\\.\DISPLAY1", "Screen 1: Built-in", true, 0, 0, 1920, 1200);
    private static readonly ScreenInfo Dell = new(@"\\.\DISPLAY2", "Screen 2: DELL U2720Q", false, 1920, 0, 3840, 2160);

    // ---- Core ----

    [Fact]
    public void New_numbers_are_three_different_two_digit_numbers()
    {
        for (var seed = 0; seed < 200; seed++)
        {
            var n = DisplayColorCheck.NewNumbers(new Random(seed));
            Assert.Equal(3, n.Count);
            Assert.All(n, x => Assert.InRange(x, 10, 99));
            Assert.Equal(3, n.Distinct().Count());
        }
    }

    [Theory]
    [InlineData("42", 42)]
    [InlineData(" 4 2 ", 42)]
    [InlineData("07", 7)]
    [InlineData("", null)]
    [InlineData("   ", null)]
    [InlineData(null, null)]
    [InlineData("4a", null)]
    [InlineData("-5", null)]
    [InlineData("1234567", null)]
    public void Answers_are_digits_only(string? typed, int? expected) => Assert.Equal(expected, DisplayColorCheck.ParseAnswer(typed));

    [Fact]
    public void A_wrong_or_empty_number_fails_only_that_channel()
    {
        var answers = DisplayColorCheck.Grade([12, 34, 56], ["12", "", "65"]);
        var screen = new DisplayScreenResult("s", "Screen 1", Answers: answers);
        Assert.Equal(ColorCheckState.Failed, screen.ColorCheck);
        Assert.Equal([ColorChannel.Green, ColorChannel.Blue], screen.FailedChannels);
        Assert.Equal("Green and blue channels failed on Screen 1", DisplayColorCheck.Summary(screen));
        Assert.Equal("Color channels OK on Screen 1",
            DisplayColorCheck.Summary(screen with { Answers = DisplayColorCheck.Grade([12, 34, 56], ["12", "34", "56"]) }));
        Assert.Equal("red, green and blue", DisplayColorCheck.Names(DisplayColorCheck.Channels));
    }

    [Fact]
    public void A_failed_channel_or_a_dark_screen_fails_whatever_was_pressed()
    {
        var failed = new DisplayScreenResult("s", "S", Answers: DisplayColorCheck.Grade([12, 34, 56], ["12", "34", "5"]));
        var passed = failed with { Answers = DisplayColorCheck.Grade([12, 34, 56], ["12", "34", "56"]) };
        Assert.Equal(PhysicalCheckOutcome.Failed, DisplayColorCheck.Effective(PhysicalCheckOutcome.Passed, [passed, failed], BlankScreenOutcome.Returned));
        Assert.Equal(PhysicalCheckOutcome.Failed, DisplayColorCheck.Effective(PhysicalCheckOutcome.PassedWithNote, [passed], BlankScreenOutcome.DidNotReturn));
        Assert.Equal(PhysicalCheckOutcome.PassedWithNote, DisplayColorCheck.Effective(PhysicalCheckOutcome.PassedWithNote, [passed], BlankScreenOutcome.NotSupported));
        Assert.Equal(PhysicalCheckOutcome.NotRun, DisplayColorCheck.Effective(PhysicalCheckOutcome.NotRun, [failed], BlankScreenOutcome.NotRun));
    }

    [Fact]
    public void Export_hides_the_numbers_until_answered_and_names_each_screen()
    {
        var waiting = new DisplayScreenResult(Dell.Id, Dell.Name, false, 3840, 2160, 6, ShownNumbers: [12, 34, 56]);
        var answered = new DisplayScreenResult(Laptop.Id, Laptop.Name, true, 1920, 1200, 6, [21, 43, 65], DisplayColorCheck.Grade([21, 43, 65], ["21", "", "65"]));
        var bench = new PhysicalBenchQaSnapshot(SolidColorsInspected: 6, DisplayScreens: [answered, waiting], BlankScreen: BlankScreenOutcome.Returned);
        var page = new InteractiveExport.PageState("display", ["display"], false, false, false, false);
        var notRun = new InteractiveExport.ModuleState(new DiagnosticResult("Webcam", DiagnosticStatus.NotRun, "", DateTimeOffset.UnixEpoch), false);

        var json = InteractiveExport.ToJson(page, bench, notRun, notRun, notRun);
        using var doc = JsonDocument.Parse(json);
        var display = doc.RootElement.GetProperty("tests").EnumerateArray().Single(t => t.GetProperty("id").GetString() == "display");
        Assert.Equal("waiting-for-person", display.GetProperty("state").GetString());
        var measured = display.GetProperty("measured");
        Assert.Equal("failed", measured.GetProperty("colorChannels").GetString());
        Assert.Equal("returned", measured.GetProperty("blankScreen").GetString());
        var screens = measured.GetProperty("screens").EnumerateArray().ToList();
        Assert.Equal(2, screens.Count);
        Assert.Equal("Screen 1: Built-in", screens[0].GetProperty("name").GetString());
        Assert.Equal("failed", screens[0].GetProperty("colorCheck").GetString());
        Assert.Equal(["green"], screens[0].GetProperty("failedChannels").EnumerateArray().Select(x => x.GetString()));
        var green = screens[0].GetProperty("answers").EnumerateArray().Single(a => a.GetProperty("channel").GetString() == "green");
        Assert.Equal(43, green.GetProperty("shown").GetInt32());
        Assert.False(green.TryGetProperty("entered", out _));
        Assert.Equal("waiting-for-answers", screens[1].GetProperty("colorCheck").GetString());
        Assert.False(screens[1].TryGetProperty("answers", out _));
        // The numbers on screen while the person types are never in the export.
        Assert.DoesNotContain("12", screens[1].GetRawText());
        Assert.DoesNotContain("56", screens[1].GetRawText());
    }

    [Fact]
    public void Certificate_names_the_failed_channel_and_screen()
    {
        var failed = new DisplayScreenResult(Dell.Id, Dell.Name, Answers: DisplayColorCheck.Grade([12, 34, 56], ["", "34", "56"]));
        var passed = new DisplayScreenResult(Laptop.Id, Laptop.Name, true, Answers: DisplayColorCheck.Grade([12, 34, 56], ["12", "34", "56"]));
        var qa = new PhysicalBenchQaSnapshot(DisplayOutcome: PhysicalCheckOutcome.Failed, SolidColorsInspected: 6, DisplayScreens: [passed, failed],
            BlankScreen: BlankScreenOutcome.Returned);
        var item = HardwareQaCertificate.Capture(new ResultStore(), "PC", physicalQa: qa).Items.Single(i => i.Id == "display");
        Assert.Equal(DiagnosticStatus.Error, item.Status);
        Assert.Contains("Red channel failed on Screen 2: DELL U2720Q", item.Summary);
        Assert.Contains("Color channels OK on 1 screen", item.Summary);
        Assert.Contains("Picture came back after screen off", item.Summary);
    }

    // ---- The pane and overlay ----

    private sealed class FakeScreens(params ScreenInfo[] screens) : IScreenControl
    {
        public string? BlankResult { get; set; }
        public int Blanks { get; private set; }
        public Func<TimeSpan, CancellationToken, Task<string?>>? OnBlankAsync { get; set; }
        public IReadOnlyList<ScreenInfo> ListScreens() => screens;
        public Task<string?> BlankScreensAsync(TimeSpan off, CancellationToken ct = default)
        {
            Blanks++;
            return OnBlankAsync is not null ? OnBlankAsync(off, ct) : Task.FromResult(BlankResult);
        }
    }

    private sealed class RecordingFullscreen : IFullscreenService
    {
        public List<(bool Enable, string? Screen)> Calls { get; } = [];
        public event Action<bool>? FullscreenChanged;
        public bool IsFullscreen { get; private set; }
        public string? ScreenId { get; private set; }
        public void RequestFullscreen(bool enable) => RequestFullscreen(enable, null);
        public void RequestFullscreen(bool enable, string? screenId)
        {
            Calls.Add((enable, screenId));
            IsFullscreen = enable;
            ScreenId = screenId;
            FullscreenChanged?.Invoke(enable);
        }
    }

    private (IRenderedComponent<PhysicalBenchQaCard> Card, PhysicalBenchQaService Qa, RecordingFullscreen Full) RenderCard(FakeScreens screens)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var qa = new PhysicalBenchQaService();
        var full = new RecordingFullscreen();
        Services.AddSingleton(new AppServices(PhysicalQa: qa, Fullscreen: full, Screens: screens));
        var card = Render<PhysicalBenchQaCard>(p => p
            .Add(c => c.Service, qa)
            .Add(c => c.FilterSection, "display")
            .Add(c => c.CardShell, false));
        // The buttons' fade before each color change has its own test; the rest step through the colors at once.
        card.Instance.HudFadeOut = TimeSpan.Zero;
        return (card, qa, full);
    }

    /// <summary>Steps through every color with Next, then opens the numbers with Color numbers (only offered on the last color).</summary>
    private static void ToNumbers(IRenderedComponent<PhysicalBenchQaCard> card)
    {
        while (card.FindAll("[data-testid='display-overlay-numbers']").Count == 0)
            card.Press("[data-testid='display-overlay-next']");
        card.Press("[data-testid='display-overlay-numbers']");
    }

    [Fact]
    public void Color_numbers_is_offered_only_on_the_last_color()
    {
        var (card, _, _) = RenderCard(new FakeScreens(Laptop));
        card.Press("[data-testid='display-test-launch']");
        var nexts = 0;
        while (card.FindAll("[data-testid='display-overlay-numbers']").Count == 0)
        {
            Assert.Equal("patterns", card.Find("[data-testid='display-test-overlay']").GetAttribute("data-step"));
            card.Press("[data-testid='display-overlay-next']");
            nexts++;
        }
        Assert.Equal(5, nexts); // six colors: Next on the first five, Color numbers on the last
        Assert.Equal("Gray", card.Find("[data-testid='display-overlay-pattern']").TextContent);
        Assert.Empty(card.FindAll("[data-testid='display-overlay-next']"));
        card.Press("[data-testid='display-overlay-prev']");
        Assert.Empty(card.FindAll("[data-testid='display-overlay-numbers']"));
    }

    [Fact]
    public void Two_digits_move_focus_to_the_next_box_then_to_Check_numbers()
    {
        var (card, _, _) = RenderCard(new FakeScreens(Laptop));
        card.Press("[data-testid='display-test-launch']");
        ToNumbers(card);
        // The component's own element references, so each focus call can be matched to the box it moved to.
        var flags = System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance;
        var boxes = (ElementReference[])typeof(PhysicalBenchQaCard).GetField("_answerRefs", flags)!.GetValue(card.Instance)!;
        string Id(string testId) => testId == "display-numbers-submit"
            ? ((ElementReference)typeof(PhysicalBenchQaCard).GetField("_submitRef", flags)!.GetValue(card.Instance)!).Id
            : boxes[int.Parse(testId["display-answer-".Length..])].Id;
        void Expect(string testId) => card.WaitForAssertion(() =>
            Assert.Equal(Id(testId), ((ElementReference)JSInterop.Invocations.Last(i => i.Identifier == "Blazor._internal.domWrapper.focus").Arguments[0]!).Id));
        Expect("display-answer-0");
        card.TypeInto("[data-testid='display-answer-0']", "4");
        card.TypeInto("[data-testid='display-answer-0']", "42");
        Expect("display-answer-1");
        card.TypeInto("[data-testid='display-answer-1']", "17");
        Expect("display-answer-2");
        card.TypeInto("[data-testid='display-answer-2']", "88");
        Expect("display-numbers-submit");
    }

    /// <summary>Steps through every pattern on the current screen, then types the numbers (wrong for <paramref name="wrong"/>).</summary>
    private static void PassScreen(IRenderedComponent<PhysicalBenchQaCard> card, string? wrong = null)
    {
        ToNumbers(card);
        Assert.Equal("numbers", card.Find("[data-testid='display-test-overlay']").GetAttribute("data-step"));
        // Read each number by its position, as the person would.
        var numbers = card.FindAll(".display-qa-number").ToList();
        for (var pos = 0; pos < 3; pos++)
        {
            var channel = numbers[pos].GetAttribute("data-testid")!["display-number-".Length..];
            var value = channel == wrong ? "" : numbers[pos].TextContent.Trim();
            card.TypeInto($"[data-testid='display-answer-{pos}']", value);
        }
        // All three right checks itself; a wrong one waits for Check numbers.
        if (wrong is not null) card.Press("[data-testid='display-numbers-submit']");
    }

    [Fact]
    public async Task Next_fades_the_buttons_out_before_the_next_color()
    {
        var (card, _, _) = RenderCard(new FakeScreens(Laptop));
        card.Instance.HudFadeOut = TimeSpan.FromMilliseconds(300);
        card.Press("[data-testid='display-test-launch']");
        var overlay = () => card.Find("[data-testid='display-test-overlay']");
        var hud = () => card.Find(".display-qa-hud");
        var black = overlay().GetAttribute("style");

        var next = card.PressAsync("[data-testid='display-overlay-next']");
        // Still black while the buttons fade, and another press during the fade doesn't skip a color.
        Assert.Contains("display-qa-hud-hidden", hud().ClassName);
        Assert.Equal(black, overlay().GetAttribute("style"));
        Assert.Equal("Black", card.Find("[data-testid='display-overlay-pattern']").TextContent);
        await card.PressAsync("[data-testid='display-overlay-next']");
        await next;

        card.WaitForAssertion(() => Assert.Equal("White", card.Find("[data-testid='display-overlay-pattern']").TextContent));
        Assert.Contains("#FFFFFF", overlay().GetAttribute("style"));
    }

    [Fact]
    public void Exit_during_the_fade_does_not_change_the_color_afterwards()
    {
        var (card, qa, _) = RenderCard(new FakeScreens(Laptop));
        card.Instance.HudFadeOut = TimeSpan.FromMilliseconds(200);
        card.Press("[data-testid='display-test-launch']");
        _ = card.PressAsync("[data-testid='display-overlay-next']");
        card.Press("[data-testid='display-overlay-exit']");
        Thread.Sleep(400);
        Assert.Empty(card.FindAll("[data-testid='display-test-overlay']"));
        Assert.Equal(1, qa.Current.SolidColorsInspected);
    }

    [Fact]
    public void Right_numbers_close_overlay_without_auto_passing_and_a_wrong_one_waits()
    {
        var (card, qa, _) = RenderCard(new FakeScreens(Laptop));
        card.Press("[data-testid='display-test-launch']");
        ToNumbers(card);
        Assert.Contains(JSInterop.Invocations, i => i.Identifier == "rpdFocusInput");
        var numbers = card.FindAll(".display-qa-number").Select(n => n.TextContent.Trim()).ToList();
        var wrong = numbers[2] == "10" ? "11" : "10";
        card.TypeInto("[data-testid='display-answer-0']", numbers[0]);
        card.TypeInto("[data-testid='display-answer-1']", numbers[1]);
        card.TypeInto("[data-testid='display-answer-2']", wrong);
        // A typo waits for the person: the screen stays up so it can be fixed.
        Assert.Equal("numbers", card.Find("[data-testid='display-test-overlay']").GetAttribute("data-step"));
        Assert.Equal(PhysicalCheckOutcome.NotRun, qa.Current.DisplayOutcome);

        card.TypeInto("[data-testid='display-answer-2']", numbers[2]);
        Assert.Empty(card.FindAll("[data-testid='display-test-overlay']"));
        Assert.Equal(ColorCheckState.Passed, qa.Current.DisplayScreens![0].ColorCheck);
        // User must still click Pass or Fail (in case of dead pixels or other screen defects).
        Assert.Equal(PhysicalCheckOutcome.NotRun, qa.Current.DisplayOutcome);

        card.Press("[data-testid='display-fail']");
        Assert.Equal(PhysicalCheckOutcome.Failed, qa.Current.DisplayOutcome);
    }

    [Fact]
    public void A_failed_retest_overrules_an_earlier_pass_and_a_good_one_keeps_it()
    {
        var (card, qa, _) = RenderCard(new FakeScreens(Laptop));
        card.Press("[data-testid='display-test-launch']");
        PassScreen(card);
        card.Press("[data-testid='display-pass']");

        card.Press("[data-testid='display-screen-test']");
        PassScreen(card);
        Assert.Equal(PhysicalCheckOutcome.Passed, qa.Current.DisplayOutcome);

        card.Press("[data-testid='display-screen-test']");
        PassScreen(card, wrong: "red");
        Assert.Equal(ColorCheckState.Failed, qa.Current.DisplayScreens![0].ColorCheck);
        Assert.Equal(PhysicalCheckOutcome.Failed, qa.Current.DisplayOutcome);
    }

    [Fact]
    public void Launch_runs_on_every_screen_in_turn_then_waits_for_person_verdict()
    {
        var (card, qa, full) = RenderCard(new FakeScreens(Laptop, Dell));
        Assert.Equal(2, card.FindAll("[data-testid='display-screen-row']").Count);

        card.Press("[data-testid='display-test-launch']");
        Assert.Equal(Laptop.Id, card.Find("[data-testid='display-test-overlay']").GetAttribute("data-screen-id"));
        PassScreen(card);
        Assert.Equal(Dell.Id, card.Find("[data-testid='display-test-overlay']").GetAttribute("data-screen-id"));
        Assert.Equal("patterns", card.Find("[data-testid='display-test-overlay']").GetAttribute("data-step"));
        PassScreen(card);

        Assert.Empty(card.FindAll("[data-testid='display-test-overlay']"));
        Assert.Equal([(true, Laptop.Id), (true, Dell.Id), (false, null)], full.Calls);
        Assert.Equal(PhysicalCheckOutcome.NotRun, qa.Current.DisplayOutcome);
        Assert.All(qa.Current.DisplayScreens!, s => Assert.Equal(ColorCheckState.Passed, s.ColorCheck));
        Assert.All(card.FindAll("[data-testid='display-screen-color']"), c => Assert.Equal("Colors OK", c.TextContent.Trim()));

        card.Press("[data-testid='display-pass']");
        Assert.Equal(PhysicalCheckOutcome.Passed, qa.Current.DisplayOutcome);
    }

    [Fact]
    public void A_missing_number_fails_that_channel_and_Pass_cannot_override_it()
    {
        var (card, qa, _) = RenderCard(new FakeScreens(Laptop, Dell));
        card.FindAll("[data-testid='display-screen-test']")[1].Click();
        PassScreen(card, wrong: "blue");

        Assert.Equal(PhysicalCheckOutcome.NotRun, qa.Current.DisplayOutcome);
        var dell = Assert.Single(qa.Current.DisplayScreens!);
        Assert.Equal(Dell.Id, dell.ScreenId);
        Assert.Equal([ColorChannel.Blue], dell.FailedChannels);
        Assert.Equal("Blue failed", card.FindAll("[data-testid='display-screen-color']")[1].TextContent.Trim());

        card.Press("[data-testid='display-pass']");
        Assert.Equal(PhysicalCheckOutcome.Failed, qa.Current.DisplayOutcome);

        // Start (every screen) is the only way to start over: the earlier failure is gone and every screen is tested again.
        card.Press("[data-testid='display-test-launch']");
        Assert.Equal(PhysicalCheckOutcome.NotRun, qa.Current.DisplayOutcome);
        Assert.All(qa.Current.DisplayScreens ?? [], r => Assert.Empty(r.FailedChannels));
        card.Press("[data-testid='display-overlay-exit']");
    }

    [Fact]
    public void Exit_during_the_numbers_leaves_that_screen_not_checked()
    {
        var (card, qa, full) = RenderCard(new FakeScreens(Laptop));
        card.Press("[data-testid='display-test-launch']");
        ToNumbers(card);
        Assert.Equal(ColorCheckState.WaitingForAnswers, qa.Current.DisplayScreens![0].ColorCheck);
        card.Press("[data-testid='display-overlay-exit']");
        Assert.Equal(ColorCheckState.NotRun, qa.Current.DisplayScreens![0].ColorCheck);
        Assert.Equal(PhysicalCheckOutcome.NotRun, qa.Current.DisplayOutcome);
        Assert.Equal((false, null), full.Calls[^1]);
    }

    [Fact]
    public void Without_a_screen_list_the_test_uses_this_screen()
    {
        var (card, qa, full) = RenderCard(new FakeScreens());
        Assert.Equal("This screen", card.Find(".display-screen-name strong").TextContent.Trim());
        card.Press("[data-testid='display-test-launch']");
        PassScreen(card);
        Assert.Equal((true, null), full.Calls[0]);
        Assert.Equal(ColorCheckState.Passed, qa.Current.DisplayScreens![0].ColorCheck);
        Assert.Equal(PhysicalCheckOutcome.NotRun, qa.Current.DisplayOutcome);
    }

    [Fact]
    public void Screen_off_and_on_asks_the_person_and_a_dark_screen_fails_the_test()
    {
        var screens = new FakeScreens(Laptop);
        var (card, qa, _) = RenderCard(screens);
        card.Press("[data-testid='display-pass']");
        Assert.Equal(PhysicalCheckOutcome.Passed, qa.Current.DisplayOutcome);

        card.Press("[data-testid='display-blank-run']");
        Assert.Equal(1, screens.Blanks);
        card.Press("[data-testid='display-blank-no']");
        Assert.Equal(BlankScreenOutcome.DidNotReturn, qa.Current.BlankScreen);
        Assert.Equal(PhysicalCheckOutcome.Failed, qa.Current.DisplayOutcome);
        Assert.Equal("Stayed dark", card.Find("[data-testid='display-blank-status']").TextContent.Trim());
    }

    [Fact]
    public void Screen_off_and_on_that_cannot_run_is_not_supported_with_the_reason()
    {
        var (card, qa, _) = RenderCard(new FakeScreens(Laptop) { BlankResult = "Windows refused to turn the screens off (error 5)." });
        card.Press("[data-testid='display-blank-run']");
        Assert.Equal(BlankScreenOutcome.NotSupported, qa.Current.BlankScreen);
        Assert.Contains("error 5", card.Find("[data-testid='display-blank']").TextContent);
        Assert.Empty(card.FindAll("[data-testid='display-blank-yes']"));
    }

    [Fact]
    public void Dispose_during_numbers_clears_waiting_for_answers()
    {
        var (card, qa, full) = RenderCard(new FakeScreens(Laptop));
        card.Press("[data-testid='display-test-launch']");
        ToNumbers(card);
        Assert.Equal(ColorCheckState.WaitingForAnswers, qa.Current.DisplayScreens![0].ColorCheck);

        card.Instance.Dispose();

        Assert.Equal(ColorCheckState.NotRun, qa.Current.DisplayScreens![0].ColorCheck);
        Assert.Equal((false, null), full.Calls[^1]);
    }

    [Fact]
    public async Task Dispose_cancels_in_flight_blank_screens()
    {
        var blankStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var blankCancelled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var screens = new FakeScreens(Laptop)
        {
            OnBlankAsync = async (_, ct) =>
            {
                blankStarted.TrySetResult();
                try { await Task.Delay(Timeout.InfiniteTimeSpan, ct); }
                catch (OperationCanceledException)
                {
                    blankCancelled.TrySetResult();
                    throw;
                }
                return null;
            },
        };
        var (card, qa, _) = RenderCard(screens);

        var clickTask = card.PressAsync("[data-testid='display-blank-run']");
        await blankStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));

        card.Instance.Dispose();

        await blankCancelled.Task.WaitAsync(TimeSpan.FromSeconds(5));
        await clickTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(BlankScreenOutcome.NotRun, qa.Current.BlankScreen);
    }

    [Fact]
    public void Escape_during_patterns_preserves_prior_failed_verdict()
    {
        var (card, qa, _) = RenderCard(new FakeScreens(Laptop));
        card.Press("[data-testid='display-test-launch']");
        PassScreen(card, wrong: "red");
        Assert.Equal(ColorCheckState.Failed, qa.Current.DisplayScreens![0].ColorCheck);
        card.Press("[data-testid='display-fail']");
        Assert.Equal(PhysicalCheckOutcome.Failed, qa.Current.DisplayOutcome);

        card.Press("[data-testid='display-screen-test']");
        Assert.Equal("patterns", card.Find("[data-testid='display-test-overlay']").GetAttribute("data-step"));
        card.Find("[data-testid='display-test-overlay']").KeyDown(new KeyboardEventArgs { Key = "Escape" });

        Assert.Empty(card.FindAll("[data-testid='display-test-overlay']"));
        Assert.Equal(ColorCheckState.Failed, qa.Current.DisplayScreens![0].ColorCheck);
        Assert.Equal([ColorChannel.Red], qa.Current.DisplayScreens![0].FailedChannels);
        Assert.Equal(PhysicalCheckOutcome.Failed, qa.Current.DisplayOutcome);
    }

    [Fact]
    public void Passing_all_monitors_color_checks_still_waits_for_person_verdict()
    {
        var (card, qa, _) = RenderCard(new FakeScreens(Laptop, Dell));
        card.FindAll("[data-testid='display-screen-test']")[0].Click();
        PassScreen(card);

        Assert.Equal(ColorCheckState.Passed, qa.Current.DisplayScreens!.Single(s => s.ScreenId == Laptop.Id).ColorCheck);
        Assert.Equal(PhysicalCheckOutcome.NotRun, qa.Current.DisplayOutcome);

        card.FindAll("[data-testid='display-screen-test']")[1].Click();
        PassScreen(card);

        Assert.Equal(PhysicalCheckOutcome.NotRun, qa.Current.DisplayOutcome);
        Assert.All(qa.Current.DisplayScreens!, s => Assert.Equal(ColorCheckState.Passed, s.ColorCheck));
    }
}
