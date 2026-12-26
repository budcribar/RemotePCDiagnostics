using System.Text.Json;
using Bunit;
using Microsoft.AspNetCore.Components;
using Microsoft.AspNetCore.Components.Web;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Input;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

/// <summary>A hand-driven clock for the pointer test's timeouts and input windows.</summary>
internal sealed class ManualClock(DateTimeOffset start) : TimeProvider
{
    public DateTimeOffset Now { get; set; } = start;
    public override DateTimeOffset GetUtcNow() => Now;
    public void Advance(TimeSpan by) => Now += by;
}

/// <summary>A stand-in for Windows raw input: the test says what the hardware did.</summary>
internal sealed class FakePhysicalInput(params PointerDevice[] devices) : IPhysicalInputMonitor
{
    public string? UnavailableReason { get; set; }
    public int Leases { get; private set; }
    public int OsKeyLeases { get; private set; }
    private Action<string, bool>? _osKeyCallback;
    public IReadOnlyList<PointerDevice> PointerDevices() => devices;
    public event Action<PhysicalInputEvent>? Input;
    public IDisposable Listen()
    {
        Leases++;
        return new Lease(this);
    }
    public IDisposable SuppressOsKeys(Action<string, bool> onKey)
    {
        OsKeyLeases++;
        _osKeyCallback = onKey;
        return new OsKeyLease(this, onKey);
    }
    public void SendOsKey(string code, bool isDown) => _osKeyCallback?.Invoke(code, isDown);
    public void Send(PhysicalInputEvent e) => Input?.Invoke(e);
    private sealed class Lease(FakePhysicalInput owner) : IDisposable
    {
        public void Dispose() => owner.Leases--;
    }
    private sealed class OsKeyLease(FakePhysicalInput owner, Action<string, bool> cb) : IDisposable
    {
        private bool _disposed;
        public void Dispose()
        {
            if (_disposed) return;
            _disposed = true;
            owner.OsKeyLeases--;
            if (owner._osKeyCallback == cb) owner._osKeyCallback = null;
        }
    }
}

public class PointerTestTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 27, 21, 0, 0, TimeSpan.Zero);
    private static readonly PointerDevice Mouse = new("USB\\VID_046D&PID_C52B\\1", "Logitech USB Receiver", PointerDeviceKind.Mouse);
    private static readonly PointerDevice Pad = new("ACPI\\ELAN0001\\1", "ELAN touchpad", PointerDeviceKind.Touchpad, PrecisionTouchpad: true);
    private static readonly PointerDevice Screen = new("HID\\WACOM\\1", "Wacom touch", PointerDeviceKind.Touchscreen);

    private static (PointerTestService Test, FakePhysicalInput Hw, ManualClock Clock) New(params PointerDevice[] devices)
    {
        var clock = new ManualClock(T0);
        var hw = new FakePhysicalInput(devices.Length == 0 ? [Mouse] : devices);
        return (new PointerTestService(hw, clock, TimeSpan.Zero), hw, clock);
    }

    private static PhysicalInputEvent Hw(ManualClock c, PhysicalInputKind kind, PointerDevice d, PointerButton? button = null, int value = 0) =>
        new(c.Now, kind, d.Id, d.Kind, false, button, value);

    private static async Task DoubleClick(PointerTestService t, FakePhysicalInput hw, ManualClock c, PointerButton b, PointerDevice d)
    {
        for (var i = 0; i < 2; i++)
        {
            hw.Send(Hw(c, PhysicalInputKind.ButtonDown, d, b));
            await t.ButtonDownAsync(b);
            c.Advance(TimeSpan.FromMilliseconds(120));
        }
    }

    [Fact]
    public async Task A_mouse_passes_when_every_step_is_done_on_the_hardware()
    {
        var (t, hw, c) = New();
        t.Start(Mouse);
        Assert.Equal([PointerStep.Move, PointerStep.Buttons, PointerStep.Scroll, PointerStep.Drag], t.Current.Steps.Select(s => s.Step));
        Assert.Equal(1, hw.Leases);

        for (var corner = 0; corner < 4; corner++)
        {
            hw.Send(Hw(c, PhysicalInputKind.Move, Mouse));
            await t.CornerAsync(corner);
        }
        Assert.Equal(PointerStep.Buttons, t.Current.Current);

        await DoubleClick(t, hw, c, PointerButton.Left, Mouse);
        await DoubleClick(t, hw, c, PointerButton.Right, Mouse);
        await DoubleClick(t, hw, c, PointerButton.Middle, Mouse);
        Assert.Equal(PointerStep.Scroll, t.Current.Current);

        for (var i = 0; i < 3; i++)
        {
            hw.Send(Hw(c, PhysicalInputKind.Wheel, Mouse, value: 1));
            await t.ScrollAsync(0, -100);
            hw.Send(Hw(c, PhysicalInputKind.Wheel, Mouse, value: -1));
            await t.ScrollAsync(0, 100);
        }
        Assert.Equal(6, t.Current.WheelTicks);
        Assert.Equal(PointerStep.Drag, t.Current.Current);

        foreach (var b in new[] { PointerButton.Left, PointerButton.Right })
        {
            hw.Send(Hw(c, PhysicalInputKind.ButtonDown, Mouse, b));
            await t.ButtonDownAsync(b);
            hw.Send(Hw(c, PhysicalInputKind.Move, Mouse));
            await t.DropAsync(b, b);
        }

        // The finished Drag step stays up a moment (both targets green) before the test ends; Skip then doesn't undo the pass.
        Assert.Equal(PointerStep.Drag, t.Current.Current);
        Assert.Equal(PointerStepState.Passed, t.Current.StateOf(PointerStep.Drag));
        Assert.Equal(PointerTestVerdict.Running, t.Current.Verdict);
        c.Advance(TimeSpan.FromSeconds(1));
        t.Tick();
        Assert.Equal(PointerStep.Drag, t.Current.Current);
        c.Advance(PointerTestService.HoldAfterPass);
        t.Tick();

        var done = t.Current;
        Assert.Equal(PointerTestVerdict.Passed, done.Verdict);
        Assert.All(done.Steps, s => Assert.Equal(PointerStepState.Passed, s.State));
        Assert.Equal(0, done.IgnoredInputs);
        Assert.True(done.InputVerified);
        Assert.Equal(0, hw.Leases);
    }

    [Fact]
    public async Task Clicks_and_moves_with_no_hardware_input_behind_them_do_not_count()
    {
        // A remote technician's browser input reaches the page but never Windows.
        var (t, hw, c) = New();
        t.Start(Mouse);
        for (var corner = 0; corner < 4; corner++) await t.CornerAsync(corner);
        Assert.Equal(0, t.Current.CornerCount);
        Assert.Equal(4, t.Current.IgnoredInputs);

        // Injected input (SendInput, Remote Desktop) doesn't count either.
        hw.Send(new PhysicalInputEvent(c.Now, PhysicalInputKind.Move, Injected: true));
        hw.Send(new PhysicalInputEvent(c.Now, PhysicalInputKind.ButtonDown, Injected: true, Button: PointerButton.Left));
        await t.CornerAsync(0);
        Assert.Equal(0, t.Current.CornerCount);
        Assert.Equal(1, t.Current.InjectedInputs);
        Assert.Equal(PointerStep.Move, t.Current.Current);
    }

    [Fact]
    public async Task Only_the_chosen_device_counts_and_one_press_backs_one_click()
    {
        var other = new PointerDevice("USB\\OTHER", "Other mouse", PointerDeviceKind.Mouse);
        var (t, hw, c) = New(Mouse, other);
        t.Start(Mouse);
        hw.Send(Hw(c, PhysicalInputKind.Move, other));
        await t.CornerAsync(0);
        Assert.Equal(0, t.Current.CornerCount);

        t.Skip();
        Assert.Equal(PointerStep.Buttons, t.Current.Current);
        // One hardware click can't stand for both clicks of a double-click.
        hw.Send(Hw(c, PhysicalInputKind.ButtonDown, Mouse, PointerButton.Left));
        await t.ButtonDownAsync(PointerButton.Left);
        await t.ButtonDownAsync(PointerButton.Left);
        Assert.False(t.Current.LeftDoubleClick);
        // Nor can a press of another button.
        hw.Send(Hw(c, PhysicalInputKind.ButtonDown, Mouse, PointerButton.Right));
        await t.ButtonDownAsync(PointerButton.Left);
        Assert.False(t.Current.LeftDoubleClick);
    }

    [Fact]
    public async Task Input_from_another_device_is_reported_so_the_person_can_switch_to_it()
    {
        var (t, hw, c) = New(Mouse, Pad);
        t.Start(Mouse);
        for (var i = 0; i < 5; i++) hw.Send(Hw(c, PhysicalInputKind.Move, Pad));
        await t.CornerAsync(0);
        t.Tick();
        Assert.Equal(0, t.Current.CornerCount);
        Assert.Equal(Pad, t.Current.OtherDevice);
        Assert.Equal(5, t.Current.OtherDeviceInputs);
        Assert.Equal(0, t.Current.DeviceInputs);

        t.Start(Pad);
        Assert.Null(t.Current.OtherDevice);
        hw.Send(Hw(c, PhysicalInputKind.Move, Pad));
        await t.CornerAsync(0);
        Assert.Equal(1, t.Current.CornerCount);
        Assert.Equal(1, t.Current.DeviceInputs);
    }

    [Fact]
    public async Task Hardware_input_older_than_the_window_does_not_count()
    {
        var (t, hw, c) = New();
        t.Start(Mouse);
        hw.Send(Hw(c, PhysicalInputKind.Move, Mouse));
        c.Advance(PhysicalInputGate.Window + TimeSpan.FromMilliseconds(1));
        await t.CornerAsync(0);
        Assert.Equal(0, t.Current.CornerCount);
    }

    [Fact]
    public async Task A_step_with_no_input_for_30_seconds_fails_and_the_test_fails()
    {
        var (t, hw, c) = New();
        t.Start(Mouse);
        c.Advance(TimeSpan.FromSeconds(10));
        t.Tick();
        Assert.Equal(20, t.Current.SecondsLeft);

        // Input restarts the 30 seconds.
        hw.Send(Hw(c, PhysicalInputKind.Move, Mouse));
        await t.CornerAsync(1);
        c.Advance(TimeSpan.FromSeconds(29));
        t.Tick();
        Assert.Equal(PointerStep.Move, t.Current.Current);
        c.Advance(TimeSpan.FromSeconds(1));
        t.Tick();
        Assert.Equal(PointerStepState.Failed, t.Current.StateOf(PointerStep.Move));
        Assert.Equal("No input for 30 seconds.", t.Current.Steps[0].Reason);
        Assert.Equal(PointerStep.Buttons, t.Current.Current);

        t.Skip();
        t.FailStep();
        t.Skip();
        var done = t.Current;
        Assert.Equal(PointerTestVerdict.Failed, done.Verdict);
        Assert.Equal([PointerStepState.Failed, PointerStepState.Skipped, PointerStepState.Failed, PointerStepState.Skipped], done.Steps.Select(s => s.State));
        Assert.Equal("The person said it doesn't work.", done.Steps[2].Reason);
    }

    [Fact]
    public void Skipping_every_step_is_skipped_not_passed()
    {
        var (t, _, _) = New();
        t.Start(Mouse);
        for (var i = 0; i < 4; i++) t.Skip();
        Assert.Equal(PointerTestVerdict.Skipped, t.Current.Verdict);
    }

    [Fact]
    public async Task No_middle_button_still_passes_the_buttons_step()
    {
        var (t, hw, c) = New();
        t.Start(Mouse);
        t.Skip();
        await DoubleClick(t, hw, c, PointerButton.Left, Mouse);
        await DoubleClick(t, hw, c, PointerButton.Right, Mouse);
        Assert.Equal(PointerStep.Buttons, t.Current.Current);
        t.SetNoMiddleButton(true);
        Assert.Equal(PointerStepState.Passed, t.Current.StateOf(PointerStep.Buttons));
    }

    [Fact]
    public async Task A_two_button_mouse_is_not_asked_to_scroll()
    {
        var (t, hw, c) = New();
        t.Start(Mouse);
        t.SetNoMiddleButton(true);
        Assert.Equal(PointerStepState.NotSupported, t.Current.StateOf(PointerStep.Scroll));
        t.SetNoMiddleButton(false);
        Assert.Equal(PointerStepState.Pending, t.Current.StateOf(PointerStep.Scroll));

        t.Skip();
        await DoubleClick(t, hw, c, PointerButton.Left, Mouse);
        await DoubleClick(t, hw, c, PointerButton.Right, Mouse);
        // Picked during the Buttons step, after both buttons worked: the step ends and Drag comes next, not Scroll.
        t.SetNoMiddleButton(true);
        Assert.Equal(PointerStep.Drag, t.Current.Current);
        Assert.Equal([PointerStep.Move, PointerStep.Buttons, PointerStep.Drag], PointerTestService.StepsFor(Mouse, twoButton: true));
    }

    [Fact]
    public void A_touchpad_with_no_middle_button_still_scrolls()
    {
        var (t, _, _) = New(Pad);
        t.Start(Pad);
        t.SetNoMiddleButton(true);
        Assert.Equal(PointerStepState.Pending, t.Current.StateOf(PointerStep.Scroll));
        Assert.Equal(5, PointerTestService.StepsFor(Pad, twoButton: true).Count);
        // The unnamed entry may be a touchpad.
        Assert.False(PointerTestService.CanBeTwoButton(new PointerDevice("", "Mouse or touchpad", PointerDeviceKind.Mouse)));
    }

    [Fact]
    public async Task Clicks_and_scrolls_say_whether_they_counted()
    {
        var (t, hw, c) = New();
        t.Start(Mouse);
        Assert.False(await t.ButtonDownAsync(PointerButton.Left));
        t.Skip();
        Assert.False(await t.ButtonDownAsync(PointerButton.Left));
        hw.Send(Hw(c, PhysicalInputKind.ButtonDown, Mouse, PointerButton.Left));
        Assert.True(await t.ButtonDownAsync(PointerButton.Left));
        t.Skip();
        Assert.False(await t.ScrollAsync(0, -100));
        hw.Send(Hw(c, PhysicalInputKind.Wheel, Mouse, value: 1));
        Assert.True(await t.ScrollAsync(0, -100));
    }

    [Fact]
    public async Task Clicks_further_apart_than_the_double_click_time_are_not_a_double_click()
    {
        var (t, hw, c) = New();
        t.Start(Mouse);
        t.Skip();
        hw.Send(Hw(c, PhysicalInputKind.ButtonDown, Mouse, PointerButton.Left));
        await t.ButtonDownAsync(PointerButton.Left);
        c.Advance(TimeSpan.FromMilliseconds(600));
        hw.Send(Hw(c, PhysicalInputKind.ButtonDown, Mouse, PointerButton.Left));
        await t.ButtonDownAsync(PointerButton.Left);
        Assert.False(t.Current.LeftDoubleClick);
    }

    [Fact]
    public async Task A_precision_touchpad_adds_taps_two_finger_click_and_three_fingers()
    {
        var (t, hw, c) = New(Pad);
        t.Start(Pad);
        Assert.Equal(PointerStep.TouchpadGestures, t.Current.Steps[^1].Step);
        for (var i = 0; i < 4; i++) t.Skip();
        Assert.Equal(PointerStep.TouchpadGestures, t.Current.Current);

        // A press of the touchpad is a click, not a tap.
        hw.Send(Hw(c, PhysicalInputKind.Contacts, Pad, value: 1));
        hw.Send(Hw(c, PhysicalInputKind.ButtonDown, Pad, PointerButton.Left));
        await t.ButtonDownAsync(PointerButton.Left);
        Assert.False(t.Current.TapToClick);

        c.Advance(TimeSpan.FromSeconds(1));
        hw.Send(Hw(c, PhysicalInputKind.Contacts, Pad, value: 1));
        await t.ButtonDownAsync(PointerButton.Left);
        Assert.True(t.Current.TapToClick);

        // A right click from one finger (a corner press) is not a two-finger click.
        await t.ButtonDownAsync(PointerButton.Right);
        Assert.False(t.Current.TwoFingerClick);
        hw.Send(Hw(c, PhysicalInputKind.Contacts, Pad, value: 2));
        await t.ButtonDownAsync(PointerButton.Right);
        Assert.True(t.Current.TwoFingerClick);

        hw.Send(Hw(c, PhysicalInputKind.Contacts, Pad, value: 4));
        Assert.Equal(4, t.Current.MaxTouchpadContacts);
        Assert.Equal(PointerStepState.Passed, t.Current.StateOf(PointerStep.TouchpadGestures));
        Assert.Equal(PointerTestVerdict.Passed, t.Current.Verdict);
    }

    [Fact]
    public async Task Two_finger_scrolling_on_a_touchpad_counts_without_wheel_notches()
    {
        var (t, hw, c) = New(Pad);
        t.Start(Pad);
        t.Skip();
        t.Skip();
        for (var i = 0; i < 3; i++)
        {
            hw.Send(Hw(c, PhysicalInputKind.Contacts, Pad, value: 2));
            await t.ScrollAsync(0, -40);
            await t.ScrollAsync(0, 40);
        }
        // A precision touchpad scrolls sideways with two fingers too, so the step also needs left and right.
        Assert.Equal(PointerStep.Scroll, t.Current.Current);
        Assert.Contains("left and right", PointerTestService.Instructions(PointerStep.Scroll, Pad));
        for (var i = 0; i < 3; i++)
        {
            hw.Send(Hw(c, PhysicalInputKind.Contacts, Pad, value: 2));
            await t.ScrollAsync(-40, 0);
            await t.ScrollAsync(40, 0);
        }
        Assert.Equal(PointerStepState.Passed, t.Current.StateOf(PointerStep.Scroll));
        Assert.Equal(0, t.Current.WheelTicks);
    }

    [Fact]
    public void A_plain_mouse_is_not_asked_to_scroll_sideways()
    {
        Assert.False(PointerTestService.NeedsSideways(Mouse));
        var text = PointerTestService.Instructions(PointerStep.Scroll, Mouse);
        Assert.DoesNotContain("sideways", text, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("left", text, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task A_mouse_with_a_sideways_wheel_must_scroll_left_and_right()
    {
        var tilt = Mouse with { HorizontalWheel = true };
        var (t, hw, c) = New(tilt);
        t.Start(tilt);
        t.Skip();
        t.Skip();
        Assert.Equal(PointerStep.Scroll, t.Current.Current);
        Assert.Contains("tilting the wheel", PointerTestService.Instructions(PointerStep.Scroll, tilt));
        for (var i = 0; i < 3; i++)
        {
            hw.Send(Hw(c, PhysicalInputKind.Wheel, tilt, value: 1));
            await t.ScrollAsync(0, -100);
            hw.Send(Hw(c, PhysicalInputKind.Wheel, tilt, value: -1));
            await t.ScrollAsync(0, 100);
        }
        Assert.Equal(PointerStep.Scroll, t.Current.Current);
        for (var i = 0; i < 3; i++)
        {
            hw.Send(Hw(c, PhysicalInputKind.HWheel, tilt, value: -1));
            await t.ScrollAsync(-100, 0);
        }
        Assert.Equal(PointerStep.Scroll, t.Current.Current);
        for (var i = 0; i < 3; i++)
        {
            hw.Send(Hw(c, PhysicalInputKind.HWheel, tilt, value: 1));
            await t.ScrollAsync(100, 0);
        }
        Assert.Equal(PointerStepState.Passed, t.Current.StateOf(PointerStep.Scroll));
        Assert.Equal(3, t.Current.ScrollLeft);
        Assert.Equal(3, t.Current.ScrollRight);
    }

    [Fact]
    public async Task A_drag_still_drops_after_pausing_inside_the_target_longer_than_the_move_window()
    {
        var (t, hw, c) = New(Mouse);
        t.Start(Mouse);
        t.Skip(); // Move
        t.Skip(); // Buttons
        t.Skip(); // Scroll
        Assert.Equal(PointerStep.Drag, t.Current.Current);

        hw.Send(Hw(c, PhysicalInputKind.ButtonDown, Mouse, PointerButton.Left));
        await t.ButtonDownAsync(PointerButton.Left);
        hw.Send(Hw(c, PhysicalInputKind.Move, Mouse));

        // Pause inside the target box for longer than PhysicalInputGate.Window (750 ms) before releasing.
        c.Advance(TimeSpan.FromSeconds(2));
        await t.DropAsync(PointerButton.Left, PointerButton.Left);

        Assert.True(t.Current.LeftDragged);
    }

    [Fact]
    public async Task A_touchscreen_passes_when_every_square_is_touched_and_reports_its_touch_points()
    {
        var (t, hw, c) = New(Screen);
        t.Start(Screen);
        Assert.Equal([PointerStep.TouchGrid], t.Current.Steps.Select(s => s.Step));
        const double w = 1200, h = 800;

        // Five touches on the page but Windows saw only two: two count.
        hw.Send(Hw(c, PhysicalInputKind.Contacts, Screen, value: 2));
        await t.TouchAsync(10, 10, w, h, contacts: 5);
        Assert.Equal(2, t.Current.MaxTouchPoints);

        for (var row = 0; row < PointerTestService.GridRows; row++)
            for (var col = 0; col < PointerTestService.GridColumns; col++)
            {
                if (row == 3 && col == 5) continue;
                hw.Send(Hw(c, PhysicalInputKind.Contacts, Screen, value: 1));
                await t.TouchAsync(col * 200 + 100, row * 200 + 100, w, h, 1);
            }
        Assert.Equal(23, t.Current.CellsTouched.Count);
        Assert.Equal(PointerTestVerdict.Running, t.Current.Verdict);

        // A dead corner: the person gives up on it.
        c.Advance(TimeSpan.FromSeconds(30));
        t.Tick();
        Assert.Equal(PointerTestVerdict.Failed, t.Current.Verdict);

        var page = new InteractiveExport.PageState("pointer", ["pointer"], false, false, false, false);
        using var doc = JsonDocument.Parse(InteractiveExport.ToJson(page, new PhysicalBenchQaSnapshot(), NotRun("Webcam"), NotRun("SpeakerToMic"),
            NotRun("MicToSpeaker"), pointer: t.Current));
        var ptr = doc.RootElement.GetProperty("tests").EnumerateArray().Single(x => x.GetProperty("id").GetString() == "pointer");
        Assert.Equal("failed", ptr.GetProperty("verdict").GetString());
        Assert.Equal([23], ptr.GetProperty("measured").GetProperty("untouchedCells").EnumerateArray().Select(e => e.GetInt32()));
        Assert.Equal("touchscreen", ptr.GetProperty("device").GetProperty("kind").GetString());
        Assert.Equal("touch-grid", ptr.GetProperty("steps")[0].GetProperty("id").GetString());
        Assert.Equal("No input for 30 seconds.", ptr.GetProperty("steps")[0].GetProperty("reason").GetString());
    }

    [Fact]
    public async Task Without_verification_input_counts_locally_but_never_during_a_remote_session()
    {
        var (t, hw, _) = New();
        hw.UnavailableReason = "Input can't be checked on this computer.";
        t.Start(Pad);
        Assert.Equal(PointerStepState.NotSupported, t.Current.StateOf(PointerStep.TouchpadGestures));
        Assert.False(t.Current.InputVerified);

        await t.CornerAsync(0);
        Assert.Equal(1, t.Current.CornerCount);

        t.RemoteSessionActive = true;
        await t.CornerAsync(1);
        Assert.Equal(1, t.Current.CornerCount);
        Assert.Equal(1, t.Current.IgnoredInputs);
    }

    [Fact]
    public void Steps_depend_on_the_device()
    {
        Assert.Equal(4, PointerTestService.StepsFor(Mouse).Count);
        Assert.Equal(4, PointerTestService.StepsFor(Pad with { PrecisionTouchpad = false }).Count);
        Assert.Equal(5, PointerTestService.StepsFor(Pad).Count);
        Assert.Equal([PointerStep.TouchGrid], PointerTestService.StepsFor(Screen));
        Assert.Equal([PointerStep.Move, PointerStep.TouchGrid], PointerTestService.StepsFor(Screen with { Kind = PointerDeviceKind.Pen }));
    }

    [Fact]
    public async Task Stopping_keeps_the_steps_done_and_stops_listening()
    {
        var (t, hw, c) = New();
        t.Start(Mouse);
        hw.Send(Hw(c, PhysicalInputKind.Move, Mouse));
        await t.CornerAsync(2);
        t.Cancel();
        Assert.Equal(PointerTestVerdict.Cancelled, t.Current.Verdict);
        Assert.Equal(1, t.Current.CornerCount);
        Assert.Null(t.Current.Current);
        Assert.Equal(0, hw.Leases);
    }

    [Fact]
    public void With_no_devices_reported_the_picker_offers_one_unnamed_pointer()
    {
        var t = new PointerTestService(new UnavailablePhysicalInputMonitor("no"));
        var only = Assert.Single(t.Devices());
        Assert.Equal("", only.Id);
        Assert.Equal(PointerDeviceKind.Mouse, only.Kind);
    }

    [Fact]
    public void A_touchpad_press_backs_a_right_click_and_contacts_back_a_touch_tap()
    {
        var press = new PhysicalInputEvent(T0, PhysicalInputKind.ButtonDown, Pad.Id, PointerDeviceKind.Touchpad, Button: PointerButton.Left);
        Assert.True(PhysicalInputGate.Matches(press, PhysicalInputKind.ButtonDown, PointerButton.Right, 1));
        var mouseLeft = press with { DeviceKind = PointerDeviceKind.Mouse };
        Assert.False(PhysicalInputGate.Matches(mouseLeft, PhysicalInputKind.ButtonDown, PointerButton.Right, 1));
        var touch = new PhysicalInputEvent(T0, PhysicalInputKind.Contacts, Screen.Id, PointerDeviceKind.Touchscreen, Value: 1);
        Assert.True(PhysicalInputGate.Matches(touch, PhysicalInputKind.ButtonDown, PointerButton.Left, 1));
        Assert.False(PhysicalInputGate.Matches(touch, PhysicalInputKind.Key, null, 1));
    }

    [Fact]
    public void Keyboard_export_reports_keys_not_counted()
    {
        var page = new InteractiveExport.PageState("keyboard", ["keyboard"], false, false, true, false);
        var bench = new PhysicalBenchQaSnapshot(UniqueKeysPressed: 3, IgnoredKeys: 7, KeysVerified: true);
        using var doc = JsonDocument.Parse(InteractiveExport.ToJson(page, bench, NotRun("Webcam"), NotRun("SpeakerToMic"), NotRun("MicToSpeaker")));
        var measured = doc.RootElement.GetProperty("tests")[0].GetProperty("measured");
        Assert.Equal(7, measured.GetProperty("ignoredKeys").GetInt32());
        Assert.True(measured.GetProperty("keysVerified").GetBoolean());
        var ptr = doc.RootElement.GetProperty("tests").EnumerateArray().Single(x => x.GetProperty("id").GetString() == "pointer");
        Assert.Equal("waiting-for-person", ptr.GetProperty("state").GetString());
        Assert.Equal("notrun", ptr.GetProperty("verdict").GetString());
    }

    [Fact]
    public async Task AcceptAsync_wakes_immediately_when_hardware_input_arrives()
    {
        var hw = new FakePhysicalInput(Mouse);
        using var gate = new PhysicalInputGate(hw, grace: TimeSpan.FromSeconds(5));
        gate.Start();

        var acceptTask = gate.AcceptAsync(PhysicalInputKind.Key);
        Assert.False(acceptTask.IsCompleted);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        hw.Send(new PhysicalInputEvent(DateTimeOffset.UtcNow, PhysicalInputKind.Key));
        var accepted = await acceptTask.WaitAsync(TimeSpan.FromMilliseconds(500));
        sw.Stop();

        Assert.True(accepted);
        Assert.True(sw.Elapsed < TimeSpan.FromMilliseconds(500), $"AcceptAsync stalled for {sw.Elapsed.TotalMilliseconds:0}ms instead of waking immediately.");
        Assert.Equal(0, gate.Ignored);
    }

    [Fact]
    public async Task TouchGrid_waits_for_multitouch_on_touchscreen_but_not_on_pen()
    {
        var (t, hw, c) = New(Screen);
        t.Start(Screen);
        const double w = 1200, h = 800;
        for (var row = 0; row < PointerTestService.GridRows; row++)
            for (var col = 0; col < PointerTestService.GridColumns; col++)
            {
                hw.Send(Hw(c, PhysicalInputKind.Contacts, Screen, value: 1));
                await t.TouchAsync(col * 200 + 100, row * 200 + 100, w, h, 1);
            }
        Assert.Equal(24, t.Current.CellsTouched.Count);
        Assert.Equal(PointerTestVerdict.Running, t.Current.Verdict);

        hw.Send(Hw(c, PhysicalInputKind.Contacts, Screen, value: 2));
        await t.TouchAsync(100, 100, w, h, 2);
        Assert.Equal(PointerTestVerdict.Passed, t.Current.Verdict);
        Assert.Equal(2, t.Current.MaxTouchPoints);

        var pen = Screen with { Kind = PointerDeviceKind.Pen };
        var (pt, phw, pc) = New(pen);
        pt.Start(pen);
        pt.Skip(); // Move
        for (var row = 0; row < PointerTestService.GridRows; row++)
            for (var col = 0; col < PointerTestService.GridColumns; col++)
            {
                phw.Send(Hw(pc, PhysicalInputKind.Contacts, pen, value: 1));
                await pt.TouchAsync(col * 200 + 100, row * 200 + 100, w, h, 1);
            }
        Assert.Equal(PointerTestVerdict.Passed, pt.Current.Verdict);
    }

    [Fact]
    public async Task Releasing_drag_outside_target_clears_drag_state()
    {
        var (t, hw, c) = New();
        t.Start(Mouse);
        t.Skip(); // Move
        t.Skip(); // Buttons
        t.Skip(); // Scroll
        Assert.Equal(PointerStep.Drag, t.Current.Current);

        hw.Send(Hw(c, PhysicalInputKind.ButtonDown, Mouse, PointerButton.Left));
        await t.ButtonDownAsync(PointerButton.Left);
        t.CancelDrag();

        hw.Send(Hw(c, PhysicalInputKind.Move, Mouse));
        await t.DropAsync(PointerButton.Left, PointerButton.Left);
        Assert.False(t.Current.LeftDragged);
    }

    private static InteractiveExport.ModuleState NotRun(string slug) => new(new DiagnosticResult(slug, DiagnosticStatus.NotRun, "", T0), false);
}

/// <summary>The Pointer and touch pane and the Keyboard pane on the Interactive tests page.</summary>
public class PointerTestPageTests : BunitContext
{
    private static readonly PointerDevice Mouse = new("USB\\VID_046D\\1", "Logitech USB Receiver", PointerDeviceKind.Mouse);

    private IRenderedComponent<InteractiveTestsPage> Render(FakePhysicalInput hw, PointerTestService pointer, PhysicalBenchQaService bench, string test)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var store = new ResultStore();
        var diagnostics = new DiagnosticsService(store, [new PointerTestModule(pointer, bench, true)]);
        Services.AddSingleton(store);
        Services.AddSingleton(diagnostics);
        Services.AddSingleton(new ChecksScreenState(diagnostics, store));
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local));
        Services.AddSingleton(new AppServices(PhysicalQa: bench, PhysicalInput: hw, PointerTest: pointer));
        Services.GetRequiredService<NavigationManager>().NavigateTo("interactive?test=" + test);
        return Render<InteractiveTestsPage>();
    }

    [Fact]
    public async Task The_pointer_row_opens_a_pane_that_lists_the_devices_and_runs_the_steps()
    {
        var hw = new FakePhysicalInput(Mouse);
        var pointer = new PointerTestService(hw, grace: TimeSpan.Zero);
        var page = Render(hw, pointer, new PhysicalBenchQaService(), "pointer");

        Assert.NotNull(page.Find("[data-testid='interactive-row-pointer']"));
        Assert.Contains("Logitech USB Receiver (mouse)", page.Find("[data-testid='pointer-device-select']").TextContent);
        var start = page.PressAsync("[data-testid='pointer-start']");
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-overlay']")));
        Assert.Equal(4, page.FindAll(".ptr-corner").Count);

        // A corner reached in the browser with no hardware movement doesn't count.
        page.Find("[data-testid='pointer-corner-0']").TriggerEvent("onpointerenter", new PointerEventArgs());
        page.WaitForAssertion(() => Assert.Equal("1", page.Find("[data-testid='pointer-ignored']").TextContent));

        hw.Send(new PhysicalInputEvent(DateTimeOffset.UtcNow, PhysicalInputKind.Move, Mouse.Id, PointerDeviceKind.Mouse));
        page.Find("[data-testid='pointer-corner-0']").TriggerEvent("onpointerenter", new PointerEventArgs());
        page.WaitForAssertion(() => Assert.Contains("ptr-hit", page.Find("[data-testid='pointer-corner-0']").ClassName));

        var json = page.Find("[data-testid='interactive-data']").GetAttribute("data-report")!;
        using var doc = JsonDocument.Parse(json);
        var ptr = doc.RootElement.GetProperty("tests").EnumerateArray().Single(x => x.GetProperty("id").GetString() == "pointer");
        Assert.Equal("running", ptr.GetProperty("state").GetString());
        Assert.Equal("move", ptr.GetProperty("currentStep").GetString());
        Assert.Equal(1, ptr.GetProperty("measured").GetProperty("corners").GetInt32());

        page.Press("[data-testid='pointer-overlay-stop']");
        page.WaitForAssertion(() => Assert.Empty(page.FindAll("[data-testid='pointer-overlay']")));
        Assert.Equal("Stopped", page.Find("[data-testid='interactive-status-pointer']").TextContent.Trim());
        await start;
    }

    private static readonly PointerDevice Mouse2 = new("USB\\VID_045E\\2", "Second mouse", PointerDeviceKind.Mouse);
    private static readonly PointerDevice Pad = new("ACPI\\ELAN0001\\1", "ELAN touchpad", PointerDeviceKind.Touchpad, PrecisionTouchpad: true);

    private static void Physical(FakePhysicalInput hw, PhysicalInputKind kind, PointerDevice d, PointerButton? button = null) =>
        hw.Send(new PhysicalInputEvent(DateTimeOffset.UtcNow, kind, d.Id, d.Kind, Button: button, Value: 1));

    [Fact]
    public void The_device_pictures_exist_where_the_page_loads_them_from()
    {
        const string Prefix = "_content/RemotePCDiagnostics.UI/";
        var wwwroot = Path.Combine(CheckEnablementTests.FindRepoRoot(), "src", "RemotePCDiagnostics.UI", "wwwroot");
        foreach (var (kind, two) in new[] { (PointerDeviceKind.Mouse, false), (PointerDeviceKind.Mouse, true), (PointerDeviceKind.Touchpad, false) })
        {
            var src = Render<RemotePCDiagnostics.UI.Shared.PointerDeviceVisual>(p => p.Add(x => x.DeviceKind, kind).Add(x => x.TwoButtonMouse, two))
                .Find("img").GetAttribute("src")!;
            Assert.StartsWith(Prefix, src);
            Assert.True(File.Exists(Path.Combine(wwwroot, src[Prefix.Length..])), src);
        }
    }

    [Fact]
    public async Task The_two_button_choice_stays_with_the_mouse_it_was_made_for()
    {
        var hw = new FakePhysicalInput(Mouse, Mouse2, Pad);
        var pointer = new PointerTestService(hw, grace: TimeSpan.Zero);
        var page = Render(hw, pointer, new PhysicalBenchQaService(), "pointer");
        async Task<bool> NoMiddleAfterStart(PointerDevice d, Action? during = null)
        {
            page.Find("[data-testid='pointer-device-select']").Change(d.Id);
            var start = page.PressAsync("[data-testid='pointer-start']");
            page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-overlay']")));
            var none = pointer.Current.NoMiddleButton;
            during?.Invoke();
            page.Press("[data-testid='pointer-overlay-stop']");
            await start;
            return none;
        }

        page.Press("[data-testid='pointer-mouse-2btn']");
        Assert.Equal("true", page.Find("[data-testid='pointer-mouse-2btn']").GetAttribute("aria-pressed"));
        Assert.DoesNotContain("Scroll", page.Find("[data-testid='pointer-plan']").TextContent);
        Assert.True(await NoMiddleAfterStart(Mouse));
        Assert.False(await NoMiddleAfterStart(Mouse2));

        // The touchpad's own checkbox says nothing about a mouse.
        Assert.False(await NoMiddleAfterStart(Pad, () =>
        {
            page.Find("[data-testid='pointer-skip']").Click();
            page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-no-middle']")));
            page.Find("[data-testid='pointer-no-middle']").Change(true);
            Assert.True(pointer.Current.NoMiddleButton);
        }));
        Assert.False(await NoMiddleAfterStart(Mouse2));
    }

    [Fact]
    public async Task Only_input_that_counts_lights_up_and_a_passed_scroll_turns_green()
    {
        var hw = new FakePhysicalInput(Mouse);
        var pointer = new PointerTestService(hw, grace: TimeSpan.Zero);
        var page = Render(hw, pointer, new PhysicalBenchQaService(), "pointer");
        var start = page.PressAsync("[data-testid='pointer-start']");
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-overlay']")));
        page.Find("[data-testid='pointer-skip']").Click();
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-button-pad']")));
        // A mouse has the 2/3-button picker only.
        Assert.Empty(page.FindAll("[data-testid='pointer-no-middle']"));

        var pad = () => page.Find("[data-testid='pointer-button-pad']");
        await pad().TriggerEventAsync("onpointerdown", new PointerEventArgs { Button = 0 });
        Assert.Equal(1, pointer.Current.IgnoredInputs);
        Assert.Empty(page.FindAll(".ptr-zone-pressed"));
        await pad().TriggerEventAsync("onpointerup", new PointerEventArgs { Button = 0 });
        Physical(hw, PhysicalInputKind.ButtonDown, Mouse, PointerButton.Left);
        await pad().TriggerEventAsync("onpointerdown", new PointerEventArgs { Button = 0 });
        page.WaitForAssertion(() => Assert.Single(page.FindAll(".ptr-zone-pressed")));
        await pad().TriggerEventAsync("onpointerup", new PointerEventArgs { Button = 0 });
        page.WaitForAssertion(() => Assert.Empty(page.FindAll(".ptr-zone-pressed")));

        page.Find("[data-testid='pointer-skip']").Click();
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-scroll-pad']")));
        var wheel = () => page.Find("[data-testid='pointer-scroll-pad']").TriggerEventAsync("onwheel", new WheelEventArgs { DeltaY = -100 });
        await wheel();
        Assert.Empty(page.FindAll(".ptr-arrow-pressed"));
        for (var i = 1; i <= PointerTestService.ScrollsNeeded; i++)
        {
            Physical(hw, PhysicalInputKind.Wheel, Mouse);
            await wheel();
            if (i < PointerTestService.ScrollsNeeded) page.WaitForAssertion(() => Assert.Single(page.FindAll(".ptr-arrow-pressed")));
        }
        page.WaitForAssertion(() => Assert.Single(page.FindAll(".ptr-arrow-ok")));
        Assert.Empty(page.FindAll(".ptr-arrow-pressed"));
        page.Press("[data-testid='pointer-overlay-stop']");
        await start;
    }

    [Fact]
    public async Task Releasing_drag_on_overlay_outside_target_resets_dragging_box()
    {
        var hw = new FakePhysicalInput(Mouse);
        var pointer = new PointerTestService(hw, grace: TimeSpan.Zero);
        var page = Render(hw, pointer, new PhysicalBenchQaService(), "pointer");

        var start = page.PressAsync("[data-testid='pointer-start']");
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-overlay']")));
        for (var i = 0; i < 3; i++) page.Find("[data-testid='pointer-skip']").Click();
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-drag-area']")));

        hw.Send(new PhysicalInputEvent(DateTimeOffset.UtcNow, PhysicalInputKind.ButtonDown, Mouse.Id, PointerDeviceKind.Mouse, Button: PointerButton.Left));
        page.Find("[data-testid='pointer-box-left']").TriggerEvent("onpointerdown", new PointerEventArgs { Button = 0, ClientX = 50, ClientY = 50 });
        page.WaitForAssertion(() => Assert.Contains("ptr-dragging", page.Find("[data-testid='pointer-box-left']").ClassName));

        page.Find("[data-testid='pointer-overlay']").TriggerEvent("onpointerup", new PointerEventArgs { Button = 0 });
        page.WaitForAssertion(() => Assert.DoesNotContain("ptr-dragging", page.Find("[data-testid='pointer-box-left']").ClassName ?? ""));
        Assert.False(pointer.Current.LeftDragged);
        page.Press("[data-testid='pointer-overlay-stop']");
        await start;
    }

    /// <summary>The Drag step on screen; <paramref name="hit"/> is the target dialogs.js found the box over at the release.</summary>
    private async Task<bool> LeftDropCounts(string? hit, string releasedOn, long button = 0, bool lateHardware = false)
    {
        var hw = new FakePhysicalInput(Mouse);
        var pointer = new PointerTestService(hw, grace: lateHardware ? TimeSpan.FromSeconds(10) : TimeSpan.Zero);
        var page = Render(hw, pointer, new PhysicalBenchQaService(), "pointer");
        JSInterop.Setup<string?>("rpdConsumeDragHit").SetResult(hit);
        var start = page.PressAsync("[data-testid='pointer-start']");
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-overlay']")));
        for (var i = 0; i < 3; i++) page.Find("[data-testid='pointer-skip']").Click();
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-drag-area']")));

        var held = button == 0 ? PointerButton.Left : PointerButton.Right;
        if (!lateHardware) Physical(hw, PhysicalInputKind.ButtonDown, Mouse, held);
        var down = page.Find("[data-testid='pointer-box-left']").TriggerEventAsync("onpointerdown", new PointerEventArgs { Button = button });
        if (!lateHardware) await down;
        Physical(hw, PhysicalInputKind.Move, Mouse);
        var up = page.Find($"[data-testid='{releasedOn}']").TriggerEventAsync("onpointerup", new PointerEventArgs { Button = button });
        if (lateHardware)
        {
            Assert.False(up.IsCompleted);
            Physical(hw, PhysicalInputKind.ButtonDown, Mouse, held);
        }
        await down;
        await up;
        var counted = pointer.Current.LeftDragged;
        page.Press("[data-testid='pointer-overlay-stop']");
        await start;
        return counted;
    }

    [Theory]
    [InlineData("left", "pointer-overlay", 0, true)] // the box is on its target, the pointer just outside it
    [InlineData("left", "pointer-drop-right", 0, true)] // the box is on its target, the pointer already on the other one
    [InlineData(null, "pointer-drop-right", 0, false)]
    [InlineData(null, "pointer-overlay", 0, false)]
    [InlineData(null, "pointer-drop-left", 0, true)]
    [InlineData(null, "pointer-drop-left", 2, false)] // the Left box held with the right button
    public async Task A_drop_counts_when_the_box_is_on_its_own_target(string? hit, string releasedOn, long button, bool counts) =>
        Assert.Equal(counts, await LeftDropCounts(hit, releasedOn, button));

    [Fact]
    public async Task A_quick_drag_counts_when_windows_reports_the_press_after_the_release() =>
        Assert.True(await LeftDropCounts(null, "pointer-drop-left", lateHardware: true));

    [Fact]
    public async Task Dropped_box_stays_visible_inside_its_drop_target()
    {
        var hw = new FakePhysicalInput(Mouse);
        var pointer = new PointerTestService(hw, grace: TimeSpan.FromSeconds(1));
        var page = Render(hw, pointer, new PhysicalBenchQaService(), "pointer");
        JSInterop.Setup<string?>("rpdConsumeDragHit").SetResult("left");
        var start = page.PressAsync("[data-testid='pointer-start']");
        page.WaitForAssertion(() => Assert.Equal(PointerStep.Move, pointer.Current.Current));
        foreach (var _ in new[] { 0, 1, 2 }) page.Press("[data-testid='pointer-skip']");
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='pointer-drop-left']")));

        Physical(hw, PhysicalInputKind.ButtonDown, Mouse, PointerButton.Left);
        await page.Find("[data-testid='pointer-box-left']").TriggerEventAsync("onpointerdown", new PointerEventArgs { Button = 0 });
        Physical(hw, PhysicalInputKind.Move, Mouse);
        await page.Find("[data-testid='pointer-drop-left']").TriggerEventAsync("onpointerup", new PointerEventArgs { Button = 0 });

        page.WaitForAssertion(() => Assert.True(pointer.Current.LeftDragged));
        Assert.Empty(page.FindAll("[data-testid='pointer-box-left']"));
        var dropped = page.Find("[data-testid='pointer-drop-left'] [data-testid='pointer-dropped-left']");
        Assert.Contains("ptr-box-dropped", dropped.ClassList);
        page.Press("[data-testid='pointer-overlay-stop']");
        await start;
    }

    [Fact]
    public void A_key_released_while_its_check_waits_does_not_stay_held()
    {
        var hw = new FakePhysicalInput(Mouse);
        var bench = new PhysicalBenchQaService();
        var page = Render(hw, new PointerTestService(hw), bench, "keyboard");
        page.Press("[data-testid='keyboard-capture-toggle']");
        var zone = page.Find("[data-testid='keyboard-test-zone']");

        // Windows' report arrives after the page's keydown and keyup.
        zone.KeyDown(new KeyboardEventArgs { Code = "KeyQ", Key = "q" });
        zone.KeyUp(new KeyboardEventArgs { Code = "KeyQ", Key = "q" });
        hw.Send(new PhysicalInputEvent(DateTimeOffset.UtcNow, PhysicalInputKind.Key));
        page.WaitForAssertion(() => Assert.Equal(1, bench.Current.UniqueKeysPressed), TimeSpan.FromSeconds(3));
        page.WaitForAssertion(() => Assert.Empty(page.FindAll(".kb-cap-held")));
        Assert.NotEmpty(page.FindAll(".kb-cap-hit"));
    }

    [Fact]
    public void A_keyboard_layout_picked_after_leaving_the_keys_sticks()
    {
        var hw = new FakePhysicalInput(Mouse);
        var page = Render(hw, new PointerTestService(hw), new PhysicalBenchQaService(), "keyboard");
        var toggle = () => page.Find("[data-testid='keyboard-capture-toggle']").TextContent.Trim();
        page.Press("[data-testid='keyboard-capture-toggle']");
        Assert.Equal("Stop", toggle());

        // Clicking the layout list takes focus from the keys; the page then re-renders before the choice is made.
        page.Find("[data-testid='keyboard-test-zone']").Blur();
        page.Render();
        Assert.NotEqual("Stop", toggle());

        var select = page.Find("[data-testid='keyboard-layout']");
        var other = select.QuerySelectorAll("option").Select(o => o.GetAttribute("value")).Skip(1).First();
        select.Change(other);
        page.Render();
        Assert.Equal(other, page.Find("[data-testid='keyboard-layout']").GetAttribute("value"));
        Assert.Equal("Stop", toggle());
    }

    [Fact]
    public void Keyboard_counts_local_keys_uses_pass_fail_and_blocks_remote_display()
    {
        var hw = new FakePhysicalInput(Mouse);
        var bench = new PhysicalBenchQaService();
        var page = Render(hw, new PointerTestService(hw), bench, "keyboard");
        page.Press("[data-testid='keyboard-capture-toggle']");
        var zone = page.Find("[data-testid='keyboard-test-zone']");

        zone.KeyDown(new KeyboardEventArgs { Code = "KeyA", Key = "a" });
        page.WaitForAssertion(() => Assert.Equal(1, bench.Current.UniqueKeysPressed), TimeSpan.FromSeconds(3));
        Assert.Equal(0, bench.Current.IgnoredKeys);
        Assert.DoesNotContain("not counted", page.Find("[data-testid='interactive-keyboard-pane']").TextContent);

        Assert.Equal("Pass", page.Find("[data-testid='keyboard-pass']").TextContent.Trim());
        Assert.Equal("Fail", page.Find("[data-testid='keyboard-fail']").TextContent.Trim());
        Assert.Empty(page.FindAll("[data-testid='keyboard-note-btn']"));

        // Entering a note and clicking Pass automatically records PassedWithNote.
        page.TypeInto("[data-testid='keyboard-notes']", "sticky right-arrow");
        page.Press("[data-testid='keyboard-pass']");
        Assert.Equal(PhysicalCheckOutcome.PassedWithNote, bench.Current.KeyboardOutcome);
        Assert.Equal("sticky right-arrow", bench.Current.KeyboardNotes);
    }

    [Fact]
    public void Keyboard_layout_and_keys_show_only_after_Start()
    {
        var hw = new FakePhysicalInput(Mouse);
        var page = Render(hw, new PointerTestService(hw), new PhysicalBenchQaService(), "keyboard");

        Assert.Empty(page.FindAll("[data-testid='keyboard-layout']"));
        Assert.Empty(page.FindAll("[data-testid='keyboard-test-zone']"));
        Assert.NotNull(page.Find("[data-testid='keyboard-before-start']"));
        Assert.Equal("Start", page.Find("[data-testid='keyboard-capture-toggle']").TextContent.Trim());

        page.Press("[data-testid='keyboard-capture-toggle']");
        Assert.NotNull(page.Find("[data-testid='keyboard-layout']"));
        Assert.NotNull(page.Find("[data-testid='keyboard-test-zone']"));
        Assert.Empty(page.FindAll("[data-testid='keyboard-before-start']"));
    }

    [Fact]
    public void Pressing_every_key_passes_the_keyboard_test_and_moves_to_the_next_test()
    {
        var hw = new FakePhysicalInput(Mouse);
        var bench = new PhysicalBenchQaService();
        var page = Render(hw, new PointerTestService(hw), bench, "keyboard");
        page.Press("[data-testid='keyboard-capture-toggle']");

        var codes = page.FindAll(".kb-cap title").Select(t => t.TextContent).Distinct().ToList();
        Assert.NotEmpty(codes);
        foreach (var code in codes)
        {
            page.Find("[data-testid='keyboard-test-zone']").KeyDown(new KeyboardEventArgs { Code = code, Key = code });
            if (bench.Current.KeyboardOutcome != PhysicalCheckOutcome.NotRun) break;
            page.Find("[data-testid='keyboard-test-zone']").KeyUp(new KeyboardEventArgs { Code = code, Key = code });
        }

        Assert.Equal(PhysicalCheckOutcome.Passed, bench.Current.KeyboardOutcome);
        page.WaitForAssertion(() =>
        {
            Assert.Empty(page.FindAll("[data-testid='interactive-keyboard-pane']"));
            Assert.NotNull(page.Find("[data-testid='interactive-display-pane']"));
        });
    }

    [Theory]
    [InlineData("keyboard-pass", PhysicalCheckOutcome.Passed)]
    [InlineData("keyboard-fail", PhysicalCheckOutcome.Failed)]
    public void Keyboard_Pass_or_Fail_moves_to_the_next_test(string button, PhysicalCheckOutcome expected)
    {
        var hw = new FakePhysicalInput(Mouse);
        var bench = new PhysicalBenchQaService();
        var page = Render(hw, new PointerTestService(hw), bench, "keyboard");

        page.Press($"[data-testid='{button}']");

        Assert.Equal(expected, bench.Current.KeyboardOutcome);
        page.WaitForAssertion(() => Assert.NotNull(page.Find("[data-testid='interactive-display-pane']")));
    }

    [Fact]
    public void A_run_after_an_earlier_pass_starts_with_no_keys_lit_and_passes_again()
    {
        // Run selected while the keyboard pane was already open and passed: every key stayed lit and the automatic pass was spent,
        // so pressing keys did nothing and the run waited on the keyboard forever.
        JSInterop.Mode = JSRuntimeMode.Loose;
        var hw = new FakePhysicalInput(Mouse);
        var qa = new PhysicalBenchQaService();
        Services.AddSingleton(new AppServices(PhysicalQa: qa, PhysicalInput: hw));
        var card = Render<RemotePCDiagnostics.UI.Shared.PhysicalBenchQaCard>(p => p
            .Add(c => c.Service, qa).Add(c => c.FilterSection, "keyboard").Add(c => c.CardShell, false));

        void PressEveryKey()
        {
            foreach (var code in card.FindAll(".kb-cap title").Select(t => t.TextContent).Distinct().ToList())
            {
                card.Find("[data-testid='keyboard-test-zone']").KeyDown(new KeyboardEventArgs { Code = code, Key = code });
                card.Find("[data-testid='keyboard-test-zone']").KeyUp(new KeyboardEventArgs { Code = code, Key = code });
            }
        }

        card.Press("[data-testid='keyboard-capture-toggle']");
        PressEveryKey();
        Assert.Equal(PhysicalCheckOutcome.Passed, qa.Current.KeyboardOutcome);

        // The run's module clears the verdict, and the card is told a run started.
        qa.Update(s => s with { KeyboardOutcome = PhysicalCheckOutcome.NotRun });
        card.Render(p => p.Add(c => c.AutoStartKeyboard, true));
        Assert.Empty(card.FindAll(".kb-cap-hit"));
        Assert.Equal("Stop", card.Find("[data-testid='keyboard-capture-toggle']").TextContent.Trim());

        PressEveryKey();
        Assert.Equal(PhysicalCheckOutcome.Passed, qa.Current.KeyboardOutcome);
    }

    [Fact]
    public async Task Keys_from_the_page_script_count_in_batches_and_pass_the_test()
    {
        // Sweeping a finger along a row of keys sent a .NET event and a render for every keydown and keyup, fell behind and looked hung.
        // The page script now catches the keys and sends them in batches; the card is told to start it with a new round.
        JSInterop.Mode = JSRuntimeMode.Loose;
        var hw = new FakePhysicalInput(Mouse);
        var qa = new PhysicalBenchQaService();
        Services.AddSingleton(new AppServices(PhysicalQa: qa, PhysicalInput: hw));
        var card = Render<RemotePCDiagnostics.UI.Shared.PhysicalBenchQaCard>(p => p
            .Add(c => c.Service, qa).Add(c => c.FilterSection, "keyboard").Add(c => c.CardShell, false));

        card.Press("[data-testid='keyboard-capture-toggle']");
        var set = JSInterop.Invocations["rpdKeyboardTest.set"].Last();
        Assert.Equal(true, set.Arguments[2]);
        Assert.Equal(true, set.Arguments[3]);

        var codes = card.FindAll(".kb-cap").Select(g => g.GetAttribute("data-code")!).Distinct().ToList();
        Assert.True(codes.Count > 10);
        var row = codes.Take(6).ToArray();
        await card.InvokeAsync(() => card.Instance.OnKeysCaptured(new() { Pressed = row, Held = row[^2..], Peak = 3, Last = "y" }));

        Assert.Equal(6, qa.Current.UniqueKeysPressed);
        Assert.Equal(3, qa.Current.PeakKeyRollover);
        Assert.Equal(4, card.FindAll(".kb-cap-hit").Count);
        Assert.Equal(2, card.FindAll(".kb-cap-held").Count);

        await card.InvokeAsync(() => card.Instance.OnKeysCaptured(new() { Pressed = codes.Skip(6).ToArray(), Held = [], Peak = 2 }));
        Assert.Equal(PhysicalCheckOutcome.Passed, qa.Current.KeyboardOutcome);
        // The test ended, so the script stops catching keys.
        Assert.Equal(false, JSInterop.Invocations["rpdKeyboardTest.set"].Last().Arguments[2]);
    }

    [Fact]
    public async Task Keyboard_lock_lights_follow_the_lock_state_not_the_key_presses()
    {
        var qa = new PhysicalBenchQaService();
        Services.AddSingleton(new AppServices(PhysicalQa: qa, PhysicalInput: new FakePhysicalInput(Mouse)));
        var card = Render<RemotePCDiagnostics.UI.Shared.PhysicalBenchQaCard>(p => p
            .Add(c => c.Service, qa).Add(c => c.FilterSection, "keyboard").Add(c => c.CardShell, false));
        card.Press("[data-testid='keyboard-capture-toggle']");
        card.Find("[data-testid='keyboard-layout']").Change("ansi-numpad");
        bool Lit(string id) => card.Find($"[data-testid='keyboard-led-{id}']").ClassList.Contains("kb-led-ok");

        await card.InvokeAsync(() => card.Instance.OnKeysCaptured(new() { Pressed = ["CapsLock", "NumLock"], CapsLock = true, NumLock = false }));
        Assert.True(Lit("caps"));
        Assert.False(Lit("num"));

        // Pressed again: Caps Lock is off, though its key stays marked as tested.
        await card.InvokeAsync(() => card.Instance.OnKeysCaptured(new() { CapsLock = false, NumLock = true }));
        Assert.False(Lit("caps"));
        Assert.True(Lit("num"));
        Assert.Contains("kb-cap-hit", card.Find(".kb-cap[data-code='CapsLock']").ClassList);

        // No longer reading keys, so the state isn't known.
        card.Press("[data-testid='keyboard-capture-toggle']");
        Assert.False(Lit("num"));
    }

    [Theory]
    [InlineData(0x5Bu, "MetaLeft")]
    [InlineData(0x5Cu, "MetaRight")]
    [InlineData(0x2Cu, "PrintScreen")]
    [InlineData(0x5Du, "ContextMenu")]
    [InlineData(0x5Fu, "Sleep")]
    [InlineData(0x41u, null)]
    [InlineData(0x09u, null)]
    public void Suppressed_os_keys_map_only_reserved_windows_keys(uint vkCode, string? expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor.MapSuppressedOsKey(vkCode));
    }

    [Fact]
    public void Keyboard_capture_suppresses_os_keys_and_records_win_and_printscreen_hits()
    {
        var hw = new FakePhysicalInput(Mouse);
        var qa = new PhysicalBenchQaService();
        Services.AddSingleton(new AppServices(PhysicalQa: qa, PhysicalInput: hw));
        var card = Render<RemotePCDiagnostics.UI.Shared.PhysicalBenchQaCard>(p => p
            .Add(c => c.Service, qa).Add(c => c.FilterSection, "keyboard").Add(c => c.CardShell, false));

        Assert.Equal(0, hw.OsKeyLeases);
        card.Press("[data-testid='keyboard-capture-toggle']");
        Assert.Equal(1, hw.OsKeyLeases);

        hw.SendOsKey("MetaLeft", isDown: true);
        card.WaitForAssertion(() =>
        {
            Assert.Contains("kb-cap-held", card.Find(".kb-cap[data-code='MetaLeft']").ClassList);
            Assert.Equal(1, qa.Current.UniqueKeysPressed);
        });
        hw.SendOsKey("MetaLeft", isDown: false);
        card.WaitForAssertion(() =>
        {
            Assert.DoesNotContain("kb-cap-held", card.Find(".kb-cap[data-code='MetaLeft']").ClassList);
            Assert.Contains("kb-cap-hit", card.Find(".kb-cap[data-code='MetaLeft']").ClassList);
        });

        card.Press("[data-testid='keyboard-capture-toggle']");
        Assert.Equal(0, hw.OsKeyLeases);
    }

    [Fact]
    public void PrintScreen_keyup_only_still_records_a_key_hit()
    {
        var hw = new FakePhysicalInput(Mouse);
        var qa = new PhysicalBenchQaService();
        Services.AddSingleton(new AppServices(PhysicalQa: qa, PhysicalInput: hw));
        var card = Render<RemotePCDiagnostics.UI.Shared.PhysicalBenchQaCard>(p => p
            .Add(c => c.Service, qa).Add(c => c.FilterSection, "keyboard").Add(c => c.CardShell, false));

        card.Press("[data-testid='keyboard-capture-toggle']");
        hw.SendOsKey("PrintScreen", isDown: false);
        card.WaitForAssertion(() => Assert.Equal(1, qa.Current.UniqueKeysPressed));
    }

    [Fact]
    public async Task Keyboard_auto_pass_plays_a_completion_chime_once()
    {
        var qa = new PhysicalBenchQaService();
        Services.AddSingleton(new AppServices(PhysicalQa: qa, PhysicalInput: new FakePhysicalInput(Mouse)));
        var card = Render<RemotePCDiagnostics.UI.Shared.PhysicalBenchQaCard>(p => p
            .Add(c => c.Service, qa).Add(c => c.FilterSection, "keyboard").Add(c => c.CardShell, false));

        card.Press("[data-testid='keyboard-capture-toggle']");
        var codes = card.FindAll(".kb-cap[data-code]").Select(e => e.GetAttribute("data-code")!).Distinct().ToArray();
        Assert.NotEmpty(codes);

        await card.InvokeAsync(() => card.Instance.OnKeysCaptured(new() { Pressed = codes, Peak = 1 }));
        Assert.Equal(PhysicalCheckOutcome.Passed, qa.Current.KeyboardOutcome);
        Assert.Single(JSInterop.Invocations["rpdKeyboardTest.chime"]);
    }

    [Fact]
    public void WindowsRawInputMonitor_installs_and_removes_low_level_os_key_hook()
    {
        if (!OperatingSystem.IsWindows()) return;
        using var monitor = new RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor();
        Assert.False(monitor.HasActiveOsKeyHook);
        using (var lease = monitor.SuppressOsKeys((_, _) => { }))
        {
            var deadline = DateTime.UtcNow.AddSeconds(2);
            while (!monitor.HasActiveOsKeyHook && DateTime.UtcNow < deadline)
                Thread.Sleep(20);
            Assert.True(monitor.HasActiveOsKeyHook, "Expected WH_KEYBOARD_LL hook to be installed while OS key lease is held.");
        }
        var offDeadline = DateTime.UtcNow.AddSeconds(2);
        while (monitor.HasActiveOsKeyHook && DateTime.UtcNow < offDeadline)
            Thread.Sleep(20);
        Assert.False(monitor.HasActiveOsKeyHook);
    }

    [Fact]
    public void Keyboard_is_off_raw_input_while_the_os_key_hook_is_on()
    {
        // Windows doesn't call a low-level keyboard hook for keys typed in a process that is registered for raw keyboard input: with both on,
        // Win still opened Start and Print Screen still opened Snipping Tool during the keyboard test.
        if (!OperatingSystem.IsWindows()) return;
        using var monitor = new RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor();
        using (monitor.Listen())
        {
            Assert.Null(monitor.UnavailableReason);
            Assert.True(RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor.ProcessHasRawKeyboard());
            using (monitor.SuppressOsKeys((_, _) => { }))
            {
                Assert.True(monitor.HasActiveOsKeyHook);
                Assert.False(RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor.ProcessHasRawKeyboard());
            }
            Assert.True(RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor.ProcessHasRawKeyboard());
        }
        Assert.False(RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor.ProcessHasRawKeyboard());
    }

    [Fact]
    public void Keyboard_layout_dropdown_follows_selected_language_preference()
    {
        var prefs = new RemotePCDiagnostics.Core.Preferences.PreferencesService(new RemotePCDiagnostics.Core.Preferences.MemoryPreferencesStore());
        prefs.Update(p => p with { Language = "es" });
        var qa = new PhysicalBenchQaService();
        Services.AddSingleton(new AppServices(Preferences: prefs, PhysicalQa: qa, PhysicalInput: new FakePhysicalInput(Mouse)));

        var card = Render<RemotePCDiagnostics.UI.Shared.PhysicalBenchQaCard>(p => p
            .Add(c => c.Service, qa).Add(c => c.FilterSection, "keyboard").Add(c => c.CardShell, false));
        card.Press("[data-testid='keyboard-capture-toggle']");

        string[] OptionValues() => card.FindAll("[data-testid='keyboard-layout'] option")
            .Select(o => o.GetAttribute("value")!).ToArray();

        Assert.Contains("iso-es", OptionValues());
        Assert.Contains("iso-es-la", OptionValues());
        Assert.DoesNotContain("iso-fr", OptionValues());

        prefs.Update(p => p with { Language = "pt-BR" });
        card.WaitForAssertion(() =>
        {
            var opts = OptionValues();
            Assert.Contains("abnt2", opts);
            Assert.Contains("iso-pt", opts);
            Assert.DoesNotContain("iso-es", opts);
        });
    }

    [Theory]
    [InlineData("RemotePCDiagnostics", "LAPTOP-VH1IN7UQ", true)]
    [InlineData("Remote PC Diagnostics — Portal", "LAPTOP-VH1IN7UQ", true)]
    [InlineData("LAPTOP-VH1IN7UQ - Google Chrome", "LAPTOP-VH1IN7UQ", true)]
    [InlineData("Sand", "LAPTOP-VH1IN7UQ", false)]
    [InlineData("Untitled - Notepad", "LAPTOP-VH1IN7UQ", false)]
    [InlineData("", "LAPTOP-VH1IN7UQ", false)]
    public void Rpcd_window_title_matches_app_and_local_relay_browser_tabs(string title, string machine, bool expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor.IsRpcdWindowTitle(title, machine));
    }

    [Fact]
    public void Keyboard_capture_notifies_host_page_so_master_list_tucks_and_restores()
    {
        var qa = new PhysicalBenchQaService();
        Services.AddSingleton(new AppServices(PhysicalQa: qa, PhysicalInput: new FakePhysicalInput(Mouse)));
        var states = new List<bool>();
        var card = Render<RemotePCDiagnostics.UI.Shared.PhysicalBenchQaCard>(p => p
            .Add(c => c.Service, qa)
            .Add(c => c.FilterSection, "keyboard")
            .Add(c => c.CardShell, false)
            .Add(c => c.OnKeyboardCaptureChanged, s => states.Add(s)));

        Assert.Empty(states);
        card.Press("[data-testid='keyboard-capture-toggle']");
        Assert.Equal([true], states);

        card.Press("[data-testid='keyboard-capture-toggle']");
        Assert.Equal([true, false], states);
    }

    [Theory]
    [InlineData(PointerDeviceKind.Touchscreen, @"HID\VEN_ELAN&DEV_2513\3&259B90C&0&0000", @"ACPI\VEN_ELAN&DEV_2513\2&daba3ff&1", true)]
    [InlineData(PointerDeviceKind.Pen, @"HID\VEN_WCOM&DEV_5200\1", @"ACPI\WCOM5200\1", true)]
    [InlineData(PointerDeviceKind.Touchscreen, @"HID\VID_0EEF&PID_0001\1", @"USB\VID_0EEF&PID_0001\1", false)]
    [InlineData(PointerDeviceKind.Touchpad, @"HID\ELAN010E&COL03\1", @"ACPI\ELAN010E\1", false)]
    [InlineData(PointerDeviceKind.Mouse, @"HID\VID_03F0&PID_094A\1", @"USB\VID_03F0&PID_094A\1", false)]
    public void Integrated_screen_digitizer_matches_internal_bus_touchscreens_and_pens_only(
        PointerDeviceKind kind, string instanceId, string parentId, bool expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor.IsIntegratedScreenDigitizer(kind, instanceId, parentId));
    }

    [Theory]
    [InlineData(0x80000000u, true)]  // INTERNAL
    [InlineData(0x0000000Bu, true)]  // DISPLAYPORT_EMBEDDED
    [InlineData(0x00000006u, true)]  // LVDS
    [InlineData(0x0000000Du, true)]  // UDI_EMBEDDED
    [InlineData(0x0000000Au, false)] // DISPLAYPORT_EXTERNAL
    [InlineData(0x00000005u, false)] // HDMI
    public void Internal_display_technology_identifies_embedded_panels(uint outputTechnology, bool expected)
    {
        if (!OperatingSystem.IsWindows()) return;
        Assert.Equal(expected, RemotePCDiagnostics.Core.Platform.WindowsRawInputMonitor.IsInternalDisplayTechnology(outputTechnology));
    }
}
