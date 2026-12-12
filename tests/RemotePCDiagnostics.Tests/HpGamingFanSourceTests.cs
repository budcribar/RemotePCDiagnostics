using RemotePCDiagnostics.Core.Cooling;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Tests;

public sealed class HpGamingFanSourceTests
{
    /// <summary>HP's BIOS gaming command: each query answers from the given function (code, data), or "not supported".</summary>
    private sealed class FakeBios(Func<int, byte[], (int, byte[]?)>? count = null, Func<int, byte[], (int, byte[]?)>? speed = null, Func<int, byte[], (int, byte[]?)>? victus = null) : IHpBiosCalls
    {
        public List<(int Query, byte Fan)> Calls { get; } = [];
        public (int Code, byte[]? Data) Call(int command, int query, byte[] input)
        {
            Assert.Equal(HpGamingFanSource.GamingCommand, command);
            Calls.Add((query, input[0]));
            var f = query switch
            {
                HpGamingFanSource.FanCountQuery => count,
                HpGamingFanSource.FanSpeedQuery => speed,
                HpGamingFanSource.VictusSFanSpeedQuery => victus,
                _ => null,
            };
            return f is null ? (4, null) : f(query, input);
        }
    }

    private static byte[] Rpm(int rpm) => [0, 0, (byte)(rpm >> 8), (byte)(rpm & 0xFF)];

    private static (HpGamingFanSource Source, Action Tick) Make(IHpBiosCalls bios)
    {
        var now = DateTimeOffset.UnixEpoch;
        return (new HpGamingFanSource(bios, now: () => now), () => now += TimeSpan.FromSeconds(5));
    }

    [Fact]
    public void An_omen_reads_each_fan_with_query_0x11_high_byte_first()
    {
        var bios = new FakeBios(count: (_, _) => (0, [2, 0, 0, 0]), speed: (_, i) => (0, Rpm(i[0] == 0 ? 2600 : 3100)));
        var (src, _) = Make(bios);
        var r = src.Read();
        Assert.Equal([2600d, 3100d], r.Select(x => x.Value!.Value));
        Assert.All(r, x => Assert.Equal(SensorKind.Fan, x.SensorType));
        Assert.Equal(["Fan 1 speed", "Fan 2 speed"], r.Select(x => x.FriendlyName));
    }

    [Fact]
    public void Firmware_that_answers_done_with_zeros_never_shows_a_fan()
    {
        // The OmniBook X answers HP's gaming queries "done" without doing anything: a 0 RPM fan there would fail the Cooling test.
        var (src, tick) = Make(new FakeBios(count: (_, _) => (0, [0, 0, 0, 0]), speed: (_, _) => (0, new byte[128])));
        for (var i = 0; i < 5; i++) { Assert.Empty(src.Read()); tick(); }
    }

    [Fact]
    public void A_stopped_fan_shows_0_once_it_has_spun_and_implausible_speeds_never_show()
    {
        var rpm = 2000;
        var (src, tick) = Make(new FakeBios(speed: (_, i) => (0, Rpm(i[0] == 0 ? rpm : 40000))));
        Assert.Equal([2000d], src.Read().Select(x => x.Value!.Value));
        rpm = 0; tick();
        var stopped = Assert.Single(src.Read());
        Assert.Equal(0, stopped.Value);
        Assert.Equal(2000, stopped.Max);
    }

    [Fact]
    public void Victus_s_falls_back_to_query_0x2d_in_hundreds_of_rpm()
    {
        var (src, _) = Make(new FakeBios(victus: (_, _) => (0, [25, 31, 0, 0])));
        Assert.Equal([2500d, 3100d], src.Read().Select(x => x.Value!.Value));
    }

    [Fact]
    public void An_hp_without_the_gaming_interface_is_off_after_one_probe()
    {
        var bios = new FakeBios();
        var (src, tick) = Make(bios);
        Assert.Empty(src.Read());
        var probes = bios.Calls.Count;
        tick();
        Assert.Empty(src.Read());
        Assert.Equal(probes, bios.Calls.Count);
    }

    [Fact]
    public void Reads_are_cached_for_the_poll_interval()
    {
        var bios = new FakeBios(speed: (_, _) => (0, Rpm(2000)));
        var (src, tick) = Make(bios);
        src.Read();
        var calls = bios.Calls.Count;
        src.Read();
        Assert.Equal(calls, bios.Calls.Count);
        tick();
        src.Read();
        Assert.True(bios.Calls.Count > calls);
    }

    [Fact]
    public void First_fan_source_uses_the_first_that_reads()
    {
        var hp = new HpGamingFanSource(new FakeBios(count: (_, _) => (0, [1, 0, 0, 0]), speed: (_, _) => (0, Rpm(1800))));
        var r = new FirstFanSource(new NoEcFanSource(), hp).Read();
        Assert.Equal(1800, Assert.Single(r).Value);
        Assert.Empty(new FirstFanSource(new NoEcFanSource()).Read());
    }
}
