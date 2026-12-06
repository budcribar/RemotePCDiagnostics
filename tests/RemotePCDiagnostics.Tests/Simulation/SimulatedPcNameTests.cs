using System.Text.Json;
using RemotePCDiagnostics.Core.Recording;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Tests.Simulation;

public class SimulatedPcNameTests
{
    [Theory]
    [InlineData("<pc:d5a3a4> (HP OmniBook X)", "LAB-1 (simulated) (HP OmniBook X)")]
    [InlineData("\\\\<pc:d5a3a4>\\root\\cimv2 and <pc:0a1b2c>", "\\\\LAB-1 (simulated)\\root\\cimv2 and LAB-1 (simulated)")]
    [InlineData("<Computer>&lt;pc:d5a3a4&gt;</Computer>", "<Computer>LAB-1 (simulated)</Computer>")]
    [InlineData("<user:7ef9af> and <pc:> and <pc:not an id> and <pc:d5", "<user:7ef9af> and <pc:> and <pc:not an id> and <pc:d5")]
    public void The_recorded_pc_placeholder_reads_as_the_simulated_name(string recorded, string shown) =>
        Assert.Equal(shown, SimulatedPcName.Replace(recorded, "LAB-1 (simulated)"));

    [Fact]
    public void Xml_text_gets_the_name_escaped()
        => Assert.Equal("<Computer>A&amp;B</Computer>", SimulatedPcName.Replace("<Computer>&lt;pc:d5a3a4&gt;</Computer>", "A&B"));

    [Fact]
    public void Wmi_rows_and_output_are_renamed_and_untouched_calls_stay_the_same_instance()
    {
        var call = new RecordedCall
        {
            Kind = RecordedCall.WmiKind,
            StdOut = "host <pc:d5a3a4>",
            Rows = [new() { ["Name"] = JsonSerializer.SerializeToElement("<pc:d5a3a4>"), ["Cores"] = JsonSerializer.SerializeToElement(8) }],
        };
        var shown = SimulatedPcName.Apply(call, "LAB-2");
        Assert.Equal("host LAB-2", shown.StdOut);
        Assert.Equal("LAB-2", shown.Rows![0]["Name"].GetString());
        Assert.Equal(8, shown.Rows[0]["Cores"].GetInt32());

        var plain = new RecordedCall { Kind = RecordedCall.ProcessKind, StdOut = "nothing personal" };
        Assert.Same(plain, SimulatedPcName.Apply(plain, "LAB-2"));
    }
}
