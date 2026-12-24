using RemotePCDiagnostics.Core.DataSources;

namespace RemotePCDiagnostics.Tests;

public sealed class WqlQueryTests
{
    private static readonly WmiRow Row = WmiRow.From(new Dictionary<string, object?>
    {
        ["Name"] = "Intel(R) Sensor Hub", ["DeviceID"] = @"ACPI\PNP0C0D\2", ["Code"] = 10, ["Up"] = true, ["Off"] = false, ["Missing"] = null,
    });

    [Theory]
    [InlineData("Name = 'intel(r) sensor hub'", true)]
    [InlineData("Name LIKE '%Sensor%'", true)]
    [InlineData("Name LIKE 'Sensor%'", false)]
    [InlineData("Name LIKE 'Intel_R_ Sensor Hub'", true)]
    [InlineData(@"DeviceID LIKE 'ACPI\\PNP0C0D%'", true)]
    [InlineData("Code <> 0", true)]
    [InlineData("Code > 4 AND Code <= 10", true)]
    [InlineData("Code = 10 AND Up = FALSE", false)]
    [InlineData("Code = 1 OR (Up = TRUE AND Off != TRUE)", true)]
    [InlineData("NOT Up = TRUE", false)]
    [InlineData("Missing IS NULL", true)]
    [InlineData("Missing IS NOT NULL", false)]
    [InlineData("Missing <> 0", false)] // as in WMI: no value matches no comparison
    public void A_filter_matches_as_WMI_does(string where, bool matches)
    {
        var query = WqlQuery.Parse("SELECT Name FROM Win32_Thing WHERE " + where);
        Assert.NotNull(query?.Where);
        Assert.Equal(matches, query.Where.Matches(Row));
    }

    [Fact]
    public void Reads_the_class_and_every_property_named()
    {
        var query = WqlQuery.Parse("select Name, DeviceID from Win32_Thing where Code <> 0")!;
        Assert.Equal("Win32_Thing", query.ClassName);
        Assert.Equal(["Name", "DeviceID"], query.Properties);
        Assert.Equal(["Name", "DeviceID", "Code"], query.NamedProperties);
        Assert.Empty(WqlQuery.Parse("SELECT * FROM Win32_Thing")!.Properties);
    }

    [Theory]
    [InlineData("")]
    [InlineData("DELETE FROM Win32_Process")]
    [InlineData("SELECT Name FROM Win32_Thing WHERE")]
    [InlineData("SELECT Name FROM Win32_Thing WHERE Name = 'open")]
    [InlineData("SELECT Name FROM Win32_Thing WHERE (Code = 1")]
    [InlineData("SELECT Name FROM Win32_Thing extra")]
    [InlineData("ASSOCIATORS OF {Win32_Thing.Name='x'}")]
    public void Anything_else_is_refused(string wql) => Assert.Null(WqlQuery.Parse(wql));
}
