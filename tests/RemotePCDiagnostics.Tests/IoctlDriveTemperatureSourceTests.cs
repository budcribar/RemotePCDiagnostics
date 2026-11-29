using System.Buffers.Binary;
using System.Text;
using RemotePCDiagnostics.Core.Sensors;

namespace RemotePCDiagnostics.Tests;

public class IoctlDriveTemperatureSourceTests
{
    private static byte[] TemperatureDescriptor(params (ushort Index, short Celsius)[] entries)
    {
        var d = new byte[24 + entries.Length * 16];
        BinaryPrimitives.WriteUInt32LittleEndian(d, (uint)d.Length);
        BinaryPrimitives.WriteUInt32LittleEndian(d.AsSpan(4), (uint)d.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(d.AsSpan(12), (ushort)entries.Length);
        for (var i = 0; i < entries.Length; i++)
        {
            BinaryPrimitives.WriteUInt16LittleEndian(d.AsSpan(24 + i * 16), entries[i].Index);
            BinaryPrimitives.WriteInt16LittleEndian(d.AsSpan(24 + i * 16 + 2), entries[i].Celsius);
        }
        return d;
    }

    [Fact]
    public void The_composite_temperature_is_the_drive_temperature()
    {
        Assert.Equal(41, IoctlDriveTemperatureSource.ParseTemperature(TemperatureDescriptor((0, 41), (1, 55))));
    }

    [Fact]
    public void Without_a_composite_entry_the_hottest_plausible_sensor_counts()
    {
        Assert.Equal(48, IoctlDriveTemperatureSource.ParseTemperature(TemperatureDescriptor((1, 0), (2, 48), (3, 39))));
    }

    [Fact]
    public void A_short_or_empty_answer_has_no_temperature()
    {
        Assert.Null(IoctlDriveTemperatureSource.ParseTemperature(new byte[10]));
        Assert.Null(IoctlDriveTemperatureSource.ParseTemperature(TemperatureDescriptor()));
        Assert.Null(IoctlDriveTemperatureSource.ParseTemperature(TemperatureDescriptor((0, 0))));
        // InfoCount larger than the bytes returned: only whole entries are read.
        var truncated = TemperatureDescriptor((0, 40));
        BinaryPrimitives.WriteUInt16LittleEndian(truncated.AsSpan(12), 5);
        Assert.Equal(40, IoctlDriveTemperatureSource.ParseTemperature(truncated));
    }

    [Theory]
    [InlineData("", "SAMSUNG MZVL2512HCJQ", "SAMSUNG MZVL2512HCJQ")]
    [InlineData("ATA", "WDC WD10EZEX", "WDC WD10EZEX")]
    [InlineData("SanDisk", "Ultra", "SanDisk Ultra")]
    public void The_drive_is_named_by_vendor_and_product(string vendor, string product, string expected)
    {
        var d = new byte[256];
        var at = 64;
        if (vendor.Length > 0)
        {
            BinaryPrimitives.WriteInt32LittleEndian(d.AsSpan(12), at);
            Encoding.ASCII.GetBytes(vendor).CopyTo(d, at);
            at += vendor.Length + 1;
        }
        BinaryPrimitives.WriteInt32LittleEndian(d.AsSpan(16), at);
        Encoding.ASCII.GetBytes(product + "   ").CopyTo(d, at);
        Assert.Equal(expected, IoctlDriveTemperatureSource.ParseModel(d));
    }
}
