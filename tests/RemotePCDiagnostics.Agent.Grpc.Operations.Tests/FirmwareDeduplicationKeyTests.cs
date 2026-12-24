using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Operations.Tests;

public sealed class FirmwareDeduplicationKeyTests
{
    [Fact]
    public void FromRequest_LinuxFwupd_ReturnsCanonicalKey()
    {
        var req1 = new InstallFirmwareRequest { OperationId = "op-1", LinuxFwupd = new LinuxFwupdUpdate() };
        var req2 = new InstallFirmwareRequest { OperationId = "op-2", LinuxFwupd = new LinuxFwupdUpdate() };

        Assert.Equal("fwupd", FirmwareDeduplicationKey.FromRequest(req1));
        Assert.Equal(FirmwareDeduplicationKey.FromRequest(req1), FirmwareDeduplicationKey.FromRequest(req2));
    }

    [Fact]
    public void FromRequest_WindowsUpdate_NormalizesGuidCaseAndWhitespace()
    {
        var req1 = new InstallFirmwareRequest
        {
            OperationId = "op-1",
            WindowsUpdate = new WindowsUpdateFirmware { UpdateId = "  ABCD-1234  " }
        };
        var req2 = new InstallFirmwareRequest
        {
            OperationId = "op-2",
            WindowsUpdate = new WindowsUpdateFirmware { UpdateId = "abcd-1234" }
        };

        Assert.Equal("wua:abcd-1234", FirmwareDeduplicationKey.FromRequest(req1));
        Assert.Equal(FirmwareDeduplicationKey.FromRequest(req1), FirmwareDeduplicationKey.FromRequest(req2));
    }

    [Fact]
    public void FromRequest_VendorInstaller_NormalizesHashAndPath()
    {
        var req1 = new InstallFirmwareRequest
        {
            OperationId = "op-1",
            VendorInstaller = new VendorBiosInstaller
            {
                Vendor = BiosVendor.Hp,
                InstallMode = BiosInstallMode.HpSoftpaq,
                PackagePath = "C:/Temp/SP12345.EXE",
                ExpectedSha256 = "AABBCCDD"
            }
        };
        var req2 = new InstallFirmwareRequest
        {
            OperationId = "op-2",
            VendorInstaller = new VendorBiosInstaller
            {
                Vendor = BiosVendor.Hp,
                InstallMode = BiosInstallMode.HpSoftpaq,
                PackagePath = @"c:\temp\sp12345.exe",
                ExpectedSha256 = "aabbccdd"
            }
        };

        Assert.Equal(FirmwareDeduplicationKey.FromRequest(req1), FirmwareDeduplicationKey.FromRequest(req2));
    }

    [Fact]
    public void FromRequest_UnsetSource_ThrowsInvalidArgument()
    {
        var req = new InstallFirmwareRequest { OperationId = "op-1" };
        var ex = Assert.Throws<RpcException>(() => FirmwareDeduplicationKey.FromRequest(req));
        Assert.Equal(StatusCode.InvalidArgument, ex.StatusCode);
    }

    [Fact]
    public void FromRequest_EmptyWindowsUpdateId_ThrowsInvalidArgument()
    {
        var req = new InstallFirmwareRequest
        {
            OperationId = "op-1",
            WindowsUpdate = new WindowsUpdateFirmware { UpdateId = "   " }
        };
        var ex = Assert.Throws<RpcException>(() => FirmwareDeduplicationKey.FromRequest(req));
        Assert.Equal(StatusCode.InvalidArgument, ex.StatusCode);
    }

    [Fact]
    public void FromRequest_UnspecifiedBiosInstallMode_ThrowsInvalidArgument()
    {
        var req = new InstallFirmwareRequest
        {
            OperationId = "op-1",
            VendorInstaller = new VendorBiosInstaller
            {
                Vendor = BiosVendor.Dell,
                InstallMode = BiosInstallMode.Unspecified
            }
        };
        var ex = Assert.Throws<RpcException>(() => FirmwareDeduplicationKey.FromRequest(req));
        Assert.Equal(StatusCode.InvalidArgument, ex.StatusCode);
    }

    [Fact]
    public void FromRequest_UnspecifiedBiosVendor_ThrowsInvalidArgument()
    {
        var req = new InstallFirmwareRequest
        {
            OperationId = "op-1",
            VendorInstaller = new VendorBiosInstaller
            {
                Vendor = BiosVendor.Unspecified,
                InstallMode = BiosInstallMode.DellBiosExe
            }
        };
        var ex = Assert.Throws<RpcException>(() => FirmwareDeduplicationKey.FromRequest(req));
        Assert.Equal(StatusCode.InvalidArgument, ex.StatusCode);
    }
}
