using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Operations;

/// <summary>
/// Builds canonical deduplication keys for <see cref="InstallFirmwareRequest"/> so that a retry
/// under a new <c>operation_id</c> joins the running firmware install instead of flashing twice.
/// </summary>
public static class FirmwareDeduplicationKey
{
    public static string FromRequest(InstallFirmwareRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);

        return request.SourceCase switch
        {
            InstallFirmwareRequest.SourceOneofCase.LinuxFwupd =>
                "fwupd",

            InstallFirmwareRequest.SourceOneofCase.WindowsUpdate =>
                BuildWindowsUpdateKey(request.WindowsUpdate),

            InstallFirmwareRequest.SourceOneofCase.VendorInstaller =>
                BuildVendorInstallerKey(request.VendorInstaller),

            _ => throw new RpcException(
                new Status(StatusCode.InvalidArgument, "InstallFirmwareRequest.source must be set."))
        };
    }

    private static string BuildWindowsUpdateKey(WindowsUpdateFirmware wua)
    {
        if (wua is null || string.IsNullOrWhiteSpace(wua.UpdateId))
        {
            throw new RpcException(
                new Status(StatusCode.InvalidArgument, "WindowsUpdateFirmware.update_id is required."));
        }

        return $"wua:{wua.UpdateId.Trim().ToLowerInvariant()}";
    }

    private static string BuildVendorInstallerKey(VendorBiosInstaller vendor)
    {
        if (vendor is null || string.IsNullOrWhiteSpace(vendor.VendorId))
        {
            throw new RpcException(
                new Status(StatusCode.InvalidArgument, "VendorBiosInstaller.vendor_id is required."));
        }

        if (vendor.InstallMode == BiosInstallMode.Unspecified ||
            !Enum.IsDefined(vendor.InstallMode))
        {
            throw new RpcException(
                new Status(StatusCode.InvalidArgument, "VendorBiosInstaller.install_mode must be a known non-unspecified value."));
        }

        var normalizedHash = vendor.HasExpectedSha256
            ? vendor.ExpectedSha256.Trim().ToLowerInvariant()
            : string.Empty;

        var normalizedPath = vendor.HasPackagePath
            ? vendor.PackagePath.Trim().Replace('/', '\\').ToLowerInvariant()
            : string.Empty;

        return $"vendor:{vendor.VendorId.Trim().ToLowerInvariant()}:{(int)vendor.InstallMode}:{normalizedHash}:{normalizedPath}";
    }
}
