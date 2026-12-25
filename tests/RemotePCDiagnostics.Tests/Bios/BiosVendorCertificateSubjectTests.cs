using System.Security.Cryptography.X509Certificates;
using RemotePCDiagnostics.Core.Bios;
using RemotePCDiagnostics.Core.Session;
using Xunit;

namespace RemotePCDiagnostics.Tests.Bios;

/// <summary>
/// The accepted signer names match what vendors really use. Each subject is the DER subject name of the certificate that
/// signed the named package, read from the vendor's own download site on Dec 24, 2026.
/// </summary>
public sealed class BiosVendorCertificateSubjectTests
{
    [Theory]
    [InlineData(BiosAgentInstallModes.HpSoftPaq, "sp101230.exe", "HP Inc.",
        "MFoxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlhMRIwEAYDVQQHEwlQYWxvIEFsdG8xEDAOBgNVBAoTB0hQIEluYy4xEDAOBgNVBAMTB0hQIEluYy4=")]
    [InlineData(BiosAgentInstallModes.HpSoftPaq, "sp100003.exe", "HP Inc.",
        "MHUxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpDYWxpZm9ybmlhMRIwEAYDVQQHEwlQYWxvIEFsdG8xEDAOBgNVBAoTB0hQIEluYy4xGTAXBgNVBAsTEEhQIEN5YmVyc2VjdXJpdHkxEDAOBgNVBAMTB0hQIEluYy4=")]
    [InlineData(BiosAgentInstallModes.DellBiosExe, "Precision_3240_1.26.0.exe", "Dell Technologies Inc.",
        "MHQxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIEwVUZXhhczETMBEGA1UEBxMKUm91bmQgUm9jazEfMB0GA1UEChMWRGVsbCBUZWNobm9sb2dpZXMgSW5jLjEfMB0GA1UEAxMWRGVsbCBUZWNobm9sb2dpZXMgSW5jLg==")]
    [InlineData(BiosAgentInstallModes.DellBiosExe, "XPS_13_9310_3.25.0.exe", "Dell Technologies Inc.",
        "MIHvMQswCQYDVQQGEwJVUzEOMAwGA1UECBMFVGV4YXMxEzARBgNVBAcTClJvdW5kIFJvY2sxEzARBgsrBgEEAYI3PAIBAxMCVVMxGTAXBgsrBgEEAYI3PAIBAhMIRGVsYXdhcmUxHzAdBgNVBAoTFkRlbGwgVGVjaG5vbG9naWVzIEluYy4xHTAbBgNVBA8TFFByaXZhdGUgT3JnYW5pemF0aW9uMRgwFgYDVQQLEw9DbGllbnQgU29mdHdhcmUxEDAOBgNVBAUTBzUyODAzOTQxHzAdBgNVBAMTFkRlbGwgVGVjaG5vbG9naWVzIEluYy4=")]
    [InlineData(BiosAgentInstallModes.DellBiosExe, "5130A07_64Bit.exe", "Dell Inc",
        "MFgxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIEwVUZXhhczETMBEGA1UEBxMKUm91bmQgUm9jazERMA8GA1UEChMIRGVsbCBJbmMxETAPBgNVBAMTCERlbGwgSW5j")]
    [InlineData(BiosAgentInstallModes.DellBiosExe, "R5500A11.exe", "Dell Inc.",
        "MGgxCzAJBgNVBAYTAlVTMQ4wDAYDVQQIEwVUZXhhczETMBEGA1UEBxMKUm91bmQgUm9jazESMBAGA1UEChMJRGVsbCBJbmMuMQwwCgYDVQQLEwNDSVMxEjAQBgNVBAMTCURlbGwgSW5jLg==")]
    [InlineData(BiosAgentInstallModes.LenovoPackageCommand, "jtcn60ww.exe", "Lenovo",
        "MGwxCzAJBgNVBAYTAlVTMRcwFQYDVQQIEw5Ob3J0aCBDYXJvbGluYTEUMBIGA1UEBxMLTW9ycmlzdmlsbGUxDzANBgNVBAoTBkxlbm92bzEMMAoGA1UECxMDRzI5MQ8wDQYDVQQDEwZMZW5vdm8=")]
    [InlineData(BiosAgentInstallModes.LenovoPackageCommand, "s07jy6eusa.exe", "LENOVO",
        "MF4xCzAJBgNVBAYTAlVTMRcwFQYDVQQIEw5Ob3J0aCBDYXJvbGluYTEUMBIGA1UEBxMLTW9ycmlzdmlsbGUxDzANBgNVBAoTBkxFTk9WTzEPMA0GA1UEAxMGTEVOT1ZP")]
    [InlineData(BiosAgentInstallModes.MicrosoftSurfaceMsi, "SurfaceLaptop7_ARM_Win11_26100_26.101.6391.0.msi", "Microsoft Corporation",
        "MHQxCzAJBgNVBAYTAlVTMRMwEQYDVQQIEwpXYXNoaW5ndG9uMRAwDgYDVQQHEwdSZWRtb25kMR4wHAYDVQQKExVNaWNyb3NvZnQgQ29ycG9yYXRpb24xHjAcBgNVBAMTFU1pY3Jvc29mdCBDb3Jwb3JhdGlvbg==")]
    [InlineData(BiosAgentInstallModes.FrameworkBiosExe, "Framework_Laptop_16_Amd_Ryzen7040_BIOS_4.05.exe", "Framework Computer Inc",
        "MIHdMQswCQYDVQQGEwJVUzETMBEGA1UECAwKQ2FsaWZvcm5pYTEWMBQGA1UEBwwNU2FuIEZyYW5jaXNjbzEfMB0GA1UECgwWRnJhbWV3b3JrIENvbXB1dGVyIEluYzEQMA4GA1UEBRMHNzc2MTI0MTEfMB0GA1UEAwwWRnJhbWV3b3JrIENvbXB1dGVyIEluYzEdMBsGA1UEDwwUUHJpdmF0ZSBPcmdhbml6YXRpb24xGTAXBgsrBgEEAYI3PAIBAgwIRGVsYXdhcmUxEzARBgsrBgEEAYI3PAIBAxMCVVM=")]
    [InlineData(BiosAgentInstallModes.FrameworkBiosExe, "Framework_Laptop_11th_Gen_Intel_Core_BIOS_3.17.exe", "Framework Computer LLC",
        "MIHwMQswCQYDVQQGEwJVUzETMBEGA1UECAwKQ2FsaWZvcm5pYTETMBEGA1UEBwwKQnVybGluZ2FtZTEfMB0GA1UECgwWRnJhbWV3b3JrIENvbXB1dGVyIExMQzEUMBIGA1UECwwLRW5naW5lZXJpbmcxEDAOBgNVBAUTBzc3NjEyNDExHzAdBgNVBAMMFkZyYW1ld29yayBDb21wdXRlciBMTEMxHTAbBgNVBA8MFFByaXZhdGUgT3JnYW5pemF0aW9uMRkwFwYLKwYBBAGCNzwCAQIMCERlbGF3YXJlMRMwEQYLKwYBBAGCNzwCAQMTAlVT")]
    public void Real_vendor_package_signer_is_accepted(string mode, string package, string organization, string subjectDer)
    {
        var actual = WinVerifyTrustSignatureVerifier.OrganizationOf(new X500DistinguishedName(Convert.FromBase64String(subjectDer)));

        Assert.Equal(organization, actual);
        Assert.True(
            WinVerifyTrustSignatureVerifier.IsAllowedSignerOrganization(actual, BiosAgentInstallModes.AllowedSignerOrganizations(mode)),
            $"{package} is signed by '{actual}', which {mode} doesn't accept.");
    }

    /// <summary>Firmware tool makers sign flash tools for many brands, so their name doesn't identify a Framework package.</summary>
    [Theory]
    [InlineData("Insyde Software Corp.")]
    [InlineData("Phoenix Technologies Inc")]
    public void Firmware_tool_makers_are_not_package_signers(string organization)
    {
        foreach (var vendor in new[] { "hp", "dell", "lenovo", "microsoft", "framework" })
            Assert.False(WinVerifyTrustSignatureVerifier.IsAllowedSignerOrganization(organization, BiosAgentInstallModes.AllowedSignerOrganizationsForVendor(vendor)), vendor);
    }
}
