using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>
/// Opens RPCD's own Agent pipe to RPCD's sandboxed Store app: the app package's SID and the low-integrity label the
/// sandbox needs to reach the pipe.
/// </summary>
[SimulationAllowed("sets the security of RPCD's own pipe; changes nothing else on the PC")]
internal static class StorePipeSecurity
{
    /// <summary>The AppContainer (package) SID of a package family, or null when there is none or it can't be derived.</summary>
    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static SecurityIdentifier? TryDerivePackageSid(string? packageFamilyName)
    {
        if (string.IsNullOrWhiteSpace(packageFamilyName))
            return null;
        IntPtr sid = IntPtr.Zero;
        try
        {
            if (DeriveAppContainerSidFromAppContainerName(packageFamilyName.Trim().ToLowerInvariant(), out sid) != 0 || sid == IntPtr.Zero)
                return null;
            return new SecurityIdentifier(sid);
        }
        catch
        {
            return null;
        }
        finally
        {
            if (sid != IntPtr.Zero)
                FreeSid(sid);
        }
    }

    [System.Runtime.Versioning.SupportedOSPlatform("windows")]
    internal static void SetLowIntegrityLabel(SafePipeHandle handle)
    {
        // S:(ML;;NW;;;LW) = mandatory label: low integrity, no write up.
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW("S:(ML;;NW;;;LW)", 1, out var sd, IntPtr.Zero))
            throw new IOException($"Could not build the pipe's integrity label (Win32 error {Marshal.GetLastWin32Error()}).");
        try
        {
            if (!GetSecurityDescriptorSacl(sd, out _, out var sacl, out _))
                throw new IOException($"Could not read the pipe's integrity label (Win32 error {Marshal.GetLastWin32Error()}).");
            const int SE_KERNEL_OBJECT = 6;
            const uint LABEL_SECURITY_INFORMATION = 0x10;
            var rc = SetSecurityInfo(handle, SE_KERNEL_OBJECT, LABEL_SECURITY_INFORMATION, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, sacl);
            if (rc != 0)
                throw new IOException($"Could not label the pipe for the sandboxed app (Win32 error {rc}).");
        }
        finally
        {
            LocalFree(sd);
        }
    }

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(string pszAppContainerName, out IntPtr ppsidAppContainerSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr pSid);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string stringSecurityDescriptor, uint stringSdRevision, out IntPtr securityDescriptor, IntPtr securityDescriptorSize);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetSecurityDescriptorSacl(IntPtr pSecurityDescriptor, out bool lpbSaclPresent, out IntPtr pSacl, out bool lpbSaclDefaulted);

    [DllImport("advapi32.dll")]
    private static extern uint SetSecurityInfo(SafePipeHandle handle, int objectType, uint securityInfo, IntPtr psidOwner, IntPtr psidGroup, IntPtr pDacl, IntPtr pSacl);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
