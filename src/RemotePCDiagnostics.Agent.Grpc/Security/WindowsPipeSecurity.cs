using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace RemotePCDiagnostics.Agent.Grpc.Security;

/// <summary>
/// Builds Windows named-pipe DACLs and AppContainer low-integrity labels matching
/// <c>AdminPipeServer.CreateSecuredServerStream</c> and <c>StorePipeSecurity</c>.
/// </summary>
public static class WindowsPipeSecurity
{
    [SupportedOSPlatform("windows")]
    public static PipeSecurity CreatePipeSecurity(
        bool allowInteractiveUsers = false,
        string? allowedClientSid = null,
        string? storePackageFamilyName = null)
    {
        var security = new PipeSecurity();
        var adminsSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var systemSid = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var anonymousSid = new SecurityIdentifier(WellKnownSidType.AnonymousSid, null);

        security.AddAccessRule(new PipeAccessRule(adminsSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(systemSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(anonymousSid, PipeAccessRights.FullControl, AccessControlType.Deny));

        using (var currentIdentity = WindowsIdentity.GetCurrent())
        {
            if (currentIdentity.User is { } currentUserSid)
                security.AddAccessRule(new PipeAccessRule(currentUserSid, PipeAccessRights.FullControl, AccessControlType.Allow));
        }

        if (allowInteractiveUsers)
        {
            var interactiveSid = new SecurityIdentifier(WellKnownSidType.InteractiveSid, null);
            security.AddAccessRule(new PipeAccessRule(interactiveSid, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        }

        if (!string.IsNullOrWhiteSpace(allowedClientSid))
        {
            try
            {
                var clientSid = new SecurityIdentifier(allowedClientSid);
                security.AddAccessRule(new PipeAccessRule(clientSid, PipeAccessRights.ReadWrite, AccessControlType.Allow));
            }
            catch
            {
                // Ignore malformed SID; caller policy interceptor still enforces PID/path/package checks.
            }
        }

        var storePackageSid = TryDerivePackageSid(storePackageFamilyName);
        if (storePackageSid is not null)
            security.AddAccessRule(new PipeAccessRule(storePackageSid, PipeAccessRights.ReadWrite, AccessControlType.Allow));

        return security;
    }

    [SupportedOSPlatform("windows")]
    public static SecurityIdentifier? TryDerivePackageSid(string? packageFamilyName)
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

    [SupportedOSPlatform("windows")]
    public static void SetLowIntegrityLabel(SafePipeHandle handle)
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
