using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace RemotePCDiagnostics.Agent.Grpc.Security;

/// <summary>
/// Builds Windows named-pipe DACLs and AppContainer low-integrity labels (see also
/// <c>StorePipeSecurity</c>).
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

    /// <summary>
    /// Creates one instance of a pipe that a sandboxed (low integrity) app can open. The label is part of the descriptor the pipe is created with.
    /// Setting it on the finished pipe needs WRITE_OWNER, and in CreateNamedPipe that bit (0x00080000) also means
    /// FILE_FLAG_FIRST_PIPE_INSTANCE: Windows then refuses a second instance while one app is connected.
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static NamedPipeServerStream CreateLabelledPipe(string name, PipeSecurity security, bool firstInstance)
    {
        // ML;;NW;;;LW = mandatory label: low integrity, no write up.
        var sddl = security.GetSecurityDescriptorSddlForm(AccessControlSections.Access) + "S:(ML;;NW;;;LW)";
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out var descriptor, IntPtr.Zero))
            throw new IOException($"Could not build the pipe's security descriptor (Win32 error {Marshal.GetLastWin32Error()}).");
        try
        {
            const uint PIPE_ACCESS_DUPLEX = 0x3;
            const uint FILE_FLAG_OVERLAPPED = 0x40000000;
            const uint FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000;
            const uint PIPE_TYPE_BYTE = 0;
            const uint PIPE_UNLIMITED_INSTANCES = 255;
            const uint BufferSize = 65536;

            var attributes = new SECURITY_ATTRIBUTES
            {
                Length = Marshal.SizeOf<SECURITY_ATTRIBUTES>(),
                SecurityDescriptor = descriptor,
                InheritHandle = 0,
            };
            var openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (firstInstance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
            var handle = CreateNamedPipeW($@"\\.\pipe\{name}", openMode, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, BufferSize, BufferSize, 0, ref attributes);
            if (handle.IsInvalid)
            {
                var error = Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new IOException($"Could not create the pipe '{name}' (Win32 error {error}).");
            }

            try
            {
                return new NamedPipeServerStream(PipeDirection.InOut, isAsync: true, isConnected: false, handle);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        }
        finally
        {
            LocalFree(descriptor);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SECURITY_ATTRIBUTES
    {
        public int Length;
        public IntPtr SecurityDescriptor;
        public int InheritHandle;
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafePipeHandle CreateNamedPipeW(string name, uint openMode, uint pipeMode, uint maxInstances,
        uint outBufferSize, uint inBufferSize, uint defaultTimeout, ref SECURITY_ATTRIBUTES securityAttributes);

    [DllImport("userenv.dll", CharSet = CharSet.Unicode)]
    private static extern int DeriveAppContainerSidFromAppContainerName(string pszAppContainerName, out IntPtr ppsidAppContainerSid);

    [DllImport("advapi32.dll")]
    private static extern IntPtr FreeSid(IntPtr pSid);

    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string stringSecurityDescriptor, uint stringSdRevision, out IntPtr securityDescriptor, IntPtr securityDescriptorSize);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr hMem);
}
