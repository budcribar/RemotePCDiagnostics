using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Text.Json.Serialization;
using RemotePCDiagnostics.Core.Simulation;

namespace RemotePCDiagnostics.Core.Session;

/// <summary>One installed Windows Store / MSIX package returned by <see cref="AllUsersPackagesReader"/>.</summary>
public sealed record AllUsersPackageEntry(
    [property: JsonPropertyName("name")] string Name,
    [property: JsonPropertyName("displayName")] string DisplayName,
    [property: JsonPropertyName("packageFullName")] string PackageFullName,
    [property: JsonPropertyName("version")] string Version,
    [property: JsonPropertyName("publisher")] string Publisher,
    [property: JsonPropertyName("architecture")] string Architecture,
    [property: JsonPropertyName("isFramework")] bool IsFramework,
    [property: JsonPropertyName("installLocation")] string InstallLocation,
    [property: JsonPropertyName("installedForUsers")] int InstalledForUsers);

/// <summary>JSON payload returned by <see cref="ListAllUsersPackagesAction"/>.</summary>
public sealed record AllUsersPackagesPayload(
    [property: JsonPropertyName("packages")] IReadOnlyList<AllUsersPackageEntry> Packages);

/// <summary>
/// Lists installed Windows Store / MSIX packages natively via WinRT <c>Windows.Management.Deployment.PackageManager</c>,
/// avoiding PowerShell startup overhead while staying compatible with cross-platform <c>net11.0</c>.
/// </summary>
[SimulationAllowed("Reads installed Windows Store packages via WinRT PackageManager; simulation replaces elevated Agent operations.")]
public static unsafe class AllUsersPackagesReader
{
    private const string PackageManagerClassName = "Windows.Management.Deployment.PackageManager";
    private const int RoInitMultithreaded = 1;
    private const int RpcEChangedMode = unchecked((int)0x80010106);

    // Verified against Windows SDK 10.0.26100.0 winrt headers:
    // windows.management.deployment.h, windows.applicationmodel.h, windows.storage.h
    private static readonly Guid IidIPackageManager = new("9a7d4b65-5e8f-4fc7-a2e5-7f6925cb8b53");
    private static readonly Guid IidIPackage8 = new("2c584f7b-ce2a-4be6-a093-77cfbb2a7ea1");
    private static readonly Guid IidIStorageItem = new("4207a996-ca2f-42f7-bde8-8b10457a7f30");

    [StructLayout(LayoutKind.Sequential)]
    private struct PackageVersion
    {
        public ushort Major;
        public ushort Minor;
        public ushort Build;
        public ushort Revision;
    }

    /// <summary>
    /// Enumerates packages installed across all users (<c>PackageManager.FindPackages()</c>, requires elevation).
    /// </summary>
    [SupportedOSPlatform("windows")]
    public static IReadOnlyList<AllUsersPackageEntry> ReadAllUsers(bool includeFrameworks, CancellationToken ct = default) =>
        ReadCore(allUsers: true, includeFrameworks, ct);

    /// <summary>
    /// Enumerates packages installed for the current user (<c>PackageManager.FindPackagesForUser("")</c>, works without elevation).
    /// </summary>
    [SupportedOSPlatform("windows")]
    internal static IReadOnlyList<AllUsersPackageEntry> ReadCurrentUser(bool includeFrameworks, CancellationToken ct = default) =>
        ReadCore(allUsers: false, includeFrameworks, ct);

    [SupportedOSPlatform("windows")]
    private static IReadOnlyList<AllUsersPackageEntry> ReadCore(bool allUsers, bool includeFrameworks, CancellationToken ct)
    {
        var initHr = RoInitialize(RoInitMultithreaded);
        var shouldUninit = initHr >= 0; // S_OK or S_FALSE; RPC_E_CHANGED_MODE means already initialized as STA (do not uninit)
        if (!shouldUninit && initHr != RpcEChangedMode)
            Marshal.ThrowExceptionForHR(initHr);

        nint hClassName = 0;
        nint inspectable = 0;
        nint packageManager = 0;
        nint iterable = 0;
        nint iterator = 0;
        nint hEmptyUser = 0;
        try
        {
            var hr = WindowsCreateString(PackageManagerClassName, (uint)PackageManagerClassName.Length, out hClassName);
            CheckHr(hr, "WindowsCreateString(PackageManager)");

            hr = RoActivateInstance(hClassName, out inspectable);
            CheckHr(hr, "RoActivateInstance(PackageManager)");

            hr = QueryInterface(inspectable, IidIPackageManager, out packageManager);
            CheckHr(hr, "QueryInterface(IPackageManager)");

            if (allUsers)
            {
                // IPackageManager::FindPackages (vtable slot 11)
                var findPackages = (delegate* unmanaged[Stdcall]<nint, nint*, int>)Vtbl(packageManager, 11);
                hr = findPackages(packageManager, &iterable);
                CheckHr(hr, "IPackageManager.FindPackages");
            }
            else
            {
                // IPackageManager::FindPackagesByUserSecurityId (vtable slot 12) with empty string = current user
                hr = WindowsCreateString(string.Empty, 0, out hEmptyUser);
                CheckHr(hr, "WindowsCreateString(empty)");
                var findByUser = (delegate* unmanaged[Stdcall]<nint, nint, nint*, int>)Vtbl(packageManager, 12);
                hr = findByUser(packageManager, hEmptyUser, &iterable);
                CheckHr(hr, "IPackageManager.FindPackagesByUserSecurityId");
            }

            if (iterable == 0)
                return [];

            // IIterable<Package>::First (vtable slot 6)
            var first = (delegate* unmanaged[Stdcall]<nint, nint*, int>)Vtbl(iterable, 6);
            hr = first(iterable, &iterator);
            CheckHr(hr, "IIterable<Package>.First");

            if (iterator == 0)
                return [];

            var getHasCurrent = (delegate* unmanaged[Stdcall]<nint, byte*, int>)Vtbl(iterator, 7);
            var getCurrent = (delegate* unmanaged[Stdcall]<nint, nint*, int>)Vtbl(iterator, 6);
            var moveNext = (delegate* unmanaged[Stdcall]<nint, byte*, int>)Vtbl(iterator, 8);

            var result = new List<AllUsersPackageEntry>();
            byte hasCurrent = 0;
            hr = getHasCurrent(iterator, &hasCurrent);
            CheckHr(hr, "IIterator<Package>.get_HasCurrent");

            while (hasCurrent != 0)
            {
                ct.ThrowIfCancellationRequested();

                nint package = 0;
                try
                {
                    if (getCurrent(iterator, &package) >= 0 && package != 0)
                    {
                        var entry = TryReadPackage(packageManager, package, allUsers, includeFrameworks);
                        if (entry is not null)
                            result.Add(entry);
                    }
                }
                finally
                {
                    Release(ref package);
                }

                hasCurrent = 0;
                if (moveNext(iterator, &hasCurrent) < 0)
                    break;
            }

            return result;
        }
        finally
        {
            Release(ref iterator);
            Release(ref iterable);
            Release(ref packageManager);
            Release(ref inspectable);
            DeleteHString(ref hEmptyUser);
            DeleteHString(ref hClassName);
            if (shouldUninit)
                RoUninitialize();
        }
    }

    private static AllUsersPackageEntry? TryReadPackage(nint packageManager, nint package, bool queryUsers, bool includeFrameworks)
    {
        // IPackage::get_IsFramework (vtable slot 8)
        byte isFrameworkByte = 0;
        var getIsFramework = (delegate* unmanaged[Stdcall]<nint, byte*, int>)Vtbl(package, 8);
        var isFramework = getIsFramework(package, &isFrameworkByte) >= 0 && isFrameworkByte != 0;
        if (!includeFrameworks && isFramework)
            return null;

        nint packageId = 0;
        try
        {
            // IPackage::get_Id (vtable slot 6)
            var getId = (delegate* unmanaged[Stdcall]<nint, nint*, int>)Vtbl(package, 6);
            if (getId(package, &packageId) < 0 || packageId == 0)
                return null;

            var name = ReadHStringProperty(packageId, 6);           // IPackageId::get_Name
            var version = ReadVersion(packageId);                   // IPackageId::get_Version (slot 7)
            var architecture = ReadArchitecture(packageId);         // IPackageId::get_Architecture (slot 8)
            var publisher = ReadHStringProperty(packageId, 10);     // IPackageId::get_Publisher
            var fullName = ReadHStringProperty(packageId, 12);      // IPackageId::get_FullName

            var installLocation = ReadInstallLocation(package);
            var installedForUsers = queryUsers && !string.IsNullOrEmpty(fullName)
                ? CountUsers(packageManager, fullName)
                : 1;

            return new AllUsersPackageEntry(
                Name: name,
                DisplayName: name,
                PackageFullName: fullName,
                Version: version,
                Publisher: publisher,
                Architecture: architecture,
                IsFramework: isFramework,
                InstallLocation: installLocation,
                InstalledForUsers: installedForUsers);
        }
        finally
        {
            Release(ref packageId);
        }
    }

    private static string ReadVersion(nint packageId)
    {
        PackageVersion v = default;
        var getVersion = (delegate* unmanaged[Stdcall]<nint, PackageVersion*, int>)Vtbl(packageId, 7);
        return getVersion(packageId, &v) >= 0 ? $"{v.Major}.{v.Minor}.{v.Build}.{v.Revision}" : string.Empty;
    }

    private static string ReadArchitecture(nint packageId)
    {
        int arch = 65535;
        var getArch = (delegate* unmanaged[Stdcall]<nint, int*, int>)Vtbl(packageId, 8);
        if (getArch(packageId, &arch) < 0)
            return "Unknown";
        return FormatArchitecture(arch);
    }

    internal static string FormatArchitecture(int arch) => arch switch
    {
        0 => "X86",
        5 => "Arm",
        9 => "X64",
        11 => "Neutral",
        12 => "Arm64",
        14 => "X86OnArm64",
        _ => "Unknown",
    };

    private static string ReadInstallLocation(nint package)
    {
        // Prefer IPackage8::get_InstalledPath (vtable slot 9): avoids opening a StorageFolder handle on protected paths.
        nint package8 = 0;
        try
        {
            if (QueryInterface(package, IidIPackage8, out package8) >= 0 && package8 != 0)
            {
                var path = ReadHStringProperty(package8, 9);
                if (!string.IsNullOrEmpty(path))
                    return path;
            }
        }
        finally
        {
            Release(ref package8);
        }

        // Fallback for older Windows 10 builds without IPackage8: IPackage::get_InstalledLocation -> IStorageItem::get_Path.
        nint storageFolder = 0;
        nint storageItem = 0;
        try
        {
            var getLocation = (delegate* unmanaged[Stdcall]<nint, nint*, int>)Vtbl(package, 7);
            if (getLocation(package, &storageFolder) >= 0 && storageFolder != 0
                && QueryInterface(storageFolder, IidIStorageItem, out storageItem) >= 0 && storageItem != 0)
            {
                return ReadHStringProperty(storageItem, 12);
            }
        }
        finally
        {
            Release(ref storageItem);
            Release(ref storageFolder);
        }

        return string.Empty;
    }

    private static int CountUsers(nint packageManager, string packageFullName)
    {
        nint hFullName = 0;
        nint usersIterable = 0;
        nint usersIterator = 0;
        try
        {
            if (WindowsCreateString(packageFullName, (uint)packageFullName.Length, out hFullName) < 0)
                return 1;

            // IPackageManager::FindUsers (vtable slot 15)
            var findUsers = (delegate* unmanaged[Stdcall]<nint, nint, nint*, int>)Vtbl(packageManager, 15);
            if (findUsers(packageManager, hFullName, &usersIterable) < 0 || usersIterable == 0)
                return 1;

            var first = (delegate* unmanaged[Stdcall]<nint, nint*, int>)Vtbl(usersIterable, 6);
            if (first(usersIterable, &usersIterator) < 0 || usersIterator == 0)
                return 1;

            var getHasCurrent = (delegate* unmanaged[Stdcall]<nint, byte*, int>)Vtbl(usersIterator, 7);
            var moveNext = (delegate* unmanaged[Stdcall]<nint, byte*, int>)Vtbl(usersIterator, 8);

            byte hasCurrent = 0;
            if (getHasCurrent(usersIterator, &hasCurrent) < 0)
                return 1;

            var count = 0;
            while (hasCurrent != 0)
            {
                count++;
                hasCurrent = 0;
                if (moveNext(usersIterator, &hasCurrent) < 0)
                    break;
            }

            return count > 0 ? count : 1;
        }
        finally
        {
            Release(ref usersIterator);
            Release(ref usersIterable);
            DeleteHString(ref hFullName);
        }
    }

    private static string ReadHStringProperty(nint comObject, int vtableSlot)
    {
        nint hstr = 0;
        try
        {
            var getter = (delegate* unmanaged[Stdcall]<nint, nint*, int>)Vtbl(comObject, vtableSlot);
            if (getter(comObject, &hstr) < 0 || hstr == 0)
                return string.Empty;
            var ptr = WindowsGetStringRawBuffer(hstr, out var len);
            return ptr == 0 || len == 0 ? string.Empty : Marshal.PtrToStringUni(ptr, (int)len);
        }
        finally
        {
            DeleteHString(ref hstr);
        }
    }

    private static nint Vtbl(nint comObject, int slot) => (*((nint**)comObject))[slot];

    private static int QueryInterface(nint comObject, Guid iid, out nint result)
    {
        nint ppv = 0;
        var qi = (delegate* unmanaged[Stdcall]<nint, Guid*, nint*, int>)Vtbl(comObject, 0);
        var hr = qi(comObject, &iid, &ppv);
        result = ppv;
        return hr;
    }

    private static void Release(ref nint comObject)
    {
        if (comObject == 0)
            return;
        var release = (delegate* unmanaged[Stdcall]<nint, uint>)Vtbl(comObject, 2);
        release(comObject);
        comObject = 0;
    }

    private static void DeleteHString(ref nint hstr)
    {
        if (hstr == 0)
            return;
        _ = WindowsDeleteString(hstr);
        hstr = 0;
    }

    private static void CheckHr(int hr, string operation)
    {
        if (hr < 0)
            throw Marshal.GetExceptionForHR(hr) ?? new COMException($"{operation} failed with HRESULT 0x{hr:X8}.", hr);
    }

    [DllImport("api-ms-win-core-winrt-l1-1-0.dll")]
    private static extern int RoInitialize(int initType);

    [DllImport("api-ms-win-core-winrt-l1-1-0.dll")]
    private static extern void RoUninitialize();

    [DllImport("api-ms-win-core-winrt-l1-1-0.dll")]
    private static extern int RoActivateInstance(nint activatableClassId, out nint instance);

    [DllImport("api-ms-win-core-winrt-string-l1-1-0.dll", CharSet = CharSet.Unicode)]
    private static extern int WindowsCreateString(string sourceString, uint length, out nint hstring);

    [DllImport("api-ms-win-core-winrt-string-l1-1-0.dll")]
    private static extern nint WindowsGetStringRawBuffer(nint hstring, out uint length);

    [DllImport("api-ms-win-core-winrt-string-l1-1-0.dll")]
    private static extern int WindowsDeleteString(nint hstring);
}
