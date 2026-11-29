using Windows.Devices.Geolocation;

namespace RemotePCDiagnostics.Host;

/// <summary>
/// Location access for the Wi-Fi scan, through WinRT Geolocator (part of the Windows SDK projection the Host already targets). The app
/// never reads a position: Windows only lists Wi-Fi networks to apps allowed to use location, and requesting access is what makes
/// Windows show its prompt (once) to a Store install. After the person answers, Windows answers at once without asking again.
/// </summary>
public sealed class LocationAccess
{
    private LocationAccess() { }

    public static async Task<bool> RequestAsync(ILogger? log = null)
    {
        var status = await Geolocator.RequestAccessAsync().AsTask().ConfigureAwait(false);
        log.Info($"Location access: {status}");
        return status == GeolocationAccessStatus.Allowed;
    }
}
