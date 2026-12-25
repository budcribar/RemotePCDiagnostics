using System.Text.Json;
using System.Text.Json.Serialization;

namespace RemotePCDiagnostics.Core.DataSources;

/// <summary>One add-on the person (or another program) put in Firefox. Firefox's own built-in parts aren't listed.</summary>
/// <param name="Active">Running: neither the person nor Firefox turned it off.</param>
/// <param name="BlockedByMozilla">On Mozilla's blocklist.</param>
/// <param name="TurnedOffByFirefox">Firefox itself won't run it (incompatible, unsigned or blocked), whatever the person chose.</param>
/// <param name="FromAnotherProgram">Another program put it there; it wasn't installed from inside Firefox.</param>
public sealed record BrowserAddOn(string Id, string Name, string Version, bool Active, bool BlockedByMozilla = false, bool TurnedOffByFirefox = false,
    bool FromAnotherProgram = false, DateOnly? InstalledOn = null);

/// <summary>One installed browser (for Firefox, one profile in use) as its own settings files describe it.</summary>
/// <param name="ExeName">"chrome", "msedge" or "firefox", as <c>MediaAppCatalog</c> knows it.</param>
/// <param name="SettingsRead">Its settings file was read. False: <see cref="Acceleration"/> isn't known.</param>
/// <param name="Acceleration">The person's graphics acceleration setting; null = not set, which means on.</param>
/// <param name="AccelerationPolicy">A policy that forces it on or off, whatever the person chose; null = none.</param>
/// <param name="VideoDecoding">Firefox: decoding video on the graphics chip (about:config); null = not set, which means on.</param>
/// <param name="Profile">Firefox: the profile's name, only when several are in use.</param>
/// <param name="AddOns">Firefox: its add-ons; null when there's no readable list.</param>
public sealed record BrowserState(string ExeName, bool SettingsRead, bool? Acceleration = null, bool? AccelerationPolicy = null, bool? VideoDecoding = null,
    string? Profile = null, IReadOnlyList<BrowserAddOn>? AddOns = null)
{
    /// <summary>Whether pages and video use the graphics chip; null when it isn't known.</summary>
    [JsonIgnore] public bool? AccelerationOn => AccelerationPolicy ?? (SettingsRead ? Acceleration ?? true : null);
    [JsonIgnore] public bool IsFirefox => ExeName == BrowserFiles.Firefox;
}

/// <summary>The browsers' settings, as one answer that is recorded, replayed and sent to a module host as JSON.</summary>
public sealed record BrowserSnapshot(IReadOnlyList<BrowserState> Browsers, string? Error = null)
{
    public static BrowserSnapshot Unavailable(string reason) => new([], reason);

    private static readonly JsonSerializerOptions Json = new(JsonSerializerDefaults.Web) { DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull };

    public string ToJson() => JsonSerializer.Serialize(this, Json);

    public static BrowserSnapshot FromJson(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return Unavailable("No browser answer.");
        try { return JsonSerializer.Deserialize<BrowserSnapshot>(json, Json) is { } s ? s with { Browsers = s.Browsers ?? [] } : Unavailable("No browser answer."); }
        catch (JsonException ex) { return Unavailable("The browser answer couldn't be read: " + ex.Message); }
    }

    /// <summary>For a recording: profile names, which people often name after themselves, become "Profile 1", "Profile 2"…</summary>
    public BrowserSnapshot Scrubbed()
    {
        var n = 0;
        return this with { Browsers = [.. Browsers.Select(b => b.Profile is null ? b : b with { Profile = $"Profile {++n}" })] };
    }
}

/// <summary>Reads the installed browsers' settings files for the signed-in user (no administrator rights; nothing is written).</summary>
public interface IBrowserSource
{
    /// <summary>Never throws except on cancellation.</summary>
    Task<BrowserSnapshot> ReadAsync(CancellationToken ct = default);
}

/// <summary>A module in user mode (the module host) asks the app (<c>browsers.state</c>): its restricted token can't read the profile.</summary>
public sealed class HostBrowserSource(Plugins.IHostQueries host, ILogger? log = null) : IBrowserSource
{
    public async Task<BrowserSnapshot> ReadAsync(CancellationToken ct = default)
    {
        try { return await host.ReadBrowsersAsync(ct).ConfigureAwait(false); }
        catch (Plugins.HostQueryException ex)
        {
            log.Warn($"browsers.state refused ({ex.Error}): {ex.Message}");
            return BrowserSnapshot.Unavailable(ex.Message);
        }
    }
}

/// <summary>Where Windows keeps the signed-in user's files and programs; tests point these at a folder of their own.</summary>
public sealed record BrowserFolders(string LocalAppData, string RoamingAppData, IReadOnlyList<string> ProgramFolders)
{
    public static BrowserFolders Current
    {
        get
        {
            var local = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            return new(local, Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
                [Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), local]);
        }
    }
}

/// <summary>
/// Chrome, Edge and Firefox on this PC. The acceleration setting comes from <c>Local State</c> (Chrome, Edge) and <c>prefs.js</c> (Firefox),
/// with the policy that overrides it from the registry; Firefox's add-ons from the profile's <c>extensions.json</c>. A browser that was
/// uninstalled leaves its profile behind, so only an installed one is listed.
/// </summary>
public sealed class WindowsBrowserSource(IRegistrySource registry, BrowserFolders? folders = null, Func<DateTime>? utcNow = null, ILogger? log = null) : IBrowserSource
{
    /// <summary>A Firefox profile that isn't the default counts as in use when Firefox saved its settings this recently.</summary>
    public const int ProfileInUseDays = 90;
    /// <summary>The Store edition of Firefox keeps its roaming files in its package folder.</summary>
    public const string FirefoxPackage = "Mozilla.Firefox_n80bbvh6b1yt2";

    private const string AppPaths = @"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\";
    private readonly BrowserFolders _folders = folders ?? BrowserFolders.Current;
    private readonly Func<DateTime> _utcNow = utcNow ?? (() => DateTime.UtcNow);

    public async Task<BrowserSnapshot> ReadAsync(CancellationToken ct = default)
    {
        try
        {
            var list = new List<BrowserState>();
            await AddChromiumAsync(list, BrowserFiles.Chrome, Path.Combine("Google", "Chrome"), @"SOFTWARE\Policies\Google\Chrome", ct).ConfigureAwait(false);
            await AddChromiumAsync(list, BrowserFiles.Edge, Path.Combine("Microsoft", "Edge"), @"SOFTWARE\Policies\Microsoft\Edge", ct).ConfigureAwait(false);
            await AddFirefoxAsync(list, ct).ConfigureAwait(false);
            log.Info("Browsers: " + (list.Count == 0 ? "none" : string.Join("; ", list.Select(b =>
                $"{b.ExeName} acceleration={b.AccelerationOn?.ToString() ?? "unknown"}{(b.AccelerationPolicy is null ? "" : " (policy)")}{(b.AddOns is { } a ? $" add-ons={a.Count}" : "")}"))));
            return new(list);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            log.Warn("Browser settings couldn't be read: " + ex.Message);
            return BrowserSnapshot.Unavailable(ex.Message);
        }
    }

    private async Task AddChromiumAsync(List<BrowserState> list, string exe, string folder, string policyKey, CancellationToken ct)
    {
        var localState = Path.Combine(_folders.LocalAppData, folder, "User Data", "Local State");
        if (!File.Exists(localState) || !await InstalledAsync(exe, Path.Combine(folder, "Application"), ct).ConfigureAwait(false)) return;
        var read = BrowserFiles.TryReadChromiumAcceleration(ReadShared(localState), out var on);
        list.Add(new(exe, read, on, await PolicyAsync(policyKey, "HardwareAccelerationModeEnabled", ct).ConfigureAwait(false)));
    }

    private async Task AddFirefoxAsync(List<BrowserState> list, CancellationToken ct)
    {
        var profiles = new List<(string Name, string Path)>();
        if (await InstalledAsync(BrowserFiles.Firefox, "Mozilla Firefox", ct).ConfigureAwait(false))
            profiles.AddRange(ProfilesInUse(Path.Combine(_folders.RoamingAppData, "Mozilla", "Firefox")));
        // The package folder goes away with the Store edition, so it being there means that edition is installed.
        profiles.AddRange(ProfilesInUse(Path.Combine(_folders.LocalAppData, "Packages", FirefoxPackage, "LocalCache", "Roaming", "Mozilla", "Firefox")));
        if (profiles.Count == 0) return;

        // Firefox's policy can only turn acceleration off; "enabled" leaves the person's own setting in charge.
        bool? policy = await PolicyAsync(@"SOFTWARE\Policies\Mozilla\Firefox", "HardwareAcceleration", ct).ConfigureAwait(false) == false ? false : null;
        foreach (var (name, path) in profiles)
        {
            ct.ThrowIfCancellationRequested();
            var prefs = ReadShared(Path.Combine(path, "prefs.js"));
            var addOns = ReadShared(Path.Combine(path, "extensions.json"));
            list.Add(new(BrowserFiles.Firefox, prefs is not null, BrowserFiles.FirefoxAcceleration(prefs), policy, BrowserFiles.FirefoxPref(prefs, "media.hardware-video-decoding.enabled"),
                profiles.Count > 1 ? name : null, BrowserFiles.FirefoxAddOns(addOns)));
        }
    }

    /// <summary>The profiles in one Firefox data folder that hold settings: each installation's default, and any other used lately.</summary>
    private List<(string Name, string Path)> ProfilesInUse(string root)
    {
        var result = new List<(string, string)>();
        foreach (var p in BrowserFiles.FirefoxProfiles(ReadShared(Path.Combine(root, "profiles.ini"))))
        {
            var path = p.IsRelative ? Path.Combine(root, p.Path.Replace('/', Path.DirectorySeparatorChar)) : p.Path;
            var prefs = Path.Combine(path, "prefs.js");
            if (File.Exists(prefs) && (p.IsDefault || _utcNow() - File.GetLastWriteTimeUtc(prefs) <= TimeSpan.FromDays(ProfileInUseDays))) result.Add((p.Name, path));
        }
        return result;
    }

    /// <summary>Windows knows the program (its App Paths entry), or it's in one of the usual folders.</summary>
    private async Task<bool> InstalledAsync(string exe, string programFolder, CancellationToken ct)
    {
        foreach (var root in new[] { RegistryRoot.LocalMachine, RegistryRoot.CurrentUser })
            if ((await registry.ReadAsync(new RegistryRead(root, AppPaths + exe + ".exe", [""]), ct).ConfigureAwait(false)).Rows?.FirstOrDefault()?.Str("") is { Length: > 0 } path
                && File.Exists(path.Trim('"'))) return true;
        return _folders.ProgramFolders.Any(f => f.Length > 0 && File.Exists(Path.Combine(f, programFolder, exe + ".exe")));
    }

    /// <summary>An on/off policy, the PC's before the user's; null when neither sets it.</summary>
    private async Task<bool?> PolicyAsync(string key, string name, CancellationToken ct)
    {
        foreach (var root in new[] { RegistryRoot.LocalMachine, RegistryRoot.CurrentUser })
            if ((await registry.ReadAsync(new RegistryRead(root, key, [name]), ct).ConfigureAwait(false)).Rows?.FirstOrDefault()?.Long(name) is { } v) return v != 0;
        return null;
    }

    /// <summary>A settings file the browser may have open (it replaces files whole, so sharing is enough). Null = not there or unreadable.</summary>
    private string? ReadShared(string path)
    {
        try
        {
            if (!File.Exists(path)) return null;
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            using var r = new StreamReader(fs);
            return r.ReadToEnd();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException) { log.Warn($"Read {Path.GetFileName(path)} failed: {ex.Message}"); return null; }
    }
}

/// <summary>What the browsers' settings files say. Text in, facts out; a file in an unexpected shape is "not known", never an exception.</summary>
public static class BrowserFiles
{
    public const string Chrome = "chrome", Edge = "msedge", Firefox = "firefox";

    /// <summary>Chrome and Edge: <c>hardware_acceleration_mode.enabled</c> in Local State ("Use graphics acceleration when available"), which
    /// is only there once someone changed it. False when the file isn't JSON or the value isn't a bool.</summary>
    public static bool TryReadChromiumAcceleration(string? localState, out bool? on)
    {
        on = null;
        if (string.IsNullOrWhiteSpace(localState)) return false;
        try
        {
            using var doc = JsonDocument.Parse(localState);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;
            if (!doc.RootElement.TryGetProperty("hardware_acceleration_mode", out var mode)) return true;
            if (mode.ValueKind != JsonValueKind.Object) return false;
            if (!mode.TryGetProperty("enabled", out var enabled)) return true;
            if (enabled.ValueKind is not (JsonValueKind.True or JsonValueKind.False)) return false;
            on = enabled.GetBoolean();
            return true;
        }
        catch (JsonException) { return false; }
    }

    /// <summary>Firefox: "Use hardware acceleration when available" is <c>layers.acceleration.disabled</c>, and <c>gfx.webrender.software</c>
    /// draws on the processor too. Null when neither turns it off.</summary>
    public static bool? FirefoxAcceleration(string? prefsJs) =>
        FirefoxPref(prefsJs, "layers.acceleration.disabled") == true || FirefoxPref(prefsJs, "gfx.webrender.software") == true ? false : null;

    /// <summary>A true/false preference in prefs.js, one <c>user_pref("name", value);</c> a line; null when it isn't there (Firefox's default).</summary>
    public static bool? FirefoxPref(string? prefsJs, string name)
    {
        if (prefsJs is null) return null;
        var start = $"user_pref(\"{name}\",";
        bool? value = null;
        foreach (var line in prefsJs.AsSpan().EnumerateLines())
        {
            var l = line.Trim();
            if (!l.StartsWith(start, StringComparison.Ordinal) || !l.EndsWith(");", StringComparison.Ordinal)) continue;
            var v = l[start.Length..^2].Trim();
            if (bool.TryParse(v, out var b)) value = b; // the last one wins, as in Firefox
        }
        return value;
    }

    public sealed record FirefoxProfile(string Name, string Path, bool IsRelative, bool IsDefault);

    /// <summary>The profiles in profiles.ini. The default is the one an <c>[Install…]</c> section names; without one (old versions), the one
    /// marked <c>Default=1</c>.</summary>
    public static IReadOnlyList<FirefoxProfile> FirefoxProfiles(string? profilesIni)
    {
        var sections = new List<(string Name, Dictionary<string, string> Values)>();
        foreach (var raw in (profilesIni ?? "").AsSpan().EnumerateLines())
        {
            var line = raw.Trim().ToString();
            if (line.StartsWith('[') && line.EndsWith(']')) sections.Add((line[1..^1], new(StringComparer.OrdinalIgnoreCase)));
            else if (sections.Count > 0 && line.IndexOf('=') is > 0 and var eq) sections[^1].Values[line[..eq].Trim()] = line[(eq + 1)..].Trim();
        }
        var installDefaults = sections.Where(s => s.Name.StartsWith("Install", StringComparison.OrdinalIgnoreCase))
            .Select(s => s.Values.GetValueOrDefault("Default")).OfType<string>().ToHashSet(StringComparer.OrdinalIgnoreCase);
        return [.. sections
            .Where(s => s.Name.StartsWith("Profile", StringComparison.OrdinalIgnoreCase) && s.Values.GetValueOrDefault("Path") is { Length: > 0 })
            .Select(s =>
            {
                var path = s.Values["Path"];
                return new FirefoxProfile(s.Values.GetValueOrDefault("Name") ?? path, path, s.Values.GetValueOrDefault("IsRelative") != "0",
                    installDefaults.Count > 0 ? installDefaults.Contains(path) : s.Values.GetValueOrDefault("Default") == "1");
            })];
    }

    /// <summary>Where Firefox keeps the parts it ships and updates itself; everything else came from a person or another program.</summary>
    private static readonly HashSet<string> OwnLocations = new(["app-builtin", "app-builtin-addons", "app-system-defaults", "app-system-addons", "app-system-profile"], StringComparer.Ordinal);

    /// <summary>The add-ons in a profile's extensions.json (extensions only: no themes, languages or dictionaries), by name. Null when there's
    /// no readable list.</summary>
    public static IReadOnlyList<BrowserAddOn>? FirefoxAddOns(string? extensionsJson)
    {
        if (string.IsNullOrWhiteSpace(extensionsJson)) return null;
        try
        {
            using var doc = JsonDocument.Parse(extensionsJson);
            if (doc.RootElement.ValueKind != JsonValueKind.Object || !doc.RootElement.TryGetProperty("addons", out var addons) || addons.ValueKind != JsonValueKind.Array) return null;
            var list = new List<BrowserAddOn>();
            foreach (var a in addons.EnumerateArray())
            {
                if (a.ValueKind != JsonValueKind.Object || Text(a, "type") != "extension" || Text(a, "id") is not { Length: > 0 } id) continue;
                if (OwnLocations.Contains(Text(a, "location") ?? "") || Flag(a, "hidden")) continue;
                var name = a.TryGetProperty("defaultLocale", out var loc) && loc.ValueKind == JsonValueKind.Object ? Text(loc, "name") : null;
                var blocked = Number(a, "blocklistState") is > 0;
                var installed = Number(a, "installDate") is > 0 and < 253402300800000 and var ms
                    ? DateOnly.FromDateTime(DateTimeOffset.FromUnixTimeMilliseconds(ms).LocalDateTime) : (DateOnly?)null;
                list.Add(new(id, string.IsNullOrWhiteSpace(name) ? id : name.Trim(), Text(a, "version") ?? "", Flag(a, "active"), blocked,
                    Flag(a, "appDisabled"), Flag(a, "foreignInstall"), installed));
            }
            return [.. list.OrderBy(a => a.Name, StringComparer.CurrentCultureIgnoreCase)];
        }
        catch (JsonException) { return null; }
    }

    private static string? Text(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;
    private static bool Flag(JsonElement e, string name) => e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.True;
    private static long? Number(JsonElement e, string name) =>
        e.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : null;
}
