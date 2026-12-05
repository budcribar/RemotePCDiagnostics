namespace RemotePCDiagnostics.Core.Session;

public enum SessionMode { Local, Remote }

public interface ISessionContext
{
    SessionMode Mode { get; }
    string MachineName { get; }
    /// <summary>Relay server (RemoteWebViewService) when <see cref="Mode"/> is Remote; otherwise null.</summary>
    Uri? ServerUri => null;
    /// <summary>Active remote session ID (the <c>&lt;id&gt;</c> in the session's links) when <see cref="Mode"/> is Remote; otherwise <see cref="Guid.Empty"/>.</summary>
    Guid SessionId => Guid.Empty;
    /// <summary>True for an unattended session (<c>--unattended</c>): the remote user gets control on joining; the user can take it back.</summary>
    bool Unattended => false;
    /// <summary>True when the session was started with a voice call between the user and the remote user (<c>--voice</c>).</summary>
    bool Voice => false;
    /// <summary>Optional normalized relay shop tenant slug (<c>-g=&lt;group&gt;</c> / <c>REMOTEPC_GROUP</c>) when connected to a shop relay.</summary>
    string? Group => null;
    /// <summary>True when the session should ensure admin repair capabilities (starts elevated helper if unelevated).</summary>
    bool Admin => false;
    /// <summary>
    /// True when the remote user has control (or their page left while in control a moment ago). A restart or update started
    /// now hands control back to them when the new copy's session page rejoins.
    /// </summary>
    bool RemoteUserHadControl => false;
    /// <summary>Optional display name of the signed-in portal user who started this remote session (<c>--requester=&lt;name&gt;</c>).</summary>
    string? RemoteUserName => null;
}

public sealed class SessionContext : ISessionContext
{
    public SessionContext(
        SessionMode mode,
        Uri? serverUri = null,
        Guid sessionId = default,
        bool unattended = false,
        bool voice = false,
        string? group = null,
        bool admin = false,
        string? remoteUserName = null)
    {
        Mode = mode;
        ServerUri = serverUri;
        SessionId = sessionId != Guid.Empty
            ? sessionId
            : (mode == SessionMode.Remote ? Guid.NewGuid() : Guid.Empty);
        Unattended = unattended;
        Voice = voice;
        Group = NormalizeGroup(group);
        Admin = admin;
        RemoteUserName = NormalizeRemoteUserName(remoteUserName);
    }

    public SessionMode Mode { get; }
    public Uri? ServerUri { get; }
    public Guid SessionId { get; set; }
    public bool Unattended { get; }
    public bool Voice { get; }
    public string? Group { get; }
    public bool Admin { get; }
    public string? RemoteUserName { get; }
    /// <summary>The computer's name as the top bar, reports and uploads show it: this PC's, or a simulated PC's (set by the composition root).</summary>
    public string MachineName { get; set; } = Environment.MachineName;
    /// <summary>The window's session audit answers this once the remote session is set up (null: nobody has control remotely).</summary>
    public Func<bool>? RemoteControlSource { get; set; }
    public bool RemoteUserHadControl => RemoteControlSource?.Invoke() ?? false;

    private static string? NormalizeGroup(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var trimmed = value.Trim().Trim('"').Trim();
        return trimmed.Length == 0 ? null : trimmed.ToLowerInvariant();
    }

    private static string? NormalizeRemoteUserName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        var clean = new string(value.Trim().Where(c => !char.IsControl(c)).ToArray()).Trim();
        if (clean.Length == 0) return null;
        return clean.Length > 80 ? clean[..80].Trim() : clean;
    }
}
