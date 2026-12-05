using System.Net;

namespace RemotePCDiagnostics.Core.Workflow;

/// <summary>
/// The red "Simulated PC" stamp put on every report, certificate and QR made while <c>--simulate</c> is on, so a printed or
/// published copy can't pass for a real computer's.
/// </summary>
public static class SimulatedStamp
{
    public static string Text => Localization.CoreText.L("Sim.Stamp");

    public static string Html(string testId) =>
        "<div data-testid=\"" + testId + "\" style=\"margin:10px 0;padding:8px 12px;border:2px solid #b91c1c;border-radius:6px;"
        + "color:#b91c1c;font-weight:700;letter-spacing:.02em\">" + WebUtility.HtmlEncode(Text) + "</div>";
}
