using RemotePCDiagnostics.Core.Osquery;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Core.Drivers;

/// <summary>
/// The Agent's own record of the PC maker packages it installed. The app keeps its record in the user's folder, which the Agent doesn't
/// read; the scheduled driver check needs to know which packages can't change anything more, so it doesn't report them every day.
/// </summary>
public static class AgentVendorInstalls
{
    public const string FileName = "vendor-driver-installs.json";

    public static VendorDriverInstallLog Load(ILogger? log = null, string? path = null) => new(path ?? ProtectedState.PathFor(FileName), log);

    /// <summary>Keeps the outcome of an install the Agent just ran. Returns <paramref name="result"/> unchanged.</summary>
    public static ProcessResult Remember(ProcessResult result, string sha256, string? path = null)
    {
        try
        {
            if (result.ExitCode == 0 && AgentAnswers.Parse<AgentAnswers.VendorDriverInstalled>(result.StdOut) is
                { Vendor: { Length: > 0 } vendor, PackageId: { Length: > 0 } package, Outcome: { Length: > 0 } outcome } a)
            {
                Load(path: path).RecordAudit(new VendorDriverInstallRecord(DateTimeOffset.UtcNow, vendor, package, package, "",
                    DownloadOk: true, StagedBytes: 0, SignatureVerified: true, sha256, HashVerified: true, a.ExitCode, a.Method, outcome,
                    a.OutcomeReason ?? "", a.RebootRequired, a.RebootComponents ?? [], a.PnputilCalls ?? [], a.InfResults ?? [], []));
            }
        }
        catch (Exception) { /* only the daily check's list depends on it: the install itself is done */ }
        return result;
    }
}
