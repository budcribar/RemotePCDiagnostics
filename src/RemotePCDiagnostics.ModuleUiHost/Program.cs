using System.IO;
using PeakSWC.RemoteBlazorWebView.RemoteComponents;
using PeakSWC.RemoteBlazorWebView.Wpf;
using RemotePCDiagnostics.Core.Plugins;
using RemotePCDiagnostics.ModuleUi;

namespace RemotePCDiagnostics.ModuleUiHost;

/// <summary>
/// RemotePCDiagnostics.ModuleUiHost "&lt;module.dll&gt;" &lt;relay uri&gt; &lt;relay certificate SHA-256, or - &gt; &lt;id&gt; "&lt;data folder&gt;" [app pid, unused]
/// Loads one unsigned module and renders its details UI as a remote component (RemoteComponentHost): a RemoteBlazorWebView client of the
/// app's relay, which serves it to the module page's sandboxed frame at &lt;relay uri&gt;/&lt;id&gt;. Runs with the token the app gave it:
/// no administrator, Medium integrity. Exits when the frame is reloaded or closed (the app starts a fresh copy each time the module page
/// opens), or when the app or its relay goes away (its stdin ends). Its stdin carries the IModuleUi values from the module page's ModuleUiFrame (the
/// module's latest result in the app), which the details UI gets as the ModuleDetails.LastResult cascading value.
/// </summary>
public static class Program
{
    public const int ExitOk = RemoteComponentHost.ExitOk, ExitFailed = RemoteComponentHost.ExitFailed, ExitUsage = 2, ExitNoUi = 3;

    internal static UserModePlugin.Loaded? Ui { get; private set; }
    private static string? _logPath;

    /// <summary>A certificate's SHA-256 in hex (64 characters), or "-" for none.</summary>
    internal static bool IsCertificateArgument(string value) =>
        value == "-" || (value.Length == 64 && value.All(Uri.IsHexDigit));

    [STAThread]
    public static int Main(string[] args)
    {
        if (args.Length < 5 || !Uri.TryCreate(args[1], UriKind.Absolute, out var relay) || !IsCertificateArgument(args[2])
            || !Guid.TryParse(args[3], out var id))
        {
            Console.Error.WriteLine("usage: RemotePCDiagnostics.ModuleUiHost <module.dll> <relay uri> <relay certificate sha256|-> <id> <data folder> [app pid]");
            return ExitUsage;
        }
        try
        {
            Directory.CreateDirectory(args[4]);
            _logPath = Path.Combine(args[4], "module-ui.log");
            // Installed, this exe sits next to the app's; a development build puts it in moduleui\ under the app's folder. The app's helpers
            // (osquery) resolve from the app's folder.
            var appDirectory = AppDirectory(AppContext.BaseDirectory);
            Ui = UserModePlugin.Load(args[0], RemotePCDiagnostics.Logging.LineLogger.From(Log), appDirectory);
            Log($"start pid={Environment.ProcessId} module={Ui.Manifest.Slug} relay={relay} id={id}");
            if (Ui.DetailsComponent is null) { Log("the module sets no details UI"); return ExitNoUi; }

            return RemoteComponentHost.Run(new RemoteComponentHostOptions
            {
                ServerUri = relay,
                // The app's own relay has its own self-signed certificate: trust exactly that one ("-": the remote relay, which the system trusts).
                ServerCertificateHash = args[2] == "-" ? null : args[2],
                Id = id,
                RootComponent = typeof(ModuleUiRoot),
                // The app holds this process's stdin for as long as the module page shows it, and Windows closes the pipe when the app exits,
                // crashes or is killed: exit then, without polling for the app (this restricted token can't open its process anyway).
                ExitWhenInputCloses = true,
                // WebView2 needs a user data folder this token can write; the default is next to the exe, under Program Files.
                WebViewDataFolder = Path.Combine(args[4], "webview2"),
                // Not index.html: installed, wwwroot is the app's own, and index.html is the app's page.
                HostPage = HostPage,
                Title = Ui.Manifest.DisplayName,
                Log = Log,
                ConfigureServices = (services, connection) => services.AddRemoteComponentReceiver<ModuleUiReceiver>(connection),
            });
        }
        catch (Exception ex) { Log("failed: " + ex); return ExitFailed; }
    }

    public const string HostPage = @"wwwroot\moduleui.html";

    /// <summary>The app's folder: this exe's own, or the one above it when this exe is in a development build's moduleui\ folder.</summary>
    public static string AppDirectory(string baseDirectory)
    {
        var dir = Path.TrimEndingDirectorySeparator(baseDirectory);
        return string.Equals(Path.GetFileName(dir), "moduleui", StringComparison.OrdinalIgnoreCase) ? Path.GetDirectoryName(dir) ?? dir : dir;
    }

    private static readonly object LogGate = new();
    internal static void Log(string line)
    {
        try { lock (LogGate) File.AppendAllText(_logPath!, $"{DateTimeOffset.Now:O} {line}{Environment.NewLine}"); } catch { }
    }
}
