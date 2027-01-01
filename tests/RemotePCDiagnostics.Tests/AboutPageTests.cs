using System.Text.Json;
using Bunit;
using Microsoft.Extensions.DependencyInjection;
using RemotePCDiagnostics.Agent.Core;
using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Preferences;
using RemotePCDiagnostics.Core.Session;
using RemotePCDiagnostics.Core.Workflow;
using RemotePCDiagnostics.UI;
using RemotePCDiagnostics.UI.Pages;

namespace RemotePCDiagnostics.Tests;

public class AboutPageTests : BunitContext
{
    private const string Secret = "rpd_live_SECRET";

    [Fact]
    public void About_page_renders_the_contract_and_leaves_secrets_out_of_the_report()
    {
        using var monitor = new AgentModeMonitor(_ => AgentModeSnapshot.LocalOnly, startLoop: false);
        var store = new MemoryPreferencesStore();
        store.Save(new UserPreferences
        {
            ShopGroupSlug = "TestShop",
            RelayServerUrl = "https://relay.example/secret",
            Branding = new ShopBranding
            {
                ShopName = "Northwind",
                Email = "owner@example.com",
                Phone = "555-0100",
                Address = "1 Secret Street",
            },
        });
        Services.AddSingleton<ISessionContext>(new SessionContext(SessionMode.Local, group: "Live-Shop"));
        Services.AddSingleton(new AppServices(Preferences: new PreferencesService(store)));
        Services.AddSingleton(monitor);

        var cut = Render<AboutPage>();

        var root = cut.Find("[data-rpcd-page='about']");
        Assert.Equal("about", root.GetAttribute("data-rpcd-page"));
        Assert.Equal(BrowserContract.About.ToString(), root.GetAttribute("data-rpcd-contract"));
        Assert.Equal("2", root.GetAttribute("data-rpcd-contract"));
        Assert.Contains("About Remote PC Diagnostics", cut.Find("[data-testid='about-title']").TextContent);
        // The commit has its own row, so the build version leaves out the +commit; the data attribute keeps the full string.
        var version = cut.Find("[data-testid='about-version']");
        Assert.Equal(AppVersionComparer.ForDisplay(AppBuildInfo.Version), version.TextContent);
        Assert.DoesNotContain("+", version.TextContent);
        Assert.Equal(AppBuildInfo.Version, version.GetAttribute("data-rpcd-version"));
        Assert.Equal("Peak Software Consulting, LLC", cut.Find("[data-testid='about-publisher']").TextContent);
        var support = cut.Find("[data-testid='about-support-email']");
        Assert.Equal(RpcdDomains.DefaultSupportEmail, support.TextContent);
        Assert.Equal("mailto:" + RpcdDomains.DefaultSupportEmail, support.GetAttribute("href"));
        var privacy = cut.Find("[data-testid='about-privacy']");
        Assert.Equal(RpcdDomains.DefaultPrivacyPolicyUrl, privacy.GetAttribute("href"));
        Assert.Equal("_blank", privacy.GetAttribute("target"));

        var data = cut.Find("[data-testid='about-report-data']");
        Assert.Equal("1", data.GetAttribute("data-schema"));
        using var doc = JsonDocument.Parse(data.GetAttribute("data-report")!);
        var report = doc.RootElement;
        var json = report.GetRawText();

        Assert.Equal(1, report.GetProperty("schema").GetInt32());
        Assert.Equal(AppBuildInfo.Release, report.GetProperty("appVersion").GetString());
        Assert.Equal(AppBuildInfo.Version, report.GetProperty("informationalVersion").GetString());
        Assert.Equal(AppBuildInfo.Version, report.GetProperty("build").GetString());
        Assert.Equal(AboutReport.ChannelFor(AppBuildInfo.Version), report.GetProperty("channel").GetString());
        Assert.Equal("local", report.GetProperty("mode").GetString());
        Assert.False(report.GetProperty("agentConnected").GetBoolean());
        Assert.Equal("live-shop", report.GetProperty("shop").GetProperty("group").GetString());
        Assert.Equal("Northwind", report.GetProperty("shop").GetProperty("name").GetString());
        Assert.Equal(Environment.MachineName, report.GetProperty("machineName").GetString());
        Assert.False(report.GetProperty("architecture").GetProperty("process").ValueKind == JsonValueKind.Null);
        Assert.False(report.GetProperty("architecture").GetProperty("os").ValueKind == JsonValueKind.Null);
        if (report.GetProperty("shop").GetProperty("agentId").ValueKind == JsonValueKind.String)
            Assert.True(Guid.TryParse(report.GetProperty("shop").GetProperty("agentId").GetString(), out _));
        AssertNoSecretFields(report);
        Assert.DoesNotContain(Secret, json, StringComparison.Ordinal);
        Assert.DoesNotContain("owner@example.com", json, StringComparison.Ordinal);
        Assert.DoesNotContain("555-0100", json, StringComparison.Ordinal);
        Assert.DoesNotContain("Secret Street", json, StringComparison.Ordinal);
        Assert.DoesNotContain("relay.example", json, StringComparison.Ordinal);
        if (Environment.UserName.Length >= 3 && report.GetProperty("installPath").ValueKind == JsonValueKind.String)
        {
            var path = report.GetProperty("installPath").GetString()!;
            Assert.DoesNotContain(Path.DirectorySeparatorChar + Environment.UserName + Path.DirectorySeparatorChar, path, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(Path.AltDirectorySeparatorChar + Environment.UserName + Path.AltDirectorySeparatorChar, path, StringComparison.OrdinalIgnoreCase);
        }

        Assert.DoesNotContain("CI builds include a build number", cut.Markup, StringComparison.Ordinal);
    }

    private sealed class Relauncher : ISessionRelauncher
    {
        public int Restarts;
        public bool CanRelaunchDesktopProcess => true;
        public SessionRelaunchOutcome RequestRemoteSession(Uri relayServerUri, string groupSlug) => throw new NotSupportedException();
        public bool RequestRestart() { Restarts++; return true; }
    }

    [Theory]
    [InlineData(SessionMode.Local)]
    [InlineData(SessionMode.Remote)]
    public void Settings_page_shows_the_shop_and_restarts_the_app_after_a_module_change(SessionMode mode)
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var session = new SessionContext(mode);
        var prefs = new PreferencesService(new MemoryPreferencesStore());
        var registrar = new RemotePCDiagnostics.Core.Plugins.PluginRegistrar(session, new Version(1, 0));
        registrar.RecordDisabled(new RemotePCDiagnostics.Core.Plugins.PluginRecord("sample.plugin", ModuleSource.Plugin, RemotePCDiagnostics.Core.Plugins.PluginState.Disabled, "unsigned") { DisplayName = "Sample", Version = "1.0" });
        var relauncher = new Relauncher();
        Services.AddSingleton<ISessionContext>(session);
        Services.AddSingleton(new AppServices(Plugins: registrar, Preferences: prefs, Relauncher: relauncher));

        var cut = Render<SettingsPage>();
        Assert.Empty(cut.FindAll("[data-testid='settings-shop']")); // no shop on this PC
        prefs.Update(p => p with { Branding = new RemotePCDiagnostics.Core.Workflow.ShopBranding { ShopName = "Main Street PC" } });
        cut.Render();
        Assert.Equal("Main Street PC", cut.Find("[data-testid='settings-shop-name']").TextContent);
        Assert.Equal("https://remotepcdiagnostics.com/shop", cut.Find("[data-testid='settings-shop-portal']").GetAttribute("href"));

        Assert.Empty(cut.FindAll("[data-testid='settings-restart-notice']"));
        cut.Find("[data-testid='about-plugins'] input[type='checkbox']").Change(true);
        Assert.NotNull(cut.Find("[data-testid='settings-restart-notice']"));
        if (mode == SessionMode.Remote) { Assert.Empty(cut.FindAll("[data-testid='settings-restart-app']")); return; } // the session bar restarts a remote one
        cut.Find("[data-testid='settings-restart-app']").Click();
        Assert.Equal(1, relauncher.Restarts);
    }

    [Fact]
    public void Settings_page_module_lists_expand_sort_show_pro_pill_and_toggle_disabled()
    {
        JSInterop.Mode = JSRuntimeMode.Loose;
        var session = new SessionContext(SessionMode.Local);
        var prefs = new PreferencesService(new MemoryPreferencesStore());
        var registrar = new RemotePCDiagnostics.Core.Plugins.PluginRegistrar(session, new Version(1, 0));
        registrar.RecordDisabled(new RemotePCDiagnostics.Core.Plugins.PluginRecord("sample.plugin", ModuleSource.Plugin, RemotePCDiagnostics.Core.Plugins.PluginState.Disabled, "unsigned")
        {
            DisplayName = "Sample Plugin",
            Version = "1.2.3",
        });
        registrar.RecordDisabled(new RemotePCDiagnostics.Core.Plugins.PluginRecord(ModuleSlugs.Osquery, ModuleSource.BuiltIn, RemotePCDiagnostics.Core.Plugins.PluginState.Loaded)
        {
            ModuleId = ModuleIds.Osquery,
            DisplayName = "Hardware inventory",
            Path = "/app/builtin-modules/RemotePCDiagnostics.Modules.Osquery.dll",
        });
        registrar.RecordDisabled(new RemotePCDiagnostics.Core.Plugins.PluginRecord(ModuleSlugs.DeveloperSetup, ModuleSource.BuiltIn, RemotePCDiagnostics.Core.Plugins.PluginState.Loaded)
        {
            ModuleId = ModuleIds.DeveloperSetup,
            DisplayName = "Developer setup",
            Path = "/app/builtin-modules/RemotePCDiagnostics.Modules.DeveloperSetup.dll",
        });
        registrar.RecordDisabled(new RemotePCDiagnostics.Core.Plugins.PluginRecord(ModuleSlugs.DismScanHealth, ModuleSource.BuiltIn, RemotePCDiagnostics.Core.Plugins.PluginState.Loaded)
        {
            ModuleId = ModuleIds.DismScanHealth,
            DisplayName = "Windows component store (DISM)",
            Path = "/app/builtin-modules/RemotePCDiagnostics.Modules.DismScanHealth.dll",
        });

        Services.AddSingleton<ISessionContext>(session);
        Services.AddSingleton(new AppServices(Plugins: registrar, Preferences: prefs));

        var cut = Render<SettingsPage>();

        foreach (var testId in new[] { "about-plugins", "about-builtin-modules" })
        {
            var details = cut.Find($"details[data-testid='{testId}']");
            var toggle = cut.Find($"[data-testid='{testId}-toggle']");
            Assert.False(details.HasAttribute("open"));
            Assert.Equal("false", toggle.GetAttribute("aria-expanded"));

            toggle.Click();
            details = cut.Find($"details[data-testid='{testId}']");
            toggle = cut.Find($"[data-testid='{testId}-toggle']");
            Assert.True(details.HasAttribute("open"));
            Assert.Equal("true", toggle.GetAttribute("aria-expanded"));

            toggle.Click();
            details = cut.Find($"details[data-testid='{testId}']");
            toggle = cut.Find($"[data-testid='{testId}-toggle']");
            Assert.False(details.HasAttribute("open"));
            Assert.Equal("false", toggle.GetAttribute("aria-expanded"));
        }

        // Open built-in modules to verify Pro pill, Required badge, sorting, and Enable/Disable persistence.
        cut.Press("[data-testid='about-builtin-modules-toggle']");
        Assert.NotEmpty(cut.FindAll("[data-testid='about-pro-pill']"));
        Assert.NotNull(cut.Find($"[data-testid='module-required-{ModuleIds.Osquery}']"));

        // Sort by File column.
        var fileTh = cut.Find("[data-testid='about-builtin-th-file']");
        Assert.Equal("none", fileTh.GetAttribute("aria-sort"));
        fileTh.QuerySelector("button")!.Click();
        Assert.Equal("ascending", cut.Find("[data-testid='about-builtin-th-file']").GetAttribute("aria-sort"));
        cut.Press("[data-testid='about-builtin-th-file'] button");
        Assert.Equal("descending", cut.Find("[data-testid='about-builtin-th-file']").GetAttribute("aria-sort"));

        // Disable DeveloperSetup and verify it persists and shows restart notice.
        cut.Set($"[data-testid='module-toggle-{ModuleIds.DeveloperSetup}']", false);
        Assert.Contains(ModuleIds.DeveloperSetup.ToString(), prefs.Current.DisabledModules!);
        Assert.NotNull(cut.Find("[data-testid='settings-restart-notice']"));

        // Re-enable DeveloperSetup.
        cut.Set($"[data-testid='module-toggle-{ModuleIds.DeveloperSetup}']", true);
        Assert.Null(prefs.Current.DisabledModules);
    }

    private static readonly string[] SecretFieldNames =
        ["key", "enrollmentKey", "server", "apiKey", "shopApiKey", "email", "phone", "password", "token", "address"];

    private static void AssertNoSecretFields(JsonElement element)
    {
        if (element.ValueKind != JsonValueKind.Object) return;
        foreach (var property in element.EnumerateObject())
        {
            Assert.DoesNotContain(property.Name, SecretFieldNames);
            if (property.Value.ValueKind == JsonValueKind.Object)
                AssertNoSecretFields(property.Value);
        }
    }
}
