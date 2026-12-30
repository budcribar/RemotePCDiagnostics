using RemotePCDiagnostics.Core;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Audio;
using RemotePCDiagnostics.Core.Changes;
using RemotePCDiagnostics.Core.Security;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Tests;

/// <summary>After an undo, the checks that show the change run again (<see cref="UndoRechecks"/>).</summary>
public class UndoRechecksTests
{
    private sealed class Check(string name) : IDiagnosticModule
    {
        public int Runs;
        public TaskCompletionSource? Hold;
        public event EventHandler<DiagnosticResult>? Updated { add { } remove { } }
        public Guid Id { get; } = BuiltInModules.Descriptors.Single(d => d.Slug == name).Id;
        public string Name => name;
        public string DisplayName => name;
        public Task<ModuleAvailability> CheckAvailabilityAsync(CancellationToken cancellationToken = default) => Task.FromResult(ModuleAvailability.Available);
        public async Task<DiagnosticResult> RefreshAsync(IProgress<string>? progress, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref Runs);
            if (Hold is { } hold) await hold.Task;
            return new(name, DiagnosticStatus.Ok, "run " + Runs, DateTimeOffset.Now);
        }
    }

    private static ChangeRecord Change(ChangeKind kind, string target = "") => ChangeRecord.New(kind, target, null, kind.ToString(), "tech");

    private readonly Check _services = new(ModuleSlugs.Services), _startup = new(ModuleSlugs.StartupItems), _sound = new(ModuleSlugs.Sound);
    private readonly ResultStore _store = new();
    private readonly DiagnosticsService _diagnostics;
    private int _scans;
    private readonly UndoRechecks _rechecks;

    public UndoRechecksTests()
    {
        _diagnostics = new DiagnosticsService(_store, [_services, _startup, _sound]);
        _rechecks = new UndoRechecks(_diagnostics, _store, _ => { _scans++; return Task.CompletedTask; });
    }

    [Fact]
    public async Task Each_check_that_has_a_result_runs_again_once_and_the_others_stay_not_run()
    {
        await _diagnostics.RunAsync(ModuleSlugs.Services);
        await _diagnostics.RunAsync(ModuleSlugs.Sound);
        _rechecks.NoteUndone([Change(ChangeKind.ServiceStartType, "Spooler"), Change(ChangeKind.ServiceRunning, AudioServices.AudioSrv),
            Change(ChangeKind.StartupApp, "Spotify"), Change(ChangeKind.NotUndoable)]);
        await _rechecks.Idle;
        Assert.Equal((2, 2, 0, 1), (_services.Runs, _sound.Runs, _startup.Runs, _scans));
        Assert.Equal("run 2", _store.Get(ModuleSlugs.Services).Message);
    }

    [Fact]
    public async Task A_run_that_was_going_during_the_undo_is_followed_by_another()
    {
        _services.Hold = new();
        var going = _diagnostics.RunAsync(ModuleSlugs.Services);
        while (_services.Runs == 0) await Task.Delay(5);
        _rechecks.NoteUndone([Change(ChangeKind.ServiceStartType, "Spooler")], rescanSuggestions: false);
        _services.Hold.SetResult();
        await going;
        await _rechecks.Idle;
        Assert.Equal((2, 0), (_services.Runs, _scans));
    }

    private sealed class Env : IUserEnvironmentStore
    {
        public string? Read(string name) => null;
        public void Write(string name, string value) { }
        public void Delete(string name) { }
        public void EnsureDirectory(string path) { }
    }

    [Theory, InlineData(true), InlineData(false)]
    public async Task Undoing_one_change_or_all_of_them_reports_only_what_was_put_back(bool all)
    {
        var journal = new MemoryChangeJournal();
        var good = ChangeRecord.New(ChangeKind.UserEnvironmentVariable, "NUGET_PACKAGES", null, "cache", "tech");
        journal.Add(good);
        journal.Add(ChangeRecord.New(ChangeKind.PowerPlan, "", "not a guid", "plan", "tech")); // can't be undone
        var undo = new UndoService(journal, new SystemCommandRunner(), userEnv: new Env());
        var told = new List<Guid>();
        undo.ChangesUndone += changes => told.AddRange(changes.Select(c => c.Id));
        if (all) await undo.UndoAllAsync("tech");
        else await undo.UndoChangeAsync(good.Id, "tech");
        Assert.Equal([good.Id], told);
    }

    [Fact]
    public void Every_kind_of_change_is_either_shown_by_a_check_or_known_not_to_be()
    {
        ChangeKind[] none = [ChangeKind.Transparency, ChangeKind.TempFiles, ChangeKind.DefaultPrinter, ChangeKind.NotUndoable, ChangeKind.RegistryValue];
        Assert.Equal(none.Order(), Enum.GetValues<ChangeKind>().Where(k => UndoRechecks.ChecksFor(k, "").Count == 0).Order());
        Assert.Equal([ModuleSlugs.DriveHealth], UndoRechecks.ChecksFor(ChangeKind.RegistryValue, RegistryAllowlist.StorageSenseEnabled.Target));
        Assert.Empty(UndoRechecks.ChecksFor(ChangeKind.CapturePrivacy, "HKCU|webcam"));
    }

    [Fact]
    public void Every_security_setting_the_audit_offers_names_its_findings()
    {
        Assert.Equal(["1000"], SecurityAuditFixes.FindingIdsOf(SecurityFixes.SmbV1));
        Assert.Equal(SecurityAuditFixes.AsrFindingIds.Order(), SecurityAuditFixes.FindingIdsOf(SecurityFixes.AsrRules).Order());
        Assert.Empty(SecurityAuditFixes.FindingIdsOf(SecurityFixes.Pua));
        foreach (var id in Enumerable.Range(1000, 1500).Select(i => i.ToString()))
            if (SecurityAuditFixes.ForId(id) is { Kind: RemediationKind.ApplySecuritySetting } fix)
                Assert.Contains(id, SecurityAuditFixes.FindingIdsOf(fix.Target));
    }
}
