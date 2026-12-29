using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Transport;

namespace RemotePCDiagnostics.Agent.Grpc.Tests;

public sealed class WindowsPipeSecurityTests
{
    private const string Prefix = "/rpcd.agent.v1.AgentControl/";

    /// <summary>
    /// Checking who calls must not leave the caller's identity on the work the request starts: undoing a change ran as the signed-in
    /// person instead of as the Agent, and Windows refused it.
    /// </summary>
    [Fact(Timeout = 30_000)]
    public async Task Inspecting_the_caller_leaves_no_impersonation_on_the_work_that_follows()
    {
        Assert.SkipUnless(OperatingSystem.IsWindows(), "Impersonates a Windows named-pipe client.");
        if (!OperatingSystem.IsWindows()) return;

        var ct = TestContext.Current.CancellationToken;
        var name = "rpcd-test-" + Guid.NewGuid().ToString("N");
        await using var server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        await using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        await Task.WhenAll(server.WaitForConnectionAsync(ct), client.ConnectAsync(ct));
        // Windows lets the server act as the client only after it has read something from it.
        // Both at once: the pipe has no buffer, so a write ends only when the other side reads it.
        await Task.WhenAll(client.WriteAsync(new byte[] { 1 }, ct).AsTask(), server.ReadExactlyAsync(new byte[1], ct).AsTask());

        var peer = PeerIdentity.InspectNamedPipeWithImpersonation(server, PeerIdentity.InspectNamedPipeBasic(server));
        var laterWork = await Task.Run(IsImpersonating, ct);

        Assert.NotNull(peer.IsAdministrator);
        using var me = WindowsIdentity.GetCurrent();
        Assert.Contains($"user={me.Name} ", peer.Summary);
        Assert.False(laterWork);
        Assert.False(IsImpersonating());

        static bool IsImpersonating()
        {
            if (!OperatingSystem.IsWindows()) return false;
            using var id = WindowsIdentity.GetCurrent(ifImpersonating: true);
            return id is not null;
        }
    }

    [Theory]
    [InlineData(true, PeerIdentity.TokenElevationTypeFull, null, true)]
    [InlineData(true, PeerIdentity.TokenElevationTypeDefault, null, true)]
    [InlineData(false, PeerIdentity.TokenElevationTypeLimited, true, true)]
    [InlineData(false, PeerIdentity.TokenElevationTypeLimited, false, false)]
    [InlineData(false, PeerIdentity.TokenElevationTypeLimited, null, false)]
    [InlineData(false, PeerIdentity.TokenElevationTypeFull, true, false)]
    [InlineData(false, PeerIdentity.TokenElevationTypeDefault, true, false)]
    [InlineData(false, null, true, false)]
    public void EvaluateTokenIsAdministrator_MatchesSplitTokenUacRules(
        bool currentHasAdmin,
        int? elevationType,
        bool? linkedHasAdmin,
        bool expected)
    {
        var actual = PeerIdentity.EvaluateTokenIsAdministrator(currentHasAdmin, elevationType, linkedHasAdmin);
        Assert.Equal(expected, actual);
    }

    [Theory]
    [InlineData(null, 1u, false)]
    [InlineData(1u, null, false)]
    [InlineData(1u, WindowsPipeCallerPolicy.NoActiveConsoleSessionId, false)]
    [InlineData(0u, 0u, false)]
    [InlineData(2u, 1u, false)]
    [InlineData(1u, 1u, true)]
    public void VerifyActiveConsoleSession_EnforcesConsoleSessionBoundary(
        uint? clientSessionId,
        uint? activeConsoleSessionId,
        bool expectedAllowed)
    {
        var (allowed, reason) = WindowsPipeCallerPolicy.VerifyActiveConsoleSession(clientSessionId, activeConsoleSessionId);
        Assert.Equal(expectedAllowed, allowed);
        if (expectedAllowed)
            Assert.Null(reason);
        else
            Assert.False(string.IsNullOrWhiteSpace(reason));
    }

    [Fact]
    public void EvaluateCaller_RejectsNullPeerAndRemotePipeClients()
    {
        var options = new WindowsPipeCallerPolicyOptions();

        var nullDecision = WindowsPipeCallerPolicy.EvaluateCaller(null, options);
        Assert.False(nullDecision.Allowed);
        Assert.True(nullDecision.Restricted);

        var remotePeer = new PeerInfo("remote", 100, null, @"C:\App\Host.exe", true, "windows-named-pipe", IsRemotePipeClient: true);
        var remoteDecision = WindowsPipeCallerPolicy.EvaluateCaller(remotePeer, options);
        Assert.False(remoteDecision.Allowed);
        Assert.Contains("Remote", remoteDecision.Reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void EvaluateCaller_FollowsTheAppToItsRestartedCopy()
    {
        int? current = 100;
        var options = new WindowsPipeCallerPolicyOptions { ExpectedClientPidProvider = () => current };
        bool Allowed(int pid) => WindowsPipeCallerPolicy.EvaluateCaller(
            new PeerInfo("app", pid, null, @"C:\App\Host.exe", true, "windows-named-pipe"), options).Allowed;

        Assert.True(Allowed(100));
        Assert.False(Allowed(200));

        current = 200; // the app restarted itself to reconnect
        Assert.True(Allowed(200));
        Assert.False(Allowed(100));

        current = null; // the app has ended
        Assert.False(Allowed(200));
    }

    [Fact]
    public void EvaluateCaller_EnforcesActiveConsoleSessionPidAndExePath()
    {
        var expectedExe = Path.Combine(Path.GetTempPath(), "rpcd-host", "RemotePCDiagnostics.Host.exe");
        var otherExe = Path.Combine(Path.GetTempPath(), "other", "evil.exe");

        var options = new WindowsPipeCallerPolicyOptions
        {
            ExpectedClientPid = 4242,
            ExpectedClientExePath = expectedExe,
            RequireActiveConsoleSession = true,
            ActiveConsoleSessionIdProvider = () => 2u,
            RestrictStandardUsers = false,
        };

        var goodPeer = new PeerInfo("ok", 4242, null, expectedExe, false, "windows-named-pipe", ClientSessionId: 2u);
        var ok = WindowsPipeCallerPolicy.EvaluateCaller(goodPeer, options);
        Assert.True(ok.Allowed);
        Assert.False(ok.Restricted); // RestrictStandardUsers == false -> verified caller is unrestricted

        var wrongSession = goodPeer with { ClientSessionId = 3u };
        Assert.False(WindowsPipeCallerPolicy.EvaluateCaller(wrongSession, options).Allowed);

        var wrongPid = goodPeer with { ClientPid = 9999 };
        Assert.False(WindowsPipeCallerPolicy.EvaluateCaller(wrongPid, options).Allowed);

        var wrongExe = goodPeer with { ClientExePath = otherExe };
        Assert.False(WindowsPipeCallerPolicy.EvaluateCaller(wrongExe, options).Allowed);

        var missingExe = goodPeer with { ClientExePath = null };
        Assert.False(WindowsPipeCallerPolicy.EvaluateCaller(missingExe, options).Allowed);
    }

    [Fact]
    public void EvaluateCaller_EnforcesStorePackageIdentityAndAppsRoot()
    {
        var appsRoot = Path.Combine(Path.GetTempPath(), "WindowsApps");
        var storeHostExe = Path.Combine(appsRoot, "RPCD_1.0.0", "RemotePCDiagnostics.Host.exe");
        var outsideExe = Path.Combine(Path.GetTempPath(), "Outside", "RemotePCDiagnostics.Host.exe");

        var options = new WindowsPipeCallerPolicyOptions
        {
            ExpectedClientExePath = Path.Combine(Path.GetTempPath(), "ProgramFiles", "RemotePCDiagnostics.Host.exe"),
            StorePackageFamilyName = "PeakSoftware.RemotePCDiagnostics_abc123",
            StoreAppsRoot = appsRoot,
            RestrictStandardUsers = true,
        };

        var validStorePeer = new PeerInfo(
            "store",
            100,
            null,
            storeHostExe,
            IsAdministrator: false,
            "windows-named-pipe",
            ClientPackageFamilyName: "PeakSoftware.RemotePCDiagnostics_abc123");
        var validDecision = WindowsPipeCallerPolicy.EvaluateCaller(validStorePeer, options);
        Assert.True(validDecision.Allowed);
        Assert.True(validDecision.Restricted); // non-admin under RestrictStandardUsers = true

        var wrongPackage = validStorePeer with { ClientPackageFamilyName = "Other.App_xyz" };
        Assert.False(WindowsPipeCallerPolicy.EvaluateCaller(wrongPackage, options).Allowed);

        var outsideRoot = validStorePeer with { ClientExePath = outsideExe };
        Assert.False(WindowsPipeCallerPolicy.EvaluateCaller(outsideRoot, options).Allowed);

        var unknownAdmin = validStorePeer with { IsAdministrator = null };
        var unknownDecision = WindowsPipeCallerPolicy.EvaluateCaller(unknownAdmin, options);
        Assert.True(unknownDecision.Allowed);
        Assert.True(unknownDecision.Restricted); // fail closed

        var adminStorePeer = validStorePeer with { IsAdministrator = true };
        var adminDecision = WindowsPipeCallerPolicy.EvaluateCaller(adminStorePeer, options);
        Assert.True(adminDecision.Allowed);
        Assert.False(adminDecision.Restricted);
    }

    [Fact]
    public async Task CreateInterceptor_EnforcesCallerPolicyAndReadOnlyOpsAcrossHandlers()
    {
        var options = new WindowsPipeCallerPolicyOptions
        {
            ExpectedClientPid = 1111,
            RestrictStandardUsers = true,
        };

        // Bad PID rejected even on ReadOnlyOps
        var badPidInterceptor = WindowsPipeCallerPolicy.CreateInterceptor(
            options,
            _ => new PeerInfo("bad", 9999, null, null, true, "windows-named-pipe"));
        var statusContext = new FakeServerCallContext($"{Prefix}GetStatus");
        await Assert.ThrowsAsync<RpcException>(() =>
            badPidInterceptor.UnaryServerHandler(new Empty(), statusContext, (_, _) => Task.FromResult("nope")));

        // Verified non-admin allowed on ReadOnlyOps, denied on elevated RPC across all 4 handler types
        var standardInterceptor = WindowsPipeCallerPolicy.CreateInterceptor(
            options,
            _ => new PeerInfo("std", 1111, null, null, false, "windows-named-pipe"));
        var allowed = await standardInterceptor.UnaryServerHandler(
            new Empty(), statusContext, (_, _) => Task.FromResult("ok"));
        Assert.Equal("ok", allowed);

        var elevatedContext = new FakeServerCallContext($"{Prefix}PrepareMachine");
        await Assert.ThrowsAsync<RpcException>(() =>
            standardInterceptor.UnaryServerHandler(new Empty(), elevatedContext, (_, _) => Task.FromResult("nope")));
        await Assert.ThrowsAsync<RpcException>(() =>
            standardInterceptor.ServerStreamingServerHandler<Empty, Empty>(
                new Empty(), null!, elevatedContext, (_, _, _) => Task.CompletedTask));
        await Assert.ThrowsAsync<RpcException>(() =>
            standardInterceptor.ClientStreamingServerHandler<Empty, Empty>(
                null!, elevatedContext, (_, _) => Task.FromResult(new Empty())));
        await Assert.ThrowsAsync<RpcException>(() =>
            standardInterceptor.DuplexStreamingServerHandler<Empty, Empty>(
                null!, null!, elevatedContext, (_, _, _) => Task.CompletedTask));
    }

    [Fact]
    public void IpcEndPoint_StoresSecurityConfiguration()
    {
        Func<PipeSecurity> factory = () => new PipeSecurity();

        var ep = new IpcEndPoint(
            "rpcd-sec",
            isNamedPipe: true,
            unixSocketMode: null,
            pipeSecurityFactory: factory,
            firstPipeInstance: true,
            lowIntegrityLabel: true);

        Assert.Equal("named-pipe:rpcd-sec", ep.ToString());
        Assert.Same(factory, ep.PipeSecurityFactory);
        Assert.True(ep.FirstPipeInstance);
        Assert.True(ep.LowIntegrityLabel);
    }

    [Fact]
    public void CreatePipeSecurity_Windows_IncludesRequiredAllowAndAnonymousDenyRules()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var security = WindowsPipeSecurity.CreatePipeSecurity(allowInteractiveUsers: true);
        var rules = security.GetAccessRules(includeExplicit: true, includeInherited: false, typeof(SecurityIdentifier))
            .Cast<PipeAccessRule>()
            .ToList();

        Assert.Contains(rules, r =>
            r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)) &&
            r.AccessControlType == AccessControlType.Allow);
        Assert.Contains(rules, r =>
            r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)) &&
            r.AccessControlType == AccessControlType.Allow);
        Assert.Contains(rules, r =>
            r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.AnonymousSid, null)) &&
            r.AccessControlType == AccessControlType.Deny);
        Assert.Contains(rules, r =>
            r.IdentityReference.Equals(new SecurityIdentifier(WellKnownSidType.InteractiveSid, null)) &&
            r.AccessControlType == AccessControlType.Allow);
    }

    private sealed class FakeServerCallContext(string method) : ServerCallContext
    {
        private readonly IDictionary<object, object> _userState = new Dictionary<object, object>();

        protected override string MethodCore => method;
        protected override string HostCore => "localhost";
        protected override string PeerCore => "ipc:test";
        protected override DateTime DeadlineCore => DateTime.MaxValue;
        protected override Metadata RequestHeadersCore => [];
        protected override CancellationToken CancellationTokenCore => CancellationToken.None;
        protected override Metadata ResponseTrailersCore => [];
        protected override Status StatusCore { get; set; }
        protected override WriteOptions? WriteOptionsCore { get; set; }
        protected override AuthContext AuthContextCore => new(null, []);
        protected override IDictionary<object, object> UserStateCore => _userState;

        protected override ContextPropagationToken CreatePropagationTokenCore(ContextPropagationOptions? options) =>
            throw new NotSupportedException();

        protected override Task WriteResponseHeadersAsyncCore(Metadata responseHeaders) => Task.CompletedTask;
    }
}
