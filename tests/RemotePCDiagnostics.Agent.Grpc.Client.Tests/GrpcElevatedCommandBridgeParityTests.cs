using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Session;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class GrpcElevatedCommandBridgeParityTests
{
    [Fact]
    public async Task FirmwareMethods_Unimplemented_ThrowAdminRequiredException()
    {
        var invoker = new FakeCallInvoker(); // Every RPC throws Unimplemented by default
        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        await Assert.ThrowsAsync<AdminRequiredException>(() =>
            bridge.RunBiosInstallerAsync(new BiosAgentInstallRequest("dell", "dell_bios_exe")));

        await Assert.ThrowsAsync<AdminRequiredException>(() =>
            bridge.InstallBiosWindowsUpdateAsync(Guid.NewGuid()));
    }

    [Fact]
    public async Task MachineTweakAsync_Unimplemented_ThrowsAdminRequiredException()
    {
        var invoker = new FakeCallInvoker();
        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        await Assert.ThrowsAsync<AdminRequiredException>(() =>
            bridge.MachineTweakAsync(new AdminPipeTweak(AdminPipeTweak.PageFileAuto)));
    }

    [Fact]
    public async Task DomainReads_DelegateThroughBridgeClientAndFailFastWhenDisconnected()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<ReadResourceUsageRequest, ResourceUsageSnapshot>(
            "/rpcd.agent.v1.AgentControl/ReadResourceUsage",
            _ => new ResourceUsageSnapshot { Ok = true, LogicalProcessorCount = 12 });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));
        IAgentDomainReadSource source = bridge;
        var live = await source.ReadResourceUsageAsync();
        Assert.True(live.Ok);
        Assert.NotNull(live.Data);
        Assert.Equal(12, live.Data.LogicalProcessorCount);

        using var disconnected = new ElevationService(new SessionContext(SessionMode.Local));
        var offline = await disconnected.ReadResourceUsageAsync();
        Assert.False(offline.Ok);
        Assert.Null(offline.Data);
        Assert.Equal(RemotePCDiagnostics.Core.DataSources.AgentWmiSource.NotConnected, offline.Error);
    }

    [Fact]
    public async Task RunSecurityAuditAsync_CancellationSendsCancelOperationAndPreservesStdOut()
    {
        string? cancelledOpId = null;
        string? startedOpId = null;
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<CancelOperationRequest, CancelOperationResponse>("/rpcd.agent.v1.AgentControl/CancelOperation", req =>
        {
            cancelledOpId = req.OperationId;
            return new CancelOperationResponse { Outcome = CancelOutcome.Accepted };
        });

        using var cts = new CancellationTokenSource();
        invoker.OnServerStream<SecurityAuditRequest, OperationUpdate>("/rpcd.agent.v1.AgentControl/RunSecurityAudit", req =>
        {
            startedOpId = req.OperationId;
            return SlowAuditStream(req.OperationId, cts);
        });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            bridge.RunSecurityAuditAsync(TimeSpan.FromMinutes(1), cts.Token));

        Assert.NotNull(startedOpId);
        Assert.Equal(startedOpId, cancelledOpId);

        // Also verify OperationResult.StdOut is preserved even when progress lines were streamed.
        invoker.OnServerStream<SecurityAuditRequest, OperationUpdate>("/rpcd.agent.v1.AgentControl/RunSecurityAudit", req =>
            CompletedAuditWithStdOut(req.OperationId));

        var run = await bridge.RunSecurityAuditAsync(TimeSpan.FromMinutes(1));
        Assert.NotNull(run);
        Assert.Equal("full audit stdout", run.Process.StdOut);
        Assert.Equal("id,status", run.ReportCsv);

        static async IAsyncEnumerable<OperationUpdate> SlowAuditStream(string opId, CancellationTokenSource cts)
        {
            yield return new OperationUpdate { OperationId = opId, Sequence = 1, Stage = OperationStage.Running, OutputLine = "working" };
            await Task.Yield();
            cts.Cancel();
            throw new RpcException(new Status(StatusCode.Cancelled, "cancelled"));
        }

        static async IAsyncEnumerable<OperationUpdate> CompletedAuditWithStdOut(string opId)
        {
            yield return new OperationUpdate { OperationId = opId, Sequence = 1, Stage = OperationStage.Running, OutputLine = "progress line" };
            yield return new OperationUpdate
            {
                OperationId = opId,
                Sequence = 2,
                Stage = OperationStage.Completed,
                Outcome = new OperationOutcome
                {
                    Result = new OperationResult { Ok = true, ExitCode = 0, StdOut = "full audit stdout" },
                    SecurityAudit = new SecurityAuditDetail { ReportCsv = "id,status" },
                },
            };
            await Task.Yield();
        }
    }

    /// <summary>The Agent's "cancelled" answer can beat the end of the cancelled call: still a cancellation, not a failed result.</summary>
    [Theory]
    [InlineData("audit")]
    [InlineData("script")]
    [InlineData("repair")]
    [InlineData("tool")]
    public async Task An_agents_cancelled_answer_after_the_caller_cancelled_is_a_cancellation(string call)
    {
        using var cts = new CancellationTokenSource();
        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(
            AnswersAfter(cts.Cancel, new OperationResult { Ok = false, ErrorCode = ErrorCode.Cancelled, Error = "cancelled" })));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => CallAsync(bridge, call, cts.Token));
    }

    [Theory]
    [InlineData("audit")]
    [InlineData("script")]
    [InlineData("repair")]
    [InlineData("tool")]
    public async Task Work_that_finished_as_the_caller_cancelled_keeps_its_result(string call)
    {
        using var cts = new CancellationTokenSource();
        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(
            AnswersAfter(cts.Cancel, new OperationResult { Ok = true, ExitCode = 0, StdOut = "done" })));

        Assert.Equal(0, (await CallAsync(bridge, call, cts.Token))?.ExitCode);
    }

    private static async Task<RemotePCDiagnostics.Core.Osquery.ProcessResult?> CallAsync(GrpcElevatedCommandBridge bridge, string call, CancellationToken ct) => call switch
    {
        "audit" => (await bridge.RunSecurityAuditAsync(TimeSpan.FromMinutes(1), ct))?.Process,
        "script" => await bridge.RunAgentScriptAsync(new AdminPipeScript(AgentScripts.OptimizeVolume, ["C"]), TimeSpan.FromMinutes(1), ct),
        "repair" => await bridge.RunElevatedAsync("sfc.exe", ["/scannow"], TimeSpan.FromMinutes(1), ct),
        _ => await bridge.RunElevatedAsync("ipconfig.exe", ["/flushdns"], TimeSpan.FromMinutes(1), ct),
    };

    private static FakeCallInvoker AnswersAfter(Action before, OperationResult result)
    {
        const string service = "/rpcd.agent.v1.AgentControl/";
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<CancelOperationRequest, CancelOperationResponse>(service + "CancelOperation",
            _ => new CancelOperationResponse { Outcome = CancelOutcome.Accepted });
        invoker.OnUnary<NetworkToolRequest, OperationOutcome>(service + "RunNetworkTool", _ => { before(); return new OperationOutcome { Result = result }; });
        invoker.OnServerStream<SecurityAuditRequest, OperationUpdate>(service + "RunSecurityAudit", r => Stream(r.OperationId));
        invoker.OnServerStream<SystemFileRepairRequest, OperationUpdate>(service + "RunSystemFileRepair", r => Stream(r.OperationId));
        invoker.OnServerStream<OptimizeVolumesRequest, OperationUpdate>(service + "OptimizeVolumes", r => Stream(r.OperationId));
        return invoker;

        async IAsyncEnumerable<OperationUpdate> Stream(string opId)
        {
            await Task.Yield();
            before();
            yield return new OperationUpdate { OperationId = opId, Sequence = 1, Stage = OperationStage.Completed, Outcome = new OperationOutcome { Result = result } };
        }
    }

    private sealed class FakeCallInvoker : CallInvoker
    {
        private readonly Dictionary<string, Func<object, object>> _unaryHandlers = new(StringComparer.Ordinal);
        private readonly Dictionary<string, Func<object, object>> _streamHandlers = new(StringComparer.Ordinal);

        public void OnUnary<TReq, TResp>(string fullName, Func<TReq, TResp> handler)
            where TReq : class where TResp : class
            => _unaryHandlers[fullName] = req => handler((TReq)req);

        public void OnServerStream<TReq, TResp>(string fullName, Func<TReq, IAsyncEnumerable<TResp>> handler)
            where TReq : class where TResp : class
            => _streamHandlers[fullName] = req => handler((TReq)req);

        public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
            Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request)
        {
            if (!_unaryHandlers.TryGetValue(method.FullName, out var handler))
                return new AsyncUnaryCall<TResponse>(
                    Task.FromException<TResponse>(new RpcException(new Status(StatusCode.Unimplemented, method.FullName))),
                    Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });

            return new AsyncUnaryCall<TResponse>(
                Task.FromResult((TResponse)handler(request)),
                Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });
        }

        public override AsyncServerStreamingCall<TResponse> AsyncServerStreamingCall<TRequest, TResponse>(
            Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request)
        {
            if (!_streamHandlers.TryGetValue(method.FullName, out var handler))
            {
                return new AsyncServerStreamingCall<TResponse>(
                    new ThrowingStreamReader<TResponse>(new RpcException(new Status(StatusCode.Unimplemented, method.FullName))),
                    Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });
            }

            return new AsyncServerStreamingCall<TResponse>(
                new EnumerableStreamReader<TResponse>((IAsyncEnumerable<TResponse>)handler(request), options.CancellationToken),
                Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });
        }

        public override TResponse BlockingUnaryCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request) => throw new NotSupportedException();
        public override AsyncClientStreamingCall<TRequest, TResponse> AsyncClientStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options) => throw new NotSupportedException();
        public override AsyncDuplexStreamingCall<TRequest, TResponse> AsyncDuplexStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options) => throw new NotSupportedException();

        private sealed class ThrowingStreamReader<T>(Exception ex) : IAsyncStreamReader<T>
        {
            public T Current => default!;
            public Task<bool> MoveNext(CancellationToken cancellationToken) => Task.FromException<bool>(ex);
        }

        private sealed class EnumerableStreamReader<T>(IAsyncEnumerable<T> source, CancellationToken defaultCt) : IAsyncStreamReader<T>
        {
            private IAsyncEnumerator<T>? _enumerator;
            public T Current => _enumerator is null ? default! : _enumerator.Current;
            public async Task<bool> MoveNext(CancellationToken cancellationToken)
            {
                var ct = cancellationToken.CanBeCanceled ? cancellationToken : defaultCt;
                _enumerator ??= source.GetAsyncEnumerator(ct);
                return await _enumerator.MoveNextAsync().ConfigureAwait(false);
            }
        }
    }
}
