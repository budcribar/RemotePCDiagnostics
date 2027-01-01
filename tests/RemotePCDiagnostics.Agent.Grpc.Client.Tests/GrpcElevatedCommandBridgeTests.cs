using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Changes;
using CoreChangeKind = RemotePCDiagnostics.Core.Changes.ChangeKind;
using CoreChangeRecord = RemotePCDiagnostics.Core.Changes.ChangeRecord;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class GrpcElevatedCommandBridgeTests
{
    [Fact]
    public async Task CheckContractCompatibilityAsync_ValidAndTooOld()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<GetStatusRequest, AgentStatus>("/rpcd.agent.v1.AgentControl/GetStatus",
            _ => new AgentStatus { ContractVersion = 1, Version = "1.4.0" });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));
        Assert.True(bridge.IsConnected);

        var ok = await bridge.CheckContractCompatibilityAsync(requiredVersion: 1);
        Assert.True(ok.IsCompatible);
        Assert.Null(bridge.LastCommandError);

        var tooOld = await bridge.CheckContractCompatibilityAsync(requiredVersion: 2);
        Assert.False(tooOld.IsCompatible);
        Assert.Equal(ContractCompatibilityStatus.AgentTooOld, tooOld.Status);
        Assert.Contains("Update the Agent", bridge.LastCommandError, StringComparison.OrdinalIgnoreCase);

        bridge.Dispose();
        Assert.False(bridge.IsConnected);
    }

    [Fact]
    public async Task PublishReportAsync_says_not_connected_only_when_the_Agent_says_so()
    {
        const string method = "/rpcd.agent.v1.AgentControl/PublishReport";
        var invoker = new FakeCallInvoker();
        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        invoker.OnUnary<PublishReportRequest, PublishReportResponse>(method, _ => new PublishReportResponse { Outcome = "not_enrolled" });
        Assert.Null(await bridge.PublishReportAsync("{}"));

        foreach (var code in new[] { StatusCode.PermissionDenied, StatusCode.Unavailable, StatusCode.Unimplemented })
        {
            invoker.OnUnary<PublishReportRequest, PublishReportResponse>(method, _ => throw new RpcException(new Status(code, "the reason")));
            var failed = Assert.IsType<RemotePCDiagnostics.Core.Workflow.ShopReportPublishResult.NetworkError>(await bridge.PublishReportAsync("{}"));
            Assert.Equal("the reason", failed.Message);
        }
    }

    [Fact]
    public async Task ReadAndWriteStateFileAsync_SupportsReadWriteDeleteAndError()
    {
        var store = new Dictionary<string, string>(StringComparer.Ordinal);
        var invoker = new FakeCallInvoker();

        invoker.OnUnary<WriteStateRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/WriteState", req =>
        {
            if (req.ChangeCase == WriteStateRequest.ChangeOneofCase.Contents)
                store[req.Name] = req.Contents;
            else
                store.Remove(req.Name);

            return new OperationOutcome { Result = new OperationResult { Ok = true } };
        });

        invoker.OnUnary<ReadStateRequest, ReadStateResponse>("/rpcd.agent.v1.AgentControl/ReadState", req =>
        {
            var resp = new ReadStateResponse();
            if (store.TryGetValue(req.Name, out var value))
                resp.Contents = value;
            return resp;
        });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        Assert.True(await bridge.WriteStateFileAsync("prefs.json", "{\"a\":1}"));
        var readBack = await bridge.ReadStateFileAsync("prefs.json");
        Assert.True(readBack.Ok);
        Assert.Equal("{\"a\":1}", readBack.Json);

        Assert.True(await bridge.WriteStateFileAsync("prefs.json", null));
        var readDeleted = await bridge.ReadStateFileAsync("prefs.json");
        Assert.True(readDeleted.Ok);
        Assert.Null(readDeleted.Json);

        invoker.OnUnary<ReadStateRequest, ReadStateResponse>("/rpcd.agent.v1.AgentControl/ReadState",
            _ => throw new RpcException(new Status(StatusCode.PermissionDenied, "restricted caller")));

        var denied = await bridge.ReadStateFileAsync("prefs.json");
        Assert.False(denied.Ok);
        Assert.Equal("restricted caller", bridge.LastCommandError);
    }

    [Fact]
    public async Task ChangeJournal_RoundTripsAddListRemove()
    {
        var records = new List<RemotePCDiagnostics.Agent.Grpc.V1.ChangeRecord>();
        var invoker = new FakeCallInvoker();

        invoker.OnUnary<AddJournalEntryRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/AddJournalEntry", req =>
        {
            records.Add(req.Record);
            return new OperationOutcome { Result = new OperationResult { Ok = true } };
        });

        invoker.OnUnary<ListJournalEntriesRequest, JournalListResponse>("/rpcd.agent.v1.AgentControl/ListJournalEntries", _ =>
        {
            var resp = new JournalListResponse();
            resp.Records.AddRange(records);
            return resp;
        });

        invoker.OnUnary<RemoveJournalEntryRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/RemoveJournalEntry", req =>
        {
            records.RemoveAll(r => r.Id == req.ChangeId);
            return new OperationOutcome { Result = new OperationResult { Ok = true } };
        });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var entry = CoreChangeRecord.New(
            CoreChangeKind.RegistryValue,
            @"HKLM\SOFTWARE\Policies\Microsoft\Dsh|AllowNewsAndInterests",
            "1",
            "Disabled news feed",
            "Technician",
            needsRestart: true,
            createdKey: @"SOFTWARE\Policies\Microsoft\Dsh",
            previousExtra: "{\"x\":0}");

        Assert.True(await bridge.AddJournalChangeAsync(entry));
        var list = await bridge.ReadChangeJournalAsync();
        Assert.NotNull(list);
        var roundTripped = Assert.Single(list);
        Assert.Equal(entry.Id, roundTripped.Id);
        Assert.Equal(entry.Kind, roundTripped.Kind);
        Assert.Equal(entry.Target, roundTripped.Target);
        Assert.Equal(entry.Previous, roundTripped.Previous);
        Assert.Equal(entry.Label, roundTripped.Label);
        Assert.Equal(entry.Actor, roundTripped.Actor);
        Assert.Equal(entry.NeedsRestart, roundTripped.NeedsRestart);
        Assert.Equal(entry.CreatedKey, roundTripped.CreatedKey);
        Assert.Equal(entry.PreviousExtra, roundTripped.PreviousExtra);

        Assert.True(await bridge.RemoveJournalChangeAsync(entry.Id));
        var afterRemove = await bridge.ReadChangeJournalAsync();
        Assert.NotNull(afterRemove);
        Assert.Empty(afterRemove);
    }

    [Fact]
    public async Task ReadAgentEnrollmentAndDeviceEncryptionSupport_MapOptionalFields()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<GetEnrollmentRequest, EnrollmentFacts>("/rpcd.agent.v1.AgentControl/GetEnrollment",
            _ => new EnrollmentFacts { MachineId = "pc-42", Group = "bench-a" });
        invoker.OnUnary<ReadDeviceEncryptionSupportRequest, RemotePCDiagnostics.Agent.Grpc.V1.DeviceEncryptionSupport>(
            "/rpcd.agent.v1.AgentControl/ReadDeviceEncryptionSupport",
            _ => new RemotePCDiagnostics.Agent.Grpc.V1.DeviceEncryptionSupport
            {
                QueryResult = 0,
                SupportStatus = 0,
                SupportFlags = 0xDF,
                WinReEnabled = true,
            });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var enrollment = await bridge.ReadAgentEnrollmentAsync();
        Assert.NotNull(enrollment);
        Assert.Equal("pc-42", enrollment.MachineId);
        Assert.Equal("bench-a", enrollment.Group);

        var enc = await bridge.ReadDeviceEncryptionSupportAsync();
        Assert.NotNull(enc);
        Assert.Equal(0, enc.QueryResult);
        Assert.Equal(0, enc.SupportStatus);
        Assert.Equal(0xDFu, enc.SupportFlags);
        Assert.True(enc.WinReEnabled);
    }

    [Fact]
    public async Task SetPowerSettingAndScheduledTask_UnwrapOutcomeAndDetail()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<PowerSettingRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/SetPowerSetting", req =>
            new OperationOutcome
            {
                Result = new OperationResult { Ok = true, Message = $"{req.Setting}={req.Value}" },
            });

        invoker.OnUnary<SetScheduledTaskRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/SetScheduledTask", _ =>
            new OperationOutcome
            {
                Result = new OperationResult { Ok = true, ExitCode = 0 },
                AppRemoval = new AppRemovalDetail { TaskState = "Disabled" },
            });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var (powerOk, powerMsg) = await bridge.SetPowerSettingAsync("PROCTHROTTLEMAX", 85, true);
        Assert.True(powerOk);
        Assert.Equal("AcProcessorMaxState=85", powerMsg);

        var taskRes = await bridge.SetScheduledTaskEnabledAsync(@"\Test\Task", false);
        Assert.True(taskRes.Ok);
        Assert.Equal(0, taskRes.ExitCode);
        Assert.Equal("Disabled", taskRes.TaskState);
    }

    [Fact]
    public async Task RunElevatedAsync_StreamsRepairLinesSuppressesDuplicatesAndUnwrapsOutcome()
    {
        var invoker = new FakeCallInvoker();
        SystemFileRepairRequest? capturedReq = null;

        invoker.OnServerStream<SystemFileRepairRequest, OperationUpdate>(
            "/rpcd.agent.v1.AgentControl/RunSystemFileRepair",
            req =>
            {
                capturedReq = req;
                return StreamUpdates(req.OperationId);
            });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));
        var lines = new List<string>();

        var result = await bridge.RunElevatedAsync(
            "dism.exe",
            ["/English", "/Online", "/Cleanup-Image", "/ScanHealth"],
            TimeSpan.Zero,
            CancellationToken.None,
            outputLine: lines.Add);

        Assert.NotNull(capturedReq);
        Assert.Equal(SystemFileRepairRequest.ActionOneofCase.Dism, capturedReq.ActionCase);
        Assert.Equal(DismAction.Types.Mode.ScanHealth, capturedReq.Dism.Mode);
        Assert.False(capturedReq.HasTimeoutMs); // TimeSpan.Zero leaves timeout_ms unset so server default applies.

        Assert.NotNull(result);
        Assert.Equal(0, result.ExitCode);
        Assert.False(result.TimedOut);
        Assert.Equal(["line 1", "line 2"], lines);
        Assert.Equal("line 1" + Environment.NewLine + "line 2", result.StdOut);

        static async IAsyncEnumerable<OperationUpdate> StreamUpdates(string opId)
        {
            yield return new OperationUpdate { OperationId = opId, Sequence = 1, Stage = OperationStage.Running, OutputLine = "line 1" };
            // Duplicate sequence 1 must be suppressed by WatchOperationCursor
            yield return new OperationUpdate { OperationId = opId, Sequence = 1, Stage = OperationStage.Running, OutputLine = "line 1 dup" };
            yield return new OperationUpdate { OperationId = opId, Sequence = 2, Stage = OperationStage.Running, OutputLine = "line 2" };
            yield return new OperationUpdate
            {
                OperationId = opId,
                Sequence = 3,
                Stage = OperationStage.Completed,
                Outcome = new OperationOutcome { Result = new OperationResult { Ok = true, ExitCode = 0 } },
            };
            await Task.Yield();
        }
    }

    [Fact]
    public async Task RunElevatedAsync_TimedOutOutcomeSetsTimedOutAndUnsupportedToolReturnsNull()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnServerStream<SystemFileRepairRequest, OperationUpdate>(
            "/rpcd.agent.v1.AgentControl/RunSystemFileRepair",
            req => TimedOutStream(req.OperationId));

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var unsupported = await bridge.RunElevatedAsync("powershell.exe", ["-Command", "Write-Host hi"], TimeSpan.FromSeconds(5), CancellationToken.None);
        Assert.Null(unsupported);
        Assert.NotNull(bridge.LastCommandError);

        var timedOut = await bridge.RunElevatedAsync("sfc.exe", ["/verifyonly"], TimeSpan.FromSeconds(30), CancellationToken.None);
        Assert.NotNull(timedOut);
        Assert.True(timedOut.TimedOut);
        Assert.Equal(-1, timedOut.ExitCode);
        Assert.Equal("timed out", timedOut.StdErr);

        static async IAsyncEnumerable<OperationUpdate> TimedOutStream(string opId)
        {
            yield return new OperationUpdate
            {
                OperationId = opId,
                Sequence = 1,
                Stage = OperationStage.Failed,
                Outcome = new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = false,
                        ErrorCode = ErrorCode.TimedOut,
                        Error = "timed out",
                    },
                },
            };
            await Task.Yield();
        }
    }

    [Fact]
    public async Task RunElevatedAsync_CancelledRpcThrowsOperationCanceledException()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnServerStream<SystemFileRepairRequest, OperationUpdate>(
            "/rpcd.agent.v1.AgentControl/RunSystemFileRepair",
            _ => CancelledStream());

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        await Assert.ThrowsAsync<OperationCanceledException>(() =>
            bridge.RunElevatedAsync("sfc.exe", ["/scannow"], TimeSpan.FromMinutes(1), CancellationToken.None));

        static async IAsyncEnumerable<OperationUpdate> CancelledStream()
        {
            await Task.Yield();
            throw new RpcException(new Status(StatusCode.Cancelled, "cancelled"));
#pragma warning disable CS0162
            yield break;
#pragma warning restore CS0162
        }
    }

    private sealed class FakeCallInvoker : CallInvoker
    {
        private readonly Dictionary<string, Func<object, object>> _unaryHandlers = new(StringComparer.Ordinal);
        private readonly Dictionary<string, Func<object, object>> _streamHandlers = new(StringComparer.Ordinal);

        public void OnUnary<TReq, TResp>(string fullName, Func<TReq, TResp> handler)
            where TReq : class
            where TResp : class
            => _unaryHandlers[fullName] = req => handler((TReq)req);

        public void OnServerStream<TReq, TResp>(string fullName, Func<TReq, IAsyncEnumerable<TResp>> handler)
            where TReq : class
            where TResp : class
            => _streamHandlers[fullName] = req => handler((TReq)req);

        public override AsyncUnaryCall<TResponse> AsyncUnaryCall<TRequest, TResponse>(
            Method<TRequest, TResponse> method,
            string? host,
            CallOptions options,
            TRequest request)
        {
            if (!_unaryHandlers.TryGetValue(method.FullName, out var handler))
                throw new RpcException(new Status(StatusCode.Unimplemented, method.FullName));

            Task<TResponse> responseTask;
            try
            {
                responseTask = Task.FromResult((TResponse)handler(request));
            }
            catch (Exception ex)
            {
                responseTask = Task.FromException<TResponse>(ex);
            }

            return new AsyncUnaryCall<TResponse>(
                responseTask,
                Task.FromResult(new Metadata()),
                () => Status.DefaultSuccess,
                () => new Metadata(),
                () => { });
        }

        public override AsyncServerStreamingCall<TResponse> AsyncServerStreamingCall<TRequest, TResponse>(
            Method<TRequest, TResponse> method,
            string? host,
            CallOptions options,
            TRequest request)
        {
            if (!_streamHandlers.TryGetValue(method.FullName, out var handler))
                throw new RpcException(new Status(StatusCode.Unimplemented, method.FullName));

            var enumerable = (IAsyncEnumerable<TResponse>)handler(request);
            var reader = new EnumerableStreamReader<TResponse>(enumerable, options.CancellationToken);

            return new AsyncServerStreamingCall<TResponse>(
                reader,
                Task.FromResult(new Metadata()),
                () => Status.DefaultSuccess,
                () => new Metadata(),
                () => { });
        }

        public override TResponse BlockingUnaryCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request)
            => throw new NotSupportedException();

        public override AsyncClientStreamingCall<TRequest, TResponse> AsyncClientStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options)
            => throw new NotSupportedException();

        public override AsyncDuplexStreamingCall<TRequest, TResponse> AsyncDuplexStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options)
            => throw new NotSupportedException();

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
