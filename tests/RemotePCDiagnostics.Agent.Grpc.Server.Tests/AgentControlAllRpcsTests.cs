using System.IO.Pipes;
using System.Net.Sockets;
using System.Security.Principal;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Net.Client;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Server;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Server.Tests;

public sealed class AgentControlAllRpcsTests
{
    private static IpcEndPoint CreateUniqueEndPoint()
    {
        var id = Guid.NewGuid().ToString("N");
        if (OperatingSystem.IsWindows())
            return new IpcEndPoint($"rpcd-grpc-all-{id}", isNamedPipe: true);

        var path = Path.Combine(Path.GetTempPath(), $"rpcd-grpc-all-{id}.sock");
        return new IpcEndPoint(path, isNamedPipe: false, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private static GrpcChannel CreateChannel(IpcEndPoint endPoint)
    {
        var handler = new SocketsHttpHandler
        {
            ConnectCallback = async (_, cancellationToken) =>
            {
                if (endPoint.IsNamedPipe)
                {
                    var pipe = new NamedPipeClientStream(
                        ".",
                        endPoint.Address,
                        PipeDirection.InOut,
                        PipeOptions.Asynchronous,
                        TokenImpersonationLevel.Identification);
                    await pipe.ConnectAsync(cancellationToken).ConfigureAwait(false);
                    return pipe;
                }

                var socket = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                await socket.ConnectAsync(new UnixDomainSocketEndPoint(endPoint.Address), cancellationToken).ConfigureAwait(false);
                return new NetworkStream(socket, ownsSocket: true);
            }
        };

        return GrpcChannel.ForAddress("http://localhost", new GrpcChannelOptions
        {
            HttpHandler = handler,
            MaxReceiveMessageSize = AgentControlGrpcHost.MaxMessageSizeBytes,
            MaxSendMessageSize = AgentControlGrpcHost.MaxMessageSizeBytes
        });
    }

    private static PeerInfo? GetHeaderPeer(ServerCallContext context)
    {
        var role = context.RequestHeaders.GetValue("x-test-role");
        var caller = context.RequestHeaders.GetValue("x-test-caller") ?? "default-caller";
        if (role is null)
            return null;

        var isAdmin = string.Equals(role, "elevated", StringComparison.OrdinalIgnoreCase);
        return new PeerInfo(caller, 1234, isAdmin ? 0u : 1000u, "test.exe", isAdmin, "test");
    }

    private static ReadOnlyOpsInterceptor CreateHeaderRoleInterceptor() =>
        new(ctx => GetHeaderPeer(ctx)?.IsAdministrator != true);

    private static OperationCallerIdentity ResolveHeaderCaller(ServerCallContext context)
    {
        var peer = GetHeaderPeer(context);
        var callerId = peer?.Summary ?? "unknown";
        return peer?.IsAdministrator == true
            ? OperationCallerIdentity.Elevated(callerId)
            : OperationCallerIdentity.Restricted(callerId);
    }

    private static Metadata Headers(string role, string caller = "caller-1") => new()
    {
        { "x-test-role", role },
        { "x-test-caller", caller }
    };

    [Fact]
    public async Task EnrollmentUpdateStatusAndAwakeLeases_WorkForRestrictedCaller()
    {
        var endPoint = CreateUniqueEndPoint();
        var leases = new HashSet<string>(StringComparer.Ordinal);

        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            GetEnrollmentAsync = _ => Task.FromResult(new EnrollmentFacts { MachineId = "m-123", Group = "prod" }),
            GetUpdateStatusAsync = (req, _) => Task.FromResult(new RpcdUpdateStatus
            {
                RequestId = req.HasRequestId ? req.RequestId : "latest",
                Stage = RpcdUpdateStage.Idle
            }),
            GetAwakeStatusAsync = (caller, _) => Task.FromResult(new KeepAwakeSnapshot
            {
                Held = leases.Count > 0,
                Reasons = { leases }
            }),
            AcquireAwakeLeaseAsync = (caller, req, _) =>
            {
                leases.Add($"{caller.CallerId}:{req.WorkId}");
                return Task.FromResult(new KeepAwakeSnapshot
                {
                    Held = true,
                    Display = req.NeedsDisplay,
                    Reasons = { req.Reason }
                });
            },
            ReleaseAwakeLeaseAsync = (caller, req, _) =>
            {
                leases.Remove($"{caller.CallerId}:{req.WorkId}");
                return Task.FromResult(new KeepAwakeSnapshot { Held = leases.Count > 0 });
            }
        };

        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var user = Headers("restricted", "user-a");

        var enrollment = await client.GetEnrollmentAsync(new GetEnrollmentRequest(), user);
        Assert.Equal("m-123", enrollment.MachineId);
        Assert.Equal("prod", enrollment.Group);

        var update = await client.GetUpdateStatusAsync(new UpdateStatusRequest { RequestId = "upd-1" }, user);
        Assert.Equal("upd-1", update.RequestId);
        Assert.Equal(RpcdUpdateStage.Idle, update.Stage);

        Assert.False((await client.GetAwakeStatusAsync(new GetAwakeStatusRequest(), user)).Held);

        var acquired = await client.AcquireAwakeLeaseAsync(
            new AwakeLeaseRequest { WorkId = "w-1", Kind = "diag", Reason = "scan", NeedsDisplay = true }, user);
        Assert.True(acquired.Held);
        Assert.True(acquired.Display);

        var released = await client.ReleaseAwakeLeaseAsync(new AwakeReleaseRequest { WorkId = "w-1" }, user);
        Assert.False(released.Held);
    }

    [Fact]
    public async Task AllNineDomainReads_RoundTripCleanly()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            ReadHardwareInventoryAsync = _ => Task.FromResult(new HardwareInventorySnapshot { Ok = true }),
            ReadDeviceDriversAsync = _ => Task.FromResult(new DeviceDriversSnapshot { Ok = true }),
            ReadResourceUsageAsync = _ => Task.FromResult(new ResourceUsageSnapshot { Ok = true, LogicalProcessorCount = 8 }),
            ReadNetworkAdaptersAsync = _ => Task.FromResult(new NetworkAdaptersSnapshot { Ok = true }),
            ReadCrashInfoAsync = _ => Task.FromResult(new CrashInfoSnapshot { Ok = true }),
            ReadBatteryInfoAsync = _ => Task.FromResult(new BatteryInfoSnapshot { Ok = true, AcOnline = true }),
            ReadSecurityPostureAsync = _ => Task.FromResult(new SecurityPostureSnapshot { Ok = true, SystemDrive = "C:" }),
            ReadBiosSettingsAsync = _ => Task.FromResult(new BiosSettingsSnapshot { Ok = true, Vendor = BiosVendor.Lenovo }),
            ListRestorePointsAsync = _ => Task.FromResult(new RestorePointsResponse { Ok = true })
        };

        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var user = Headers("restricted", "user-a");

        Assert.True((await client.ReadHardwareInventoryAsync(new ReadHardwareInventoryRequest(), user)).Ok);
        Assert.True((await client.ReadDeviceDriversAsync(new ReadDeviceDriversRequest(), user)).Ok);
        Assert.Equal(8, (await client.ReadResourceUsageAsync(new ReadResourceUsageRequest(), user)).LogicalProcessorCount);
        Assert.True((await client.ReadNetworkAdaptersAsync(new ReadNetworkAdaptersRequest(), user)).Ok);
        Assert.True((await client.ReadCrashInfoAsync(new ReadCrashInfoRequest(), user)).Ok);
        Assert.True((await client.ReadBatteryInfoAsync(new ReadBatteryInfoRequest(), user)).AcOnline);
        Assert.Equal("C:", (await client.ReadSecurityPostureAsync(new ReadSecurityPostureRequest(), user)).SystemDrive);
        Assert.Equal(BiosVendor.Lenovo, (await client.ReadBiosSettingsAsync(new ReadBiosSettingsRequest(), user)).Vendor);
        Assert.True((await client.ListRestorePointsAsync(new ListRestorePointsRequest(), user)).Ok);
    }

    [Fact]
    public async Task ReadStartupTasks_answers_the_app_and_refuses_a_restricted_caller()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            ReadStartupTasksAsync = _ => Task.FromResult(new StartupTasksResponse { Ok = true, Tasks = { new StartupTaskInfo { Path = @"\PowerENGAGE", Enabled = true, AtSignIn = true } } }),
        };
        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();
        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);

        Assert.Equal(@"\PowerENGAGE", Assert.Single((await client.ReadStartupTasksAsync(new ReadStartupTasksRequest(), Headers("elevated", "admin"))).Tasks).Path);
        await Assert.ThrowsAsync<RpcException>(async () => await client.ReadStartupTasksAsync(new ReadStartupTasksRequest(), Headers("restricted", "user-a")));
    }

    [Fact]
    public async Task Mutations_ManageServiceSyncSystemTimeApplySystemSetting_ValidateAndExecute()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            ManageServiceAsync = (req, _) => Task.FromResult(new OperationOutcome
            {
                Result = new OperationResult { Ok = true, Message = $"svc:{req.ServiceName}" }
            }),
            SyncSystemTimeAsync = (req, _) => Task.FromResult(new OperationOutcome
            {
                Result = new OperationResult { Ok = true, Message = $"time:{req.Mode}" }
            }),
            ApplySystemSettingAsync = (req, _) => Task.FromResult(new OperationOutcome
            {
                Result = new OperationResult { Ok = true, Message = $"setting:{req.SettingCase}" }
            })
        };

        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var elevated = Headers("elevated", "admin");

        var svc = await client.ManageServiceAsync(new ManageServiceRequest
        {
            OperationId = "op-svc-1",
            ServiceName = "wuauserv",
            State = ServiceStateAction.Start
        }, elevated);
        Assert.True(svc.Result.Ok);
        Assert.Equal("svc:wuauserv", svc.Result.Message);

        var time = await client.SyncSystemTimeAsync(new SyncSystemTimeRequest
        {
            OperationId = "op-time-1",
            Mode = SyncSystemTimeRequest.Types.Mode.ResyncNow
        }, elevated);
        Assert.True(time.Result.Ok);
        Assert.Equal("time:ResyncNow", time.Result.Message);

        var setting = await client.ApplySystemSettingAsync(new SystemSettingRequest
        {
            OperationId = "op-set-1",
            FastStartup = false
        }, elevated);
        Assert.True(setting.Result.Ok);
        Assert.Equal("setting:FastStartup", setting.Result.Message);

        var badSvc = await Assert.ThrowsAsync<RpcException>(async () =>
            await client.ManageServiceAsync(new ManageServiceRequest { OperationId = "op-svc-bad", ServiceName = "foo" }, elevated));
        Assert.Equal(StatusCode.InvalidArgument, badSvc.StatusCode);

        var badTime = await Assert.ThrowsAsync<RpcException>(async () =>
            await client.SyncSystemTimeAsync(new SyncSystemTimeRequest { OperationId = "op-time-bad" }, elevated));
        Assert.Equal(StatusCode.InvalidArgument, badTime.StatusCode);

        var badSetting = await Assert.ThrowsAsync<RpcException>(async () =>
            await client.ApplySystemSettingAsync(new SystemSettingRequest { OperationId = "op-set-bad" }, elevated));
        Assert.Equal(StatusCode.InvalidArgument, badSetting.StatusCode);
    }

    [Fact]
    public async Task InstallFirmware_DeduplicatesAcrossDifferentOperationIds_AndIsNotCancellable()
    {
        var endPoint = CreateUniqueEndPoint();
        var runCount = 0;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            InstallFirmwareAsync = async (_, report, _) =>
            {
                Interlocked.Increment(ref runCount);
                report(20, "flashing");
                started.TrySetResult();
                await release.Task.ConfigureAwait(false);
                report(100, "done");
                return new OperationOutcome
                {
                    Result = new OperationResult { Ok = true, Message = "flashed" },
                    WindowsFirmware = new WindowsFirmwareDetail { ResultCode = 2, RebootRequired = true }
                };
            }
        };

        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var elevated = Headers("elevated", "admin");

        const string updateId = "11111111-2222-3333-4444-555555555555";
        var call1 = client.InstallFirmware(new InstallFirmwareRequest
        {
            OperationId = "fw-op-1",
            WindowsUpdate = new WindowsUpdateFirmware { UpdateId = updateId }
        }, elevated);

        await started.Task.WaitAsync(TimeSpan.FromSeconds(5));

        // Firmware flash must not be cancellable.
        var cancel = await client.CancelOperationAsync(new CancelOperationRequest { OperationId = "fw-op-1" }, elevated);
        Assert.Equal(CancelOutcome.NotCancellable, cancel.Outcome);

        // Retry with a different operation_id joins the running install.
        using var call2 = client.InstallFirmware(new InstallFirmwareRequest
        {
            OperationId = "fw-op-2",
            WindowsUpdate = new WindowsUpdateFirmware { UpdateId = updateId }
        }, elevated);

        // Wait until call2 has actually reached the server and received the running operation's first update.
        Assert.True(await call2.ResponseStream.MoveNext(CancellationToken.None));
        var updates2 = new List<OperationUpdate> { call2.ResponseStream.Current };

        release.TrySetResult();

        var updates1 = new List<OperationUpdate>();
        await foreach (var u in call1.ResponseStream.ReadAllAsync())
            updates1.Add(u);

        while (await call2.ResponseStream.MoveNext(CancellationToken.None))
            updates2.Add(call2.ResponseStream.Current);

        Assert.Equal(1, runCount);
        Assert.All(updates2, u => Assert.Equal("fw-op-1", u.OperationId));
        Assert.True(updates1[^1].Outcome.WindowsFirmware.RebootRequired);
        Assert.True(updates2[^1].Outcome.WindowsFirmware.RebootRequired);
    }

    [Fact]
    public async Task InstallFirmware_PastItsTimeLimit_EndsTheOperation_AndRefusesTheFirmwareUntilTheInstallerExits()
    {
        var endPoint = CreateUniqueEndPoint();
        var runCount = 0;
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            // An installer that has started takes no notice of the time limit.
            InstallFirmwareAsync = async (_, _, _) =>
            {
                Interlocked.Increment(ref runCount);
                await release.Task.ConfigureAwait(false);
                return new OperationOutcome { Result = new OperationResult { Ok = true } };
            }
        };
        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();
        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);

        var late = await InstallAsync("fw-late");
        Assert.Equal(ErrorCode.TimedOut, late.Result.ErrorCode);
        Assert.Contains("still running", late.Result.Error, StringComparison.Ordinal);

        var refused = await Assert.ThrowsAsync<RpcException>(() => InstallAsync("fw-too-early"));
        Assert.Equal(StatusCode.FailedPrecondition, refused.StatusCode);
        Assert.Equal(1, runCount);

        release.TrySetResult();
        OperationOutcome? retried = null;
        for (var attempt = 0; retried is null && attempt < 50; attempt++)
        {
            try { retried = await InstallAsync($"fw-retry-{attempt}"); }
            catch (RpcException ex) when (ex.StatusCode == StatusCode.FailedPrecondition) { await Task.Delay(100); }
        }
        Assert.True(retried?.Result.Ok);
        Assert.Equal(2, runCount);

        async Task<OperationOutcome> InstallAsync(string operationId)
        {
            using var call = client.InstallFirmware(new InstallFirmwareRequest
            {
                OperationId = operationId,
                TimeoutMs = 1_000,
                WindowsUpdate = new WindowsUpdateFirmware { UpdateId = "11111111-2222-3333-4444-555555555555" }
            }, Headers("elevated", "admin"));
            OperationOutcome? outcome = null;
            await foreach (var update in call.ResponseStream.ReadAllAsync())
                outcome = update.Outcome ?? outcome;
            return outcome!;
        }
    }

    [Fact]
    public async Task InstallFirmware_StoppedWhilePreparing_CanBeTriedAgain()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            InstallFirmwareAsync = async (_, _, ct) =>
            {
                await Task.Delay(Timeout.InfiniteTimeSpan, ct);
                return new OperationOutcome();
            }
        };
        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();
        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);

        for (var attempt = 1; attempt <= 2; attempt++)
        {
            using var call = client.InstallFirmware(new InstallFirmwareRequest
            {
                OperationId = $"fw-prepare-{attempt}",
                TimeoutMs = 1_000,
                WindowsUpdate = new WindowsUpdateFirmware { UpdateId = "11111111-2222-3333-4444-555555555555" }
            }, Headers("elevated", "admin"));
            OperationOutcome? outcome = null;
            await foreach (var update in call.ResponseStream.ReadAllAsync())
                outcome = update.Outcome ?? outcome;
            Assert.Equal(ErrorCode.TimedOut, outcome?.Result.ErrorCode);
            Assert.DoesNotContain("still running", outcome!.Result.Error, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task RunSecurityAuditAndUpdateRpcd_StreamProgressAndOutcomes()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            RunSecurityAuditAsync = async (_, report, _) =>
            {
                report(50, "checking firewall");
                await Task.Yield();
                return new OperationOutcome
                {
                    Result = new OperationResult { Ok = true },
                    SecurityAudit = new SecurityAuditDetail { ReportCsv = "id,status\nfw,ok" }
                };
            },
            UpdateRpcdAsync = async (req, report, _) =>
            {
                report(40, "downloading", new RpcdUpdateStatus
                {
                    RequestId = req.OperationId,
                    Stage = RpcdUpdateStage.Downloading,
                    Percent = 40
                });
                await Task.Yield();
                return new OperationOutcome
                {
                    Result = new OperationResult { Ok = true },
                    RpcdUpdate = new RpcdUpdateStatus
                    {
                        RequestId = req.OperationId,
                        Stage = RpcdUpdateStage.Succeeded,
                        Terminal = true
                    }
                };
            }
        };

        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var elevated = Headers("elevated", "admin");

        var auditUpdates = new List<OperationUpdate>();
        using (var call = client.RunSecurityAudit(new SecurityAuditRequest { OperationId = "op-audit-1" }, elevated))
        {
            await foreach (var u in call.ResponseStream.ReadAllAsync())
                auditUpdates.Add(u);
        }

        Assert.Contains(auditUpdates, u => u.OutputLine == "checking firewall" && u.Percent == 50);
        Assert.Equal("id,status\nfw,ok", auditUpdates[^1].Outcome.SecurityAudit.ReportCsv);

        var updUpdates = new List<OperationUpdate>();
        using (var call = client.UpdateRpcd(new UpdateRpcdRequest { OperationId = "op-upd-1", Approved = true, Channel = AppUpdateChannel.Stable }, elevated))
        {
            await foreach (var u in call.ResponseStream.ReadAllAsync())
                updUpdates.Add(u);
        }

        Assert.Contains(updUpdates, u => u.UpdateStatus is { Stage: RpcdUpdateStage.Downloading, Percent: 40 });
        Assert.True(updUpdates[^1].Outcome.RpcdUpdate.Terminal);
        Assert.Equal(RpcdUpdateStage.Succeeded, updUpdates[^1].Outcome.RpcdUpdate.Stage);

        // Unapproved UpdateRpcd must fail with InvalidArgument.
        var unapproved = await Assert.ThrowsAsync<RpcException>(async () =>
        {
            using var call = client.UpdateRpcd(new UpdateRpcdRequest { OperationId = "op-upd-bad", Approved = false, Channel = AppUpdateChannel.Stable }, elevated);
            await foreach (var _ in call.ResponseStream.ReadAllAsync()) { }
        });
        Assert.Equal(StatusCode.InvalidArgument, unapproved.StatusCode);

        // Unset handler returns Unimplemented.
        var unimpl = await Assert.ThrowsAsync<RpcException>(async () =>
            await client.PrepareMachineAsync(new PrepareMachineRequest { OperationId = "op-prep" }, elevated));
        Assert.Equal(StatusCode.Unimplemented, unimpl.StatusCode);
    }

    /// <summary>A value left out, or one from a newer app, is refused before anything runs: it must never be taken for a default.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(99)]
    public async Task A_choice_that_is_missing_or_not_known_is_refused(int value)
    {
        var ran = new List<string>();
        Task<OperationOutcome> Ran(string name)
        {
            ran.Add(name);
            return Task.FromResult(new OperationOutcome { Result = new OperationResult { Ok = true } });
        }

        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            SelfUpdateAsync = (_, _) => Ran("SelfUpdate"),
            UpdateRpcdAsync = (_, _, _) => Ran("UpdateRpcd"),
            ManageServiceAsync = (_, _) => Ran("ManageService"),
            ApplyLinuxHardeningAsync = (_, _) => Ran("ApplyLinuxHardening"),
            StartModuleHostAsync = (_, _) =>
            {
                ran.Add("StartModuleHost");
                return Task.FromResult(new StartModuleHostResponse());
            },
        };

        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var elevated = Headers("elevated", "admin");

        async Task Refused(Func<Task> call) => Assert.Equal(StatusCode.InvalidArgument, (await Assert.ThrowsAsync<RpcException>(call)).StatusCode);

        await Refused(async () => await client.SelfUpdateAsync(new SelfUpdateRequest { OperationId = "op-1", Channel = (AppUpdateChannel)value }, elevated));
        await Refused(async () =>
        {
            using var call = client.UpdateRpcd(new UpdateRpcdRequest { OperationId = "op-2", Approved = true, Channel = (AppUpdateChannel)value }, elevated);
            await foreach (var _ in call.ResponseStream.ReadAllAsync()) { }
        });
        await Refused(async () => await client.ManageServiceAsync(
            new ManageServiceRequest { OperationId = "op-3", ServiceName = "DiagTrack", DelayedStart = (ServiceDelayedStart)value }, elevated));
        await Refused(async () => await client.ApplyLinuxHardeningAsync(
            new LinuxHardeningRequest { OperationId = "op-4", SshSetting = (LinuxSshSetting)value }, elevated));
        await Refused(async () => await client.StartModuleHostAsync(new StartModuleHostRequest(), elevated));
        await Refused(async () => await client.StartModuleHostAsync(new StartModuleHostRequest { ModulePath = "" }, elevated));
        Assert.Empty(ran);

        await client.StartModuleHostAsync(new StartModuleHostRequest { Shared = new Empty() }, elevated);
        Assert.Equal(["StartModuleHost"], ran);
    }

    /// <summary>Where 0, false or empty would change something, a value left out is refused instead.</summary>
    [Fact]
    public async Task A_required_value_that_is_missing_is_refused()
    {
        var ran = 0;
        Task<OperationOutcome> Ran()
        {
            ran++;
            return Task.FromResult(new OperationOutcome { Result = new OperationResult { Ok = true } });
        }

        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            PeerResolver = GetHeaderPeer,
            WriteStateAsync = (_, _, _) => Ran(),
            AddJournalEntryAsync = (_, _) => Ran(),
            ApplySystemSettingAsync = (_, _) => Ran(),
            ApplyMachineTweakAsync = (_, _) => Ran(),
            SetPowerSettingAsync = (_, _) => Ran(),
            ManageShutdownAsync = (_, _) => Ran(),
            SetScheduledTaskAsync = (_, _) => Ran(),
            SetTaskWakeToRunAsync = (_, _) => Ran(),
            ManageDiskReadScanAsync = (_, _) => Ran(),
            ManageDriveSelfTestAsync = (_, _) => Ran(),
        };

        await using var host = new AgentControlGrpcHost(
            endPoint, handlers, interceptor: CreateHeaderRoleInterceptor(), callerIdentityResolver: ResolveHeaderCaller);
        await host.StartAsync();

        using var channel = CreateChannel(endPoint);
        var client = new AgentControl.AgentControlClient(channel);
        var elevated = Headers("elevated", "admin");
        var id = 0;
        string Id() => $"op-{++id}";

        ChangeRecord Record() => new() { Id = Guid.NewGuid().ToString(), ChangedAt = Timestamp.FromDateTimeOffset(DateTimeOffset.UnixEpoch), Kind = ChangeKind.PowerPlan };
        var noTime = Record();
        noTime.ChangedAt = null;
        var unknownKind = Record();
        unknownKind.Kind = (ChangeKind)999;

        Func<Task>[] missing =
        [
            async () => await client.WriteStateAsync(new WriteStateRequest { OperationId = Id(), Name = "a.json" }, elevated),
            async () => await client.AddJournalEntryAsync(new AddJournalEntryRequest { OperationId = Id(), Record = noTime }, elevated),
            async () => await client.AddJournalEntryAsync(new AddJournalEntryRequest { OperationId = Id(), Record = unknownKind }, elevated),
            async () => await client.ApplySystemSettingAsync(new SystemSettingRequest { OperationId = Id(), StartupApproved = new StartupApprovedSetting { Target = "hklm:A" } }, elevated),
            async () => await client.ApplySystemSettingAsync(new SystemSettingRequest { OperationId = Id(), AdapterDns = new AdapterDnsSetting { Alias = "Ethernet" } }, elevated),
            async () => await client.ApplySystemSettingAsync(new SystemSettingRequest { OperationId = Id(), AdapterDns = new AdapterDnsSetting { Alias = "Ethernet", Automatic = true, Servers = { "1.1.1.1" } } }, elevated),
            async () => await client.ApplyMachineTweakAsync(new MachineTweakRequest { OperationId = Id(), RegistryWrite = new RegistryDwordWrite { Target = "x" } }, elevated),
            async () => await client.SetPowerSettingAsync(new PowerSettingRequest { OperationId = Id(), Setting = PowerSettingKind.AcProcessorMaxState }, elevated),
            async () => await client.ManageShutdownAsync(new ShutdownRequest { OperationId = Id(), Restart = new RestartSpec() }, elevated),
            async () => await client.SetScheduledTaskAsync(new SetScheduledTaskRequest { OperationId = Id(), TaskPath = @"\A" }, elevated),
            async () => await client.SetTaskWakeToRunAsync(new TaskWakeToRunRequest { OperationId = Id(), TaskPath = @"\A" }, elevated),
            async () => await client.ManageDiskReadScanAsync(new DiskReadScanRequest { OperationId = Id(), Start = new DiskReadScanStart { Mode = DiskScanMode.Quick } }, elevated),
            async () => await client.ManageDriveSelfTestAsync(new DriveSelfTestRequest { OperationId = Id(), Start = new DriveSelfTestStart { Kind = SelfTestKind.Short } }, elevated),
        ];
        foreach (var call in missing)
            Assert.Equal(StatusCode.InvalidArgument, (await Assert.ThrowsAsync<RpcException>(call)).StatusCode);
        Assert.Equal(0, ran);

        // 0 and false that were really sent go through.
        await client.AddJournalEntryAsync(new AddJournalEntryRequest { OperationId = Id(), Record = Record() }, elevated);
        await client.ApplySystemSettingAsync(new SystemSettingRequest { OperationId = Id(), AdapterDns = new AdapterDnsSetting { Alias = "Ethernet", Automatic = true } }, elevated);
        await client.ManageShutdownAsync(new ShutdownRequest { OperationId = Id(), Restart = new RestartSpec { DelaySeconds = 0 } }, elevated);
        await client.SetScheduledTaskAsync(new SetScheduledTaskRequest { OperationId = Id(), TaskPath = @"\A", Enabled = false }, elevated);
        await client.ManageDiskReadScanAsync(new DiskReadScanRequest { OperationId = Id(), Start = new DiskReadScanStart { DiskNumber = 0, Mode = DiskScanMode.Quick } }, elevated);
        Assert.Equal(5, ran);
    }
}
