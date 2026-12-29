using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Areas;
using RemotePCDiagnostics.Core.Optimizations;
using RemotePCDiagnostics.Core.Session;
using AppUpdateChannel = RemotePCDiagnostics.Core.Session.AppUpdateChannel;
using CoreRpcdUpdateRequest = RemotePCDiagnostics.Core.Session.RpcdUpdateRequest;
using ProtoAppUpdateChannel = RemotePCDiagnostics.Agent.Grpc.V1.AppUpdateChannel;
using ProtoAwakeLeaseRequest = RemotePCDiagnostics.Agent.Grpc.V1.AwakeLeaseRequest;
using ProtoDriveHealth = RemotePCDiagnostics.Agent.Grpc.V1.DriveHealth;
using ProtoHardwareKind = RemotePCDiagnostics.Agent.Grpc.V1.HardwareKind;
using ProtoKeepAwakeSnapshot = RemotePCDiagnostics.Agent.Grpc.V1.KeepAwakeSnapshot;
using ProtoRpcdUpdateStage = RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStage;
using ProtoRpcdUpdateStatus = RemotePCDiagnostics.Agent.Grpc.V1.RpcdUpdateStatus;
using ProtoSensorKind = RemotePCDiagnostics.Agent.Grpc.V1.SensorKind;
using ProtoSensorReading = RemotePCDiagnostics.Agent.Grpc.V1.SensorReading;
using ProtoSensorSnapshot = RemotePCDiagnostics.Agent.Grpc.V1.SensorSnapshot;
using ProtoUpdateRpcdRequest = RemotePCDiagnostics.Agent.Grpc.V1.UpdateRpcdRequest;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class GrpcElevatedCommandBridgeCompleteTests
{
    [Fact]
    public async Task ReadSensorsAndDrives_MapNullableFieldsAccurately()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<ReadSensorsRequest, ProtoSensorSnapshot>("/rpcd.agent.v1.AgentControl/ReadSensors", _ =>
        {
            var snap = new ProtoSensorSnapshot { IsElevated = true, Note = "ok" };
            snap.Readings.Add(new ProtoSensorReading
            {
                HardwareName = "CPU",
                HardwareType = ProtoHardwareKind.Cpu,
                SensorName = "Package",
                SensorType = ProtoSensorKind.Temperature,
                Value = 52.5,
                Unit = "°C",
            });
            snap.Readings.Add(new ProtoSensorReading { SensorName = "Added by a newer Agent", SensorType = (ProtoSensorKind)99, Value = 900 });
            return snap;
        });
        invoker.OnUnary<ReadDrivesRequest, DriveListResponse>("/rpcd.agent.v1.AgentControl/ReadDrives", _ =>
        {
            var resp = new DriveListResponse();
            resp.Drives.Add(new ProtoDriveHealth
            {
                Name = "NVMe0",
                SerialNumber = "S123",
                MediaType = DiskMediaKind.Ssd,
                BusType = DriveBusType.Nvme,
                Health = DriveHealthState.Healthy,
                Operational = { DriveOperationalStatus.Ok, (DriveOperationalStatus)0xD00E },
                TemperatureC = 37,
                SizeBytes = 1_000_000_000_000,
            });
            return resp;
        });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var sensors = await bridge.ReadSensorsAsync();
        Assert.NotNull(sensors);
        Assert.True(sensors.IsElevated);
        Assert.Equal("ok", sensors.Note);
        var reading = Assert.Single(sensors.Readings);
        Assert.Equal(52.5, reading.Value);
        Assert.Null(reading.Min);
        Assert.Null(reading.Max);

        var drives = await bridge.ReadDrivesAsync();
        Assert.NotNull(drives);
        var drive = Assert.Single(drives);
        Assert.Equal("NVMe0", drive.Name);
        Assert.Equal(37, drive.TemperatureC);
        Assert.Equal(("SSD", "NVMe", "Healthy", "OK, Code 53262"), (drive.MediaType, drive.BusType, drive.Health, drive.Operational));
        Assert.Null(drive.Wear);
    }

    [Fact]
    public async Task SelfUpdateAndRpcdUpdate_MapStatusAndDetail()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<SelfUpdateRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/SelfUpdate", req =>
        {
            Assert.Equal(ProtoAppUpdateChannel.Prerelease, req.Channel);
            Assert.Equal(["--resume"], req.RelaunchArguments);
            return new OperationOutcome
            {
                Result = new OperationResult { Ok = true, Message = "restarting" },
                SelfUpdate = new SelfUpdateDetail { Restarting = true },
            };
        });
        invoker.OnServerStream<ProtoUpdateRpcdRequest, OperationUpdate>("/rpcd.agent.v1.AgentControl/UpdateRpcd", req =>
        {
            Assert.Equal(ProtoAppUpdateChannel.Stable, req.Channel);
            return SingleStatusUpdate(req.OperationId);
        });
        invoker.OnUnary<UpdateStatusRequest, ProtoRpcdUpdateStatus>("/rpcd.agent.v1.AgentControl/GetUpdateStatus", req =>
            new ProtoRpcdUpdateStatus
            {
                RequestId = req.HasRequestId ? req.RequestId : "latest",
                Stage = ProtoRpcdUpdateStage.Succeeded,
                Terminal = true,
                NewVersion = "1.5.0",
                Channel = ProtoAppUpdateChannel.Prerelease,
            });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var self = await bridge.SelfUpdateAsync(AppUpdateChannel.Prerelease, ["--resume"]);
        Assert.NotNull(self);
        Assert.True(self.Ok);
        Assert.True(self.Restarting);

        var started = await bridge.StartRpcdUpdateAsync(new CoreRpcdUpdateRequest("stable", "1.5.0", Approved: true, ApprovedBy: "tech"));
        Assert.NotNull(started);
        Assert.Equal(RpcdUpdateStages.Checking, started.Stage);

        var status = await bridge.GetRpcdUpdateStatusAsync("req-9");
        Assert.NotNull(status);
        Assert.Equal("req-9", status.RequestId);
        Assert.Equal("prerelease", status.Channel);
        Assert.Equal(RpcdUpdateStages.Succeeded, status.Stage);
        Assert.True(status.Terminal);

        static async IAsyncEnumerable<OperationUpdate> SingleStatusUpdate(string opId)
        {
            yield return new OperationUpdate
            {
                OperationId = opId,
                Sequence = 1,
                Stage = OperationStage.Accepted,
                UpdateStatus = new ProtoRpcdUpdateStatus { RequestId = opId, Stage = ProtoRpcdUpdateStage.Checking },
            };
            await Task.Yield();
        }
    }

    [Fact]
    public async Task AwakeLeases_AcquireGetAndRelease()
    {
        var invoker = new FakeCallInvoker();
        var now = Timestamp.FromDateTimeOffset(DateTimeOffset.UtcNow);
        invoker.OnUnary<ProtoAwakeLeaseRequest, ProtoKeepAwakeSnapshot>("/rpcd.agent.v1.AgentControl/AcquireAwakeLease", req =>
            new ProtoKeepAwakeSnapshot { Held = true, Display = req.NeedsDisplay, Since = now, Reasons = { req.Reason } });
        invoker.OnUnary<GetAwakeStatusRequest, ProtoKeepAwakeSnapshot>("/rpcd.agent.v1.AgentControl/GetAwakeStatus", _ =>
            new ProtoKeepAwakeSnapshot { Held = true, Display = false, Since = now, Reasons = { "active" } });
        invoker.OnUnary<AwakeReleaseRequest, ProtoKeepAwakeSnapshot>("/rpcd.agent.v1.AgentControl/ReleaseAwakeLease", _ =>
            new ProtoKeepAwakeSnapshot { Held = false, ReleasedBecause = "released" });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var acquired = await bridge.AcquireAwakeLeaseAsync(
            new RemotePCDiagnostics.Core.Session.AwakeLeaseRequest("w1", "scan", "Running scan", true, 300));
        Assert.NotNull(acquired);
        Assert.True(acquired.Held);
        Assert.True(acquired.Display);

        var status = await bridge.GetAwakeStatusAsync();
        Assert.NotNull(status);
        Assert.True(status.Held);

        var released = await bridge.ReleaseAwakeLeaseAsync("w1");
        Assert.NotNull(released);
        Assert.False(released.Held);
        Assert.Equal("released", released.ReleasedBecause);
    }

    [Fact]
    public async Task RunSecurityAuditAndPrepareMachine_UnwrapTypedDetails()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnServerStream<SecurityAuditRequest, OperationUpdate>("/rpcd.agent.v1.AgentControl/RunSecurityAudit", req =>
        {
            Assert.Equal(["ID-1"], req.OnlyIds);
            return AuditStream(req.OperationId);
        });
        invoker.OnUnary<PrepareMachineRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/PrepareMachine", _ =>
            new OperationOutcome
            {
                Result = new OperationResult { Ok = true },
                MachineSetup = new MachineSetupDetail { StateFolderSecured = true, EventSourceReady = true },
            });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var audit = await bridge.RunSecurityAuditAsync(TimeSpan.FromMinutes(2), ["ID-1"]);
        Assert.NotNull(audit);
        Assert.Equal(0, audit.Process.ExitCode);
        Assert.Equal("id,status\nID-1,Passed", audit.ReportCsv);

        var setup = await bridge.PrepareMachineAsync();
        Assert.NotNull(setup);
        Assert.True(setup.Done);

        static async IAsyncEnumerable<OperationUpdate> AuditStream(string opId)
        {
            yield return new OperationUpdate { OperationId = opId, Sequence = 1, Stage = OperationStage.Running, OutputLine = "checking" };
            yield return new OperationUpdate
            {
                OperationId = opId,
                Sequence = 2,
                Stage = OperationStage.Completed,
                Outcome = new OperationOutcome
                {
                    Result = new OperationResult { Ok = true, ExitCode = 0 },
                    SecurityAudit = new SecurityAuditDetail { ReportCsv = "id,status\nID-1,Passed" },
                },
            };
            await Task.Yield();
        }
    }

    [Fact]
    public async Task ChangeSystemSetting_RoutesServiceAndSystemSettings()
    {
        var calledService = false;
        var calledSystem = false;
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<ManageServiceRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/ManageService", req =>
        {
            calledService = true;
            Assert.Equal("Spooler", req.ServiceName);
            Assert.Equal(ServiceStartType.Manual, req.StartType);
            return new OperationOutcome { Result = new OperationResult { Ok = true } };
        });
        invoker.OnUnary<SystemSettingRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/ApplySystemSetting", req =>
        {
            calledSystem = true;
            Assert.True(req.FastStartup);
            return new OperationOutcome { Result = new OperationResult { Ok = true } };
        });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        await bridge.ChangeSystemSettingAsync(new AdminPipeSetting(AdminPipeSetting.ServiceStartType, Target: "Spooler", Text: "Manual"));
        await bridge.ChangeSystemSettingAsync(new AdminPipeSetting(AdminPipeSetting.FastStartup, Number: 1));

        Assert.True(calledService);
        Assert.True(calledSystem);
    }

    [Fact]
    public async Task RemoveAppxAndRunUninstaller_MapResults()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<RemoveAppxRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/RemoveAppx", req =>
        {
            Assert.Single(req.Packages);
            return new OperationOutcome
            {
                Result = new OperationResult { Ok = false, ErrorCode = ErrorCode.Failed, Error = "still installed" },
                AppRemoval = new AppRemovalDetail { Left = { "Pkg_pub" } },
            };
        });
        invoker.OnUnary<RunUninstallerRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/RunUninstaller", req =>
        {
            Assert.True(req.Msi);
            return new OperationOutcome { Result = new OperationResult { Ok = true, ExitCode = 0 } };
        });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var appx = await bridge.RemoveAppxPackagesAsync([new RemovableAppx("id", "Pkg", "pub", "Label", default, "what", "lose")]);
        Assert.False(appx.Ok);
        Assert.Equal(["Pkg_pub"], appx.Left);

        var uninstall = await bridge.RunUninstallerAsync(new UninstallCommand(Msi: true, "{GUID}", ["/qn"]));
        Assert.True(uninstall.Ok);
        Assert.Equal(0, uninstall.ExitCode);
    }

    [Fact]
    public async Task KeepReinstalledAppx_NamesThePackages_AndReportsAnOlderAgent()
    {
        var invoker = new FakeCallInvoker();
        KeepReinstalledAppxRequest? sent = null;
        invoker.OnUnary<KeepReinstalledAppxRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/KeepReinstalledAppx", req =>
        {
            sent = req;
            return new OperationOutcome { Result = new OperationResult { Ok = true } };
        });
        RemovableAppx[] apps = [new("id", "Pkg", "pub", "Label", default, "what", "lose")];

        Assert.True((await new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker)).KeepReinstalledAppxAsync(apps)).Ok);
        Assert.Equal("Pkg", Assert.Single(sent!.Packages).Name);
        Assert.Equal("pub", sent.Packages[0].PublisherId);

        invoker.OnUnary<KeepReinstalledAppxRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/KeepReinstalledAppx",
            _ => throw new RpcException(new Status(StatusCode.Unimplemented, "unknown")));
        Assert.False((await new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker)).KeepReinstalledAppxAsync(apps)).Ok);
    }

    [Fact]
    public async Task RemoveAppx_WhenAllRemoved_ReturnsEmptyNonNullLeftList()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<RemoveAppxRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/RemoveAppx", _ =>
            new OperationOutcome
            {
                Result = new OperationResult { Ok = true, ExitCode = 0 },
                AppRemoval = new AppRemovalDetail(),
            });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var appx = await bridge.RemoveAppxPackagesAsync([new RemovableAppx("id", "Pkg", "pub", "Label", default, "what", "lose")]);
        Assert.True(appx.Ok);
        Assert.NotNull(appx.Left);
        Assert.Empty(appx.Left);
    }

    [Fact]
    public async Task MachineTweak_HandlesDefenderReadAndMutations()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<ReadDefenderStatusRequest, DefenderStatus>("/rpcd.agent.v1.AgentControl/ReadDefenderStatus", _ =>
            new DefenderStatus { On = true, RunningMode = "Normal", ExclusionsReadable = true, ExcludedFolders = { @"C:\code" } });
        invoker.OnUnary<MachineTweakRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/ApplyMachineTweak", req =>
        {
            Assert.Equal(MachineTweakRequest.TweakOneofCase.DevdriveCreate, req.TweakCase);
            return new OperationOutcome
            {
                Result = new OperationResult { Ok = true, ExitCode = 0 },
                DevDrive = new DevDriveDetail { VhdxPath = @"C:\dd.vhdx", DriveLetter = "R", BuildFolder = @"R:\build" },
            };
        });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var defender = await bridge.MachineTweakAsync(new AdminPipeTweak(AdminPipeTweak.DefenderRead));
        Assert.True(defender.Ok);
        var parsedDefender = RemotePCDiagnostics.Core.Optimizations.DefenderProbe.Parse(defender.StdOut);
        Assert.NotNull(parsedDefender);
        Assert.True(parsedDefender.Active);
        Assert.True(parsedDefender.ExclusionsReadable);
        Assert.Equal([@"C:\code"], parsedDefender.Paths);

        var devDrive = await bridge.MachineTweakAsync(new AdminPipeTweak(AdminPipeTweak.DevDriveCreate, Number: 50, Text: "S-1-5-21"));
        Assert.True(devDrive.Ok);
        Assert.Contains("\"driveLetter\":\"R\"", devDrive.StdOut, StringComparison.Ordinal);
        Assert.Contains("dd.vhdx", devDrive.StdOut, StringComparison.Ordinal);
    }

    [Fact]
    public async Task RunAgentScript_RoutesToTypedUnaryAndStreamingRpcsAndRejectsUnknown()
    {
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<CleanTempRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/CleanTempFiles", req =>
        {
            Assert.False(string.IsNullOrWhiteSpace(req.OperationId));
            return new OperationOutcome { Result = new OperationResult { Ok = true, ExitCode = 0, StdOut = "cleaned" } };
        });
        invoker.OnServerStream<OptimizeVolumesRequest, OperationUpdate>("/rpcd.agent.v1.AgentControl/OptimizeVolumes", req =>
        {
            Assert.Equal(["C"], req.DriveLetters);
            return ScriptStream(req.OperationId);
        });

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var unknown = await bridge.RunAgentScriptAsync(new AdminPipeScript("no_such_script"), TimeSpan.FromSeconds(10), CancellationToken.None);
        Assert.Equal(SystemCommandRunner.AgentFailedExitCode, unknown.ExitCode);

        var unaryLines = new List<string>();
        var res = await bridge.RunAgentScriptAsync(new AdminPipeScript(AgentScripts.CleanTemp), TimeSpan.FromMinutes(1), CancellationToken.None, unaryLines.Add);
        Assert.Equal(0, res.ExitCode);
        Assert.Equal("cleaned", res.StdOut);
        Assert.Equal(["cleaned"], unaryLines);

        var streamLines = new List<string>();
        var opt = await bridge.RunAgentScriptAsync(AgentScripts.Of(AgentScripts.OptimizeVolume, "C"), TimeSpan.FromMinutes(1), CancellationToken.None, streamLines.Add);
        Assert.Equal(0, opt.ExitCode);
        Assert.Equal(["trimmed"], streamLines);

        static async IAsyncEnumerable<OperationUpdate> ScriptStream(string opId)
        {
            yield return new OperationUpdate { OperationId = opId, Sequence = 1, Stage = OperationStage.Running, OutputLine = "trimmed" };
            yield return new OperationUpdate
            {
                OperationId = opId,
                Sequence = 2,
                Stage = OperationStage.Completed,
                Outcome = new OperationOutcome { Result = new OperationResult { Ok = true, ExitCode = 0 } },
            };
            await Task.Yield();
        }
    }

    [Fact]
    public async Task FirmwareOperations_BitLockerVendorAndWindowsUpdate()
    {
        var wuaId = Guid.NewGuid();
        var invoker = new FakeCallInvoker();
        invoker.OnUnary<SuspendBitLockerRequest, OperationOutcome>("/rpcd.agent.v1.AgentControl/SuspendBitLocker", req =>
        {
            Assert.Equal("C:", req.SystemDrive);
            return new OperationOutcome { Result = new OperationResult { Ok = true, ExitCode = 0 } };
        });
        invoker.OnServerStream<InstallFirmwareRequest, OperationUpdate>("/rpcd.agent.v1.AgentControl/InstallFirmware", req =>
            req.SourceCase == InstallFirmwareRequest.SourceOneofCase.VendorInstaller
                ? VendorStream()
                : WuaStream(req.OperationId));

        using var bridge = new GrpcElevatedCommandBridge(new AgentControl.AgentControlClient(invoker));

        var bl = await bridge.SuspendBitLockerAsync("C:");
        Assert.True(bl.Suspended);

        var vendor = await bridge.RunBiosInstallerAsync(new BiosAgentInstallRequest("dell", "dell_bios_exe", PackagePath: @"C:\bios.exe"));
        Assert.True(vendor.Executed);
        Assert.Equal(0, vendor.ExitCode);
        Assert.Equal("flash ok", vendor.LogTail);

        var invalidWua = await bridge.InstallBiosWindowsUpdateAsync(Guid.Empty);
        Assert.False(invalidWua.Succeeded);

        var wua = await bridge.InstallBiosWindowsUpdateAsync(wuaId, TimeSpan.FromMinutes(10));
        Assert.True(wua.Succeeded);
        Assert.Equal(2, wua.ResultCode);
        Assert.True(wua.RebootRequired);

        // Also tests firmware dedup redirect to running operation ID!
        static async IAsyncEnumerable<OperationUpdate> VendorStream()
        {
            yield return new OperationUpdate
            {
                OperationId = "existing-fw-op",
                Sequence = 1,
                Stage = OperationStage.Completed,
                Outcome = new OperationOutcome
                {
                    Result = new OperationResult { Ok = true, ExitCode = 0 },
                    VendorFirmware = new VendorFirmwareDetail { Executed = true, LogTail = "flash ok" },
                },
            };
            await Task.Yield();
        }

        static async IAsyncEnumerable<OperationUpdate> WuaStream(string opId)
        {
            yield return new OperationUpdate
            {
                OperationId = opId,
                Sequence = 1,
                Stage = OperationStage.Completed,
                Outcome = new OperationOutcome
                {
                    Result = new OperationResult { Ok = true },
                    WindowsFirmware = new WindowsFirmwareDetail { ResultCode = 2, RebootRequired = true },
                },
            };
            await Task.Yield();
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
            Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request)
        {
            if (!_unaryHandlers.TryGetValue(method.FullName, out var handler))
                throw new RpcException(new Status(StatusCode.Unimplemented, method.FullName));

            Task<TResponse> responseTask;
            try { responseTask = Task.FromResult((TResponse)handler(request)); }
            catch (Exception ex) { responseTask = Task.FromException<TResponse>(ex); }

            return new AsyncUnaryCall<TResponse>(responseTask, Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });
        }

        public override AsyncServerStreamingCall<TResponse> AsyncServerStreamingCall<TRequest, TResponse>(
            Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request)
        {
            if (!_streamHandlers.TryGetValue(method.FullName, out var handler))
                throw new RpcException(new Status(StatusCode.Unimplemented, method.FullName));

            var reader = new EnumerableStreamReader<TResponse>((IAsyncEnumerable<TResponse>)handler(request), options.CancellationToken);
            return new AsyncServerStreamingCall<TResponse>(reader, Task.FromResult(new Metadata()), () => Status.DefaultSuccess, () => new Metadata(), () => { });
        }

        public override TResponse BlockingUnaryCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options, TRequest request) => throw new NotSupportedException();
        public override AsyncClientStreamingCall<TRequest, TResponse> AsyncClientStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options) => throw new NotSupportedException();
        public override AsyncDuplexStreamingCall<TRequest, TResponse> AsyncDuplexStreamingCall<TRequest, TResponse>(Method<TRequest, TResponse> method, string? host, CallOptions options) => throw new NotSupportedException();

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
