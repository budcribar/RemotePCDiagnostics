using System.Collections.Concurrent;
using RemotePCDiagnostics.Agent.Grpc.Client;
using RemotePCDiagnostics.Agent.Grpc.Operations;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;
using RemotePCDiagnostics.Core.Localization;
using CoreChangeKind = RemotePCDiagnostics.Core.Changes.ChangeKind;
using CoreChangeRecord = RemotePCDiagnostics.Core.Changes.ChangeRecord;

namespace RemotePCDiagnostics.Agent.Grpc.Server.Tests;

public sealed class GrpcBridgeEndToEndTests
{
    private static IpcEndPoint CreateUniqueEndPoint()
    {
        var id = Guid.NewGuid().ToString("N");
        if (OperatingSystem.IsWindows())
            return new IpcEndPoint($"rpcd-grpc-e2e-{id}", isNamedPipe: true);

        var path = Path.Combine(Path.GetTempPath(), $"rpcd-grpc-e2e-{id}.sock");
        return new IpcEndPoint(path, isNamedPipe: false, UnixFileMode.UserRead | UnixFileMode.UserWrite);
    }

    private static ReadOnlyOpsInterceptor AllowElevatedForTest() => new(_ => false);

    private static OperationCallerIdentity ElevatedCallerForTest(global::Grpc.Core.ServerCallContext _) =>
        OperationCallerIdentity.Elevated("e2e-elevated-caller");

    [Fact]
    public async Task BridgeToServer_StateFile_CreateReadDelete_RoundTripsOverIpc()
    {
        var endPoint = CreateUniqueEndPoint();
        var stateStore = new ConcurrentDictionary<string, string>(StringComparer.Ordinal);

        var handlers = new AgentControlHandlers
        {
            ContractVersion = 1,
            ReadStateAsync = (name, ct) =>
            {
                stateStore.TryGetValue(name, out var value);
                return Task.FromResult<string?>(value);
            },
            WriteStateAsync = (name, contents, ct) =>
            {
                if (contents is null)
                    stateStore.TryRemove(name, out _);
                else
                    stateStore[name] = contents;

                return Task.FromResult(new OperationOutcome
                {
                    Result = new OperationResult { Ok = true, Message = "state updated" }
                });
            }
        };

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: AllowElevatedForTest(),
            callerIdentityResolver: ElevatedCallerForTest);
        await host.StartAsync();

        try
        {
            using var bridge = GrpcElevatedCommandBridge.Create(endPoint.Address);

            var missing = await bridge.ReadStateFileAsync("settings.json");
            Assert.True(missing.Ok);
            Assert.Null(missing.Json);

            Assert.True(await bridge.WriteStateFileAsync("settings.json", "{\"theme\":\"dark\"}"));

            var created = await bridge.ReadStateFileAsync("settings.json");
            Assert.True(created.Ok);
            Assert.Equal("{\"theme\":\"dark\"}", created.Json);

            Assert.True(await bridge.WriteStateFileAsync("settings.json", null));

            var deleted = await bridge.ReadStateFileAsync("settings.json");
            Assert.True(deleted.Ok);
            Assert.Null(deleted.Json);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task BridgeToServer_ChangeJournal_AddListRemove_RoundTripsOverIpc()
    {
        var endPoint = CreateUniqueEndPoint();
        var journal = new ConcurrentDictionary<string, ChangeRecord>(StringComparer.Ordinal);

        var handlers = new AgentControlHandlers
        {
            ContractVersion = 1,
            ListJournalEntriesAsync = _ =>
            {
                var response = new JournalListResponse();
                response.Records.AddRange(journal.Values);
                return Task.FromResult(response);
            },
            AddJournalEntryAsync = (record, _) =>
            {
                journal[record.Id] = record;
                return Task.FromResult(new OperationOutcome
                {
                    Result = new OperationResult { Ok = true, Message = "journal entry added" }
                });
            },
            RemoveJournalEntryAsync = (changeId, ct) =>
            {
                journal.TryRemove(changeId, out _);
                return Task.FromResult(new OperationOutcome
                {
                    Result = new OperationResult { Ok = true, Message = "journal entry removed" }
                });
            }
        };

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: AllowElevatedForTest(),
            callerIdentityResolver: ElevatedCallerForTest);
        await host.StartAsync();

        try
        {
            using var bridge = GrpcElevatedCommandBridge.Create(endPoint.Address);

            var initial = await bridge.ReadChangeJournalAsync();
            Assert.NotNull(initial);
            Assert.Empty(initial);

            var change = CoreChangeRecord.New(
                CoreChangeKind.PowerPlan,
                "SCHEME_BALANCED",
                "SCHEME_MAX",
                "Switch power plan",
                "e2e-test",
                needsRestart: false);

            Assert.True(await bridge.AddJournalChangeAsync(change));

            var afterAdd = await bridge.ReadChangeJournalAsync();
            Assert.NotNull(afterAdd);
            var fetched = Assert.Single(afterAdd);
            Assert.Equal(change.Id, fetched.Id);
            Assert.Equal(change.Kind, fetched.Kind);
            Assert.Equal(change.Target, fetched.Target);
            Assert.Equal(change.Previous, fetched.Previous);
            Assert.Equal(change.Label, fetched.Label);
            Assert.Equal(change.Actor, fetched.Actor);

            Assert.True(await bridge.RemoveJournalChangeAsync(change.Id));

            var afterRemove = await bridge.ReadChangeJournalAsync();
            Assert.NotNull(afterRemove);
            Assert.Empty(afterRemove);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task BridgeToServer_RunElevatedAsync_DismScanHealth_StreamsOutputAndOutcomeOverIpc()
    {
        var endPoint = CreateUniqueEndPoint();
        SystemFileRepairRequest? receivedRequest = null;

        var handlers = new AgentControlHandlers
        {
            ContractVersion = 1,
            RunSystemFileRepairAsync = (request, reportProgress, _) =>
            {
                receivedRequest = request;
                reportProgress(25, "Deployment Image Servicing and Management tool");
                reportProgress(75, "Scanning component store...");
                reportProgress(100, "No component store corruption detected.");
                return Task.FromResult(new OperationOutcome
                {
                    Result = new OperationResult
                    {
                        Ok = true,
                        ExitCode = 0,
                        Message = "DISM scan completed"
                    }
                });
            }
        };

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: AllowElevatedForTest(),
            callerIdentityResolver: ElevatedCallerForTest);
        await host.StartAsync();

        try
        {
            using var bridge = GrpcElevatedCommandBridge.Create(endPoint.Address);
            var streamedLines = new List<string>();

            var result = await bridge.RunElevatedAsync(
                "dism.exe",
                ["/Online", "/Cleanup-Image", "/ScanHealth"],
                TimeSpan.FromMinutes(5),
                CancellationToken.None,
                line => streamedLines.Add(line));

            Assert.NotNull(result);
            Assert.Equal(0, result.ExitCode);
            Assert.False(result.TimedOut);
            Assert.Equal("", result.StdErr);

            Assert.NotNull(receivedRequest);
            Assert.Equal(SystemFileRepairRequest.ActionOneofCase.Dism, receivedRequest.ActionCase);
            Assert.Equal(DismAction.Types.Mode.ScanHealth, receivedRequest.Dism.Mode);

            Assert.Equal(
                [
                    "Deployment Image Servicing and Management tool",
                    "Scanning component store...",
                    "No component store corruption detected."
                ],
                streamedLines);
            Assert.Contains("No component store corruption detected.", result.StdOut);
        }
        finally
        {
            await host.StopAsync();
        }
    }

    [Fact]
    public async Task BridgeToServer_PropagatesActiveLanguageHeader_PerRequest()
    {
        var endPoint = CreateUniqueEndPoint();
        var handlers = new AgentControlHandlers
        {
            ContractVersion = 1,
            ReadStateAsync = (_, _) =>
                Task.FromResult<string?>($"{SupportedLanguages.CurrentCode}|{CoreText.L("Report.Title")}"),
        };

        await using var host = new AgentControlGrpcHost(
            endPoint,
            handlers,
            interceptor: AllowElevatedForTest(),
            callerIdentityResolver: ElevatedCallerForTest);
        await host.StartAsync();

        try
        {
            using var bridge = GrpcElevatedCommandBridge.Create(endPoint.Address);

            string? germanResult;
            using (SupportedLanguages.WithRequestCulture("de"))
                germanResult = (await bridge.ReadStateFileAsync("lang-probe")).Json;

            string? japaneseResult;
            using (SupportedLanguages.WithRequestCulture("ja"))
                japaneseResult = (await bridge.ReadStateFileAsync("lang-probe")).Json;

            // A raw client without the language header keeps the server's process/OS default culture.
            using var rawChannel = IpcChannelFactory.Create(endPoint.Address);
            var rawClient = new AgentControl.AgentControlClient(rawChannel);
            var rawResponse = await rawClient.ReadStateAsync(new ReadStateRequest { Name = "lang-probe" });

            Assert.Equal("de|PC-Servicebericht", germanResult);
            Assert.Equal("ja|PC サービスレポート", japaneseResult);
            Assert.StartsWith($"{SupportedLanguages.CurrentCode}|", rawResponse.Contents);
        }
        finally
        {
            await host.StopAsync();
        }
    }
}
