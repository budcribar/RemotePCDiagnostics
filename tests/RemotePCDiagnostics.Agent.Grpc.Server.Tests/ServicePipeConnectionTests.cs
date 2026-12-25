using System.Collections.Concurrent;
using System.IO.Pipes;
using Google.Protobuf.WellKnownTypes;
using Grpc.Core;
using Grpc.Net.Client;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using RemotePCDiagnostics.Agent.Grpc.Security;
using RemotePCDiagnostics.Agent.Grpc.Transport;
using RemotePCDiagnostics.Agent.Grpc.V1;

namespace RemotePCDiagnostics.Agent.Grpc.Server.Tests;

/// <summary>The Agent service's own pipe on Windows: secured, labelled for the sandboxed Store app, and used by one app after another.</summary>
public sealed class ServicePipeConnectionTests
{
    private static readonly TimeSpan AnswerTimeout = TimeSpan.FromSeconds(20);

    [Fact]
    public async Task ServicePipe_AnswersEveryAppThatConnects()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var log = new ConcurrentQueue<string>();
        var endPoint = ServiceEndPoint();
        await using var host = Host(endPoint, log);
        await host.StartAsync(TestContext.Current.CancellationToken);

        // Together, then one after the other: a second app must be answered while the first is still connected, and after it left.
        using (var first = Channel(endPoint))
        using (var second = Channel(endPoint))
        {
            await AssertAnswersAsync(first, log);
            await AssertAnswersAsync(second, log);
            await AssertAnswersAsync(first, log);
        }
        using var third = Channel(endPoint);
        await AssertAnswersAsync(third, log);
        // An app that leaves can make Kestrel log its broken connection; the listener itself must have had no trouble.
        var trouble = log.Where(line => line.Contains("could not take a connection", StringComparison.Ordinal)).ToList();
        Assert.True(trouble.Count == 0, string.Join(Environment.NewLine, trouble));
    }

    [Fact]
    public async Task ServicePipe_KeepsListening_WhenOnePipeCannotBeCreated()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var log = new ConcurrentQueue<string>();
        var attempts = 0;
        var endPoint = ServiceEndPoint(() =>
        {
            if (Interlocked.Increment(ref attempts) == 1)
                throw new IOException("test: this pipe can't be secured");
        });
        await using var host = Host(endPoint, log);
        await host.StartAsync(TestContext.Current.CancellationToken);

        using var channel = Channel(endPoint);
        await AssertAnswersAsync(channel, log);
        Assert.Contains(log, line => line.Contains("this pipe can't be secured", StringComparison.Ordinal));
    }

    [Fact]
    public async Task ServicePipe_WaitsForItsName_WhenAnotherProgramHoldsIt()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var log = new ConcurrentQueue<string>();
        var endPoint = ServiceEndPoint();
        var other = new NamedPipeServerStream(endPoint.Address, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
            PipeTransmissionMode.Byte, PipeOptions.Asynchronous);
        await using var host = Host(endPoint, log);
        try
        {
            await host.StartAsync(TestContext.Current.CancellationToken);
            for (var i = 0; i < 100 && log.IsEmpty; i++)
                await Task.Delay(100, TestContext.Current.CancellationToken);
            Assert.Contains(log, line => line.Contains("could not take a connection", StringComparison.Ordinal));
        }
        finally
        {
            await other.DisposeAsync();
        }

        // Once the name is free, the Agent takes it by itself.
        await Task.Delay(TimeSpan.FromSeconds(2.5), TestContext.Current.CancellationToken);
        using var channel = Channel(endPoint);
        await AssertAnswersAsync(channel, log);
        Assert.Single(log, line => line.Contains("could not take a connection", StringComparison.Ordinal));
    }

    private static IpcEndPoint ServiceEndPoint(Action? beforeEachPipe = null) =>
        new($"rpcd-service-pipe-test-{Guid.NewGuid():N}",
            isNamedPipe: true,
            unixSocketMode: null,
            pipeSecurityFactory: () =>
            {
                beforeEachPipe?.Invoke();
                return OperatingSystem.IsWindows()
                    ? WindowsPipeSecurity.CreatePipeSecurity(allowInteractiveUsers: true)
                    : throw new PlatformNotSupportedException();
            },
            firstPipeInstance: true,
            lowIntegrityLabel: true);

    private static AgentControlGrpcHost Host(IpcEndPoint endPoint, ConcurrentQueue<string> log) =>
        new(endPoint,
            new AgentControlHandlers { ContractVersion = 1, Version = "test" },
            interceptor: new ReadOnlyOpsInterceptor(_ => false),
            configureLogging: logging =>
            {
                logging.SetMinimumLevel(LogLevel.Warning);
                logging.Services.AddSingleton<ILoggerProvider>(new QueueLog(log));
            });

    private static GrpcChannel Channel(IpcEndPoint endPoint) =>
        GrpcChannel.ForAddress("http://localhost", new GrpcChannelOptions
        {
            DisposeHttpClient = true,
            HttpHandler = new SocketsHttpHandler
            {
                ConnectCallback = async (_, ct) =>
                {
                    var pipe = new NamedPipeClientStream(".", endPoint.Address, PipeDirection.InOut, PipeOptions.Asynchronous);
                    await pipe.ConnectAsync(ct);
                    return pipe;
                },
            },
        });

    private static async Task AssertAnswersAsync(GrpcChannel channel, ConcurrentQueue<string> log)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(AnswerTimeout);
        try
        {
            var status = await new AgentControl.AgentControlClient(channel).GetStatusAsync(new GetStatusRequest(), cancellationToken: timeout.Token);
            Assert.Equal("test", status.Version);
        }
        catch (RpcException ex)
        {
            Assert.Fail($"The pipe did not answer ({ex.Status}). Server log: {string.Join(Environment.NewLine, log)}");
        }
    }

    private sealed class QueueLog(ConcurrentQueue<string> lines) : ILoggerProvider, ILogger
    {
        public ILogger CreateLogger(string categoryName) => this;
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(LogLevel logLevel) => logLevel >= LogLevel.Warning;
        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            lines.Enqueue($"{formatter(state, exception)} {exception}");
        public void Dispose() { }
    }
}
