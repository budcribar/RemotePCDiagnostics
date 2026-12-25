using RemotePCDiagnostics.Agent.Grpc.Client;

namespace RemotePCDiagnostics.Agent.Grpc.Client.Tests;

public sealed class IpcChannelFactoryTests
{
    [Fact]
    public void MaxMessageBytes_Is16MiB()
    {
        Assert.Equal(16 * 1024 * 1024, IpcChannelFactory.MaxMessageBytes);
    }

    [Fact]
    public void ResolveTransport_MatchesCurrentPlatformForDefault()
    {
        var expected = OperatingSystem.IsWindows()
            ? IpcTransportKind.NamedPipe
            : IpcTransportKind.UnixDomainSocket;

        Assert.Equal(expected, IpcChannelFactory.ResolveTransport(IpcTransportKind.PlatformDefault));
        Assert.Equal(IpcTransportKind.NamedPipe, IpcChannelFactory.ResolveTransport(IpcTransportKind.NamedPipe));
        Assert.Equal(IpcTransportKind.UnixDomainSocket, IpcChannelFactory.ResolveTransport(IpcTransportKind.UnixDomainSocket));
    }

    [Fact]
    public void BuildGrpcChannelOptions_SetsExplicit16MiBLimitsAndDisposesHandler()
    {
        using var handler = new SocketsHttpHandler();
        var options = IpcChannelFactory.BuildGrpcChannelOptions(handler);

        Assert.Equal(IpcChannelFactory.MaxMessageBytes, options.MaxReceiveMessageSize);
        Assert.Equal(IpcChannelFactory.MaxMessageBytes, options.MaxSendMessageSize);
        Assert.Same(handler, options.HttpHandler);
        Assert.True(options.DisposeHttpClient);
    }

    [Fact]
    public void CreateHttpHandler_DisablesMultipleHttp2ConnectionsAndSetsConnectCallback()
    {
        using var handler = IpcChannelFactory.CreateHttpHandler("test-pipe", IpcTransportKind.NamedPipe);

        Assert.False(handler.EnableMultipleHttp2Connections);
        Assert.NotNull(handler.ConnectCallback);
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    public void Create_RejectsBlankEndpoint(string endpoint)
    {
        Assert.Throws<ArgumentException>(() => IpcChannelFactory.Create(endpoint));
    }

    [Theory]
    [InlineData(0, 1024)]
    [InlineData(-1, 1024)]
    [InlineData(1024, 0)]
    [InlineData(1024, -5)]
    public void Create_RejectsNonPositiveMessageLimits(int maxReceive, int maxSend)
    {
        var options = new IpcChannelOptions
        {
            MaxReceiveMessageSize = maxReceive,
            MaxSendMessageSize = maxSend,
        };

        Assert.Throws<ArgumentOutOfRangeException>(() => IpcChannelFactory.Create("test-endpoint", options));
    }

    [Fact]
    public void Create_RejectsNonPositiveConnectTimeout()
    {
        var options = new IpcChannelOptions
        {
            ConnectTimeout = TimeSpan.Zero,
        };

        Assert.Throws<ArgumentOutOfRangeException>(() => IpcChannelFactory.Create("test-endpoint", options));
    }

    [Fact]
    public void CreateNamedPipeAndUnixSocketChannels_SucceedAndDisposeCleanly()
    {
        using var pipeChannel = IpcChannelFactory.CreateNamedPipeChannel("rpcd-test-pipe");
        using var unixChannel = IpcChannelFactory.CreateUnixSocketChannel("/tmp/rpcd-test.sock");

        Assert.Equal("localhost", pipeChannel.Target);
        Assert.Equal("localhost", unixChannel.Target);
    }
}
